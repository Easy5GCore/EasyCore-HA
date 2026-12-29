package epdg

// The mixed-pair sim: the bucket sim's world (an OSPF area with an upstream
// router, the fake ePDG per node, phones that attach again) with the control
// role run by real ha.Controller instances over the real Net, their
// heartbeats on loopback UDP. A node runs active-standby (the controller
// alone, epdg-aaa and epdg-main) or dual-active (the controller with the AAA
// only, and the bucket manager); the tests switch a pair between the two the
// way EasyManager's Switch Mode job and the kit do, and check at every 100 ms
// step: the service address (bucket 0), every bucket and the AAA's address
// have at most one announcer, the two control roles are never both active,
// and the service address is never without an announcer for longer than the
// bound.
//
// The controllers' durations run on the simulated clock with the production
// values; only their loop tickers (real time) are fast, and each step waits
// until both controllers have read the database and sent a heartbeat at the
// new time.

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/ha"
	"github.com/Easy5GCore/EasyCore-HA/hanode"
)

const (
	unitAAA  = "epdg-aaa.service"
	unitMain = "epdg-main.service"
)

// asYAML is the active-standby file of the sim's pair: the service address
// (bucket 0 of the dual-active file) and the AAA's floating.
const asYAML = `
floating:
  link: svc0
  network_file: 10-svc0.network
  addresses: [198.51.100.30/32, 198.51.100.31/32]
routes:
  - {to: 203.0.113.0/24, via: 192.0.2.1, dev: ens19, src: 198.51.100.30}
ospf_interface: svc0
frr_conf: /etc/frr/frr.conf
units:
  - {name: epdg-aaa.service, listen: ["tcp 198.51.100.31:3868"]}
  - {name: epdg-main.service, listen: ["udp 198.51.100.30:500", "udp 198.51.100.30:4500", "udp 203.0.113.30:2123", "udp 203.0.113.30:2152", "tcp 127.0.0.1:8080"], xdp: [ens19], tcx: [vc-xfrm0]}
slice: epdgha.slice
status_url: http://127.0.0.1:8080/api/v1/status
cleanup: {xfrm_interface: vc-xfrm0, flush_xfrm: true, route_protocol: 100}
restart_counter: ""
sync: {paths: [/etc/default/easycore-epdg], trees: [/opt/epdg/aaa]}
wait: 60s
`

var pairNetSeq atomic.Int32

type modeSim struct {
	w      *simWorld
	as     Config
	epdg   netip.Addr
	aaa    netip.Addr
	key    []byte
	port   uint16
	relays [2]*hbRelay
	haNode [2]hanode.Node

	// gaps: since when an address that must be served has no announcer;
	// maxGap the longest per address (phaseGap since the last mark); bound
	// the longest allowed.
	must     map[netip.Addr]bool
	gapFrom  map[netip.Addr]time.Time
	maxGap   map[netip.Addr]time.Duration
	phaseGap map[netip.Addr]time.Duration
	bound    time.Duration
	// dualRole records the steps at which both control roles were active.
	dualRole []string
	start    time.Time
	steps    int
	// legacyNext: the next dual-active start of that node uses the
	// v0.6.0-aa.1 identity (the floating set alone).
	legacyNext map[hanode.ID]bool
}

// ctlState is one node's control role: its Net, its controller and the
// host state they act on (units, the guard), kept across controller
// restarts like /run and /var/lib are.
type ctlState struct {
	n      *simNode
	mode   string // "" active-standby, or dual-active
	dir    string
	paths  Paths
	net    *Net
	ctl    *ha.Controller
	cancel context.CancelFunc
	done   chan error
	legacy bool

	units    map[string]time.Time // running since
	failed   map[string]bool
	guardOn  bool
	guardSet map[netip.Addr]bool
	// readAt and hbAt: the sim time of the controller's last database
	// read and of its last heartbeat (the step barrier).
	readAt, hbAt time.Time
}

// newModeSim builds the pair with node b active in active-standby (as an
// existing pair is before the switch) and node a its standby; phones get
// two per bucket and attach to the service address.
func newModeSim(t *testing.T, seed int64) *simWorld {
	t.Helper()
	w := newSim(t, seed)
	as, err := ParseConfig([]byte(asYAML), "as")
	if err != nil {
		t.Fatal(err)
	}
	ms := &modeSim{w: w, as: as, epdg: netip.MustParseAddr("198.51.100.30"), aaa: netip.MustParseAddr("198.51.100.31"),
		key: []byte("0123456789abcdef0123456789abcdef"), must: map[netip.Addr]bool{}, gapFrom: map[netip.Addr]time.Time{},
		maxGap: map[netip.Addr]time.Duration{}, phaseGap: map[netip.Addr]time.Duration{}, bound: 12 * time.Second, legacyNext: map[hanode.ID]bool{}}
	w.ms = ms
	w.swuOff = true
	ms.start = w.now
	if w.cfg.Buckets.Addrs()[0] != ms.epdg {
		t.Fatal("bucket 0 is not the service address")
	}
	// Loopback heartbeats through one relay per path (so a test can cut
	// them), as ha's own pair tests do.
	x := byte(1 + (os.Getpid()+int(pairNetSeq.Add(1))*13)%250)
	ip := func(last byte) netip.Addr { return netip.AddrFrom4([4]byte{127, x, 1, last}) }
	ms.port = freePort(t, ip(1))
	ap := func(a netip.Addr) netip.AddrPort { return netip.AddrPortFrom(a, ms.port) }
	ms.relays[0] = newHBRelay(t, ms, ap(ip(5)), ap(ip(1)), ap(ip(3)))
	ms.relays[1] = newHBRelay(t, ms, ap(ip(6)), ap(ip(2)), ap(ip(4)))
	for i, n := range w.n {
		hn := n.node
		hn.Link, hn.Management = ip(byte(1+2*i)), ip(byte(2+2*i))
		hn.Peer.Link, hn.Peer.Management = ip(5), ip(6)
		ms.haNode[i] = hn
		dir := t.TempDir()
		c := &ctlState{n: n, dir: dir, units: map[string]time.Time{}, failed: map[string]bool{}, guardSet: map[netip.Addr]bool{}}
		c.paths = Paths{Marker: filepath.Join(n.root, "run/epdg/ha/active"), DropinDir: n.paths.DropinDir,
			Applied: filepath.Join(n.root, "run/epdg/ha/applied.json"), GuardFile: filepath.Join(n.root, "run/epdg/ha/guard.nft"),
			FRRConf: n.paths.FRRConf, CgroupRoot: filepath.Join(n.root, "cgroup"), ProcNet: n.paths.ProcNet}
		if err := os.MkdirAll(filepath.Join(c.paths.CgroupRoot, "epdgha.slice"), 0o755); err != nil {
			t.Fatal(err)
		}
		n.c = c
		active := n.node.ID == hanode.B
		st := fmt.Sprintf(`{"term": 5, "data_term": 5, "served_term": 5, "last_active": %v}`, active)
		if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte(st), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, n := range w.n {
			ms.stopControl(n)
		}
		for _, d := range ms.dualRole {
			t.Errorf("both control roles active: %s", d)
		}
		for a, g := range ms.maxGap {
			if g > ms.bound {
				t.Errorf("%s had no announcer for %s (bound %s)", a, g, ms.bound)
			}
		}
	})
	return w
}

func freePort(t *testing.T, a netip.Addr) uint16 {
	t.Helper()
	c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(a, 0)))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return uint16(c.LocalAddr().(*net.UDPAddr).Port)
}

// bootAS powers both hosts on and starts the pair in active-standby: b
// resumes as the active node (its marker and term from before), a is its
// standby.
func (ms *modeSim) bootAS() {
	w := ms.w
	t := w.t
	t.Helper()
	for _, n := range w.n {
		w.mu.Lock()
		_ = os.RemoveAll(filepath.Join(n.root, "run"))
		_ = os.MkdirAll(filepath.Join(n.root, "run/epdg/ha"), 0o755)
		n.bootN++
		n.addrs = map[string][]netip.Prefix{"lo": {netip.MustParsePrefix("127.0.0.1/8")}, "ens19": {netip.PrefixFrom(n.node.Transit, 24)}, "svc0": nil}
		for i := range w.cfg.Buckets.Addresses {
			n.addrs[w.cfg.Buckets.LinkName(i)] = nil
		}
		n.costs, n.notHeld, n.guardSet, n.routes = map[string]int{}, map[netip.Addr]bool{}, false, map[string]string{}
		n.routerUp, n.attached = true, true
		if o := &n.outages[len(n.outages)-1]; o.to.IsZero() {
			o.to = w.now
		}
		n.snapLocked()
		w.mu.Unlock()
	}
	b := w.b()
	if err := os.WriteFile(b.c.paths.Marker, []byte("x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, n := range w.n {
		ms.startControl(n, "")
	}
	ms.must[ms.epdg], ms.must[ms.aaa] = true, true
	w.until("b serves in active-standby", 60*time.Second, func() bool {
		return ms.role(b) == ha.RoleActive && ms.role(w.a()) == ha.RoleStandby && ms.announcer(ms.epdg) == "b" &&
			ms.announcer(ms.aaa) == "b" && ms.status(w.a()).Eligible
	})
	w.until("every phone on b", 30*time.Second, func() bool { return ms.phonesOn(b) == len(w.ues) })
	w.mu.Lock()
	clear(ms.maxGap)
	clear(ms.phaseGap)
	w.mu.Unlock()
	ms.mark("booted")
}

// ---------------------------------------------------------------- the controller

func modeTimers() ha.Timers {
	t := ha.DefaultTimers()
	// Real-time tickers only: every duration the rules measure runs on the
	// simulated clock with its production value.
	t.Tick, t.Heartbeat, t.RoutingRead, t.HealthRead = time.Millisecond, time.Millisecond, time.Millisecond, 3*time.Millisecond
	t.Publish, t.Feed, t.ZombieWait = 20*time.Millisecond, 20*time.Millisecond, 500*time.Millisecond
	return t
}

type simClock struct{ w *simWorld }

func (c simClock) Now() time.Time { return c.w.Now() }

type simData struct{}

func (simData) Promote(context.Context, bool) error                 { return nil }
func (simData) Demote(context.Context) error                        { return nil }
func (simData) Enforce(context.Context, ha.Role) ([]string, error)  { return nil, nil }
func (simData) Follow(context.Context) error                        { return nil }
func (simData) Reseed(context.Context) error                        { return nil }
func (simData) Archive(context.Context, string) (string, error)     { return "", nil }
func (simData) Probe(context.Context) error                         { return nil }
func (simData) Position(context.Context) (ha.Position, error)       { return ha.Position{}, nil }
func (simData) CaughtUp(context.Context, ha.Position) (bool, error) { return true, nil }

type simWatchdog struct{}

func (simWatchdog) Notify(string) error     { return nil }
func (simWatchdog) OpenSoftdog() error      { return nil }
func (simWatchdog) FeedSoftdog() error      { return nil }
func (simWatchdog) CloseSoftdog(bool) error { return nil }

// startControl starts `easycore-ha run` on n in mode: the controller, and
// in dual-active the bucket manager (bucket 0 follows the control role:
// the control view, the Net's hook). An active-standby start removes a
// bucket guard dual-active left, as run.go does.
func (ms *modeSim) startControl(n *simNode, mode string) {
	w := ms.w
	t := w.t
	t.Helper()
	c := n.c
	c.mode = mode
	c.legacy = mode == ModeDualActive && ms.legacyNext[n.node.ID]
	cfg := ms.as
	if mode == ModeDualActive {
		cfg = w.cfg
		n.mopts = []BucketOption{WithControl(func() ControlView {
			if c.ctl == nil {
				return ControlView{}
			}
			return controlViewOf(c.ctl.Status())
		})}
		n.startController()
	} else {
		n.m, n.running = nil, false
		if _, err := RemoveBucketGuard(context.Background(), simRunner{n}, ""); err != nil {
			t.Fatal(err)
		}
	}
	opts := []Option{WithRunner(ctlRunner{n}), WithPaths(c.paths), WithAddrs(n.linkAddrs), WithAllAddrs(n.allAddrs),
		WithSleep(w.sleep), WithClock(w.Now), WithHTTPGet(n.mainStatus), WithSettle(5*time.Second, 400*time.Millisecond),
		WithLogger(simLogger(t, "net-"+string(n.node.ID)))}
	if mode == ModeDualActive {
		opts = append(opts, WithControlHook(n.m))
	}
	c.net = New(n.node, cfg, opts...)
	c.net.legacyIdentity = c.legacy
	i := slices.Index(w.n[:], n)
	hc := ha.Config{Node: ms.haNode[i], Key: ms.key, Actions: ha.Actions{Network: c.net, Data: simData{}},
		Log: simLogger(t, "ha-"+string(n.node.ID)), Timers: modeTimers(), Port: int(ms.port),
		StateFile: filepath.Join(c.dir, "state.json"), StatusFile: filepath.Join(c.dir, "status.json"),
		AuditFile: filepath.Join(c.dir, "audit.log"), FaultMarker: filepath.Join(c.dir, "fault-exit"),
		ControlSocket: "-", ActiveMarker: c.paths.Marker, LegacyFenceFile: "-", SocketGID: -1, Clock: simClock{w},
		BootID: fmt.Sprintf("boot-%s-%d", n.node.ID, n.bootN), ChronySynced: func(context.Context) (bool, error) { return true, nil },
		RestartCounterDir: filepath.Join(c.dir, "rc"), RestartCounterFiles: map[string]string{}, Watchdog: simWatchdog{},
		Sysrq: func() error { n.badf("the controller asked for a sysrq reboot"); return nil }, Mode: ""}
	if mode == ModeDualActive {
		hc.Mode = ModeDualActive
	}
	ctl, err := ha.New(hc)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	c.ctl, c.cancel, c.done = ctl, cancel, make(chan error, 1)
	go func() { c.done <- ctl.Run(ctx) }()
}

// controlViewOf is run.go's control view, from a status.
func controlViewOf(st ha.Status) ControlView {
	return ControlView{Active: st.Role == ha.RoleActive, PeerHeard: !st.Peer.SeenLink.IsZero() || !st.Peer.SeenMgmt.IsZero(), PeerMode: st.Peer.Mode,
		PeerReleased: st.Peer.Released}
}

// stopControl stops `easycore-ha run` on n (the host keeps what it has).
func (ms *modeSim) stopControl(n *simNode) {
	c := n.c
	if c == nil || c.ctl == nil {
		return
	}
	c.cancel()
	if err := <-c.done; err != nil {
		ms.w.t.Logf("node %s: the controller ended: %v", n.node.ID, err)
	}
	c.ctl = nil
	n.running = false
}

// kitMode is the kit's POST /api/v1/ha/mode with restart_controller true:
// the files of the new mode, settle_units, the controller restarted. It
// refuses what the kit must refuse: active-standby on the control role's
// active node while it is dual-active, and active-standby before buckets
// retire ran.
func (ms *modeSim) kitMode(n *simNode, mode string) error {
	c := n.c
	if c.mode == ModeDualActive && mode == "" {
		if ms.role(n) == ha.RoleActive {
			return fmt.Errorf("node %s holds the control role: Make Active the peer first", n.node.ID)
		}
		if n.m != nil && !n.m.Status().Retired {
			return fmt.Errorf("node %s: run buckets retire first", n.node.ID)
		}
	}
	w := ms.w
	active := ms.role(n) == ha.RoleActive
	w.mu.Lock()
	switch {
	case mode == ModeDualActive && !active:
		c.stopUnitLocked(unitMain)
	case mode == "" && !active && n.unit:
		n.unitDownLocked()
	}
	w.mu.Unlock()
	ms.stopControl(n)
	ms.startControl(n, mode)
	return nil
}

// makeActive is Make Active to the peer of from (EasyManager's switchover
// call on the active node).
func (ms *modeSim) makeActive(from *simNode) ha.SwitchoverResult {
	ms.w.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	r, err := from.c.ctl.Switchover(ctx)
	if err != nil {
		ms.w.t.Fatalf("switchover on %s: %v", from.node.ID, err)
	}
	return r
}

// makeActiveReady is Make Active the way the job must call it: once the
// node that runs the switchover sees its peer as a standby that can take
// over (eligible, caught up, the same identity). The peer's own status
// says so a heartbeat earlier; a switchover asked in between is refused.
func (ms *modeSim) makeActiveReady(from *simNode) ha.SwitchoverResult {
	ms.w.t.Helper()
	ms.wait("Make Active: "+string(from.node.ID)+" sees its peer ready", 60*time.Second, func() bool {
		p := ms.status(from).Peer
		return p.Role == ha.RoleStandby && p.Eligible && p.CaughtUp && p.IdentityOK
	})
	return ms.makeActive(from)
}

func (ms *modeSim) role(n *simNode) ha.Role {
	if n.c == nil || n.c.ctl == nil {
		return ""
	}
	return n.c.ctl.Role()
}

func (ms *modeSim) status(n *simNode) ha.Status {
	if n.c == nil || n.c.ctl == nil {
		return ha.Status{}
	}
	return n.c.ctl.Status()
}

// announcer is who announces a: "a", "b", "ab" or "-".
func (ms *modeSim) announcer(a netip.Addr) string {
	ms.w.mu.Lock()
	defer ms.w.mu.Unlock()
	return ms.announcerLocked(a)
}

func (ms *modeSim) announcerLocked(a netip.Addr) string {
	s := ""
	for _, n := range ms.w.n {
		if _, ok := n.announcesLocked(a); ok {
			s += string(n.node.ID)
		}
	}
	if s == "" {
		return "-"
	}
	return s
}

func (ms *modeSim) phonesOn(n *simNode) int {
	ms.w.mu.Lock()
	defer ms.w.mu.Unlock()
	k := 0
	for _, u := range ms.w.ues {
		if u.on == n {
			k++
		}
	}
	return k
}

// connected: every phone has a tunnel.
func (ms *modeSim) connected() bool {
	ms.w.mu.Lock()
	defer ms.w.mu.Unlock()
	for _, u := range ms.w.ues {
		if u.on == nil {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------- stepping

// hostStep is what the hosts do on their own each step: a cgroup.kill
// kills the slice, the cgroup and socket files follow the units.
func (ms *modeSim) hostStep() {
	w := ms.w
	for _, n := range w.n {
		c := n.c
		kf := filepath.Join(c.paths.CgroupRoot, "epdgha.slice", "cgroup.kill")
		if _, err := os.Stat(kf); err == nil {
			_ = os.Remove(kf)
			w.mu.Lock()
			for _, u := range []string{unitAAA, unitMain} {
				if _, ok := c.units[u]; ok {
					delete(c.units, u)
					c.failed[u] = true // killed: the phones find out by DPD
				}
			}
			w.mu.Unlock()
		}
		w.mu.Lock()
		pop := len(c.units) > 0
		w.mu.Unlock()
		ev := "populated 0\nfrozen 0\n"
		if pop {
			ev = "populated 1\nfrozen 0\n"
		}
		p := filepath.Join(c.paths.CgroupRoot, "epdgha.slice", "cgroup.events")
		if err := os.WriteFile(p+".new", []byte(ev), 0o644); err != nil {
			w.t.Fatal(err)
		}
		if err := os.Rename(p+".new", p); err != nil {
			w.t.Fatal(err)
		}
		n.writeProc()
	}
}

// barrier waits until every running controller has read the database and
// sent a heartbeat at the step's time.
func (ms *modeSim) barrier() {
	w := ms.w
	ms.steps++
	deadline := time.Now().Add(20 * time.Second)
	for {
		ok := true
		w.mu.Lock()
		for _, n := range w.n {
			c := n.c
			if c.ctl == nil {
				continue
			}
			if c.readAt != w.now || (!ms.relays[0].cut.Load() && c.hbAt != w.now) {
				ok = false
			}
		}
		now := w.now
		w.mu.Unlock()
		if ok {
			return
		}
		if time.Now().After(deadline) {
			w.t.Fatalf("%s: a controller did not read the database or send a heartbeat for 20 s", now.Format("15:04:05.0"))
		}
		time.Sleep(50 * time.Microsecond)
	}
}

// checkLocked: at most one announcer of the service address, the AAA's and
// every bucket (the bucket sim checks the buckets, the service address
// among them); the gap of an address that must be served.
func (ms *modeSim) checkLocked() {
	w := ms.w
	if a := ms.announcerLocked(ms.aaa); len(a) > 1 {
		w.dual = append(w.dual, fmt.Sprintf("%s: the AAA's address announced by both nodes", w.now.Format("15:04:05.0")))
	}
	for a, must := range ms.must {
		if !must {
			continue
		}
		if ms.announcerLocked(a) == "-" {
			if ms.gapFrom[a].IsZero() {
				ms.gapFrom[a] = w.now
			}
			continue
		}
		if f := ms.gapFrom[a]; !f.IsZero() {
			g := w.now.Sub(f)
			ms.maxGap[a] = max(ms.maxGap[a], g)
			ms.phaseGap[a] = max(ms.phaseGap[a], g)
			ms.gapFrom[a] = time.Time{}
		}
	}
}

// checkRoles: never two active control roles.
func (ms *modeSim) checkRoles() {
	a, b := ms.role(ms.w.a()), ms.role(ms.w.b())
	if a == ha.RoleActive && b == ha.RoleActive {
		ms.dualRole = append(ms.dualRole, ms.w.Now().Format("15:04:05.0"))
	}
}

// gap is the longest time a had no announcer so far.
func (ms *modeSim) gap(a netip.Addr) time.Duration {
	ms.w.mu.Lock()
	defer ms.w.mu.Unlock()
	g := ms.maxGap[a]
	if f := ms.gapFrom[a]; !f.IsZero() && ms.w.now.Sub(f) > g {
		g = ms.w.now.Sub(f)
	}
	return g
}

// ---------------------------------------------------------------- the heartbeat relay

// hbRelay forwards one heartbeat path's datagrams between the nodes, and
// notes when each node last sent one (the barrier).
type hbRelay struct {
	ms   *modeSim
	conn *net.UDPConn
	a, b netip.AddrPort
	cut  atomic.Bool
}

func newHBRelay(t *testing.T, ms *modeSim, at, a, b netip.AddrPort) *hbRelay {
	t.Helper()
	conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(at))
	if err != nil {
		t.Fatal(err)
	}
	r := &hbRelay{ms: ms, conn: conn, a: a, b: b}
	go func() {
		buf := make([]byte, 65536)
		for {
			k, from, err := conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
			if r.cut.Load() {
				continue
			}
			w := ms.w
			var src *simNode
			to := r.a
			switch from {
			case r.a:
				src, to = w.n[0], r.b
			case r.b:
				src = w.n[1]
			default:
				continue
			}
			w.mu.Lock()
			src.c.hbAt = w.now
			w.mu.Unlock()
			_, _ = conn.WriteToUDPAddrPort(buf[:k], to)
		}
	}()
	t.Cleanup(func() { conn.Close() })
	return r
}

// ---------------------------------------------------------------- the host, for the control role

func (n *simNode) linkAddrs(iface string) ([]netip.Addr, error) {
	n.w.mu.Lock()
	defer n.w.mu.Unlock()
	var out []netip.Addr
	for _, p := range n.addrs[iface] {
		out = append(out, p.Addr())
	}
	return out, nil
}

// mainStatus is epdg-main's status URL.
func (n *simNode) mainStatus(context.Context, string) ([]byte, int, error) {
	n.w.mu.Lock()
	defer n.w.mu.Unlock()
	since, ok := n.c.units[unitMain]
	if !ok {
		return nil, 0, fmt.Errorf("connection refused")
	}
	return fmt.Appendf(nil, `{"uptime_seconds": %.1f}`, n.w.now.Sub(since).Seconds()), 200, nil
}

func (c *ctlState) runningLocked(u string) bool { _, ok := c.units[u]; return ok }

// boundLocked: u runs and has bound its sockets and attached its programs
// (a second after its start).
func (c *ctlState) boundLocked(u string) bool {
	since, ok := c.units[u]
	return ok && !c.n.w.now.Before(since.Add(time.Second))
}

// listenersLocked are the control units' bound sockets.
func (c *ctlState) listenersLocked() []Listener {
	var out []Listener
	for _, u := range c.n.w.ms.as.Units {
		if c.boundLocked(u.Name) {
			out = append(out, u.Listeners()...)
		}
	}
	return out
}

// stopUnitLocked stops a control unit: epdg-main's SIGTERM deletes its
// phones' tunnels (they attach again at once).
func (c *ctlState) stopUnitLocked(u string) {
	delete(c.failed, u)
	if _, ok := c.units[u]; !ok {
		return
	}
	delete(c.units, u)
	if u != unitMain {
		return
	}
	for _, ue := range c.n.w.ues {
		if ue.on == c.n && ue.via == "main" {
			ue.on, ue.retryAt = nil, c.n.w.now.Add(500*time.Millisecond)
		}
	}
}

// ownLSAJSON is the node's own router-LSA now, as vtysh prints it.
func (n *simNode) ownLSAJSON() string {
	n.snapLocked()
	s := n.snaps[len(n.snaps)-1]
	r := ha.RouterLSA{Router: n.node.Transit}
	for _, a := range simSortedAddrs(boolSet(s.stubs)) {
		r.Links = append(r.Links, ha.RouterLink{Type: ha.LinkStub, ID: a, Bits: 32, Cost: s.stubs[a]})
	}
	return routerJSON([]ha.RouterLSA{r})
}

// routerJSON prints router-LSAs as `show ip ospf database router json` does.
func routerJSON(rs []ha.RouterLSA) string {
	type link struct {
		LinkType string `json:"linkType"`
		Network  string `json:"networkAddress,omitempty"`
		Mask     string `json:"networkMask,omitempty"`
		Neighbor string `json:"neighborRouterId,omitempty"`
		Metric   int    `json:"tos0Metric"`
	}
	type lsa struct {
		Age   int             `json:"lsaAge"`
		ID    string          `json:"linkStateId"`
		Adv   string          `json:"advertisingRouter"`
		Links map[string]link `json:"routerLinks"`
	}
	var out []lsa
	for _, r := range rs {
		l := lsa{Age: r.Age, ID: r.Router.String(), Adv: r.Router.String(), Links: map[string]link{}}
		for i, rl := range r.Links {
			k := "link" + strconv.Itoa(i)
			switch rl.Type {
			case ha.LinkStub:
				l.Links[k] = link{LinkType: "Stub Network", Network: rl.ID.String(), Mask: "255.255.255.255", Metric: rl.Cost}
			case ha.LinkP2P:
				l.Links[k] = link{LinkType: "another Router (point-to-point)", Neighbor: rl.ID.String(), Metric: rl.Cost}
			}
		}
		out = append(out, l)
	}
	b, _ := json.Marshal(map[string]any{"routerLinkStates": map[string]any{"areas": map[string]any{"0.0.0.0": out}}})
	return string(b)
}

// ctlRunner runs the Net's commands on the simulated host.
type ctlRunner struct{ n *simNode }

func (r ctlRunner) Run(_ context.Context, name string, args ...string) (string, error) {
	n := r.n
	w := n.w
	c := n.c
	w.mu.Lock()
	defer w.mu.Unlock()
	line := strings.TrimSpace(name + " " + strings.Join(args, " "))
	arg := func(i int) string {
		if i < len(args) {
			return args[i]
		}
		return ""
	}
	switch {
	case name == vtysh && arg(1) == "show ip ospf database router json":
		c.readAt = w.now
		db, err := w.lsdbLocked(n)
		if err != nil {
			return "", err
		}
		return routerJSON(db.Routers), nil
	case name == vtysh && arg(1) == "show ip ospf database network json":
		return `{"networkLinkStates":{"areas":{"0.0.0.0":[]}}}`, nil
	case name == vtysh && arg(1) == "show ip ospf database router self-originate json":
		return n.ownLSAJSON(), nil
	case name == vtysh && arg(1) == "show ip ospf interface json":
		return "", fmt.Errorf("not simulated")
	case name == vtysh && arg(1) == "show running-config":
		return frrConfText, nil
	case name == vtysh && arg(1) == "configure terminal":
		var iface string
		for i := 2; i+1 < len(args); i += 2 {
			v := args[i+1]
			switch {
			case strings.HasPrefix(v, "interface "):
				iface = strings.TrimPrefix(v, "interface ")
			case strings.HasPrefix(v, "ip ospf cost "):
				k, _ := strconv.Atoi(strings.TrimPrefix(v, "ip ospf cost "))
				n.costs[iface] = k
			}
		}
		n.snapLocked()
		return "", nil
	case name == "systemctl" && arg(0) == "is-active":
		var out []string
		all := true
		for _, u := range args[1:] {
			switch {
			case c.runningLocked(u) || (u == hanode.ActiveTarget && fileExists(c.paths.Marker)):
				out = append(out, "active")
			case c.failed[u]:
				out, all = append(out, "failed"), false
			default:
				out, all = append(out, "inactive"), false
			}
		}
		s := strings.Join(out, "\n") + "\n"
		if !all {
			return s, fmt.Errorf("exit status 3")
		}
		return s, nil
	case name == "systemctl" && arg(0) == "show":
		var b strings.Builder
		for _, u := range args[3:] {
			fmt.Fprintf(&b, "Id=%s\nLoadState=loaded\n\n", u)
		}
		return b.String(), nil
	case name == "systemctl" && arg(0) == "start":
		u := arg(1)
		if u == hanode.ActiveTarget {
			return "", nil
		}
		if u != unitAAA && u != unitMain {
			n.badf("the control role ran %q", line)
			return "", nil
		}
		if !fileExists(c.paths.Marker) { // ConditionPathExists
			return "", nil
		}
		if !c.runningLocked(u) {
			delete(c.failed, u)
			c.units[u] = w.now
		}
		return "", nil
	case name == "systemctl" && arg(0) == "stop":
		if u := arg(1); u != hanode.ActiveTarget {
			c.stopUnitLocked(u)
		}
		return "", nil
	case name == "nft" && arg(0) == "-f":
		b, err := os.ReadFile(arg(1))
		if err != nil {
			return "", err
		}
		s := string(b)
		c.guardOn = strings.Contains(s, "chain egress")
		c.guardSet = parseGuardSet(s)
		return "", nil
	case name == "nft" && arg(0) == "list" && arg(3) == GuardTable:
		if !c.guardOn {
			return "", fmt.Errorf("Error: No such file or directory")
		}
		var set []string
		for _, a := range simSortedAddrs(c.guardSet) {
			set = append(set, a.String())
		}
		return GuardScript(true, set), nil
	case name == "ip" && arg(0) == "-4" && arg(1) == "addr" && arg(2) == "add":
		p := netip.MustParsePrefix(arg(3))
		dev := arg(5)
		if k := n.costs[dev]; k <= 0 || k >= ha.CostStandby {
			n.badf("%s with the link's cost %d", line, k)
		}
		if !hasPrefix(n.addrs[dev], p.Addr()) {
			n.addrs[dev] = append(n.addrs[dev], p)
		}
		n.snapLocked()
		return "", nil
	case name == "ip" && arg(0) == "-4" && arg(1) == "addr" && arg(2) == "del":
		p := netip.MustParsePrefix(arg(3))
		if !c.guardOn || !c.guardSet[p.Addr()] {
			n.badf("%s while the guard lets it out (guard first)", line)
		}
		n.addrs[arg(5)] = slices.DeleteFunc(n.addrs[arg(5)], func(q netip.Prefix) bool { return q.Addr() == p.Addr() })
		n.snapLocked()
		return "", nil
	case name == "networkctl":
		return "", nil
	case name == "ip" && arg(0) == "route" && arg(1) == "replace":
		n.routes[arg(2)] = strings.Join(args[2:], " ") + "\n"
		return "", nil
	case name == "ip" && arg(0) == "route" && arg(1) == "del":
		delete(n.routes, arg(2))
		return "", nil
	case name == "ip" && arg(0) == "-4" && arg(1) == "route" && arg(2) == "show" && arg(3) == "proto":
		return "", nil
	case name == "ip" && arg(0) == "-4" && arg(1) == "route" && arg(2) == "show":
		return n.routes[arg(3)], nil
	case name == "ip" && arg(0) == "link" && arg(1) == "show":
		return "", fmt.Errorf("Device %q does not exist", arg(2))
	case name == "ip" && arg(0) == "xfrm" && len(args) == 2:
		return "", nil
	case name == "bpftool":
		return n.bpfLocked(), nil
	}
	n.badf("the control role ran the unexpected %q", line)
	return "", fmt.Errorf("unexpected command %q", line)
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

// ---------------------------------------------------------------- the procedures

// wait steps until cond holds.
func (ms *modeSim) wait(what string, max time.Duration, cond func() bool) {
	ms.w.t.Helper()
	ms.w.until(what, max, cond)
}

func (ms *modeSim) buckets(n *simNode) BucketsStatus {
	if n.m == nil {
		return BucketsStatus{}
	}
	return n.m.Status()
}

// holds: n's bucket manager holds bucket i (its address on its link).
func (ms *modeSim) holds(n *simNode, i int) bool { return slices.Contains(n.held(), i) }

// EasyManager's Switch Mode job (internal/fleet/epdgmode.go), one function
// per step in its order, with the checks it must make after each. s is the
// control role's standby, x its active node, when the job starts.

// switchForward is the job to dual-active.
func (ms *modeSim) switchForward(s, x *simNode) {
	ms.forward1(s, x)
	ms.forward2(s, x)
	ms.forward3(s)
	ms.forward4(s, x)
	ms.forward5(s)
	ms.forward6()
	ms.finalDual()
}

// forward1 "Render dual-active on the control standby": the kit's
// POST /ha/mode dual-active, restart_controller true.
func (ms *modeSim) forward1(s, x *simNode) {
	t := ms.w.t
	t.Helper()
	if err := ms.kitMode(s, ModeDualActive); err != nil {
		t.Fatal(err)
	}
	ms.wait("step 1: the standby serves in dual-active, eligible, same identity", 60*time.Second, func() bool {
		st, bs := ms.status(s), ms.buckets(s)
		return st.Role == ha.RoleStandby && st.Eligible && st.Peer.IdentityOK && st.Peer.Mode == "" &&
			ms.status(x).Peer.Mode == ModeDualActive && bs.Serving[string(s.node.ID)].Ready && bs.PeerMode == ModeActiveStandby && bs.Bucket0Follows
	})
	if ms.holds(s, 0) {
		t.Fatal("step 1: the control standby holds bucket 0")
	}
	ms.mark("forward 1 render s")
}

// forward2 "Make Active: the control role moves to the new serving node":
// the switchover on x.
func (ms *modeSim) forward2(s, x *simNode) {
	t := ms.w.t
	t.Helper()
	if r := ms.makeActiveReady(x); !r.Accepted {
		t.Fatalf("step 2: Make Active %s->%s refused: %s", x.node.ID, s.node.ID, r.Reason)
	}
	ms.wait("step 2: the control role and bucket 0 on the new active", 60*time.Second, func() bool {
		return ms.role(s) == ha.RoleActive && ms.role(x) == ha.RoleStandby && ms.announcer(ms.epdg) == string(s.node.ID) &&
			ms.announcer(ms.aaa) == string(s.node.ID) && ms.connected()
	})
	ms.mark("forward 2 make active")
}

// forward3 "Wait for the buckets to be held": s takes the ones without a
// holder (its own preferred ones after 3 s, the others once the silent peer
// channel has been silent for the dead interval).
func (ms *modeSim) forward3(s *simNode) {
	ms.wait("step 3: every bucket held by s", 3*time.Minute, func() bool {
		return len(s.held()) == len(ms.w.cfg.Buckets.Addresses)
	})
	ms.mark("forward 3 all held")
}

// forward4 "Render dual-active on the old control node" (a standby now).
func (ms *modeSim) forward4(s, x *simNode) {
	t := ms.w.t
	t.Helper()
	if err := ms.kitMode(x, ModeDualActive); err != nil {
		t.Fatal(err)
	}
	ms.wait("step 4: both dual-active, the rule off", 90*time.Second, func() bool {
		bs, bx := ms.buckets(s), ms.buckets(x)
		return bs.PeerMode == ModeDualActive && !bs.Bucket0Follows && bx.PeerMode == ModeDualActive &&
			bx.Serving[string(x.node.ID)].Taking && ms.status(x).Eligible && ms.status(x).Peer.IdentityOK
	})
	ms.mark("forward 4 render x")
}

// forward5 "Hand back each bucket to its preferred node".
func (ms *modeSim) forward5(s *simNode) {
	w := ms.w
	w.t.Helper()
	if r := w.cmd(s, Command{Kind: "handback"}, 120*time.Second); !r.Accepted {
		w.t.Fatalf("step 5: hand-back refused: %s", r.Reason)
	}
	ms.wait("step 5: the preferred layout", 5*time.Minute, func() bool { return w.layout() == ms.preferredLayout() })
	ms.mark("forward 5 hand back")
}

// forward6 "Core plan: DNS answers every bucket address": the phones that
// have a bucket of their own attach there with their next tunnel.
func (ms *modeSim) forward6() {
	ms.w.swuOff = false
	ms.rehome()
	ms.wait("step 6: every phone attached", 60*time.Second, ms.connected)
	ms.mark("forward 6 core plan")
}

// finalDual "Final checks on both nodes".
func (ms *modeSim) finalDual() {
	w := ms.w
	ms.wait("final: both serve, every bucket held, both eligible", 2*time.Minute, func() bool {
		for _, n := range w.n {
			if !ms.buckets(n).Serving[string(n.node.ID)].Ready || ms.status(n).Peer.Mode != ModeDualActive {
				return false
			}
		}
		return !strings.Contains(w.layout(), "-") && ms.connected()
	})
	ms.mark("forward final")
}

// switchBack is the job back to active-standby, x the control role's
// active node and s its standby.
func (ms *modeSim) switchBack(x, s *simNode) {
	ms.back1()
	ms.back2(x, s)
	ms.back3(x, s)
	ms.back4(x, s)
	ms.back5(x, s)
}

// back1 "Core plan: DNS answers the ePDG address only", "Wait for DNS
// caches".
func (ms *modeSim) back1() {
	ms.w.swuOff = true
	ms.w.run(30 * time.Second)
	ms.mark("back 1 core plan")
}

// back2 "Drain the node that is not the control node" (asked of x).
func (ms *modeSim) back2(x, s *simNode) {
	w := ms.w
	t := w.t
	t.Helper()
	if r := w.cmd(x, Command{Kind: "drain", Node: string(s.node.ID)}, 10*time.Minute); !r.Accepted {
		t.Fatalf("step 2: drain %s refused: %s", s.node.ID, r.Reason)
	}
	ms.wait("step 2: the standby holds nothing, x every bucket", 3*time.Minute, func() bool {
		return len(s.held()) == 0 && len(x.held()) == len(w.cfg.Buckets.Addresses)
	})
	ms.mark("back 2 drain s")
}

// back3 "Render active-standby on the drained node": the kit runs
// buckets retire, then renders and restarts the controller.
func (ms *modeSim) back3(x, s *simNode) {
	t := ms.w.t
	t.Helper()
	ms.retire(s, false)
	ms.wait("step 3: the standby eligible in active-standby, the active follows the rule", 90*time.Second, func() bool {
		st, bx := ms.status(s), ms.buckets(x)
		return st.Role == ha.RoleStandby && st.Eligible && st.Peer.IdentityOK && st.Peer.Mode == ModeDualActive &&
			bx.PeerMode == ModeActiveStandby && bx.Bucket0Follows
	})
	ms.mark("back 3 render s")
}

// back4 "Make Active: the control role moves to the drained node".
func (ms *modeSim) back4(x, s *simNode) {
	t := ms.w.t
	t.Helper()
	if r := ms.makeActiveReady(x); !r.Accepted {
		t.Fatalf("Make Active %s->%s refused: %s", x.node.ID, s.node.ID, r.Reason)
	}
	ms.wait("the service on the active-standby node", 60*time.Second, func() bool {
		return ms.role(s) == ha.RoleActive && ms.role(x) == ha.RoleStandby && ms.announcer(ms.epdg) == string(s.node.ID) &&
			ms.announcer(ms.aaa) == string(s.node.ID)
	})
	if ms.holds(x, 0) {
		t.Fatalf("%s still holds bucket 0", x.node.ID)
	}
	ms.mark("back 4 make active")
}

// back5 "Render active-standby on the old control node", forced (it still
// holds the other buckets); then "Final checks on both nodes".
func (ms *modeSim) back5(x, s *simNode) {
	t := ms.w.t
	t.Helper()
	ms.retire(x, true)
	ms.wait("step 5: both active-standby, every phone on the active", 90*time.Second, func() bool {
		return ms.status(x).Eligible && ms.status(x).Peer.IdentityOK && ms.status(s).Peer.Mode == "" && ms.phonesOn(s) == len(ms.w.ues)
	})
	ms.mark("back 5 render x")
}

// killHost powers n off: its controller and units die with it.
func (ms *modeSim) killHost(n *simNode) {
	ms.stopControl(n)
	ms.w.mu.Lock()
	clear(n.c.units)
	ms.w.mu.Unlock()
	n.kill()
}

// retire is `easycore-ha buckets retire` then the kit's active-standby
// render with the controller restarted.
func (ms *modeSim) retire(n *simNode, force bool) {
	w := ms.w
	w.t.Helper()
	r := w.cmd(n, Command{Kind: "retire", Force: force}, 60*time.Second)
	if !r.Accepted {
		w.t.Fatalf("retire on %s refused: %s", n.node.ID, r.Reason)
	}
	if err := ms.kitMode(n, ""); err != nil {
		w.t.Fatal(err)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if n.guardSet || n.unit || fileExists(n.paths.Serving) || n.routes["203.0.113.0/24"] != "" && !strings.Contains(n.routes["203.0.113.0/24"], "src") {
		n.badf("after retire: guard %v, serving %v, marker %v, route %q", n.guardSet, n.unit, fileExists(n.paths.Serving), n.routes["203.0.113.0/24"])
	}
}

// rehome: the phones with a bucket of their own attach again (the ePDG
// sends their next tunnel there).
func (ms *modeSim) rehome() {
	ms.w.mu.Lock()
	defer ms.w.mu.Unlock()
	for _, u := range ms.w.ues {
		if u.on != nil && u.addr != u.home {
			u.on, u.retryAt = nil, ms.w.now
		}
	}
}

// preferredLayout is the sim configuration's preferred nodes.
func (ms *modeSim) preferredLayout() string { return "a b a b" }

// ---------------------------------------------------------------- the tests

// report logs the gaps the procedure made.
func (ms *modeSim) report(t *testing.T) {
	t.Helper()
	t.Logf("sim time %s, %d steps; longest gap: service address %s, AAA %s; dual announces %d", ms.w.Now().Sub(ms.start), ms.steps,
		ms.gap(ms.epdg), ms.gap(ms.aaa), len(ms.w.dual))
}

// mark logs a procedure step with the time and the gaps of the step.
func (ms *modeSim) mark(what string) {
	w := ms.w
	w.mu.Lock()
	ge, ga := ms.phaseGap[ms.epdg], ms.phaseGap[ms.aaa]
	clear(ms.phaseGap)
	w.mu.Unlock()
	w.t.Logf("%6s %-22s service address on %s (gap %s), AAA on %s (gap %s), layout %s, phones %d/%d", w.Now().Sub(ms.start).Round(100*time.Millisecond), what,
		ms.announcer(ms.epdg), ge, ms.announcer(ms.aaa), ga, w.layout(), ms.attached(), len(w.ues))
}

// attached counts the phones with a tunnel.
func (ms *modeSim) attached() int {
	ms.w.mu.Lock()
	defer ms.w.mu.Unlock()
	k := 0
	for _, u := range ms.w.ues {
		if u.on != nil {
			k++
		}
	}
	return k
}

// The whole round trip, as the lab pair is: b active in active-standby,
// to dual-active (a takes the control role and bucket 0 at step 2), then
// back (b takes them again at step 4), the phones attached throughout, in
// EasyManager's step order.
func TestModeSwitchRoundTrip(t *testing.T) {
	w := newModeSim(t, 1)
	ms := w.ms
	w.addUEs(2)
	ms.bootAS()
	a, b := w.a(), w.b()
	ms.switchForward(a, b)
	if g := ms.gap(ms.epdg); g > ms.bound {
		t.Fatalf("forward: the service address had no announcer for %s", g)
	}
	for _, e := range a.events(EventAdopt) {
		if e.Address == ms.epdg.String() && e.Reason != reasonControl {
			t.Errorf("a adopted bucket 0 with reason %q, want control", e.Reason)
		}
	}
	ms.switchBack(a, b)
	ms.report(t)
	if len(w.dual) > 0 {
		t.Fatalf("dual announces: %v", w.dual)
	}
}

// The job's rollbacks run the undo of each step done, last first: a render
// to dual-active is undone by a forced render to active-standby (the kit:
// buckets retire -force, then the render), Make Active by Make Active back.

// A rollback after step 1 (Make Active refused, as in the lab): the control
// standby retires and renders active-standby again; the active node never
// notices.
func TestModeSwitchRollbackAfterStep1(t *testing.T) {
	w := newModeSim(t, 2)
	ms := w.ms
	w.addUEs(1)
	ms.bootAS()
	a, b := w.a(), w.b()
	ms.forward1(a, b)
	w.run(60 * time.Second) // a adopts the buckets the silent peer channel leaves it
	if len(a.held()) == 0 || ms.holds(a, 0) {
		t.Fatalf("a holds %v (want buckets but not bucket 0)", a.held())
	}
	ms.retire(a, true)
	ms.wait("a eligible in active-standby", 60*time.Second, func() bool {
		return ms.status(a).Eligible && ms.status(a).Peer.IdentityOK && ms.role(b) == ha.RoleActive
	})
	if ms.phonesOn(b) != len(w.ues) || ms.announcer(ms.epdg) != "b" {
		t.Fatalf("the phones moved: %d of %d on b, the service address on %s", ms.phonesOn(b), len(w.ues), ms.announcer(ms.epdg))
	}
	ms.report(t)
}

// A rollback after step 2 or 3 (the buckets not all held in time, the old
// control node's render failing): Make Active back to the active-standby
// node (bucket 0 goes with the control role, before the release is
// signalled), then the dual-active node retires, forced.
func TestModeSwitchRollbackAfterStep3(t *testing.T) {
	w := newModeSim(t, 3)
	ms := w.ms
	w.addUEs(1)
	ms.bootAS()
	a, b := w.a(), w.b()
	ms.forward1(a, b)
	ms.forward2(a, b)
	ms.forward3(a)
	ms.back4(a, b)
	ms.retire(a, true)
	ms.wait("both active-standby, the phones on b", 90*time.Second, func() bool {
		return ms.status(a).Eligible && ms.status(a).Peer.IdentityOK && ms.phonesOn(b) == len(w.ues)
	})
	ms.report(t)
}

// A rollback after the last steps (hand-back, core plan or final checks
// failing): the core plan restored, the old control node's render undone
// (forced retire: the phones on its buckets attach again to bucket 0), Make
// Active back, the first node's render undone.
func TestModeSwitchRollbackAfterStep6(t *testing.T) {
	w := newModeSim(t, 7)
	ms := w.ms
	w.addUEs(2)
	ms.bootAS()
	a, b := w.a(), w.b()
	ms.switchForward(a, b)
	w.swuOff = true // the core plan's undo
	ms.retire(b, true)
	ms.wait("b eligible in active-standby, every phone on a", 2*time.Minute, func() bool {
		return ms.status(b).Eligible && ms.status(b).Peer.IdentityOK && ms.buckets(a).Bucket0Follows && ms.phonesOn(a) == len(w.ues)
	})
	ms.mark("undo 4 render x")
	ms.back4(a, b)
	ms.retire(a, true)
	ms.wait("both active-standby, the phones on b", 2*time.Minute, func() bool {
		return ms.status(a).Eligible && ms.status(a).Peer.IdentityOK && ms.status(b).Peer.Mode == "" && ms.phonesOn(b) == len(w.ues)
	})
	ms.mark("undo 1 render s")
	ms.report(t)
}

// A failover in the mixed window: the dual-active node holding the control
// role and bucket 0 dies, and the active-standby node takes both over once
// the area drops the dead node's stubs.
func TestModeSwitchFailoverInMixedPair(t *testing.T) {
	w := newModeSim(t, 4)
	ms := w.ms
	ms.bound = 75 * time.Second // the dead interval and the controller's confirm time
	w.addUEs(1)
	ms.bootAS()
	a, b := w.a(), w.b()
	ms.forward1(a, b)
	ms.forward2(a, b)
	ms.killHost(a)
	ms.wait("b takes the service over", 120*time.Second, func() bool {
		return ms.role(b) == ha.RoleActive && ms.announcer(ms.epdg) == "b" && ms.announcer(ms.aaa) == "b" && ms.phonesOn(b) == len(w.ues)
	})
	ms.report(t)
}

// A dual-active node that computes the identity over the floating set alone
// (v0.6.0-aa.1, as the lab ran) never pairs with an active-standby node:
// Make Active is refused, nothing moves, and the rollback works.
func TestModeSwitchOldIdentityRefused(t *testing.T) {
	w := newModeSim(t, 5)
	ms := w.ms
	w.addUEs(1)
	ms.bootAS()
	a, b := w.a(), w.b()
	ms.legacyNext[a.node.ID] = true
	if err := ms.kitMode(a, ModeDualActive); err != nil {
		t.Fatal(err)
	}
	ms.wait("a serves, its identity differs", 60*time.Second, func() bool {
		st := ms.status(a)
		return ms.buckets(a).Serving["a"].Ready && st.Peer.Node != "" && !st.Peer.IdentityOK && !st.Eligible &&
			!ms.status(b).Peer.IdentityOK
	})
	r := ms.makeActive(b)
	if r.Accepted || !strings.Contains(r.Reason, "same identity false") {
		t.Fatalf("Make Active b->a: %+v", r)
	}
	w.run(30 * time.Second)
	if ms.role(b) != ha.RoleActive || ms.announcer(ms.epdg) != "b" || ms.announcer(ms.aaa) != "b" || ms.holds(a, 0) {
		t.Fatalf("something moved: b %s, service address on %s, AAA on %s", ms.role(b), ms.announcer(ms.epdg), ms.announcer(ms.aaa))
	}
	ms.legacyNext[a.node.ID] = false
	ms.retire(a, true)
	ms.wait("a eligible again", 60*time.Second, func() bool { return ms.status(a).Eligible && ms.status(a).Peer.IdentityOK })
	ms.report(t)
}

// What the kit refuses: active-standby on the dual-active node that holds
// the control role, and before buckets retire; retire itself on that node.
func TestModeSwitchRefusals(t *testing.T) {
	w := newModeSim(t, 6)
	ms := w.ms
	ms.bootAS()
	a, b := w.a(), w.b()
	ms.forward1(a, b)
	if err := ms.kitMode(a, ""); err == nil || !strings.Contains(err.Error(), "retire") {
		t.Fatalf("active-standby before retire: %v", err)
	}
	ms.forward2(a, b)
	if r := w.cmd(a, Command{Kind: "retire"}, 10*time.Second); r.Accepted || !strings.Contains(r.Reason, "control role") {
		t.Fatalf("retire on the control role's active node: %+v", r)
	}
	if err := ms.kitMode(a, ""); err == nil || !strings.Contains(err.Error(), "Make Active") {
		t.Fatalf("active-standby on the control role's active node: %v", err)
	}
}
