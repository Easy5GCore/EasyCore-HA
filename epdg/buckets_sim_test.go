package epdg

// The simulated pair: two bucket managers on two fake hosts, a fake OSPF
// domain (one upstream router, LSA propagation delay, the dead interval), a
// fake ePDG per node (per-address SAs, accept, release, as the daemon's API
// says) with phones that reconnect, and a peer channel that can lose or
// block datagrams (real sealing, MAC and replay guard). Every 100 ms of
// simulated time it checks that no bucket is announced by both nodes.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/ha"
	"github.com/Easy5GCore/EasyCore-HA/hanode"
)

var simUpstream = netip.MustParseAddr("10.10.1.254")

const simStep = 100 * time.Millisecond

type simWorld struct {
	t   *testing.T
	cfg Config
	key []byte
	rng *rand.Rand

	// mu guards the hosts, the daemons and the phones (the manager's
	// release goroutines reach the daemon while a tick runs).
	mu  sync.Mutex
	now time.Time
	n   [2]*simNode

	prop      time.Duration // LSA propagation to the other node
	dead      time.Duration // OSPF dead interval at the upstream router
	chanDelay time.Duration
	loss      float64
	blocked   bool
	inflight  []simDG

	ues []*simUE
	// allowDual: the scenario makes a dual announce on purpose; dual
	// records each step one was seen anyway, ecmp one at equal cost.
	allowDual bool
	dual      []string
	ecmp      []string
	cancel    []context.CancelFunc

	// ms is the mixed-pair sim's part (mode_sim_test.go): real controllers
	// for the control role; nil in the bucket-only sims.
	ms *modeSim
	// stepCh is closed at each step (a simulated sleep waits on it).
	stepCh chan struct{}
	// swuOff: the core gives the phones no SWu bucket list: a phone that
	// attaches again goes to bucket 0, the service address.
	swuOff bool
}

type simDG struct {
	to   *simNode
	at   time.Time
	pkt  []byte
	from netip.AddrPort
}

// simOutage is a time the router is down; graceful: FRR stopped and
// flushed its LSA (the upstream router drops it at once).
type simOutage struct {
	from, to time.Time
	graceful bool
}

type lsaSnap struct {
	at       time.Time
	attached bool
	stubs    map[netip.Addr]int
}

type simNode struct {
	w      *simWorld
	node   hanode.Node
	root   string
	paths  BucketPaths
	cfg    Config
	m      *Manager
	recv   *UDPPeer
	bootN  int
	seq    uint64
	offset time.Duration
	next   time.Time

	running  bool // the controller ticks
	routerUp bool
	outages  []simOutage
	attached bool
	stopping bool // systemctl is-system-running says stopping

	unit     bool
	unitAt   time.Time
	unitFail bool // the ePDG stops answering its status
	// statusSlow: only the status does not answer (sockets bound, phones served): a daemon waiting on a slow AAA
	statusSlow bool
	starts     int
	stops      int

	addrs    map[string][]netip.Prefix
	costs    map[string]int
	notHeld  map[netip.Addr]bool
	guardSet bool
	routes   map[string]string
	snaps    []lsaSnap
	d        *simDaemon
	bad      []string
	cmds     []string

	// c is the control role run by a real controller (mode sim only);
	// mopts are more manager options.
	c     *ctlState
	mopts []BucketOption
}

// simUE is a phone with one IKE SA on its bucket address (home: the one
// the core gives it; addr: the one it uses now).
type simUE struct {
	imsi string
	addr netip.Addr
	home netip.Addr
	// via: the node's serving ePDG ("serve") or its active-standby
	// epdg-main ("main").
	via     string
	call    bool
	on      *simNode
	retryAt time.Time
	stale   time.Time
}

// simDaemon is the ePDG's per-address API on one node.
type simDaemon struct {
	n           *simNode
	accepting   map[netip.Addr]bool
	initDropped map[netip.Addr]int64
	releases    int
	fail        bool
}

func simConfig(t *testing.T, edit func(string) string) Config {
	t.Helper()
	y := strings.Replace(aaYAML, "hold_down: 10m", "hold_down: 2m", 1)
	if edit != nil {
		y = edit(y)
	}
	c, err := ParseConfig([]byte(y), "sim")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func simNodePair() (hanode.Node, hanode.Node) {
	a := netip.MustParseAddr
	na := hanode.Node{ID: hanode.A, Hostname: "a", Management: a("192.0.2.11"), Transit: a("10.10.1.1"), Loopback: a("203.0.113.30"), Link: a("10.10.9.1"), UpstreamRID: simUpstream,
		Peer: hanode.Peer{ID: hanode.B, Hostname: "b", Management: a("192.0.2.12"), Transit: a("10.10.1.2"), Loopback: a("203.0.113.31"), Link: a("10.10.9.2")}}
	nb := hanode.Node{ID: hanode.B, Hostname: "b", Management: a("192.0.2.12"), Transit: a("10.10.1.2"), Loopback: a("203.0.113.31"), Link: a("10.10.9.2"), UpstreamRID: simUpstream,
		Peer: hanode.Peer{ID: hanode.A, Hostname: "a", Management: a("192.0.2.11"), Transit: a("10.10.1.1"), Loopback: a("203.0.113.30"), Link: a("10.10.9.1")}}
	return na, nb
}

// newSim builds the pair; neither node runs yet (boot starts one).
func newSim(t *testing.T, seed int64) *simWorld {
	t.Helper()
	w := &simWorld{t: t, cfg: simConfig(t, nil), key: BucketKey([]byte("sim pair key")), rng: rand.New(rand.NewSource(seed)),
		now: time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC), prop: 300 * time.Millisecond, dead: 40 * time.Second, chanDelay: 20 * time.Millisecond,
		stepCh: make(chan struct{})}
	na, nb := simNodePair()
	for i, nd := range []hanode.Node{na, nb} {
		root := t.TempDir()
		n := &simNode{w: w, node: nd, root: root, cfg: w.cfg, offset: time.Duration(w.rng.Intn(10)) * 100 * time.Millisecond,
			outages: []simOutage{{from: time.Time{}}}}
		n.paths = BucketPaths{Serving: filepath.Join(root, "run/epdg/ha/serving"), DropinDir: filepath.Join(root, "run/systemd/network"),
			GuardFile: filepath.Join(root, "run/epdg/ha/buckets-guard.nft"), FRRConf: filepath.Join(root, "etc/frr/frr.conf"),
			ProcNet: filepath.Join(root, "proc/net"), State: filepath.Join(root, "var/lib/epdg/ha/buckets.json"), Socket: filepath.Join(root, "run/epdg/ha/buckets.sock")}
		for _, d := range []string{"etc/frr", "proc/net", "var/lib/epdg/ha"} {
			if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(n.paths.FRRConf, []byte(frrConfText), 0o640); err != nil {
			t.Fatal(err)
		}
		n.d = &simDaemon{n: n, accepting: map[netip.Addr]bool{}, initDropped: map[netip.Addr]int64{}}
		w.n[i] = n
	}
	t.Cleanup(func() {
		for _, c := range w.cancel {
			c()
		}
		for _, n := range w.n {
			for _, b := range n.bad {
				t.Errorf("node %s: %s", n.node.ID, b)
			}
		}
		if !w.allowDual {
			for _, d := range w.dual {
				t.Errorf("dual announce: %s", d)
			}
		}
		for _, d := range w.ecmp {
			t.Errorf("equal-cost dual announce: %s", d)
		}
	})
	return w
}

func (w *simWorld) a() *simNode { return w.n[0] }
func (w *simWorld) b() *simNode { return w.n[1] }

func (w *simWorld) peerOf(n *simNode) *simNode {
	if n == w.n[0] {
		return w.n[1]
	}
	return w.n[0]
}

// ---------------------------------------------------------------- nodes

// boot powers the host on: /run is empty, nothing is up but FRR, and a new
// controller starts.
func (n *simNode) boot() {
	w := n.w
	w.mu.Lock()
	_ = os.RemoveAll(filepath.Join(n.root, "run"))
	_ = os.MkdirAll(filepath.Join(n.root, "run/epdg/ha"), 0o755)
	n.bootN++
	n.addrs = map[string][]netip.Prefix{"lo": {netip.MustParsePrefix("127.0.0.1/8")}, "ens19": {netip.PrefixFrom(n.node.Transit, 24)}}
	for i := range w.cfg.Buckets.Addresses {
		n.addrs[w.cfg.Buckets.LinkName(i)] = nil
	}
	n.addrs["svc0"] = nil
	n.costs, n.notHeld, n.guardSet, n.routes = map[string]int{}, map[netip.Addr]bool{}, false, map[string]string{}
	n.unit, n.unitFail, n.stopping = false, false, false
	n.d.accepting, n.d.fail = map[netip.Addr]bool{}, false
	n.routerUp, n.attached = true, true
	if o := &n.outages[len(n.outages)-1]; o.to.IsZero() {
		o.to = w.now
	}
	n.snapLocked()
	w.mu.Unlock()
	n.startController()
}

// startController starts easycore-ha (a new process on the same boot).
func (n *simNode) startController() {
	w := n.w
	opts := []BucketOption{WithBucketRunner(simRunner{n}), WithBucketPaths(n.paths), WithBucketLogger(simLogger(w.t, string(n.node.ID))),
		WithBucketClock(w.Now), WithBucketHTTPGet(n.httpGet), WithDaemon(n.d),
		WithLSDB(func(context.Context) (ha.LSDB, error) { return w.lsdb(n) }), WithBucketAllAddrs(n.allAddrs),
		WithPeer(simSender{n}), WithBoot(fmt.Sprintf("boot-%s-%d", n.node.ID, n.bootN)),
		WithConfigLoader(func() (Config, error) { return n.cfg, nil })}
	n.m = NewManager(n.node, n.cfg, append(opts, n.mopts...)...)
	peer := w.peerOf(n)
	n.recv = &UDPPeer{Key: w.key, Self: string(n.node.ID), Peer: string(peer.node.ID), Remote: netip.AddrPortFrom(peer.node.Link, 7847),
		Now: func() time.Time { return w.now }, Log: newDiscardLogger()}
	n.running = true
	n.next = w.now.Add(n.offset)
}

// stopController stops easycore-ha alone (the host keeps what it has).
func (n *simNode) stopController() { n.running = false }

// kill powers the host off at once: the router's adjacency stays at the
// upstream router for the dead interval; the phones on it find out by DPD.
func (n *simNode) kill() {
	w := n.w
	w.mu.Lock()
	defer w.mu.Unlock()
	n.running, n.routerUp, n.unit = false, false, false
	n.outages = append(n.outages, simOutage{from: w.now})
	for _, u := range w.ues {
		if u.on == n {
			u.on, u.retryAt = nil, w.now.Add(10*time.Second)
		}
	}
}

// shutdown is a host shutdown: the controller is stopped while systemd
// says stopping, then FRR stops (and flushes its LSA), then the power.
func (n *simNode) shutdown() {
	w := n.w
	w.mu.Lock()
	n.stopping = true
	w.mu.Unlock()
	n.m.shutdown()
	n.running = false
	w.deliver()
	w.mu.Lock()
	defer w.mu.Unlock()
	n.routerUp, n.unit = false, false
	n.outages = append(n.outages, simOutage{from: w.now, graceful: true})
	for _, u := range w.ues {
		if u.on == n {
			u.on, u.retryAt = nil, w.now.Add(time.Second)
		}
	}
}

func (n *simNode) aliveAt(t time.Time) bool {
	for _, o := range n.outages {
		if !t.Before(o.from) && (o.to.IsZero() || t.Before(o.to)) {
			return false
		}
	}
	return true
}

// adjacentAt: the upstream router lists the node (alive, or dead for less
// than the dead interval).
func (n *simNode) adjacentAt(t time.Time) bool {
	for _, o := range n.outages {
		if !t.Before(o.from) && (o.to.IsZero() || t.Before(o.to)) {
			return !o.from.IsZero() && !o.graceful && t.Before(o.from.Add(n.w.dead))
		}
	}
	return true
}

func (n *simNode) snapAt(t time.Time) *lsaSnap {
	var s *lsaSnap
	for i := range n.snaps {
		if !n.snaps[i].at.After(t) {
			s = &n.snaps[i]
		}
	}
	return s
}

// snapLocked records the node's router-LSA as FRR originates it now.
func (n *simNode) snapLocked() {
	s := lsaSnap{at: n.w.now, attached: n.attached, stubs: map[netip.Addr]int{}}
	for i, a := range n.w.cfg.Buckets.Addrs() {
		link := n.w.cfg.Buckets.LinkName(i)
		if hasPrefix(n.addrs[link], a) {
			c, ok := n.costs[link]
			if !ok {
				c = 10 // FRR's default: never what the manager wants
			}
			s.stubs[a] = c
		}
	}
	// The control role's floating addresses (mode sim).
	for _, p := range n.addrs["svc0"] {
		c, ok := n.costs["svc0"]
		if !ok {
			c = 10
		}
		s.stubs[p.Addr()] = c
	}
	n.snaps = append(n.snaps, s)
}

// announcesLocked: the routing domain uses the node's stub for a now.
func (n *simNode) announcesLocked(a netip.Addr) (int, bool) {
	t := n.w.now
	s := n.snapAt(t)
	if s == nil || !n.aliveAt(t) || !s.attached {
		return 0, false
	}
	c, ok := s.stubs[a]
	return c, ok
}

func (n *simNode) local(a netip.Addr) bool {
	for _, ps := range n.addrs {
		if hasPrefix(ps, a) {
			return true
		}
	}
	return false
}

func (n *simNode) allAddrs() (map[string][]netip.Prefix, error) {
	n.w.mu.Lock()
	defer n.w.mu.Unlock()
	out := map[string][]netip.Prefix{}
	for k, v := range n.addrs {
		out[k] = slices.Clone(v)
	}
	return out, nil
}

func (n *simNode) httpGet(context.Context, string) ([]byte, int, error) {
	n.w.mu.Lock()
	defer n.w.mu.Unlock()
	if !n.unit || n.unitFail {
		return nil, 0, errors.New("connection refused")
	}
	if n.statusSlow {
		return nil, 0, context.DeadlineExceeded
	}
	return fmt.Appendf(nil, `{"uptime_seconds": %.1f}`, n.w.now.Sub(n.unitAt).Seconds()), 200, nil
}

func (n *simNode) unitDownLocked() {
	n.unit = false
	n.d.accepting = map[netip.Addr]bool{}
	for _, u := range n.w.ues {
		if u.on == n && u.via != "main" {
			u.on, u.retryAt = nil, n.w.now.Add(500*time.Millisecond)
		}
	}
}

// failServing makes the node's ePDG stop answering (or answer again).
func (n *simNode) failServing(on bool) {
	n.w.mu.Lock()
	n.unitFail = on
	n.w.mu.Unlock()
}

func (n *simNode) slowStatus(on bool) {
	n.w.mu.Lock()
	n.statusSlow = on
	n.w.mu.Unlock()
}

// setAttached cuts (or restores) the node's link to the upstream router.
func (n *simNode) setAttached(on bool) {
	n.w.mu.Lock()
	n.attached = on
	n.snapLocked()
	n.w.mu.Unlock()
}

// writeProc: the serving unit's sockets, bound a second after it starts.
func (n *simNode) writeProc() {
	n.w.mu.Lock()
	up := n.unit && !n.unitFail && !n.w.now.Before(n.unitAt.Add(time.Second))
	n.w.mu.Unlock()
	hdr := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	files := map[string]string{"tcp": hdr, "udp": hdr}
	if up {
		for _, l := range n.w.cfg.Buckets.Serving.Listen {
			ln, _ := ParseListener(l)
			ip := ln.Addr.Addr().As4()
			st := "07"
			if ln.Proto == "tcp" {
				st = "0A"
			}
			files[ln.Proto] += fmt.Sprintf("   0: %02X%02X%02X%02X:%04X 00000000:0000 %s 00000000:00000000 00:00000000 00000000     0        0 1 1 0\n",
				ip[3], ip[2], ip[1], ip[0], ln.Addr.Port(), st)
		}
	}
	if n.c != nil {
		n.w.mu.Lock()
		ls := n.c.listenersLocked()
		n.w.mu.Unlock()
		for _, ln := range ls {
			ip := ln.Addr.Addr().As4()
			st := "07"
			if ln.Proto == "tcp" {
				st = "0A"
			}
			files[ln.Proto] += fmt.Sprintf("   0: %02X%02X%02X%02X:%04X 00000000:0000 %s 00000000:00000000 00:00000000 00000000     0        0 1 1 0\n",
				ip[3], ip[2], ip[1], ip[0], ln.Addr.Port(), st)
		}
	}
	for name, c := range files {
		// Atomic: the controller's readers read these at any time.
		p := filepath.Join(n.paths.ProcNet, name)
		if err := os.WriteFile(p+".new", []byte(c), 0o644); err != nil {
			n.w.t.Fatal(err)
		}
		if err := os.Rename(p+".new", p); err != nil {
			n.w.t.Fatal(err)
		}
	}
}

// held lists the buckets whose address is on the node.
func (n *simNode) held() []int {
	n.w.mu.Lock()
	defer n.w.mu.Unlock()
	var out []int
	for i, a := range n.w.cfg.Buckets.Addrs() {
		if hasPrefix(n.addrs[n.w.cfg.Buckets.LinkName(i)], a) {
			out = append(out, i)
		}
	}
	return out
}

func (n *simNode) badf(f string, a ...any) {
	n.bad = append(n.bad, fmt.Sprintf("%s: ", n.w.now.Format("15:04:05.0"))+fmt.Sprintf(f, a...))
}

// ---------------------------------------------------------------- the runner

type simRunner struct{ n *simNode }

func (r simRunner) Run(_ context.Context, name string, args ...string) (string, error) {
	n := r.n
	w := n.w
	w.mu.Lock()
	defer w.mu.Unlock()
	line := strings.TrimSpace(name + " " + strings.Join(args, " "))
	unit := w.cfg.Buckets.Serving.Unit
	arg := func(i int) string {
		if i < len(args) {
			return args[i]
		}
		return ""
	}
	switch {
	case name == "systemctl" && arg(0) == "is-active":
		if arg(1) == unit && n.unit {
			return "active\n", nil
		}
		return "inactive\n", errors.New("exit status 3")
	case name == "systemctl" && arg(0) == "is-system-running":
		if n.stopping {
			return "stopping\n", nil
		}
		return "running\n", nil
	case name == "systemctl" && (arg(0) == "start" || arg(0) == "stop" || arg(0) == "restart"):
		n.cmds = append(n.cmds, line)
		if arg(1) != unit {
			n.badf("the bucket manager ran %q", line)
			return "", nil
		}
		if arg(0) != "start" && n.unit {
			n.unitDownLocked()
			n.stops++
		}
		if arg(0) != "stop" && !n.unit {
			if _, err := os.Stat(n.paths.Serving); err == nil { // ConditionPathExists
				n.unit, n.unitAt = true, w.now
				n.starts++
			}
		}
		return "", nil
	case name == "ip" && arg(0) == "-4" && arg(1) == "addr" && (arg(2) == "add" || arg(2) == "del"):
		n.cmds = append(n.cmds, line)
		p := netip.MustParsePrefix(arg(3))
		dev := arg(5)
		if arg(2) == "add" {
			if c := n.costs[dev]; c <= 0 || c >= ha.CostStandby {
				n.badf("%s with the link's cost %d: the stub is announced with the wrong cost", line, c)
			}
			if !hasPrefix(n.addrs[dev], p.Addr()) {
				n.addrs[dev] = append(n.addrs[dev], p)
			}
		} else {
			if n.guardSet && !n.notHeld[p.Addr()] {
				n.badf("%s while the guard lets the address out (guard first)", line)
			}
			n.addrs[dev] = slices.DeleteFunc(n.addrs[dev], func(q netip.Prefix) bool { return q.Addr() == p.Addr() })
		}
		n.snapLocked()
		return "", nil
	case name == "networkctl":
		return "", nil
	case name == "nft" && arg(0) == "-f":
		b, err := os.ReadFile(arg(1))
		if err != nil {
			return "", err
		}
		n.notHeld, n.guardSet = parseGuardSet(string(b)), true
		return "", nil
	case name == "nft" && arg(0) == "delete" && arg(1) == "table":
		n.cmds = append(n.cmds, line)
		n.notHeld, n.guardSet = map[netip.Addr]bool{}, false
		return "", nil
	case name == "ip" && arg(0) == "route" && arg(1) == "del":
		n.cmds = append(n.cmds, line)
		if slices.Contains(args, "src") {
			n.badf("%s: the bucket manager removes a route with a source", line)
		}
		delete(n.routes, arg(2))
		return "", nil
	case name == "nft" && arg(0) == "list":
		if !n.guardSet {
			return "", errors.New("No such file or directory")
		}
		var not []string
		for _, a := range simSortedAddrs(n.notHeld) {
			not = append(not, a.String())
		}
		return BucketGuardScript(arg(3), not), nil
	case name == vtysh && arg(0) == "-c" && arg(1) == "configure terminal":
		n.cmds = append(n.cmds, line)
		var iface string
		for i := 2; i+1 < len(args); i += 2 {
			v := args[i+1]
			switch {
			case strings.HasPrefix(v, "interface "):
				iface = strings.TrimPrefix(v, "interface ")
			case strings.HasPrefix(v, "ip ospf cost "):
				c, _ := strconv.Atoi(strings.TrimPrefix(v, "ip ospf cost "))
				n.costs[iface] = c
			}
		}
		n.snapLocked()
		return "", nil
	case name == "ip" && arg(0) == "-4" && arg(1) == "route" && arg(2) == "show":
		return n.routes[arg(3)], nil
	case name == "ip" && arg(0) == "route" && arg(1) == "replace":
		n.cmds = append(n.cmds, line)
		if slices.Contains(args, "src") {
			n.badf("%s: a bucket route has no source", line)
		}
		n.routes[arg(2)] = strings.Join(args[2:], " ") + "\n"
		return "", nil
	case name == "bpftool":
		return n.bpfLocked(), nil
	}
	n.badf("unexpected command %q", line)
	return "", fmt.Errorf("unexpected command %q", line)
}

// bpfLocked is bpftool's answer: the ePDG's programs while one runs (the
// serving one, or an active-standby epdg-main once it is up).
func (n *simNode) bpfLocked() string {
	if !n.unit && (n.c == nil || !n.c.boundLocked(unitMain)) {
		return `[{"xdp":[],"tc":[]}]`
	}
	return `[{"xdp":[{"devname":"ens19","ifindex":3}],"tc":[{"devname":"vc-xfrm0","ifindex":9,"kind":"tcx/ingress"}]}]`
}

func parseGuardSet(script string) map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	_, rest, ok := strings.Cut(script, "elements = {")
	if !ok {
		return out
	}
	list, _, _ := strings.Cut(rest, "}")
	for _, f := range strings.Split(list, ",") {
		if a, err := netip.ParseAddr(strings.TrimSpace(f)); err == nil {
			out[a] = true
		}
	}
	return out
}

func simSortedAddrs(m map[netip.Addr]bool) []netip.Addr {
	var out []netip.Addr
	for a, ok := range m {
		if ok {
			out = append(out, a)
		}
	}
	slices.SortFunc(out, func(x, y netip.Addr) int { return x.Compare(y) })
	return out
}

// ---------------------------------------------------------------- the daemon

func (d *simDaemon) up() bool { return d.n.unit && !d.n.unitFail && !d.fail }

// Addresses implements Daemon, as GET /api/v1/swu-addresses answers.
func (d *simDaemon) Addresses(_ context.Context, cf CallFree) ([]DaemonAddress, error) {
	w := d.n.w
	w.mu.Lock()
	defer w.mu.Unlock()
	if !d.up() {
		return nil, errors.New("connection refused")
	}
	if cf.RTPBps <= 0 || cf.Quiet <= 0 {
		d.n.badf("swu-addresses without quiet_sec and rtp_bps")
	}
	var out []DaemonAddress
	for _, a := range w.cfg.Buckets.Addrs() {
		da := DaemonAddress{Address: a.String(), Local: d.n.local(a), Accepting: d.accepts(a), Linked: []string{}, InitDropped: d.initDropped[a]}
		linked := map[string]bool{}
		for _, u := range w.ues {
			if u.on != d.n || u.addr != a {
				continue
			}
			da.IKESAs++
			da.Sessions++
			if u.call {
				da.Calls++
				da.ActiveMedia++
			}
			for _, v := range w.ues {
				if v.on == d.n && v.imsi == u.imsi && v.addr != a {
					linked[v.addr.String()] = true
				}
			}
		}
		for l := range linked {
			da.Linked = append(da.Linked, l)
		}
		slices.Sort(da.Linked)
		out = append(out, da)
	}
	return out, nil
}

func (d *simDaemon) accepts(a netip.Addr) bool {
	on, set := d.accepting[a]
	return !set || on
}

// Accept implements Daemon.
func (d *simDaemon) Accept(_ context.Context, a netip.Addr, on bool) error {
	d.n.w.mu.Lock()
	defer d.n.w.mu.Unlock()
	if !d.up() {
		return errors.New("connection refused")
	}
	d.accepting[a] = on
	return nil
}

// Release implements Daemon: every SA on the address gets the IKE Delete
// with the reactivation cause (its phone reconnects at once), calls left
// alone when skip_calls.
func (d *simDaemon) Release(_ context.Context, a netip.Addr, r ReleaseRequest) (ReleaseResult, error) {
	w := d.n.w
	w.mu.Lock()
	defer w.mu.Unlock()
	if !d.up() {
		return ReleaseResult{}, errors.New("connection refused")
	}
	d.releases++
	if r.SkipCalls == nil {
		d.n.badf("release of %s without an explicit skip_calls", a)
		return ReleaseResult{}, errors.New("bad request")
	}
	if d.accepts(a) {
		d.n.badf("release of %s while it still accepts IKE_SA_INIT", a)
	}
	if !d.n.local(a) {
		d.n.badf("release of %s after its address went", a)
	}
	if r.Reason != "move" && r.Reason != "restart" {
		d.n.badf("release of %s with history reason %q", a, r.Reason)
	}
	if r.Cause != "reactivation" || r.DeadlineMs <= 0 || r.DeadlineMs > 3000 || r.Parallel <= 0 || r.QuietSec <= 0 || r.RTPBps <= 0 {
		d.n.badf("release of %s with %+v", a, r)
	}
	res := ReleaseResult{SkippedCalls: []string{}, Failed: []string{}}
	for _, u := range w.ues {
		if u.on != d.n || u.addr != a {
			continue
		}
		if *r.SkipCalls && u.call {
			res.SkippedCalls = append(res.SkippedCalls, u.imsi)
			continue
		}
		u.on, u.retryAt = nil, w.now.Add(500*time.Millisecond)
		res.Released++
	}
	return res, nil
}

// ---------------------------------------------------------------- the routing domain

// lsdb is node x's OSPF database now: its own LSA (100 ms late), the
// peer's and the upstream router's as they were a propagation delay ago.
func (w *simWorld) lsdb(x *simNode) (ha.LSDB, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.lsdbLocked(x)
}

func (w *simWorld) lsdbLocked(x *simNode) (ha.LSDB, error) {
	if !x.routerUp {
		return ha.LSDB{}, errors.New("vtysh: ospfd is not running")
	}
	var db ha.LSDB
	var up []ha.RouterLink
	at := w.now.Add(-w.prop)
	for _, n := range w.n {
		when := at
		if n == x {
			when = w.now.Add(-100 * time.Millisecond)
		}
		if s := n.snapAt(when); s != nil {
			r := ha.RouterLSA{Router: n.node.Transit}
			if s.attached {
				r.Links = append(r.Links, ha.RouterLink{Type: ha.LinkP2P, ID: simUpstream, Cost: 10})
			}
			for _, a := range simSortedAddrs(boolSet(s.stubs)) {
				r.Links = append(r.Links, ha.RouterLink{Type: ha.LinkStub, ID: a, Bits: 32, Cost: s.stubs[a]})
			}
			db.Routers = append(db.Routers, r)
		}
		if s := n.snapAt(at); s != nil && s.attached && n.adjacentAt(at) {
			up = append(up, ha.RouterLink{Type: ha.LinkP2P, ID: n.node.Transit, Cost: 10})
		}
	}
	if x.attached {
		db.Routers = append(db.Routers, ha.RouterLSA{Router: simUpstream, Links: up})
	}
	return db, nil
}

func boolSet(m map[netip.Addr]int) map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	for a := range m {
		out[a] = true
	}
	return out
}

// ---------------------------------------------------------------- the peer channel

type simSender struct{ n *simNode }

func (s simSender) Send(msg PeerMsg) error {
	n := s.n
	w := n.w
	w.mu.Lock()
	defer w.mu.Unlock()
	n.seq++
	msg.Boot, msg.Seq, msg.Time = fmt.Sprintf("boot-%s-%d", n.node.ID, n.bootN), n.seq, w.now.UnixMilli()
	pkt, err := sealBucket(w.key, msg)
	if err != nil {
		return err
	}
	if w.blocked || (w.loss > 0 && w.rng.Float64() < w.loss) {
		return nil // lost on the way, as UDP is
	}
	w.inflight = append(w.inflight, simDG{to: w.peerOf(n), at: w.now.Add(w.chanDelay), pkt: pkt, from: netip.AddrPortFrom(n.node.Link, 7847)})
	return nil
}

func (w *simWorld) deliver() {
	w.mu.Lock()
	var due []simDG
	keep := w.inflight[:0]
	for _, dg := range w.inflight {
		if dg.at.After(w.now) {
			keep = append(keep, dg)
		} else {
			due = append(due, dg)
		}
	}
	w.inflight = keep
	w.mu.Unlock()
	for _, dg := range due {
		if !dg.to.running {
			continue
		}
		if msg, ok := dg.to.recv.check(dg.pkt, dg.from); ok {
			dg.to.m.Receive(msg)
		}
	}
}

// ---------------------------------------------------------------- phones

func (w *simWorld) addUEs(perBucket int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for i, a := range w.cfg.Buckets.Addrs() {
		for j := range perBucket {
			w.ues = append(w.ues, &simUE{imsi: fmt.Sprintf("00101%010d", i*100+j), addr: a, home: a, retryAt: w.now})
		}
	}
}

// ue is the phone j of bucket i.
func (w *simWorld) ue(i, j int) *simUE {
	a := w.cfg.Buckets.Addrs()[i]
	k := 0
	for _, u := range w.ues {
		if u.addr == a {
			if k == j {
				return u
			}
			k++
		}
	}
	w.t.Fatalf("no phone %d on bucket %d", j, i)
	return nil
}

func (w *simWorld) setCall(u *simUE, on bool) {
	w.mu.Lock()
	u.call = on
	w.mu.Unlock()
}

// ueStepLocked: phones without a tunnel try the node the routers send
// their address to; a tunnel on a node that no longer has the address
// dies by DPD.
func (w *simWorld) ueStepLocked() {
	for _, u := range w.ues {
		if u.on != nil {
			if _, ok := u.on.announcesLocked(u.addr); ok && u.on.upLocked(u) {
				u.stale = time.Time{}
				continue
			}
			if u.stale.IsZero() {
				u.stale = w.now
			}
			if w.now.Sub(u.stale) >= 10*time.Second {
				u.on, u.stale, u.retryAt = nil, time.Time{}, w.now
			}
			continue
		}
		if w.now.Before(u.retryAt) {
			continue
		}
		u.retryAt = w.now.Add(time.Second)
		if u.addr = u.home; w.swuOff {
			u.addr = w.cfg.Buckets.Addrs()[0]
		}
		var best *simNode
		bestCost := 0
		for _, n := range w.n {
			if c, ok := n.announcesLocked(u.addr); ok && (best == nil || c < bestCost) {
				best, bestCost = n, c
			}
		}
		if best == nil {
			continue
		}
		if best.c != nil && best.c.mode == "" {
			// Active-standby: epdg-main serves the service address.
			if best.c.boundLocked(unitMain) && best.local(u.addr) {
				u.on, u.via = best, "main"
			}
			continue
		}
		if !best.unit || best.unitFail || !best.local(u.addr) {
			continue
		}
		if !best.d.accepts(u.addr) {
			best.d.initDropped[u.addr]++
			continue
		}
		u.on, u.via = best, "serve"
	}
}

// upLocked: the ePDG that has u's tunnel still runs.
func (n *simNode) upLocked(u *simUE) bool {
	if u.via == "main" {
		return n.c != nil && n.c.runningLocked(unitMain)
	}
	return n.unit
}

func (w *simWorld) uesOn(n *simNode, i int) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	a := w.cfg.Buckets.Addrs()[i]
	k := 0
	for _, u := range w.ues {
		if u.on == n && u.addr == a {
			k++
		}
	}
	return k
}

// ---------------------------------------------------------------- stepping

func (w *simWorld) step() {
	w.mu.Lock()
	w.now = w.now.Add(simStep)
	close(w.stepCh)
	w.stepCh = make(chan struct{})
	w.mu.Unlock()
	if w.ms != nil {
		w.ms.hostStep()
		w.ms.barrier()
	}
	w.deliver()
	for _, n := range w.n {
		if n.running && !w.now.Before(n.next) {
			n.next = n.next.Add(time.Second)
			n.writeProc()
			n.m.Tick(context.Background())
			n.checkAfterTick()
		}
	}
	w.mu.Lock()
	w.ueStepLocked()
	w.checkDualLocked()
	if w.ms != nil {
		w.ms.checkLocked()
	}
	w.mu.Unlock()
	if w.ms != nil {
		w.ms.checkRoles()
	}
}

// Now is the simulated time (any goroutine).
func (w *simWorld) Now() time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.now
}

// sleep waits d of simulated time (or until ctx ends).
func (w *simWorld) sleep(ctx context.Context, d time.Duration) {
	w.mu.Lock()
	until := w.now.Add(d)
	w.mu.Unlock()
	for {
		w.mu.Lock()
		done, ch := !w.now.Before(until), w.stepCh
		w.mu.Unlock()
		if done {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-ch:
		}
	}
}

func (w *simWorld) run(d time.Duration) {
	for end := w.now.Add(d); w.now.Before(end); {
		w.step()
	}
}

// until steps until cond holds, failing after max.
func (w *simWorld) until(what string, max time.Duration, cond func() bool) {
	w.t.Helper()
	for end := w.now.Add(max); ; {
		if cond() {
			return
		}
		if !w.now.Before(end) {
			w.t.Fatalf("%s: not within %s; layout %s\n%s", what, max, w.layout(), w.describe())
		}
		w.step()
	}
}

// checkDualLocked: no bucket is announced by both nodes (and never at the
// same cost: that would split its phones between the nodes).
func (w *simWorld) checkDualLocked() {
	for i, a := range w.cfg.Buckets.Addrs() {
		ca, oka := w.n[0].announcesLocked(a)
		cb, okb := w.n[1].announcesLocked(a)
		if oka && okb {
			e := fmt.Sprintf("%s: bucket %d (%s) a cost %d, b cost %d", w.now.Format("15:04:05.0"), i, a, ca, cb)
			w.dual = append(w.dual, e)
			if ca == cb {
				w.ecmp = append(w.ecmp, e)
			}
		}
	}
}

// checkAfterTick: the guard lets out exactly the buckets the node has, and
// no bucket address is on another link.
func (n *simNode) checkAfterTick() {
	w := n.w
	w.mu.Lock()
	defer w.mu.Unlock()
	if !n.running {
		return
	}
	for i, a := range w.cfg.Buckets.Addrs() {
		local := hasPrefix(n.addrs[w.cfg.Buckets.LinkName(i)], a)
		if !n.guardSet {
			if local {
				n.badf("bucket %s is on the node without a guard", a)
			}
			continue
		}
		if local == n.notHeld[a] {
			n.badf("after a tick: bucket %s local %v but in the guard's not-held set %v", a, local, n.notHeld[a])
		}
		for iface, ps := range n.addrs {
			if iface != w.cfg.Buckets.LinkName(i) && hasPrefix(ps, a) {
				n.badf("bucket %s on %s", a, iface)
			}
		}
	}
}

// layout is each bucket's announcer(s): "a b a b", "-" none, "ab" both.
func (w *simWorld) layout() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	var f []string
	for _, a := range w.cfg.Buckets.Addrs() {
		s := ""
		for _, n := range w.n {
			if _, ok := n.announcesLocked(a); ok {
				s += string(n.node.ID)
			}
		}
		if s == "" {
			s = "-"
		}
		f = append(f, s)
	}
	return strings.Join(f, " ")
}

func (w *simWorld) describe() string {
	var b strings.Builder
	for _, n := range w.n {
		if n.m == nil {
			continue
		}
		st := n.m.Status()
		fmt.Fprintf(&b, "node %s running %v: serving %+v\n", n.node.ID, n.running, st.Serving[string(n.node.ID)])
		for _, bk := range st.Buckets {
			fmt.Fprintf(&b, "  %d %s holder %q state %s cost %d sessions %d calls %d\n", bk.Index, bk.Address, bk.Holder, bk.State, bk.Cost, bk.Sessions, bk.Calls)
		}
		for _, a := range st.Alerts {
			fmt.Fprintf(&b, "  alert: %s\n", a)
		}
	}
	return b.String()
}

// cmd runs an operator command on node n (as the socket does) and steps
// until it answers.
func (w *simWorld) cmd(n *simNode, c Command, max time.Duration) Result {
	w.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	w.cancel = append(w.cancel, cancel)
	ch := make(chan Result, 1)
	m := n.m
	go func() { ch <- m.Do(ctx, c) }()
	for {
		m.inMu.Lock()
		queued := len(m.in.cmds) > 0
		m.inMu.Unlock()
		if queued {
			break
		}
		runtime.Gosched()
	}
	for end := w.now.Add(max); ; {
		select {
		case r := <-ch:
			return r
		default:
		}
		if !w.now.Before(end) {
			w.t.Fatalf("command %+v on %s: no answer within %s; layout %s\n%s", c, n.node.ID, max, w.layout(), w.describe())
		}
		w.step()
	}
}

// startPair boots both nodes and waits for the preferred layout.
func (w *simWorld) startPair() {
	w.t.Helper()
	w.a().boot()
	w.b().boot()
	w.until("the preferred layout", 60*time.Second, func() bool { return w.layout() == "a b a b" })
}

// events lists node n's events of the given type.
func (n *simNode) events(typ string) []Event {
	var out []Event
	for _, e := range n.m.Events(0, 0).Events {
		if typ == "" || e.Type == typ {
			out = append(out, e)
		}
	}
	return out
}

// simLogger logs to the test when BUCKETS_SIM_LOG is set.
func simLogger(t *testing.T, id string) *slog.Logger {
	if os.Getenv("BUCKETS_SIM_LOG") == "" {
		return newDiscardLogger()
	}
	return slog.New(slog.NewTextHandler(testWriter{t}, nil)).With("node", id)
}

type testWriter struct{ t *testing.T }

func (w testWriter) Write(p []byte) (int, error) {
	w.t.Log(strings.TrimRight(string(p), "\n"))
	return len(p), nil
}
