package ha

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/hanode"
)

// Two real controllers in one process, talking over loopback UDP through a
// relay per path (so the test can cut a path), with scaled-down timers and
// fake network and data parts that share one OSPF world and an observer.

func pairTimers() Timers {
	return Timers{
		Heartbeat:       25 * time.Millisecond,
		PeerLost:        300 * time.Millisecond,
		Confirm:         500 * time.Millisecond,
		PeerDetached:    1500 * time.Millisecond,
		IsoDemote:       1500 * time.Millisecond,
		StartupGraceA:   2 * time.Second,
		StartupGraceB:   3 * time.Second,
		DataGrace:       1500 * time.Millisecond,
		UnitFail:        2 * time.Second,
		FlapHold:        5 * time.Second,
		Liveness:        800 * time.Millisecond,
		OwnCostCritical: 1500 * time.Millisecond,
		S1Settle:        500 * time.Millisecond,
		Degraded:        5 * time.Second,
		MaintLong:       time.Hour,
		Reconcile:       100 * time.Millisecond,
		Tick:            10 * time.Millisecond,
		RoutingRead:     25 * time.Millisecond,
		HealthRead:      100 * time.Millisecond,
		RoutingStale:    500 * time.Millisecond,
		HealthStale:     time.Second,
		ReaderAttempt:   2 * time.Second,
		LoopStale:       500 * time.Millisecond,
		Promotion:       3 * time.Second,
		Release:         2 * time.Second,
		Kill:            time.Second,
		DeadlineGrace:   300 * time.Millisecond,
		Feed:            50 * time.Millisecond,
		ZombieWait:      50 * time.Millisecond,
		PromoteHold:     2 * time.Second,
		Gap:             250 * time.Millisecond,
		Publish:         100 * time.Millisecond,
	}
}

// pausableClock is the real clock, except that Now blocks while paused:
// every goroutine of the controller stops at its next reading, like a
// paused VM.
type pausableClock struct{ mu sync.RWMutex }

func (c *pausableClock) Now() time.Time {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return time.Now()
}

func (c *pausableClock) Pause()  { c.mu.Lock() }
func (c *pausableClock) Resume() { c.mu.Unlock() }

var pairNet atomic.Int32

// relay forwards one path's datagrams between the two nodes; it can drop
// what one node sends (a cut cable, a paused VM).
type relay struct {
	conn         *net.UDPConn
	a, b         netip.AddrPort
	dropA, dropB atomic.Bool
}

func newRelay(t *testing.T, at, a, b netip.AddrPort) *relay {
	t.Helper()
	conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(at))
	if err != nil {
		t.Fatal(err)
	}
	r := &relay{conn: conn, a: a, b: b}
	t.Cleanup(func() { conn.Close() })
	go func() {
		buf := make([]byte, maxDatagram)
		for {
			n, from, err := conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			from = netip.AddrPortFrom(from.Addr().Unmap(), from.Port())
			switch {
			case from == r.a && !r.dropA.Load():
				_, _ = conn.WriteToUDPAddrPort(buf[:n], r.b)
			case from == r.b && !r.dropB.Load():
				_, _ = conn.WriteToUDPAddrPort(buf[:n], r.a)
			}
		}
	}()
	return r
}

func (r *relay) cut(on bool) { r.dropA.Store(on); r.dropB.Store(on) }

type pairNode struct {
	id     string
	cfg    Config
	c      *Controller
	net    *fakeNetwork
	data   *fakeData
	clock  *pausableClock
	wd     *fakeWatchdog
	blk    *blocker
	cancel context.CancelFunc
	done   chan error
	alive  atomic.Bool
}

type pair struct {
	t      *testing.T
	w      *world
	obs    *observer
	a, b   *pairNode
	relays [numPaths]*relay

	smu        sync.Mutex
	dual       []string
	stopSample chan struct{}
}

type pairSetup struct {
	activeA, activeB bool
	termA, termB     uint64
	keyB             []byte
	noSampler        bool
}

// freeUDPPort finds a port free on addr (and, very likely, on the
// neighbouring addresses).
func freeUDPPort(t *testing.T, addr netip.Addr) uint16 {
	t.Helper()
	c, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(addr, 0)))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	return uint16(c.LocalAddr().(*net.UDPAddr).Port)
}

func shortDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "ha")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func newPair(t *testing.T, s pairSetup) *pair {
	t.Helper()
	// Addresses: 127.<x>.0.1-6 (all of 127/8 is local on Linux), x per
	// pair; a free port, so concurrent test processes do not collide.
	n := pairNet.Add(1)
	x := byte(1 + (os.Getpid()+int(n)*7)%250)
	ip := func(last byte) netip.Addr { return netip.AddrFrom4([4]byte{127, x, 0, last}) }
	port := freeUDPPort(t, ip(1))
	ap := func(a netip.Addr) netip.AddrPort { return netip.AddrPortFrom(a, port) }
	aLink, aMgmt, bLink, bMgmt, rLink, rMgmt := ip(1), ip(2), ip(3), ip(4), ip(5), ip(6)
	w := newWorld()
	p := &pair{t: t, w: w, obs: newObserver(w), stopSample: make(chan struct{})}
	p.relays[pathLink] = newRelay(t, ap(rLink), ap(aLink), ap(bLink))
	p.relays[pathMgmt] = newRelay(t, ap(rMgmt), ap(aMgmt), ap(bMgmt))
	nodeA, nodeB := testNodes()
	nodeA.Management, nodeA.Link, nodeA.Peer.Management, nodeA.Peer.Link = aMgmt, aLink, rMgmt, rLink
	nodeB.Management, nodeB.Link, nodeB.Peer.Management, nodeB.Peer.Link = bMgmt, bLink, rMgmt, rLink
	p.a = p.makeNode("a", nodeA, testKey, s.activeA, s.termA, port)
	keyB := testKey
	if s.keyB != nil {
		keyB = s.keyB
	}
	p.b = p.makeNode("b", nodeB, keyB, s.activeB, s.termB, port)
	p.start(p.a)
	p.start(p.b)
	if !s.noSampler {
		go p.sample()
	}
	t.Cleanup(func() {
		close(p.stopSample)
		p.kill(p.a)
		p.kill(p.b)
	})
	return p
}

func (p *pair) makeNode(id string, node hanode.Node, key []byte, active bool, term uint64, port uint16) *pairNode {
	dir := shortDir(p.t)
	blk := &blocker{}
	pn := &pairNode{id: id, net: newFakeNetwork(id, node.Transit, p.w, p.obs, blk), data: newFakeData(blk),
		clock: &pausableClock{}, wd: &fakeWatchdog{}, blk: blk}
	pn.cfg = Config{
		Node: node, Key: key,
		Actions:           Actions{Network: pn.net, Data: pn.data},
		Log:               quietLog().With("test_node", id),
		Timers:            pairTimers(),
		Port:              int(port),
		StateFile:         filepath.Join(dir, "state.json"),
		StatusFile:        filepath.Join(dir, "status.json"),
		AuditFile:         filepath.Join(dir, "audit.log"),
		FaultMarker:       filepath.Join(dir, "fault-exit"),
		LegacyFenceFile:   "-",
		ControlSocket:     filepath.Join(dir, "control.sock"),
		ActiveMarker:      filepath.Join(dir, "active"),
		SocketGID:         -1,
		AllowedUIDs:       []uint32{uint32(os.Getuid())},
		Clock:             pn.clock,
		BootID:            "boot-" + id + "-1",
		ChronySynced:      func(context.Context) (bool, error) { return true, nil },
		RestartCounterDir: filepath.Join(dir, "open5gs"),
		Watchdog:          pn.wd,
		Sysrq:             func() error { return nil },
	}
	if err := saveState(pn.cfg.StateFile, persisted{Term: term, DataTerm: term, ServedTerm: term, LastActive: active}); err != nil {
		p.t.Fatal(err)
	}
	if active {
		if err := os.WriteFile(pn.cfg.ActiveMarker, nil, 0o644); err != nil {
			p.t.Fatal(err)
		}
		// It holds the service from before.
		p.w.set(node.Transit, func(n *wnode) { n.cost = FloatingCost(term) })
		pn.net.set(func(n *fakeNetwork) { n.local, n.guard, n.marker = slices.Clone(testFloating), false, true })
		p.obs.event(id, "active", node.Transit, true)
	}
	return pn
}

func (p *pair) start(n *pairNode) {
	p.t.Helper()
	c, err := New(n.cfg)
	if err != nil {
		p.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	p.smu.Lock() // the sampler reads n.c
	n.c, n.cancel, n.done = c, cancel, make(chan error, 1)
	n.alive.Store(true)
	p.smu.Unlock()
	go func() { n.done <- c.Run(ctx) }()
}

// kill stops a node's controller (the VM is gone).
func (p *pair) kill(n *pairNode) {
	if n.alive.CompareAndSwap(true, false) {
		n.cancel()
		<-n.done
	}
}

// sample flags any instant at which both live controllers report active.
func (p *pair) sample() {
	for {
		select {
		case <-p.stopSample:
			return
		case <-time.After(time.Millisecond):
		}
		p.smu.Lock()
		if p.a.alive.Load() && p.b.alive.Load() && p.a.c.Role() == RoleActive && p.b.c.Role() == RoleActive {
			p.dual = append(p.dual, time.Now().Format(time.StampMicro))
		}
		p.smu.Unlock()
	}
}

// check: never two holders (observer), never two active roles (sampler).
func (p *pair) check() {
	p.t.Helper()
	p.obs.check(p.t)
	p.smu.Lock()
	defer p.smu.Unlock()
	if len(p.dual) > 0 {
		p.t.Fatalf("both nodes reported active at %v", p.dual)
	}
}

func eventually(t *testing.T, within time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("not within %s: %s", within, what)
}

func roles(p *pair, a, b Role) func() bool {
	return func() bool { return p.a.c.Role() == a && p.b.c.Role() == b }
}

// steady waits until both nodes hear each other: a active, b an eligible
// standby.
func (p *pair) steady() {
	p.t.Helper()
	eventually(p.t, 3*time.Second, "a active, b eligible standby, hearing each other", func() bool {
		sa, sb := p.a.c.Status(), p.b.c.Status()
		return sa.Role == RoleActive && sb.Role == RoleStandby && sa.Peer.Role == RoleStandby && sb.Peer.Role == RoleActive &&
			sb.Health.OK && sb.Eligible && sa.Peer.Eligible
	})
}

func (p *pair) desc() string {
	sa, sb := p.a.c.Status(), p.b.c.Status()
	return fmt.Sprintf("a=%s (%s; %s) b=%s (%s; %s)", sa.Role, sa.LastTransition.Reason, sa.Detail, sb.Role, sb.LastTransition.Reason, sb.Detail)
}

// ctl calls a node's control socket.
func ctl(t *testing.T, n *pairNode, method, path, body string) []byte {
	t.Helper()
	cl := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", n.cfg.ControlSocket)
		},
	}}
	req, _ := http.NewRequest(method, "http://ha"+path, strings.NewReader(body))
	resp, err := cl.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%s %s: %s %s", method, path, resp.Status, b)
	}
	return b
}

func switchover(t *testing.T, n *pairNode) SwitchoverResult {
	t.Helper()
	var res SwitchoverResult
	if err := json.Unmarshal(ctl(t, n, http.MethodPost, "/switchover", ""), &res); err != nil {
		t.Fatal(err)
	}
	return res
}

// T1: graceful switchover both ways; never both active at any instant.
func TestPairT1GracefulSwitchover(t *testing.T) {
	p := newPair(t, pairSetup{activeA: true, termA: 1})
	p.steady()
	if res := switchover(t, p.b); res.Accepted {
		t.Fatal("the standby accepted a switchover")
	}
	if res := switchover(t, p.a); !res.Accepted {
		t.Fatalf("switchover refused: %s", res.Reason)
	}
	eventually(t, 3*time.Second, "b active, a standby", roles(p, RoleStandby, RoleActive))
	if p.b.c.Term() != 2 || p.b.data.count("promote:false") != 1 {
		t.Fatalf("b term %d data %v: want a non-forced promotion at term 2", p.b.c.Term(), p.b.data.Calls())
	}
	if got := p.w.get(p.b.cfg.Node.Transit).cost; got != FloatingCost(2) {
		t.Fatalf("b announces cost %d, want %d", got, FloatingCost(2))
	}
	// The released node's data term follows its successor: no re-seed.
	eventually(t, 2*time.Second, "a eligible at data term 2", func() bool {
		st := p.a.c.Status()
		return st.DataTerm == 2 && st.Eligible && st.Peer.Role == RoleActive
	})
	if p.a.data.count("archive") != 0 || p.b.data.count("reseed") != 0 {
		t.Fatal("a clean switchover needs no re-seed")
	}
	p.check()
	if res := switchover(t, p.b); !res.Accepted {
		t.Fatalf("switchover back refused: %s", res.Reason)
	}
	eventually(t, 3*time.Second, "a active, b standby", roles(p, RoleActive, RoleStandby))
	if p.a.c.Term() != 3 {
		t.Fatalf("a term %d, want 3", p.a.c.Term())
	}
	time.Sleep(500 * time.Millisecond)
	p.check()
}

// T4: the active is detached from the upstream router while the peer is
// attached: D3 kills it, the peer takes over (Gone).
func TestPairT4Isolated(t *testing.T) {
	p := newPair(t, pairSetup{activeA: true, termA: 1})
	p.steady()
	p.w.set(p.a.cfg.Node.Transit, func(n *wnode) { n.attached = false })
	time.Sleep(pairTimers().IsoDemote / 2)
	if p.a.c.Role() != RoleActive || p.b.c.Role() != RoleStandby {
		t.Fatalf("changed before the isolation time: %s", p.desc())
	}
	eventually(t, 4*time.Second, "b active", func() bool { return p.b.c.Role() == RoleActive })
	if p.a.net.count("kill") != 1 || p.a.c.Role() == RoleActive {
		t.Fatalf("a must have killed (D3): %s %v", p.desc(), p.a.net.Calls())
	}
	p.check()
	p.w.set(p.a.cfg.Node.Transit, func(n *wnode) { n.attached = true })
	eventually(t, 3*time.Second, "a standby again", roles(p, RoleStandby, RoleActive))
	p.check()
}

// T5: only the management path (or only the pair link) is lost: nothing.
func TestPairT5OnePathLost(t *testing.T) {
	p := newPair(t, pairSetup{activeA: true, termA: 1})
	p.steady()
	for _, cut := range []path{pathMgmt, pathLink} {
		p.relays[cut].cut(true)
		time.Sleep(4 * pairTimers().PeerLost)
		if !roles(p, RoleActive, RoleStandby)() {
			t.Fatalf("%s cut: %s", cut, p.desc())
		}
		st := p.b.c.Status()
		seen := st.Peer.SeenMgmt
		if cut == pathLink {
			seen = st.Peer.SeenLink
		}
		if st.Peer.Lost || time.Since(seen) < pairTimers().PeerLost {
			t.Fatalf("%s cut: peer view %+v: want not lost, the cut path stale", cut, st.Peer)
		}
		p.relays[cut].cut(false)
		time.Sleep(200 * time.Millisecond)
	}
	p.check()
}

// Both heartbeat paths lost, the active still routed: "peer silent but
// routed", nobody promotes.
func TestPairSilentButRouted(t *testing.T) {
	p := newPair(t, pairSetup{activeA: true, termA: 1})
	p.steady()
	p.relays[pathLink].cut(true)
	p.relays[pathMgmt].cut(true)
	// The alert comes once both paths are seen lost: wait for it (a fixed
	// sleep flaked under a loaded test run), then hold the roles a while.
	eventually(t, 10*time.Second, "the peer-silent-routed alert", func() bool {
		return slices.ContainsFunc(p.b.c.Status().Alerts, func(a Alert) bool { return a.Key == "peer-silent-routed" })
	})
	time.Sleep(time.Second)
	if !roles(p, RoleActive, RoleStandby)() {
		t.Fatal(p.desc())
	}
	p.check()
}

// T8 (critic scenario): both nodes boot together: exactly one active,
// after the liveness window (the higher data term, or node a on a tie).
func TestPairT8BootTogether(t *testing.T) {
	for _, tc := range []struct {
		name         string
		termA, termB uint64
		want         string
	}{
		{"tie: a", 0, 0, "a"},
		{"higher data term: b", 2, 3, "b"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			p := newPair(t, pairSetup{termA: tc.termA, termB: tc.termB})
			want := roles(p, RoleActive, RoleStandby)
			if tc.want == "b" {
				want = roles(p, RoleStandby, RoleActive)
			}
			tm := pairTimers()
			eventually(t, tm.Liveness+tm.Confirm+2*time.Second, tc.want+" active", want)
			if el := time.Since(start); el < tm.Liveness+tm.Confirm {
				t.Fatalf("a node promoted after %s, before the liveness window and Confirm", el)
			}
			time.Sleep(500 * time.Millisecond)
			if !want() {
				t.Fatalf("not stable: %s", p.desc())
			}
			p.check()
		})
	}
}

// T12: a pair key mismatch, paused nodes, restarts of the peer.
func TestPairT12(t *testing.T) {
	t.Run("bad MAC", func(t *testing.T) {
		p := newPair(t, pairSetup{activeA: true, termA: 1, keyB: []byte("ffffffffffffffffffffffffffffffff")})
		eventually(t, 2*time.Second, "a active, b fault, both flag the bad MAC", func() bool {
			sa, sb := p.a.c.Status(), p.b.c.Status()
			return sa.Role == RoleActive && sb.Role == RoleFault && sa.Peer.BadMAC && sb.Peer.BadMAC
		})
		time.Sleep(4 * pairTimers().PeerLost)
		if !roles(p, RoleActive, RoleFault)() {
			t.Fatal(p.desc())
		}
		p.check()
	})
	// The standby's VM is paused longer than the peer-lost time: when it
	// resumes it must not take over from the active it did not hear meanwhile.
	t.Run("standby paused", func(t *testing.T) {
		p := newPair(t, pairSetup{activeA: true, termA: 1})
		p.steady()
		p.relays[pathLink].dropB.Store(true)
		p.relays[pathMgmt].dropB.Store(true)
		p.b.clock.Pause()
		time.Sleep(time.Second)
		p.b.clock.Resume()
		p.relays[pathLink].dropB.Store(false)
		p.relays[pathMgmt].dropB.Store(false)
		time.Sleep(time.Second)
		if !roles(p, RoleActive, RoleStandby)() {
			t.Fatal(p.desc())
		}
		p.check()
	})
	// The active is paused (vzdump/snapshot) for less than the OSPF dead
	// interval: it stays routed, nothing happens.
	t.Run("active paused", func(t *testing.T) {
		p := newPair(t, pairSetup{activeA: true, termA: 1})
		p.steady()
		p.relays[pathLink].dropA.Store(true)
		p.relays[pathMgmt].dropA.Store(true)
		p.a.clock.Pause()
		time.Sleep(time.Second)
		p.a.clock.Resume()
		p.relays[pathLink].dropA.Store(false)
		p.relays[pathMgmt].dropA.Store(false)
		time.Sleep(time.Second)
		if !roles(p, RoleActive, RoleStandby)() {
			t.Fatal(p.desc())
		}
		p.check()
	})
	// Critic scenario: the active is paused past the dead interval, the
	// routers drop it, the peer takes over; the old active resumes. It
	// re-asserts nothing and gives up (D1/D2) on its first fresh reading.
	t.Run("old active resumes", func(t *testing.T) {
		p := newPair(t, pairSetup{activeA: true, termA: 1, noSampler: true})
		p.steady()
		p.relays[pathLink].dropA.Store(true)
		p.relays[pathMgmt].dropA.Store(true)
		p.a.clock.Pause()
		p.w.set(p.a.cfg.Node.Transit, func(n *wnode) { n.attached = false })
		eventually(t, 4*time.Second, "b active", func() bool { return p.b.c.Role() == RoleActive })
		activates := p.a.net.count("activate")
		p.w.set(p.a.cfg.Node.Transit, func(n *wnode) { n.attached = true })
		p.a.clock.Resume()
		p.relays[pathLink].dropA.Store(false)
		p.relays[pathMgmt].dropA.Store(false)
		eventually(t, 2*time.Second, "a gave up", func() bool { return p.a.net.count("kill") == 1 })
		if n := p.a.net.count("activate"); n != activates {
			t.Fatalf("the resumed old active re-asserted the service %d times", n-activates)
		}
		eventually(t, 3*time.Second, "a standby, b active", roles(p, RoleStandby, RoleActive))
		p.check()
	})
	// The standby's controller restarts with a new boot id (a reboot) and
	// with the same one (a restart of the service): accepted at once.
	t.Run("peer restarts", func(t *testing.T) {
		p := newPair(t, pairSetup{activeA: true, termA: 1})
		p.steady()
		for _, boot := range []string{"boot-b-2", "boot-b-2"} {
			p.kill(p.b)
			p.b.cfg.BootID = boot
			p.start(p.b)
			eventually(t, 2*time.Second, "a hears b's new controller", func() bool {
				p.a.c.mu.Lock()
				defer p.a.c.mu.Unlock()
				return p.a.c.peer.hb.Boot == boot && p.a.c.peerAliveLocked(p.a.c.clock.Now())
			})
			eventually(t, 2*time.Second, "b standby", func() bool { return p.b.c.Role() == RoleStandby })
			if p.a.c.Status().Peer.Lost {
				t.Fatal("a quick restart counted as a lost peer")
			}
		}
		time.Sleep(300 * time.Millisecond)
		if n := p.a.data.count("reseed"); n != 0 {
			t.Fatalf("a re-seeded a standby that was never primary (%d)", n)
		}
		if !roles(p, RoleActive, RoleStandby)() {
			t.Fatal(p.desc())
		}
		p.check()
	})
}

// Both start active (D1/D2 over the wire): the lower term (b on a tie)
// kills at once; its data term follows the winner by replication.
func TestPairDualActive(t *testing.T) {
	for _, tc := range []struct {
		name         string
		termA, termB uint64
		winner       string
	}{
		{"lower term demotes", 3, 5, "b"},
		{"tie: b demotes", 4, 4, "a"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newPair(t, pairSetup{activeA: true, activeB: true, termA: tc.termA, termB: tc.termB, noSampler: true})
			want, loser, term := roles(p, RoleStandby, RoleActive), p.a, tc.termB
			if tc.winner == "a" {
				want, loser, term = roles(p, RoleActive, RoleStandby), p.b, tc.termA
			}
			eventually(t, 2*time.Second, tc.winner+" alone active", want)
			if loser.net.count("kill") != 1 {
				t.Fatalf("the loser must kill: %v", loser.net.Calls())
			}
			eventually(t, 2*time.Second, "the loser's data term follows", func() bool { return loser.c.Status().DataTerm == term })
		})
	}
}

// A promotion that takes long keeps the watchdogs fed (inside its
// deadline); one past its deadline is abandoned for a kill.
func TestPairLongPromotionFeeds(t *testing.T) {
	p := newPair(t, pairSetup{activeA: true, termA: 1})
	p.steady()
	p.b.blk.block("promote")
	if res := switchover(t, p.a); !res.Accepted {
		t.Fatalf("switchover refused: %s", res.Reason)
	}
	eventually(t, 3*time.Second, "b promoting", func() bool { return p.b.c.Role() == RolePromoting })
	before, _ := p.b.wd.counts()
	time.Sleep(1500 * time.Millisecond) // half the 3-s promotion deadline
	after, _ := p.b.wd.counts()
	if after-before < 10 {
		t.Fatalf("the watchdog was fed %d times in 1.5 s of promotion", after-before)
	}
	p.b.blk.release("promote")
	eventually(t, 2*time.Second, "b active: "+p.desc(), roles(p, RoleStandby, RoleActive))
	p.check()
}

// The control socket answers its status, refuses bad requests.
func TestPairControlSocket(t *testing.T) {
	p := newPair(t, pairSetup{activeA: true, termA: 1})
	p.steady()
	var st Status
	if err := json.Unmarshal(ctl(t, p.a, http.MethodGet, "/status", ""), &st); err != nil || st.Role != RoleActive || st.Node != "a" {
		t.Fatalf("status %+v %v", st, err)
	}
	cl := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", p.a.cfg.ControlSocket)
	}}}
	resp, err := cl.Post("http://ha/maintenance", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("maintenance without on: %s", resp.Status)
	}
	if fi, err := os.Stat(p.a.cfg.ControlSocket); err != nil || fi.Mode().Perm() != 0o660 {
		t.Fatalf("socket mode %v %v", fi.Mode().Perm(), err)
	}
	// The status file is published.
	b, err := os.ReadFile(p.a.cfg.StatusFile)
	if err != nil || !strings.Contains(string(b), `"role": "active"`) {
		t.Fatalf("status file %s %v", b, err)
	}
}
