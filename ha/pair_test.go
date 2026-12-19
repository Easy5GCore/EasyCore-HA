package ha

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Easy5GCore/EasyOpen5GS/internal/hanode"
)

// Two real controllers in one process, talking over loopback UDP through a
// relay per path (so the test can cut a path), with scaled-down timers and
// fake network, data and fencing parts that share an observer.

func pairTimers() Timers {
	return Timers{
		Heartbeat:    25 * time.Millisecond,
		PeerLost:     400 * time.Millisecond,
		Liveness:     600 * time.Millisecond,
		OSPFLoss:     700 * time.Millisecond,
		UnitFail:     time.Second,
		FenceStop:    time.Second,
		LockWait:     2 * time.Second,
		StartupGrace: 1500 * time.Millisecond,
		Reconcile:    100 * time.Millisecond,
		Gap:          250 * time.Millisecond,
		Tick:         10 * time.Millisecond,
		Sense:        25 * time.Millisecond,
		Publish:      100 * time.Millisecond,
	}
}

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
	fence  *fakeFencer
	clock  *pausableClock
	cancel context.CancelFunc
	done   chan error
	alive  atomic.Bool
}

type pair struct {
	t      *testing.T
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
	p := &pair{t: t, obs: newObserver(), stopSample: make(chan struct{})}
	p.relays[pathLink] = newRelay(t, ap(rLink), ap(aLink), ap(bLink))
	p.relays[pathMgmt] = newRelay(t, ap(rMgmt), ap(aMgmt), ap(bMgmt))
	mp := netip.MustParseAddr
	nodeA := hanode.Node{ID: hanode.A, Management: aMgmt, Transit: mp("198.51.100.1"), Loopback: mp("203.0.113.1"), Link: aLink,
		Peer: hanode.Peer{ID: hanode.B, Management: rMgmt, Transit: mp("198.51.100.2"), Loopback: mp("203.0.113.2"), Link: rLink, VMID: 101}}
	nodeB := hanode.Node{ID: hanode.B, Management: bMgmt, Transit: mp("198.51.100.2"), Loopback: mp("203.0.113.2"), Link: bLink,
		Peer: hanode.Peer{ID: hanode.A, Management: rMgmt, Transit: mp("198.51.100.1"), Loopback: mp("203.0.113.1"), Link: rLink, VMID: 100}}
	p.a = p.makeNode("a", nodeA, testKey, s.activeA, s.termA, port)
	keyB := testKey
	if s.keyB != nil {
		keyB = s.keyB
	}
	p.b = p.makeNode("b", nodeB, keyB, s.activeB, s.termB, port)
	// Fencing a node powers its VM off: its controller stops, it holds nothing.
	p.a.fence.onStop = func() { p.kill(p.b); p.obs.stopped("b") }
	p.b.fence.onStop = func() { p.kill(p.a); p.obs.stopped("a") }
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
	pn := &pairNode{id: id, net: newFakeNetwork(id, p.obs), data: newFakeData(), fence: newFakeFencer("running"), clock: &pausableClock{}}
	pn.cfg = Config{
		Node: node, Key: key,
		Actions:           Actions{Network: pn.net, Data: pn.data, Fencer: pn.fence},
		Log:               quietLog().With("test_node", id),
		Timers:            pairTimers(),
		Port:              int(port),
		StateFile:         filepath.Join(dir, "state.json"),
		StatusFile:        filepath.Join(dir, "status.json"),
		ControlSocket:     filepath.Join(dir, "control.sock"),
		ActiveMarker:      filepath.Join(dir, "active"),
		SocketGID:         -1,
		AllowedUIDs:       []uint32{uint32(os.Getuid())},
		Clock:             pn.clock,
		BootID:            "boot-" + id + "-1",
		ChronySynced:      func(context.Context) (bool, error) { return true, nil },
		LocalMACs:         func() ([]string, error) { return []string{"02:00:00:00:00:0" + id}, nil },
		RestartCounterDir: filepath.Join(dir, "open5gs"),
	}
	if err := saveState(pn.cfg.StateFile, persisted{Term: term, LastActive: active}); err != nil {
		p.t.Fatal(err)
	}
	if active {
		if err := os.WriteFile(pn.cfg.ActiveMarker, nil, 0o644); err != nil {
			p.t.Fatal(err)
		}
		// It holds the service from before.
		p.obs.apply(id, RoleActive)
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

// steady waits until both nodes hear each other: a active, b standby.
func (p *pair) steady() {
	p.t.Helper()
	eventually(p.t, 3*time.Second, "a active, b standby, hearing each other", func() bool {
		sa, sb := p.a.c.Status(), p.b.c.Status()
		return sa.Role == RoleActive && sb.Role == RoleStandby && sa.Peer.Role == RoleStandby && sb.Peer.Role == RoleActive && sb.Health.OK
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
	// Refused on the standby.
	if res := switchover(t, p.b); res.Accepted {
		t.Fatal("the standby accepted a switchover")
	}
	if res := switchover(t, p.a); !res.Accepted {
		t.Fatalf("switchover refused: %s", res.Reason)
	}
	eventually(t, 2*time.Second, "b active, a standby", roles(p, RoleStandby, RoleActive))
	if p.b.c.Term() != 2 || p.b.data.count("promote:false") != 1 {
		t.Fatalf("b term %d data %v: want a non-forced promotion at term 2", p.b.c.Term(), p.b.data.Calls())
	}
	eventually(t, 2*time.Second, "b re-seeds a", func() bool { return p.b.data.count("reseed") == 1 })
	p.check()
	// And back.
	eventually(t, 2*time.Second, "a sees b active", func() bool { return p.a.c.Status().Peer.Role == RoleActive })
	if res := switchover(t, p.b); !res.Accepted {
		t.Fatalf("switchover back refused: %s", res.Reason)
	}
	eventually(t, 2*time.Second, "a active, b standby", roles(p, RoleActive, RoleStandby))
	if p.a.c.Term() != 3 {
		t.Fatalf("a term %d, want 3", p.a.c.Term())
	}
	time.Sleep(500 * time.Millisecond)
	p.check()
	for _, n := range []*pairNode{p.a, p.b} {
		if r, s := n.fence.counts(); r != 0 || s != 0 {
			t.Fatalf("%s used the hypervisor (reads %d stops %d) in a switchover", n.id, r, s)
		}
	}
}

// T2: hard failure of the active: the standby fences a running VM, or sees
// it stopped, then promotes (forced).
func TestPairT2HardFailure(t *testing.T) {
	for _, vm := range []string{"running", "stopped"} {
		t.Run("peer VM "+vm, func(t *testing.T) {
			p := newPair(t, pairSetup{activeA: true, termA: 1})
			p.steady()
			start := time.Now()
			p.kill(p.a)
			if vm == "stopped" {
				p.obs.stopped("a")
				p.b.fence.set(func(f *fakeFencer) { f.state = "stopped" })
			}
			eventually(t, 3*time.Second, "b active", func() bool { return p.b.c.Role() == RoleActive })
			// (the last heartbeat may have left up to one interval before start)
			if el := time.Since(start); el < pairTimers().PeerLost-2*pairTimers().Heartbeat {
				t.Fatalf("promoted after %s, before the peer-lost time", el)
			}
			_, stops := p.b.fence.counts()
			if (vm == "running") != (stops == 1) || stops > 1 {
				t.Fatalf("peer VM %s: %d stops", vm, stops)
			}
			if p.b.data.count("promote:true") != 1 {
				t.Fatalf("data %v: want a forced promotion", p.b.data.Calls())
			}
			p.check()
		})
	}
}

// T4: the active loses OSPF Full while the peer is Full: it demotes after
// OSPFLoss, the peer promotes on the release.
func TestPairT4OSPFLoss(t *testing.T) {
	p := newPair(t, pairSetup{activeA: true, termA: 1})
	p.steady()
	p.a.net.set(func(n *fakeNetwork) { n.ospf.Full = false })
	time.Sleep(pairTimers().OSPFLoss / 2)
	if p.a.c.Role() != RoleActive {
		t.Fatalf("demoted before the OSPF-loss time: %s", p.desc())
	}
	eventually(t, 3*time.Second, "a fault, b active", roles(p, RoleFault, RoleActive))
	if p.b.data.count("promote:false") != 1 {
		t.Fatalf("b data %v: want a non-forced promotion (a released)", p.b.data.Calls())
	}
	if _, stops := p.b.fence.counts(); stops != 0 {
		t.Fatal("b fenced a node that released")
	}
	p.check()
	p.a.net.set(func(n *fakeNetwork) { n.ospf.Full = true })
	eventually(t, 2*time.Second, "a standby again", roles(p, RoleStandby, RoleActive))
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
	if r, s := p.b.fence.counts(); r != 0 || s != 0 {
		t.Fatalf("hypervisor reads %d stops %d with one path up", r, s)
	}
	p.check()
}

// T6: the peer is dead and the hypervisor refuses (token revoked): no
// promotion, FAULT.
func TestPairT6FenceError(t *testing.T) {
	p := newPair(t, pairSetup{activeA: true, termA: 1})
	p.steady()
	p.b.fence.set(func(f *fakeFencer) { f.err = errors.New("401 authentication failure") })
	p.kill(p.a)
	eventually(t, 3*time.Second, "b fault", func() bool { return p.b.c.Role() == RoleFault })
	deadline := time.Now().Add(1500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if p.b.c.Role() == RoleActive {
			t.Fatal("promoted without fencing")
		}
		time.Sleep(5 * time.Millisecond)
	}
	st := p.b.c.Status()
	if !strings.Contains(st.FenceError, "401") || p.b.data.count("promote") != 0 {
		t.Fatalf("status %+v data %v", st, p.b.data.Calls())
	}
	if reads, _ := p.b.fence.counts(); reads < 2 {
		t.Fatalf("hypervisor read %d times: want retries", reads)
	}
}

// T8: both nodes boot together: exactly one active within the liveness
// window (the higher term, or node a on a tie).
func TestPairT8BootTogether(t *testing.T) {
	for _, tc := range []struct {
		name         string
		termA, termB uint64
		want         string
	}{
		{"tie: a", 0, 0, "a"},
		{"higher term: b", 2, 3, "b"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			p := newPair(t, pairSetup{termA: tc.termA, termB: tc.termB})
			want := roles(p, RoleActive, RoleStandby)
			if tc.want == "b" {
				want = roles(p, RoleStandby, RoleActive)
			}
			eventually(t, pairTimers().Liveness+time.Second, tc.want+" active", want)
			if el := time.Since(start); el < pairTimers().Liveness {
				t.Fatalf("a node promoted after %s, before the liveness window", el)
			}
			time.Sleep(500 * time.Millisecond)
			if !want() {
				t.Fatalf("not stable: %s", p.desc())
			}
			for _, n := range []*pairNode{p.a, p.b} {
				if _, s := n.fence.counts(); s != 0 {
					t.Fatalf("%s fenced its peer at boot", n.id)
				}
			}
			p.check()
		})
	}
}

// T12: a pair key mismatch, a paused node, restarts of the peer.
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
		for _, n := range []*pairNode{p.a, p.b} {
			if r, s := n.fence.counts(); r != 0 || s != 0 {
				t.Fatalf("%s: hypervisor reads %d stops %d on a key mismatch", n.id, r, s)
			}
		}
		p.check()
	})
	// The standby's VM is paused longer than the peer-lost time: when it
	// resumes it must not fence the active it did not hear meanwhile.
	t.Run("standby paused", func(t *testing.T) {
		p := newPair(t, pairSetup{activeA: true, termA: 1})
		p.steady()
		p.relays[pathLink].dropB.Store(true)
		p.relays[pathMgmt].dropB.Store(true)
		p.b.clock.Pause()
		time.Sleep(1 * time.Second)
		p.b.clock.Resume()
		p.relays[pathLink].dropB.Store(false)
		p.relays[pathMgmt].dropB.Store(false)
		time.Sleep(time.Second)
		if r, s := p.b.fence.counts(); r != 0 || s != 0 {
			t.Fatalf("hypervisor reads %d stops %d after a pause", r, s)
		}
		if !roles(p, RoleActive, RoleStandby)() {
			t.Fatal(p.desc())
		}
		p.check()
	})
	// The active is paused (vzdump/snapshot): the standby sees it paused at
	// the hypervisor and waits; it comes back; nothing happens.
	t.Run("active paused", func(t *testing.T) {
		p := newPair(t, pairSetup{activeA: true, termA: 1})
		p.steady()
		p.b.fence.set(func(f *fakeFencer) { f.state, f.lock = "paused", "snapshot" })
		p.relays[pathLink].dropA.Store(true)
		p.relays[pathMgmt].dropA.Store(true)
		p.a.clock.Pause()
		time.Sleep(time.Second)
		p.a.clock.Resume()
		p.relays[pathLink].dropA.Store(false)
		p.relays[pathMgmt].dropA.Store(false)
		time.Sleep(time.Second)
		reads, stops := p.b.fence.counts()
		if reads == 0 || stops != 0 {
			t.Fatalf("hypervisor reads %d stops %d: want reads (lost peer), no stop (paused)", reads, stops)
		}
		if !roles(p, RoleActive, RoleStandby)() {
			t.Fatal(p.desc())
		}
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
		// b was never primary: a restart is no reason to re-seed it.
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

// Rule 5 over the wire: both start active; the lower term (b on a tie)
// demotes at once and is re-seeded.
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
			want, winner := roles(p, RoleStandby, RoleActive), p.b
			if tc.winner == "a" {
				want, winner = roles(p, RoleActive, RoleStandby), p.a
			}
			eventually(t, time.Second, tc.winner+" alone active", want)
			eventually(t, 2*time.Second, "the winner re-seeds the loser", func() bool { return winner.data.count("reseed") == 1 })
		})
	}
}

// Maintenance mode set on one node freezes the pair: the peer's loss is
// not taken over until it is lifted (on the other node).
func TestPairMaintenanceFreeze(t *testing.T) {
	p := newPair(t, pairSetup{activeA: true, termA: 1})
	p.steady()
	var st Status
	if err := json.Unmarshal(ctl(t, p.a, http.MethodPost, "/maintenance", `{"on": true}`), &st); err != nil || !st.Maintenance {
		t.Fatalf("maintenance on: %+v %v", st, err)
	}
	eventually(t, time.Second, "b in maintenance too", func() bool { return p.b.c.Status().Maintenance })
	p.kill(p.a)
	time.Sleep(4 * pairTimers().PeerLost)
	if p.b.c.Role() != RoleStandby {
		t.Fatalf("b %s in maintenance", p.b.c.Role())
	}
	if r, s := p.b.fence.counts(); r != 0 || s != 0 {
		t.Fatalf("hypervisor reads %d stops %d in maintenance", r, s)
	}
	ctl(t, p.b, http.MethodPost, "/maintenance", `{"on": false}`)
	eventually(t, 2*time.Second, "b active after maintenance", func() bool { return p.b.c.Role() == RoleActive })
	if _, s := p.b.fence.counts(); s != 1 {
		t.Fatalf("%d stops, want 1", s)
	}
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
	var ft FenceTest
	p.a.fence.set(func(f *fakeFencer) { f.macs = []string{"02:00:00:00:00:0b"} })
	if err := json.Unmarshal(ctl(t, p.a, http.MethodPost, "/fence-test", ""), &ft); err != nil || !ft.OK {
		t.Fatalf("fence test %+v %v", ft, err)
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
