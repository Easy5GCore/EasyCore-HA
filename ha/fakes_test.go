package ha

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Easy5GCore/EasyOpen5GS/internal/hanode"
)

// ------------------------------------------------------------------ clocks

// fakeClock is advanced by the test.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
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

// ---------------------------------------------------------------- observer

// observer is shared by the fakes of both nodes of a pair: it records who
// holds the service (ApplyRole(active) until ApplyRole(standby/fault) or a
// fencing stop) and flags two holders at once.
type observer struct {
	mu         sync.Mutex
	holding    map[string]bool
	violations []string
	events     []string
}

func newObserver() *observer { return &observer{holding: map[string]bool{}} }

func (o *observer) apply(id string, r Role) {
	if o == nil {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.events = append(o.events, id+":"+string(r))
	if r != RoleActive {
		o.holding[id] = false
		return
	}
	for other, h := range o.holding {
		if other != id && h {
			o.violations = append(o.violations, fmt.Sprintf("%s became active while %s holds the service", id, other))
		}
	}
	o.holding[id] = true
}

// stopped: the node's VM was powered off (fenced).
func (o *observer) stopped(id string) {
	if o == nil {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.events = append(o.events, id+":vm-stopped")
	o.holding[id] = false
}

func (o *observer) check(t *testing.T) {
	t.Helper()
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.violations) > 0 {
		t.Fatalf("two nodes held the service at once: %v (events %v)", o.violations, o.events)
	}
}

// ------------------------------------------------------------------ fakes

type fakeNetwork struct {
	mu       sync.Mutex
	id       string
	obs      *observer
	ospf     OSPF
	health   Health
	applyErr map[Role]error
	calls    []string
	role     Role
	cost     int
	onApply  func(role Role, cost int)
}

func newFakeNetwork(id string, obs *observer) *fakeNetwork {
	return &fakeNetwork{id: id, obs: obs, ospf: OSPF{Full: true, PeerStubsGone: true}, health: Health{OK: true}, applyErr: map[Role]error{}}
}

func (n *fakeNetwork) ApplyRole(_ context.Context, role Role, cost int) error {
	n.mu.Lock()
	n.calls = append(n.calls, fmt.Sprintf("apply:%s:%d", role, cost))
	err := n.applyErr[role]
	hook := n.onApply
	if err == nil {
		n.role, n.cost = role, cost
	}
	n.mu.Unlock()
	if err != nil {
		return err
	}
	if hook != nil {
		hook(role, cost)
	}
	n.obs.apply(n.id, role)
	return nil
}

func (n *fakeNetwork) OSPF(context.Context) (OSPF, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.ospf, nil
}

func (n *fakeNetwork) Health(context.Context, Role, time.Duration) (Health, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.health, nil
}

func (n *fakeNetwork) set(f func(n *fakeNetwork)) {
	n.mu.Lock()
	defer n.mu.Unlock()
	f(n)
}

func (n *fakeNetwork) Calls() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.calls...)
}

type fakeData struct {
	mu         sync.Mutex
	calls      []string
	log        *callLog
	caughtUp   bool
	promoteErr error
	demoteErr  error
	followErr  error
	pos        Position
	lastPeer   Position
	// Enforce: the roles asked for (not in calls: other tests compare those
	// sequences), and what the next calls report as changed.
	enforced   []Role
	enforceOut []string
	enforceErr error
}

func newFakeData() *fakeData { return &fakeData{caughtUp: true} }

func (d *fakeData) rec(s string) {
	d.calls = append(d.calls, s)
	if d.log != nil {
		d.log.add("data:" + s)
	}
}

func (d *fakeData) Promote(_ context.Context, forced bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.rec(fmt.Sprintf("promote:%t", forced))
	return d.promoteErr
}

func (d *fakeData) Demote(context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.rec("demote")
	return d.demoteErr
}

func (d *fakeData) Follow(context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.rec("follow")
	return d.followErr
}

func (d *fakeData) Enforce(_ context.Context, role Role) ([]string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.enforced = append(d.enforced, role)
	out := d.enforceOut
	d.enforceOut = nil
	return out, d.enforceErr
}

func (d *fakeData) Reseed(context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.rec("reseed")
	return nil
}

func (d *fakeData) Position(context.Context) (Position, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.pos, nil
}

func (d *fakeData) CaughtUp(_ context.Context, peer Position) (bool, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.lastPeer = peer
	return d.caughtUp, nil
}

func (d *fakeData) set(f func(d *fakeData)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	f(d)
}

func (d *fakeData) count(prefix string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	for _, c := range d.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

func (d *fakeData) Calls() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.calls...)
}

// callLog orders calls across the fakes.
type callLog struct {
	mu    sync.Mutex
	calls []string
}

func (l *callLog) add(s string) {
	l.mu.Lock()
	l.calls = append(l.calls, s)
	l.mu.Unlock()
}

func (l *callLog) all() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.calls...)
}

type fakeFencer struct {
	mu        sync.Mutex
	state     string
	lock      string
	err       error
	stopErr   error
	afterStop string // the state after a stop (default "stopped")
	reads     int
	stops     int
	onStop    func()
	vmid      int
	macs      []string
}

func newFakeFencer(state string) *fakeFencer { return &fakeFencer{state: state, vmid: 101} }

func (f *fakeFencer) PeerState(context.Context) (string, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads++
	if f.err != nil {
		return "", "", f.err
	}
	return f.state, f.lock, nil
}

func (f *fakeFencer) StopPeer(context.Context, time.Duration) error {
	f.mu.Lock()
	f.stops++
	err := f.stopErr
	hook := f.onStop
	if err == nil {
		f.state = "stopped"
		if f.afterStop != "" {
			f.state = f.afterStop
		}
		f.lock = ""
	}
	f.mu.Unlock()
	if err == nil && hook != nil {
		hook()
	}
	return err
}

func (f *fakeFencer) PeerVMID() int { return f.vmid }

func (f *fakeFencer) PeerMACs(context.Context) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	return f.macs, nil
}

func (f *fakeFencer) set(fn func(f *fakeFencer)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	fn(f)
}

func (f *fakeFencer) counts() (reads, stops int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reads, f.stops
}

// ------------------------------------------------------------- node ids

var testKey = []byte("0123456789abcdef0123456789abcdef")

// testNodes returns the identities of a pair (documentation addresses).
func testNodes() (a, b hanode.Node) {
	ip := netip.MustParseAddr
	a = hanode.Node{
		ID: hanode.A, Hostname: "core-a",
		Management: ip("192.0.2.1"), Transit: ip("198.51.100.1"), Loopback: ip("203.0.113.1"), Link: ip("198.51.100.129"),
		Peer: hanode.Peer{ID: hanode.B, Hostname: "core-b", Management: ip("192.0.2.2"), Transit: ip("198.51.100.2"),
			Loopback: ip("203.0.113.2"), Link: ip("198.51.100.130"), VMID: 101},
	}
	b = hanode.Node{
		ID: hanode.B, Hostname: "core-b",
		Management: ip("192.0.2.2"), Transit: ip("198.51.100.2"), Loopback: ip("203.0.113.2"), Link: ip("198.51.100.130"),
		Peer: hanode.Peer{ID: hanode.A, Hostname: "core-a", Management: ip("192.0.2.1"), Transit: ip("198.51.100.1"),
			Loopback: ip("203.0.113.1"), Link: ip("198.51.100.129"), VMID: 100},
	}
	return a, b
}

func quietLog() *slog.Logger {
	if testing.Verbose() && os.Getenv("HA_TEST_LOG") != "" {
		return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// ------------------------------------------------------------------- rig

// rig is one controller driven by hand with a fake clock: the test feeds
// the peer's heartbeats and calls the loop's steps.
type rig struct {
	t      *testing.T
	c      *Controller
	clk    *fakeClock
	net    *fakeNetwork
	data   *fakeData
	fence  *fakeFencer
	dir    string
	cfg    Config
	chrony bool
	cmu    sync.Mutex
	// The simulated peer.
	peer     hanode.Node
	peerBoot string
	peerSeq  uint64
}

type rigOpt func(*rig, *Config)

func withMarker() rigOpt {
	return func(r *rig, c *Config) {
		if err := os.WriteFile(c.ActiveMarker, nil, 0o644); err != nil {
			r.t.Fatal(err)
		}
	}
}

func withState(p persisted) rigOpt {
	return func(r *rig, c *Config) {
		if err := saveState(c.StateFile, p); err != nil {
			r.t.Fatal(err)
		}
	}
}

func asNodeB() rigOpt {
	return func(r *rig, c *Config) {
		a, b := testNodes()
		c.Node, r.peer = b, a
		c.BootID = "boot-b"
	}
}

func newRig(t *testing.T, opts ...rigOpt) *rig {
	t.Helper()
	dir := t.TempDir()
	a, b := testNodes()
	r := &rig{t: t, clk: newFakeClock(), net: newFakeNetwork("self", nil), data: newFakeData(),
		fence: newFakeFencer("running"), dir: dir, chrony: true, peer: b, peerBoot: "peer-boot-1"}
	if err := os.MkdirAll(filepath.Join(dir, "open5gs"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		Node: a, Key: testKey,
		Actions:       Actions{Network: r.net, Data: r.data, Fencer: r.fence},
		Log:           quietLog(),
		StateFile:     filepath.Join(dir, "state.json"),
		StatusFile:    filepath.Join(dir, "status.json"),
		ControlSocket: "-",
		ActiveMarker:  filepath.Join(dir, "active"),
		SocketGID:     -1,
		Clock:         r.clk,
		BootID:        "boot-a",
		Seq:           func() uint64 { return uint64(time.Now().UnixNano()) },
		ChronySynced: func(context.Context) (bool, error) {
			r.cmu.Lock()
			defer r.cmu.Unlock()
			return r.chrony, nil
		},
		LocalMACs:         func() ([]string, error) { return []string{"02:00:00:00:00:0a"}, nil },
		RestartCounterDir: filepath.Join(dir, "open5gs"),
	}
	for _, o := range opts {
		o(r, &cfg)
	}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r.c, r.cfg = c, c.cfg
	return r
}

func (r *rig) setChrony(ok bool) {
	r.cmu.Lock()
	r.chrony = ok
	r.cmu.Unlock()
}

// peerHB is the simulated peer's heartbeat: a healthy standby unless mod
// changes it.
func (r *rig) peerHB(mod func(*Heartbeat)) Heartbeat {
	r.peerSeq++
	hb := Heartbeat{Node: r.peer.ID, Boot: r.peerBoot, Seq: r.peerSeq, Role: RoleStandby,
		OSPF: OSPF{Full: true}, Health: Health{OK: true}, Chrony: true, MACs: []string{"02:00:00:00:00:0b"}}
	if mod != nil {
		mod(&hb)
	}
	return hb
}

// deliver hands a heartbeat to the controller on the given paths (both
// when none is given), sealed with key (the pair key when nil).
func (r *rig) deliver(hb Heartbeat, key []byte, paths ...path) {
	r.t.Helper()
	if key == nil {
		key = testKey
	}
	pkt, err := seal(key, hb)
	if err != nil {
		r.t.Fatal(err)
	}
	if len(paths) == 0 {
		paths = []path{pathLink, pathMgmt}
	}
	for _, p := range paths {
		r.c.receive(p, r.c.paths[p].peer.Addr(), pkt)
	}
}

// tick is one turn: the sensors, then the decision loop.
func (r *rig) tick() {
	r.c.senseOnce(context.Background())
	r.c.step(context.Background())
}

// run advances the clock by d in steps of 100 ms; before each step peer
// (when not nil) may deliver a heartbeat (it returns false for silence).
func (r *rig) run(d time.Duration, peer func() bool) {
	for el := time.Duration(0); el < d; el += 100 * time.Millisecond {
		r.clk.Advance(100 * time.Millisecond)
		if peer != nil {
			peer()
		}
		r.tick()
	}
}

// beats returns a peer function that sends the heartbeat mod describes,
// on the given paths.
func (r *rig) beats(mod func(*Heartbeat), paths ...path) func() bool {
	return func() bool {
		r.deliver(r.peerHB(mod), nil, paths...)
		return true
	}
}

func (r *rig) wantRole(want Role) {
	r.t.Helper()
	if got := r.c.Role(); got != want {
		st := r.c.Status()
		r.t.Fatalf("role %s, want %s (last transition %+v, detail %q)", got, want, st.LastTransition, st.Detail)
	}
}

// waitAsync waits for the jobs beside the loop (reseed, follow).
func (r *rig) waitAsync() { r.c.asyncWG.Wait() }

func activePeer(term uint64) func(*Heartbeat) {
	return func(h *Heartbeat) { h.Role, h.Term, h.LastActive = RoleActive, term, true }
}

func indexOf(calls []string, s string) int {
	for i, c := range calls {
		if c == s {
			return i
		}
	}
	return -1
}

var errTest = errors.New("test failure")
