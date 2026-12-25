package ha

import (
	"context"
	"fmt"
	"io"
	"log/slog"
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

// ------------------------------------------------------------------- world

// Documentation addresses: the pair's router IDs are its transit addresses
// (testNodes), the upstream router is the transit network's DR.
var (
	testUpstream = netip.MustParseAddr("198.51.100.254")
	testFloating = []netip.Addr{netip.MustParseAddr("192.0.2.30"), netip.MustParseAddr("192.0.2.31")}
	testForeign  = netip.MustParseAddr("198.51.100.3")
)

// wnode is one router as the area's database shows it.
type wnode struct {
	lsa      bool // its router-LSA is in the database
	attached bool // two-way on the transit network (the DR lists it)
	cost     int  // its floating stubs' cost, 0 for none
	age      int  // its router-LSA's age
}

// world is the OSPF area both nodes read: what the routers see.
type world struct {
	mu      sync.Mutex
	nodes   map[netip.Addr]*wnode
	dr      bool // the upstream router is up and DR
	foreign int  // a foreign router's floating stub cost (0: none)
}

func newWorld() *world {
	a, b := testNodes()
	return &world{dr: true, nodes: map[netip.Addr]*wnode{
		a.Transit: {lsa: true, attached: true},
		b.Transit: {lsa: true, attached: true},
	}}
}

func (w *world) set(rid netip.Addr, f func(n *wnode)) {
	w.mu.Lock()
	defer w.mu.Unlock()
	f(w.nodes[rid])
}

func (w *world) get(rid netip.Addr) wnode {
	w.mu.Lock()
	defer w.mu.Unlock()
	return *w.nodes[rid]
}

func (w *world) lsdb() LSDB {
	w.mu.Lock()
	defer w.mu.Unlock()
	var db LSDB
	attached := []netip.Addr{testUpstream}
	if w.dr {
		db.Routers = append(db.Routers, RouterLSA{Router: testUpstream, Links: []RouterLink{{Type: LinkTransit, ID: testUpstream, Cost: 10}}})
	}
	add := func(rid netip.Addr, n wnode) {
		if !n.lsa {
			return
		}
		// Without a DR the transit network is a stub network.
		lsa := RouterLSA{Router: rid, Age: n.age}
		if w.dr {
			lsa.Links = append(lsa.Links, RouterLink{Type: LinkTransit, ID: testUpstream, Cost: 65535})
		}
		if n.cost > 0 {
			for _, f := range testFloating {
				lsa.Links = append(lsa.Links, RouterLink{Type: LinkStub, ID: f, Bits: 32, Cost: n.cost})
			}
		}
		db.Routers = append(db.Routers, lsa)
		if n.attached {
			attached = append(attached, rid)
		}
	}
	for rid, n := range w.nodes {
		add(rid, *n)
	}
	if w.foreign > 0 {
		add(testForeign, wnode{lsa: true, attached: true, cost: w.foreign})
	}
	if w.dr {
		db.Networks = []NetworkLSA{{ID: testUpstream, Router: testUpstream, Attached: attached}}
	}
	return db
}

// ---------------------------------------------------------------- observer

// observer is shared by the fakes of both nodes of a pair: it records who
// holds the service and flags two routed holders at once.
type observer struct {
	mu         sync.Mutex
	w          *world
	holding    map[string]netip.Addr
	violations []string
	events     []string
}

func newObserver(w *world) *observer { return &observer{w: w, holding: map[string]netip.Addr{}} }

func (o *observer) event(id string, what string, rid netip.Addr, active bool) {
	if o == nil {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.events = append(o.events, id+":"+what)
	if !active {
		delete(o.holding, id)
		return
	}
	if _, already := o.holding[id]; already {
		return // a re-assertion (reconcile), not a new holder
	}
	for other, orid := range o.holding {
		if other != id && o.w.get(orid).attached {
			o.violations = append(o.violations, fmt.Sprintf("%s became active while %s holds the service and is routed", id, other))
		}
	}
	o.holding[id] = rid
}

func (o *observer) check(t *testing.T) {
	t.Helper()
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.violations) > 0 {
		t.Fatalf("two routed holders at once: %v (events %v)", o.violations, o.events)
	}
}

// ------------------------------------------------------------------ fakes

// gateLog records the side effects the fakes made and refused.
type gateLog struct {
	mu      sync.Mutex
	made    []string
	refused []string
}

func (g *gateLog) do(ctx context.Context, what string) bool {
	err := Permit(ctx)
	g.mu.Lock()
	defer g.mu.Unlock()
	if err != nil {
		g.refused = append(g.refused, what)
		return false
	}
	g.made = append(g.made, what)
	return true
}

func (g *gateLog) Made() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.made)
}

func (g *gateLog) Refused() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return slices.Clone(g.refused)
}

// blocker makes a fake call hang until the test releases it.
type blocker struct {
	mu      sync.Mutex
	ch      map[string]chan struct{}
	waiting map[string]int
}

func (b *blocker) block(what string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ch == nil {
		b.ch, b.waiting = map[string]chan struct{}{}, map[string]int{}
	}
	b.ch[what] = make(chan struct{})
}

func (b *blocker) release(what string) {
	b.mu.Lock()
	ch := b.ch[what]
	delete(b.ch, what)
	b.mu.Unlock()
	if ch != nil {
		close(ch)
	}
}

// blocked counts the calls hanging on a block that is still in place.
func (b *blocker) blocked() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := 0
	for what := range b.ch {
		n += b.waiting[what]
	}
	return n
}

// wait hangs while what is blocked (it ignores ctx: a stuck call).
func (b *blocker) wait(what string) {
	if b == nil {
		return
	}
	b.mu.Lock()
	ch := b.ch[what]
	if ch != nil {
		b.waiting[what]++
	}
	b.mu.Unlock()
	if ch == nil {
		return
	}
	<-ch
	b.mu.Lock()
	b.waiting[what]--
	b.mu.Unlock()
}

type fakeNetwork struct {
	mu         sync.Mutex
	id         string
	rid        netip.Addr
	w          *world
	obs        *observer
	gate       *gateLog
	blk        *blocker
	health     Health
	healthErr  error
	routingErr error
	local      []netip.Addr
	guard      bool
	marker     bool
	calls      []string
	errs       map[string]error
	onActivate func(cost int)
	// guardCounts: like the real ePDG, a node that holds nothing is healthy
	// only with the egress guard on (Standby sets it).
	guardCounts bool
}

func newFakeNetwork(id string, rid netip.Addr, w *world, obs *observer, blk *blocker) *fakeNetwork {
	return &fakeNetwork{id: id, rid: rid, w: w, obs: obs, gate: &gateLog{}, blk: blk, health: Health{OK: true}, guard: true, errs: map[string]error{}}
}

func (n *fakeNetwork) rec(s string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.calls = append(n.calls, s)
	return n.errs[s]
}

func (n *fakeNetwork) Routing(context.Context) (Routing, error) {
	n.mu.Lock()
	err, local := n.routingErr, slices.Clone(n.local)
	n.mu.Unlock()
	if err != nil {
		return Routing{}, err
	}
	n.blk.wait("routing")
	dr := netip.Addr{}
	if n.w.dr {
		dr = testUpstream
	}
	return Routing{LSDB: n.w.lsdb(), Floating: slices.Clone(testFloating), Local: local, DR: dr}, nil
}

func (n *fakeNetwork) Health(_ context.Context, role Role, _ time.Duration) (Health, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	h := n.health
	if n.guardCounts && !n.guard && (role == RoleStandby || role == RoleFault) {
		h.OK, h.Detail = false, "the egress guard is off"
	}
	h.Guard = map[bool]string{true: "on", false: "off"}[n.guard]
	return h, n.healthErr
}

func (n *fakeNetwork) Guard(ctx context.Context, on bool) error {
	if err := n.rec(fmt.Sprintf("guard:%t", on)); err != nil {
		return err
	}
	if !n.gate.do(ctx, fmt.Sprintf("guard:%t", on)) {
		return Permit(ctx)
	}
	n.mu.Lock()
	n.guard = on
	n.mu.Unlock()
	return nil
}

func (n *fakeNetwork) Activate(ctx context.Context, cost int) error {
	if err := n.rec(fmt.Sprintf("activate:%d", cost)); err != nil {
		return err
	}
	n.blk.wait("activate")
	if !n.gate.do(ctx, "addresses") {
		return Permit(ctx)
	}
	n.mu.Lock()
	n.local = slices.Clone(testFloating)
	hook := n.onActivate
	n.mu.Unlock()
	n.w.set(n.rid, func(w *wnode) { w.cost, w.age = cost, 0 })
	if hook != nil {
		hook(cost)
	}
	if !n.gate.do(ctx, "target") {
		return Permit(ctx)
	}
	n.mu.Lock()
	n.marker = true
	n.mu.Unlock()
	n.obs.event(n.id, "active", n.rid, true)
	return nil
}

func (n *fakeNetwork) giveUp(ctx context.Context, what string) error {
	if err := n.rec(what); err != nil {
		return err
	}
	n.blk.wait(what)
	if !n.gate.do(ctx, what) {
		return Permit(ctx)
	}
	n.mu.Lock()
	n.guard, n.local, n.marker = true, nil, false
	n.mu.Unlock()
	n.w.set(n.rid, func(w *wnode) { w.cost = 0 })
	n.obs.event(n.id, what, n.rid, false)
	return nil
}

func (n *fakeNetwork) Standby(ctx context.Context, role Role) error {
	return n.giveUp(ctx, "standby:"+string(role))
}
func (n *fakeNetwork) Release(ctx context.Context) error { return n.giveUp(ctx, "release") }
func (n *fakeNetwork) Kill(ctx context.Context) error    { return n.giveUp(ctx, "kill") }

func (n *fakeNetwork) set(f func(n *fakeNetwork)) {
	n.mu.Lock()
	defer n.mu.Unlock()
	f(n)
}

func (n *fakeNetwork) Calls() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.calls)
}

func (n *fakeNetwork) count(prefix string) int {
	k := 0
	for _, c := range n.Calls() {
		if strings.HasPrefix(c, prefix) {
			k++
		}
	}
	return k
}

type fakeData struct {
	mu         sync.Mutex
	calls      []string
	blk        *blocker
	gate       *gateLog
	caughtUp   bool
	promoteErr error
	demoteErr  error
	followErr  error
	archiveErr error
	probeErr   error
	pos        Position
	lastPeer   Position
	enforced   []Role
	enforceOut []string
	enforceErr error
}

func newFakeData(blk *blocker) *fakeData {
	return &fakeData{caughtUp: true, blk: blk, gate: &gateLog{}}
}

func (d *fakeData) rec(s string) {
	d.mu.Lock()
	d.calls = append(d.calls, s)
	d.mu.Unlock()
}

func (d *fakeData) Promote(ctx context.Context, forced bool) error {
	d.rec(fmt.Sprintf("promote:%t", forced))
	d.blk.wait("promote")
	if !d.gate.do(ctx, "db-writable") {
		return Permit(ctx)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.promoteErr
}

func (d *fakeData) Demote(ctx context.Context) error {
	d.rec("demote")
	d.gate.do(ctx, "db-readonly")
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.demoteErr
}

func (d *fakeData) Follow(context.Context) error {
	d.rec("follow")
	d.mu.Lock()
	defer d.mu.Unlock()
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
	d.rec("reseed")
	return nil
}

func (d *fakeData) Archive(_ context.Context, reason string) (string, error) {
	d.rec("archive")
	d.mu.Lock()
	defer d.mu.Unlock()
	return "/archive/test", d.archiveErr
}

func (d *fakeData) Probe(context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.probeErr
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
	return slices.Clone(d.calls)
}

// fakeWatchdog counts the feeds.
type fakeWatchdog struct {
	mu        sync.Mutex
	notified  []string
	feeds     int
	open      bool
	openErr   error
	magicSeen bool
}

func (w *fakeWatchdog) Notify(s string) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.notified = append(w.notified, s)
	return nil
}

func (w *fakeWatchdog) OpenSoftdog() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.openErr != nil {
		return w.openErr
	}
	w.open = true
	return nil
}

func (w *fakeWatchdog) FeedSoftdog() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.open {
		w.feeds++
	}
	return nil
}

func (w *fakeWatchdog) CloseSoftdog(clean bool) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.open, w.magicSeen = false, clean
	return nil
}

func (w *fakeWatchdog) counts() (notify, softdog int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, n := range w.notified {
		if n == "WATCHDOG=1" {
			notify++
		}
	}
	return notify, w.feeds
}

// ------------------------------------------------------------- node ids

var testKey = []byte("0123456789abcdef0123456789abcdef")

// testNodes returns the identities of a pair (documentation addresses).
func testNodes() (a, b hanode.Node) {
	ip := netip.MustParseAddr
	a = hanode.Node{
		ID: hanode.A, Hostname: "core-a", UpstreamRID: testUpstream,
		Management: ip("192.0.2.1"), Transit: ip("198.51.100.1"), Loopback: ip("203.0.113.1"), Link: ip("198.51.100.129"),
		Peer: hanode.Peer{ID: hanode.B, Hostname: "core-b", Management: ip("192.0.2.2"), Transit: ip("198.51.100.2"),
			Loopback: ip("203.0.113.2"), Link: ip("198.51.100.130")},
	}
	b = hanode.Node{
		ID: hanode.B, Hostname: "core-b", UpstreamRID: testUpstream,
		Management: ip("192.0.2.2"), Transit: ip("198.51.100.2"), Loopback: ip("203.0.113.2"), Link: ip("198.51.100.130"),
		Peer: hanode.Peer{ID: hanode.A, Hostname: "core-a", Management: ip("192.0.2.1"), Transit: ip("198.51.100.1"),
			Loopback: ip("203.0.113.1"), Link: ip("198.51.100.129")},
	}
	return a, b
}

func testIdentity() string {
	a, b := testNodes()
	return IdentityHash(testFloating, testUpstream, a.Transit, b.Transit)
}

func quietLog() *slog.Logger {
	if testing.Verbose() && os.Getenv("HA_TEST_LOG") != "" {
		return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// testTimers are the production timers, but the real-time zombie wait is
// short.
func testTimers() Timers {
	t := DefaultTimers()
	t.ZombieWait = 20 * time.Millisecond
	return t
}

// ------------------------------------------------------------------- rig

// rig is one controller driven by hand with a fake clock: the test feeds
// the peer's heartbeats, shapes the world, and calls the loop's steps.
type rig struct {
	t     *testing.T
	c     *Controller
	clk   *fakeClock
	w     *world
	net   *fakeNetwork
	data  *fakeData
	wd    *fakeWatchdog
	blk   *blocker
	sysrq atomic.Int32
	dir   string
	cfg   Config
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
		r.net.rid = b.Transit
	}
}

// active is a rig resumed as the active node of term (marker, state).
func activeAt(term uint64) rigOpt {
	return func(r *rig, c *Config) {
		withState(persisted{Term: term, DataTerm: term, ServedTerm: term, LastActive: true})(r, c)
		withMarker()(r, c)
	}
}

func newRig(t *testing.T, opts ...rigOpt) *rig {
	t.Helper()
	dir := t.TempDir()
	a, b := testNodes()
	w := newWorld()
	blk := &blocker{}
	r := &rig{t: t, clk: newFakeClock(), w: w, blk: blk, wd: &fakeWatchdog{},
		data: newFakeData(blk), dir: dir, peer: b, peerBoot: "peer-boot-1"}
	r.net = newFakeNetwork("self", a.Transit, w, nil, blk)
	if err := os.MkdirAll(filepath.Join(dir, "open5gs"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		Node: a, Key: testKey,
		Actions:           Actions{Network: r.net, Data: r.data},
		Log:               quietLog(),
		Timers:            testTimers(),
		StateFile:         filepath.Join(dir, "state.json"),
		StatusFile:        filepath.Join(dir, "status.json"),
		AuditFile:         filepath.Join(dir, "audit.log"),
		FaultMarker:       filepath.Join(dir, "fault-exit"),
		ControlSocket:     "-",
		LegacyFenceFile:   "-",
		ActiveMarker:      filepath.Join(dir, "active"),
		SocketGID:         -1,
		Clock:             r.clk,
		BootID:            "boot-a",
		Seq:               func() uint64 { return uint64(time.Now().UnixNano()) },
		ChronySynced:      func(context.Context) (bool, error) { return true, nil },
		Watchdog:          r.wd,
		Sysrq:             func() error { r.sysrq.Add(1); return nil },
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
	if c.Role() == RoleActive {
		// A resumed active node holds the service in the world too.
		r.w.set(cfg.Node.Transit, func(n *wnode) { n.cost = FloatingCost(c.Term()) })
		r.net.set(func(n *fakeNetwork) { n.local, n.guard, n.marker = slices.Clone(testFloating), false, true })
	}
	return r
}

// self and peer world entries.
func (r *rig) selfW(f func(*wnode)) { r.w.set(r.cfg.Node.Transit, f) }
func (r *rig) peerW(f func(*wnode)) { r.w.set(r.peer.Transit, f) }

// peerHB is the simulated peer's heartbeat: a healthy, eligible, attached
// standby unless mod changes it.
func (r *rig) peerHB(mod func(*Heartbeat)) Heartbeat {
	r.peerSeq++
	hb := Heartbeat{Node: r.peer.ID, Boot: r.peerBoot, Seq: r.peerSeq, Role: RoleStandby, Attached: true, Eligible: true,
		CaughtUp: true, Health: Health{OK: true, Guard: "on"}, Identity: testIdentity()}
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

// settle waits (real time) until every job that is not blocked on purpose
// has finished.
func (r *rig) settle() {
	r.t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		r.c.mu.Lock()
		n := 0
		count := func(j *job) {
			if j != nil && !j.finished() {
				n++
			}
		}
		count(r.c.action)
		for _, b := range r.c.bg {
			count(b)
		}
		for _, z := range r.c.zombies {
			count(z)
		}
		r.c.mu.Unlock()
		if n <= r.blk.blocked() {
			return
		}
		if time.Now().After(deadline) {
			r.t.Fatalf("jobs did not settle (%d running, %d blocked)", n, r.blk.blocked())
		}
		time.Sleep(200 * time.Microsecond)
	}
}

// tick is one turn: the readers, then the decision loop, then the jobs it
// started, then the loop again to collect them.
func (r *rig) tick() {
	ctx := context.Background()
	r.c.readRouting(ctx)
	r.c.readHealth(ctx)
	r.c.readData(ctx)
	r.c.step()
	r.settle()
	r.c.step()
}

// run advances the clock by d in steps of 100 ms; before each step peer
// (when not nil) may deliver a heartbeat.
func (r *rig) run(d time.Duration, peer func() bool) {
	for el := time.Duration(0); el < d; el += 100 * time.Millisecond {
		r.clk.Advance(100 * time.Millisecond)
		if peer != nil {
			peer()
		}
		r.tick()
	}
}

// until runs like run until cond holds (false after d).
func (r *rig) until(d time.Duration, peer func() bool, cond func() bool) bool {
	for el := time.Duration(0); el < d; el += 100 * time.Millisecond {
		r.clk.Advance(100 * time.Millisecond)
		if peer != nil {
			peer()
		}
		r.tick()
		if cond() {
			return true
		}
	}
	return false
}

// beats returns a peer function that sends the heartbeat mod describes.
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
		r.t.Fatalf("role %s, want %s (last transition %+v, detail %q, not eligible %q)", got, want, st.LastTransition, st.Detail, st.NotEligible)
	}
}

func (r *rig) hasAlert(key string) bool {
	for _, a := range r.c.Status().Alerts {
		if a.Key == key {
			return true
		}
	}
	return false
}

func activePeer(term uint64) func(*Heartbeat) {
	return func(h *Heartbeat) {
		h.Role, h.Term, h.DataTerm, h.ServedTerm, h.Eligible = RoleActive, term, term, term, false
	}
}

// releasedPeer: the peer released the service in term.
func releasedPeer(term uint64) func(*Heartbeat) {
	return func(h *Heartbeat) {
		h.Role, h.Term, h.DataTerm, h.ServedTerm, h.Released = RoleStandby, term, term, term, true
	}
}

func indexOf(calls []string, s string) int {
	for i, c := range calls {
		if c == s {
			return i
		}
	}
	return -1
}
