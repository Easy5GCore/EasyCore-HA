package epdg

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---------------------------------------------------------------- the Net

// hostHook records the Net's control release calls among the host's events.
type hostHook struct {
	h   *host
	err error
}

func (k hostHook) ControlRelease(_ context.Context, kill bool) error {
	k.h.mu.Lock()
	defer k.h.mu.Unlock()
	k.h.events = append(k.h.events, map[bool]string{false: "hook release", true: "hook kill"}[kill])
	return k.err
}

// In dual-active the Net tells the bucket manager before it gives the
// control role up: a release before its first change, a kill first too; a
// failed hook fails the release (the controller kills then). The
// active-standby Net has no hook to call.
func TestNetControlHook(t *testing.T) {
	h, n := newHostCfg(t, aaConfig(t))
	n.hook = hostHook{h: h}
	if err := n.Activate(t.Context(), 59998); err != nil {
		t.Fatal(err)
	}
	if err := n.Release(t.Context()); err != nil {
		t.Fatal(err)
	}
	mustBefore(t, h, "hook release", "systemctl stop epdg-aaa.service")
	if err := n.Activate(t.Context(), 59997); err != nil {
		t.Fatal(err)
	}
	h.reset()
	if err := n.Kill(t.Context()); err != nil {
		t.Fatal(err)
	}
	mustBefore(t, h, "hook kill", "nft -f")

	h2, n2 := newHostCfg(t, aaConfig(t))
	n2.hook = hostHook{h: h2, err: errors.New("no tick")}
	if err := n2.Activate(t.Context(), 59998); err != nil {
		t.Fatal(err)
	}
	h2.reset()
	if err := n2.Release(t.Context()); err == nil || !strings.Contains(err.Error(), "bucket 0") || h2.count("systemctl stop") > 0 {
		t.Fatalf("a failed hook: %v, %d stops", err, h2.count("systemctl stop"))
	}

	h3, n3 := newHost(t)
	n3.hook = hostHook{h: h3}
	if err := n3.Activate(t.Context(), 59998); err != nil {
		t.Fatal(err)
	}
	if err := n3.Release(t.Context()); err != nil {
		t.Fatal(err)
	}
	if h3.count("hook") > 0 {
		t.Fatal("the active-standby Net called the hook")
	}
}

// The identity covers bucket 0 in dual-active, so the two modes agree; an
// active-standby node and the v0.6.0-aa.1 semantics name nothing extra.
func TestRoutingIdentityExtra(t *testing.T) {
	lsdb := func(h *host) {
		h.out["vtysh -c show ip ospf database router json"] = `{"routerLinkStates":{"areas":{"0.0.0.0":[{"advertisingRouter":"198.51.100.231","routerLinks":{}}]}}}`
		h.out["vtysh -c show ip ospf database network json"] = `{"networkLinkStates":{"areas":{"0.0.0.0":[]}}}`
	}
	h, n := newHostCfg(t, aaConfig(t))
	lsdb(h)
	r, err := n.Routing(t.Context())
	if err != nil || !slices.Equal(r.IdentityExtra, []netip.Addr{netip.MustParseAddr("198.51.100.30")}) ||
		!slices.Equal(r.Floating, []netip.Addr{netip.MustParseAddr("198.51.100.31")}) {
		t.Fatalf("%+v %v", r, err)
	}
	n.legacyIdentity = true
	if r, _ := n.Routing(t.Context()); len(r.IdentityExtra) != 0 {
		t.Fatalf("legacy: %v", r.IdentityExtra)
	}
	h2, n2 := newHost(t)
	lsdb(h2)
	if r, err := n2.Routing(t.Context()); err != nil || len(r.IdentityExtra) != 0 || len(r.Floating) != 2 {
		t.Fatalf("active-standby: %+v %v", r, err)
	}
}

// ---------------------------------------------------------------- rule M

// views sets each node's control view (the tests change them as they go).
type views struct {
	mu sync.Mutex
	v  map[string]ControlView
}

func (vs *views) set(id string, v ControlView) {
	vs.mu.Lock()
	vs.v[id] = v
	vs.mu.Unlock()
}

func (vs *views) of(id string) func() ControlView {
	return func() ControlView {
		vs.mu.Lock()
		defer vs.mu.Unlock()
		return vs.v[id]
	}
}

var (
	activeAS  = ControlView{Active: true, PeerHeard: true}
	standbyAS = ControlView{PeerHeard: true}
)

// zeroSim is the bucket sim with control views: b holds the control role
// and both nodes take the peer for active-standby (rule M on both, which
// isolates its rules: bucket 0, preferred by a, is b's).
func zeroSim(t *testing.T) (*simWorld, *views) {
	t.Helper()
	w := newSim(t, 11)
	vs := &views{v: map[string]ControlView{"a": standbyAS, "b": activeAS}}
	for _, n := range w.n {
		n.mopts = []BucketOption{WithControl(vs.of(string(n.node.ID)))}
	}
	w.a().boot()
	w.b().boot()
	w.until("bucket 0 on the control role's node", 60*time.Second, func() bool { return w.layout() == "b b a b" })
	return w, vs
}

func TestZeroFollowsControl(t *testing.T) {
	w, vs := zeroSim(t)
	a, b := w.a(), w.b()
	if e := b.events(EventAdopt); len(e) == 0 || !slices.ContainsFunc(e, func(e Event) bool { return e.Address == "198.51.100.30" && e.Reason == reasonControl }) {
		t.Fatalf("b's adoption of bucket 0: %+v", e)
	}
	if st := b.m.Status(); !st.Bucket0Follows || !st.ControlActive || st.PeerMode != ModeActiveStandby {
		t.Fatalf("b's status: %+v", st)
	}
	// A release of b's control role gives bucket 0 up before it returns;
	// a, not active, does not take it.
	if err := b.m.ControlRelease(t.Context(), false); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(b.held(), 0) {
		t.Fatal("bucket 0 still on b after the control release")
	}
	vs.set("b", standbyAS)
	w.run(10 * time.Second)
	if w.layout() != "- b a b" {
		t.Fatalf("layout %s", w.layout())
	}
	// a becomes active: it takes bucket 0 at once (b released it).
	vs.set("a", ControlView{Active: true, PeerHeard: true, PeerReleased: true})
	w.until("a takes bucket 0", 3*time.Second, func() bool { return w.layout() == "a b a b" })
	// b, not active and with an active-standby peer, drops a bucket 0 it
	// held; with the peer not heard (a restart) it keeps it.
	if r := w.cmd(a, Command{Kind: "move", Addr: "198.51.100.30", To: "b"}, 30*time.Second); !r.Accepted {
		t.Fatalf("move: %+v", r)
	}
	w.run(5 * time.Second)
	if w.layout() != "a b a b" {
		t.Fatalf("bucket 0 stayed on b: %s", w.layout())
	}
	// A kill of a's control role (the peer known to run active-standby):
	// bucket 0 goes on the next tick, and a does not take it again while
	// its role is still active.
	if err := a.m.ControlRelease(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	w.run(5 * time.Second)
	if w.layout() != "- b a b" {
		t.Fatalf("after a kill: layout %s", w.layout())
	}
}

// With the peer heard in dual-active the rule is off: the hook does
// nothing, bucket 0 follows the bucket rules (its preferred node).
func TestZeroRuleOffWithDualActivePeer(t *testing.T) {
	w := newSim(t, 12)
	vs := &views{v: map[string]ControlView{"a": {PeerHeard: true, PeerMode: ModeDualActive}, "b": {Active: true, PeerHeard: true, PeerMode: ModeDualActive}}}
	for _, n := range w.n {
		n.mopts = []BucketOption{WithControl(vs.of(string(n.node.ID)))}
	}
	w.startPair()
	a := w.a()
	if err := a.m.ControlRelease(t.Context(), false); err != nil || !slices.Contains(a.held(), 0) {
		t.Fatalf("the hook gave bucket 0 up: %v %v", err, a.held())
	}
	if st := a.m.Status(); st.Bucket0Follows || st.PeerMode != ModeDualActive {
		t.Fatalf("%+v", st)
	}
}

// A node whose peer is not heard yet (its controller just restarted)
// keeps the bucket 0 it holds, though it does not hold the control role.
func TestZeroKeptWhilePeerUnknown(t *testing.T) {
	w := newSim(t, 13)
	vs := &views{v: map[string]ControlView{"a": {PeerHeard: true, PeerMode: ModeDualActive}, "b": {Active: true, PeerHeard: true, PeerMode: ModeDualActive}}}
	for _, n := range w.n {
		n.mopts = []BucketOption{WithControl(vs.of(string(n.node.ID)))}
	}
	w.startPair()
	vs.set("a", ControlView{})
	w.run(10 * time.Second)
	if w.layout() != "a b a b" {
		t.Fatalf("layout %s", w.layout())
	}
	// A kill of the control role then keeps it too (the peer is likely
	// down: nobody would take it over).
	if err := w.a().m.ControlRelease(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	w.run(5 * time.Second)
	if w.layout() != "a b a b" {
		t.Fatalf("after a kill: layout %s", w.layout())
	}
}

// ---------------------------------------------------------------- retire

func TestRetire(t *testing.T) {
	w, vs := zeroSim(t)
	a, b := w.a(), w.b()
	if r := w.cmd(b, Command{Kind: "retire"}, 10*time.Second); r.Accepted || !strings.Contains(r.Reason, "control role") {
		t.Fatalf("retire on the control role's node: %+v", r)
	}
	w.addUEs(1)
	w.until("phones attached", 30*time.Second, func() bool { return w.uesOn(a, 2) == 1 })
	w.setCall(w.ue(2, 0), true)
	if r := w.cmd(a, Command{Kind: "retire"}, 10*time.Second); r.Accepted || !strings.Contains(r.Reason, "calls on 198.51.100.41") {
		t.Fatalf("retire with a call: %+v", r)
	}
	r := w.cmd(a, Command{Kind: "retire", Force: true}, 10*time.Second)
	if !r.Accepted || !slices.Equal(r.Moved, []string{"198.51.100.41"}) {
		t.Fatalf("retire: %+v", r)
	}
	w.mu.Lock()
	if a.unit || a.guardSet || len(a.routes) > 0 || fileExists(a.paths.Serving) {
		t.Errorf("after retire: serving %v, guard %v, routes %v", a.unit, a.guardSet, a.routes)
	}
	w.mu.Unlock()
	// b takes the released bucket at once (the Released signal); a stays
	// idle and refuses commands until its controller restarts.
	vs.set("b", activeAS)
	w.until("b takes a's bucket", 5*time.Second, func() bool { return w.layout() == "b b b b" })
	w.run(30 * time.Second)
	if st := a.m.Status(); !st.Retired || len(a.held()) > 0 || a.unit {
		t.Fatalf("a after retire: %+v held %v", st.Serving["a"], a.held())
	}
	if r := w.cmd(a, Command{Kind: "handback"}, 5*time.Second); r.Accepted || !strings.Contains(r.Reason, "retired") {
		t.Fatalf("a command after retire: %+v", r)
	}
}

type listRunner struct {
	table bool
	ran   []string
}

func (r *listRunner) Run(_ context.Context, name string, args ...string) (string, error) {
	r.ran = append(r.ran, name+" "+strings.Join(args, " "))
	if args[0] == "list" && !r.table {
		return "", errors.New("No such file or directory")
	}
	return "", nil
}

func TestRemoveBucketGuard(t *testing.T) {
	r := &listRunner{}
	if removed, err := RemoveBucketGuard(t.Context(), r, ""); removed || err != nil || len(r.ran) != 1 {
		t.Fatalf("no table: %v %v %v", removed, err, r.ran)
	}
	r = &listRunner{table: true}
	if removed, err := RemoveBucketGuard(t.Context(), r, ""); !removed || err != nil || r.ran[1] != "nft delete table inet easycore_epdg_buckets" {
		t.Fatalf("a table: %v %v %v", removed, err, r.ran)
	}
}
