package ha

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

func isActive(r *rig) func() bool { return func() bool { return r.c.Role() == RoleActive } }

func isFault(r *rig) func() bool { return func() bool { return r.c.Role() == RoleFault } }

// wantFault: the node passes through FAULT within d.
func (r *rig) wantFault(d time.Duration, peer func() bool) {
	r.t.Helper()
	if !r.until(d, peer, isFault(r)) {
		r.wantRole(RoleFault)
	}
}

// standbyBehind is node a as the standby of an active peer b in term 1:
// the peer's stubs are routed, everything is caught up.
func standbyBehind(t *testing.T, opts ...rigOpt) *rig {
	t.Helper()
	r := newRig(t, append([]rigOpt{withState(persisted{Term: 1, PeerTerm: 1, ServedTerm: 1, DataTerm: 1})}, opts...)...)
	r.peerW(func(n *wnode) { n.cost = FloatingCost(1) })
	r.run(time.Second, r.beats(activePeer(1)))
	r.wantRole(RoleStandby)
	if !r.c.Status().Eligible {
		t.Fatalf("the standby is not eligible: %s", r.c.Status().NotEligible)
	}
	return r
}

func TestBootIsStandby(t *testing.T) {
	r := newRig(t)
	r.wantRole(RoleStandby)
	r.tick()
	if r.net.count("standby:standby") != 1 || r.net.count("activate") != 0 {
		t.Fatalf("a booting node must only make sure it holds nothing: %v", r.net.Calls())
	}
}

func TestResumeActiveFromMarker(t *testing.T) {
	r := newRig(t, activeAt(4))
	r.wantRole(RoleActive)
	r.run(time.Second, r.beats(nil))
	r.wantRole(RoleActive)
	if r.net.count("activate:59996") == 0 || r.data.count("promote") != 0 {
		t.Fatalf("the resumed active must reconcile with its cost, not promote again: %v %v", r.net.Calls(), r.data.Calls())
	}
}

// After a fault exit the controller starts FAULT whatever the marker says,
// gives everything up, and clears the marker once it holds nothing.
func TestFaultExitStartsFault(t *testing.T) {
	r := newRig(t, activeAt(3), func(r *rig, c *Config) {
		if err := os.WriteFile(c.FaultMarker, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	})
	r.wantRole(RoleFault)
	r.run(time.Second, r.beats(nil))
	if r.net.count("standby:fault") == 0 || r.data.count("demote") == 0 {
		t.Fatalf("a fault exit must give everything up: %v %v", r.net.Calls(), r.data.Calls())
	}
	if _, err := os.Stat(r.cfg.FaultMarker); !os.IsNotExist(err) {
		t.Fatal("the fault marker was not cleared after a clean reconcile")
	}
	r.run(time.Second, r.beats(nil))
	r.wantRole(RoleStandby)
}

// Switchover (D5 on the peer, Gone by release here): no promotion while the
// peer's stubs are still routed, then the short release Confirm, then the term and cost.
func TestPromoteOnRelease(t *testing.T) {
	r := standbyBehind(t)
	start := r.clk.Now() // the peer's stubs are still in the LSDB (LSA throttle)
	if !r.until(10*time.Second, r.beats(releasedPeer(1)), isActive(r)) {
		r.wantRole(RoleActive)
	}
	if el := r.clk.Now().Sub(start); el < releaseConfirm || el > releaseConfirm+time.Second {
		t.Fatalf("promoted %s after X held, want the release Confirm (%s)", el, releaseConfirm)
	}
	if r.c.Term() != 2 || r.w.get(r.cfg.Node.Transit).cost != FloatingCost(2) {
		t.Fatalf("term %d, announced cost %d", r.c.Term(), r.w.get(r.cfg.Node.Transit).cost)
	}
	calls := r.net.Calls()
	if g, a := indexOf(calls, "guard:false"), indexOf(calls, "activate:59998"); g < 0 || a < 0 || g > a {
		t.Fatalf("the guard must go off just before the addresses: %v", calls)
	}
	if r.data.count("promote:false") != 1 {
		t.Fatalf("a released, attached peer: graceful database promotion: %v", r.data.Calls())
	}
	st, _ := ReadState(r.cfg.StateFile)
	if st.Term != 2 || st.DataTerm != 2 {
		t.Fatalf("persisted %+v", st)
	}
}

// A release waives PeerHolds only: the stale stub does not delay the
// promotion beyond the release Confirm.
func TestReleaseStaleStubPromotesFast(t *testing.T) {
	r := standbyBehind(t)
	start := r.clk.Now()
	if !r.until(3*time.Second, r.beats(releasedPeer(1)), isActive(r)) {
		r.wantRole(RoleActive)
	}
	if el := r.clk.Now().Sub(start); el > 2*time.Second {
		t.Fatalf("promoted %s after the release with a stale stub, want within 2 s", el)
	}
}

// A Released from before a term this node served is stale (this node took
// over, then gave the service back before the peer heard of the takeover):
// no trigger, the stale stub keeps holding; the peer's release of a newer
// term still promotes at once.
func TestStaleReleaseIgnored(t *testing.T) {
	r := newRig(t, withState(persisted{Term: 2, PeerTerm: 1, ServedTerm: 2, DataTerm: 2, ReleasedAt: 2}))
	r.peerW(func(n *wnode) { n.cost = FloatingCost(1) })
	r.run(5*time.Second, r.beats(releasedPeer(1)))
	r.wantRole(RoleStandby)
	if !r.until(3*time.Second, r.beats(releasedPeer(3)), isActive(r)) {
		r.wantRole(RoleActive)
	}
}

// Without the Released flag the full X holds: a stub keeps the standby from
// promoting on a lost-hold peer; once the stub is gone it promotes.
func TestNoReleaseKeepsFullX(t *testing.T) {
	r := standbyBehind(t)
	lost := func(h *Heartbeat) { h.Role, h.Term, h.LostHold = RoleStandby, 1, true }
	r.run(10*time.Second, r.beats(lost))
	r.wantRole(RoleStandby)
	r.peerW(func(n *wnode) { n.cost = 0 })
	if !r.until(10*time.Second, r.beats(lost), isActive(r)) {
		r.wantRole(RoleActive)
	}
}

// A Released flag whose heartbeat signature fails is ignored.
func TestForgedReleaseIgnored(t *testing.T) {
	r := standbyBehind(t)
	for i := 0; i < 50; i++ {
		r.clk.Advance(100 * time.Millisecond)
		r.deliver(r.peerHB(releasedPeer(1)), []byte("wrong-key-wrong-key-wrong-key-00"))
		r.deliver(r.peerHB(activePeer(1)), nil)
		r.tick()
	}
	if got := r.c.Role(); got == RoleActive || got == RolePromoting {
		t.Fatalf("a forged release promoted: %s", got)
	}
}

// Confirm runs over the conjunction: a 4-s stall of the active (silent and
// dropped by the routers) never promotes.
func TestShortStallNeverPromotes(t *testing.T) {
	r := standbyBehind(t)
	r.peerW(func(n *wnode) { n.attached = false })
	r.run(4*time.Second, nil)
	r.peerW(func(n *wnode) { n.attached = true })
	r.run(10*time.Second, r.beats(activePeer(1)))
	r.wantRole(RoleStandby)
	if r.data.count("promote") != 0 {
		t.Fatal("promoted on a 4-s stall")
	}
}

// Gone by loss promotes only with X: a silent but routed peer is never
// taken over ("peer silent but routed").
func TestLostPeerWaitsForX(t *testing.T) {
	r := standbyBehind(t)
	r.run(20*time.Second, nil)
	r.wantRole(RoleStandby)
	if !r.hasAlert("peer-silent-routed") {
		t.Fatal("no peer-silent-routed alert")
	}
	r.peerW(func(n *wnode) { n.attached = false }) // the DR dropped it
	if !r.until(8*time.Second, nil, isActive(r)) {
		r.wantRole(RoleActive)
	}
	if r.data.count("promote:true") != 1 {
		t.Fatalf("a lost, unattached peer: forced database promotion: %v", r.data.Calls())
	}
}

// V4: an ACTIVE peer that is heard but not a routed holder (a wedged ospfd,
// lost stubs) is Gone after PeerDetached counted while this node is
// attached.
func TestGoneHeardActiveNotRouted(t *testing.T) {
	r := standbyBehind(t)
	r.peerW(func(n *wnode) { n.attached = false })
	r.run(29*time.Second, r.beats(activePeer(1)))
	r.wantRole(RoleStandby)
	start := r.clk.Now()
	if !r.until(10*time.Second, r.beats(activePeer(1)), isActive(r)) {
		r.wantRole(RoleActive)
	}
	if el := r.clk.Now().Sub(start); el < 6*time.Second {
		t.Fatalf("promoted %s after the detach clause held", el)
	}
}

// Maintenance freezes Gone: the active's FRR stopped during maintenance
// (an upgrade) does not count. Turning maintenance off gives the active the
// full PeerDetached window to announce again; only then is it Gone.
func TestMaintenanceFreezesGone(t *testing.T) {
	setMaint := func(r *rig, on bool) {
		r.c.mu.Lock()
		r.c.setMaintenanceLocked(on, r.clk.Now())
		r.c.mu.Unlock()
	}
	// The active announces again 20 s after maintenance off: no failover.
	r := standbyBehind(t)
	setMaint(r, true)
	r.peerW(func(n *wnode) { n.attached = false }) // FRR stopped on the active
	r.run(2*time.Minute, r.beats(activePeer(1)))
	r.wantRole(RoleStandby)
	setMaint(r, false)
	r.run(20*time.Second, r.beats(activePeer(1)))
	r.wantRole(RoleStandby)
	if trig := r.c.Status().Trigger; trig != "" {
		t.Fatalf("trigger %q 20 s after maintenance off", trig)
	}
	r.peerW(func(n *wnode) { n.attached = true })
	r.run(time.Minute, r.beats(activePeer(1)))
	r.wantRole(RoleStandby)
	if r.data.count("promote") != 0 {
		t.Fatal("promoted over an active that announced again within the window")
	}
	// The active does not come back: Gone after PeerDetached from maintenance off, then Confirm.
	r = standbyBehind(t)
	setMaint(r, true)
	r.peerW(func(n *wnode) { n.attached = false })
	r.run(2*time.Minute, r.beats(activePeer(1)))
	setMaint(r, false)
	off := r.clk.Now()
	if !r.until(time.Minute, r.beats(activePeer(1)), isActive(r)) {
		r.wantRole(RoleActive)
	}
	if el := r.clk.Now().Sub(off); el < 36*time.Second {
		t.Fatalf("promoted %s after maintenance off: the maintenance time counted", el)
	}
}

// Maintenance freezes D4: a check that failed through maintenance (OSPF
// readings unknown while the operator stopped FRR) counts from its end; the
// active does not give the service up at once when it is turned off.
func TestMaintenanceFreezesD4(t *testing.T) {
	r := newRig(t, activeAt(2))
	r.run(time.Second, r.beats(nil)) // FRR ran: the pair identity is known
	r.c.mu.Lock()
	r.c.setMaintenanceLocked(true, r.clk.Now())
	r.c.mu.Unlock()
	r.net.set(func(n *fakeNetwork) { n.routingErr = errors.New("vtysh: connection refused") }) // FRR stopped
	r.run(2*time.Minute, r.beats(nil))
	r.wantRole(RoleActive)
	r.c.mu.Lock()
	r.c.setMaintenanceLocked(false, r.clk.Now())
	r.c.mu.Unlock()
	r.run(50*time.Second, r.beats(nil))
	r.wantRole(RoleActive)
	if r.net.count("release") != 0 {
		t.Fatalf("D4 fired within UnitFail of maintenance off: %v", r.net.Calls())
	}
	// Still unknown a full UnitFail after maintenance off: D4, with the whole time in its text.
	var logs bytes.Buffer
	r.c.mu.Lock()
	r.c.log = slog.New(slog.NewTextHandler(&logs, nil))
	r.c.mu.Unlock()
	r.run(15*time.Second, r.beats(nil))
	if r.c.Role() == RoleActive || r.net.count("release") != 1 {
		t.Fatalf("OSPF unknown for UnitFail after maintenance must be D4 (release): %v", r.net.Calls())
	}
	if !strings.Contains(logs.String(), "D4 unhealthy: OSPF readings unknown for 3m") {
		t.Fatalf("the D4 reason does not give the whole time: %s", logs.String())
	}
}

// A heard PROMOTING peer (a slow database promotion) is never Gone by the
// detach clause: its own deadline bounds it.
func TestPromotingPeerNotGone(t *testing.T) {
	r := newRig(t, withState(persisted{Term: 1, PeerTerm: 1, ServedTerm: 1, DataTerm: 1}))
	r.run(time.Minute, r.beats(func(h *Heartbeat) { h.Role, h.Term = RolePromoting, 2 }))
	r.wantRole(RoleStandby)
	if r.data.count("promote") != 0 {
		t.Fatal("took over from a peer still promoting")
	}
}

// Idle with an unheard peer: node a after StartupGrace (60 s) + Confirm,
// node b after 90 s + Confirm.
func TestIdleStartupGraceStagger(t *testing.T) {
	for _, tc := range []struct {
		name  string
		opts  []rigOpt
		grace time.Duration
	}{{"a", nil, 60 * time.Second}, {"b", []rigOpt{asNodeB()}, 90 * time.Second}} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t, tc.opts...)
			r.run(tc.grace, nil)
			r.wantRole(RoleStandby)
			if !r.until(7*time.Second, nil, isActive(r)) {
				r.wantRole(RoleActive)
			}
		})
	}
}

// Both heard idle: the first-ranked node promotes after Liveness + Confirm;
// the other waits unless the first-ranked one is not eligible.
func TestIdleRanking(t *testing.T) {
	a := newRig(t)
	if !a.until(22*time.Second, a.beats(nil), isActive(a)) {
		a.wantRole(RoleActive)
	}
	b := newRig(t, asNodeB())
	b.run(40*time.Second, b.beats(nil))
	b.wantRole(RoleStandby)
	b2 := newRig(t, asNodeB())
	if !b2.until(22*time.Second, b2.beats(func(h *Heartbeat) { h.Eligible = false }), isActive(b2)) {
		b2.wantRole(RoleActive)
	}
	// A higher data term ranks first, whatever the node.
	b3 := newRig(t, asNodeB(), withState(persisted{Term: 3, DataTerm: 3, ServedTerm: 3}))
	if !b3.until(22*time.Second, b3.beats(func(h *Heartbeat) { h.Term, h.DataTerm, h.ServedTerm = 2, 2, 2 }), isActive(b3)) {
		b3.wantRole(RoleActive)
	}
}

// Not attached, or an unknown routing reading: never exclusive, never a
// promotion.
func TestNoAttachNoPromotion(t *testing.T) {
	r := newRig(t)
	r.selfW(func(n *wnode) { n.attached = false })
	r.run(2*time.Minute, nil)
	r.wantRole(RoleStandby)
	u := newRig(t)
	u.net.set(func(n *fakeNetwork) { n.routingErr = errors.New("vtysh: ospfd is not running") })
	u.run(2*time.Minute, nil)
	u.wantRole(RoleStandby)
	if r.data.count("promote")+u.data.count("promote") != 0 {
		t.Fatal("promoted without attachment")
	}
}

// Critic scenario: the upstream router restarts, so there is no DR. Both
// nodes read "not attached": nobody promotes, D3 cannot fire; a node that
// re-attaches 10 s before the other fires nothing.
func TestUpstreamRestartNoDR(t *testing.T) {
	act := newRig(t, activeAt(2))
	sb := newRig(t, asNodeB(), withState(persisted{Term: 2, PeerTerm: 2, ServedTerm: 2, DataTerm: 2}))
	sb.peerW(func(n *wnode) { n.cost = FloatingCost(2) })
	for _, r := range []*rig{act, sb} {
		r.run(time.Second, r.beats(func(h *Heartbeat) {
			if r == sb {
				activePeer(2)(h)
			}
		}))
	}
	notAttached := func(h *Heartbeat) { h.Attached = false }
	act.w.dr, sb.w.dr = false, false
	act.run(90*time.Second, act.beats(notAttached))
	sb.run(90*time.Second, sb.beats(func(h *Heartbeat) { activePeer(2)(h); h.Attached = false }))
	// The DR is back; the peer re-attaches 10 s before this node.
	act.w.dr, sb.w.dr = true, true
	act.selfW(func(n *wnode) { n.attached = false })
	sb.peerW(func(n *wnode) { n.attached = false })
	act.run(10*time.Second, act.beats(nil))
	sb.run(10*time.Second, sb.beats(activePeer(2)))
	act.selfW(func(n *wnode) { n.attached = true })
	sb.peerW(func(n *wnode) { n.attached = true })
	act.run(30*time.Second, act.beats(nil))
	sb.run(30*time.Second, sb.beats(activePeer(2)))
	act.wantRole(RoleActive)
	sb.wantRole(RoleStandby)
	if act.net.count("kill")+sb.data.count("promote") != 0 {
		t.Fatalf("an upstream restart caused a demotion or a promotion: %v %v", act.net.Calls(), sb.data.Calls())
	}
}

// D1: the peer is a routed holder with a lower cost (a newer term); equal
// costs: node b gives way.
func TestD1Outranked(t *testing.T) {
	r := newRig(t, activeAt(2))
	r.peerW(func(n *wnode) { n.cost = FloatingCost(3) })
	r.wantFault(time.Second, nil)
	if r.net.count("kill") != 1 || r.net.count("release") != 0 {
		t.Fatalf("D1 must kill: %v", r.net.Calls())
	}
	eqA := newRig(t, activeAt(2))
	eqA.peerW(func(n *wnode) { n.cost = FloatingCost(2) })
	eqA.run(time.Second, nil)
	eqA.wantRole(RoleActive)
	eqB := newRig(t, asNodeB(), activeAt(2))
	eqB.peerW(func(n *wnode) { n.cost = FloatingCost(2) })
	eqB.wantFault(time.Second, nil)
}

// A foreign holder blocks X and alerts, but never triggers D1.
func TestForeignHolder(t *testing.T) {
	act := newRig(t, activeAt(2))
	act.w.foreign = 10
	act.run(3*time.Second, act.beats(nil))
	act.wantRole(RoleActive)
	if !act.hasAlert("foreign-holder") {
		t.Fatal("no foreign-holder alert")
	}
	sb := standbyBehind(t)
	sb.w.foreign = 10
	sb.peerW(func(n *wnode) { n.attached = false })
	sb.run(30*time.Second, nil)
	sb.wantRole(RoleStandby)
	if sb.data.count("promote") != 0 {
		t.Fatal("promoted while a foreign router announces the floating addresses")
	}
}

// D2: the peer heard ACTIVE with a higher term (equal: node b).
func TestD2DualActive(t *testing.T) {
	r := newRig(t, activeAt(2))
	r.run(time.Second, r.beats(activePeer(1)))
	r.wantRole(RoleActive)
	r.wantFault(time.Second, r.beats(activePeer(3)))
	if r.net.count("kill") != 1 {
		t.Fatalf("D2 must kill: %v", r.net.Calls())
	}
}

// Critic scenario: a paused old active resumes after the peer took over: it
// changes nothing but gives up (kill) on the first heartbeat or LSDB
// reading, guard first.
func TestPausedOldActiveResumes(t *testing.T) {
	r := newRig(t, activeAt(2))
	r.run(time.Second, r.beats(nil))
	activates := r.net.count("activate")
	r.clk.Advance(2 * time.Minute) // paused
	r.peerW(func(n *wnode) { n.cost = FloatingCost(3) })
	r.deliver(r.peerHB(activePeer(3)), nil)
	r.tick()
	r.wantRole(RoleFault)
	if r.net.count("activate") != activates || r.net.count("kill") != 1 {
		t.Fatalf("the resumed node must only kill: %v", r.net.Calls())
	}
}

// D3: not attached for IsoDemote while the peer is heard, attached and
// healthy; without such a peer it only reports isolated.
func TestD3Isolated(t *testing.T) {
	r := newRig(t, activeAt(2))
	r.selfW(func(n *wnode) { n.attached = false })
	r.run(29*time.Second, r.beats(nil))
	r.wantRole(RoleActive)
	r.wantFault(2*time.Second, r.beats(nil))
	if r.net.count("kill") != 1 {
		t.Fatalf("D3 must kill: %v", r.net.Calls())
	}
	alone := newRig(t, activeAt(2))
	alone.selfW(func(n *wnode) { n.attached = false })
	alone.run(time.Minute, alone.beats(func(h *Heartbeat) { h.Attached = false }))
	alone.wantRole(RoleActive)
	if !alone.c.Status().Isolated || !alone.hasAlert("isolated") {
		t.Fatal("an active node detached for over a minute must report isolated")
	}
}

// D4: a critical check failing for its window while the peer can take
// over: release (not kill), FAULT, FlapHold recorded.
func TestD4Unhealthy(t *testing.T) {
	r := newRig(t, activeAt(2))
	r.net.set(func(n *fakeNetwork) {
		n.health = Health{Failing: []string{"open5gs-amfd.service"}, Detail: "not active"}
	})
	r.run(2*time.Second, r.beats(func(h *Heartbeat) { h.Eligible = false }))
	r.wantRole(RoleActive) // the peer cannot take over
	r.run(2*time.Second, r.beats(func(h *Heartbeat) { h.HealthDemoted = true }))
	r.wantRole(RoleActive) // FlapHold
	r.run(2*time.Second, r.beats(nil))
	r.wantRole(RoleFault)
	if r.net.count("release") != 1 || r.net.count("kill") != 0 {
		t.Fatalf("D4 must release: %v", r.net.Calls())
	}
	if hb := r.c.heartbeat(); !hb.Released || !hb.HealthDemoted {
		t.Fatalf("heartbeat %+v: want released, health-demoted", hb)
	}
	m := newRig(t, activeAt(2))
	m.c.mu.Lock()
	m.c.st.Maintenance = true
	m.c.mu.Unlock()
	m.net.set(func(n *fakeNetwork) { n.health = Health{Failing: []string{"x"}} })
	m.run(5*time.Second, m.beats(nil))
	m.wantRole(RoleActive)
}

// T25 / V5: FRR stopped on the active in maintenance for 2 min: the
// readings are unknown, the watchdogs keep being fed, nothing demotes.
// Outside maintenance the unknown readings are a D4 matter after UnitFail.
func TestOSPFUnknownOnActive(t *testing.T) {
	r := newRig(t, activeAt(2))
	r.c.mu.Lock()
	r.c.st.Maintenance = true
	r.c.mu.Unlock()
	r.net.set(func(n *fakeNetwork) { n.routingErr = errors.New("vtysh: connection refused") })
	for range 1200 {
		r.clk.Advance(100 * time.Millisecond)
		r.deliver(r.peerHB(nil), nil)
		r.tick()
		r.c.supervise()
		if wd := r.c.Status().Watchdog; !wd.Feeding {
			t.Fatalf("the watchdogs starved with FRR stopped: %s", wd.Starved)
		}
	}
	r.wantRole(RoleActive)
	r.net.set(func(n *fakeNetwork) { n.routingErr = nil })
	r.run(time.Second, r.beats(nil))

	o := newRig(t, activeAt(2))
	o.run(time.Second, o.beats(nil)) // FRR ran: the pair identity is known
	o.net.set(func(n *fakeNetwork) { n.routingErr = errors.New("vtysh: connection refused") })
	o.run(59*time.Second, o.beats(nil))
	o.wantRole(RoleActive)
	o.run(3*time.Second, o.beats(nil))
	if o.c.Role() == RoleActive || o.net.count("release") != 1 {
		t.Fatalf("OSPF unknown for UnitFail must be D4 (release): %v", o.net.Calls())
	}
}

// V1: the active's own router-LSA must carry its floating /32s at exactly
// 60000 - term; the reconcile restores it (logged, alerted); if it stays
// wrong for 30 s it is critical (D4).
func TestOwnCostInvariant(t *testing.T) {
	var logs bytes.Buffer
	r := newRig(t, activeAt(2))
	r.c.log = slog.New(slog.NewTextHandler(&logs, nil))
	r.run(time.Second, r.beats(nil))
	r.selfW(func(n *wnode) { n.cost = 10 }) // FRR restarted with a default cost
	r.run(6*time.Second, r.beats(nil))
	if got := r.w.get(r.cfg.Node.Transit).cost; got != FloatingCost(2) {
		t.Fatalf("the reconcile did not restore the cost: %d", got)
	}
	if !strings.Contains(logs.String(), "floating OSPF cost corrected") {
		t.Fatalf("the correction was not logged:\n%s", logs.String())
	}
	r.wantRole(RoleActive)
	// FRR keeps announcing the wrong cost: critical after 30 s.
	r.net.set(func(n *fakeNetwork) { n.onActivate = func(int) { r.selfW(func(w *wnode) { w.cost = 10 }) } })
	r.selfW(func(n *wnode) { n.cost = 10 })
	r.run(25*time.Second, r.beats(nil))
	r.wantRole(RoleActive)
	if !r.hasAlert("own-cost") {
		t.Fatal("no own-cost alert")
	}
	r.run(10*time.Second, r.beats(nil))
	if r.c.Role() == RoleActive || r.net.count("release") != 1 {
		t.Fatalf("a wrong own cost for 30 s must be D4 (release): %v", r.net.Calls())
	}
}

// S1: a STANDBY with a floating address kills at once; again within a
// minute: FAULT.
func TestS1Leftover(t *testing.T) {
	r := newRig(t)
	r.run(time.Second, r.beats(activePeer(1)))
	r.net.set(func(n *fakeNetwork) { n.local = slices.Clone(testFloating) })
	r.run(200*time.Millisecond, r.beats(activePeer(1)))
	if r.net.count("kill") != 1 || !r.hasAlert("floating-outside-active") {
		t.Fatalf("S1 must kill and alert: %v", r.net.Calls())
	}
	r.wantRole(RoleStandby)
	r.net.set(func(n *fakeNetwork) { n.local = slices.Clone(testFloating) })
	r.run(200*time.Millisecond, r.beats(activePeer(1)))
	r.wantRole(RoleFault)
}

// Minor 2: after a reboot this node's own router-LSA from the previous boot
// (stubs included) is still in the database until FRR re-originates it.
// S1 ignores it; a stub in an LSA originated after the addresses were gone
// counts (10 s on).
func TestS1IgnoresOwnStaleLSA(t *testing.T) {
	r := newRig(t, withState(persisted{Term: 2, DataTerm: 2, ServedTerm: 2}))
	r.peerW(func(n *wnode) { n.cost = FloatingCost(3) }) // the peer took over
	t0 := r.clk.Now()
	stale := func() {
		r.selfW(func(n *wnode) { n.cost, n.age = FloatingCost(2), 400+int(r.clk.Now().Sub(t0).Seconds()) })
	}
	stale()
	for range 200 { // 20 s: the stale copy ages
		r.clk.Advance(100 * time.Millisecond)
		stale()
		r.deliver(r.peerHB(activePeer(3)), nil)
		r.tick()
	}
	if r.net.count("kill") != 0 {
		t.Fatalf("S1 fired on the node's own stale router-LSA: %v", r.net.Calls())
	}
	// FRR originates a new LSA that still carries the stubs: S1.
	r.selfW(func(n *wnode) { n.age = 0 })
	r.run(200*time.Millisecond, r.beats(activePeer(3)))
	if r.net.count("kill") != 1 {
		t.Fatalf("S1 must fire on stubs originated after the addresses were gone: %v", r.net.Calls())
	}
}

// V3: S1 stays silent while PROMOTING, during a release and in the 10 s
// after it, while this node's LSA still shows the stubs (LSA throttle).
func TestS1SilentAroundTransitions(t *testing.T) {
	r := newRig(t, activeAt(2))
	r.run(time.Second, r.beats(nil))
	resp := make(chan response, 1)
	r.c.handle(request{kind: "switchover", reply: resp})
	if got := <-resp; !got.Accepted {
		t.Fatalf("switchover refused: %s", got.Reason)
	}
	r.settle()
	released := r.clk.Now()
	// FRR withdraws the stubs only ~5 s later.
	r.selfW(func(n *wnode) { n.cost, n.age = FloatingCost(2), 1 })
	for range 80 {
		r.clk.Advance(100 * time.Millisecond)
		r.selfW(func(n *wnode) { n.age = 1 + int(r.clk.Now().Sub(released).Seconds()) })
		r.deliver(r.peerHB(nil), nil)
		r.tick()
	}
	r.selfW(func(n *wnode) { n.cost = 0 })
	r.run(5*time.Second, r.beats(nil))
	if r.net.count("kill") != 0 {
		t.Fatalf("S1 fired around a release: %v", r.net.Calls())
	}
	r.wantRole(RoleStandby)
}

// Critic scenario: a stale node (its data term below the newest served
// term) never promotes; its follow failure asks for a re-seed, archived
// first.
func TestStaleNodeCannotPromote(t *testing.T) {
	r := newRig(t, withState(persisted{Term: 1, DataTerm: 1, ServedTerm: 1}))
	r.peerW(func(n *wnode) { n.cost = FloatingCost(3) })
	r.data.set(func(d *fakeData) { d.followErr = ErrNeedsReseed })
	r.run(2*time.Second, r.beats(activePeer(3)))
	if st := r.c.Status(); st.Eligible || !strings.Contains(st.NotEligible, "re-seed") {
		t.Fatalf("a stale node is eligible: %+v", st.NotEligible)
	}
	r.run(6*time.Second, r.beats(activePeer(3)))
	if r.data.count("archive") != 1 || r.c.heartbeat().NeedReseed == 0 {
		t.Fatalf("archive then re-seed request expected: %v", r.data.Calls())
	}
	r.peerW(func(n *wnode) { n.attached = false })
	r.run(time.Minute, nil)
	r.wantRole(RoleStandby)
	if r.data.count("promote") != 0 {
		t.Fatal("a stale node promoted")
	}
}

// The archive fails: no re-seed request, a critical alert.
func TestArchiveFailureNoReseed(t *testing.T) {
	r := newRig(t, withState(persisted{Term: 1, DataTerm: 1, ServedTerm: 1}))
	r.data.set(func(d *fakeData) { d.followErr, d.archiveErr = ErrNeedsReseed, errors.New("disk full") })
	r.run(6*time.Second, r.beats(activePeer(3)))
	if r.c.heartbeat().NeedReseed != 0 || !r.hasAlert("archive-failed") {
		t.Fatal("a failed archive must not ask for a re-seed, and must alert")
	}
}

// V2: a term heard only PROMOTING (an aborted promotion) raises the next
// term but is not "newest known".
func TestPromotingTermNotServed(t *testing.T) {
	r := newRig(t, withState(persisted{Term: 1, DataTerm: 1, ServedTerm: 1}))
	r.run(time.Second, r.beats(func(h *Heartbeat) { h.Role, h.Term = RolePromoting, 5 }))
	r.run(time.Second, r.beats(func(h *Heartbeat) { h.Role, h.Term = RoleStandby, 5 }))
	st := r.c.Status()
	if st.ServedTerm != 1 || !st.Eligible {
		t.Fatalf("served term %d, eligible %t (%s)", st.ServedTerm, st.Eligible, st.NotEligible)
	}
	r.peerW(func(n *wnode) { n.lsa = false })
	r.until(90*time.Second, nil, isActive(r))
	r.wantRole(RoleActive)
	if r.c.Term() != 6 {
		t.Fatalf("term %d, want 6 (above the aborted 5)", r.c.Term())
	}
}

// V1: a cost only counts as a term from the unheard peer and within the
// newest known term + 100; the default 10 (a peer without the controller)
// and an implausible cost are ignored, each with its own alert.
func TestCostDerivedTerms(t *testing.T) {
	r := newRig(t, withState(persisted{Term: 1, DataTerm: 1, ServedTerm: 1}))
	r.peerW(func(n *wnode) { n.cost, n.attached = 10, false })
	r.run(2*time.Second, nil)
	if st := r.c.Status(); st.ServedTerm != 1 || !r.hasAlert("peer-default-cost") || r.hasAlert("implausible-cost") {
		t.Fatalf("cost 10 must be ignored with the default-cost alert: served %d, alerts %v", st.ServedTerm, st.Alerts)
	}
	ri := newRig(t, withState(persisted{Term: 1, DataTerm: 1, ServedTerm: 1}))
	ri.peerW(func(n *wnode) { n.cost, n.attached = FloatingCost(500), false })
	ri.run(2*time.Second, nil)
	if st := ri.c.Status(); st.ServedTerm != 1 || !ri.hasAlert("implausible-cost") {
		t.Fatalf("term 500 from the peer's cost must be ignored as implausible: served %d, alerts %v", st.ServedTerm, st.Alerts)
	}
	r.peerW(func(n *wnode) { n.cost = FloatingCost(7) })
	r.run(2*time.Second, nil)
	if st := r.c.Status(); st.ServedTerm != 7 || st.Eligible {
		t.Fatalf("a plausible term carried by the peer's stubs served: served %d, eligible %t", st.ServedTerm, st.Eligible)
	}
	// Heard, the peer's own term wins over its cost.
	h := newRig(t, withState(persisted{Term: 1, DataTerm: 1, ServedTerm: 1}))
	h.peerW(func(n *wnode) { n.cost = FloatingCost(9) })
	h.run(2*time.Second, h.beats(nil))
	if st := h.c.Status(); st.ServedTerm != 1 {
		t.Fatalf("a heard standby's stubs counted as a term: %d", st.ServedTerm)
	}
}

// Data-term event 4 and the quick crash after a switchover: the released
// node follows its successor's term and can take over again at once.
func TestDataTermAfterSwitchover(t *testing.T) {
	r := newRig(t, activeAt(2))
	r.run(time.Second, r.beats(nil))
	resp := make(chan response, 1)
	r.c.handle(request{kind: "switchover", reply: resp})
	<-resp
	r.settle()
	r.run(time.Second, r.beats(nil))
	r.wantRole(RoleStandby)
	r.peerW(func(n *wnode) { n.cost = FloatingCost(3) })
	r.run(time.Second, r.beats(activePeer(3)))
	if st := r.c.Status(); st.DataTerm != 3 || st.ServedTerm != 3 || !st.Eligible {
		t.Fatalf("after the successor took term 3: %+v (%s)", st, st.NotEligible)
	}
	// The successor crashes at once.
	r.peerW(func(n *wnode) { n.attached = false })
	if !r.until(12*time.Second, nil, isActive(r)) {
		r.wantRole(RoleActive)
	}
	if r.c.Term() != 4 {
		t.Fatalf("term %d", r.c.Term())
	}
}

// Data-term event 3: caught-up replication from the active of a newer
// term.
func TestDataTermFromFollow(t *testing.T) {
	r := newRig(t, withState(persisted{Term: 2, DataTerm: 2, ServedTerm: 2}))
	r.peerW(func(n *wnode) { n.cost = FloatingCost(3) })
	r.run(6*time.Second, r.beats(activePeer(3)))
	if st := r.c.Status(); st.DataTerm != 3 || !st.Eligible {
		t.Fatalf("data term %d after a caught-up follow (%s)", st.DataTerm, st.NotEligible)
	}
}

// A promotion aborted by the fresh LSDB check (X lost after the databases
// were promoted) goes back to STANDBY, archives and asks for a re-seed.
func TestPromotionAbortedOnFreshX(t *testing.T) {
	r := standbyBehind(t)
	r.peerW(func(n *wnode) { n.attached = false })
	r.blk.block("promote")
	if !r.until(12*time.Second, nil, func() bool { return r.c.Role() == RolePromoting }) {
		r.wantRole(RolePromoting)
	}
	r.peerW(func(n *wnode) { n.attached = true }) // the old active is back in the LSDB
	r.blk.release("promote")
	r.settle()
	r.tick()
	r.wantRole(RoleStandby)
	if r.net.count("guard:false") != 0 || r.net.count("activate") != 0 {
		t.Fatalf("an aborted promotion took the service: %v", r.net.Calls())
	}
	r.run(time.Second, nil)
	if r.data.count("archive") != 1 {
		t.Fatalf("no archive/re-seed request after the databases were promoted: %v", r.data.Calls())
	}
}

// A promotion that fails gives everything up (kill) and is FAULT.
func TestPromotionFailureKills(t *testing.T) {
	r := standbyBehind(t)
	r.net.set(func(n *fakeNetwork) { n.errs["activate:59998"] = errors.New("networkd did not settle") })
	r.peerW(func(n *wnode) { n.cost = 0 })
	r.wantFault(8*time.Second, r.beats(releasedPeer(1)))
	if r.net.count("kill") != 1 {
		t.Fatalf("a failed promotion must kill: %v", r.net.Calls())
	}
	r.run(time.Minute, r.beats(releasedPeer(1)))
	r.wantRole(RoleFault) // PromoteHold: no retry every few seconds
	if r.data.count("promote") != 1 {
		t.Fatalf("retried a failed promotion within the hold: %v", r.data.Calls())
	}
	r.run(70*time.Second, r.beats(releasedPeer(1)))
	if r.c.Role() == RoleFault {
		t.Fatalf("still FAULT after the hold: %s", r.c.Status().Detail)
	}
}

// Maintenance freezes Gone by loss, but a release (the switchover) still
// promotes; a newer change wins on both nodes.
func TestMaintenance(t *testing.T) {
	r := standbyBehind(t)
	r.deliver(r.peerHB(func(h *Heartbeat) { activePeer(1)(h); h.Maint, h.MaintVer = true, 3 }), nil)
	if !r.c.Status().Maintenance {
		t.Fatal("the peer's newer maintenance change was not adopted")
	}
	r.deliver(r.peerHB(func(h *Heartbeat) { activePeer(1)(h); h.Maint, h.MaintVer = false, 2 }), nil)
	if !r.c.Status().Maintenance {
		t.Fatal("an older change won")
	}
	r.peerW(func(n *wnode) { n.attached = false })
	r.run(20*time.Second, nil)
	r.wantRole(RoleStandby)
	r.peerW(func(n *wnode) { n.attached, n.cost = true, 0 })
	maint := func(h *Heartbeat) { releasedPeer(1)(h); h.Maint, h.MaintVer = true, 3 }
	if !r.until(10*time.Second, r.beats(maint), isActive(r)) {
		r.wantRole(RoleActive)
	}
	r.c.mu.Lock()
	r.c.setMaintenanceLocked(false, r.clk.Now())
	r.c.mu.Unlock()
	if hb := r.c.heartbeat(); hb.Maint || hb.MaintVer != 4 {
		t.Fatalf("heartbeat maint %t ver %d, want off at 4", hb.Maint, hb.MaintVer)
	}
}

// A switchover is accepted only on the active, towards a peer that can
// take over; in maintenance too.
func TestSwitchoverChecks(t *testing.T) {
	r := standbyBehind(t)
	r.c.mu.Lock()
	ok, why := r.c.switchoverCheckLocked(r.clk.Now())
	r.c.mu.Unlock()
	if ok || !strings.Contains(why, "not active") {
		t.Fatalf("standby accepted a switchover (%s)", why)
	}
	a := newRig(t, activeAt(2))
	a.run(time.Second, a.beats(func(h *Heartbeat) { h.CaughtUp = false }))
	a.c.mu.Lock()
	ok, why = a.c.switchoverCheckLocked(a.clk.Now())
	a.c.mu.Unlock()
	if ok || !strings.Contains(why, "cannot take over") {
		t.Fatalf("switchover towards a peer that is behind (%s)", why)
	}
	a.c.mu.Lock()
	a.c.st.Maintenance = true
	a.c.mu.Unlock()
	a.run(time.Second, a.beats(nil))
	resp := make(chan response, 1)
	a.c.handle(request{kind: "switchover", reply: resp})
	if got := <-resp; !got.Accepted {
		t.Fatalf("switchover refused in maintenance: %s", got.Reason)
	}
	a.settle()
	a.tick()
	a.wantRole(RoleStandby)
	if hb := a.c.heartbeat(); !hb.Released {
		t.Fatal("the switchover did not release")
	}
	calls := a.net.Calls()
	if indexOf(calls, "release") < 0 || a.data.count("demote") == 0 {
		t.Fatalf("release mode: %v %v", calls, a.data.Calls())
	}
}

// Forced commands: promote --force overrides E but not X unless
// --override-routing with the typed confirmation; release --force kills
// when the peer cannot take over. Each is audited.
func TestForcedCommands(t *testing.T) {
	r := newRig(t, withState(persisted{Term: 1, DataTerm: 1, ServedTerm: 3}))
	r.peerW(func(n *wnode) { n.cost = FloatingCost(3) })
	r.run(time.Second, nil)
	force := func(f ForceRequest, kind string) response {
		resp := make(chan response, 1)
		r.c.handle(request{kind: kind, force: &forceRequest{ForceRequest: f, kind: kind}, reply: resp})
		return <-resp
	}
	if got := force(ForceRequest{Force: true}, "promote"); got.Accepted {
		t.Fatal("promote --force overrode X")
	}
	if got := force(ForceRequest{Force: true, OverrideRouting: true}, "promote"); got.Accepted {
		t.Fatal("--override-routing without the confirmation")
	}
	got := force(ForceRequest{Force: true, OverrideRouting: true, Confirm: OverrideConfirm}, "promote")
	if !got.Accepted || !strings.Contains(got.Reason, "WARNING: data term") {
		t.Fatalf("forced promotion: %+v", got)
	}
	r.settle()
	r.tick()
	r.wantRole(RoleActive)
	if r.c.Term() != 4 {
		t.Fatalf("term %d, want 4", r.c.Term())
	}
	got = force(ForceRequest{Force: true}, "release")
	if !got.Accepted || !strings.Contains(got.Reason, "killing") {
		t.Fatalf("forced release without a peer: %+v", got)
	}
	b, _ := os.ReadFile(r.cfg.AuditFile)
	if n := strings.Count(string(b), "\n"); n != 4 {
		t.Fatalf("audit lines %d, want 4:\n%s", n, b)
	}
}

// RecordAudit appends the caller's fields with the time and this node, one
// JSON line each (the signed remote switchover of the public role uses it).
func TestRecordAudit(t *testing.T) {
	r := newRig(t)
	r.c.RecordAudit(map[string]any{"command": "remote-switchover", "target": "b", "accepted": true})
	b, err := os.ReadFile(r.cfg.AuditFile)
	if err != nil {
		t.Fatal(err)
	}
	var line map[string]any
	if err := json.Unmarshal(b, &line); err != nil {
		t.Fatalf("%v: %s", err, b)
	}
	if line["command"] != "remote-switchover" || line["target"] != "b" || line["accepted"] != true || line["node"] != string(r.cfg.Node.ID) || line["at"] == nil {
		t.Fatalf("line %v", line)
	}
	if fi, err := os.Stat(r.cfg.AuditFile); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", fi.Mode(), err)
	}
}

func TestBadPeerIsFaultNeverLost(t *testing.T) {
	other := []byte("ffffffffffffffffffffffffffffffff")
	r := standbyBehind(t)
	r.run(time.Minute, func() bool { r.deliver(r.peerHB(activePeer(1)), other); return true })
	r.wantRole(RoleFault)
	if st := r.c.Status(); !st.Peer.BadMAC || st.Peer.Lost {
		t.Fatalf("peer view %+v: want bad MAC, not lost", st.Peer)
	}
	r.run(10*time.Second, r.beats(activePeer(1)))
	r.wantRole(RoleStandby)

	w := newRig(t)
	w.run(5*time.Second, w.beats(func(h *Heartbeat) { h.Node = "a" }))
	w.wantRole(RoleFault)

	// Another protocol version: alive, bad, alerted.
	v := newRig(t)
	payload := []byte(`{"node":"b","boot":"x","seq":1}`)
	v1 := append(append([]byte("EO5H\x01"), wireMACv(testKey, 1, payload)...), payload...)
	for range 20 {
		v.clk.Advance(100 * time.Millisecond)
		v.c.receive(pathLink, v.c.paths[pathLink].peer.Addr(), v1)
		v.tick()
	}
	v.wantRole(RoleFault)
	if !v.hasAlert("bad-peer") || v.c.Status().Peer.Lost {
		t.Fatal("a peer of another protocol version must be alive but bad, alerted")
	}
}

// Replay protection per boot id; a new boot id (peer restart) is accepted
// at once; the old boot id is retired.
func TestHeartbeatReplayAndBootID(t *testing.T) {
	r := newRig(t)
	hb := r.peerHB(func(h *Heartbeat) { h.Seq, h.Term = 100, 1 })
	r.deliver(hb, nil)
	old := hb
	old.Seq, old.Term = 50, 9
	r.deliver(old, nil)
	if r.c.peer.hb.Term != 1 {
		t.Fatal("a replayed (older) heartbeat was accepted")
	}
	dup := hb
	dup.Term = 7
	r.deliver(dup, nil, pathLink)
	if r.c.peer.hb.Term != 1 {
		t.Fatal("a duplicate sequence was accepted")
	}
	nb := r.peerHB(func(h *Heartbeat) { h.Boot, h.Seq, h.Term = "peer-boot-2", 1, 2 })
	r.deliver(nb, nil)
	if r.c.peer.hb.Boot != "peer-boot-2" || r.c.peer.hb.Term != 2 {
		t.Fatalf("a new boot id was not accepted: %+v", r.c.peer.hb)
	}
	late := hb
	late.Seq, late.Term = 200, 3
	r.deliver(late, nil)
	if r.c.peer.hb.Boot != "peer-boot-2" {
		t.Fatal("a heartbeat from the retired boot id was accepted")
	}
}

func TestHeartbeatFromStrangerIgnored(t *testing.T) {
	r := newRig(t)
	pkt, _ := seal(testKey, r.peerHB(nil))
	r.c.receive(pathLink, r.c.paths[pathMgmt].peer.Addr(), pkt)
	if r.c.peer.heard {
		t.Fatal("accepted a heartbeat from the wrong address for the path")
	}
}

func TestStatusFile(t *testing.T) {
	r := standbyBehind(t)
	r.c.publish()
	b, err := os.ReadFile(r.cfg.StatusFile)
	if err != nil {
		t.Fatal(err)
	}
	var st Status
	if err := json.Unmarshal(b, &st); err != nil {
		t.Fatal(err)
	}
	if st.Node != "a" || st.Role != RoleStandby || st.Peer.Role != RoleActive || st.Peer.Term != 1 || !st.Peer.IdentityOK ||
		!st.Routing.Attached || !st.Routing.PeerHolds || st.Routing.Exclusive || st.Routing.Upstream != testUpstream.String() ||
		st.Cost != CostStandby || st.Updated.IsZero() {
		t.Fatalf("status %+v", st)
	}
	if fi, _ := os.Stat(r.cfg.StatusFile); fi.Mode().Perm() != 0o640 {
		t.Fatalf("status file mode %v", fi.Mode().Perm())
	}
}

func TestComparePosition(t *testing.T) {
	ts := func(s int) time.Time { return time.Unix(int64(s), 0) }
	for _, tc := range []struct {
		a, b Position
		want int
	}{
		{Position{MariaDB: "0-1-10"}, Position{MariaDB: "0-2-9"}, 1},
		{Position{MariaDB: "0-1-10,1-1-5"}, Position{MariaDB: "0-2-10,1-2-6"}, -1},
		{Position{MariaDB: "0-1-10,1-1-7"}, Position{MariaDB: "0-2-11,1-2-6"}, 0},
		{Position{MariaDB: "0-1-10", Mongo: ts(5)}, Position{MariaDB: "0-1-10", Mongo: ts(4)}, 1},
		{Position{Mongo: ts(5), MongoInc: 2}, Position{Mongo: ts(5), MongoInc: 3}, -1},
		{Position{Mongo: ts(4), MongoTerm: 3}, Position{Mongo: ts(5), MongoTerm: 2}, 1},
		{Position{}, Position{MariaDB: "0-1-1"}, -1},
		{Position{}, Position{}, 0},
	} {
		if got := comparePosition(tc.a, tc.b); got != tc.want {
			t.Errorf("compare(%+v, %+v) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestDefaultsFilled(t *testing.T) {
	r := newRig(t)
	if r.cfg.Port != HeartbeatPort || r.cfg.Timers.Confirm != 6*time.Second || r.cfg.Timers.PeerLost != 3*time.Second {
		t.Fatalf("timers %+v port %d", r.cfg.Timers, r.cfg.Port)
	}
	if !slices.Equal(r.c.restartCounterNFs(), []string{"mme", "sgwc", "smf"}) {
		t.Fatalf("restart counter NFs %v", r.c.restartCounterNFs())
	}
	a, _ := testNodes()
	a.UpstreamRID = netip.Addr{}
	if _, err := New(Config{Node: a, Key: testKey, Actions: Actions{Network: r.net, Data: r.data}, BootID: "x"}); err == nil ||
		!strings.Contains(err.Error(), "upstream_rid") {
		t.Fatalf("no upstream router ID accepted: %v", err)
	}
}

// The databases are kept in the role's mode on every reconcile.
func TestEnforceDatabaseRoleEveryReconcile(t *testing.T) {
	var logs bytes.Buffer
	r := newRig(t, activeAt(2))
	r.c.log = slog.New(slog.NewTextHandler(&logs, nil))
	enforced := func(d *fakeData) []Role {
		d.mu.Lock()
		defer d.mu.Unlock()
		return slices.Clone(d.enforced)
	}
	r.run(11*time.Second, r.beats(nil))
	if got := enforced(r.data); len(got) < 2 || slices.ContainsFunc(got, func(x Role) bool { return x != RoleActive }) {
		t.Fatalf("enforced %v in 11 s on the active", got)
	}
	r.data.set(func(d *fakeData) { d.enforceOut = []string{"MariaDB read_only turned OFF"} })
	r.run(6*time.Second, r.beats(nil))
	if n := strings.Count(logs.String(), "database role re-asserted"); n != 1 {
		t.Fatalf("logged the change %d times, want once", n)
	}
	s := standbyBehind(t)
	s.run(11*time.Second, s.beats(activePeer(1)))
	if got := enforced(s.data); len(got) < 2 || slices.Contains(got, RoleActive) {
		t.Fatalf("standby enforced %v", got)
	}
}

// The longest time between two ticks is kept for the status (the T23
// stall measurement); a tick late but under the gap threshold changes no
// timer.
func TestMaxStall(t *testing.T) {
	r := standbyBehind(t)
	r.tick()
	r.clk.Advance(1500 * time.Millisecond)
	r.tick()
	if st := r.c.Status(); st.MaxStall < 1.5 || st.MaxStall > 1.7 {
		t.Fatalf("max stall %.3f s", st.MaxStall)
	}
	r.tick()
	if st := r.c.Status(); st.MaxStall < 1.5 {
		t.Fatalf("max stall forgotten: %.3f s", st.MaxStall)
	}
}

// T2 on the throwaway pair: the active rebooted and its controller was heard
// again (STANDBY) before its stale router-LSA was flushed, so Gone (lost)
// lapsed; the rebooted node a then won Idle's tie-break and took the service
// back. The peer lost the service without a release: Gone, so node b
// promotes once X holds (the stale stubs gone), after Confirm.
func TestGonePeerLostHold(t *testing.T) {
	r := standbyBehind(t, asNodeB())
	back := func(h *Heartbeat) { h.Term, h.DataTerm, h.ServedTerm, h.LostHold = 1, 1, 1, true }
	// Its stale LSA still carries the stubs: not exclusive.
	r.run(20*time.Second, r.beats(back))
	r.wantRole(RoleStandby)
	r.peerW(func(n *wnode) { n.cost = 0 })
	start := r.clk.Now()
	if !r.until(12*time.Second, r.beats(back), isActive(r)) {
		r.wantRole(RoleActive)
	}
	if el := r.clk.Now().Sub(start); el < 6*time.Second {
		t.Fatalf("promoted %s after X held, before Confirm", el)
	}
}

// Idle: a node that lost the service without a release (persisted
// LastActive, no release) ranks second to an eligible peer, whatever the
// node; with both or neither, the old order holds.
func TestIdleRankingLostHold(t *testing.T) {
	st := persisted{Term: 1, PeerTerm: 1, ServedTerm: 1, DataTerm: 1, LastActive: true}
	a := newRig(t, withState(st))
	idle := func(h *Heartbeat) { h.Term, h.DataTerm, h.ServedTerm = 1, 1, 1 }
	a.run(40*time.Second, a.beats(idle))
	a.wantRole(RoleStandby)
	if !a.c.Status().Eligible {
		t.Fatalf("not eligible: %s", a.c.Status().NotEligible)
	}
	if hb := a.c.heartbeat(); !hb.LostHold {
		t.Fatal("the heartbeat does not carry lost_hold")
	}
	// Its peer, node b, takes over.
	b := newRig(t, asNodeB(), withState(persisted{Term: 1, PeerTerm: 1, ServedTerm: 1, DataTerm: 1}))
	if !b.until(22*time.Second, b.beats(func(h *Heartbeat) { idle(h); h.LostHold = true }), isActive(b)) {
		b.wantRole(RoleActive)
	}
	// Both lost it: node a still ranks first.
	a2 := newRig(t, withState(st))
	if !a2.until(22*time.Second, a2.beats(func(h *Heartbeat) { idle(h); h.LostHold = true }), isActive(a2)) {
		a2.wantRole(RoleActive)
	}
}

// T7 on the throwaway pair: heartbeats dropped on the management path only.
// No failover, but an alert: the pair runs on one path (no alert before, so
// the lost redundancy went unseen).
func TestHeartbeatPathDownAlert(t *testing.T) {
	r := standbyBehind(t)
	r.run(15*time.Second, r.beats(activePeer(1)))
	if r.hasAlert("heartbeat-path") {
		t.Fatal("alert with both paths up")
	}
	r.run(15*time.Second, r.beats(activePeer(1), pathLink))
	r.wantRole(RoleStandby)
	if !r.hasAlert("heartbeat-path") {
		t.Fatal("no heartbeat-path alert with the management path down")
	}
	r.run(5*time.Second, r.beats(activePeer(1)))
	if r.hasAlert("heartbeat-path") {
		t.Fatal("the alert stays with both paths back")
	}
}

// T8 on the throwaway pair: ha0 down on the standby stops its replication;
// the follow errors were only logged. After 30 s of failing replication the
// standby alerts; the alert clears when replication works again.
func TestReplicationBrokenAlert(t *testing.T) {
	var logs bytes.Buffer
	r := standbyBehind(t)
	r.c.log = slog.New(slog.NewTextHandler(&logs, nil))
	r.data.set(func(d *fakeData) { d.followErr = errors.New("mariadb: replication is not running (io=false sql=true)") })
	r.run(20*time.Second, r.beats(activePeer(1)))
	if r.hasAlert("replication") {
		t.Fatal("alert before 30 s")
	}
	r.run(20*time.Second, r.beats(activePeer(1)))
	r.wantRole(RoleStandby)
	if !r.hasAlert("replication") {
		t.Fatal("no replication alert after 40 s of failing replication")
	}
	// It is logged once, not every second (the lab pair's History listed
	// 432 replication alerts, one a second, each with its new duration),
	// also while the error's text varies.
	for i := 0; i < 30; i++ {
		r.data.set(func(d *fakeData) { d.followErr = fmt.Errorf("mariadb: replication is not running (retry %d)", i) })
		r.run(2*time.Second, r.beats(activePeer(1)))
	}
	if n := strings.Count(logs.String(), "key=replication"); n != 1 {
		t.Errorf("the replication alert was logged %d times in 100 s", n)
	}
	r.data.set(func(d *fakeData) { d.followErr = nil })
	r.run(15*time.Second, r.beats(activePeer(1)))
	if r.hasAlert("replication") {
		t.Fatal("the alert stays with replication working")
	}
}

// T25 on the throwaway pair: maintenance on, FRR stopped on the active for
// 2 min. The reconcile re-applied the active role every 5 s and started FRR
// again 2 s after the operator stopped it. In maintenance the active role is
// not re-applied (the guard and the databases' mode still are); it is again
// once maintenance is off.
func TestMaintenanceNoActiveReapply(t *testing.T) {
	r := standbyBehind(t)
	r.peerW(func(n *wnode) { n.cost = 0 })
	if !r.until(10*time.Second, r.beats(releasedPeer(1)), isActive(r)) {
		r.wantRole(RoleActive)
	}
	idle := func(h *Heartbeat) { h.Term, h.DataTerm, h.ServedTerm = 1, 2, 2 }
	r.run(10*time.Second, r.beats(idle))
	r.c.mu.Lock()
	r.c.setMaintenanceLocked(true, r.clk.Now())
	r.c.mu.Unlock()
	r.run(time.Second, r.beats(idle))
	before := r.net.count("activate")
	r.run(30*time.Second, r.beats(idle))
	r.wantRole(RoleActive)
	if n := r.net.count("activate"); n != before {
		t.Fatalf("the active role was re-applied %d times in maintenance", n-before)
	}
	r.c.mu.Lock()
	r.c.setMaintenanceLocked(false, r.clk.Now())
	r.c.mu.Unlock()
	r.run(12*time.Second, r.beats(idle))
	if r.net.count("activate") == before {
		t.Fatal("the active role is not re-applied after maintenance")
	}
}

// A standby that lacks an image its services need is not eligible, says
// which, and raises an alert; it is eligible again once the image is there.
func TestMissingImageMakesStandbyNotEligible(t *testing.T) {
	r := standbyBehind(t)
	r.net.set(func(n *fakeNetwork) {
		n.health = Health{OK: true, MissingImages: []string{"vowifi-epdg:easycore-e9f5419"}}
	})
	r.run(8*time.Second, r.beats(activePeer(1)))
	st := r.c.Status()
	if st.Eligible || st.NotEligible != "Image Missing: vowifi-epdg:easycore-e9f5419" {
		t.Fatalf("eligible %t: %q", st.Eligible, st.NotEligible)
	}
	if !r.hasAlert("image-missing") {
		t.Fatal("no image-missing alert")
	}
	r.net.set(func(n *fakeNetwork) { n.health = Health{OK: true} })
	r.run(8*time.Second, r.beats(activePeer(1)))
	if st := r.c.Status(); !st.Eligible || r.hasAlert("image-missing") {
		t.Fatalf("still not eligible: %q", st.NotEligible)
	}
}

// The first health reading runs before the first reconcile has put the guard
// on; a healthy start must never report FAULT because of it.
func TestStartupHealthyNeverFaults(t *testing.T) {
	r := newRig(t)
	r.net.set(func(n *fakeNetwork) { n.guardCounts, n.guard = true, false })
	r.c.readHealth(context.Background()) // before any step: the guard is off
	for el := time.Duration(0); el < 5*time.Second; el += 100 * time.Millisecond {
		r.clk.Advance(100 * time.Millisecond)
		r.tick()
		if got := r.c.Role(); got == RoleFault {
			t.Fatalf("healthy start reported FAULT after %s: %s", el, r.c.Status().Detail)
		}
	}
	r.wantRole(RoleStandby)
}

// A start that really is broken still faults, after the start-up grace.
func TestStartupBrokenStillFaults(t *testing.T) {
	r := newRig(t)
	r.net.set(func(n *fakeNetwork) { n.health = Health{Failing: []string{"x"}, Detail: "unit x not active"} })
	r.run(r.c.grace()+time.Second, nil)
	r.wantRole(RoleFault)
}

// After the managed files change (InvalidateHealth) the reading taken before
// says nothing: the standby is not eligible until a reading that started after
// the change completes, and that reading then decides (a missing image).
func TestInvalidateHealthNeedsFreshReading(t *testing.T) {
	r := standbyBehind(t)
	r.net.set(func(n *fakeNetwork) {
		n.health = Health{OK: true, MissingImages: []string{"epdg:new"}}
	})
	r.clk.Advance(100 * time.Millisecond)
	r.c.InvalidateHealth()
	r.c.readRouting(context.Background())
	r.c.step()
	if st := r.c.Status(); st.Eligible || st.NotEligible != "the health reading is unknown" {
		t.Fatalf("eligible %t: %q", st.Eligible, st.NotEligible)
	}
	// A reading that started at the same instant as the change does not count.
	r.c.readHealth(context.Background())
	r.c.step()
	if st := r.c.Status(); st.Eligible {
		t.Fatal("eligible on a reading that did not start after the change")
	}
	r.clk.Advance(100 * time.Millisecond)
	r.c.readRouting(context.Background())
	r.c.readHealth(context.Background())
	r.c.step()
	if st := r.c.Status(); st.Eligible || st.NotEligible != "Image Missing: epdg:new" {
		t.Fatalf("eligible %t: %q", st.Eligible, st.NotEligible)
	}
	// The image arrives; the next fresh reading makes it eligible again.
	r.net.set(func(n *fakeNetwork) { n.health = Health{OK: true} })
	r.clk.Advance(100 * time.Millisecond)
	r.c.readRouting(context.Background())
	r.c.readHealth(context.Background())
	r.c.step()
	if st := r.c.Status(); !st.Eligible {
		t.Fatalf("not eligible: %q", st.NotEligible)
	}
}

// InvalidateHealth makes the health loop read at once (the ticker is long).
func TestInvalidateHealthKicksReading(t *testing.T) {
	c := &Controller{healthKick: make(chan struct{}, 1), kick: make(chan struct{}, 1), clock: systemClock{}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reads := make(chan struct{}, 4)
	go c.loopEveryKick(ctx, time.Hour, c.healthKick, func(context.Context) { reads <- struct{}{} })
	select {
	case <-reads: // the first reading
	case <-time.After(2 * time.Second):
		t.Fatal("no first reading")
	}
	c.InvalidateHealth()
	c.InvalidateHealth() // coalesced, never blocks
	select {
	case <-reads:
	case <-time.After(2 * time.Second):
		t.Fatal("no reading after InvalidateHealth")
	}
	if len(c.kick) != 1 {
		t.Fatal("no heartbeat kick")
	}
}
