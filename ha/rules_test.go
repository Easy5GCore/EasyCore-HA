package ha

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// Rule 1: a node boots as standby, makes sure it holds nothing, promotes
// nothing.
func TestBootIsStandby(t *testing.T) {
	r := newRig(t)
	r.tick()
	r.wantRole(RoleStandby)
	if calls := r.net.Calls(); indexOf(calls, "apply:standby:10") < 0 {
		t.Fatalf("network calls %v: want the standby role applied", calls)
	}
	if r.data.count("demote") != 1 || r.data.count("promote") != 0 {
		t.Fatalf("data calls %v: want one demote (fail-closed), no promote", r.data.Calls())
	}
}

// A restart of the controller on the active node resumes as active.
func TestResumeActiveFromMarker(t *testing.T) {
	r := newRig(t, withMarker(), withState(persisted{Term: 4, LastActive: true, Cost: CostNormal}))
	r.wantRole(RoleActive)
	r.deliver(r.peerHB(nil), nil)
	r.tick()
	r.wantRole(RoleActive)
	if r.data.count("promote") != 0 || r.data.count("demote") != 0 {
		t.Fatalf("data calls %v: a resume must not touch the databases", r.data.Calls())
	}
	if calls := r.net.Calls(); indexOf(calls, "apply:active:10") < 0 {
		t.Fatalf("network calls %v: want the active role re-applied", calls)
	}
	if r.c.Term() != 4 {
		t.Fatalf("term %d, want 4", r.c.Term())
	}
}

// Rule 2a: the peer released the service.
func TestPromoteOnPeerRelease(t *testing.T) {
	log := &callLog{}
	r := newRig(t)
	r.data.log = log
	r.net.onApply = func(role Role, cost int) { log.add("apply:" + string(role)) }
	r.run(time.Second, r.beats(activePeer(1)))
	r.wantRole(RoleStandby)
	r.deliver(r.peerHB(func(h *Heartbeat) { h.Role, h.Term, h.Released, h.LastActive = RoleStandby, 1, true, true }), nil)
	r.tick()
	r.wantRole(RoleActive)
	if r.c.Term() != 2 {
		t.Fatalf("term %d, want max(0,1)+1 = 2", r.c.Term())
	}
	calls := log.all()
	p, a := indexOf(calls, "data:promote:false"), indexOf(calls, "apply:active")
	if p < 0 || a < 0 || p > a {
		t.Fatalf("calls %v: want the databases promoted (not forced) before the network", calls)
	}
	if got := r.net.Calls(); got[len(got)-1] != "apply:active:5" {
		t.Fatalf("network calls %v: want a promotion with cost 5", got)
	}
	// The term is persisted.
	st, err := loadState(r.cfg.StateFile)
	if err != nil || st.Term != 2 || !st.LastActive {
		t.Fatalf("state %+v (%v): want term 2, last active", st, err)
	}
	if hb := r.c.heartbeat(); hb.Released || hb.Role != RoleActive {
		t.Fatalf("heartbeat %+v: want active, not released", hb)
	}
}

// A release from an older term is stale (a handoff that was consumed).
func TestStaleReleaseIgnored(t *testing.T) {
	r := newRig(t, withState(persisted{Term: 3}))
	r.run(2*time.Second, r.beats(func(h *Heartbeat) { h.Term, h.Released = 1, true }))
	r.wantRole(RoleStandby)
}

// Rule 2b, T2: the peer is lost; its VM is stopped: promote (forced)
// without fencing.
func TestHardFailoverPeerStopped(t *testing.T) {
	r := newRig(t)
	r.fence.set(func(f *fakeFencer) { f.state = "stopped" })
	r.run(time.Second, r.beats(activePeer(1)))
	r.run(7*time.Second, nil)
	r.wantRole(RoleStandby)
	if reads, _ := r.fence.counts(); reads != 0 {
		t.Fatalf("hypervisor read %d times before the peer-lost time", reads)
	}
	r.run(1500*time.Millisecond, nil)
	r.wantRole(RoleActive)
	if _, stops := r.fence.counts(); stops != 0 {
		t.Fatalf("stopped VM fenced %d times", stops)
	}
	if r.data.count("promote:true") != 1 {
		t.Fatalf("data calls %v: want one forced promotion", r.data.Calls())
	}
	if !strings.Contains(r.c.Status().LastTransition.Reason, "stopped") {
		t.Fatalf("transition %+v", r.c.Status().LastTransition)
	}
}

// Rule 2b, T2: the peer is lost and its VM runs: fence, then promote.
func TestHardFailoverFencesRunningPeer(t *testing.T) {
	r := newRig(t)
	r.run(time.Second, r.beats(activePeer(1)))
	r.run(9*time.Second, nil)
	r.wantRole(RoleActive)
	if _, stops := r.fence.counts(); stops != 1 {
		t.Fatalf("fenced %d times, want 1", stops)
	}
	if r.c.Term() != 2 {
		t.Fatalf("term %d, want 2", r.c.Term())
	}
}

// Rule 2b, T6: the hypervisor does not answer (or fencing fails): no
// promotion, FAULT; retried until it works.
func TestHardFailoverFenceErrorIsFault(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(*fakeFencer)
	}{
		{"hypervisor unreachable", func(f *fakeFencer) { f.err = errTest }},
		{"stop fails", func(f *fakeFencer) { f.stopErr = errTest }},
		{"still running after the stop", func(f *fakeFencer) { f.afterStop = "running" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			r.fence.set(tc.set)
			r.run(time.Second, r.beats(activePeer(1)))
			r.run(20*time.Second, nil)
			r.wantRole(RoleFault)
			if r.data.count("promote") != 0 {
				t.Fatalf("data calls %v: no promotion without fencing", r.data.Calls())
			}
			if st := r.c.Status(); st.FenceError == "" || !strings.Contains(st.Detail, "no promotion") {
				t.Fatalf("status detail %q fence error %q", st.Detail, st.FenceError)
			}
			// Fixed: the next retry completes the failover.
			r.fence.set(func(f *fakeFencer) { f.err, f.stopErr, f.afterStop, f.state = nil, nil, "", "stopped" })
			r.run(6*time.Second, nil)
			r.wantRole(RoleActive)
			if st := r.c.Status(); st.FenceError != "" {
				t.Fatalf("fence error %q after success", st.FenceError)
			}
		})
	}
}

// No fencer configured: a lost peer is never taken over.
func TestNoFencerNoTakeover(t *testing.T) {
	r := newRig(t)
	r.c.act.Fencer = nil
	r.run(time.Second, r.beats(activePeer(1)))
	r.run(20*time.Second, nil)
	r.wantRole(RoleFault)
}

// A paused VM, or one under a backup/snapshot lock, is waited for (up to
// LockWait) before it is fenced.
func TestPausedOrLockedPeerWaitsBeforeFencing(t *testing.T) {
	for _, tc := range []struct{ state, lock string }{{"paused", ""}, {"running", "backup"}, {"running", "snapshot"}} {
		t.Run(tc.state+"/"+tc.lock, func(t *testing.T) {
			r := newRig(t)
			r.fence.set(func(f *fakeFencer) { f.state, f.lock = tc.state, tc.lock })
			r.run(time.Second, r.beats(activePeer(1)))
			r.run(8*time.Second+60*time.Second-500*time.Millisecond, nil)
			if _, stops := r.fence.counts(); stops != 0 {
				t.Fatalf("fenced while %s/%s within the wait", tc.state, tc.lock)
			}
			r.wantRole(RoleStandby)
			r.run(2*time.Second, nil)
			if _, stops := r.fence.counts(); stops != 1 {
				t.Fatalf("fenced %d times after the wait, want 1", stops)
			}
			r.wantRole(RoleActive)
		})
	}
}

// The paused peer comes back during the wait: nothing happens.
func TestPausedPeerReturnsNoFence(t *testing.T) {
	r := newRig(t)
	r.fence.set(func(f *fakeFencer) { f.state = "paused" })
	r.run(time.Second, r.beats(activePeer(1)))
	r.run(30*time.Second, nil)
	r.run(time.Minute, r.beats(activePeer(1)))
	if _, stops := r.fence.counts(); stops != 0 {
		t.Fatal("fenced a peer that came back")
	}
	r.wantRole(RoleStandby)
}

// A peer never heard since this controller started whose VM runs may be
// booting: StartupGrace before fencing. A stopped one is taken over at once.
func TestNeverHeardPeer(t *testing.T) {
	r := newRig(t)
	r.run(30*time.Second, nil)
	if _, stops := r.fence.counts(); stops != 0 {
		t.Fatal("fenced a peer that may be booting")
	}
	r.wantRole(RoleStandby)
	r.run(31*time.Second, nil)
	r.wantRole(RoleActive)

	r2 := newRig(t)
	r2.fence.set(func(f *fakeFencer) { f.state = "stopped" })
	r2.run(9*time.Second, nil)
	r2.wantRole(RoleActive)
}

// T5: one path lost (management or the pair link) is not a lost peer.
func TestOnePathLostIsNotPeerLost(t *testing.T) {
	for _, p := range []path{pathLink, pathMgmt} {
		t.Run("only "+p.String(), func(t *testing.T) {
			r := newRig(t)
			r.run(time.Minute, r.beats(activePeer(1), p))
			r.wantRole(RoleStandby)
			if reads, _ := r.fence.counts(); reads != 0 {
				t.Fatal("the hypervisor was asked about a peer that is heard")
			}
			st := r.c.Status()
			stale := st.Peer.SeenMgmt
			if p == pathMgmt {
				stale = st.Peer.SeenLink
			}
			if st.Peer.Lost || !stale.IsZero() {
				t.Fatalf("peer view %+v: want not lost, the other path never seen", st.Peer)
			}
		})
	}
}

// The preconditions of a promotion.
func TestPreconditionsBlockPromotion(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(r *rig)
		want Role
	}{
		{"ospf not full", func(r *rig) { r.net.set(func(n *fakeNetwork) { n.ospf.Full = false }) }, RoleStandby},
		{"clock not synced", func(r *rig) { r.setChrony(false) }, RoleStandby},
		{"not caught up", func(r *rig) { r.data.set(func(d *fakeData) { d.caughtUp = false }) }, RoleStandby},
		{"not healthy", func(r *rig) { r.net.set(func(n *fakeNetwork) { n.health = Health{Detail: "mongod down"} }) }, RoleFault},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			tc.set(r)
			released := r.beats(func(h *Heartbeat) { h.Term, h.Released, h.LastActive = 1, true, true })
			r.run(5*time.Second, released)
			r.wantRole(tc.want)
			// The hard failover has the same preconditions, before any fencing.
			r.run(20*time.Second, nil)
			if r.data.count("promote") != 0 {
				t.Fatalf("promoted: %v", r.data.Calls())
			}
			if _, stops := r.fence.counts(); stops != 0 {
				t.Fatal("fenced the peer without being able to take over")
			}
		})
	}
}

// Rule 2c: both alive, neither active for Liveness.
func TestLiveness(t *testing.T) {
	type side struct {
		term uint64
		last bool
		pos  Position
	}
	gt := func(s string) Position { return Position{MariaDB: s} }
	for _, tc := range []struct {
		name      string
		self      side
		peer      side
		b         bool // this node is b
		promotes  bool
		afterLong bool // promotes after 2x Liveness anyway
	}{
		{"higher term", side{term: 2}, side{term: 1}, false, true, true},
		{"lower term", side{term: 1}, side{term: 2}, false, false, true},
		{"tie goes to a", side{}, side{}, false, true, true},
		{"tie: b waits", side{}, side{}, true, false, true},
		{"was last active", side{term: 1, last: true}, side{term: 1}, true, true, true},
		{"further data", side{pos: gt("0-1-120")}, side{pos: gt("0-2-100")}, true, true, true},
		{"behind in data", side{pos: gt("0-1-90")}, side{pos: gt("0-2-100")}, false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := []rigOpt{withState(persisted{Term: tc.self.term, LastActive: tc.self.last})}
			if tc.b {
				opts = append(opts, asNodeB())
			}
			r := newRig(t, opts...)
			r.data.set(func(d *fakeData) { d.pos = tc.self.pos })
			peer := r.beats(func(h *Heartbeat) { h.Term, h.LastActive, h.Position = tc.peer.term, tc.peer.last, tc.peer.pos })
			r.run(14*time.Second, peer)
			r.wantRole(RoleStandby)
			r.run(2*time.Second, peer)
			if tc.promotes {
				r.wantRole(RoleActive)
				return
			}
			r.wantRole(RoleStandby)
			r.run(15*time.Second, peer)
			if tc.afterLong {
				r.wantRole(RoleActive)
			}
		})
	}
}

// A peer that cannot serve does not block the liveness rule.
func TestLivenessPeerCannotServe(t *testing.T) {
	r := newRig(t, asNodeB())
	peer := r.beats(func(h *Heartbeat) { h.OSPF.Full = false })
	r.run(16*time.Second, peer)
	r.wantRole(RoleActive)
}

// Rule 3, T4: the active's OSPF is not Full for OSPFLoss while the peer is
// Full and healthy: release, FAULT; Full again: standby.
func TestOSPFLossDemotes(t *testing.T) {
	r := newRig(t, withMarker(), withState(persisted{Term: 1, LastActive: true}))
	peer := r.beats(nil)
	r.run(time.Second, peer)
	r.net.set(func(n *fakeNetwork) { n.ospf.Full = false })
	r.run(44*time.Second, peer)
	r.wantRole(RoleActive)
	r.run(2*time.Second, peer)
	r.wantRole(RoleFault)
	calls := r.net.Calls()
	if calls[len(calls)-1] != "apply:fault:10" || r.data.count("demote") != 1 {
		t.Fatalf("network %v data %v: want the fault role applied and the databases demoted", calls, r.data.Calls())
	}
	if hb := r.c.heartbeat(); !hb.Released || hb.Unclean {
		t.Fatalf("heartbeat %+v: want released", hb)
	}
	r.run(10*time.Second, peer)
	r.wantRole(RoleFault)
	r.net.set(func(n *fakeNetwork) { n.ospf.Full = true })
	r.run(time.Second, peer)
	r.wantRole(RoleStandby)
}

// Rule 3 needs the peer Full and healthy all along.
func TestOSPFLossPeerNotReady(t *testing.T) {
	r := newRig(t, withMarker(), withState(persisted{Term: 1}))
	r.net.set(func(n *fakeNetwork) { n.ospf.Full = false })
	flap := 0
	r.run(2*time.Minute, func() bool {
		flap++
		r.deliver(r.peerHB(func(h *Heartbeat) { h.OSPF.Full = flap%300 != 0 }), nil) // not Full once every 30 s
		return true
	})
	r.wantRole(RoleActive)
	r2 := newRig(t, withMarker())
	r2.net.set(func(n *fakeNetwork) { n.ospf.Full = false })
	r2.run(time.Minute, nil) // no peer at all
	r2.wantRole(RoleActive)
}

// Rule 3: a critical unit failing on the active with a healthy peer.
func TestFailingUnitsDemote(t *testing.T) {
	r := newRig(t, withMarker())
	r.net.set(func(n *fakeNetwork) { n.health = Health{OK: false, Failing: []string{"open5gs-amfd"}} })
	r.run(5*time.Second, r.beats(func(h *Heartbeat) { h.Health.OK = false }))
	r.wantRole(RoleActive) // the peer is not healthy: keep serving
	r.run(time.Second, r.beats(nil))
	r.wantRole(RoleFault)
	if tr := r.c.Status().LastTransition; !strings.Contains(tr.Reason, "open5gs-amfd") {
		t.Fatalf("transition %+v", tr)
	}
}

// A failed demotion is never "released"; it is retried until it succeeds.
func TestFailedDemoteIsNotReleased(t *testing.T) {
	r := newRig(t, withMarker())
	r.net.set(func(n *fakeNetwork) {
		n.health = Health{Failing: []string{"open5gs-smfd"}}
		n.applyErr[RoleFault] = errTest
	})
	r.run(time.Second, r.beats(nil))
	r.wantRole(RoleFault)
	if hb := r.c.heartbeat(); hb.Released || !hb.Unclean {
		t.Fatalf("heartbeat %+v: a failed demotion must be unclean, not released", hb)
	}
	r.run(10*time.Second, r.beats(nil))
	r.wantRole(RoleFault)
	r.net.set(func(n *fakeNetwork) { delete(n.applyErr, RoleFault); n.health = Health{OK: true} })
	r.setChrony(false) // no liveness promotion meanwhile: neither node has been active for a while
	r.run(6*time.Second, r.beats(nil))
	if hb := r.c.heartbeat(); !hb.Released || hb.Unclean {
		t.Fatalf("heartbeat %+v: want released once the retry succeeded", hb)
	}
	r.run(6*time.Second, r.beats(nil))
	r.wantRole(RoleStandby)
}

// The standby treats a peer that failed to demote as lost: fence, promote.
func TestStandbyFencesUncleanPeer(t *testing.T) {
	r := newRig(t)
	r.run(time.Second, r.beats(activePeer(1)))
	r.run(time.Second, r.beats(func(h *Heartbeat) { h.Role, h.Term, h.Unclean = RoleFault, 1, true }))
	r.wantRole(RoleActive)
	if _, stops := r.fence.counts(); stops != 1 {
		t.Fatalf("fenced %d times, want 1", stops)
	}
	if r.data.count("promote:true") != 1 {
		t.Fatalf("data calls %v: want a forced promotion", r.data.Calls())
	}
}

// A peer that failed to demote and a hypervisor that does not answer: FAULT,
// retried once per reconcile interval (not on every heartbeat).
func TestUncleanPeerFenceErrorNotHammered(t *testing.T) {
	r := newRig(t)
	r.fence.set(func(f *fakeFencer) { f.err = errTest })
	r.run(time.Second, r.beats(activePeer(1)))
	r.run(10*time.Second, r.beats(func(h *Heartbeat) { h.Role, h.Term, h.Unclean = RoleFault, 1, true }))
	r.wantRole(RoleFault)
	if reads, _ := r.fence.counts(); reads > 3 {
		t.Fatalf("hypervisor read %d times in 10 s, want one per reconcile interval", reads)
	}
	if r.data.count("promote") != 0 {
		t.Fatal("promoted without fencing")
	}
}

// Rule 4: FAULT returns to STANDBY once healthy.
func TestFaultBackToStandby(t *testing.T) {
	r := newRig(t)
	r.net.set(func(n *fakeNetwork) { n.health = Health{Detail: "mariadb down"} })
	r.run(time.Second, r.beats(activePeer(1)))
	r.wantRole(RoleFault)
	if st := r.c.Status(); !strings.Contains(st.LastTransition.Reason, "mariadb down") {
		t.Fatalf("transition %+v", st.LastTransition)
	}
	r.net.set(func(n *fakeNetwork) { n.health = Health{OK: true} })
	r.run(time.Second, r.beats(activePeer(1)))
	r.wantRole(RoleStandby)
}

// A promotion that fails is undone: FAULT, then standby again.
func TestPromotionFailureUndone(t *testing.T) {
	r := newRig(t)
	r.data.set(func(d *fakeData) { d.promoteErr = errTest })
	r.deliver(r.peerHB(func(h *Heartbeat) { h.Term, h.Released = 1, true }), nil)
	r.tick()
	r.wantRole(RoleFault)
	calls := r.net.Calls()
	if indexOf(calls, "apply:active:5") >= 0 || calls[len(calls)-1] != "apply:fault:10" {
		t.Fatalf("network calls %v: want nothing started, the fault role applied", calls)
	}
	r.run(6*time.Second, r.beats(func(h *Heartbeat) { h.Term = 1 }))
	r.wantRole(RoleStandby)
}

// Rule 5: dual active: the lower term demotes; on a tie, node b.
func TestDualActive(t *testing.T) {
	for _, tc := range []struct {
		name       string
		self, peer uint64
		b, demotes bool
	}{
		{"lower term demotes", 3, 5, false, true},
		{"higher term stays", 5, 3, true, false},
		{"tie: b demotes", 4, 4, true, true},
		{"tie: a stays", 4, 4, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opts := []rigOpt{withMarker(), withState(persisted{Term: tc.self, LastActive: true})}
			if tc.b {
				opts = append(opts, asNodeB())
			}
			r := newRig(t, opts...)
			r.run(200*time.Millisecond, r.beats(activePeer(tc.peer)))
			if tc.demotes {
				r.wantRole(RoleStandby)
				return
			}
			r.wantRole(RoleActive)
			// The loser, a standby now, was primary at its term: re-seeded.
			r.run(6*time.Second, r.beats(func(h *Heartbeat) { h.Term, h.NeedReseed = tc.peer, tc.peer }))
			r.waitAsync()
			if n := r.data.count("reseed"); n != 1 {
				t.Fatalf("re-seeded the loser %d times, want 1", n)
			}
		})
	}
}

// Rule 6: maintenance mode freezes the roles; it is persisted and the
// newer change wins across the pair.
func TestMaintenanceFreezes(t *testing.T) {
	r := newRig(t)
	r.c.setMaintenance(true)
	r.run(time.Second, r.beats(activePeer(1)))
	r.run(30*time.Second, nil)
	r.wantRole(RoleStandby)
	if reads, stops := r.fence.counts(); reads != 0 || stops != 0 {
		t.Fatalf("hypervisor reads %d stops %d in maintenance", reads, stops)
	}
	if !strings.Contains(r.c.Status().Detail, "maintenance") {
		t.Fatalf("detail %q", r.c.Status().Detail)
	}
	// Persisted.
	r2 := newRig(t)
	r2.c.setMaintenance(true)
	c2, err := New(r2.cfg)
	if err != nil || !c2.Status().Maintenance {
		t.Fatalf("maintenance not persisted (%v)", err)
	}
	// Off: the failover proceeds.
	r.c.setMaintenance(false)
	r.run(time.Second, nil)
	r.wantRole(RoleActive)
}

func TestMaintenanceFreezesSelfDemotion(t *testing.T) {
	r := newRig(t, withMarker())
	r.c.setMaintenance(true)
	r.net.set(func(n *fakeNetwork) { n.ospf.Full = false; n.health = Health{Failing: []string{"open5gs-mmed"}} })
	r.run(time.Minute, r.beats(nil))
	r.wantRole(RoleActive)
}

func TestMaintenanceFromPeer(t *testing.T) {
	r := newRig(t)
	r.deliver(r.peerHB(func(h *Heartbeat) { h.Maint, h.MaintVer = true, 3 }), nil)
	if !r.c.Status().Maintenance {
		t.Fatal("the peer's newer maintenance change was not adopted")
	}
	// An older change does not win.
	r.deliver(r.peerHB(func(h *Heartbeat) { h.Maint, h.MaintVer = false, 2 }), nil)
	if !r.c.Status().Maintenance {
		t.Fatal("an older change won")
	}
	// A local change outranks the peer's.
	r.c.setMaintenance(false)
	if hb := r.c.heartbeat(); hb.Maint || hb.MaintVer != 4 {
		t.Fatalf("heartbeat maint %t ver %d, want off at 4", hb.Maint, hb.MaintVer)
	}
	// A switchover still works in maintenance (2a).
	r.c.setMaintenance(true)
	r.deliver(r.peerHB(func(h *Heartbeat) { h.Term, h.Released, h.Maint, h.MaintVer = 1, true, true, 5 }), nil)
	r.tick()
	r.wantRole(RoleActive)
}

// After a promotion the cost is 5 until the peer's stubs are gone.
func TestCostBackToNormal(t *testing.T) {
	r := newRig(t)
	r.net.set(func(n *fakeNetwork) { n.ospf.PeerStubsGone = false })
	r.fence.set(func(f *fakeFencer) { f.state = "stopped" })
	r.run(10*time.Second, nil)
	r.wantRole(RoleActive)
	r.run(10*time.Second, nil)
	if calls := r.net.Calls(); indexOf(calls, "apply:active:10") >= 0 {
		t.Fatalf("calls %v: cost back to normal while the peer's stubs are still there", calls)
	}
	r.net.set(func(n *fakeNetwork) { n.ospf.PeerStubsGone = true })
	r.run(6*time.Second, nil)
	if calls := r.net.Calls(); calls[len(calls)-1] != "apply:active:10" {
		t.Fatalf("calls %v: want the normal cost", calls)
	}
	if st, _ := loadState(r.cfg.StateFile); st.Cost != CostNormal {
		t.Fatalf("persisted cost %d", st.Cost)
	}
}

// After a promotion the peer is re-seeded once, when it is back as standby.
func TestReseedOncePerRejoin(t *testing.T) {
	r := newRig(t)
	r.fence.set(func(f *fakeFencer) { f.state = "stopped" })
	r.run(10*time.Second, nil)
	r.wantRole(RoleActive)
	if hb := r.c.heartbeat(); hb.NeedReseed != r.c.Term() {
		t.Fatalf("need_reseed %d, want the promotion's term %d", hb.NeedReseed, r.c.Term())
	}
	// A standby that never was primary (a reboot of the standby): nothing.
	r.peerBoot = "peer-boot-2"
	r.run(10*time.Second, r.beats(nil))
	r.waitAsync()
	if n := r.data.count("reseed"); n != 0 {
		t.Fatalf("re-seeded a standby that was never primary %d times", n)
	}
	// The fenced former active comes back as standby (primary at term 1):
	// one re-seed, acknowledged in the heartbeats; the peer then clears it.
	need := uint64(1)
	r.run(10*time.Second, func() bool {
		r.deliver(r.peerHB(func(h *Heartbeat) { h.Term, h.NeedReseed = 1, need }), nil)
		if r.c.heartbeat().Reseeded == 1 {
			need = 0
		}
		return true
	})
	r.waitAsync()
	r.run(10*time.Second, r.beats(func(h *Heartbeat) { h.Term, h.NeedReseed = 1, need }))
	r.waitAsync()
	if n := r.data.count("reseed"); n != 1 || need != 0 {
		t.Fatalf("re-seeded %d times (want 1), peer flag %d", n, need)
	}
	// Primary again at another term: one more.
	r.run(10*time.Second, r.beats(func(h *Heartbeat) { h.Term, h.NeedReseed = 7, 7 }))
	r.waitAsync()
	if n := r.data.count("reseed"); n != 2 {
		t.Fatalf("re-seeded %d times, want 2", n)
	}
}

// A standby clears its re-seed flag when the active acknowledges it.
func TestReseedAcknowledged(t *testing.T) {
	r := newRig(t, withMarker(), withState(persisted{Term: 3}))
	if hb := r.c.heartbeat(); hb.NeedReseed != 3 {
		t.Fatalf("a resumed active must need a re-seed later: %d", hb.NeedReseed)
	}
	resp := make(chan response, 1)
	r.run(time.Second, r.beats(nil))
	r.c.handle(context.Background(), request{kind: "switchover", reply: resp})
	<-resp
	r.wantRole(RoleStandby)
	r.deliver(r.peerHB(func(h *Heartbeat) { h.Role, h.Term, h.Reseeded = RoleActive, 4, 2 }), nil)
	if r.c.heartbeat().NeedReseed != 3 {
		t.Fatal("cleared by an acknowledgement of another term")
	}
	r.deliver(r.peerHB(func(h *Heartbeat) { h.Role, h.Term, h.Reseeded = RoleActive, 4, 3 }), nil)
	if r.c.heartbeat().NeedReseed != 0 {
		t.Fatal("not cleared by the acknowledgement")
	}
	if st, _ := loadState(r.cfg.StateFile); st.NeedReseed != 0 {
		t.Fatal("the cleared flag is not persisted")
	}
}

// The standby follows the active peer.
func TestFollowOnStandby(t *testing.T) {
	r := newRig(t)
	r.run(11*time.Second, r.beats(activePeer(1)))
	r.waitAsync()
	if n := r.data.count("follow"); n < 2 {
		t.Fatalf("followed %d times in 11 s, want every reconcile", n)
	}
	if r.data.count("reseed") != 0 {
		t.Fatal("a standby never re-seeds")
	}
}

// T12: this node's loop paused 10 s (a paused VM): the timers restart, the
// peer is not lost, nothing is fenced. Silent afterwards, it is lost.
func TestPausedLoopNoFence(t *testing.T) {
	r := newRig(t)
	r.run(2*time.Second, r.beats(activePeer(1)))
	r.clk.Advance(10 * time.Second) // nothing ran meanwhile
	r.tick()
	r.run(time.Second, r.beats(activePeer(1)))
	if reads, stops := r.fence.counts(); reads != 0 || stops != 0 {
		t.Fatalf("hypervisor reads %d stops %d after a pause", reads, stops)
	}
	r.wantRole(RoleStandby)
	// The reset is a restart, not a disable: a real loss is still found.
	r.clk.Advance(10 * time.Second)
	r.tick()
	r.run(7*time.Second, nil)
	if _, stops := r.fence.counts(); stops != 0 {
		t.Fatal("fenced before the peer-lost time after a pause")
	}
	r.run(2*time.Second, nil)
	r.wantRole(RoleActive)
}

// T12: heartbeats with a bad MAC: FAULT and a flag, never fencing, never a
// promotion; the active keeps serving.
func TestBadMACNeverFences(t *testing.T) {
	other := []byte("ffffffffffffffffffffffffffffffff")
	r := newRig(t)
	r.run(time.Second, r.beats(activePeer(1)))
	r.run(time.Minute, func() bool { r.deliver(r.peerHB(activePeer(1)), other); return true })
	r.wantRole(RoleFault)
	if reads, stops := r.fence.counts(); reads != 0 || stops != 0 {
		t.Fatalf("hypervisor reads %d stops %d on bad MACs", reads, stops)
	}
	if st := r.c.Status(); !st.Peer.BadMAC || st.Peer.Lost {
		t.Fatalf("peer view %+v: want bad MAC, not lost", st.Peer)
	}
	// Good heartbeats again: standby.
	r.run(10*time.Second, r.beats(activePeer(1)))
	r.wantRole(RoleStandby)

	ra := newRig(t, withMarker())
	ra.run(time.Minute, func() bool { ra.deliver(ra.peerHB(nil), other); return true })
	ra.wantRole(RoleActive)
	if !ra.c.Status().Peer.BadMAC {
		t.Fatal("the active must flag the bad MAC")
	}
}

// A peer that claims this node's id is misconfigured: FAULT, no fencing.
func TestWrongPeerIDIsFault(t *testing.T) {
	r := newRig(t)
	r.run(30*time.Second, r.beats(func(h *Heartbeat) { h.Node = "a" }))
	r.wantRole(RoleFault)
	if reads, _ := r.fence.counts(); reads != 0 {
		t.Fatal("fencing path taken for a misconfigured peer")
	}
	if d := r.c.Status().Detail; !strings.Contains(d, "misconfigured") {
		t.Fatalf("detail %q", d)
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
	r.deliver(dup, nil, pathLink) // the same sequence again on the same path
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

// Datagrams from another address are ignored, even with the right key.
func TestHeartbeatFromStrangerIgnored(t *testing.T) {
	r := newRig(t)
	pkt, _ := seal(testKey, r.peerHB(nil))
	r.c.receive(pathLink, r.c.paths[pathMgmt].peer.Addr(), pkt)
	if r.c.peer.heard {
		t.Fatal("accepted a heartbeat from the wrong address for the path")
	}
}

// The status file is complete and written atomically.
func TestStatusFile(t *testing.T) {
	r := newRig(t)
	r.run(time.Second, r.beats(activePeer(3)))
	r.c.publish()
	b, err := os.ReadFile(r.cfg.StatusFile)
	if err != nil {
		t.Fatal(err)
	}
	var st Status
	if err := json.Unmarshal(b, &st); err != nil {
		t.Fatal(err)
	}
	if st.Node != "a" || st.Role != RoleStandby || st.Peer.Role != RoleActive || st.Peer.Term != 3 ||
		st.Peer.Management != "192.0.2.2" || st.Peer.SeenLink.IsZero() || st.Peer.SeenMgmt.IsZero() || st.Updated.IsZero() {
		t.Fatalf("status %+v", st)
	}
	if fi, _ := os.Stat(r.cfg.StatusFile); fi.Mode().Perm() != 0o640 {
		t.Fatalf("status file mode %v", fi.Mode().Perm())
	}
}

// A switchover is accepted only on the active, towards a ready peer.
func TestSwitchoverChecks(t *testing.T) {
	r := newRig(t)
	r.run(time.Second, r.beats(activePeer(1)))
	if ok, why := r.c.switchoverCheck(); ok || !strings.Contains(why, "not active") {
		t.Fatalf("standby accepted a switchover (%s)", why)
	}
	ra := newRig(t, withMarker())
	ra.run(time.Second, ra.beats(func(h *Heartbeat) { h.OSPF.Full = false }))
	if ok, why := ra.c.switchoverCheck(); ok || !strings.Contains(why, "cannot take over") {
		t.Fatalf("switchover towards a peer that cannot serve (%s)", why)
	}
	ra.run(time.Second, ra.beats(nil))
	resp := make(chan response, 1)
	ra.c.handle(context.Background(), request{kind: "switchover", reply: resp})
	if got := <-resp; !got.Accepted {
		t.Fatalf("switchover refused: %s", got.Reason)
	}
	ra.wantRole(RoleStandby)
	if hb := ra.c.heartbeat(); !hb.Released {
		t.Fatal("the switchover did not release")
	}
}

// The fencing test.
func TestFenceTest(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	if ft := r.c.FenceTest(ctx); ft.OK || !strings.Contains(ft.Detail, "no heartbeat") {
		t.Fatalf("fence test before any heartbeat: %+v", ft)
	}
	r.deliver(r.peerHB(func(h *Heartbeat) { h.MACs = []string{"02:00:00:00:00:0b", "02:00:00:00:00:0c"} }), nil)
	r.fence.set(func(f *fakeFencer) { f.macs = []string{"02:00:00:00:00:0b", "02:00:00:00:00:0c"} })
	if ft := r.c.FenceTest(ctx); !ft.OK {
		t.Fatalf("fence test: %+v", ft)
	}
	r.fence.set(func(f *fakeFencer) { f.macs = []string{"02:00:00:00:00:0b"} })
	if ft := r.c.FenceTest(ctx); ft.OK || !strings.Contains(ft.Detail, "wrong VMID") {
		t.Fatalf("fence test with a missing NIC: %+v", ft)
	}
	r.fence.set(func(f *fakeFencer) { f.macs = []string{"02:00:00:00:00:0a"} })
	if ft := r.c.FenceTest(ctx); ft.OK || !strings.Contains(ft.Detail, "own VM") {
		t.Fatalf("fence test on this node's own VM: %+v", ft)
	}
	r.fence.set(func(f *fakeFencer) { f.err = errTest })
	if ft := r.c.FenceTest(ctx); ft.OK || !strings.Contains(ft.Detail, "does not answer") {
		t.Fatalf("fence test, hypervisor down: %+v", ft)
	}
	r.c.act.Fencer = nil
	if ft := r.c.FenceTest(ctx); ft.OK || !strings.Contains(ft.Detail, "not configured") {
		t.Fatalf("fence test without a fencer: %+v", ft)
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
	if r.cfg.Timers != DefaultTimers() || r.cfg.Port != HeartbeatPort {
		t.Fatalf("timers %+v port %d", r.cfg.Timers, r.cfg.Port)
	}
	if !slices.Equal(r.c.restartCounterNFs(), []string{"mme", "sgwc", "smf"}) {
		t.Fatalf("restart counter NFs %v", r.c.restartCounterNFs())
	}
}

// The databases are kept in the role's mode on every reconcile, not only at
// the transitions: a MariaDB restarted on the active node comes back
// read-only (the drop-in's default), and the next reconcile (within the
// reconcile interval) turns it writable again. A change is logged each time,
// a failure once.
func TestEnforceDatabaseRoleEveryReconcile(t *testing.T) {
	var logs bytes.Buffer
	r := newRig(t, withMarker(), withState(persisted{Term: 2, LastActive: true, Cost: CostNormal}))
	r.c.log = slog.New(slog.NewTextHandler(&logs, nil))
	r.wantRole(RoleActive)
	enforced := func() []Role {
		r.data.mu.Lock()
		defer r.data.mu.Unlock()
		return append([]Role(nil), r.data.enforced...)
	}
	r.run(11*time.Second, r.beats(nil))
	got := enforced()
	if len(got) < 2 {
		t.Fatalf("enforced %v in 11 s, want every reconcile (5 s)", got)
	}
	for _, role := range got {
		if role != RoleActive {
			t.Fatalf("enforced %v on the active node", got)
		}
	}
	// MariaDB restarted: the next reconcile finds it read-only and fixes it.
	r.data.set(func(d *fakeData) { d.enforceOut = []string{"MariaDB read_only turned OFF"} })
	r.run(6*time.Second, r.beats(nil))
	if n := strings.Count(logs.String(), "database role re-asserted"); n != 1 {
		t.Fatalf("logged the change %d times, want once:\n%s", n, logs.String())
	}
	// A failure is logged once while it lasts.
	r.data.set(func(d *fakeData) { d.enforceErr = errors.New("mariadb: connection refused") })
	r.run(16*time.Second, r.beats(nil))
	if n := strings.Count(logs.String(), "keeping the databases in the role's mode"); n != 1 {
		t.Fatalf("logged the failure %d times, want once:\n%s", n, logs.String())
	}
	r.wantRole(RoleActive)

	// A standby keeps its databases read-only the same way.
	s := newRig(t)
	s.run(11*time.Second, s.beats(activePeer(1)))
	s.waitAsync()
	s.data.mu.Lock()
	sb := append([]Role(nil), s.data.enforced...)
	s.data.mu.Unlock()
	if len(sb) < 2 {
		t.Fatalf("standby enforced %v in 11 s, want every reconcile", sb)
	}
	for _, role := range sb {
		if role != RoleStandby && role != RoleFault {
			t.Fatalf("standby enforced %v", sb)
		}
	}
}
