package epdg

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/ha"
)

// Both nodes start at once (several tick phases): each bucket goes to its
// preferred node, and at no step is a bucket announced by both.
func TestSimColdStart(t *testing.T) {
	for seed := int64(1); seed <= 16; seed++ {
		t.Run(fmt.Sprint("seed ", seed), func(t *testing.T) {
			w := newSim(t, seed)
			w.addUEs(3)
			w.startPair()
			w.run(30 * time.Second)
			if got := w.layout(); got != "a b a b" {
				t.Fatalf("layout %s", got)
			}
			for i := range 4 {
				if n := w.uesOn(w.n[i%2], i); n != 3 {
					t.Errorf("bucket %d: %d phones on its holder, want 3", i, n)
				}
			}
			if mv := append(w.a().events(EventMove), w.b().events(EventMove)...); len(mv) > 0 {
				t.Errorf("a cold start moved buckets: %+v", mv)
			}
		})
	}
}

// One node boots long after the other: the first takes every bucket once
// the dead interval has passed, the second gets its own back after
// hold_down, one at a time.
func TestSimColdStartOneLate(t *testing.T) {
	w := newSim(t, 7)
	w.addUEs(2)
	w.a().boot()
	w.until("a takes its own buckets", 30*time.Second, func() bool { return w.layout() == "a - a -" })
	w.until("a takes every bucket", 60*time.Second, func() bool { return w.layout() == "a a a a" })
	w.run(10 * time.Second)
	w.b().boot()
	w.run(time.Minute)
	if got := w.layout(); got != "a a a a" {
		t.Fatalf("before hold_down: layout %s", got)
	}
	w.until("b gets its buckets back", 3*time.Minute, func() bool { return w.layout() == "a b a b" })
	w.run(3 * time.Second) // the move's event follows the target's announce
	mv := w.a().events(EventMove)
	if len(mv) != 2 || mv[1].At.Sub(mv[0].At) < handBackGap {
		t.Fatalf("hand-backs: %+v", mv)
	}
	for _, e := range mv {
		if e.Reason != "handback" || e.From != "a" || e.To != "b" || e.Released == nil || *e.Released != 2 {
			t.Errorf("hand-back event %+v", e)
		}
	}
}

// The peer dies: after the dead interval the survivor adopts its buckets
// (a failover in the feed); the phones reconnect to it.
func TestSimPeerDeath(t *testing.T) {
	w := newSim(t, 11)
	w.addUEs(2)
	w.startPair()
	w.run(10 * time.Second)
	w.b().kill()
	w.run(w.dead - 5*time.Second)
	if got := w.layout(); got != "a - a -" {
		t.Fatalf("within the dead interval: layout %s", got)
	}
	w.until("a adopts b's buckets", 15*time.Second, func() bool { return w.layout() == "a a a a" })
	w.run(20 * time.Second)
	for i := range 4 {
		if n := w.uesOn(w.a(), i); n != 2 {
			t.Errorf("bucket %d: %d phones on a", i, n)
		}
	}
	var fo []string
	for _, e := range w.a().events(EventMove) {
		if e.Reason == "failover" && e.From == "b" && e.To == "a" {
			fo = append(fo, e.Address)
		}
	}
	if len(fo) != 2 {
		t.Fatalf("failover events %v", fo)
	}
	var ad []string
	for _, e := range w.a().events(EventAdopt) {
		if e.Reason == "failover" && e.From == "b" {
			ad = append(ad, e.Address)
		}
	}
	if !slices.Equal(ad, fo) {
		t.Fatalf("failover adoptions %v, moves %v", ad, fo)
	}
}

// The peer returns: hand-back after hold_down, one bucket at a time,
// call-free only; a bucket with a call stays until the call ends.
func TestSimPeerReturnCallFree(t *testing.T) {
	w := newSim(t, 12)
	w.addUEs(2)
	w.startPair()
	w.b().kill()
	w.until("a holds all", 70*time.Second, func() bool { return w.layout() == "a a a a" })
	w.run(15 * time.Second)
	call := w.ue(3, 0)
	w.setCall(call, true)
	w.b().boot()
	w.run(time.Minute)
	if got := w.layout(); got != "a a a a" {
		t.Fatalf("before hold_down: %s", got)
	}
	w.until("bucket 1 back on b", 3*time.Minute, func() bool { return w.layout() == "a b a a" })
	w.run(3 * time.Minute)
	if got := w.layout(); got != "a b a a" {
		t.Fatalf("the bucket with a call moved: %s", got)
	}
	if call.on != w.a() {
		t.Fatal("the call's phone lost its tunnel")
	}
	w.setCall(call, false)
	w.until("bucket 3 back on b after the call", callRetry+20*time.Second, func() bool { return w.layout() == "a b a b" })
}

// Operator commands, from either node: move (placed, no hand-back), hand-
// back, drain (the node keeps serving, takes nothing), undrain.
func TestSimOperatorCommands(t *testing.T) {
	w := newSim(t, 13)
	w.addUEs(2)
	w.startPair()
	w.run(10 * time.Second)
	// Bucket 0 is a's; ask b to move it to b.
	r := w.cmd(w.b(), Command{Kind: "move", Addr: "198.51.100.30", To: "b"}, time.Minute)
	if !r.Accepted || !slices.Equal(r.Moved, []string{"198.51.100.30"}) {
		t.Fatalf("move: %+v", r)
	}
	w.until("b announces bucket 0", 5*time.Second, func() bool { return w.layout() == "b b a b" })
	w.run(w.cfg.Buckets.HoldDown + time.Minute)
	if got := w.layout(); got != "b b a b" {
		t.Fatalf("an operator's placement was handed back: %s", got)
	}
	r = w.cmd(w.a(), Command{Kind: "handback"}, 2*time.Minute)
	if !r.Accepted || !slices.Equal(r.Moved, []string{"198.51.100.30"}) {
		t.Fatalf("handback: %+v", r)
	}
	w.until("preferred again", 5*time.Second, func() bool { return w.layout() == "a b a b" })
	// Drain a (asked on b).
	r = w.cmd(w.b(), Command{Kind: "drain", Node: "a"}, 3*time.Minute)
	if !r.Accepted || len(r.Moved) != 2 {
		t.Fatalf("drain: %+v", r)
	}
	w.until("b holds all", 5*time.Second, func() bool { return w.layout() == "b b b b" })
	w.run(3 * time.Minute)
	if got := w.layout(); got != "b b b b" {
		t.Fatalf("a drained node took buckets: %s", got)
	}
	if st := w.a().m.Status(); !st.Serving["a"].Ready || !st.Serving["a"].Draining {
		t.Fatalf("drained a: %+v", st.Serving["a"])
	}
	r = w.cmd(w.a(), Command{Kind: "undrain", Node: "a"}, time.Minute)
	if !r.Accepted {
		t.Fatalf("undrain: %+v", r)
	}
	// Undrained: hand-back at once (no hold_down), one at a time.
	w.until("a gets its buckets back", 60*time.Second, func() bool { return w.layout() == "a b a b" })
	// Bad commands are refused with a reason.
	for _, c := range []Command{{Kind: "move", Addr: "192.0.2.99", To: "a"}, {Kind: "move", Addr: "198.51.100.30", To: "c"},
		{Kind: "drain", Node: "x"}, {Kind: "nope"}} {
		if r := w.cmd(w.a(), c, 10*time.Second); r.Accepted || r.Reason == "" {
			t.Errorf("%+v: %+v", c, r)
		}
	}
}

// A move with a call is refused (its bucket named in skipped_calls); with
// force it goes, and the call's phone reconnects to the new holder.
func TestSimForceWithCalls(t *testing.T) {
	w := newSim(t, 14)
	w.addUEs(2)
	w.startPair()
	w.run(10 * time.Second)
	call := w.ue(0, 1)
	w.setCall(call, true)
	r := w.cmd(w.a(), Command{Kind: "move", Addr: "198.51.100.30", To: "b"}, time.Minute)
	if r.Accepted || !slices.Equal(r.SkippedCalls, []string{"198.51.100.30"}) || len(r.Moved) != 0 {
		t.Fatalf("move with a call: %+v", r)
	}
	if got := w.layout(); got != "a b a b" {
		t.Fatalf("refused move changed the layout: %s", got)
	}
	r = w.cmd(w.a(), Command{Kind: "move", Addr: "198.51.100.30", To: "b", Force: true}, time.Minute)
	if !r.Accepted || !slices.Equal(r.Moved, []string{"198.51.100.30"}) {
		t.Fatalf("forced move: %+v", r)
	}
	w.until("the call's phone is on b", 20*time.Second, func() bool { return call.on == w.b() })
	mv := w.a().events(EventMove)
	if len(mv) != 1 || !mv[0].Force || mv[0].Reason != "operator" || *mv[0].Released != 2 {
		t.Fatalf("move events %+v", mv)
	}
}

// A dual announce (a node holds a bucket the other holds too): the one
// with the older term drops that bucket only, the others stay.
func TestSimDualAnnounceResolved(t *testing.T) {
	for _, newer := range []string{"b", "a"} {
		t.Run("newer "+newer, func(t *testing.T) {
			w := newSim(t, 15)
			w.allowDual = true
			w.startPair()
			w.run(10 * time.Second)
			// b adopts a's bucket 0 behind the rules' back (a bug, a stale
			// controller): with a newer term, or an older one.
			b := w.b()
			v := b.m.observe(t.Context(), w.now)
			b.m.adopt(t.Context(), v, []int{0}, map[int]string{0: "test"})
			if newer == "a" {
				// b's stub carries an older term than a's (a stale node).
				b.m.t.b[0].term = 0
				if err := b.m.setCosts(t.Context(), map[int]int{0: ha.FloatingCost(0)}); err != nil {
					t.Fatal(err)
				}
			}
			start := w.now
			w.until("the conflict ends", 5*time.Second, func() bool {
				l := w.layout()
				return !strings.Contains(l, "ab")
			})
			if d := w.now.Sub(start); d > 3*time.Second {
				t.Errorf("the dual announce lasted %s", d)
			}
			want := map[string]string{"b": "b b a b", "a": "a b a b"}[newer]
			if got := w.layout(); got != want {
				t.Fatalf("layout %s, want %s", got, want)
			}
			w.allowDual = false
			w.dual = nil
			w.run(30 * time.Second)
			if got := w.layout(); got != want {
				t.Fatalf("after: layout %s", got)
			}
			loser := map[string]*simNode{"b": w.a(), "a": w.b()}[newer]
			if ev := loser.events(EventConflict); len(ev) == 0 || ev[0].Action != "drop" {
				t.Errorf("conflict events %+v", ev)
			}
		})
	}
}

// A node cut off from its upstream router: the peer adopts its buckets;
// back, it sees the newer holder and drops them (the overlap is short and
// the routers use the newer, cheaper stub meanwhile).
func TestSimStaleAnnouncer(t *testing.T) {
	w := newSim(t, 16)
	w.allowDual = true
	w.addUEs(1)
	w.startPair()
	w.run(w.dead) // past b's start-up grace
	w.a().setAttached(false)
	w.until("b adopts a's buckets", 15*time.Second, func() bool { return w.layout() == "b b b b" })
	w.run(10 * time.Second)
	w.dual = nil
	w.a().setAttached(true)
	w.run(5 * time.Second)
	if len(w.dual) > 25 { // 100 ms steps
		t.Fatalf("the stale stubs stayed %d steps: %v", len(w.dual), w.dual)
	}
	for _, d := range w.dual {
		if !strings.Contains(d, "a cost 5") && strings.Contains(d, "b cost 6") {
			t.Errorf("the stale holder was the cheaper one: %s", d)
		}
	}
	w.dual = nil
	w.allowDual = false
	// a gets its own buckets back by hand-back.
	w.until("hand-back to a", 4*time.Minute, func() bool { return w.layout() == "a b a b" })
}

// Serving down on a node: it releases every bucket (Released), the peer
// adopts them at once; a starts serving again after its back-off, and
// gets them back after hold_down.
func TestSimServingDown(t *testing.T) {
	w := newSim(t, 17)
	w.addUEs(1)
	w.startPair()
	w.run(10 * time.Second)
	w.a().failServing(true)
	w.run(servingFail - 2*time.Second)
	if got := w.layout(); got != "a b a b" {
		t.Fatalf("released before servingFail: %s", got)
	}
	w.until("b adopts a's buckets", 6*time.Second, func() bool { return w.layout() == "b b b b" })
	if w.a().unit {
		t.Fatal("the unhealthy serving unit was not stopped")
	}
	w.a().failServing(false)
	w.until("a serves again", servingBackoff+20*time.Second, func() bool { return w.a().m.Status().Serving["a"].Ready })
	w.until("a gets its buckets back", w.cfg.Buckets.HoldDown+time.Minute, func() bool { return w.layout() == "a b a b" })
	rel := w.a().events(EventRelease)
	if len(rel) < 2 || rel[0].Reason != "serving-down" {
		t.Fatalf("release events %+v", rel)
	}
}

// Alone (the peer is dead), a status that does not answer keeps the buckets for servingFailAlone, not servingFail:
// with no one to take them, giving them up only ends every session here (the lab, 2026-12-29: a daemon waiting on
// a slow AAA after a failover, and the node flapped every minute).
func TestSimServingStatusAlone(t *testing.T) {
	w := newSim(t, 41)
	w.addUEs(1)
	w.startPair()
	w.run(10 * time.Second)
	w.b().kill()
	w.until("a adopts b's buckets", w.dead+15*time.Second, func() bool { return w.layout() == "a a a a" })
	w.a().slowStatus(true)
	w.run(servingFailAlone - 5*time.Second)
	if got := w.layout(); got != "a a a a" || !w.a().unit {
		t.Fatalf("gave up within servingFailAlone with no peer to take the buckets: %s", got)
	}
	w.until("a gives serving up after servingFailAlone", 15*time.Second, func() bool { return !w.a().unit })
}

// With the peer taking buckets, the same status failure gives them up after servingFail.
func TestSimServingStatusWithPeer(t *testing.T) {
	w := newSim(t, 42)
	w.addUEs(1)
	w.startPair()
	w.run(10 * time.Second)
	w.a().slowStatus(true)
	w.until("b adopts a's buckets", servingFail+6*time.Second, func() bool { return w.layout() == "b b b b" })
}

// The flap guard: a bucket moved more than three times in ten minutes is
// pinned; a move is refused then, a forced one goes and lifts the pin.
func TestSimFlapGuard(t *testing.T) {
	w := newSim(t, 18)
	w.cfg.Buckets.MaxMoves = 100
	for _, n := range w.n {
		n.cfg = w.cfg
	}
	w.startPair()
	w.run(10 * time.Second)
	for k, to := range []string{"a", "b", "a", "b"} {
		r := w.cmd(w.a(), Command{Kind: "move", Addr: "198.51.100.40", To: to}, time.Minute)
		if !r.Accepted {
			t.Fatalf("move %d: %+v", k, r)
		}
		w.run(25 * time.Second)
	}
	st := w.a().m.Status()
	if st.Buckets[1].State != "pinned" || st.Buckets[1].PinnedUntil == nil {
		t.Fatalf("not pinned: %+v", st.Buckets[1])
	}
	r := w.cmd(w.b(), Command{Kind: "move", Addr: "198.51.100.40", To: "a"}, time.Minute)
	if r.Accepted || !strings.Contains(r.Reason, "pinned") {
		t.Fatalf("move of a pinned bucket: %+v", r)
	}
	r = w.cmd(w.b(), Command{Kind: "move", Addr: "198.51.100.40", To: "a", Force: true}, time.Minute)
	if !r.Accepted {
		t.Fatalf("forced move: %+v", r)
	}
	w.until("a holds bucket 1", 5*time.Second, func() bool { return w.layout() == "a a a b" })
	if ev := w.b().events(EventPinned); len(ev) == 0 {
		t.Error("no pinned event")
	}
}

// The move limit: max_moves_per_10m across the pair refuses a further
// operator move (not a forced one).
func TestSimMoveLimit(t *testing.T) {
	w := newSim(t, 19)
	w.cfg.Buckets.MaxMoves = 2
	for _, n := range w.n {
		n.cfg = w.cfg
	}
	w.startPair()
	w.run(10 * time.Second)
	for _, c := range []Command{{Kind: "move", Addr: "198.51.100.30", To: "b"}, {Kind: "move", Addr: "198.51.100.40", To: "a"}} {
		if r := w.cmd(w.a(), c, time.Minute); !r.Accepted {
			t.Fatalf("%+v: %+v", c, r)
		}
		w.run(5 * time.Second)
	}
	r := w.cmd(w.b(), Command{Kind: "move", Addr: "198.51.100.41", To: "b"}, time.Minute)
	if r.Accepted || !strings.Contains(r.Reason, "move limit") {
		t.Fatalf("third move: %+v", r)
	}
	r = w.cmd(w.b(), Command{Kind: "move", Addr: "198.51.100.41", To: "b", Force: true}, time.Minute)
	if !r.Accepted {
		t.Fatalf("forced third move: %+v", r)
	}
	if st := w.a().m.Status(); st.Settings.MovesRecent != 2 || st.Settings.MaxMoves != 2 {
		t.Fatalf("settings %+v", st.Settings)
	}
}

// The peer channel blocked, the database fine: nothing moves, nothing is
// adopted twice. Serving down on one node meanwhile: the other adopts
// after the channel's silence, never doubled.
func TestSimChannelBlocked(t *testing.T) {
	w := newSim(t, 20)
	w.addUEs(1)
	w.startPair()
	w.run(10 * time.Second)
	w.blocked = true
	w.run(3 * time.Minute)
	if got := w.layout(); got != "a b a b" {
		t.Fatalf("blocked channel: %s", got)
	}
	if len(w.a().events(EventMove))+len(w.b().events(EventMove)) > 0 {
		t.Fatal("moves with the channel blocked")
	}
	w.b().failServing(true)
	w.until("a adopts b's buckets", servingFail+20*time.Second, func() bool { return w.layout() == "a a a a" })
	// Lossy, not blocked: hand-back still works.
	w.blocked, w.loss = false, 0.3
	w.b().failServing(false)
	w.until("b gets its buckets back", servingBackoff+w.cfg.Buckets.HoldDown+2*time.Minute, func() bool { return w.layout() == "a b a b" })
}

// A drained restart of one node: its buckets go to the peer, the ePDG
// restarts, and they come back at once (no hold_down).
func TestSimDrainedRestartOne(t *testing.T) {
	w := newSim(t, 21)
	w.addUEs(2)
	w.startPair()
	w.run(10 * time.Second)
	starts := w.a().starts
	r := w.cmd(w.b(), Command{Kind: "restart", Node: "a"}, 5*time.Minute)
	if !r.Accepted || len(r.Moved) != 2 {
		t.Fatalf("restart a: %+v", r)
	}
	if w.a().starts != starts+1 || w.a().stops < 1 {
		t.Fatalf("starts %d stops %d", w.a().starts, w.a().stops)
	}
	w.until("a gets its buckets back", time.Minute, func() bool { return w.layout() == "a b a b" })
	var reasons []string
	for _, e := range w.a().events(EventMove) {
		reasons = append(reasons, e.Reason)
	}
	if !slices.Equal(reasons, []string{"restart", "restart"}) {
		t.Errorf("a's moves %v", reasons)
	}
}

// Both nodes restarted drained, one after the other (one command), and the
// automatic one when files the ePDG reads change on both at once: never
// both restarting together.
func TestSimDrainedRestartBoth(t *testing.T) {
	w := newSim(t, 22)
	w.addUEs(1)
	w.startPair()
	w.run(10 * time.Second)
	r := w.cmd(w.a(), Command{Kind: "restart", Node: "both"}, 15*time.Minute)
	if !r.Accepted {
		t.Fatalf("restart both: %+v", r)
	}
	w.until("preferred again", 2*time.Minute, func() bool { return w.layout() == "a b a b" })
	sa, sb := w.a().starts, w.b().starts
	w.a().m.OnFilesChanged([]string{"/opt/epdg/epdg/epdg.yaml"})
	w.b().m.OnFilesChanged([]string{"/opt/epdg/epdg/epdg.yaml", "/opt/epdg/aaa/x"})
	w.a().m.OnFilesChanged([]string{"/opt/epdg/aaa/only-the-aaa"})
	for end := w.now.Add(10 * time.Minute); w.now.Before(end); {
		w.step()
		if !w.a().unit && !w.b().unit {
			t.Fatal("both serving units down at once")
		}
		if w.a().starts > sa && w.b().starts > sb && w.layout() == "a b a b" {
			break
		}
	}
	if w.a().starts != sa+1 || w.b().starts != sb+1 || w.layout() != "a b a b" {
		t.Fatalf("automatic restarts: a %d->%d b %d->%d layout %s", sa, w.a().starts, sb, w.b().starts, w.layout())
	}
}

// A controller restart (the host keeps serving) changes nothing; a host
// shutdown signals Released so the peer adopts as soon as the stubs go.
func TestSimControllerRestart(t *testing.T) {
	w := newSim(t, 23)
	w.addUEs(1)
	w.startPair()
	w.run(10 * time.Second)
	a := w.a()
	starts, stops := a.starts, a.stops
	a.stopController()
	w.run(5 * time.Second)
	a.startController()
	w.run(30 * time.Second)
	if got := w.layout(); got != "a b a b" || a.starts != starts || a.stops != stops {
		t.Fatalf("controller restart: layout %s starts %d->%d stops %d->%d", got, starts, a.starts, stops, a.stops)
	}
	for i := range 4 {
		holder := w.n[i%2]
		if n := w.uesOn(holder, i); n != 1 {
			t.Errorf("bucket %d lost its phone", i)
		}
	}
}

// A preferred change by reload: hand-backs follow (call-free, the move
// limit), no restart; a structural change is refused.
func TestSimReload(t *testing.T) {
	w := newSim(t, 24)
	w.startPair()
	w.run(10 * time.Second)
	nc := simConfig(t, func(y string) string {
		y = strings.Replace(y, "- {address: 198.51.100.41/32}", "- {address: 198.51.100.41/32, preferred: b}", 1)
		return strings.Replace(y, "call_free:", "weights: {a: 25, b: 75}\n  call_free:", 1)
	})
	for _, n := range w.n {
		n.cfg = nc
	}
	r := w.cmd(w.a(), Command{Kind: "reload"}, 10*time.Second)
	if !r.Accepted || !strings.Contains(r.Reason, "abab -> abbb") {
		t.Fatalf("reload a: %+v", r)
	}
	w.run(5 * time.Second)
	if got := w.layout(); got != "a b a b" {
		t.Fatalf("moved before both nodes agree: %s", got)
	}
	if r := w.cmd(w.b(), Command{Kind: "reload"}, 10*time.Second); !r.Accepted {
		t.Fatalf("reload b: %+v", r)
	}
	w.until("bucket 2 to b", 30*time.Second, func() bool { return w.layout() == "a b b b" })
	st := w.a().m.Status()
	if st.Serving["a"].Weight != 25 || st.Serving["b"].TargetShare != 75 || st.Settings.Preferred != "abbb" {
		t.Fatalf("status after reload: %+v %+v", st.Serving, st.Settings)
	}
	if ev := w.a().events(EventWeights); len(ev) != 1 || ev[0].NewWeights.B != 75 || ev[0].OldPreferred != "abab" {
		t.Fatalf("weight events %+v", ev)
	}
	bad := simConfig(t, func(y string) string { return strings.Replace(y, "peer_port: 7847", "peer_port: 7848", 1) })
	w.a().cfg = bad
	if r := w.cmd(w.a(), Command{Kind: "reload"}, 10*time.Second); r.Accepted || !strings.Contains(r.Reason, "peer_port") {
		t.Fatalf("structural reload: %+v", r)
	}
	if w.a().starts != 1 || w.b().starts != 1 {
		t.Fatal("a reload restarted serving")
	}
}

// auto_handback off: after a failover the buckets stay until an operator
// hands them back.
func TestSimAutoHandbackOff(t *testing.T) {
	w := newSim(t, 25)
	w.cfg = simConfig(t, func(y string) string {
		return strings.Replace(y, "call_free:", "auto_handback: false\n  call_free:", 1)
	})
	for _, n := range w.n {
		n.cfg = w.cfg
	}
	w.startPair()
	w.b().kill()
	w.until("a holds all", 70*time.Second, func() bool { return w.layout() == "a a a a" })
	w.b().boot()
	w.run(w.cfg.Buckets.HoldDown + 2*time.Minute)
	if got := w.layout(); got != "a a a a" {
		t.Fatalf("auto hand-back off, but: %s", got)
	}
	if r := w.cmd(w.b(), Command{Kind: "handback"}, 3*time.Minute); !r.Accepted || len(r.Moved) != 2 {
		t.Fatalf("handback: %+v", r)
	}
	w.until("preferred", 5*time.Second, func() bool { return w.layout() == "a b a b" })
}

// A host shutdown: the controller signals every bucket Released, FRR
// flushes its LSA, and the survivor adopts at once (no dead interval).
func TestSimShutdown(t *testing.T) {
	w := newSim(t, 26)
	w.addUEs(1)
	w.startPair()
	w.run(w.dead)
	w.b().shutdown()
	start := w.now
	w.until("a adopts b's buckets", 10*time.Second, func() bool { return w.layout() == "a a a a" })
	if d := w.now.Sub(start); d > 3*time.Second {
		t.Errorf("adopted after %s", d)
	}
	for _, e := range w.a().events(EventAdopt) {
		if e.Address == "198.51.100.40" && (e.Reason != "failover" || e.From != "b") {
			t.Errorf("adopt event %+v", e)
		}
	}
}

// A control-role switchover while both nodes serve: the buckets do not
// move, serving is not restarted, and frr.conf, written by the control
// role (svc0) and the bucket manager (swu<i>) at once, keeps both.
func TestSimControlSwitchoverWhileServing(t *testing.T) {
	w := newSim(t, 27)
	w.addUEs(2)
	w.startPair()
	w.run(10 * time.Second)
	nets := make([]*Net, 2)
	hosts := make([]*host, 2)
	for i, sn := range w.n {
		h, _ := newHostCfg(t, aaConfig(t))
		p := h.paths
		p.FRRConf = sn.paths.FRRConf
		nets[i] = New(testNode(), aaConfig(t), WithRunner(h), WithPaths(p), WithAddrs(h.linkAddrs), WithAllAddrs(h.allAddrs),
			WithSleep(h.sleep), WithHTTPGet(h.httpGet), WithSettle(2*time.Second, 400*time.Millisecond), WithClock(h.clock), WithLogger(slogDiscard()))
		hosts[i] = h
	}
	starts := []int{w.a().starts, w.b().starts}
	stops := []int{w.a().stops, w.b().stops}
	done := make(chan error, 1)
	go func() {
		ctx := context.Background()
		for k := range 3 {
			if err := nets[0].Activate(ctx, 59990-k); err != nil {
				done <- err
				return
			}
			if err := nets[0].Release(ctx); err != nil {
				done <- err
				return
			}
			if err := nets[1].Activate(ctx, 59980-k); err != nil {
				done <- err
				return
			}
			if err := nets[1].Release(ctx); err != nil {
				done <- err
				return
			}
		}
		done <- nets[0].Activate(ctx, 59970)
	}()
	for finished := false; !finished; {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
			finished = true
		default:
			w.step()
			if got := w.layout(); got != "a b a b" {
				t.Fatalf("a bucket moved during the switchover: %s", got)
			}
		}
	}
	w.run(5 * time.Second)
	for i, sn := range w.n {
		if sn.starts != starts[i] || sn.stops != stops[i] {
			t.Errorf("node %s: serving restarted", sn.node.ID)
		}
	}
	// A move now (bucket costs change) while the control role writes too.
	go func() { done <- nets[0].Release(context.Background()) }()
	if r := w.cmd(w.a(), Command{Kind: "move", Addr: "198.51.100.30", To: "b"}, time.Minute); !r.Accepted {
		t.Fatalf("move: %+v", r)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	w.run(5 * time.Second)
	for _, sn := range w.n {
		b, err := os.ReadFile(sn.paths.FRRConf)
		if err != nil {
			t.Fatal(err)
		}
		conf := string(b)
		for i := range 4 {
			want := sn.m.t.cost[i]
			if got := confCost(conf, fmt.Sprint("swu", i)); got != want {
				t.Errorf("node %s: frr.conf swu%d cost %d, applied %d", sn.node.ID, i, got, want)
			}
		}
		if confCost(conf, "svc0") == 0 {
			t.Errorf("node %s: the control role's svc0 cost is gone:\n%s", sn.node.ID, conf)
		}
	}
	for _, h := range hosts {
		for _, c := range h.changes {
			if strings.Contains(c, "swu") || strings.Contains(c, "epdg-serve") {
				t.Errorf("the control role ran %q", c)
			}
		}
	}
}

// confCost is the `ip ospf cost` in iface's block of an frr.conf (0: none).
func confCost(conf, iface string) int {
	in := false
	for _, l := range strings.Split(conf, "\n") {
		f := strings.Fields(l)
		switch {
		case len(f) == 2 && f[0] == "interface":
			in = f[1] == iface
		case in && len(f) == 4 && f[0] == "ip" && f[2] == "cost":
			n, _ := strconv.Atoi(f[3])
			return n
		}
	}
	return 0
}

// A phone with tunnels on two buckets ties them together: the hand-back of
// one moves both when both go to the same node, and neither when one of
// them is this node's own.
func TestSimLinkedBuckets(t *testing.T) {
	w := newSim(t, 28)
	w.addUEs(1)
	w.startPair()
	w.b().kill()
	w.until("a holds all", 70*time.Second, func() bool { return w.layout() == "a a a a" })
	w.run(15 * time.Second)
	// One phone on buckets 1 and 3 (both b's): one IMSI, two SAs.
	w.mu.Lock()
	w.ue(3, 0).imsi = w.ue(1, 0).imsi
	w.mu.Unlock()
	w.b().boot()
	w.until("b gets 1 and 3 back", 4*time.Minute, func() bool { return w.layout() == "a b a b" })
	w.run(3 * time.Second)
	var mv []Event
	for _, e := range w.a().events(EventMove) {
		if e.Reason == "handback" {
			mv = append(mv, e)
		}
	}
	if len(mv) != 2 || !mv[0].At.Equal(mv[1].At) {
		t.Fatalf("linked buckets did not move together: %+v", mv)
	}
}
