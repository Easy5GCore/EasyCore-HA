package epdg

import (
	"fmt"
	"slices"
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
