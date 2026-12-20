package ha

import (
	"context"
	"errors"
	"os"
	"slices"
	"testing"
	"time"
)

func TestPermit(t *testing.T) {
	if err := Permit(context.Background()); err != nil {
		t.Fatalf("no token: %v", err)
	}
	tok := &token{name: "x"}
	ctx, cancel := context.WithCancel(withToken(context.Background(), tok))
	if err := Permit(ctx); err != nil {
		t.Fatalf("live token: %v", err)
	}
	tok.revoked.Store(true)
	if err := Permit(ctx); !errors.Is(err, ErrAbandoned) {
		t.Fatalf("revoked token: %v", err)
	}
	cancel()
	tok.revoked.Store(false)
	if err := Permit(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled context: %v", err)
	}
}

// promoting is a standby rig whose promotion is blocked in the databases'
// step (Data.Promote hangs).
func promoting(t *testing.T) *rig {
	t.Helper()
	r := standbyBehind(t)
	r.blk.block("promote")
	r.peerW(func(n *wnode) { n.cost = 0 })
	if !r.until(10*time.Second, r.beats(releasedPeer(1)), func() bool { return r.c.Role() == RolePromoting }) {
		r.wantRole(RolePromoting)
	}
	return r
}

// A watchdog firing during a long promotion (critic scenario): a 20-s
// promotion keeps both watchdogs fed, inside its deadline.
func TestLongPromotionKeepsFeeding(t *testing.T) {
	r := promoting(t)
	for range 200 {
		r.clk.Advance(100 * time.Millisecond)
		r.deliver(r.peerHB(releasedPeer(1)), nil)
		r.tick()
		r.c.supervise()
		if wd := r.c.Status().Watchdog; !wd.Feeding {
			t.Fatalf("starved during a 20-s promotion: %s", wd.Starved)
		}
	}
	r.blk.release("promote")
	r.settle()
	r.tick()
	r.wantRole(RoleActive)
}

// A stuck decision loop, or an action past its deadline + grace, starves
// the watchdogs; failed readings never do.
func TestSupervisorPredicate(t *testing.T) {
	r := newRig(t)
	r.net.set(func(n *fakeNetwork) { n.routingErr = errors.New("ospfd down") })
	r.run(time.Minute, r.beats(nil))
	r.c.supervise()
	if wd := r.c.Status().Watchdog; !wd.Feeding {
		t.Fatalf("failed readings starved the watchdogs: %s", wd.Starved)
	}
	if n, _ := r.wd.counts(); n != 1 {
		t.Fatalf("notified %d times", n)
	}
	r.clk.Advance(4 * time.Second) // the loop does not tick
	r.c.supervise()
	if wd := r.c.Status().Watchdog; wd.Feeding {
		t.Fatal("a stuck loop kept the watchdogs fed")
	}
	if n, _ := r.wd.counts(); n != 1 {
		t.Fatal("notified while starving")
	}
}

// A reader that hangs (not one that fails) starves the watchdogs after
// ReaderAttempt.
func TestHungReaderStarves(t *testing.T) {
	r := newRig(t)
	r.tick()
	r.blk.block("routing")
	done := make(chan struct{})
	go func() { r.c.readRouting(context.Background()); close(done) }()
	fed := true
	for range 350 {
		r.clk.Advance(100 * time.Millisecond)
		r.c.readHealth(context.Background())
		r.c.step()
		r.c.supervise()
		fed = r.c.Status().Watchdog.Feeding
	}
	r.blk.release("routing")
	<-done
	if fed {
		t.Fatal("a hung routing reader kept the watchdogs fed for 35 s")
	}
}

// V7 and the promotion deadline: a promotion blocked past 90 s is
// abandoned for a kill (FAULT); when the blocked step returns later, the
// gate refuses every further side effect of it.
func TestAbandonedPromotionHasNoLaterEffect(t *testing.T) {
	r := promoting(t)
	r.run(91*time.Second, r.beats(releasedPeer(1)))
	if r.net.count("kill") != 1 {
		t.Fatalf("no kill after the promotion deadline: %v", r.net.Calls())
	}
	r.wantRole(RoleFault)
	r.blk.release("promote")
	r.settle()
	r.run(time.Second, r.beats(releasedPeer(1)))
	if made := r.data.gate.Made(); slices.Contains(made, "db-writable") {
		t.Fatalf("the abandoned promotion made the databases writable: %v", made)
	}
	if ref := r.data.gate.Refused(); !slices.Contains(ref, "db-writable") {
		t.Fatalf("the gate did not refuse the abandoned step: %v", ref)
	}
	if made := r.net.gate.Made(); slices.Contains(made, "addresses") || slices.Contains(made, "guard:false") {
		t.Fatalf("the abandoned promotion touched the network: %v", made)
	}
	if r.net.count("activate") != 0 {
		t.Fatalf("activate called: %v", r.net.Calls())
	}
	select {
	case err := <-r.c.fatal:
		t.Fatalf("exited although the abandoned job returned in time: %v", err)
	default:
	}
	r.wantRole(RoleFault) // held after a failed promotion
}

// V7: an abandoned job that has not returned by the kill deadline makes the
// controller exit (fail-closed restart: FAULT marker).
func TestZombieExit(t *testing.T) {
	r := promoting(t)
	r.run(91*time.Second, r.beats(releasedPeer(1)))
	r.run(11*time.Second, r.beats(releasedPeer(1)))
	select {
	case <-r.c.fatal:
	default:
		t.Fatal("no fatal exit with a zombie past the kill deadline")
	}
	if _, err := os.Stat(r.cfg.FaultMarker); err != nil {
		t.Fatalf("no fault marker: %v", err)
	}
	if _, err := os.Stat(r.cfg.ActiveMarker); !os.IsNotExist(err) {
		t.Fatal("the active marker survived a fatal exit")
	}
	r.blk.release("promote")
	r.settle()
	// The restarted controller starts FAULT.
	c2, err := New(r.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if c2.Role() != RoleFault {
		t.Fatalf("restart after a fault exit: %s", c2.Role())
	}
}

// A kill past its deadline reboots the node (sysrq, once) and, past the
// grace, starves the watchdogs.
func TestHangingKillSysrq(t *testing.T) {
	r := newRig(t, activeAt(2))
	r.run(time.Second, r.beats(nil))
	r.blk.block("kill")
	r.peerW(func(n *wnode) { n.cost = FloatingCost(3) }) // D1
	r.run(9*time.Second, nil)
	if r.sysrq.Load() != 0 {
		t.Fatal("sysrq before the kill deadline")
	}
	r.run(2*time.Second, nil)
	if r.sysrq.Load() != 1 {
		t.Fatalf("sysrq %d times, want 1", r.sysrq.Load())
	}
	r.run(3*time.Second, nil)
	r.c.supervise()
	if r.sysrq.Load() != 1 || r.c.Status().Watchdog.Feeding {
		t.Fatalf("sysrq %d, feeding %t: want once, starved", r.sysrq.Load(), r.c.Status().Watchdog.Feeding)
	}
	r.blk.release("kill")
	r.settle()
}

// The softdog: armed at start, magic close on a clean stop; three unclean
// armed boots within 30 min hold it (FAULT) until the window passes.
func TestSoftdogAndRebootLoopGuard(t *testing.T) {
	r := newRig(t)
	r.c.bootGuard()
	if !r.wd.open || r.c.Status().Watchdog.Softdog != "armed" {
		t.Fatal("the softdog was not armed")
	}
	r.tick()
	r.c.supervise()
	if _, feeds := r.wd.counts(); feeds != 1 {
		t.Fatalf("softdog fed %d times", feeds)
	}
	r.c.closeWatchdogClean()
	if r.wd.open || !r.wd.magicSeen {
		t.Fatal("no magic close on a clean stop")
	}
	now := r.clk.Now()
	boots := []bootRecord{{Boot: "b1", At: now.Add(-20 * time.Minute)}, {Boot: "b2", At: now.Add(-10 * time.Minute)},
		{Boot: "b3", At: now.Add(-5 * time.Minute)}, {Boot: "old", At: now.Add(-2 * time.Hour)}}
	h := newRig(t, withState(persisted{Boots: boots}))
	h.clk.Advance(now.Sub(h.clk.Now()))
	h.c.bootGuard()
	if h.wd.open || h.c.Status().Watchdog.Softdog != "held" {
		t.Fatal("the reboot-loop guard did not hold the softdog")
	}
	h.run(time.Second, h.beats(nil))
	h.wantRole(RoleFault)
	if !h.hasAlert("reboot-loop") {
		t.Fatal("no reboot-loop alert")
	}
	h.run(25*time.Minute, nil)
	if !h.wd.open || h.c.Role() == RoleFault {
		t.Fatalf("not armed after the window: softdog %q, role %s", h.c.Status().Watchdog.Softdog, h.c.Role())
	}
}
