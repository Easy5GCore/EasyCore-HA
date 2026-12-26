package hostjob_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/hostjob"
)

var bg = context.Background()

func TestRunSuccessRedactsAndAudits(t *testing.T) {
	r := newRig(t)
	j := r.submit("test.echo", "hi")
	mustStatus(t, j.State, hostjob.Queued)
	if err := r.executor().Dispatch(bg, j.Request.ID); err != nil {
		t.Fatal(err)
	}
	st := r.state(j.Request.ID)
	mustStatus(t, st, hostjob.Succeeded)
	if st.Progress != 100 || string(st.Result) != `{"echo":"hi"}` || st.Started == nil || st.Finished == nil {
		t.Fatalf("bad final state %+v", st)
	}
	for _, l := range st.LogTail {
		if strings.Contains(l, "hunter2") {
			t.Fatalf("secret leaked in log: %q", l)
		}
	}
	if len(st.LogTail) == 0 || !strings.Contains(st.LogTail[0], "***") {
		t.Fatalf("log not redacted: %v", st.LogTail)
	}
	audit, _ := r.fs.ReadFile(dir + "/hostjobs.jsonl")
	if n := strings.Count(string(audit), "\n"); n != 2 { // queued->running, running->succeeded
		t.Fatalf("audit has %d lines:\n%s", n, audit)
	}
}

func TestRunFailurePanicTimeout(t *testing.T) {
	r := newRig(t)
	for _, tc := range []struct{ msg, want string }{
		{"boom", "boom"}, {"panic", "panic: kaboom"}, {"slow", "timed out"},
	} {
		j := r.submit("test.echo", tc.msg)
		if err := r.executor().Dispatch(bg, j.Request.ID); err != nil {
			t.Fatal(err)
		}
		st := r.state(j.Request.ID)
		mustStatus(t, st, hostjob.Failed)
		if !strings.Contains(st.Error, tc.want) || strings.Contains(st.Error, "abc123") {
			t.Fatalf("%s: error %q", tc.msg, st.Error)
		}
	}
}

func TestRefusesUnknownKindAndBadArgsInExecutor(t *testing.T) {
	r := newRig(t)
	// A request file written behind the API's back, with a kind that is not registered.
	req := validReq("01ARZ3NDEKTSV4RRFFQ69G5FAV", "evil.exec", `{"cmd":"rm -rf /"}`, r.clock.Now())
	b, _ := req.Encode()
	_ = r.fs.WriteFileAtomic(dir+"/"+req.ID+".req.json", b, 0o640)
	e := r.executor()
	if err := e.Sweep(bg); err != nil {
		t.Fatal(err)
	}
	st := r.state(req.ID)
	mustStatus(t, st, hostjob.Failed)
	if !strings.Contains(st.Error, "unknown job kind") {
		t.Fatal(st.Error)
	}
	// Valid kind, bad args: rejected again by the executor.
	req2 := validReq("01ARZ3NDEKTSV4RRFFQ69G5FAW", "test.echo", `{"msg":"x","extra":1}`, r.clock.Now())
	b, _ = req2.Encode()
	_ = r.fs.WriteFileAtomic(dir+"/"+req2.ID+".req.json", b, 0o640)
	_ = e.Sweep(bg)
	mustStatus(t, r.state(req2.ID), hostjob.Failed)
}

func TestRequestExpired(t *testing.T) {
	r := newRig(t)
	j := r.submit("test.echo", "hi")
	r.clock.Advance(hostjob.DefaultTTL + time.Second)
	_ = r.executor().Sweep(bg)
	st := r.state(j.Request.ID)
	mustStatus(t, st, hostjob.Failed)
	if !strings.Contains(st.Error, "expired") {
		t.Fatal(st.Error)
	}
}

func TestOwnerCheck(t *testing.T) {
	r := newRig(t)
	j := r.submit("test.echo", "hi")
	r.fs.SetOwner(dir+"/"+j.Request.ID+".req.json", 4242)
	e := r.executor()
	e.AllowedUIDs = []int{999}
	_ = e.Sweep(bg)
	st := r.state(j.Request.ID)
	mustStatus(t, st, hostjob.Failed)
	if !strings.Contains(st.Error, "owned by uid 4242") {
		t.Fatal(st.Error)
	}
	j2 := r.submit("test.echo", "again")
	r.fs.SetOwner(dir+"/"+j2.Request.ID+".req.json", 999)
	_ = e.Sweep(bg)
	mustStatus(t, r.state(j2.Request.ID), hostjob.Succeeded)
}

func TestConfirmFlow(t *testing.T) {
	r := newRig(t)
	j := r.submit("net.mgmt", "new")
	id := j.Request.ID
	if err := r.executor().Dispatch(bg, id); err != nil {
		t.Fatal(err)
	}
	st := r.state(id)
	mustStatus(t, st, hostjob.AwaitingConfirm)
	if st.ConfirmDeadline == nil || !st.ConfirmDeadline.Equal(r.clock.Now().Add(120*time.Second)) {
		t.Fatalf("deadline %v", st.ConfirmDeadline)
	}
	if !r.sd.Has("test-revert-"+strings.ToLower(id)) || r.host.get() != "new" {
		t.Fatal("timer not armed or change not applied")
	}
	if err := r.executor().Confirm(bg, id); err != nil {
		t.Fatal(err)
	}
	mustStatus(t, r.state(id), hostjob.Succeeded)
	if r.sd.Has("revert") || r.host.commits != 1 {
		t.Fatal("timer not stopped or commit not run")
	}
	r.clock.Advance(10 * time.Minute)
	if fired := r.fire(); len(fired) != 0 || r.host.get() != "new" || r.host.reverts != 0 {
		t.Fatalf("a confirmed change reverted: fired=%v", fired)
	}
	// Idempotent revert on a finished job.
	if err := r.executor().Revert(bg, id); err != nil || r.host.get() != "new" {
		t.Fatalf("revert of a finished job: %v", err)
	}
	if err := r.executor().Confirm(bg, id); !errors.Is(err, hostjob.ErrState) {
		t.Fatalf("second confirm: %v", err)
	}
}

func TestRevertOnTimer(t *testing.T) {
	r := newRig(t)
	id := r.submit("net.mgmt", "new").Request.ID
	if err := r.executor().Dispatch(bg, id); err != nil {
		t.Fatal(err)
	}
	r.clock.Advance(119 * time.Second)
	if fired := r.fire(); len(fired) != 0 {
		t.Fatal("fired early")
	}
	r.clock.Advance(2 * time.Second)
	if fired := r.fire(); len(fired) != 1 {
		t.Fatalf("fired %v", fired)
	}
	mustStatus(t, r.state(id), hostjob.Reverted)
	if r.host.get() != "old" {
		t.Fatal("host not reverted")
	}
}

// The API (here: the process that applied the change) dies while the change awaits its confirm.
// Nothing of it remains but files and a systemd timer; the timer must still revert.
func TestRevertAfterKillAwaitingConfirm(t *testing.T) {
	r := newRig(t)
	id := r.submit("net.mgmt", "new").Request.ID
	if err := r.executor().Dispatch(bg, id); err != nil {
		t.Fatal(err)
	}
	// The first executor is dropped here. A caller's confirm never arrives.
	r.clock.Advance(121 * time.Second)
	r.fire()
	mustStatus(t, r.state(id), hostjob.Reverted)
	if r.host.get() != "old" || r.host.reverts != 1 {
		t.Fatalf("host=%s reverts=%d", r.host.get(), r.host.reverts)
	}
}

// The process dies in the middle of applying: no transition is ever written, the state still says running.
func TestRevertAfterKillMidApply(t *testing.T) {
	r := newRig(t)
	id := r.submit("net.mgmt", "new").Request.ID
	r.host.killMid = true
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = r.executor().Dispatch(bg, id)
	}()
	<-done
	mustStatus(t, r.state(id), hostjob.Running)
	if r.host.get() != "new" {
		t.Fatal("apply did not happen")
	}
	r.host.killMid = false
	r.clock.Advance(121 * time.Second)
	r.fire()
	mustStatus(t, r.state(id), hostjob.Reverted)
	if r.host.get() != "old" {
		t.Fatal("not reverted after kill")
	}
}

func TestReconcileRevertsKilledApplyWithoutTimer(t *testing.T) {
	r := newRig(t)
	id := r.submit("net.mgmt", "new").Request.ID
	r.host.killMid = true
	done := make(chan struct{})
	go func() { defer close(done); _ = r.executor().Dispatch(bg, id) }()
	<-done
	r.sd.Reboot() // the timer is gone too
	r.host.killMid = false
	out, err := r.executor().Reconcile(bg)
	if err != nil || len(out) != 1 || out[0].Err != nil {
		t.Fatalf("%v %+v", err, out)
	}
	mustStatus(t, r.state(id), hostjob.Reverted)
	if r.host.get() != "old" {
		t.Fatal("not reverted")
	}
}

func TestReconcileLeavesInFlightAlone(t *testing.T) {
	r := newRig(t)
	id := r.submit("net.mgmt", "new").Request.ID
	r.host.block = make(chan struct{})
	done := make(chan struct{})
	go func() { defer close(done); _ = r.executor().Dispatch(bg, id) }()
	for i := 0; r.host.get() != "new" && i < 1000; i++ {
		time.Sleep(time.Millisecond)
	}
	out, _ := r.executor().Reconcile(bg)
	if len(out) != 0 {
		t.Fatalf("touched a job in flight: %+v", out)
	}
	close(r.host.block)
	<-done
	mustStatus(t, r.state(id), hostjob.AwaitingConfirm)
	// Awaiting with a live timer is left alone too.
	if out, _ = r.executor().Reconcile(bg); len(out) != 0 {
		t.Fatalf("touched a pending job with a live timer: %+v", out)
	}
	// Timer lost: reconcile reverts.
	r.sd.Reboot()
	if out, _ = r.executor().Reconcile(bg); len(out) != 1 {
		t.Fatalf("lost timer not handled: %+v", out)
	}
	mustStatus(t, r.state(id), hostjob.Reverted)
}

func TestGuardBootRevertsUnconfirmed(t *testing.T) {
	r := newRig(t)
	id := r.submit("net.mgmt", "new").Request.ID
	if err := r.executor().Dispatch(bg, id); err != nil {
		t.Fatal(err)
	}
	r.sd.Reboot()
	out, err := r.executor().GuardBoot(bg)
	if err != nil || len(out) != 1 || out[0].To != hostjob.Reverted {
		t.Fatalf("%v %+v", err, out)
	}
	if r.host.get() != "old" {
		t.Fatal("not reverted")
	}
	// A confirmed change survives the guard.
	id2 := r.submit("net.mgmt", "kept").Request.ID
	_ = r.executor().Dispatch(bg, id2)
	_ = r.executor().Confirm(bg, id2)
	r.sd.Reboot()
	if out, _ = r.executor().GuardBoot(bg); len(out) != 0 || r.host.get() != "kept" {
		t.Fatalf("guard touched a confirmed change: %+v", out)
	}
}

func TestApplyFailureRollsBack(t *testing.T) {
	r := newRig(t)
	r.host.failApply = true
	id := r.submit("net.mgmt", "new").Request.ID
	_ = r.executor().Dispatch(bg, id)
	st := r.state(id)
	mustStatus(t, st, hostjob.Failed)
	if !strings.Contains(st.Error, "rolled back") || r.host.get() != "old" || r.sd.Has("revert") {
		t.Fatalf("error=%q host=%s", st.Error, r.host.get())
	}
}

func TestArmFailureChangesNothing(t *testing.T) {
	r := newRig(t)
	r.sd.FailRunAfter = errors.New("no dbus")
	id := r.submit("net.mgmt", "new").Request.ID
	_ = r.executor().Dispatch(bg, id)
	mustStatus(t, r.state(id), hostjob.Failed)
	if r.host.get() != "old" {
		t.Fatal("changed the host without a revert armed")
	}
}

func TestConfirmTooLateAndStopFailure(t *testing.T) {
	r := newRig(t)
	id := r.submit("net.mgmt", "new").Request.ID
	_ = r.executor().Dispatch(bg, id)
	r.clock.Advance(121 * time.Second)
	if err := r.executor().Confirm(bg, id); !errors.Is(err, hostjob.ErrExpired) {
		t.Fatalf("late confirm: %v", err)
	}
	r.fire()
	mustStatus(t, r.state(id), hostjob.Reverted)

	id2 := r.submit("net.mgmt", "new2").Request.ID
	_ = r.executor().Dispatch(bg, id2)
	r.sd.FailStop = errors.New("bus down")
	if err := r.executor().Confirm(bg, id2); err == nil {
		t.Fatal("confirm succeeded though the timer could not be stopped")
	}
	mustStatus(t, r.state(id2), hostjob.AwaitingConfirm)
	r.sd.FailStop = nil
	r.clock.Advance(121 * time.Second)
	r.fire()
	mustStatus(t, r.state(id2), hostjob.Reverted)
}

func TestSweepBackstopReverts(t *testing.T) {
	r := newRig(t)
	id := r.submit("net.mgmt", "new").Request.ID
	_ = r.executor().Dispatch(bg, id)
	r.clock.Advance(125 * time.Second) // the timer never fires
	if err := r.executor().Sweep(bg); err != nil {
		t.Fatal(err)
	}
	mustStatus(t, r.state(id), hostjob.Reverted)
}

func TestDetachedSurvivesAPIRestart(t *testing.T) {
	r := newRig(t)
	id := r.submit("os.reboot", "now").Request.ID
	if err := r.executor().Dispatch(bg, id); err != nil {
		t.Fatal(err)
	}
	st := r.state(id)
	mustStatus(t, st, hostjob.Running)
	if st.Unit != "test-job-"+strings.ToLower(id) || !r.sd.Has("test-job-") {
		t.Fatalf("unit %q", st.Unit)
	}
	// The API and agent restart; the unit is untouched and a reconcile leaves the job alone.
	if out, _ := r.executor().Reconcile(bg); len(out) != 0 {
		t.Fatalf("reconcile touched a live detached job: %+v", out)
	}
	u := r.sd.Units()["test-job-"+strings.ToLower(id)+".service"]
	r.runArgv(u.Argv) // the unit runs "<ctl> hostjob run <id>"
	mustStatus(t, r.state(id), hostjob.Succeeded)
}

func TestDetachedSettledAfterRestart(t *testing.T) {
	r := newRig(t)
	id := r.submit("os.reboot", "now").Request.ID
	_ = r.executor().Dispatch(bg, id)
	r.sd.Reboot() // the host rebooted; the unit is gone
	out, err := r.executor().Reconcile(bg)
	if err != nil || len(out) != 1 {
		t.Fatalf("%v %+v", err, out)
	}
	st := r.state(id)
	mustStatus(t, st, hostjob.Succeeded)
	if string(st.Result) != `{"rebooted":true}` {
		t.Fatal(string(st.Result))
	}
	// A kind without Settle fails as interrupted.
	id2 := r.submit("release.install", "v1").Request.ID
	_ = r.executor().Dispatch(bg, id2)
	r.sd.Reboot()
	_, _ = r.executor().Reconcile(bg)
	st = r.state(id2)
	mustStatus(t, st, hostjob.Failed)
	if !strings.Contains(st.Error, "interrupted") {
		t.Fatal(st.Error)
	}
}

func TestDetachedStartFailure(t *testing.T) {
	r := newRig(t)
	r.sd.FailRunNow = errors.New("no dbus")
	id := r.submit("os.reboot", "now").Request.ID
	_ = r.executor().Dispatch(bg, id)
	mustStatus(t, r.state(id), hostjob.Failed)
}

func TestLockExclusion(t *testing.T) {
	r := newRig(t)
	// Submit side: an unfinished install excludes everything.
	_ = r.submit("release.install", "v1")
	_, _, err := r.submitter().Submit(hostjob.Submission{Kind: "test.echo", Args: echoArgs{Msg: "x"}, Actor: actor})
	if !errors.Is(err, hostjob.ErrConflict) {
		t.Fatalf("want conflict, got %v", err)
	}
	// Executor side: a held lock fails the job rather than running two at once.
	r2 := newRig(t)
	un, err := r2.fs.Lock(dir+"/.lock-test.echo", true)
	if err != nil {
		t.Fatal(err)
	}
	id := r2.submit("test.echo", "hi").Request.ID
	_ = r2.executor().Dispatch(bg, id)
	st := r2.state(id)
	mustStatus(t, st, hostjob.Failed)
	if !strings.Contains(st.Error, "busy") {
		t.Fatal(st.Error)
	}
	un()
	// LockAll is blocked by a running other kind, and a shared holder blocks LockAll.
	r3 := newRig(t)
	un, _ = r3.fs.Lock(dir+"/.lock-all", false)
	id = r3.submit("release.install", "v1").Request.ID
	_ = r3.executor().Run(bg, id)
	mustStatus(t, r3.state(id), hostjob.Failed)
	un()
}

func TestActionsThroughSweep(t *testing.T) {
	r := newRig(t)
	sub := r.submitter()
	// Confirm
	id := r.submit("net.mgmt", "new").Request.ID
	_ = r.executor().Dispatch(bg, id)
	if err := sub.Act(id, hostjob.ActConfirm, actor); err != nil {
		t.Fatal(err)
	}
	if err := r.executor().Sweep(bg); err != nil {
		t.Fatal(err)
	}
	st := r.state(id)
	mustStatus(t, st, hostjob.Succeeded)
	if !strings.Contains(strings.Join(st.LogTail, "\n"), "action confirm by admin: ok") {
		t.Fatalf("log %v", st.LogTail)
	}
	if err := sub.Act(id, hostjob.ActRevert, actor); !errors.Is(err, hostjob.ErrState) {
		t.Fatalf("act on finished job: %v", err)
	}
	// Revert
	id = r.submit("net.mgmt", "new2").Request.ID
	_ = r.executor().Dispatch(bg, id)
	_ = sub.Act(id, hostjob.ActRevert, actor)
	_ = r.executor().Sweep(bg)
	mustStatus(t, r.state(id), hostjob.Reverted)
	// Cancel a queued job, then a running job cannot be canceled.
	id = r.submit("test.echo", "never").Request.ID
	_ = sub.Act(id, hostjob.ActCancel, actor)
	_ = r.executor().Sweep(bg)
	mustStatus(t, r.state(id), hostjob.Canceled)
	id = r.submit("os.reboot", "now").Request.ID
	_ = r.executor().Dispatch(bg, id)
	if err := r.executor().Cancel(bg, id); !errors.Is(err, hostjob.ErrNotCancelable) {
		t.Fatalf("cancel running: %v", err)
	}
	if err := sub.Act(id, "explode", actor); !errors.Is(err, hostjob.ErrInvalid) {
		t.Fatalf("bad action: %v", err)
	}
}

func TestPrune(t *testing.T) {
	r := newRig(t)
	id := r.submit("test.echo", "hi").Request.ID
	_ = r.executor().Dispatch(bg, id)
	r.clock.Advance(48 * time.Hour)
	n, err := r.executor().Prune(24 * time.Hour)
	if err != nil || n != 1 {
		t.Fatalf("%d %v", n, err)
	}
	if _, err := r.store().Job(id); !errors.Is(err, hostjob.ErrNotFound) {
		t.Fatal(err)
	}
}

func TestNonTerminalForAPIReconcile(t *testing.T) {
	r := newRig(t)
	a := r.submit("test.echo", "a").Request.ID
	_ = r.executor().Dispatch(bg, a)
	b := r.submit("net.mgmt", "b").Request.ID
	_ = r.executor().Dispatch(bg, b)
	nt, err := r.store().NonTerminal()
	if err != nil || len(nt) != 1 || nt[0].Request.ID != b {
		t.Fatalf("%v %+v", err, nt)
	}
}

// releasingClock lets go of a held lock the first time the executor sleeps on it.
type releasingClock struct {
	hostjob.Clock
	once sync.Once
	un   func()
}

func (c *releasingClock) Sleep(d time.Duration) { c.once.Do(c.un); c.Clock.Sleep(d) }

func TestRunWaitsForTheLastJobsLock(t *testing.T) {
	r := newRig(t)
	un, err := r.fs.Lock(dir+"/.lock-test.echo", true)
	if err != nil {
		t.Fatal(err)
	}
	id := r.submit("test.echo", "hi").Request.ID
	ex := r.executor()
	ex.Clock = &releasingClock{Clock: r.clock, un: un}
	_ = ex.Dispatch(bg, id)
	mustStatus(t, r.state(id), hostjob.Succeeded)
}
