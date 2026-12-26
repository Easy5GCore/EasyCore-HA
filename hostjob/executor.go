package hostjob

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"
)

// Executor is the root side. It runs only kinds from its Registry, on request files
// it finds in the job directory.
type Executor struct {
	// Product names the units: <product>-revert-<id> and <product>-job-<id>.
	Product  string
	Store    *Store
	Registry *Registry
	Systemd  Systemd
	Clock    Clock
	// Command is the argv prefix of the product's ctl, for example
	// {"/usr/bin/easydnsctl", "hostjob"}. The transient units run Command + "revert|run" + id.
	Command []string
	// AllowedUIDs lists the users whose request files are accepted, besides root.
	// Empty accepts any owner (use it only where the directory permissions already limit writers).
	AllowedUIDs []int
	// AuditPath is the root-only JSON lines audit file; empty disables it.
	AuditPath string
	// LockWait bounds how long revert and confirm wait for a lock (default 30 s).
	LockWait time.Duration
}

func (e *Executor) now() time.Time { return e.Clock.Now().UTC() }

func (e *Executor) check() error {
	if !prodRe.MatchString(e.Product) {
		return errors.New("hostjob: bad product name")
	}
	if len(e.Command) == 0 {
		return errors.New("hostjob: no ctl command")
	}
	return nil
}

func (e *Executor) revertUnit(id string) string { return e.Product + "-revert-" + strings.ToLower(id) }
func (e *Executor) jobUnit(id string) string    { return e.Product + "-job-" + strings.ToLower(id) }

func (e *Executor) argv(verb, id string) []string {
	return append(slices.Clone(e.Command), verb, id)
}

func (e *Executor) redact(kind, s string) string {
	s = DefaultRedact(s)
	if k, err := e.Registry.Get(kind); err == nil && k.Redact != nil {
		s = k.Redact(s)
	}
	if len(s) > MaxLogLineBytes {
		s = strings.ToValidUTF8(s[:MaxLogLineBytes], "") + "..."
	}
	return s
}

func (e *Executor) addLog(st *State, kind, line string) {
	st.LogTail = append(st.LogTail, e.redact(kind, line))
	if n := len(st.LogTail); n > MaxLogLines {
		st.LogTail = slices.Clone(st.LogTail[n-MaxLogLines:])
	}
}

func (e *Executor) persist(st *State) {
	st.Updated = e.now()
	_ = e.Store.PutState(st)
}

type auditEvent struct {
	Time  time.Time `json:"time"`
	ID    string    `json:"id"`
	Kind  string    `json:"kind"`
	From  Status    `json:"from,omitempty"`
	To    Status    `json:"to"`
	Actor Actor     `json:"actor"`
	Step  string    `json:"step,omitempty"`
	Error string    `json:"error,omitempty"`
}

// move performs a checked transition, persists it and audits it.
func (e *Executor) move(req *Request, st *State, to Status, errText string) error {
	if err := checkTransition(st.Status, to); err != nil {
		return err
	}
	from := st.Status
	st.Status = to
	now := e.now()
	switch to {
	case Running:
		st.Started = &now
	case Succeeded, Failed, Reverted, Canceled:
		st.Finished = &now
		st.ConfirmDeadline = nil
		if to == Succeeded {
			st.Progress = 100
		}
	}
	if errText != "" {
		st.Error = e.redact(req.Kind, errText)
	}
	e.persist(st)
	if e.AuditPath != "" {
		b, _ := json.Marshal(auditEvent{Time: now, ID: req.ID, Kind: req.Kind, From: from, To: to, Actor: req.Actor,
			Step: st.Step, Error: st.Error})
		_ = e.Store.FS.Append(e.AuditPath, append(b, '\n'), 0o600)
	}
	return nil
}

func (e *Executor) lock(k *Kind, wait time.Duration) (func(), error) {
	deadline := e.now().Add(wait)
	for {
		unlock, err := e.tryLock(k)
		if !errors.Is(err, ErrLocked) {
			return unlock, err
		}
		if !e.now().Before(deadline) {
			return nil, fmt.Errorf("%w: %s", ErrBusy, k.class())
		}
		e.Clock.Sleep(250 * time.Millisecond)
	}
}

func (e *Executor) tryLock(k *Kind) (func(), error) {
	all := k.class() == LockAll
	ug, err := e.Store.FS.Lock(path.Join(e.Store.Dir, ".lock-all"), all)
	if err != nil {
		return nil, err
	}
	if all {
		return ug, nil
	}
	uc, err := e.Store.FS.Lock(path.Join(e.Store.Dir, ".lock-"+k.class()), true)
	if err != nil {
		ug()
		return nil, err
	}
	return func() { uc(); ug() }, nil
}

func (e *Executor) lockWait() time.Duration {
	if e.LockWait > 0 {
		return e.LockWait
	}
	return 30 * time.Second
}

func (e *Executor) call(req *Request, st *State) *Call {
	return &Call{ID: req.ID, Kind: req.Kind, Args: req.Args, Actor: req.Actor, ex: e, st: st}
}

func (e *Executor) uidOK(id string) error {
	if len(e.AllowedUIDs) == 0 {
		return nil
	}
	uid, err := e.Store.FS.Owner(path.Join(e.Store.Dir, id+reqSuffix))
	if err != nil {
		return err
	}
	if uid == 0 || slices.Contains(e.AllowedUIDs, uid) {
		return nil
	}
	return fmt.Errorf("request file is owned by uid %d", uid)
}

// fail ends a job that never started running.
func (e *Executor) fail(req *Request, st *State, msg string) error {
	if st.Status == Queued && st.Started == nil {
		now := e.now()
		st.Started = &now
	}
	return e.move(req, st, Failed, msg)
}

// Dispatch starts a queued job. A detached kind goes to its own transient service unit and
// Dispatch returns once the unit is started; any other kind runs here and Dispatch returns when
// it is done (or awaiting confirm).
func (e *Executor) Dispatch(ctx context.Context, id string) error {
	if err := e.check(); err != nil {
		return err
	}
	j, err := e.Store.Job(id)
	if err != nil {
		return err
	}
	if j.State.Status != Queued {
		return fmt.Errorf("%w: job is %s", ErrState, j.State.Status)
	}
	k, kerr := e.Registry.Get(j.Request.Kind)
	if kerr != nil || !k.Detach {
		return e.Run(ctx, id)
	}
	// Validate before handing it to a unit; Run does the same again inside the unit.
	if err := e.admit(&j.Request, &j.State, k); err != nil {
		return nil
	}
	st := j.State
	st.Unit = e.jobUnit(id)
	st.Step = "dispatched"
	if err := e.move(&j.Request, &st, Running, ""); err != nil {
		return err
	}
	if err := e.Systemd.RunNow(ctx, st.Unit, "Easy5GCore host job "+id, e.argv("run", id)); err != nil {
		return e.move(&j.Request, &st, Failed, "could not start the job unit: "+err.Error())
	}
	return nil
}

// admit checks a queued job before it runs. On refusal it records the failure and returns an error.
func (e *Executor) admit(req *Request, st *State, k *Kind) error {
	switch {
	case !e.now().Before(req.NotAfter):
		_ = e.fail(req, st, "request expired before it ran")
	case k.Validate(req.Args) != nil:
		_ = e.fail(req, st, "arguments rejected: "+k.Validate(req.Args).Error())
	default:
		if err := e.uidOK(req.ID); err != nil {
			_ = e.fail(req, st, err.Error())
			return err
		}
		return nil
	}
	return ErrInvalid
}

// Run executes a job in this process: the entry point of a detached unit and of Dispatch.
// It accepts a queued job, or a running job that Dispatch handed to this unit.
func (e *Executor) Run(ctx context.Context, id string) (err error) {
	if err := e.check(); err != nil {
		return err
	}
	j, err := e.Store.Job(id)
	if err != nil {
		return err
	}
	req, st := &j.Request, &j.State
	dispatched := st.Status == Running && st.Unit != "" && st.Step == "dispatched"
	if st.Status != Queued && !dispatched {
		return fmt.Errorf("%w: job is %s", ErrState, st.Status)
	}
	k, kerr := e.Registry.Get(req.Kind)
	if kerr != nil {
		st.Status = Queued // so the move to failed is legal
		return e.fail(req, st, kerr.Error())
	}
	if dispatched {
		// admit/fail expect queued; the dispatch already validated, so only re-check expiry cheaply.
		st.Status = Queued
	}
	if err := e.admit(req, st, k); err != nil {
		return nil
	}
	// Wait for the lock, as Confirm and Revert do: the job before this one writes its terminal state just
	// before it lets go of the lock (and a detached unit only when its process exits), so a caller that
	// starts the next job the moment it reads the last one finished must not fail on that tail.
	unlock, lerr := e.lock(k, e.lockWait())
	if lerr != nil {
		return e.fail(req, st, "lock class busy: "+k.class())
	}
	defer unlock()

	if dispatched {
		st.Status = Running
	} else if err := e.move(req, st, Running, ""); err != nil {
		return err
	}
	if st.Unit == "" && k.Detach {
		st.Unit = e.jobUnit(id)
	}
	c := e.call(req, st)
	if k.Confirm != nil {
		dl := e.now().Add(k.Confirm.Window)
		st.ConfirmDeadline = &dl
		st.Step = "arming the revert timer"
		e.persist(st)
		if err := e.Systemd.RunAfter(ctx, e.revertUnit(id), "Easy5GCore host job revert "+id, k.Confirm.Window, e.argv("revert", id)); err != nil {
			st.ConfirmDeadline = nil
			return e.move(req, st, Failed, "could not arm the revert timer; nothing was changed: "+err.Error())
		}
	}
	st.Step = "applying"
	e.persist(st)

	rctx, cancel := context.WithTimeout(ctx, k.Timeout)
	defer cancel()
	res, rerr := e.safely(func() (json.RawMessage, error) { return k.Run(rctx, c) })
	if errors.Is(rerr, context.DeadlineExceeded) || rctx.Err() == context.DeadlineExceeded {
		rerr = fmt.Errorf("timed out after %s: %v", k.Timeout, rerr)
	}
	if rerr != nil {
		msg := rerr.Error()
		if k.Confirm != nil {
			if verr := e.revertNow(ctx, k, c, req, st); verr != nil {
				msg += "; revert also failed: " + verr.Error()
			} else {
				msg += "; the change was rolled back"
			}
			_ = e.Systemd.Stop(ctx, e.revertUnit(id)+".timer")
		}
		return e.move(req, st, Failed, msg)
	}
	if len(res) > 0 {
		st.Result = res
	}
	if k.Confirm != nil {
		st.Step = "awaiting confirm"
		return e.move(req, st, AwaitingConfirm, "")
	}
	st.Step = "done"
	return e.move(req, st, Succeeded, "")
}

func (e *Executor) safely(fn func() (json.RawMessage, error)) (res json.RawMessage, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	return fn()
}

func (e *Executor) revertNow(ctx context.Context, k *Kind, c *Call, req *Request, st *State) error {
	c.Logf("reverting")
	return e.safelyErr(func() error { return k.Revert(ctx, c) })
}

func (e *Executor) safelyErr(fn func() error) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	return fn()
}

// Confirm accepts a pending change: it stops the revert timer first and only then
// marks the job succeeded, so a failure to stop the timer leaves the revert in force.
func (e *Executor) Confirm(ctx context.Context, id string) error {
	if err := e.check(); err != nil {
		return err
	}
	j, err := e.Store.Job(id)
	if err != nil {
		return err
	}
	k, err := e.Registry.Get(j.Request.Kind)
	if err != nil {
		return err
	}
	unlock, err := e.lock(k, e.lockWait())
	if err != nil {
		return err
	}
	defer unlock()
	if j, err = e.Store.Job(id); err != nil {
		return err
	}
	req, st := &j.Request, &j.State
	if st.Status != AwaitingConfirm {
		return fmt.Errorf("%w: job is %s", ErrState, st.Status)
	}
	if st.ConfirmDeadline != nil && !e.now().Before(*st.ConfirmDeadline) {
		return ErrExpired
	}
	if err := e.Systemd.Stop(ctx, e.revertUnit(id)+".timer"); err != nil {
		return fmt.Errorf("could not stop the revert timer, the change will revert: %w", err)
	}
	c := e.call(req, st)
	if k.Commit != nil {
		if cerr := e.safelyErr(func() error { return k.Commit(ctx, c) }); cerr != nil {
			c.Logf("commit step failed: %v", cerr)
		}
	}
	st.Step = "confirmed"
	return e.move(req, st, Succeeded, "")
}

// Revert undoes a pending change now. It is what the revert timer and the boot guard run, and
// it is idempotent: a finished job is left alone. It also covers a job whose process died in the
// middle of applying.
func (e *Executor) Revert(ctx context.Context, id string) error {
	if err := e.check(); err != nil {
		return err
	}
	j, err := e.Store.Job(id)
	if err != nil {
		return err
	}
	if j.State.Status.Terminal() {
		return nil
	}
	k, err := e.Registry.Get(j.Request.Kind)
	if err != nil {
		return err
	}
	if k.Confirm == nil {
		return fmt.Errorf("%w: %s is not confirmable", ErrState, k.Name)
	}
	unlock, err := e.lock(k, e.lockWait())
	if err != nil {
		return err
	}
	defer unlock()
	if j, err = e.Store.Job(id); err != nil {
		return err
	}
	req, st := &j.Request, &j.State
	if st.Status.Terminal() {
		return nil
	}
	if st.Status == Queued {
		return fmt.Errorf("%w: job has not started", ErrState)
	}
	c := e.call(req, st)
	st.Step = "reverting"
	e.persist(st)
	if verr := e.revertNow(ctx, k, c, req, st); verr != nil {
		st.Step = "revert failed"
		st.Error = e.redact(k.Name, "revert failed: "+verr.Error())
		e.persist(st)
		return verr
	}
	_ = e.Systemd.Stop(ctx, e.revertUnit(id)+".timer")
	st.Step = "reverted"
	return e.move(req, st, Reverted, "")
}

// Cancel cancels a queued job. A job that awaits confirmation is reverted instead.
func (e *Executor) Cancel(ctx context.Context, id string) error {
	j, err := e.Store.Job(id)
	if err != nil {
		return err
	}
	switch j.State.Status {
	case Queued:
		st := j.State
		st.Step = "canceled"
		return e.move(&j.Request, &st, Canceled, "")
	case AwaitingConfirm:
		return e.Revert(ctx, id)
	}
	return fmt.Errorf("%w: job is %s", ErrNotCancelable, j.State.Status)
}

// Sweep is the single entry point for the path unit and for the agents' timers: it applies
// action files, starts queued jobs, and reverts pending changes whose window has passed
// (a backstop for a lost timer). It returns the first error but always visits every job.
func (e *Executor) Sweep(ctx context.Context) error {
	if err := e.check(); err != nil {
		return err
	}
	ids, err := e.Store.IDs()
	if err != nil {
		return err
	}
	var first error
	note := func(err error) {
		if err != nil && first == nil {
			first = err
		}
	}
	for _, id := range ids {
		j, err := e.Store.Job(id)
		if err != nil {
			continue
		}
		if a, aerr := e.Store.action(id); aerr == nil && a != nil {
			e.applyAction(ctx, j, a)
			e.Store.removeAction(id)
			if j, err = e.Store.Job(id); err != nil {
				continue
			}
		}
		switch st := &j.State; {
		case st.Status == Queued:
			note(e.Dispatch(ctx, id))
		case st.Status == AwaitingConfirm && st.ConfirmDeadline != nil && !e.now().Before(*st.ConfirmDeadline):
			note(e.Revert(ctx, id))
		}
	}
	return first
}

func (e *Executor) applyAction(ctx context.Context, j *Job, a *Action) {
	var err error
	switch a.Action {
	case ActConfirm:
		err = e.Confirm(ctx, j.Request.ID)
	case ActRevert:
		err = e.Revert(ctx, j.Request.ID)
	case ActCancel:
		err = e.Cancel(ctx, j.Request.ID)
	}
	st, serr := e.Store.State(j.Request.ID)
	if serr != nil {
		return
	}
	if st == nil {
		st = &State{ID: j.Request.ID, Kind: j.Request.Kind, Status: Queued}
	}
	res := "ok"
	if err != nil {
		res = "refused: " + err.Error()
	}
	e.addLog(st, j.Request.Kind, fmt.Sprintf("action %s by %s: %s", a.Action, a.Actor.ID, res))
	// A queued job with no state file stays queued; write the log only when there is a state to keep.
	if st.Status != Queued || j.State.Status != Queued {
		e.persist(st)
	}
}

// Outcome is what Reconcile or GuardBoot did to one job.
type Outcome struct {
	ID     string
	Kind   string
	From   Status
	To     Status
	Action string
	Err    error
}

// GuardBoot is the boot guard. After an unexpected reboot every transient unit is gone, so it
// reverts every job that was applied but not confirmed, and settles every detached job whose
// unit is gone. Run it from a oneshot unit ordered before the network and the API.
func (e *Executor) GuardBoot(ctx context.Context) ([]Outcome, error) { return e.reconcile(ctx, true) }

// Reconcile settles jobs left unfinished by a crash of the API or the agent while the host stayed
// up: a pending change whose timer is gone or past is reverted, a job whose process died while
// applying is reverted (confirmable kinds) or failed as interrupted, and a detached job whose
// unit has ended is settled by its kind. Jobs still in flight are left alone. Queued jobs are
// untouched; Sweep starts them.
func (e *Executor) Reconcile(ctx context.Context) ([]Outcome, error) { return e.reconcile(ctx, false) }

func (e *Executor) reconcile(ctx context.Context, boot bool) ([]Outcome, error) {
	if err := e.check(); err != nil {
		return nil, err
	}
	all, err := e.Store.NonTerminal()
	if err != nil {
		return nil, err
	}
	var out []Outcome
	for _, j := range all {
		o := Outcome{ID: j.Request.ID, Kind: j.Request.Kind, From: j.State.Status}
		k, kerr := e.Registry.Get(j.Request.Kind)
		switch {
		case j.State.Status == Queued:
			continue
		case kerr != nil:
			st := j.State
			o.Action, o.Err = "failed: unknown kind", e.move(&j.Request, &st, Failed, kerr.Error())
		case j.State.Status == AwaitingConfirm:
			timer := e.revertUnit(j.Request.ID) + ".timer"
			active := false
			if !boot {
				active, _ = e.Systemd.Active(ctx, timer)
			}
			pastDue := j.State.ConfirmDeadline != nil && !e.now().Before(*j.State.ConfirmDeadline)
			if active && !pastDue {
				continue
			}
			o.Action, o.Err = "reverted", e.Revert(ctx, j.Request.ID)
		case k.Confirm != nil: // running, process died while applying
			if !boot && e.held(k) {
				continue
			}
			o.Action, o.Err = "reverted after interrupted apply", e.Revert(ctx, j.Request.ID)
		default: // running, not confirmable
			unit := j.State.Unit
			if !boot && unit != "" {
				if on, _ := e.Systemd.Active(ctx, unit+".service"); on {
					continue
				}
			}
			if !boot && e.held(k) {
				continue
			}
			o.Action, o.Err = e.settle(ctx, k, &j)
		}
		if st, serr := e.Store.State(o.ID); serr == nil && st != nil {
			o.To = st.Status
		}
		out = append(out, o)
	}
	return out, nil
}

// held reports whether a live process holds the kind's lock (the job is in flight).
func (e *Executor) held(k *Kind) bool {
	unlock, err := e.tryLock(k)
	if err != nil {
		return errors.Is(err, ErrLocked)
	}
	unlock()
	return false
}

func (e *Executor) settle(ctx context.Context, k *Kind, j *Job) (string, error) {
	st := j.State
	req := &j.Request
	if k.Settle == nil {
		st.Step = "interrupted"
		return "failed: interrupted", e.move(req, &st, Failed, "the job was interrupted and its outcome is unknown")
	}
	c := e.call(req, &st)
	var res json.RawMessage
	serr := e.safelyErr(func() (err error) { res, err = k.Settle(ctx, c); return })
	if serr != nil {
		return "failed: settle", e.move(req, &st, Failed, serr.Error())
	}
	if len(res) > 0 {
		st.Result = res
	}
	st.Step = "settled"
	return "succeeded: settled", e.move(req, &st, Succeeded, "")
}

// Prune removes the files of finished jobs older than keep.
func (e *Executor) Prune(keep time.Duration) (int, error) {
	all, err := e.Store.List()
	if err != nil {
		return 0, err
	}
	n := 0
	for _, j := range all {
		if j.State.Status.Terminal() && j.State.Finished != nil && e.now().Sub(*j.State.Finished) > keep {
			e.Store.removeJob(j.Request.ID)
			n++
		}
	}
	return n, nil
}
