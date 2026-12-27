package ha

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sync/atomic"
	"time"
)

// Jobs run beside the decision loop, each in its goroutine with a token for
// the gate. Actions (promotion, release, kill) have deadlines the loop
// enforces; background jobs (reconcile, follow, reseed, archive) have
// context timeouts and are abandoned whenever an action starts. An
// abandoned job's token is revoked and its context cancelled at once; it is
// kept as a zombie until it returns, and if it has not returned by the kill
// deadline the controller exits for a fail-closed restart.

// Background job timeouts.
const (
	reconcileTimeout = 2 * time.Minute
	followTimeout    = time.Minute
	reseedTimeout    = 30 * time.Minute
	archiveTimeout   = 30 * time.Minute
	seedRequestEvery = 10 * time.Minute
)

type job struct {
	waivePeer bool // planned release: the fresh X reading waives PeerHolds
	kind      string
	reason    string
	tok       *token
	cancel    context.CancelFunc
	started   time.Time
	deadline  time.Time // zero: no deadline (background)
	done      chan struct{}
	err       error // set before done is closed

	abandonedAt time.Time
	// Promotion.
	term       uint64
	forced     bool
	override   bool
	dbPromoted atomic.Bool
	xLost      atomic.Bool
	// Kill and release: the role after it.
	final Role
	// Release: the services are stopped, the guard is on, the addresses are
	// off and the databases are demoted; the heartbeat says so (Released,
	// the final role) while the rest of the release still runs.
	held atomic.Bool
	// Follow: the active peer's term at the start.
	peerTerm uint64
	caught   bool
	// Reseed: the request it fulfils.
	gen uint64
	// Archive: where the data went.
	where string
	// Promotion: what the GTP-C restart counters became.
	counters string
}

func (j *job) finished() bool {
	select {
	case <-j.done:
		return true
	default:
		return false
	}
}

// launchLocked starts f as a job. Actions abandon the background jobs
// first and wait (briefly) for them to return before their first change.
func (c *Controller) launchLocked(j *job, timeout time.Duration, f func(ctx context.Context, j *job) error) *job {
	now := c.clock.Now()
	j.tok = &token{name: j.kind}
	j.started = now
	j.done = make(chan struct{})
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	j.cancel = cancel
	ctx = withToken(ctx, j.tok)
	var wait []*job
	if j.deadline.IsZero() {
		c.bg[j.kind] = j
	} else {
		for _, b := range c.bg {
			c.abandonLocked(b, now, "an action started")
			wait = append(wait, b)
		}
		clear(c.bg)
		c.action = j
	}
	c.jobsWG.Add(1)
	go func() {
		defer c.jobsWG.Done()
		defer close(j.done)
		defer cancel()
		waitJobs(wait, c.cfg.Timers.ZombieWait)
		j.err = f(ctx, j)
	}()
	return j
}

func waitJobs(js []*job, limit time.Duration) {
	if len(js) == 0 {
		return
	}
	t := time.NewTimer(limit)
	defer t.Stop()
	for _, j := range js {
		select {
		case <-j.done:
		case <-t.C:
			return
		}
	}
}

// abandonLocked revokes j's token, cancels its context and keeps it as a
// zombie until it returns.
func (c *Controller) abandonLocked(j *job, now time.Time, why string) {
	if !j.abandonedAt.IsZero() {
		return
	}
	j.tok.revoked.Store(true)
	j.cancel()
	j.abandonedAt = now
	if !j.finished() {
		c.zombies = append(c.zombies, j)
		c.log.Warn("abandoned a job: its gate is shut", "job", j.kind, "why", why)
	}
}

// cancelJobs stops everything at a clean shutdown.
func (c *Controller) cancelJobs() {
	c.mu.Lock()
	now := c.clock.Now()
	if c.action != nil {
		c.abandonLocked(c.action, now, "controller stopping")
	}
	for _, b := range c.bg {
		c.abandonLocked(b, now, "controller stopping")
	}
	c.mu.Unlock()
	done := make(chan struct{})
	go func() { c.jobsWG.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(c.cfg.Timers.ZombieWait):
	}
}

// ------------------------------------------------------------- the loop side

// collectLocked handles finished jobs and zombies, and enforces the action
// deadlines: a promotion or release past its deadline is
// abandoned for a kill and ends FAULT; a kill past its deadline reboots the
// node (sysrq); an abandoned job that has not returned by the kill deadline
// makes the controller exit for a fail-closed restart.
func (c *Controller) collectLocked(now time.Time) {
	kept := c.zombies[:0]
	for _, z := range c.zombies {
		switch {
		case z.finished():
			c.log.Warn("an abandoned job returned; the gate refused its further changes", "job", z.kind, "err", z.err)
			c.lastReconcile = time.Time{} // re-check the host now
		case now.Sub(z.abandonedAt) > c.cfg.Timers.Kill:
			why := fmt.Sprintf("the abandoned %s job has not returned %s after it was abandoned", z.kind, c.cfg.Timers.Kill)
			c.logOnceLocked("zombie", slog.LevelError, why+": exiting for a fail-closed restart")
			c.fatalExit(why)
			kept = append(kept, z)
		default:
			kept = append(kept, z)
		}
	}
	c.zombies = kept
	for k, b := range c.bg {
		if b.finished() {
			delete(c.bg, k)
			c.finishBackgroundLocked(b, now)
		}
	}
	j := c.action
	if j == nil {
		return
	}
	if j.finished() {
		c.action = nil
		c.actionEndAt = now
		c.finishActionLocked(j, now)
		return
	}
	if now.Before(j.deadline) {
		return
	}
	switch j.kind {
	case "promotion", "release":
		reason := fmt.Sprintf("the %s did not finish within %s (%s)", j.kind, j.deadline.Sub(j.started), j.reason)
		c.log.Error(reason + ": abandoning it for a kill")
		c.abandonLocked(j, now, "past its deadline")
		c.action = nil
		c.actionEndAt = now
		if j.kind == "promotion" {
			c.holdFaultLocked(now, reason)
		}
		c.startKillLocked(reason, RoleFault, time.Time{})
	case "kill":
		if c.sysrqAt.IsZero() {
			c.sysrqAt = now
			c.log.Error("the kill did not finish within its deadline: rebooting the node (sysrq b)", "reason", j.reason)
			c.raiseLocked("sysrq", "critical", "kill past its deadline: the node rebooted itself", time.Hour)
			if err := c.cfg.Sysrq(); err != nil {
				c.log.Error("sysrq", "err", err)
			}
		}
	}
}

// finishActionLocked applies an action's outcome.
func (c *Controller) finishActionLocked(j *job, now time.Time) {
	switch j.kind {
	case "promotion":
		if j.err == nil {
			c.st.DataTerm = j.term
			c.st.ServedTerm = max(c.st.ServedTerm, j.term)
			c.st.LastActive = true
			c.st.ReleasedAt = 0
			c.released, c.pendingRelease, c.unclean, c.sticky = false, false, "", ""
			c.lastReconcile = now
			c.saveLocked()
			reason := j.reason
			if j.counters != "" {
				reason += "; " + j.counters
			}
			c.setRoleLocked(RoleActive, reason)
			c.log.Warn("promoted: this node is active", "term", j.term, "cost", FloatingCost(j.term), "forced", j.forced, "override_routing", j.override, "reason", j.reason)
			return
		}
		if j.xLost.Load() {
			// Nothing was taken (the guard is still on): give the
			// databases back and stay a standby.
			why := "promotion aborted: " + j.err.Error()
			c.log.Warn(why)
			c.dataClean = !j.dbPromoted.Load()
			c.lastReconcile = time.Time{}
			c.setRoleLocked(RoleStandby, why)
			if j.dbPromoted.Load() {
				c.requestReseedLocked("the databases were promoted for an aborted promotion")
			}
			return
		}
		c.log.Error("promotion failed: giving everything up (kill)", "err", j.err)
		c.holdFaultLocked(now, "promotion failed: "+j.err.Error())
		c.startKillLocked("promotion failed: "+j.err.Error(), RoleFault, time.Time{})
	case "release":
		if j.err == nil {
			c.released, c.dataClean = true, true
			c.st.ReleasedAt = c.st.Term
			c.saveLocked()
			c.lastReconcile = now
			c.setRoleLocked(j.final, j.reason)
			c.log.Warn("released: this node holds nothing", "role", string(j.final), "reason", j.reason)
			return
		}
		c.log.Error("release failed: killing instead", "err", j.err)
		c.startKillLocked(j.reason+"; release failed: "+j.err.Error(), RoleFault, time.Time{})
	case "kill":
		if j.err != nil {
			if now.Before(j.deadline) {
				c.log.Error("kill step failed: retrying until the deadline", "err", j.err)
				c.startKillLocked(j.reason, j.final, j.deadline)
				return
			}
			c.log.Error("kill failed past its deadline", "err", j.err)
			return
		}
		c.st.ReleasedAt = 0
		c.dataClean, c.pendingRelease = false, true
		c.lastReconcile = time.Time{}
		c.saveLocked()
		c.setRoleLocked(j.final, j.reason)
		c.log.Warn("killed: this node withdrew from the service", "role", string(j.final), "reason", j.reason)
	}
}

// finishBackgroundLocked applies a background job's outcome.
func (c *Controller) finishBackgroundLocked(j *job, now time.Time) {
	switch j.kind {
	case "reconcile":
		if c.reconciled.IsZero() {
			c.reconciled = now // done, well or not: later readings count
		}
		if j.err != nil {
			c.logOnceLocked("reconcile", slog.LevelError, "reconcile", "role", string(c.role), "err", j.err)
			if c.pendingRelease || c.exitFault {
				c.unclean = "giving up the service is not complete: " + j.err.Error()
			}
			return
		}
		c.logOnceLocked("reconcile", slog.LevelInfo, "")
		if c.role != RoleActive {
			c.dataClean = true
			c.unclean = ""
			if c.pendingRelease {
				c.pendingRelease = false
				c.released = true
				c.kickSend()
				c.log.Info("this node holds nothing: released")
			}
			if c.exitFault {
				c.exitFault = false
				c.sticky = ""
				c.removeFaultMarker()
			}
		}
	case "follow":
		switch {
		case j.err == nil:
			c.followBadSince, c.followErr = time.Time{}, ""
			c.logOnceLocked("follow", slog.LevelInfo, "")
			// Data-term event 3: caught-up replication from the
			// active of term T.
			if j.caught && j.peerTerm > c.st.DataTerm && c.peer.hb.Role == RoleActive && c.identityOKLocked() {
				c.log.Info("replication caught up with the active peer: data term follows it", "data_term", j.peerTerm)
				c.st.DataTerm = j.peerTerm
				c.saveLocked()
			}
		case errors.Is(j.err, ErrNeedsReseed):
			c.followBadSince, c.followErr = time.Time{}, "" // the re-seed alerts take over
			c.logOnceLocked("follow", slog.LevelWarn, "replication from the active peer needs a re-seed", "err", j.err)
			c.requestReseedLocked(j.err.Error())
		default:
			if c.followBadSince.IsZero() {
				c.followBadSince = now
			}
			c.followErr = j.err.Error()
			c.logOnceLocked("follow", slog.LevelError, "replication from the active peer", "err", j.err)
		}
	case "reseed":
		if j.err != nil {
			c.log.Error("re-seeding the peer's databases", "err", j.err)
			return
		}
		c.st.PeerReseeded = j.gen
		c.saveLocked()
		c.kickSend()
		c.log.Info("the peer's databases are re-seeded", "request", j.gen)
	case "archive":
		if j.err != nil {
			c.raiseLocked("archive-failed", "critical", "archiving this node's data before a re-seed failed; no re-seed requested: "+j.err.Error(), time.Hour)
			c.log.Error("archiving before a re-seed failed: not asking for one", "err", j.err)
			return
		}
		c.st.NeedReseed = NewSeedRequest()
		c.saveLocked()
		c.kickSend()
		c.raiseLocked("reseed-archived", "warning", "this node's data was archived ("+j.where+") before a re-seed: "+j.reason, time.Hour)
		c.log.Warn("archived this node's data and asked the active peer for a re-seed", "archive", j.where, "request", c.st.NeedReseed, "cause", j.reason)
	}
}

// ---------------------------------------------------------------- actions

// startPromotionLocked takes the next term and starts the promotion (plan
// 3.3 "Steps"): term = max(own, persisted peer term, plausible LSDB-derived
// term) + 1, written durably first; databases; GTP-C restart counters; a
// fresh LSDB reading must still give X; guard off; addresses, the cost
// 60000 - term, the target.
func (c *Controller) startPromotionLocked(reason string, forced, override, waivePeer bool) {
	term := max(c.st.Term, c.st.PeerTerm, c.st.ServedTerm, c.lsdbTermLocked()) + 1
	c.st.Term = term
	c.released = false
	c.confirmSince = time.Time{}
	c.setRoleLocked(RolePromoting, reason)
	j := &job{kind: "promotion", waivePeer: waivePeer, reason: reason, term: term, forced: forced, override: override,
		deadline: c.clock.Now().Add(c.cfg.Timers.Promotion)}
	c.launchLocked(j, c.cfg.Timers.Promotion+c.cfg.Timers.Kill, c.runPromotion)
}

func (c *Controller) runPromotion(ctx context.Context, j *job) error {
	if err := Permit(ctx); err != nil {
		return err
	}
	if err := c.flushState(); err != nil {
		return fmt.Errorf("writing the new term %d: %w", j.term, err)
	}
	if err := c.act.Data.Promote(ctx, j.forced); err != nil {
		return fmt.Errorf("databases: %w", err)
	}
	j.dbPromoted.Store(true)
	j.counters = c.bumpRestartCounters(ctx)
	if !j.override {
		r, err := c.act.Network.Routing(ctx)
		if err != nil {
			j.xLost.Store(true)
			return fmt.Errorf("the fresh routing reading failed: %w", err)
		}
		if a := c.assess(r); !a.Exclusive() && !(j.waivePeer && a.Attached && len(a.Foreign) == 0) {
			j.xLost.Store(true)
			return errors.New("the fresh routing reading no longer shows this node exclusive")
		}
	}
	if err := c.act.Network.Guard(ctx, false); err != nil {
		return fmt.Errorf("guard off: %w", err)
	}
	if err := c.act.Network.Activate(ctx, FloatingCost(j.term)); err != nil {
		return fmt.Errorf("network and services: %w", err)
	}
	return nil
}

// assess is the arbiter over a reading taken outside the reader.
func (c *Controller) assess(r Routing) Assessment {
	fl := make(map[netip.Addr]bool, len(r.Floating))
	for _, a := range r.Floating {
		fl[a] = true
	}
	return Assess(r.LSDB, c.cfg.Node.Transit, c.cfg.Node.Peer.Transit, c.cfg.Upstream, fl)
}

// holdFaultLocked keeps a node whose promotion failed FAULT for
// PromoteHold: a broken node does not retry (and bump the term) every few
// seconds.
func (c *Controller) holdFaultLocked(now time.Time, why string) {
	c.sticky = why + " (held for " + c.cfg.Timers.PromoteHold.String() + ")"
	c.stickyTill = now.Add(c.cfg.Timers.PromoteHold)
}

// startReleaseLocked gives the service up in release mode.
func (c *Controller) startReleaseLocked(reason string, final Role) {
	c.released = false
	c.setRoleLocked(RoleDemoting, reason)
	j := &job{kind: "release", reason: reason, final: final, deadline: c.clock.Now().Add(c.cfg.Timers.Release)}
	c.launchLocked(j, c.cfg.Timers.Release+c.cfg.Timers.Kill, func(ctx context.Context, j *job) error {
		if sr, ok := c.act.Network.(StagedReleaser); ok {
			// Released goes out when the guard is on and the addresses are
			// off, before the standby frr.conf is applied (a reload of
			// about a second): the peer promotes that much earlier.
			return sr.ReleaseStaged(ctx, func(ctx context.Context) error { return c.releaseHeld(ctx, j) })
		}
		if err := c.act.Network.Release(ctx); err != nil {
			return err
		}
		return c.act.Data.Demote(ctx)
	})
}

// releaseHeld is the staged release's early signal: it demotes the databases
// and, if this release is still the running action, marks the node released
// so the next heartbeat carries Released and the final role. A failure of
// the rest of the release turns into a kill (finishActionLocked), which
// clears the flag again; this node never re-takes an address either way.
func (c *Controller) releaseHeld(ctx context.Context, j *job) error {
	if err := c.act.Data.Demote(ctx); err != nil {
		return err
	}
	if err := Permit(ctx); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.action != j || ctx.Err() != nil {
		return ctx.Err()
	}
	j.held.Store(true)
	c.released, c.dataClean = true, true
	c.st.ReleasedAt = c.st.Term
	c.saveLocked()
	c.log.Warn("released: this node holds nothing (the standby routing config follows)", "reason", j.reason)
	c.kickSend()
	return nil
}

// startKillLocked gives the service up in kill mode. deadline zero: a new
// kill deadline from now.
func (c *Controller) startKillLocked(reason string, final Role, deadline time.Time) {
	now := c.clock.Now()
	if deadline.IsZero() {
		deadline = now.Add(c.cfg.Timers.Kill)
		c.sysrqAt = time.Time{}
	}
	c.released = false
	if holding(c.role) {
		c.setRoleLocked(RoleDemoting, reason)
	}
	j := &job{kind: "kill", reason: reason, final: final, deadline: deadline}
	c.launchLocked(j, max(deadline.Sub(now), time.Second)+c.cfg.Timers.Kill, func(ctx context.Context, j *job) error {
		return c.act.Network.Kill(ctx)
	})
}

// ------------------------------------------------------------- background

func (c *Controller) bgRunningLocked(kind string) bool { return c.bg[kind] != nil }

// startReconcileLocked re-applies the role: the active role and its cost
// (which also corrects a hand edit of the floating cost), the guard, the
// databases' mode; a node that holds nothing is made to hold nothing.
func (c *Controller) startReconcileLocked(now time.Time) {
	c.lastReconcile = now
	role, term, dataClean, maint := c.role, c.st.Term, c.dataClean, c.st.Maintenance
	var ownWas int
	if a := c.rd.asm.Own; c.rd.ok && a != nil {
		ownWas = a.Cost
	}
	costBad := role == RoleActive && !c.ownCostBadSince.IsZero()
	c.launchLocked(&job{kind: "reconcile", reason: string(role)}, reconcileTimeout, func(ctx context.Context, j *job) error {
		if role == RoleActive && maint {
			// Maintenance: the operator may stop FRR or services on the
			// active on purpose (an upgrade); re-applying the role would
			// start them again within seconds. Only the guard and the
			// databases' mode are kept.
			c.logOnce("reconcile-maint", slog.LevelInfo, "maintenance mode: the active role is not re-applied (FRR and services are left as the operator set them)")
			err := c.act.Network.Guard(ctx, false)
			c.enforceData(ctx, RoleActive)
			return err
		}
		c.logOnce("reconcile-maint", slog.LevelInfo, "")
		if role == RoleActive {
			if costBad {
				c.log.Warn("floating OSPF cost corrected: the controller owns these frr.conf lines, a hand edit to them is undone",
					"announced", ownWas, "want", FloatingCost(term))
			}
			err := errors.Join(c.act.Network.Guard(ctx, false), c.act.Network.Activate(ctx, FloatingCost(term)))
			c.enforceData(ctx, RoleActive)
			return err
		}
		if err := c.act.Network.Standby(ctx, role); err != nil {
			return err
		}
		if !dataClean {
			if err := c.act.Data.Demote(ctx); err != nil {
				return fmt.Errorf("making the databases read-only: %w", err)
			}
		}
		c.enforceData(ctx, role)
		return nil
	})
}

// enforceData keeps the databases in role's mode (Data.Enforce).
func (c *Controller) enforceData(ctx context.Context, role Role) {
	ectx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	changed, err := c.act.Data.Enforce(ectx, role)
	for _, what := range changed {
		c.log.Warn("database role re-asserted", "role", string(role), "change", what)
	}
	if err != nil {
		c.logOnce("enforce", slog.LevelError, "keeping the databases in the role's mode", "role", string(role), "err", err)
	} else {
		c.logOnce("enforce", slog.LevelInfo, "")
	}
}

// startFollowLocked follows the active peer, then checks the catch-up.
func (c *Controller) startFollowLocked() {
	peerPos, peerTerm := c.peer.hb.Position, c.peer.hb.Term
	c.launchLocked(&job{kind: "follow", peerTerm: peerTerm}, followTimeout, func(ctx context.Context, j *job) error {
		if err := c.act.Data.Follow(ctx); err != nil {
			return err
		}
		ok, err := c.act.Data.CaughtUp(ctx, peerPos)
		j.caught = err == nil && ok
		return nil
	})
}

// startReseedLocked (active) rebuilds the peer's copy.
func (c *Controller) startReseedLocked(gen uint64) {
	c.launchLocked(&job{kind: "reseed", gen: gen}, reseedTimeout, func(ctx context.Context, j *job) error {
		c.log.Info("re-seeding the peer's databases", "request", gen)
		return c.act.Data.Reseed(ctx)
	})
}

// requestReseedLocked asks the active peer to rebuild this node's data:
// this node's data is archived first; if the archive fails there is no
// request (alert).
func (c *Controller) requestReseedLocked(cause string) {
	now := c.clock.Now()
	if c.st.NeedReseed != 0 || c.role == RoleActive || c.bgRunningLocked("archive") || c.action != nil {
		return
	}
	if !c.seedReqAt.IsZero() && now.Sub(c.seedReqAt) < seedRequestEvery {
		return
	}
	c.seedReqAt = now
	c.launchLocked(&job{kind: "archive", reason: cause}, archiveTimeout, func(ctx context.Context, j *job) error {
		where, err := c.act.Data.Archive(ctx, cause)
		j.where = where
		return err
	})
}
