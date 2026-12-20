package ha

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/Easy5GCore/EasyOpen5GS/internal/hanode"
)

// The rules (plan 4.3):
//
//  1. Boot: STANDBY (fail-closed, nothing to undo).
//  2. A STANDBY promotes when
//     a) the peer announced "released" (switchover or a clean self-demotion),
//     b) the peer is lost on both paths (or failed to demote) and the
//     hypervisor shows its VM stopped, or the controller fenced it; the
//     hypervisor unreachable or fencing failed: no promotion, FAULT;
//     c) liveness: both alive, neither active for Liveness: the higher
//     (term, was-last-active, replication position) promotes, tie: node a.
//     Preconditions: OSPF Full, health OK, clock synchronised, data caught
//     up to the peer's last reported position.
//  3. The ACTIVE demotes itself (then FAULT) when its OSPF has not been Full
//     for OSPFLoss while the peer was Full and healthy all along, or a
//     critical unit is failing and the peer is healthy. A failed demotion
//     is never "released".
//  4. FAULT returns to STANDBY once healthy.
//  5. Dual active: the lower term (on a tie, node b) demotes at once.
//  6. No automatic failback. Maintenance mode freezes the roles: only an
//     operator's switchover (and its completion, 2a) and rule 5 act.

// Timeouts of the actions the decision loop waits for.
const (
	actionTimeout = 2 * time.Minute
	reseedTimeout = 30 * time.Minute
	followTimeout = time.Minute
)

// view is a consistent snapshot for one decision.
type view struct {
	now          time.Time
	role         Role
	term         uint64
	lastActive   bool
	maint        bool
	released     bool
	unclean      bool
	dataClean    bool
	cost         int
	sense        sensed
	fault        string // why this node cannot serve ("" = nothing)
	fenceFault   string
	reconcileDue bool
	unseeded     bool // never seeded by the active node: never promotes

	peer        Heartbeat
	peerHeard   bool
	peerAlive   bool
	peerLost    bool
	peerBad     bool
	ospfBadFor  time.Duration
	peerGoodFor time.Duration
	noActiveFor time.Duration
}

// holding: the role holds (or is taking or giving up) the service.
func holding(r Role) bool { return r == RoleActive || r == RolePromoting || r == RoleDemoting }

func since(now, t time.Time) time.Duration {
	if t.IsZero() {
		return 0
	}
	return now.Sub(t)
}

func (c *Controller) pathAliveLocked(p path, now time.Time) bool {
	s := c.peer.seen[p]
	return !s.IsZero() && now.Sub(s) < c.cfg.Timers.PeerLost
}

func (c *Controller) peerAliveLocked(now time.Time) bool {
	return c.pathAliveLocked(pathLink, now) || c.pathAliveLocked(pathMgmt, now)
}

func (c *Controller) badMACLocked(now time.Time) bool {
	return !c.peer.badMAC.IsZero() && now.Sub(c.peer.badMAC) < c.cfg.Timers.PeerLost
}

func (c *Controller) peerBadLocked(now time.Time) bool {
	return c.badMACLocked(now) || (!c.peer.badAt.IsZero() && now.Sub(c.peer.badAt) < c.cfg.Timers.PeerLost)
}

// peerLostLocked: no valid heartbeat on either path for PeerLost (counted
// from the last heartbeat, the start or the last stall), and nothing from
// the peer's addresses that fails authentication: a peer with a wrong key
// is alive, never lost.
func (c *Controller) peerLostLocked(now time.Time) bool {
	if c.peerAliveLocked(now) || c.peerBadLocked(now) {
		return false
	}
	last := c.peer.baseline
	for _, s := range c.peer.seen {
		if s.After(last) {
			last = s
		}
	}
	return now.Sub(last) >= c.cfg.Timers.PeerLost
}

// faultLocked is why this node cannot serve, or "".
func (c *Controller) faultLocked(now time.Time) string {
	switch {
	case c.unclean:
		return "a demotion failed: this node may still hold the service"
	case c.badMACLocked(now):
		return "the peer's heartbeats fail authentication (pair keys differ)"
	case c.peerBadLocked(now):
		return c.peer.badWhy
	case c.sense.ok && !c.sense.health.OK:
		d := c.sense.health.Detail
		if d == "" {
			d = "not healthy"
		}
		return "health: " + d
	case c.fenceFault != "":
		return c.fenceFault
	case c.ospfFault:
		return "self-demoted: OSPF not Full"
	case c.promFault != "":
		return "promotion failed: " + c.promFault
	}
	return ""
}

// step is one turn of the decision loop.
func (c *Controller) step(ctx context.Context) {
	now := c.clock.Now()
	c.mu.Lock()
	c.observeGapLocked(now)
	v := c.viewLocked(now)
	c.mu.Unlock()
	switch v.role {
	case RoleActive:
		c.stepActive(ctx, v)
	case RoleStandby:
		c.stepStandby(ctx, v)
	case RoleFault:
		c.stepFault(ctx, v)
	}
}

// viewLocked updates the timers and takes the snapshot.
func (c *Controller) viewLocked(now time.Time) view {
	alive := c.peerAliveLocked(now)
	lost := c.peerLostLocked(now)
	hb := c.peer.hb
	if lost && !c.peer.lost {
		c.peer.lost = true
		c.log.Warn("peer lost on both paths", "peer", string(c.cfg.Node.Peer.ID), "last_role", string(hb.Role))
	}
	if !lost {
		c.lockWaitSince = time.Time{}
	}
	if c.ospfFault && c.sense.ok && c.sense.ospf.Full {
		c.ospfFault = false
	}
	if c.promFault != "" && now.Sub(c.promFaultT) >= c.cfg.Timers.Reconcile {
		c.promFault = ""
	}
	if alive && hb.Role == RoleActive && c.role != RoleActive {
		// The peer took over: an earlier release of ours is consumed and
		// the peer is now the last active node.
		c.released = false
		if c.st.LastActive {
			c.st.LastActive = false
			c.saveLocked()
		}
	}
	if c.sense.ok && !c.sense.ospf.Full {
		if c.ospfBadSince.IsZero() {
			c.ospfBadSince = now
		}
	} else {
		c.ospfBadSince = time.Time{}
	}
	if alive && hb.OSPF.Full && hb.Health.OK && !c.peerBadLocked(now) {
		if c.peerGoodSince.IsZero() {
			c.peerGoodSince = now
		}
	} else {
		c.peerGoodSince = time.Time{}
	}
	if alive && !holding(c.role) && !holding(hb.Role) {
		if c.noActiveSince.IsZero() {
			c.noActiveSince = now
		}
	} else {
		c.noActiveSince = time.Time{}
	}
	return view{
		now:          now,
		role:         c.role,
		term:         c.st.Term,
		lastActive:   c.st.LastActive,
		maint:        c.st.Maintenance,
		released:     c.released,
		unclean:      c.unclean,
		dataClean:    c.dataClean,
		cost:         c.cost,
		sense:        c.sense,
		fault:        c.faultLocked(now),
		fenceFault:   c.fenceFault,
		reconcileDue: c.lastReconcile.IsZero() || now.Sub(c.lastReconcile) >= c.cfg.Timers.Reconcile,
		unseeded:     c.st.Unseeded,
		peer:         hb,
		peerHeard:    c.peer.heard,
		peerAlive:    alive,
		peerLost:     lost,
		peerBad:      c.peerBadLocked(now),
		ospfBadFor:   since(now, c.ospfBadSince),
		peerGoodFor:  since(now, c.peerGoodSince),
		noActiveFor:  since(now, c.noActiveSince),
	}
}

// ready checks the preconditions of a promotion that the controller can see
// without asking the databases (CaughtUp is asked by promote).
func (v view) ready() (bool, string) {
	switch {
	case v.unseeded:
		// A node that joined holds no data until the active node seeded
		// it: it must never take the service over (nor fence for it).
		return false, "this node's databases have not been seeded by the active node yet"
	case !v.sense.ok:
		return false, "waiting for the first OSPF and health readings"
	case !v.sense.ospf.Full:
		return false, "OSPF is not Full with the DR or BDR"
	case !v.sense.health.OK:
		return false, "not healthy: " + v.sense.health.Detail
	case !v.sense.chrony:
		return false, "the clock is not synchronised (chrony)"
	}
	return true, ""
}

// peerReady: the peer could take over (standby, Full, healthy, synced).
func (v view) peerReady() bool {
	p := v.peer
	return v.peerAlive && !v.peerBad && p.Role == RoleStandby && p.OSPF.Full && p.Health.OK && p.Chrony && !p.Unclean
}

// --------------------------------------------------------------- per role

func (c *Controller) stepActive(ctx context.Context, v view) {
	// Rule 5: dual active.
	if v.peerAlive && v.peer.Role == RoleActive {
		if v.term < v.peer.Term || (v.term == v.peer.Term && c.cfg.Node.ID == hanode.B) {
			c.demote(ctx, RoleStandby, fmt.Sprintf("dual active: the peer holds term %d, this node %d", v.peer.Term, v.term), false)
			return
		}
		c.mu.Lock()
		if !c.dualActive {
			c.dualActive = true
			c.log.Error("dual active: the peer is active too; it holds the lower term and demotes", "peer_term", v.peer.Term, "term", v.term)
		}
		c.mu.Unlock()
	} else if c.dualActive {
		c.mu.Lock()
		c.dualActive = false
		c.mu.Unlock()
	}
	// Rule 3: self-demotion (not in maintenance).
	if !v.maint {
		if v.ospfBadFor >= c.cfg.Timers.OSPFLoss && v.peerGoodFor >= c.cfg.Timers.OSPFLoss && v.peerReady() {
			c.demote(ctx, RoleFault, fmt.Sprintf("OSPF not Full for %s while the peer was Full and healthy", c.cfg.Timers.OSPFLoss), true)
			return
		}
		if v.sense.ok && len(v.sense.health.Failing) > 0 && v.peerReady() {
			c.demote(ctx, RoleFault, "critical units not active: "+strings.Join(v.sense.health.Failing, ", "), false)
			return
		}
	}
	c.setDetail("")
	if v.reconcileDue {
		c.reconcileActive(ctx, v)
	}
}

func (c *Controller) stepStandby(ctx context.Context, v view) {
	// Rule 4's other half: a standby that cannot serve is FAULT.
	if v.fault != "" {
		c.setRole(RoleFault, v.fault)
		c.markReconcileDue()
		return
	}
	ok, why := v.ready()
	// Rule 2a: the peer released (allowed in maintenance: a switchover).
	if v.peerAlive && v.peer.Released && !holding(v.peer.Role) && !v.peer.Unclean && v.peer.Term >= v.term {
		if ok {
			c.promote(ctx, false, true, "the peer released the service")
			return
		}
		c.setDetail("the peer released the service; not promoting: " + why)
	} else if v.peerLost || (v.peerAlive && v.peer.Unclean) {
		// Rule 2b.
		switch {
		case v.maint:
			c.setDetail("the peer is lost; maintenance mode: no failover")
		case !ok:
			c.setDetail("the peer is lost; not promoting: " + why)
		default:
			c.failover(ctx, v)
			return
		}
	} else if v.peerAlive && v.noActiveFor >= c.cfg.Timers.Liveness && !v.maint {
		// Rule 2c.
		win, reason := c.winsLiveness(v)
		switch {
		case win && ok:
			c.promote(ctx, false, true, reason)
			return
		case win:
			c.setDetail("no active node; not promoting: " + why)
		default:
			c.setDetail(reason)
		}
	} else {
		c.setDetail("")
	}
	if v.reconcileDue {
		c.reconcileStandby(ctx, v, RoleStandby)
	}
}

func (c *Controller) stepFault(ctx context.Context, v view) {
	if v.reconcileDue && (v.unclean || !v.dataClean) {
		// Retry the demotion until this node holds nothing.
		c.retryDemote(ctx, v)
		return
	}
	if v.fault == "" {
		c.setRole(RoleStandby, "healthy again")
		c.markReconcileDue()
		return
	}
	// A fencing failure is retried every reconcile while the peer stays
	// lost: when the hypervisor answers again, the failover completes.
	if v.fenceFault != "" && v.fault == v.fenceFault && v.reconcileDue && !v.maint && (v.peerLost || (v.peerAlive && v.peer.Unclean)) {
		if ok, _ := v.ready(); ok {
			c.markReconciled(v.now)
			c.failover(ctx, v)
			return
		}
	}
	if v.reconcileDue {
		c.reconcileStandby(ctx, v, RoleFault)
	}
}

// winsLiveness decides rule 2c from this node's side.
func (c *Controller) winsLiveness(v view) (bool, string) {
	p := v.peer
	peerEligible := p.Role == RoleStandby && p.OSPF.Full && p.Health.OK && p.Chrony && !p.Unclean
	if !peerEligible {
		return true, "liveness: no active node and the peer cannot serve"
	}
	if v.noActiveFor >= 2*c.cfg.Timers.Liveness {
		return true, "liveness: no active node and the peer did not promote"
	}
	if outranks(v.term, v.lastActive, v.sense.pos, c.cfg.Node.ID, p.Term, p.LastActive, p.Position) {
		return true, "liveness: no active node; this node ranks first (term, last active, data position)"
	}
	return false, "no active node: the peer ranks first and promotes"
}

// outranks compares (term, was-last-active, replication position); a tie
// goes to node a.
func outranks(term uint64, last bool, pos Position, id hanode.ID, pTerm uint64, pLast bool, pPos Position) bool {
	if term != pTerm {
		return term > pTerm
	}
	if last != pLast {
		return last
	}
	if c := comparePosition(pos, pPos); c != 0 {
		return c > 0
	}
	return id == hanode.A
}

// comparePosition orders two replication positions: MariaDB first (per
// GTID domain; ahead when no domain is behind and one is ahead), then the
// MongoDB optime. 0 = equal or not comparable.
func comparePosition(a, b Position) int {
	ga, gb := parseGTIDs(a.MariaDB), parseGTIDs(b.MariaDB)
	ahead, behind := false, false
	for d, s := range ga {
		if s > gb[d] {
			ahead = true
		} else if s < gb[d] {
			behind = true
		}
	}
	for d, s := range gb {
		if _, ok := ga[d]; !ok && s > 0 {
			behind = true
		}
	}
	switch {
	case ahead && !behind:
		return 1
	case behind && !ahead:
		return -1
	}
	switch {
	case a.Mongo.After(b.Mongo):
		return 1
	case a.Mongo.Before(b.Mongo):
		return -1
	}
	return 0
}

// parseGTIDs reads a MariaDB GTID position ("0-1-100,1-2-7") as domain ->
// sequence number.
func parseGTIDs(s string) map[string]uint64 {
	out := map[string]uint64{}
	for _, g := range strings.Split(s, ",") {
		f := strings.Split(strings.TrimSpace(g), "-")
		if len(f) != 3 {
			continue
		}
		var n uint64
		if _, err := fmt.Sscan(f[2], &n); err == nil && n > out[f[0]] {
			out[f[0]] = n
		}
	}
	return out
}

// -------------------------------------------------------------- reconcile

func (c *Controller) markReconciled(now time.Time) {
	c.mu.Lock()
	c.lastReconcile = now
	c.mu.Unlock()
}

func (c *Controller) markReconcileDue() {
	c.mu.Lock()
	c.lastReconcile = time.Time{}
	c.mu.Unlock()
}

// reconcileActive re-applies the active role; restores the normal cost once
// the peer's router-LSA shows no floating stubs; keeps the databases writable
// (a restarted MariaDB comes back read-only); re-seeds a returning peer.
func (c *Controller) reconcileActive(ctx context.Context, v view) {
	c.markReconciled(v.now)
	cost := v.cost
	if cost != CostNormal && v.sense.ok && v.sense.ospf.PeerStubsGone {
		cost = CostNormal
	}
	actx, cancel := context.WithTimeout(ctx, actionTimeout)
	err := c.act.Network.ApplyRole(actx, RoleActive, cost)
	cancel()
	if err != nil {
		c.logOnce("apply", slog.LevelError, "re-applying the active role", "cost", cost, "err", err)
	} else {
		c.logOnce("apply", slog.LevelInfo, "")
		if cost != v.cost {
			c.mu.Lock()
			c.cost, c.st.Cost = cost, cost
			c.saveLocked()
			c.mu.Unlock()
			c.log.Info("the peer's floating stubs are gone: floating OSPF cost back to normal", "cost", cost)
		}
	}
	c.enforceData(ctx, RoleActive)
	// A standby that was primary before (a former active, the loser of a
	// dual active) gets its databases rebuilt from this node, once per term
	// at which it was primary.
	gen := v.peer.NeedReseed
	c.mu.Lock()
	done := c.st.PeerReseeded
	c.mu.Unlock()
	// A peer that never was primary but joined or cannot follow asks the
	// same way (a seed request id). A FAULT peer that holds nothing is
	// seeded too: a node that joined is FAULT until its files are
	// rendered, which needs the data first.
	if gen != 0 && gen != done && v.peerAlive && !v.peerBad && !holding(v.peer.Role) && !v.peer.Unclean {
		c.async("reseed", reseedTimeout, func(ctx context.Context) {
			c.log.Info("re-seeding the peer's databases", "peer_term", gen)
			if err := c.act.Data.Reseed(ctx); err != nil {
				c.log.Error("re-seeding the peer's databases", "err", err)
				return
			}
			c.mu.Lock()
			c.st.PeerReseeded = gen
			c.saveLocked()
			c.mu.Unlock()
			c.kickSend()
			c.log.Info("the peer's databases are re-seeded", "peer_term", gen)
		})
	}
}

// reconcileStandby re-applies the standby (or fault) role, makes sure the
// databases are read-only (demoted once, then kept read-only on every
// reconcile), and follows the active peer.
func (c *Controller) reconcileStandby(ctx context.Context, v view, role Role) {
	c.markReconciled(v.now)
	actx, cancel := context.WithTimeout(ctx, actionTimeout)
	defer cancel()
	if err := c.act.Network.ApplyRole(actx, role, CostNormal); err != nil {
		c.logOnce("apply", slog.LevelError, "re-applying the role", "role", string(role), "err", err)
	} else {
		c.logOnce("apply", slog.LevelInfo, "")
	}
	if !v.dataClean {
		if err := c.act.Data.Demote(actx); err != nil {
			c.logOnce("demote", slog.LevelError, "making the databases read-only", "err", err)
		} else {
			c.logOnce("demote", slog.LevelInfo, "")
			c.mu.Lock()
			c.dataClean = true
			c.mu.Unlock()
		}
	}
	if !v.unclean {
		c.enforceData(actx, role)
	}
	// Follow the active peer: a standby, and a FAULT node that holds
	// nothing (a node that joined is FAULT until its data and files are
	// there).
	follows := role == RoleStandby || (role == RoleFault && !v.unclean && v.dataClean)
	if follows && v.peerAlive && !v.peerBad && v.peer.Role == RoleActive {
		c.async("follow", followTimeout, func(ctx context.Context) {
			err := c.act.Data.Follow(ctx)
			switch {
			case err == nil:
				c.logOnce("follow", slog.LevelInfo, "")
			case errors.Is(err, ErrNeedsReseed):
				c.logOnce("follow", slog.LevelWarn, "replication from the active peer needs a re-seed", "err", err)
				c.requestReseed(err)
			default:
				c.logOnce("follow", slog.LevelError, "replication from the active peer", "err", err)
			}
		})
	}
}

// enforceTimeout bounds one Data.Enforce call: it runs in the decision loop
// on every reconcile, so a hung database must not hold the loop for long.
const enforceTimeout = 10 * time.Second

// enforceData keeps the databases in role's mode (Data.Enforce): a change is
// logged each time it happens (it only changes what was wrong); a failure is
// logged once until it changes or clears.
func (c *Controller) enforceData(ctx context.Context, role Role) {
	ectx, cancel := context.WithTimeout(ctx, enforceTimeout)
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

// seedRequestEvery is how often a standby asks again for a re-seed when its
// copy still cannot follow after one.
const seedRequestEvery = 10 * time.Minute

// requestReseed asks the active node to rebuild this node's databases (a
// seed request id in NeedReseed), unless a request is open or one was made
// recently.
func (c *Controller) requestReseed(cause error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.clock.Now()
	if c.st.NeedReseed != 0 || c.role == RoleActive {
		return
	}
	if !c.seedReqAt.IsZero() && now.Sub(c.seedReqAt) < seedRequestEvery {
		return
	}
	c.seedReqAt = now
	c.st.NeedReseed = NewSeedRequest()
	c.saveLocked()
	c.log.Warn("asking the active peer to re-seed this node's databases", "request", c.st.NeedReseed, "cause", cause)
	c.kickSend()
}

// retryDemote retries a failed demotion (FAULT, unclean): when every step
// succeeds the node holds nothing and announces it (released).
func (c *Controller) retryDemote(ctx context.Context, v view) {
	c.markReconciled(v.now)
	actx, cancel := context.WithTimeout(ctx, actionTimeout)
	defer cancel()
	err := errors.Join(c.act.Network.ApplyRole(actx, RoleFault, CostNormal), c.act.Data.Demote(actx))
	if err != nil {
		c.logOnce("demote", slog.LevelError, "demotion still failing", "err", err)
		return
	}
	c.logOnce("demote", slog.LevelInfo, "")
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.unclean {
		c.log.Info("demotion completed: this node holds nothing")
		c.released = true
	}
	c.unclean = false
	c.dataClean = true
	c.lastReconcile = time.Time{}
	c.kickSend()
}

// ------------------------------------------------------------ transitions

// failover is rule 2b: the peer is lost (or failed to demote). Promote only
// once the hypervisor shows its VM stopped, fencing it if needed.
func (c *Controller) failover(ctx context.Context, v view) {
	reason := "the peer is lost on both paths"
	if !v.peerLost {
		reason = "the peer failed to demote"
	}
	if ok, why := c.caughtUp(ctx, v.peer.Position); !ok {
		c.setDetail(reason + "; not promoting: " + why)
		return
	}
	f := c.act.Fencer
	if f == nil {
		c.setFenceFault(reason+"; no promotion", errors.New("fencing is not configured"))
		return
	}
	fctx, cancel := context.WithTimeout(ctx, c.cfg.Timers.FenceStop+30*time.Second)
	defer cancel()
	state, lock, err := f.PeerState(fctx)
	c.setVMState(state, lock, err)
	if err != nil {
		c.setFenceFault(reason+"; no promotion", fmt.Errorf("hypervisor: %w", err))
		return
	}
	now := c.clock.Now()
	switch {
	case state == "stopped":
		c.promote(ctx, true, false, reason+"; the peer's VM is stopped")
		return
	case lock != "" || state == "paused":
		c.mu.Lock()
		if c.lockWaitSince.IsZero() {
			c.lockWaitSince = now
		}
		waited := now.Sub(c.lockWaitSince)
		c.mu.Unlock()
		if waited < c.cfg.Timers.LockWait {
			c.setDetail(fmt.Sprintf("%s; its VM is %s: waiting up to %s before fencing", reason, vmState(state, lock), c.cfg.Timers.LockWait))
			return
		}
	case !v.peerHeard && now.Sub(c.start) < c.cfg.Timers.StartupGrace:
		c.setDetail(fmt.Sprintf("the peer has not been heard since this controller started and its VM is %s (booting?): waiting up to %s before fencing", state, c.cfg.Timers.StartupGrace))
		return
	}
	// Last check before fencing: still lost, still allowed.
	c.mu.Lock()
	now = c.clock.Now()
	still := c.peerLostLocked(now) || (c.peerAliveLocked(now) && c.peer.hb.Unclean)
	maint := c.st.Maintenance
	c.mu.Unlock()
	if !still || maint {
		return
	}
	c.log.Warn("fencing the peer's VM", "reason", reason, "vm_state", vmState(state, lock))
	c.setDetail("fencing the peer's VM")
	if err := f.StopPeer(fctx, c.cfg.Timers.FenceStop); err != nil {
		c.setFenceFault(reason+"; no promotion", fmt.Errorf("fencing failed: %w", err))
		return
	}
	state, lock, err = f.PeerState(fctx)
	c.setVMState(state, lock, err)
	if err != nil || state != "stopped" {
		if err == nil {
			err = fmt.Errorf("the VM is %s after the stop", vmState(state, lock))
		}
		c.setFenceFault(reason+"; no promotion", fmt.Errorf("fencing not confirmed: %w", err))
		return
	}
	c.log.Warn("the peer's VM is fenced (stopped)")
	c.promote(ctx, true, false, reason+"; the peer's VM was fenced")
}

// caughtUp asks the databases whether this node applied everything up to
// the peer's last reported position.
func (c *Controller) caughtUp(ctx context.Context, peer Position) (bool, string) {
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	ok, err := c.act.Data.CaughtUp(cctx, peer)
	switch {
	case err != nil:
		return false, "replication state: " + err.Error()
	case !ok:
		return false, "replication has not applied everything up to the peer's last position"
	}
	return true, ""
}

// promote makes this node active: databases primary, then network and
// services with the promotion cost. A failure undoes what was done (FAULT).
func (c *Controller) promote(ctx context.Context, forced, checkData bool, reason string) {
	c.mu.Lock()
	peerPos := c.peer.hb.Position
	c.mu.Unlock()
	if checkData {
		if ok, why := c.caughtUp(ctx, peerPos); !ok {
			c.setDetail(reason + "; not promoting: " + why)
			return
		}
	}
	c.mu.Lock()
	term := max(c.st.Term, c.peer.hb.Term) + 1
	c.st.Term = term
	// Primary from here on (even if this fails half-way): as a standby
	// again it needs a re-seed.
	c.st.NeedReseed = term
	c.released = false
	c.saveLocked()
	c.setRoleLocked(RolePromoting, reason)
	c.mu.Unlock()
	actx, cancel := context.WithTimeout(ctx, actionTimeout)
	defer cancel()
	if err := c.act.Data.Promote(actx, forced); err != nil {
		c.abortPromotion(ctx, fmt.Errorf("databases: %w", err))
		return
	}
	// Before the services start: the NFs' GTP-C restart counters move away
	// from the values the peers last saw from the old active.
	if s := c.bumpRestartCounters(); s != "" {
		reason += "; " + s
	}
	if err := c.act.Network.ApplyRole(actx, RoleActive, CostPromoted); err != nil {
		c.abortPromotion(ctx, fmt.Errorf("network and services: %w", err))
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cost = CostPromoted
	c.st.Cost = CostPromoted
	c.st.LastActive = true
	c.unclean, c.dataClean, c.ospfFault = false, false, false
	c.fenceFault, c.fenceErr, c.promFault, c.detail = "", "", "", ""
	c.lockWaitSince = time.Time{}
	c.lastReconcile = c.clock.Now()
	c.saveLocked()
	c.setRoleLocked(RoleActive, reason)
	c.log.Warn("promoted: this node is active", "term", term, "forced", forced, "reason", reason)
}

func (c *Controller) abortPromotion(ctx context.Context, cause error) {
	c.log.Error("promotion failed: undoing it", "err", cause)
	actx, cancel := context.WithTimeout(ctx, actionTimeout)
	defer cancel()
	undo := errors.Join(c.act.Network.ApplyRole(actx, RoleFault, CostNormal), c.act.Data.Demote(actx))
	c.mu.Lock()
	defer c.mu.Unlock()
	if undo != nil {
		c.unclean = true
		c.setRoleLocked(RoleFault, fmt.Sprintf("promotion failed (%v); undoing it failed: %v", cause, undo))
		return
	}
	c.dataClean = true
	c.promFault, c.promFaultT = cause.Error(), c.clock.Now()
	c.setRoleLocked(RoleFault, "promotion failed: "+cause.Error())
}

// demote gives up the service: network and services first, then the
// databases. Only when every step succeeded does this node announce that
// it released the service; otherwise it is FAULT and unclean, and the peer
// fences it.
func (c *Controller) demote(ctx context.Context, target Role, reason string, ospfCause bool) {
	c.stopAsync()
	c.mu.Lock()
	c.released = false
	c.setRoleLocked(RoleDemoting, reason)
	c.mu.Unlock()
	actx, cancel := context.WithTimeout(ctx, actionTimeout)
	defer cancel()
	err := errors.Join(c.act.Network.ApplyRole(actx, target, CostNormal), c.act.Data.Demote(actx))
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cost, c.st.Cost = CostNormal, 0
	c.lastReconcile = c.clock.Now()
	if err != nil {
		c.unclean = true
		c.saveLocked()
		c.setRoleLocked(RoleFault, fmt.Sprintf("%s; demotion failed: %v", reason, err))
		c.log.Error("demotion failed: not released; the peer will fence this node", "err", err)
		return
	}
	c.released, c.unclean, c.dataClean = true, false, true
	c.ospfFault = ospfCause
	c.saveLocked()
	c.setRoleLocked(target, reason)
	c.log.Warn("demoted: the service is released", "role", string(target), "reason", reason)
}

func (c *Controller) setRole(r Role, reason string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.setRoleLocked(r, reason)
}

func (c *Controller) setRoleLocked(r Role, reason string) {
	if c.role == r {
		return
	}
	c.transition = Transition{From: c.role, To: r, At: wall(c.clock.Now()), Reason: reason}
	c.log.Info("role", "from", string(c.role), "to", string(r), "reason", reason)
	c.role = r
	c.kickSend()
}

func (c *Controller) setDetail(d string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if d != c.detail && d != "" {
		c.log.Info(d)
	}
	c.detail = d
}

func (c *Controller) setFenceFault(prefix string, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.fenceErr = err.Error()
	c.fenceFault = prefix + ": " + err.Error()
	if c.detail != c.fenceFault {
		c.log.Error("hard failover blocked", "reason", prefix, "err", err)
	}
	c.detail = c.fenceFault
	c.setRoleLocked(RoleFault, c.fenceFault)
}

func (c *Controller) setVMState(state, lock string, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		c.peer.vmState = "unknown"
		return
	}
	c.peer.vmState = vmState(state, lock)
}

func vmState(state, lock string) string {
	if lock == "" {
		return state
	}
	return state + " (lock: " + lock + ")"
}

// ---------------------------------------------------------------- requests

// handle runs a control request in the decision loop.
func (c *Controller) handle(ctx context.Context, r request) {
	switch r.kind {
	case "switchover":
		accepted, reason := c.switchoverCheck()
		r.reply <- response{Accepted: accepted, Reason: reason}
		if accepted {
			c.demote(ctx, RoleStandby, "switchover requested", false)
		}
	case "maintenance":
		c.setMaintenance(r.on)
		r.reply <- response{Accepted: true, status: c.Status()}
	}
}

// switchoverCheck: only the active node switches over, to a peer that can
// take over.
func (c *Controller) switchoverCheck() (bool, string) {
	now := c.clock.Now()
	c.mu.Lock()
	v := c.viewLocked(now)
	c.mu.Unlock()
	switch {
	case v.role != RoleActive:
		return false, "this node is " + string(v.role) + ", not active"
	case !v.peerAlive:
		return false, "the peer is not heard"
	case !v.peerReady():
		return false, fmt.Sprintf("the peer cannot take over (role %s, OSPF Full %t, healthy %t, clock synced %t)",
			v.peer.Role, v.peer.OSPF.Full, v.peer.Health.OK, v.peer.Chrony)
	}
	return true, "demoting; the peer promotes when it sees the release"
}

// setMaintenance turns the pair's maintenance mode on or off. The change
// carries a version above both nodes' so it wins on the peer too.
func (c *Controller) setMaintenance(on bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.st.MaintVer = max(c.st.MaintVer, c.peer.hb.MaintVer) + 1
	c.st.Maintenance = on
	c.saveLocked()
	c.log.Warn("maintenance mode", "on", on)
	c.kickSend()
}

// ------------------------------------------------------------------ async

// async runs f beside the decision loop, one at a time per name.
func (c *Controller) async(name string, timeout time.Duration, f func(context.Context)) {
	c.asyncMu.Lock()
	defer c.asyncMu.Unlock()
	if _, busy := c.running[name]; busy {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	c.running[name] = cancel
	c.asyncWG.Add(1)
	go func() {
		defer c.asyncWG.Done()
		defer func() {
			cancel()
			c.asyncMu.Lock()
			delete(c.running, name)
			c.asyncMu.Unlock()
		}()
		f(ctx)
	}()
}

// stopAsync cancels what runs beside the loop (before a role change).
func (c *Controller) stopAsync() {
	c.asyncMu.Lock()
	defer c.asyncMu.Unlock()
	for _, cancel := range c.running {
		cancel()
	}
}
