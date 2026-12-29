package ha

import (
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"
)

// The rules.
//
// A STANDBY promotes when E (eligible), X (exclusive: no routed holder but
// itself) and one trigger have held together, without a break, for
// Confirm:
//   - Gone: the peer released; or it lost the service without a release
//     and holds nothing (LostHold: it rebooted, or was killed); or it was
//     last seen holding and is lost on both heartbeat paths, or (last heard
//     ACTIVE) has not been a routed holder in this node's walk for
//     PeerDetached, counted while this node is attached.
//   - Idle: nobody holds, and the peer is heard idle and this node ranks
//     first for Liveness, or the peer has been unheard (since the start,
//     or since it was last heard not holding) for the node's StartupGrace
//     from its own attach.
//
// An ACTIVE demotes itself: D1 outranked (the peer is a routed holder with a
// lower cost; equal: node b) [kill]; D2 dual active (the peer heard ACTIVE
// with a higher term; equal: node b) [kill]; D3 isolated for IsoDemote while
// the peer is heard, attached and healthy [kill]; D4 a critical check
// failing while the peer can take over, unless it demoted for health within
// FlapHold [release]; D5 operator switchover [release].
//
// S1: a STANDBY or FAULT node with a floating address, or (from S1Settle
// after its addresses are gone) a floating stub in a router-LSA it
// originated since, kills at once; FAULT if it comes back.
//
// Maintenance freezes Gone (but a release, the switchover), Idle, D3 and D4:
// they do not fire, and their clocks count only time outside maintenance;
// D1, D2 and S1 always apply. Boot = STANDBY; FAULT -> STANDBY when
// healthy; no automatic failback.

// step is one turn of the decision loop. It never waits on the host.
func (c *Controller) step() {
	now := c.clock.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	dt := c.observeGapLocked(now)
	c.lastTick = now
	c.collectLocked(now)
	c.updateLocked(now, dt)
	if c.action == nil {
		switch c.role {
		case RoleActive:
			c.stepActiveLocked(now)
		case RoleStandby:
			c.stepStandbyLocked(now)
		case RoleFault:
			c.stepFaultLocked(now)
		}
	}
	c.releaseHeldLocked(now)
	c.alertsLocked(now)
	if c.action == nil {
		c.backgroundLocked(now)
	}
}

// lateTick: a tick this late is logged (below the gap that restarts the
// timers), for the stall measurement.
const lateTick = 500 * time.Millisecond

// observeGapLocked returns the time since the last tick, or 0 after a gap
// (a paused VM, a clock jump): whatever happened meanwhile was not
// observed, so the timers restart instead of counting it.
func (c *Controller) observeGapLocked(now time.Time) time.Duration {
	gap := now.Sub(c.lastTick)
	if gap > c.maxStall {
		// The longest time between two ticks since the start (plan T23:
		// VM-side BFD needs it under 1 s for a week).
		c.maxStall = gap
	}
	if gap <= c.cfg.Timers.Gap {
		if gap > lateTick {
			c.log.Info("controller loop late", "gap", gap.Round(time.Millisecond).String())
		}
		return max(gap, 0)
	}
	c.log.Warn("controller stalled (paused VM or clock jump): restarting the timers", "gap", gap.Round(time.Millisecond).String())
	c.gapAt = now
	c.peer.baseline = now
	c.notRoutedFor, c.isoFor = 0, 0
	c.confirmSince, c.idleSince, c.goneSince = time.Time{}, time.Time{}, time.Time{}
	if !c.attachSince.IsZero() {
		c.attachSince = now
	}
	return 0
}

// updateLocked advances the timers from the readings.
func (c *Controller) updateLocked(now time.Time, dt time.Duration) {
	rKnown := c.routingKnownLocked(now)
	a := c.rd.asm
	attached := rKnown && a.Attached
	c.attachedNow = attached
	switch {
	case attached && c.attachSince.IsZero():
		c.attachSince = now
	case !attached:
		c.attachSince = time.Time{}
	}
	since := func(t *time.Time, bad bool) {
		switch {
		case !bad:
			*t = time.Time{}
		case t.IsZero():
			*t = now
		}
	}
	since(&c.routingUnknownSince, !rKnown)
	since(&c.healthUnknownSince, !c.healthKnownLocked(now))
	alive, bad := c.peerAliveLocked(now), c.peerBadLocked(now)
	lost := c.peerLostLocked(now)
	if lost && !c.peer.lost {
		c.peer.lost = true
		c.log.Warn("peer lost on both paths", "peer", string(c.cfg.Node.Peer.ID), "last_role", string(c.peer.hb.Role), "believed_holding", c.peer.holding)
	}
	if rKnown && a.PeerHolds {
		c.peer.holding = true
	}
	hb := c.peer.hb
	// Gone's detach clause counts only while this node is attached, and
	// only against a peer last heard ACTIVE: a promoting or releasing peer
	// is bounded by its own action deadline.
	if attached && !a.PeerHolds && hb.Role == RoleActive {
		c.notRoutedFor += dt
	} else {
		c.notRoutedFor = 0
	}
	// D3 counts only while the peer is heard, attached and healthy.
	if c.role == RoleActive && rKnown && !a.Attached && alive && !bad && hb.Attached && hb.Health.OK {
		c.isoFor += dt
	} else {
		c.isoFor = 0
	}
	switch {
	case c.role == RoleActive && rKnown && !a.Attached:
		if c.activeDetachedSince.IsZero() {
			c.activeDetachedSince = now
		}
	case c.role != RoleActive || attached:
		c.activeDetachedSince = time.Time{}
	}
	since(&c.idleSince, alive && !bad && !holding(c.role) && !holding(hb.Role) && !c.peer.holding)
	if c.role == RoleActive {
		if rKnown {
			since(&c.ownCostBadSince, !c.ownCostOKLocked())
		}
	} else {
		c.ownCostBadSince = time.Time{}
	}
	if !holding(c.role) && c.rd.ok && len(c.rd.r.Local) == 0 {
		if c.addrsGoneAt.IsZero() {
			c.addrsGoneAt = now
		}
	} else if holding(c.role) || (c.rd.ok && len(c.rd.r.Local) > 0) {
		c.addrsGoneAt = time.Time{}
	}
	c.servedFromLSDBLocked(alive, rKnown)
	if c.st.Maintenance && c.st.MaintSince.IsZero() {
		c.st.MaintSince = wall(now)
	}
	// Maintenance freezes Gone, Idle, D3 and D4: their clocks run only
	// outside it. When it is turned off each starts from zero, so the
	// operator's work (FRR stopped on the active for an upgrade, say) does
	// not count: the active has the full window to announce again before
	// the standby counts it gone, and no D4 window has already run out.
	if c.st.Maintenance {
		c.maintAt = now
		c.notRoutedFor, c.isoFor, c.idleSince = 0, 0, time.Time{}
	}
}

// unfrozen is the start of a window that maintenance freezes: since, or the
// end of the last maintenance when that is later.
func (c *Controller) unfrozen(since time.Time) time.Time {
	if c.maintAt.After(since) {
		return c.maintAt
	}
	return since
}

// ownCostOKLocked: this node's own router-LSA carries every floating /32 at
// exactly FloatingCost(term) (the active node's invariant).
func (c *Controller) ownCostOKLocked() bool {
	o := c.rd.asm.Own
	want := FloatingCost(c.st.Term)
	return o != nil && o.Cost == want && o.MaxCost == want && len(o.Addrs) == len(c.rd.floating)
}

// lsdbTermLocked is the term the peer's floating stubs stand for, counted
// only while the peer is unheard and only when plausible (at most the
// newest known term + 100): a heard peer's own term wins, and a cost no
// active renders (the old default 10, a standby's 65535) is no term.
func (c *Controller) lsdbTermLocked() uint64 {
	now := c.clock.Now()
	if c.peerAliveLocked(now) || !c.routingKnownLocked(now) || c.rd.asm.Peer == nil {
		return 0
	}
	t, ok := TermOfCost(c.rd.asm.Peer.Cost)
	if !ok || t > max(c.st.Term, c.st.PeerTerm, c.st.ServedTerm)+100 {
		return 0
	}
	return t
}

// ospfDefaultCost is FRR's interface cost when none is set: what a node
// that does not run the controller announces its floating addresses with.
const ospfDefaultCost = 10

// servedFromLSDBLocked: a term carried by the unheard peer's floating stubs
// served (a stub means that term reached its addresses).
func (c *Controller) servedFromLSDBLocked(alive, rKnown bool) {
	p := c.rd.asm.Peer
	if !rKnown || p == nil {
		c.logOnceLocked("implausible", slog.LevelInfo, "")
		return
	}
	if alive {
		hb := c.peer.hb
		if hb.Role == RoleActive && c.rd.asm.PeerHolds && p.Cost != FloatingCost(hb.Term) {
			c.raiseLocked("peer-cost", "warning", fmt.Sprintf("the active peer announces floating cost %d, its term %d means %d", p.Cost, hb.Term, FloatingCost(hb.Term)), time.Minute)
		}
		return
	}
	if p.Cost == ospfDefaultCost {
		// Not an active node's cost: the peer announces the floating
		// addresses without the HA controller (a host not converted to
		// the pair yet, its addresses configured statically).
		msg := fmt.Sprintf("the peer announces the floating addresses at OSPF's default cost %d: it does not run the HA controller (not converted to the pair yet?); its stubs carry no term", ospfDefaultCost)
		c.raiseLocked("peer-default-cost", "warning", msg, 10*time.Minute)
		c.logOnceLocked("implausible", slog.LevelWarn, msg)
		return
	}
	t, ok := TermOfCost(p.Cost)
	if !ok {
		return
	}
	newest := max(c.st.Term, c.st.PeerTerm, c.st.ServedTerm)
	if t > newest+100 {
		msg := fmt.Sprintf("implausible floating cost %d from the peer (term %d, the newest known is %d): ignored", p.Cost, t, newest)
		c.raiseLocked("implausible-cost", "warning", msg, 10*time.Minute)
		c.logOnceLocked("implausible", slog.LevelWarn, msg)
		return
	}
	if t > c.st.ServedTerm || t > c.st.PeerTerm {
		c.log.Info("the unheard peer's floating stubs carry a newer term", "term", t, "cost", p.Cost)
		c.st.ServedTerm = max(c.st.ServedTerm, t)
		c.st.PeerTerm = max(c.st.PeerTerm, t)
		c.saveLocked()
	}
}

func (c *Controller) identityOKLocked() bool {
	return c.ident != "" && c.peer.hb.Identity == c.ident
}

// ---------------------------------------------------------------- standby

// eligibleLocked is E without the maintenance clause (the trigger handles
// it: only a release, the switchover, promotes in maintenance).
func (c *Controller) eligibleLocked(now time.Time) (bool, string) {
	h := c.hd.h
	inv := slices.Clone(h.Invariants)
	if c.hd.ok && h.Guard != "on" {
		inv = append(inv, "the egress guard is not on")
	}
	switch {
	case c.role != RoleStandby:
		return false, "this node is " + string(c.role)
	case !c.routingKnownLocked(now):
		return false, "the routing reading is unknown"
	case !c.rd.asm.Attached:
		return false, "not attached: the walk of the OSPF database does not reach the upstream router " + c.cfg.Upstream.String()
	case !c.healthKnownLocked(now):
		return false, "the health reading is unknown"
	case !h.OK:
		return false, "not healthy: " + h.Detail
	case len(h.MissingImages) > 0:
		return false, "Image Missing: " + strings.Join(h.MissingImages, ", ")
	case len(inv) > 0:
		return false, "HA invariant: " + strings.Join(inv, "; ")
	case c.peer.heard && c.peer.hb.Identity != "" && !c.identityOKLocked():
		return false, "the pair identity (floating set, upstream router, router IDs) differs from the peer's"
	case c.st.Unseeded:
		return false, "the active node has not seeded this node's databases yet"
	case c.st.NeedReseed != 0:
		return false, "a re-seed is pending"
	case c.st.DataTerm < c.st.ServedTerm:
		return false, fmt.Sprintf("data term %d is below the newest served term %d: a re-seed or a caught-up replication from the active is needed", c.st.DataTerm, c.st.ServedTerm)
	}
	return true, ""
}

// ranksFirstLocked: Idle's ranking (data term, then a node that lost the
// service without a release ranks second, data position, node a). The peer
// ranks first only if it reports itself eligible.
func (c *Controller) ranksFirstLocked() bool {
	hb := c.peer.hb
	if !hb.Eligible {
		return true
	}
	if c.st.DataTerm != hb.DataTerm {
		return c.st.DataTerm > hb.DataTerm
	}
	// A node back from a reboot (or a kill) while it held the service must
	// not take it back on the tie-break: the peer takes over (it has the
	// Gone trigger), and the returning node follows it.
	if mine := c.lostHoldLocked(); mine != hb.LostHold {
		return hb.LostHold
	}
	if p := comparePosition(c.data.pos, hb.Position); p != 0 {
		return p > 0
	}
	return !c.isB
}

// lostHoldLocked: this node held the service last (no peer heard ACTIVE
// since) and lost it without a release, and holds nothing now.
func (c *Controller) lostHoldLocked() bool {
	return !holding(c.role) && c.st.LastActive && c.st.ReleasedAt == 0 && !c.released
}

func (c *Controller) grace() time.Duration {
	if c.isB {
		return c.cfg.Timers.StartupGraceB
	}
	return c.cfg.Timers.StartupGraceA
}

// triggerLocked is the promotion trigger that holds now ("" for none) and
// whether it is a release (the one trigger maintenance lets through).
func (c *Controller) triggerLocked(now time.Time) (string, bool) {
	alive, bad := c.peerAliveLocked(now), c.peerBadLocked(now)
	lost := c.peerLostLocked(now)
	hb := c.peer.hb
	// A Released from a term older than one this node knows was served is
	// stale: the peer released, a newer term served, and the peer has not
	// heard of it yet (this node took over and is giving the service back
	// within a heartbeat). Taking it as a trigger would undo that switchover
	// back; the peer takes over on this node's own Released instead, and the
	// rules below still cover a peer that does not.
	if alive && !bad && hb.Released && !holding(hb.Role) && hb.Term >= c.st.ServedTerm {
		return "gone: the peer released the service", true
	}
	if alive && !bad && hb.LostHold && !holding(hb.Role) {
		return "gone: the peer lost the service without a release (it rebooted or was killed)", false
	}
	if c.peer.holding {
		switch {
		case lost:
			return "gone: the peer is lost on both heartbeat paths", false
		case c.notRoutedFor >= c.cfg.Timers.PeerDetached:
			return fmt.Sprintf("gone: the peer has not been a routed holder for %s", c.cfg.Timers.PeerDetached), false
		}
		return "", false
	}
	if alive && holding(hb.Role) {
		return "", false
	}
	attachedFor := time.Duration(0)
	if !c.attachSince.IsZero() {
		attachedFor = now.Sub(c.unfrozen(c.attachSince))
	}
	switch {
	case alive && !bad && !c.idleSince.IsZero() && now.Sub(c.idleSince) >= c.cfg.Timers.Liveness && c.ranksFirstLocked():
		return "idle: no active node, and this node ranks first", false
	case !c.peer.heard && attachedFor >= c.grace():
		return fmt.Sprintf("idle: the peer has been unheard since the start, %s after attaching", c.grace()), false
	case c.peer.heard && lost && attachedFor >= c.grace() && now.Sub(c.peerLastLocked()) >= c.grace():
		return fmt.Sprintf("idle: the peer, last heard holding nothing, has been unheard for %s", c.grace()), false
	}
	return "", false
}

// releaseConfirm is the Confirm window for the release trigger (a planned
// switchover); every other trigger keeps Timers.Confirm.
const releaseConfirm = time.Second

func (c *Controller) stepStandbyLocked(now time.Time) {
	if why := c.faultReasonLocked(now); why != "" {
		c.setRoleLocked(RoleFault, why)
		c.lastReconcile = time.Time{}
		return
	}
	if c.s1Locked(now) {
		return
	}
	c.eligible, c.notEligible = c.eligibleLocked(now)
	trig, release := c.triggerLocked(now)
	// X. A planned release waives PeerHolds only: the peer's signed Released
	// flag is set after its guard is on and its addresses are off, so a stub
	// it still has in the LSDB (LSA throttling) is stale, not a second
	// holder. Attached and no foreign holder still apply. Every other
	// trigger keeps the full X.
	c.xNow = c.routingKnownLocked(now) && c.rd.asm.Exclusive()
	if release && !c.xNow && c.routingKnownLocked(now) {
		a := c.rd.asm
		c.xNow = a.Attached && len(a.Foreign) == 0
	}
	if trig != "" && !release && c.st.Maintenance {
		trig = ""
		c.setDetailLocked("maintenance mode: no failover")
	}
	c.trigger = trig
	gone := strings.HasPrefix(trig, "gone")
	if gone {
		if c.goneSince.IsZero() {
			c.goneSince = now
		}
	} else {
		c.goneSince = time.Time{}
	}
	// Data: caught up with the peer's last position, or DataGrace passed
	// since the peer stopped holding (then alerted).
	dataOK, behind := true, false
	if trig != "" && c.peer.heard && !c.data.caughtUp {
		if gone && now.Sub(c.goneSince) >= c.cfg.Timers.DataGrace {
			behind = true
		} else {
			dataOK = false
		}
	}
	cond := c.eligible && c.xNow && trig != "" && dataOK
	if !cond {
		c.confirmSince = time.Time{}
		switch {
		case trig == "":
			c.setDetailLocked("")
		case !c.eligible:
			c.setDetailLocked(trig + "; not promoting: " + c.notEligible)
		case !c.xNow:
			c.setDetailLocked(trig + "; not promoting: " + c.notExclusiveLocked(now))
		default:
			c.setDetailLocked(trig + "; waiting for replication to catch up (data grace " + c.cfg.Timers.DataGrace.String() + ")")
		}
		return
	}
	if c.confirmSince.IsZero() {
		c.confirmSince = now
	}
	// A planned release is the peer's own signed word that it gave the service
	// up (guard on, addresses off) and X already holds: nothing to debounce
	// but one reading, so it waits releaseConfirm, not Confirm.
	confirm := c.cfg.Timers.Confirm
	if release && confirm > releaseConfirm {
		confirm = releaseConfirm
	}
	if now.Sub(c.confirmSince) < confirm {
		c.setDetailLocked(trig + "; confirming")
		return
	}
	if behind {
		c.raiseLocked("data-behind", "critical", "promoted with replication behind the peer's last position (data grace passed); the peer's newer data is archived when it returns", time.Hour)
	}
	c.startPromotionLocked(trig, c.forcedLocked(now), false, release)
}

// forcedLocked: the databases are taken over without the peer (it is not
// attached, or lost).
func (c *Controller) forcedLocked(now time.Time) bool {
	return !(c.peerAliveLocked(now) && c.peer.hb.Attached)
}

func (c *Controller) notExclusiveLocked(now time.Time) string {
	if !c.routingKnownLocked(now) {
		return "the routing reading is unknown"
	}
	a := c.rd.asm
	switch {
	case !a.Attached:
		return "not attached"
	case a.PeerHolds:
		return fmt.Sprintf("the peer is still a routed holder (cost %d)", a.Peer.Cost)
	case len(a.Foreign) > 0:
		return fmt.Sprintf("a router outside the pair (%s) announces a floating address", a.Foreign[0].Router)
	}
	return "not exclusive"
}

// s1Locked is S1 (STANDBY and FAULT only, no action running): floating
// addresses on this node, or floating stubs in a router-LSA this node
// originated after its addresses were gone (a stale copy of its own LSA,
// from before a release or a reboot, is not this node's doing: FRR
// re-originates it within seconds).
func (c *Controller) s1Locked(now time.Time) bool {
	if !c.routingKnownLocked(now) {
		return false
	}
	var why string
	switch {
	case len(c.rd.r.Local) > 0:
		why = fmt.Sprintf("floating address(es) %v on a node that is not active", c.rd.r.Local)
	case c.rd.asm.Own != nil && !c.addrsGoneAt.IsZero() && now.Sub(c.addrsGoneAt) >= c.cfg.Timers.S1Settle &&
		c.rd.at.Add(-time.Duration(c.rd.asm.Own.Age)*time.Second).After(c.addrsGoneAt.Add(time.Second)):
		why = fmt.Sprintf("this node's own router-LSA announces floating /32s %v though it is not active", c.rd.asm.Own.Addrs)
	default:
		return false
	}
	if now.Sub(c.s1Last) < time.Minute {
		c.s1Count++
	} else {
		c.s1Count = 1
	}
	c.s1Last = now
	c.raiseLocked("floating-outside-active", "critical", "S1: "+why, 10*time.Minute)
	c.log.Error("S1: "+why+": killing", "count", c.s1Count)
	final := c.role
	if c.s1Count >= 2 {
		final = RoleFault
		c.sticky = "S1: floating addresses keep coming back on a node that is not active"
		c.stickyTill = now.Add(c.cfg.Timers.FlapHold)
	}
	c.startKillLocked("S1: "+why, final, time.Time{})
	return true
}

// faultReasonLocked is why this node cannot serve ("" when it can).
func (c *Controller) faultReasonLocked(now time.Time) string {
	if c.sticky != "" && !c.stickyTill.IsZero() && now.After(c.stickyTill) {
		c.sticky, c.stickyTill = "", time.Time{}
	}
	switch {
	case c.held:
		return "reboot-loop guard: three unclean boots within 30 minutes; the softdog is not armed"
	case c.sticky != "":
		return c.sticky
	case c.unclean != "":
		return c.unclean
	case c.badMACLocked(now):
		return "the peer's heartbeats fail authentication (pair keys differ)"
	case c.protoBadLocked(now):
		return c.peer.protoWhy
	case !c.peer.badAt.IsZero() && now.Sub(c.peer.badAt) < c.cfg.Timers.PeerLost:
		return c.peer.badWhy
	case c.healthKnownLocked(now) && !c.hd.h.OK && c.healthSettledLocked(now):
		d := c.hd.h.Detail
		if d == "" {
			d = "not healthy"
		}
		return "health: " + d
	}
	return ""
}

func (c *Controller) stepFaultLocked(now time.Time) {
	c.eligible, c.notEligible = false, "this node is fault"
	c.trigger, c.confirmSince = "", time.Time{}
	if c.s1Locked(now) {
		return
	}
	why := c.faultReasonLocked(now)
	if why == "" && c.dataClean && !c.pendingRelease {
		c.setRoleLocked(RoleStandby, "healthy again")
		c.lastReconcile = time.Time{}
		return
	}
	c.setDetailLocked(why)
}

// ----------------------------------------------------------------- active

func (c *Controller) stepActiveLocked(now time.Time) {
	c.eligible, c.notEligible, c.trigger = false, "", ""
	alive, bad := c.peerAliveLocked(now), c.peerBadLocked(now)
	hb := c.peer.hb
	a := c.rd.asm
	rKnown := c.routingKnownLocked(now)
	own := FloatingCost(c.st.Term)
	if alive && !bad && hb.Role == RoleActive && (hb.Term > c.st.Term || (hb.Term == c.st.Term && c.isB)) {
		c.startKillLocked(fmt.Sprintf("D2 dual active: the peer is active in term %d, this node in %d", hb.Term, c.st.Term), RoleFault, time.Time{})
		return
	}
	if rKnown && a.Outranked(own, c.isB) {
		c.startKillLocked(fmt.Sprintf("D1 outranked: the peer is a routed holder at cost %d, this node's is %d", a.Peer.Cost, own), RoleFault, time.Time{})
		return
	}
	if c.st.Maintenance {
		c.setDetailLocked("maintenance mode: no self-demotion for isolation or health")
		return
	}
	if c.isoFor >= c.cfg.Timers.IsoDemote {
		c.startKillLocked(fmt.Sprintf("D3 isolated: not attached for %s while the peer is attached and healthy", c.cfg.Timers.IsoDemote), RoleFault, time.Time{})
		return
	}
	if crit := c.criticalLocked(now); len(crit) > 0 {
		why := "D4 unhealthy: " + strings.Join(crit, "; ")
		switch {
		case !c.peerCanTakeLocked(now):
			c.setDetailLocked(why + "; the peer cannot take over")
		case hb.HealthDemoted:
			c.setDetailLocked(why + "; the peer itself demoted for health within " + c.cfg.Timers.FlapHold.String())
		default:
			c.st.HealthDemotion = wall(now)
			c.saveLocked()
			c.startReleaseLocked(why, RoleFault)
		}
		return
	}
	c.setDetailLocked("")
}

// criticalLocked are the active node's failing critical checks, each past
// its window.
func (c *Controller) criticalLocked(now time.Time) []string {
	t := c.cfg.Timers
	var out []string
	if c.healthKnownLocked(now) {
		out = append(out, c.hd.h.Failing...)
	}
	// Each window counts from the end of maintenance at the earliest (the
	// text gives the whole time).
	past := func(since time.Time, window time.Duration) bool {
		return !since.IsZero() && now.Sub(c.unfrozen(since)) >= window
	}
	if past(c.healthUnknownSince, t.UnitFail) {
		out = append(out, "health readings unknown for "+now.Sub(c.healthUnknownSince).Round(time.Second).String())
	}
	if past(c.routingUnknownSince, t.UnitFail) {
		out = append(out, "OSPF readings unknown for "+now.Sub(c.routingUnknownSince).Round(time.Second).String())
	}
	if past(c.probeBadSince, t.UnitFail) && c.hd.probeErr != nil {
		out = append(out, "database write probe failing: "+c.hd.probeErr.Error())
	}
	if past(c.ownCostBadSince, t.OwnCostCritical) {
		out = append(out, fmt.Sprintf("this node's router-LSA does not carry every floating /32 at cost %d", FloatingCost(c.st.Term)))
	}
	return out
}

// peerCanTakeLocked: the peer is a heard, eligible standby with its
// replication caught up and the same identity (D4, D5).
func (c *Controller) peerCanTakeLocked(now time.Time) bool {
	hb := c.peer.hb
	return c.peerAliveLocked(now) && !c.peerBadLocked(now) && hb.Role == RoleStandby && hb.Eligible && hb.CaughtUp && c.identityOKLocked()
}

// isolatedLocked: an active node not attached for longer than IsoDemote
// (its API refuses writes).
func (c *Controller) isolatedLocked(now time.Time) bool {
	return c.role == RoleActive && !c.activeDetachedSince.IsZero() && now.Sub(c.activeDetachedSince) > c.cfg.Timers.IsoDemote
}

// ------------------------------------------------------------- background

// backgroundLocked starts the reconcile and the replication jobs.
func (c *Controller) backgroundLocked(now time.Time) {
	if !c.lastReconcile.IsZero() && now.Sub(c.lastReconcile) < c.cfg.Timers.Reconcile {
		return
	}
	if c.bgRunningLocked("reconcile") || c.role == RolePromoting || c.role == RoleDemoting {
		return
	}
	// After a stall an active node re-asserts nothing before a routing
	// reading started since: the peer may have taken over meanwhile (D1
	// decides on that reading).
	if c.role == RoleActive && !c.gapAt.IsZero() && !c.rd.from.After(c.gapAt) {
		return
	}
	c.startReconcileLocked(now)
	alive, bad := c.peerAliveLocked(now), c.peerBadLocked(now)
	hb := c.peer.hb
	switch c.role {
	case RoleActive:
		if gen := hb.NeedReseed; gen != 0 && gen != c.st.PeerReseeded && alive && !bad && !holding(hb.Role) && !c.bgRunningLocked("reseed") {
			c.startReseedLocked(gen)
		}
	case RoleStandby, RoleFault:
		follows := c.role == RoleStandby || (c.unclean == "" && c.dataClean)
		if follows && alive && !bad && hb.Role == RoleActive && c.st.NeedReseed == 0 && !c.bgRunningLocked("follow") && !c.bgRunningLocked("archive") {
			c.startFollowLocked()
		}
	}
}

// ------------------------------------------------------------ transitions

func (c *Controller) setRoleLocked(r Role, reason string) {
	if c.role == r {
		return
	}
	c.transition = Transition{From: c.role, To: r, At: wall(c.clock.Now()), Reason: reason}
	c.log.Info("role", "from", string(c.role), "to", string(r), "reason", reason)
	c.role = r
	c.kickSend()
}

func (c *Controller) setDetailLocked(d string) {
	if d != c.detail && d != "" {
		c.log.Info(d)
	}
	c.detail = d
}

// comparePosition orders two replication positions: MariaDB first (per
// GTID domain; ahead when no domain is behind and one is ahead), then the
// MongoDB optime (term, time, increment). 0 = equal or not comparable.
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
	case a.MongoTerm != b.MongoTerm:
		return cmpInt(a.MongoTerm, b.MongoTerm)
	case !a.Mongo.Equal(b.Mongo):
		return a.Mongo.Compare(b.Mongo)
	case a.MongoInc != b.MongoInc:
		return cmpInt(int64(a.MongoInc), int64(b.MongoInc))
	}
	return 0
}

func cmpInt(a, b int64) int {
	switch {
	case a > b:
		return 1
	case a < b:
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
