package ha

import (
	"context"
	"log/slog"
	"net/netip"
	"slices"
	"time"
)

// The readers run in their own goroutines; the decision loop reads their
// snapshots with their age. A reading that fails or times out is
// "unknown": it never counts as detached or exclusive. Each records when it
// finished its last attempt, good or not: the supervisor starves the
// watchdogs only if a reader stops finishing attempts (it hangs), never
// because its readings fail.

// readTimeout bounds one reading.
const readTimeout = 5 * time.Second

type routingReading struct {
	ok        bool // at least one good reading
	at        time.Time
	from      time.Time // when the good reading started
	attemptAt time.Time
	err       error
	r         Routing
	asm       Assessment
	floating  map[netip.Addr]bool
}

type healthReading struct {
	ok        bool
	from      time.Time // when the reading started
	at        time.Time
	attemptAt time.Time
	err       error
	h         Health
	probeErr  error
	chrony    bool
	chronyOK  bool
	// invalidAt: the managed files changed at this time (InvalidateHealth);
	// no reading that started before it counts.
	invalidAt time.Time
}

type dataReading struct {
	ok       bool
	pos      Position
	caughtUp bool
	restart  map[string]uint8
}

func (c *Controller) routingLoop(ctx context.Context) {
	c.loopEvery(ctx, c.cfg.Timers.RoutingRead, c.readRouting)
}

func (c *Controller) healthLoop(ctx context.Context) {
	c.loopEveryKick(ctx, c.cfg.Timers.HealthRead, c.healthKick, c.readHealth)
}

func (c *Controller) dataLoop(ctx context.Context) {
	c.loopEvery(ctx, c.cfg.Timers.RoutingRead, c.readData)
}

func (c *Controller) loopEvery(ctx context.Context, d time.Duration, f func(context.Context)) {
	c.loopEveryKick(ctx, d, nil, f)
}

// loopEveryKick is loopEvery that also reads at once when kick is signalled.
func (c *Controller) loopEveryKick(ctx context.Context, d time.Duration, kick <-chan struct{}, f func(context.Context)) {
	t := time.NewTicker(d)
	defer t.Stop()
	for {
		f(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-kick:
		}
	}
}

// InvalidateHealth says the files the services run from changed on this node
// (the file sync wrote them). The health reading taken before that no longer
// describes the node (for example it lists no missing image although the new
// compose files now name one), so the node is not eligible until a reading
// that started after this call completes, and that reading is taken now. The
// next heartbeat carries the new state at once. Safe to call from any
// goroutine, before or while the controller runs.
func (c *Controller) InvalidateHealth() {
	c.mu.Lock()
	c.hd.invalidAt = c.clock.Now()
	c.mu.Unlock()
	select {
	case c.healthKick <- struct{}{}:
	default:
	}
	c.kickSend()
}

// readRouting takes one routing reading and assesses it.
func (c *Controller) readRouting(ctx context.Context) {
	from := c.clock.Now()
	rctx, cancel := context.WithTimeout(ctx, readTimeout)
	r, err := c.act.Network.Routing(rctx)
	cancel()
	now := c.clock.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.rd.attemptAt = now
	c.rd.err = err
	if err != nil {
		c.logOnceLocked("routing", slog.LevelWarn, "routing reading failed (unknown)", "err", err)
		return
	}
	c.logOnceLocked("routing", slog.LevelInfo, "")
	fl := make(map[netip.Addr]bool, len(r.Floating))
	for _, a := range r.Floating {
		fl[a] = true
	}
	c.rd.ok, c.rd.at, c.rd.from, c.rd.r, c.rd.floating = true, now, from, r, fl
	c.rd.asm = Assess(r.LSDB, c.cfg.Node.Transit, c.cfg.Node.Peer.Transit, c.cfg.Upstream, fl)
	ridA, ridB := c.cfg.Node.Transit, c.cfg.Node.Peer.Transit
	if c.isB {
		ridA, ridB = ridB, ridA
	}
	c.ident = IdentityHash(append(slices.Clone(r.Floating), r.IdentityExtra...), c.cfg.Upstream, ridA, ridB)
}

// readHealth takes one health reading: units and invariants, the write
// probe on the active node, the clock's sync state (an alert only).
func (c *Controller) readHealth(ctx context.Context) {
	from := c.clock.Now()
	c.mu.Lock()
	role := c.role
	c.mu.Unlock()
	hctx, cancel := context.WithTimeout(ctx, readTimeout)
	h, err := c.act.Network.Health(hctx, role, c.cfg.Timers.UnitFail)
	cancel()
	var probeErr error
	if role == RoleActive {
		pctx, cancel := context.WithTimeout(ctx, readTimeout)
		probeErr = c.act.Data.Probe(pctx)
		cancel()
	}
	cctx, cancel := context.WithTimeout(ctx, readTimeout)
	chrony, chronyErr := c.cfg.ChronySynced(cctx)
	cancel()
	now := c.clock.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.hd.attemptAt = now
	c.hd.err = err
	c.hd.chrony, c.hd.chronyOK = chrony, chronyErr == nil
	if err != nil {
		c.logOnceLocked("health", slog.LevelWarn, "health reading failed (unknown)", "err", err)
		return
	}
	c.logOnceLocked("health", slog.LevelInfo, "")
	c.hd.ok, c.hd.from, c.hd.at, c.hd.h = true, from, now, h
	c.hd.probeErr = probeErr
	if probeErr != nil {
		if c.probeBadSince.IsZero() {
			c.probeBadSince = now
		}
		c.logOnceLocked("probe", slog.LevelWarn, "database write probe failing", "err", probeErr)
	} else {
		c.probeBadSince = time.Time{}
		c.logOnceLocked("probe", slog.LevelInfo, "")
	}
}

// readData reads the replication position, whether this node caught up
// with the active peer's last position, and the GTP-C counters.
func (c *Controller) readData(ctx context.Context) {
	c.mu.Lock()
	peerPos := c.peer.hb.Position
	check := c.role != RoleActive && c.peer.heard
	c.mu.Unlock()
	dctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	pos, err := c.act.Data.Position(dctx)
	caught := false
	if check {
		caught, _ = c.act.Data.CaughtUp(dctx, peerPos)
	}
	restart := c.readRestartCounters()
	c.mu.Lock()
	defer c.mu.Unlock()
	if err == nil {
		c.data.ok, c.data.pos = true, pos
		c.logOnceLocked("position", slog.LevelInfo, "")
	} else {
		c.logOnceLocked("position", slog.LevelWarn, "reading the replication position", "err", err)
	}
	c.data.caughtUp = caught
	c.data.restart = restart
}

// routingKnownLocked: the last reading succeeded, is fresh, and started
// after the last action ended (a reading from before a kill still shows
// what the kill removed).
func (c *Controller) routingKnownLocked(now time.Time) bool {
	return c.rd.ok && c.rd.err == nil && now.Sub(c.rd.at) <= c.cfg.Timers.RoutingStale && c.rd.from.After(c.actionEndAt)
}

func (c *Controller) healthKnownLocked(now time.Time) bool {
	if !c.hd.invalidAt.IsZero() && !c.hd.from.After(c.hd.invalidAt) {
		return false
	}
	return c.hd.ok && c.hd.err == nil && now.Sub(c.hd.at) <= c.cfg.Timers.HealthStale
}

// healthSettledLocked: the health reading may fault this node. The first
// reading runs before the first reconcile has set the role's host state (a
// standby's egress guard is still off), so a reading that started before that
// reconcile ended says nothing about a fault: the node is starting. A reconcile
// that never completes does not hide a real fault: after the start-up grace
// the reading counts anyway.
func (c *Controller) healthSettledLocked(now time.Time) bool {
	if !c.reconciled.IsZero() && c.hd.from.After(c.reconciled) {
		return true
	}
	return now.Sub(c.start) >= c.grace()
}

// ------------------------------------------------------------- the peer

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

func (c *Controller) protoBadLocked(now time.Time) bool {
	return !c.peer.protoAt.IsZero() && now.Sub(c.peer.protoAt) < c.cfg.Timers.PeerLost
}

// peerBadLocked: the peer's datagrams arrive but cannot be agreed with
// (another key, another identity, another protocol version): alive, never
// lost, never a basis for a decision.
func (c *Controller) peerBadLocked(now time.Time) bool {
	return c.badMACLocked(now) || c.protoBadLocked(now) || (!c.peer.badAt.IsZero() && now.Sub(c.peer.badAt) < c.cfg.Timers.PeerLost)
}

// peerLostLocked: no valid heartbeat on either path for PeerLost (counted
// from the last heartbeat, the start or the last stall), and nothing from
// the peer's addresses that is alive but bad.
func (c *Controller) peerLostLocked(now time.Time) bool {
	if c.peerAliveLocked(now) || c.peerBadLocked(now) {
		return false
	}
	return now.Sub(c.peerLastLocked()) >= c.cfg.Timers.PeerLost
}

// peerLastLocked is when the peer was last heard (or the timer origin).
func (c *Controller) peerLastLocked() time.Time {
	last := c.peer.baseline
	for _, s := range c.peer.seen {
		if s.After(last) {
			last = s
		}
	}
	return last
}
