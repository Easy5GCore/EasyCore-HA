package epdg

import (
	"context"
	"fmt"
	"strings"
)

// A mixed pair: one node in active-standby, the other in dual-active, for
// the time EasyManager switches the pair's mode (or rolls the switch back).
// Bucket 0 is the service address an active-standby node holds as a
// floating address of its control role. While the peer runs active-standby
// it has no bucket manager to agree with, only the control role's
// arbitration, so bucket 0 follows the control role ("rule M"):
//
//   - it is adopted only by the node whose control role is active (then
//     whatever its preferred node);
//   - a node whose control role is not active does not keep it once it
//     knows the peer runs active-standby;
//   - a planned release of the control role gives it up first (the peer's
//     promotion on a release waives the stubs it still sees);
//   - the identity both nodes compare covers it (Net.Routing: IdentityExtra),
//     so the two modes have one identity.
//
// A peer not heard yet counts as active-standby for adopting (the stricter
// rule) and as unknown for dropping (a controller restart in a dual-active
// pair keeps what it holds). A peer heard in dual-active turns the rule off.

// ControlView is what the bucket manager reads of the control role, once a
// tick: this node's role, and the peer's pair mode as its heartbeat said
// last (Status().Peer.Mode).
type ControlView struct {
	// Active: this node's control role is active (not promoting, not
	// demoting).
	Active bool `json:"active"`
	// PeerHeard: the peer's heartbeat was heard since the controller
	// started; PeerMode is its mode then ("" active-standby).
	PeerHeard bool   `json:"peer_heard"`
	PeerMode  string `json:"peer_mode"`
	// PeerReleased: the peer's heartbeat says it released the service and
	// holds nothing (an active-standby peer: bucket 0 included).
	PeerReleased bool `json:"peer_released"`
}

// WithControl makes bucket 0 follow the control role while the peer runs
// active-standby (f is read once a tick; without it the rule is off).
func WithControl(f func() ControlView) BucketOption { return func(m *Manager) { m.control = f } }

// Release reasons of the mixed pair.
const (
	reasonControl = "control"
	reasonRetire  = "retire"
	whyControl    = "the control role is here and the peer runs active-standby"
)

// readControl takes the tick's control view (the hook reads the copy).
func (m *Manager) readControl() {
	if m.control == nil {
		return
	}
	cv := m.control()
	m.ctlMu.Lock()
	m.ctl, m.ctlKnown = cv, true
	m.ctlMu.Unlock()
}

func (m *Manager) controlView() (ControlView, bool) {
	m.ctlMu.Lock()
	defer m.ctlMu.Unlock()
	return m.ctl, m.ctlKnown
}

// zeroFollows: rule M holds (the peer is not known to be dual-active).
func (m *Manager) zeroFollows() bool {
	cv, ok := m.controlView()
	return ok && !(cv.PeerHeard && cv.PeerMode == ModeDualActive)
}

// peerKnownAS: the peer was heard, in active-standby.
func (m *Manager) peerKnownAS() bool {
	cv, ok := m.controlView()
	return ok && cv.PeerHeard && cv.PeerMode != ModeDualActive
}

// zeroAdopt is rule M's part of mayAdopt for bucket 0, nobody announcing
// it: decided false leaves it to the usual rules.
func (m *Manager) zeroAdopt(v *view) (decided, ok bool, why string) {
	if !m.zeroFollows() {
		return false, false, ""
	}
	cv, _ := m.controlView()
	bt := &m.t.b[0]
	switch {
	case !cv.Active || m.giveUp.Load():
		return true, false, ""
	case cv.PeerReleased:
		// The peer released the control role (and with it, in
		// active-standby, the service address) before it said so: no
		// router announces it now, so no wait.
	case bt.noHolderSince.IsZero() || v.now.Sub(bt.noHolderSince) < bucketConfirm:
		return true, false, ""
	}
	return true, true, whyControl
}

// zeroStep is rule M's other half, each tick: bucket 0 goes when the
// control role is being given up, or when this node does not hold the
// control role and the peer runs active-standby (the peer's control role
// announces it).
func (m *Manager) zeroStep(ctx context.Context) {
	cv, _ := m.controlView()
	giving := m.giveUp.Load()
	if m.t.b[0].held && m.zeroFollows() && (giving || (m.peerKnownAS() && !cv.Active)) {
		why := "the control role is given up"
		if !giving {
			why = "the control role is the peer's, and the peer runs active-standby"
		}
		m.log.Warn("buckets: bucket 0 follows the control role: giving it up", "address", m.addrs[0], "why", why)
		m.dropZero(ctx)
	}
	if giving && !cv.Active {
		m.giveUp.Store(false) // the release is over: the rule above holds it off
	}
}

// dropZero gives bucket 0 up at once: no new tunnel, every tunnel released
// (calls too: the service address goes with the control role), then guard,
// address and stub, and the Released signal (a dual-active peer adopts it).
func (m *Manager) dropZero(ctx context.Context) {
	if !m.t.b[0].held {
		return
	}
	idx := []int{0}
	if m.t.serving.phase != phaseDown {
		_ = m.daemon.Accept(ctx, m.addrs[0], false)
		m.releaseTunnels(ctx, idx, true, "move")
	}
	m.release(ctx, idx, releaseOpts{reason: reasonControl, signal: true})
	m.sendState(m.now())
}

// ControlRelease is the Net's hook: the control role is being given up. A
// planned release (kill false) gives bucket 0 up before it returns, so it
// is gone before the peer is told the service is released. A kill only
// marks it, and only with the peer known to run active-standby (its
// takeover waits for every stub to go, and the next tick drops it: a kill
// must not wait for a tick); with the peer not heard since the controller
// started (likely down), a kill keeps bucket 0 and its tunnels: no node
// would take it over.
func (m *Manager) ControlRelease(ctx context.Context, kill bool) error {
	if !m.zeroFollows() || (kill && !m.peerKnownAS()) {
		return nil // a dual-active peer: bucket 0 follows the bucket rules
	}
	m.giveUp.Store(true)
	m.wake()
	if kill {
		return nil
	}
	select {
	case m.tickLock <- struct{}{}:
	case <-ctx.Done():
		return fmt.Errorf("bucket 0 not given up: %w", ctx.Err())
	}
	defer func() { <-m.tickLock }()
	if m.t.inited {
		m.dropZero(ctx)
	}
	return nil
}

// ---------------------------------------------------------------- retire

// retire ends dual-active on this node, before its controller restarts in
// active-standby: every bucket released (Released signalled), serving
// stopped, the bucket guard and routes removed. The manager then stays
// idle until the controller restarts. Refused on the control role's active
// node (bucket 0 and the AAA would go with nobody to take them: Make Active
// the peer first), and with calls unless force.
func (m *Manager) retire(ctx context.Context, v *view, force bool) Result {
	if cv, ok := m.controlView(); ok && cv.Active {
		return m.refusal("this node holds the control role: Make Active the peer first (retire runs on the control standby)")
	}
	held := m.heldIdx()
	if len(held) > 0 && m.t.serving.phase != phaseDown {
		das, err := m.daemonMap(ctx)
		if err != nil && !force {
			return m.refusal("the ePDG's address API: " + err.Error() + ": use -force")
		}
		if busy := m.withCalls(held, das); len(busy) > 0 && !force {
			return m.refusal("calls on " + strings.Join(m.addrStrings(busy), ", ") + ": wait, or use -force (they drop)")
		}
		for _, i := range held {
			_ = m.daemon.Accept(ctx, m.addrs[i], false)
		}
		m.releaseTunnels(ctx, held, true, "move")
	}
	if len(held) > 0 {
		m.release(ctx, held, releaseOpts{reason: reasonRetire, signal: true})
	}
	m.t.retired = true
	m.sendState(m.now())
	m.stopServing(ctx)
	m.t.serving = servingState{phase: phaseDown, since: v.now, why: "retired"}
	var errs []string
	if err := m.removeBucketGuard(ctx); err != nil {
		errs = append(errs, err.Error())
	}
	errs = append(errs, m.removeBucketRoutes(ctx)...)
	if err := m.saveState(); err != nil {
		m.log.Warn("buckets: writing the state", "err", err)
	}
	m.log.Warn("buckets: retired: no bucket, no serving until the controller restarts", "released", m.addrStrings(held))
	r := m.accepted(fmt.Sprintf("retired: %d buckets released, serving stopped, the bucket guard and routes removed; render active-standby and restart the controller", len(held)))
	r.Moved = m.addrStrings(held)
	if len(errs) > 0 {
		r.Reason += " (not all cleaned: " + strings.Join(errs, "; ") + ")"
	}
	return r
}

// removeBucketGuard deletes the bucket guard's table (and its file).
func (m *Manager) removeBucketGuard(ctx context.Context) error {
	if _, err := RemoveBucketGuard(ctx, m.run, m.b.GuardTable); err != nil {
		return err
	}
	m.t.guard = ""
	return removeIfExists(m.paths.GuardFile)
}

// RemoveBucketGuard deletes a dual-active node's bucket guard table (empty
// table: the default name), if it is there: an active-standby node must not
// keep it (it drops bucket 0, the service address, as not held).
func RemoveBucketGuard(ctx context.Context, run Runner, table string) (removed bool, err error) {
	if table == "" {
		table = DefaultBucketGuardTable
	}
	if _, err := run.Run(ctx, "nft", "list", "table", "inet", table); err != nil {
		return false, nil // no such table
	}
	if _, err := run.Run(ctx, "nft", "delete", "table", "inet", table); err != nil {
		return false, fmt.Errorf("delete the bucket guard table %s: %w", table, err)
	}
	return true, nil
}

// removeBucketRoutes deletes the bucket routes (no source) that are there.
func (m *Manager) removeBucketRoutes(ctx context.Context) []string {
	var errs []string
	for _, r := range m.b.Routes {
		out, err := m.run.Run(ctx, "ip", "-4", "route", "show", r.To)
		if err != nil || !routePresent(out, r) {
			continue
		}
		if _, err := m.run.Run(ctx, "ip", routeArgs("del", r, false)...); err != nil {
			errs = append(errs, "route "+r.To+": "+err.Error())
		}
	}
	return errs
}

// retiredTick is a retired manager's tick: it reads and publishes, answers
// the peer, refuses every command but reload, and changes nothing.
func (m *Manager) retiredTick(ctx context.Context, in taken) {
	now := m.now()
	m.notePeer(in, now)
	v := m.observe(ctx, now)
	for _, pc := range append(m.t.pending, in.cmds...) {
		pc.reply <- m.finish(m.refusal("retired: this node leaves dual-active (restart the controller)"))
	}
	m.t.pending = nil
	for _, r := range in.reqs {
		m.reply(r.ID, true, m.refusal("retired: the peer leaves dual-active"))
	}
	m.sendState(now)
	m.publish(v)
}
