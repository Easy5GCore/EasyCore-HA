package epdg

import (
	"context"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/hanode"
)

// Command timeouts (the CLI waits a little longer).
const (
	moveTimeout     = 60 * time.Second
	drainTimeout    = 10 * time.Minute
	handbackTimeout = 10 * time.Minute
	restartTimeout  = 20 * time.Minute
	// moveWindow10 is the window of max_moves_per_10m.
	moveWindow10 = 10 * time.Minute
)

func (m *Manager) newReqID() string {
	m.t.reqN++
	b := m.boot
	if len(b) > 8 {
		b = b[:8]
	}
	return fmt.Sprintf("%s-%s-%d", m.selfID(), b, m.t.reqN)
}

func (m *Manager) refusal(why string) Result {
	return Result{Reason: why, Moved: []string{}, SkippedCalls: []string{}}
}

func (m *Manager) accepted(why string) Result {
	return Result{Accepted: true, Reason: why, Moved: []string{}, SkippedCalls: []string{}}
}

// finish never leaves a list nil (the CLI's JSON has [] there).
func (m *Manager) finish(r Result) Result {
	if r.Moved == nil {
		r.Moved = []string{}
	}
	if r.SkippedCalls == nil {
		r.SkippedCalls = []string{}
	}
	return r
}

// ---------------------------------------------------------------- preferred nodes and the move limit

// prefOf is bucket i's preferred node as both nodes see it: this node's
// setting, unless the peer's fresh state says otherwise (a reload done on
// one node only), then none ("": neither node adopts it as its preferred
// one, and neither hands it back, until both agree).
func (m *Manager) prefOf(i int, now time.Time) hanode.ID {
	if ps := m.freshPeer(now); ps != nil && len(ps.Pref) == len(m.addrs) && hanode.ID(ps.Pref[i:i+1]) != m.pref[i] {
		return ""
	}
	return m.pref[i]
}

// prefDisagree lists the buckets whose preferred node the peer sees
// differently.
func (m *Manager) prefDisagree(now time.Time) []int {
	var out []int
	for i := range m.addrs {
		if m.prefOf(i, now) == "" {
			out = append(out, i)
		}
	}
	return out
}

// noteMoves counts k moves this node made: hand-backs and operator moves,
// not forced ones, drains, drained restarts or the hand-backs that end them.
func (m *Manager) noteMoves(now time.Time, k int) {
	for range k {
		m.t.movesMade = append(m.t.movesMade, now)
	}
}

// recentMoves is how many moves this node made in the last 10 minutes.
func (m *Manager) recentMoves(now time.Time) int {
	m.t.movesMade = slices.DeleteFunc(m.t.movesMade, func(t time.Time) bool { return now.Sub(t) >= moveWindow10 })
	return len(m.t.movesMade)
}

// moveBudget: another move fits in max_moves_per_10m across the pair (this
// node's moves and the peer's, as its state says); at is when one fits
// again otherwise.
func (m *Manager) moveBudget(now time.Time) (bool, time.Time) {
	n := m.recentMoves(now)
	if ps := m.freshPeer(now); ps != nil {
		n += ps.Moves
	}
	if n < m.b.MaxMoves {
		return true, now
	}
	at := now.Add(time.Minute)
	if len(m.t.movesMade) > 0 {
		at = m.t.movesMade[0].Add(moveWindow10)
	}
	return false, at
}

// ---------------------------------------------------------------- commands

// answerCommands starts the operator's commands (one job at a time; a
// reload is never held back).
func (m *Manager) answerCommands(ctx context.Context, v *view, in taken) {
	cmds := append(m.t.pending, in.cmds...)
	m.t.pending = nil
	for _, pc := range cmds {
		if pc.c.Kind == "reload" {
			m.auditCmd(pc.c, "")
			pc.reply <- m.finish(m.reload(v.now))
			continue
		}
		if r := m.t.cur; r != nil {
			if r.short {
				m.t.pending = append(m.t.pending, pc)
				continue
			}
			pc.reply <- m.refusal("busy: " + r.kind + " in progress")
			continue
		}
		reply := func(res Result) { pc.reply <- m.finish(res) }
		m.auditCmd(pc.c, "")
		if pc.c.Kind == "retire" {
			reply(m.retire(ctx, v, pc.c.Force))
			continue
		}
		m.startCommand(v, pc.c, reply)
	}
}

func (m *Manager) auditCmd(c Command, via string) {
	if m.audit == nil {
		return
	}
	f := map[string]any{"command": "bucket-" + c.Kind, "force": c.Force, "by": c.By}
	if c.Addr != "" {
		f["addr"] = c.Addr
	}
	if c.To != "" {
		f["to"] = c.To
	}
	if c.Node != "" {
		f["target"] = c.Node
	}
	if via != "" {
		f["via"] = via
	}
	m.audit(f)
}

// startCommand runs one command where it belongs: a move on the bucket's
// holder, a drain, undrain or restart on its node, a hand-back on both.
func (m *Manager) startCommand(v *view, c Command, reply func(Result)) {
	self, peer := string(m.selfID()), string(m.peerID())
	fwd := func(kind string, timeout time.Duration, r PeerRequest) {
		r.ID, r.Kind, r.By = m.newReqID(), kind, c.By
		m.startJob("forwarded "+kind, false, timeout, &forwardJob{req: r}, reply)
	}
	switch c.Kind {
	case "move":
		m.commandMove(v, c, reply, fwd)
	case "drain", "undrain":
		switch c.Node {
		case self:
			m.startLocal(v, c.Kind, c.Force, reply)
		case peer:
			fwd(c.Kind, drainTimeout, PeerRequest{Force: c.Force})
		default:
			reply(m.refusal(fmt.Sprintf("-node %q: want a or b", c.Node)))
		}
	case "handback", "rebalance":
		// Phase C's rebalance is a hand-back for now (its moves are named
		// rebalance in the feed).
		reason := reasonHandback
		if c.Kind == "rebalance" {
			reason = reasonRebalance
		}
		m.clearPlaced()
		local := &handbackLocal{&multiJob{m: m, kind: "handback", reason: reason, tried: map[int]bool{}}}
		r := PeerRequest{ID: m.newReqID(), Kind: c.Kind, By: c.By}
		m.startJob(c.Kind, false, handbackTimeout, &seqJob{jobs: []jobber{local, &forwardJob{req: r}}}, reply)
	case "restart":
		switch c.Node {
		case self:
			m.startLocal(v, "restart", c.Force, reply)
		case peer:
			fwd("restart", restartTimeout, PeerRequest{Force: c.Force})
		case "both":
			r := PeerRequest{ID: m.newReqID(), Kind: "restart", Force: c.Force, By: c.By}
			m.startJob("restart both", false, 2*restartTimeout, &seqJob{stopOnRefusal: true,
				jobs: []jobber{&restartJob{force: c.Force}, &forwardJob{req: r}}}, reply)
		default:
			reply(m.refusal(fmt.Sprintf("-node %q: want a, b or both", c.Node)))
		}
	default:
		reply(m.refusal(fmt.Sprintf("unknown command %q", c.Kind)))
	}
}

func (m *Manager) commandMove(v *view, c Command, reply func(Result), fwd func(string, time.Duration, PeerRequest)) {
	self, peer := string(m.selfID()), string(m.peerID())
	a, err := netip.ParseAddr(strings.TrimSuffix(c.Addr, "/32"))
	i, ok := m.index[a]
	switch {
	case err != nil || !ok:
		reply(m.refusal(fmt.Sprintf("%q is not a bucket address", c.Addr)))
		return
	case c.To != self && c.To != peer:
		reply(m.refusal(fmt.Sprintf("-to %q: want a or b", c.To)))
		return
	case !v.known:
		reply(m.refusal("the OSPF database cannot be read"))
		return
	case v.b[i].conflict:
		reply(m.refusal("two routers announce " + a.String() + ": wait until the conflict is resolved"))
		return
	}
	switch h := v.b[i].holder; h {
	case "":
		reply(m.refusal("no node holds " + a.String() + ": the rules adopt it (its preferred node first)"))
	case "foreign":
		reply(m.refusal("another router announces " + a.String()))
	case c.To:
		reply(m.accepted(a.String() + " is already on " + c.To))
	case self:
		m.startMove(i, c.Force, reply)
	default:
		fwd("move", moveTimeout, PeerRequest{Addr: a.String(), To: c.To, Force: c.Force})
	}
}

// handbackLocal is a hand-back that is not refused when the peer does not
// take buckets: there is then simply nothing to hand back.
type handbackLocal struct{ *multiJob }

func (h *handbackLocal) step(ctx context.Context, m *Manager, v *view) bool {
	if !h.started && !m.peerTaking(v.now) {
		h.started = true
		h.notes = append(h.notes, "the peer does not take buckets now: nothing handed back to it")
		return true
	}
	return h.multiJob.step(ctx, m, v)
}

func (m *Manager) clearPlaced() {
	for i := range m.t.b {
		m.t.b[i].placed = false
	}
}

// startMove moves bucket i to the peer: refused while the flap guard pins
// it or the move limit is reached (a forced move is never refused, and
// lifts the pin).
func (m *Manager) startMove(i int, force bool, reply func(Result)) {
	now := m.now()
	if !force {
		if m.pinned(i, now) {
			reply(m.refusal(fmt.Sprintf("%s is pinned by the flap guard until %s: use -force", m.addrs[i], m.t.b[i].pinnedUntil.UTC().Format(time.RFC3339))))
			return
		}
		if ok, at := m.moveBudget(now); !ok {
			reply(m.refusal(fmt.Sprintf("the move limit (%d per 10 min across the pair) is reached until %s: use -force", m.b.MaxMoves, at.UTC().Format(time.RFC3339))))
			return
		}
	}
	reason := reasonOperator
	if force {
		reason = reasonForce
		m.t.b[i].pinnedUntil, m.t.b[i].moves = time.Time{}, nil
	}
	m.startJob("move", false, moveTimeout, &moveJob{idx: []int{i}, force: force, reason: reason}, reply)
}

// startLocal runs drain, undrain or restart on this node.
func (m *Manager) startLocal(v *view, kind string, force bool, reply func(Result)) {
	switch kind {
	case "drain":
		m.t.drained = true
		if err := m.saveState(); err != nil {
			m.log.Warn("buckets: writing the state", "err", err)
		}
		m.log.Info("buckets: drained: every bucket goes to the peer", "force", force)
		m.startJob("drain", false, drainTimeout, &multiJob{m: m, kind: "drain", force: force, reason: reasonDrain, tried: map[int]bool{}}, reply)
	case "undrain":
		m.t.drained = false
		if err := m.saveState(); err != nil {
			m.log.Warn("buckets: writing the state", "err", err)
		}
		m.log.Info("buckets: undrained: the peer hands the preferred buckets back")
		m.wantBack(m.now())
		reply(m.accepted("the peer hands the preferred buckets back once this node takes buckets"))
	case "restart":
		m.startJob("restart", false, restartTimeout, &restartJob{force: force}, reply)
	}
}

// ---------------------------------------------------------------- reload

// reload re-reads the configuration and applies, live, what may change
// without a controller restart: the preferred nodes, the weights,
// auto_handback, hold_down, max_moves_per_10m and call_free. Anything else
// of the buckets (the addresses, the links, the serving unit...) or the
// mode is refused: that is the mode switch's (a restart). A preferred
// change hands the buckets over call-free, within the move limit.
func (m *Manager) reload(now time.Time) Result {
	if m.load == nil {
		return m.refusal("no configuration file to reload")
	}
	c, err := m.load()
	if err != nil {
		return m.refusal("the configuration: " + err.Error())
	}
	if !c.DualActive() || c.Buckets == nil {
		return m.refusal(fmt.Sprintf("the mode is %q in the file: a mode change is the mode switch's (a controller restart), not a reload", c.Mode))
	}
	nb := *c.Buckets
	if diff := structuralDiff(m.b, nb); len(diff) > 0 {
		return m.refusal("changed: " + strings.Join(diff, ", ") + ": these need a controller restart (the mode switch path), not a reload")
	}
	oldW, oldP := m.b.Weight(), m.b.PrefString()
	for i := range m.b.Addresses {
		m.b.Addresses[i].Preferred = nb.Addresses[i].Preferred
		m.pref[i] = hanode.ID(nb.Addresses[i].Preferred)
	}
	if nb.Weights != nil {
		w := *nb.Weights
		m.b.Weights = &w
	} else {
		m.b.Weights = nil
	}
	m.b.AutoHandback = nb.AutoHandback
	m.b.HoldDown, m.b.MaxMoves, m.b.CallFree = nb.HoldDown, nb.MaxMoves, nb.CallFree
	newW, newP := m.b.Weight(), m.b.PrefString()
	var notes []string
	if newW != oldW || newP != oldP {
		m.emit(Event{Type: EventWeights, OldWeights: &oldW, NewWeights: &newW, OldPreferred: oldP, NewPreferred: newP})
	}
	if newP != oldP {
		m.t.handbackUntil, m.t.nextHandback = now.Add(30*time.Minute), time.Time{}
		m.clearPlaced()
		notes = append(notes, fmt.Sprintf("preferred %s -> %s: call-free hand-backs follow (at most %d moves per 10 min)", oldP, newP, m.b.MaxMoves))
	}
	if other := controlDiff(m.cfg, c); len(other) > 0 {
		notes = append(notes, "not applied (a controller restart applies them): "+strings.Join(other, ", "))
	}
	m.log.Info("buckets: reloaded", "weights", newW, "preferred", newP, "auto_handback", m.b.AutoHandbackOn(), "hold_down", m.b.HoldDown, "max_moves", m.b.MaxMoves)
	if len(notes) == 0 {
		notes = append(notes, "reloaded")
	}
	return m.accepted(strings.Join(notes, "; "))
}

// structuralDiff names what differs between two bucket configurations
// beyond what a reload may change.
func structuralDiff(a, b Buckets) []string {
	strip := func(x Buckets) Buckets {
		x.Weights, x.AutoHandback, x.HoldDown, x.MaxMoves, x.CallFree = nil, nil, 0, 0, CallFree{}
		x.Addresses = slices.Clone(x.Addresses)
		for i := range x.Addresses {
			x.Addresses[i].Preferred = ""
		}
		return x
	}
	a, b = strip(a), strip(b)
	var out []string
	add := func(name string, x, y any) {
		if !reflect.DeepEqual(x, y) {
			out = append(out, name)
		}
	}
	add("addresses", a.Addresses, b.Addresses)
	add("link_prefix", a.LinkPrefix, b.LinkPrefix)
	add("network_file_prefix", a.NetworkFilePrefix, b.NetworkFilePrefix)
	add("serving", a.Serving, b.Serving)
	add("routes", a.Routes, b.Routes)
	add("guard_table", a.GuardTable, b.GuardTable)
	add("peer_port", a.PeerPort, b.PeerPort)
	add("move_window", a.MoveWindow, b.MoveWindow)
	add("dead_interval", a.DeadInterval, b.DeadInterval)
	add("drain_wait", a.DrainWait, b.DrainWait)
	return out
}

// controlDiff names the control role's settings that differ (a reload does
// not apply them).
func controlDiff(a, b Config) []string {
	a.Buckets, b.Buckets, a.Mode, b.Mode = nil, nil, "", ""
	if reflect.DeepEqual(a, b) {
		return nil
	}
	var out []string
	ta, va, vb := reflect.TypeOf(a), reflect.ValueOf(a), reflect.ValueOf(b)
	for i := range ta.NumField() {
		if !reflect.DeepEqual(va.Field(i).Interface(), vb.Field(i).Interface()) {
			name := ta.Field(i).Tag.Get("yaml")
			if name == "" || name == "-" {
				name = ta.Field(i).Name
			}
			out = append(out, strings.Split(name, ",")[0])
		}
	}
	return out
}

// ---------------------------------------------------------------- the peer's requests

// answerRequests answers the peer's requests: from the cache when repeated,
// else by running them here (one job at a time).
func (m *Manager) answerRequests(v *view, in taken) {
	now := v.now
	for id, s := range m.t.served {
		if now.Sub(s.at) > 30*time.Minute {
			delete(m.t.served, id)
		}
	}
	for _, r := range in.reqs {
		if s := m.t.served[r.ID]; s != nil {
			m.reply(r.ID, s.done, s.res)
			continue
		}
		if cur := m.t.cur; cur != nil {
			if !cur.short {
				m.t.served[r.ID] = &servedReq{at: now, done: true, res: m.refusal("busy on " + string(m.selfID()) + ": " + cur.kind + " in progress")}
				m.reply(r.ID, true, m.t.served[r.ID].res)
			} else {
				m.reply(r.ID, false, Result{}) // asked again next second
			}
			continue
		}
		s := &servedReq{at: now}
		m.t.served[r.ID] = s
		m.auditCmd(Command{Kind: r.Kind, Addr: r.Addr, To: r.To, Force: r.Force, By: r.By}, "peer "+string(m.peerID()))
		id := r.ID
		m.runRequest(v, r, func(res Result) {
			s.done, s.res = true, m.finish(res)
			m.reply(id, true, s.res)
		})
		if !s.done {
			m.reply(r.ID, false, Result{})
		}
	}
}

func (m *Manager) reply(id string, done bool, r Result) {
	m.send(PeerMsg{Reply: &PeerReply{ID: id, Done: done, Result: r}})
}

// runRequest runs a peer's request here (never forwarded again).
func (m *Manager) runRequest(v *view, r PeerRequest, reply func(Result)) {
	switch r.Kind {
	case "move":
		a, err := netip.ParseAddr(r.Addr)
		i, ok := m.index[a]
		switch {
		case err != nil || !ok:
			reply(m.refusal(fmt.Sprintf("%q is not a bucket address", r.Addr)))
		case !m.t.b[i].held:
			reply(m.refusal(a.String() + " is not held by " + string(m.selfID())))
		case r.To != string(m.peerID()):
			reply(m.accepted(a.String() + " is already on " + r.To))
		default:
			m.startMove(i, r.Force, reply)
		}
	case "drain", "undrain", "restart":
		m.startLocal(v, r.Kind, r.Force, reply)
	case "handback", "rebalance":
		reason := reasonHandback
		if r.Kind == "rebalance" {
			reason = reasonRebalance
		}
		m.clearPlaced()
		m.startJob(r.Kind, false, handbackTimeout, &handbackLocal{&multiJob{m: m, kind: "handback", reason: reason, tried: map[int]bool{}}}, reply)
	default:
		reply(m.refusal(fmt.Sprintf("unknown request %q", r.Kind)))
	}
}

// ---------------------------------------------------------------- background work

// background starts the manager's own work when no job runs: a pending
// drained restart, the rest of a drain, the next automatic hand-back.
func (m *Manager) background(ctx context.Context, v *view) {
	if m.t.cur != nil || len(m.t.pending) > 0 {
		return
	}
	now := v.now
	if m.t.restartGen > m.t.restartDone && !now.Before(m.t.restartRetry) && m.t.serving.phase == phaseReady && !m.peerRestartsFirst(now) {
		gen := m.t.restartGen
		m.log.Info("buckets: a drained restart for changed files", "why", m.t.restartWhy)
		m.startJob("restart (files changed)", false, restartTimeout, &restartJob{}, func(r Result) {
			if r.Accepted {
				m.t.restartDone = gen
			} else {
				m.t.restartRetry = m.now().Add(time.Minute)
			}
		})
		m.jobStep(ctx, v)
		return
	}
	if m.t.drained && len(m.heldIdx()) > 0 && !now.Before(m.t.nextDrain) && m.peerTaking(now) {
		m.t.nextDrain = now.Add(callRetry)
		m.startJob("drain", true, drainTimeout, &multiJob{m: m, kind: "drain", reason: reasonDrain, tried: map[int]bool{}})
		m.jobStep(ctx, v)
		return
	}
	if now.Before(m.t.nextHandback) || !m.taking(v) {
		return
	}
	free := now.Before(m.t.peerWantsUntil)
	if ok, _ := m.moveBudget(now); !ok && !free {
		return
	}
	if _, cl, ok := m.handbackCandidate(v); ok {
		m.startJob("hand-back", true, moveConfirm+10*time.Second, &moveJob{idx: cl, reason: reasonHandback, free: free}, func(Result) {
			m.t.nextHandback = m.now().Add(handBackGap)
		})
		m.jobStep(ctx, v)
	}
}

// peerRestartsFirst: the peer restarts now, or both nodes wait to restart
// for the same change and the peer is node a: one at a time, a first.
func (m *Manager) peerRestartsFirst(now time.Time) bool {
	ps := m.freshPeer(now)
	if ps == nil {
		return false
	}
	return ps.Restarting || (ps.RestartPending && m.peerID() < m.selfID())
}
