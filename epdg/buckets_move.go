package epdg

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// Move reasons (the Released signal carries them to the adopter; the
// event feed names a forced operator move "operator", with force).
const (
	reasonHandback  = "handback"
	reasonOperator  = "operator"
	reasonForce     = "operator-force"
	reasonDrain     = "drain"
	reasonRestart   = "restart"
	reasonRebalance = "rebalance"
)

// ---------------------------------------------------------------- the move

// moveOutcome is what one move did.
type moveOutcome struct {
	moved, kept []int
	why         string
	// released and skipped count SAs (the ePDG's answers).
	released, skipped int
	started           time.Time
}

// execMove moves the buckets idx (with every bucket a phone links to them)
// from this node, their holder, to the peer. It runs in one tick, within
// the move window:
//
//  1. the ePDG's per-address view: no call (a QCI 1/2 bearer) and no
//     RTP-rate media on any of them, unless force;
//  2. IKE_SA_INIT on them is dropped (the phones released next retry at
//     once and must not be answered here any more);
//  3. the call check again, just before the release;
//  4. every tunnel released with the reactivation cause (calls skipped
//     unless force): the address stays here, refusing new tunnels, until
//     the ePDG has answered;
//  5. guard on, address off, stub withdrawn, Released signalled: the peer
//     adopts as soon as its database shows no holder.
//
// A call that shows up at 3 or 4 aborts the move: the buckets stay and
// accept again (released phones reconnect here).
func (m *Manager) execMove(ctx context.Context, v *view, idx []int, force bool, reason string, count bool) moveOutcome {
	now := v.now
	o := moveOutcome{started: now}
	refuse := func(why string) moveOutcome { o.why = why; return o }
	switch {
	case !v.known:
		return refuse("the OSPF database cannot be read")
	case !v.peerRouted:
		return refuse("the peer is not routed")
	case !m.peerTaking(now):
		return refuse("the peer does not take buckets now (not serving, drained, restarting or not heard)")
	}
	for _, i := range idx {
		if !m.t.b[i].held {
			return refuse(m.addrs[i].String() + " is not held by this node")
		}
	}
	das, err := m.daemonMap(ctx)
	if err != nil {
		return refuse("the ePDG's address API: " + err.Error())
	}
	cl := m.closure(idx, das)
	if busy := m.withCalls(cl, das); len(busy) > 0 && !force {
		o.kept = busy
		return refuse("calls on " + strings.Join(m.addrStrings(busy), ", "))
	}
	var refused []int
	for _, i := range cl {
		if err := m.daemon.Accept(ctx, m.addrs[i], false); err != nil {
			m.accept(ctx, refused, true)
			return refuse("the ePDG refused to stop accepting on " + m.addrs[i].String() + ": " + err.Error())
		}
		refused = append(refused, i)
	}
	if !force {
		das2, err := m.daemonMap(ctx)
		if err != nil {
			m.accept(ctx, cl, true)
			return refuse("the ePDG's address API: " + err.Error())
		}
		if busy := m.withCalls(cl, das2); len(busy) > 0 {
			m.accept(ctx, cl, true)
			o.kept = busy
			return refuse("a call started on " + strings.Join(m.addrStrings(busy), ", "))
		}
	}
	kept, released, skipped := m.releaseTunnels(ctx, cl, force, daemonReason(reason))
	o.released, o.skipped = released, skipped
	if len(kept) > 0 && !force {
		m.accept(ctx, cl, true)
		o.kept = kept
		return refuse("the ePDG kept a call (or did not answer) on " + strings.Join(m.addrStrings(kept), ", "))
	}
	m.release(ctx, cl, releaseOpts{reason: reason, signal: true})
	m.sendState(m.now())
	if count && !force {
		m.noteMoves(now, len(cl))
	}
	o.moved = cl
	m.log.Info("buckets: moved to the peer", "addresses", m.addrStrings(cl), "why", reason, "force", force, "released", released)
	return o
}

func (m *Manager) daemonMap(ctx context.Context) (map[int]DaemonAddress, error) {
	das, err := m.daemon.Addresses(ctx, m.b.CallFree)
	if err != nil {
		return nil, err
	}
	out := map[int]DaemonAddress{}
	for _, d := range das {
		if a, err := netip.ParseAddr(d.Address); err == nil {
			if i, ok := m.index[a]; ok {
				out[i] = d
			}
		}
	}
	return out, nil
}

// releaseTunnels has the ePDG release every tunnel on the buckets, all at
// once, within the move window; it returns the buckets where calls were
// left alone (or the ePDG did not answer), and the SAs released and kept.
func (m *Manager) releaseTunnels(ctx context.Context, idx []int, force bool, why string) (kept []int, released, skipped int) {
	skip := !force
	deadline := max(m.b.MoveWindow-500*time.Millisecond, time.Second)
	req := ReleaseRequest{Cause: "reactivation", SkipCalls: &skip, QuietSec: quietSec(m.b.CallFree), RTPBps: m.b.CallFree.RTPBps,
		Parallel: 32, DeadlineMs: int(deadline / time.Millisecond), Reason: why}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, i := range idx {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := m.daemon.Release(ctx, m.addrs[i], req)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				// No answer: what was released is not known. Without force the
				// move stops (the bucket stays, its phones reconnect here);
				// forced, it goes on (the rest ends with the address).
				m.log.Warn("buckets: releasing the tunnels of a bucket", "address", m.addrs[i], "err", err)
				if !force {
					kept = append(kept, i)
				}
				return
			}
			if len(res.Failed) > 0 {
				// At the deadline the ePDG reports what still runs; it goes on
				// in the background (S2b and SWm on the node address).
				m.log.Warn("buckets: tunnels not released in time (they finish in the background)", "address", m.addrs[i], "failed", len(res.Failed))
			}
			released += res.Released
			skipped += len(res.SkippedCalls)
			if len(res.SkippedCalls) > 0 {
				kept = append(kept, i)
			}
		}()
	}
	wg.Wait()
	slices.Sort(kept)
	return kept, released, skipped
}

// ---------------------------------------------------------------- jobs

// jobber is one long operation, advanced by the ticks.
type jobber interface {
	// step advances it; true when it is done.
	step(ctx context.Context, m *Manager, v *view) bool
	result(m *Manager) Result
	// moving are the buckets it is moving now.
	moving() []int
	// end is called once when it leaves (done or past its deadline).
	end(m *Manager)
}

type jobRun struct {
	kind string
	// short: a command waits for it (an automatic hand-back), instead of
	// being refused as busy.
	short    bool
	deadline time.Time
	j        jobber
	done     []func(Result)
}

func (m *Manager) startJob(kind string, short bool, timeout time.Duration, j jobber, done ...func(Result)) {
	m.t.cur = &jobRun{kind: kind, short: short, deadline: m.now().Add(timeout), j: j, done: done}
}

// jobStep advances the current job and answers when it ends.
func (m *Manager) jobStep(ctx context.Context, v *view) {
	r := m.t.cur
	if r == nil {
		return
	}
	done := r.j.step(ctx, m, v)
	if !done && v.now.Before(r.deadline) {
		return
	}
	res := r.j.result(m)
	if !done {
		res.Accepted = false
		res.Reason = joinReason(res.Reason, r.kind+" did not finish in time")
	}
	r.j.end(m)
	m.t.cur = nil
	for _, f := range r.done {
		f(res)
	}
}

func joinReason(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	}
	return a + "; " + b
}

func (m *Manager) movingIdx() []int {
	if m.t.cur == nil {
		return nil
	}
	return m.t.cur.j.moving()
}

func (m *Manager) restarting() bool { return m.t.restarting }

// moveJob moves one bucket (with its closure) and waits until the peer
// announces it.
type moveJob struct {
	idx    []int
	force  bool
	reason string
	// free: not counted against max_moves_per_10m (a drain, a drained
	// restart and the hand-backs that end them).
	free  bool
	phase int // 0 to move, 1 waiting for the peer, 2 done
	o     moveOutcome
}

func (j *moveJob) step(ctx context.Context, m *Manager, v *view) bool {
	switch j.phase {
	case 0:
		j.o = m.execMove(ctx, v, j.idx, j.force, j.reason, !j.free)
		if len(j.o.moved) == 0 {
			j.phase = 2
			return true
		}
		j.phase = 1
		return false
	case 1:
		all := v.known
		for _, i := range j.o.moved {
			all = all && v.b[i].a.PeerHolds
		}
		late := v.now.Sub(j.o.started) > moveConfirm
		if !all && !late {
			return false
		}
		if !all {
			j.o.why = joinReason(j.o.why, "the peer has not announced "+strings.Join(m.addrStrings(j.o.moved), ", ")+" yet")
		}
		m.moveEvents(j.o, j.reason, v.now)
		j.phase = 2
		return true
	}
	return true
}

// daemonReason is the history cause the ePDG records for a move's
// tunnels: restart for a drained restart, move for every other move.
func daemonReason(reason string) string {
	if reason == reasonRestart {
		return "restart"
	}
	return "move"
}

// moveEvents records a move in the feed, one event per bucket.
func (m *Manager) moveEvents(o moveOutcome, reason string, now time.Time) {
	r, force := moveEventReason(reason)
	d := now.Sub(o.started).Milliseconds()
	for k, i := range o.moved {
		e := Event{Type: EventMove, Address: m.addrs[i].String(), From: string(m.selfID()), To: string(m.peerID()), Reason: r, Force: force,
			Released: intPtr(0), SkippedCalls: intPtr(0), DurationMs: &d}
		if k == 0 { // the ePDG's counts are the move's, not per bucket
			e.Released, e.SkippedCalls = intPtr(o.released), intPtr(o.skipped)
		}
		m.emit(e)
	}
}

func (j *moveJob) result(m *Manager) Result {
	return Result{Accepted: len(j.o.moved) > 0, Reason: j.o.why, Moved: m.addrStrings(j.o.moved), SkippedCalls: m.addrStrings(j.o.kept)}
}

func (j *moveJob) moving() []int {
	if j.phase == 1 {
		return j.o.moved
	}
	return nil
}

func (j *moveJob) end(*Manager) {}

// multiJob moves bucket after bucket: a drain (every held bucket) or a
// hand-back (every held bucket the peer prefers, within the move limit).
type multiJob struct {
	m       *Manager
	kind    string // drain or handback
	force   bool
	reason  string
	tried   map[int]bool
	cur     *moveJob
	moved   []int
	kept    []int
	notes   []string
	refused string
	started bool
}

func (j *multiJob) step(ctx context.Context, m *Manager, v *view) bool {
	if !j.started {
		j.started = true
		if !m.peerTaking(v.now) {
			j.refused = "the peer does not take buckets now (not serving, drained, restarting or not heard)"
			return true
		}
	}
	if j.refused != "" {
		return true
	}
	if j.cur != nil {
		if !j.cur.step(ctx, m, v) {
			return false
		}
		j.collect()
	}
	next := j.next(m, v)
	if next < 0 {
		return true
	}
	j.cur = &moveJob{idx: []int{next}, force: j.force, reason: j.reason, free: j.kind == "drain"}
	for _, i := range m.closure([]int{next}, v.daemon) {
		j.tried[i] = true
	}
	j.tried[next] = true
	if j.cur.step(ctx, m, v) {
		j.collect()
	}
	return false
}

func (j *multiJob) collect() {
	o := j.cur.o
	j.moved = append(j.moved, o.moved...)
	j.kept = append(j.kept, o.kept...)
	if o.why != "" && len(o.kept) == 0 {
		j.notes = append(j.notes, o.why)
	}
	j.cur = nil
}

// next is the next bucket to move (-1: none).
func (j *multiJob) next(m *Manager, v *view) int {
	for _, i := range m.heldIdx() {
		if j.tried[i] {
			continue
		}
		if j.kind == "handback" {
			if m.prefOf(i, v.now) != m.peerID() || m.pinned(i, v.now) {
				continue
			}
			mixed := false
			for _, c := range m.closure([]int{i}, v.daemon) {
				mixed = mixed || m.prefOf(c, v.now) != m.peerID()
			}
			if mixed {
				j.tried[i] = true
				j.notes = append(j.notes, m.addrs[i].String()+" shares a phone with a bucket this node prefers: it stays")
				continue
			}
			if ok, at := m.moveBudget(v.now); !ok {
				j.notes = append(j.notes, fmt.Sprintf("the move limit (%d per 10 min across the pair) is reached: the rest follows from %s", m.b.MaxMoves, at.UTC().Format(time.RFC3339)))
				return -1
			}
		}
		return i
	}
	return -1
}

func (j *multiJob) result(m *Manager) Result {
	r := Result{Accepted: j.refused == "", Reason: j.refused, Moved: m.addrStrings(j.moved), SkippedCalls: m.addrStrings(j.kept)}
	if j.refused == "" {
		notes := slices.Clone(j.notes)
		if len(j.kept) > 0 {
			notes = append(notes, fmt.Sprintf("%d bucket(s) keep their calls", len(j.kept)))
		}
		r.Reason = strings.Join(notes, "; ")
	}
	return r
}

func (j *multiJob) moving() []int {
	if j.cur != nil {
		return j.cur.moving()
	}
	return nil
}

func (j *multiJob) end(*Manager) {}

// restartJob is the drained restart of the serving unit: every bucket to
// the peer (call-free, waiting up to drain_wait), the unit restarted, ready
// again, then the peer asked to hand the preferred buckets back.
type restartJob struct {
	force   bool
	phase   string // drain, restart, wait, settle, done
	drain   *multiJob
	since   time.Time
	retryAt time.Time
	moved   []int
	kept    []int
	why     string
	ok      bool
}

func (j *restartJob) step(ctx context.Context, m *Manager, v *view) bool {
	now := v.now
	if j.phase == "" {
		j.phase, j.since = "drain", now
		m.t.restarting = true
		m.log.Info("buckets: drained restart: moving every bucket to the peer", "force", j.force)
	}
	switch j.phase {
	case "drain":
		if j.drain != nil {
			if !j.drain.step(ctx, m, v) {
				return false
			}
			j.moved = append(j.moved, j.drain.moved...)
			j.kept = j.drain.kept
			if j.drain.refused != "" && len(m.heldIdx()) > 0 && !j.force {
				return j.fail(m, "not restarted: "+j.drain.refused)
			}
			j.drain = nil
		}
		held := m.heldIdx()
		if len(held) == 0 {
			j.phase = "restart"
			return false
		}
		if j.force && !m.peerTaking(now) {
			// Nobody takes them: they are given up (released; the peer or
			// this node adopts them again by the rules).
			m.release(ctx, held, releaseOpts{reason: reasonRestart, signal: true})
			j.phase = "restart"
			return false
		}
		if now.Sub(j.since) >= m.b.DrainWait && !j.force {
			return j.fail(m, fmt.Sprintf("not restarted: calls remain on %s after %s", strings.Join(m.addrStrings(held), ", "), m.b.DrainWait))
		}
		if now.Before(j.retryAt) {
			return false
		}
		j.retryAt = now.Add(callRetry)
		j.drain = &multiJob{m: m, kind: "drain", force: j.force, reason: reasonRestart, tried: map[int]bool{}}
		return false
	case "restart":
		err := m.step(ctx, "restart "+m.b.Serving.Unit, func() error {
			if err := m.ensureMarker(); err != nil {
				return err
			}
			_, err := m.run.Run(ctx, "systemctl", "restart", m.b.Serving.Unit)
			return err
		})
		if err != nil {
			return j.fail(m, err.Error())
		}
		m.t.serving = servingState{phase: phaseRestarting, since: now, why: "restarting"}
		j.phase = "wait"
		m.log.Info("buckets: drained restart: the ePDG restarts")
		return false
	case "wait":
		switch m.t.serving.phase {
		case phaseReady:
			m.t.restarting = false
			j.phase, j.since = "settle", now
		case phaseDown:
			return j.fail(m, "the ePDG did not come back: "+m.t.serving.why)
		}
		return false
	case "settle":
		if m.settled(now) || now.Sub(j.since) > 2*time.Minute {
			m.wantBack(now)
			j.ok, j.phase = true, "done"
			m.log.Info("buckets: drained restart done: the peer hands the preferred buckets back")
			return true
		}
		return false
	}
	return true
}

func (j *restartJob) fail(m *Manager, why string) bool {
	m.t.restarting = false
	j.why, j.phase = why, "done"
	m.log.Warn("buckets: drained restart", "why", why)
	return true
}

func (j *restartJob) result(m *Manager) Result {
	return Result{Accepted: j.ok, Reason: j.why, Moved: m.addrStrings(j.moved), SkippedCalls: m.addrStrings(j.kept)}
}

func (j *restartJob) moving() []int {
	if j.drain != nil {
		return j.drain.moving()
	}
	return nil
}

func (j *restartJob) end(m *Manager) { m.t.restarting = false }

// ensureMarker: the serving marker exists (the unit's condition).
func (m *Manager) ensureMarker() error {
	if _, err := os.Stat(m.paths.Serving); err == nil {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(m.paths.Serving), 0o755); err != nil {
		return err
	}
	return os.WriteFile(m.paths.Serving, []byte(m.now().UTC().Format(time.RFC3339)+"\n"), 0o644)
}

// forwardJob asks the peer and waits for its answer.
type forwardJob struct {
	req   PeerRequest
	sent  time.Time
	acked bool
	res   *Result
}

func (j *forwardJob) step(_ context.Context, m *Manager, v *view) bool {
	if j.sent.IsZero() {
		j.sent = v.now
	}
	if r, ok := m.t.replies[j.req.ID]; ok {
		delete(m.t.replies, j.req.ID)
		if r.Done {
			res := r.Result
			j.res = &res
			return true
		}
		j.acked = true
	}
	if !j.acked && v.now.Sub(j.sent) > 5*time.Second {
		j.res = &Result{Reason: "the peer does not answer on the bucket channel"}
		return true
	}
	m.send(PeerMsg{Req: &j.req})
	return false
}

func (j *forwardJob) result(*Manager) Result {
	if j.res == nil {
		return Result{Reason: "no answer from the peer"}
	}
	return *j.res
}

func (j *forwardJob) moving() []int { return nil }
func (j *forwardJob) end(*Manager)  {}

// seqJob runs jobs one after the other and merges their results; a step
// that is refused stops the rest when stopOnRefusal.
type seqJob struct {
	jobs          []jobber
	stopOnRefusal bool
	at            int
	res           Result
	started       bool
}

func (j *seqJob) step(ctx context.Context, m *Manager, v *view) bool {
	if !j.started {
		j.started, j.res = true, Result{Accepted: true}
	}
	for j.at < len(j.jobs) {
		cur := j.jobs[j.at]
		if !cur.step(ctx, m, v) {
			return false
		}
		r := cur.result(m)
		cur.end(m)
		j.res.Accepted = j.res.Accepted && r.Accepted
		j.res.Reason = joinReason(j.res.Reason, r.Reason)
		j.res.Moved = append(j.res.Moved, r.Moved...)
		j.res.SkippedCalls = append(j.res.SkippedCalls, r.SkippedCalls...)
		j.at++
		if !r.Accepted && j.stopOnRefusal {
			return true
		}
	}
	return true
}

func (j *seqJob) result(*Manager) Result { return j.res }

func (j *seqJob) moving() []int {
	if j.at < len(j.jobs) {
		return j.jobs[j.at].moving()
	}
	return nil
}

func (j *seqJob) end(m *Manager) {
	if j.at < len(j.jobs) {
		j.jobs[j.at].end(m)
	}
}
