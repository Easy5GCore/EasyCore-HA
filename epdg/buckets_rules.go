package epdg

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/ha"
)

// view is one reading of everything the rules look at.
type view struct {
	now time.Time
	// known: the database was read; attached: this node's walk reaches the
	// upstream router; peerRouted: it reaches the peer.
	known, attached, peerRouted bool
	b                           []bucketView
	// local: the bucket's address is on its link; stray: on other
	// interfaces.
	local   []bool
	stray   map[int][]string
	addrsOK bool
	// lsdbMax is the highest bucket term any stub in the database carries.
	lsdbMax uint64
	// health is why serving is not ready ("" ready; only read while the
	// serving unit runs).
	health string
	// daemon is the ePDG's per-address view (daemonOK: it answered).
	daemon   map[int]DaemonAddress
	daemonOK bool
}

// bucketView is one bucket in one reading of the database.
type bucketView struct {
	a ha.Assessment
	// holder is the routed holder the routers use: this node, the peer,
	// "foreign" or "" (none); with two, the lower cost one (conflict).
	holder   string
	cost     int
	conflict bool
	// none: no router announces it at all (this node's own LSA included).
	none bool
}

func (m *Manager) observe(ctx context.Context, now time.Time) *view {
	k := len(m.addrs)
	v := &view{now: now, b: make([]bucketView, k), local: make([]bool, k), stray: map[int][]string{}}
	if db, err := m.readDB(ctx); err != nil {
		if m.t.lsdbBad.IsZero() {
			m.t.lsdbBad = now
			m.log.Warn("buckets: the OSPF database cannot be read: no bucket is adopted or dropped meanwhile", "err", err)
		}
	} else {
		m.t.lsdbBad = time.Time{}
		v.known = true
		m.assess(v, db)
	}
	if all, err := m.allAddrs(); err == nil {
		v.addrsOK = true
		for iface, ps := range all {
			for _, p := range ps {
				i, ok := m.index[p.Addr()]
				switch {
				case !ok:
				case iface == m.b.LinkName(i):
					v.local[i] = true
				default:
					v.stray[i] = append(v.stray[i], iface)
				}
			}
		}
	}
	defer func() { m.t.daemon, m.t.daemonOK = v.daemon, v.daemonOK }()
	if m.t.serving.phase != phaseDown {
		v.health = m.servingHealth(ctx)
		if das, err := m.daemon.Addresses(ctx, m.b.CallFree); err == nil {
			v.daemonOK, v.daemon = true, map[int]DaemonAddress{}
			for _, d := range das {
				if a, err := netip.ParseAddr(d.Address); err == nil {
					if i, ok := m.index[a]; ok {
						v.daemon[i] = d
					}
				}
			}
		}
	}
	return v
}

// assess fills the database's view of every bucket.
func (m *Manager) assess(v *view, db ha.LSDB) {
	self, peer := m.node.Transit, m.node.Peer.Transit
	reached := ha.Walk(db, self)
	v.attached = m.upstream.IsValid() && m.upstream != self && reached[m.upstream]
	v.peerRouted = reached[peer]
	set := map[netip.Addr]bool{}
	for _, a := range m.addrs {
		set[a] = true
	}
	for _, r := range db.Routers {
		if r.Age >= ha.MaxAge {
			continue
		}
		for _, l := range r.Links {
			if l.Type == ha.LinkStub && l.Bits == 32 && set[l.ID] {
				if t, ok := ha.TermOfCost(l.Cost); ok && t > v.lsdbMax {
					v.lsdbMax = t
				}
			}
		}
	}
	for i, a := range m.addrs {
		as := ha.Assess(db, self, peer, m.upstream, map[netip.Addr]bool{a: true})
		bv := bucketView{a: as, none: as.Own == nil && !as.PeerHolds && len(as.Foreign) == 0}
		type cand struct {
			id   string
			cost int
		}
		var cs []cand
		if as.Own != nil {
			cs = append(cs, cand{string(m.selfID()), as.Own.Cost})
		}
		if as.PeerHolds {
			cs = append(cs, cand{string(m.peerID()), as.Peer.Cost})
		}
		for _, f := range as.Foreign {
			cs = append(cs, cand{"foreign", f.Cost})
		}
		slices.SortStableFunc(cs, func(x, y cand) int { return x.cost - y.cost })
		if len(cs) > 0 {
			bv.holder, bv.cost, bv.conflict = cs[0].id, cs[0].cost, len(cs) > 1
		}
		v.b[i] = bv
	}
}

// track updates what is measured over time: the peer's routing, every
// bucket's holder (and the flap guard's count of its changes).
func (m *Manager) track(v *view) {
	now := v.now
	if !v.known {
		return
	}
	if v.attached {
		if m.t.attachedSince.IsZero() {
			m.t.attachedSince = now
		}
	} else {
		m.t.attachedSince = time.Time{}
	}
	if v.peerRouted {
		m.t.peer.notRoutedSince = time.Time{}
	} else if m.t.peer.notRoutedSince.IsZero() {
		m.t.peer.notRoutedSince = now
	}
	for i := range m.t.b {
		bt, bv := &m.t.b[i], v.b[i]
		if bv.none {
			if bt.noHolderSince.IsZero() {
				bt.noHolderSince = now
			}
		} else {
			bt.noHolderSince = time.Time{}
		}
		if !bt.pinnedUntil.IsZero() && !now.Before(bt.pinnedUntil) {
			bt.pinnedUntil, bt.moves = time.Time{}, nil
		}
		h := bv.holder
		if h == "" || bv.conflict || h == bt.lastHolder {
			continue
		}
		if bt.lastHolder != "" {
			bt.moves = append(bt.moves, now)
			bt.moves = slices.DeleteFunc(bt.moves, func(t time.Time) bool { return now.Sub(t) > flapWindow })
			why := m.moveReason(i, h, now)
			bt.lastMove = &MoveRecord{At: now.UTC(), From: bt.lastHolder, To: h, Reason: moveRecordReason(why), Detail: why}
			bt.holderSince = now
			if len(bt.moves) > flapMoves && bt.pinnedUntil.IsZero() {
				bt.pinnedUntil = now.Add(flapPin)
				m.emit(Event{Type: EventPinned, Address: m.addrs[i].String(), To: h, Until: timePtr(bt.pinnedUntil), Moves: len(bt.moves)})
				m.log.Warn("buckets: flap guard: the bucket moved too often: pinned to its holder", "address", m.addrs[i], "holder", h,
					"moves", len(bt.moves), "until", bt.pinnedUntil.UTC())
			}
		}
		if bt.lastHolder == "" && h == string(m.selfID()) {
			bt.holderSince = bt.heldSince
		}
		bt.lastHolder = h
	}
}

// moveReason names why bucket i went to holder h.
func (m *Manager) moveReason(i int, h string, now time.Time) string {
	bt := &m.t.b[i]
	if h == string(m.selfID()) {
		if bt.adoptWhy != "" {
			return bt.adoptWhy
		}
		return "adopted"
	}
	for _, r := range m.t.released {
		if r.i == i && now.Sub(r.at) < moveConfirm {
			return r.reason
		}
	}
	if ps := m.t.peer.state; ps != nil {
		if why := ps.adoptReason(i); why != "" {
			return why
		}
	}
	return "adopted by the peer"
}

// trackTaking: this node takes buckets while it serves, is attached, is
// not drained or restarting, and has no fault.
func (m *Manager) trackTaking(v *view) {
	taking := m.taking(v)
	if taking && m.t.takingSince.IsZero() {
		m.t.takingSince = v.now
		m.log.Info("buckets: this node takes buckets", "settle", takeSettle)
	}
	if !taking {
		m.t.takingSince = time.Time{}
	}
}

func (m *Manager) taking(v *view) bool {
	return m.t.serving.phase == phaseReady && v.known && v.attached && !m.t.drained && m.t.fault == "" && !m.restarting()
}

// settled: taking for takeSettle (any adoption needs it).
func (m *Manager) settled(now time.Time) bool {
	return !m.t.takingSince.IsZero() && now.Sub(m.t.takingSince) >= takeSettle
}

// freshPeer is the peer's last state while it is fresh, else nil.
func (m *Manager) freshPeer(now time.Time) *PeerState {
	if m.t.peer.state == nil || now.Sub(m.t.peer.at) > peerFresh {
		return nil
	}
	return m.t.peer.state
}

// peerTaking: a fresh peer state says the peer takes buckets.
func (m *Manager) peerTaking(now time.Time) bool {
	ps := m.freshPeer(now)
	return ps != nil && ps.Taking
}

// silent: no usable peer state for the dead interval (or never, for the
// dead interval since this node started).
func (m *Manager) silent(now time.Time) bool {
	if m.t.peer.heardEver {
		return now.Sub(m.t.peer.at) >= m.b.DeadInterval
	}
	return now.Sub(m.t.started) >= m.b.DeadInterval
}

// peerGone: the database has not routed the peer for bucketConfirm, and
// this node has run for the dead interval (a peer still booting is not a
// dead one).
func (m *Manager) peerGone(now time.Time) bool {
	nr := m.t.peer.notRoutedSince
	return !nr.IsZero() && now.Sub(nr) >= bucketConfirm && now.Sub(m.t.started) >= m.b.DeadInterval
}

// mayAdopt decides one bucket this node does not hold; why names the rule.
func (m *Manager) mayAdopt(i int, v *view) (bool, string) {
	now, bv, bt := v.now, v.b[i], &m.t.b[i]
	if !bv.none {
		return false, "" // a router announces it
	}
	ps := m.freshPeer(now)
	gone := m.peerGone(now)
	released, relWhy := false, ""
	if ps != nil {
		released, relWhy = ps.releasedFresh(i)
	}
	if ps != nil && slices.Contains(ps.Held, i) && !gone && !released {
		return false, "" // the peer has it: its stub is on the way
	}
	if !released && !bt.releasedAt.IsZero() && now.Sub(bt.releasedAt) < releaseHold && !gone {
		return false, "" // this node gave it to the peer just now
	}
	if i == 0 {
		if decided, ok, why := m.zeroAdopt(v); decided {
			return ok, why
		}
	}
	if !released && (bt.noHolderSince.IsZero() || now.Sub(bt.noHolderSince) < bucketConfirm) {
		return false, ""
	}
	if released {
		return true, "released by the peer (" + relWhy + ")"
	}
	// A bucket whose preferred node the nodes see differently (a reload on
	// one node only) is nobody's preferred one: only the rules below,
	// which never race the peer, give it to this node.
	if m.prefOf(i, now) == m.selfID() {
		return true, "preferred"
	}
	switch {
	case gone:
		return true, "the peer is not routed"
	case ps != nil && !ps.Taking && !m.t.peer.notTakingSince.IsZero() && now.Sub(m.t.peer.notTakingSince) >= m.notTakingGrace(i):
		return true, "the peer does not take buckets"
	case m.silent(now) && now.Sub(bt.noHolderSince) >= silentConfirm:
		return true, "the peer channel is silent"
	}
	return false, ""
}

// notTakingGrace is how long the peer must say it does not take buckets
// before this node takes one the peer prefers: none for a bucket this node
// held last (the peer did not take it back), twice the dead interval for
// any other (a peer still starting gets its own buckets).
func (m *Manager) notTakingGrace(i int) time.Duration {
	if m.t.b[i].lastHolder == string(m.selfID()) {
		return 0
	}
	return 2 * m.b.DeadInterval
}

// adoptions adopts every bucket the rules give this node, in one step.
func (m *Manager) adoptions(ctx context.Context, v *view) {
	if !v.known || !m.taking(v) {
		return
	}
	// Rule M's bucket 0 needs no settling: the control role's arbitration
	// already decided which node takes it (mode.go).
	settled := m.settled(v.now)
	var take []int
	why := map[int]string{}
	for i := range m.addrs {
		if m.t.b[i].held || (!settled && (i != 0 || !m.zeroFollows())) {
			continue
		}
		if ok, w := m.mayAdopt(i, v); ok {
			take = append(take, i)
			why[i] = w
		}
	}
	if len(take) > 0 {
		m.adopt(ctx, v, take, why)
	}
}

// conflicts resolves dual announces of this node's buckets: the node with
// the older term (the higher cost; on a tie node b) drops that bucket and
// only that one. A held bucket whose stub this node does not announce
// (OSPF does not carry the link) gives way to a routed peer too.
func (m *Manager) conflicts(ctx context.Context, v *view) {
	if !v.known {
		return
	}
	var drop []int
	for _, i := range m.heldIdx() {
		bt, bv := &m.t.b[i], v.b[i]
		if !bv.a.PeerHolds || bv.a.Peer == nil {
			bt.conflictSince = time.Time{}
			continue
		}
		own := ha.FloatingCost(bt.term)
		pc := bv.a.Peer.Cost
		unannounced := bv.a.Own == nil && v.now.Sub(bt.heldSince) >= adoptSettle
		if pc < own || (pc == own && m.selfID() > m.peerID()) || unannounced {
			m.log.Warn("buckets: dual announce: this node gives the bucket way", "address", m.addrs[i], "own_cost", own, "peer_cost", pc, "announced", !unannounced)
			m.emit(Event{Type: EventConflict, Address: m.addrs[i].String(), Cost: own, PeerCost: pc, Action: "drop"})
			drop = append(drop, i)
			continue
		}
		if bt.conflictSince.IsZero() {
			bt.conflictSince = v.now
			m.emit(Event{Type: EventConflict, Address: m.addrs[i].String(), Cost: own, PeerCost: pc, Action: "keep"})
			m.log.Warn("buckets: dual announce: the peer should give way", "address", m.addrs[i], "own_cost", own, "peer_cost", pc)
		}
	}
	if len(drop) > 0 {
		m.release(ctx, drop, releaseOpts{reason: "conflict"})
	}
}

// pinned: the flap guard holds bucket i where it is.
func (m *Manager) pinned(i int, now time.Time) bool {
	p := m.t.b[i].pinnedUntil
	return !p.IsZero() && now.Before(p)
}

// handbackCandidate is the next bucket this node gives back to its
// preferred node, call-free, with its closure. Automatic hand-back waits
// for the peer to take buckets for hold_down (auto_handback on); a window
// (the peer restarted drained or was undrained, or a reload changed the
// preferred nodes) hands back at once, auto_handback on or off.
func (m *Manager) handbackCandidate(v *view) (int, []int, bool) {
	now := v.now
	if !m.peerTaking(now) || !v.peerRouted || !v.attached || !v.daemonOK {
		return 0, nil, false
	}
	window := now.Before(m.t.handbackUntil) || now.Before(m.t.peerWantsUntil)
	since := m.t.peer.takingSince
	if !window && (!m.b.AutoHandbackOn() || since.IsZero() || now.Sub(since) < m.b.HoldDown) {
		return 0, nil, false
	}
	for _, i := range m.heldIdx() {
		bt := &m.t.b[i]
		if m.prefOf(i, now) != m.peerID() || bt.placed || m.pinned(i, now) || now.Before(bt.callsUntil) {
			continue
		}
		cl := m.closure([]int{i}, v.daemon)
		ok := true
		for _, j := range cl {
			if m.prefOf(j, now) != m.peerID() || m.pinned(j, now) {
				ok = false // a phone links it to a bucket this node keeps
			}
		}
		if !ok {
			continue
		}
		if busy := m.withCalls(cl, v.daemon); len(busy) > 0 {
			bt.callsUntil = now.Add(callRetry)
			continue
		}
		return i, cl, true
	}
	return 0, nil, false
}

// holdDownUntil is when each bucket this node holds for the peer is due
// back (only while the peer takes buckets).
func (m *Manager) holdDownUntil(now time.Time) map[int]time.Time {
	out := map[int]time.Time{}
	since := m.t.peer.takingSince
	if since.IsZero() || !m.peerTaking(now) {
		return out
	}
	window := now.Before(m.t.handbackUntil) || now.Before(m.t.peerWantsUntil)
	if !window && !m.b.AutoHandbackOn() {
		return out
	}
	for _, i := range m.heldIdx() {
		if m.prefOf(i, now) == m.peerID() && !m.t.b[i].placed {
			at := since.Add(m.b.HoldDown)
			if window {
				at = now
			}
			out[i] = at
		}
	}
	return out
}

// closure is idx and every bucket this node holds that shares a phone
// (an IMSI) with one of them, by the daemon's linked addresses.
func (m *Manager) closure(idx []int, das map[int]DaemonAddress) []int {
	in := map[int]bool{}
	queue := slices.Clone(idx)
	for len(queue) > 0 {
		i := queue[0]
		queue = queue[1:]
		if in[i] {
			continue
		}
		in[i] = true
		for _, l := range das[i].Linked {
			a, err := netip.ParseAddr(l)
			if err != nil {
				continue
			}
			if j, ok := m.index[a]; ok && m.t.b[j].held && !in[j] {
				queue = append(queue, j)
			}
		}
	}
	return sortedInts(in)
}

// withCalls are the buckets of idx with a call or RTP-rate media.
func (m *Manager) withCalls(idx []int, das map[int]DaemonAddress) []int {
	var out []int
	for _, i := range idx {
		if d := das[i]; d.Calls > 0 || d.ActiveMedia > 0 {
			out = append(out, i)
		}
	}
	return out
}

// alertsOf are the conditions an operator should see.
func (m *Manager) alertsOf(v *view) []string {
	var out []string
	add := func(f string, a ...any) { out = append(out, fmt.Sprintf(f, a...)) }
	now := v.now
	if m.t.fault != "" {
		add("This node takes no bucket: %s", m.t.fault)
	}
	if !v.known && !m.t.lsdbBad.IsZero() {
		add("The OSPF database cannot be read (since %s)", now.Sub(m.t.lsdbBad).Round(time.Second))
	}
	if v.known && !v.attached {
		add("This node is not attached to its upstream router: its buckets are not routed")
	}
	if s := m.t.serving; s.phase != phaseReady {
		why := s.why
		if why == "" {
			why = s.phase
		}
		add("This node does not serve: %s", why)
	}
	if m.t.peer.digestBad {
		add("The peer's bucket list differs from this node's: its peer channel states are ignored")
	} else if m.silent(now) && v.peerRouted {
		add("No bucket state from the peer on the pair link")
	}
	for i := range m.addrs {
		bt, bv := &m.t.b[i], v.b[i]
		a := m.addrs[i]
		if v.known && len(bv.a.Foreign) > 0 {
			var ids []string
			for _, f := range bv.a.Foreign {
				ids = append(ids, f.Router.String())
			}
			add("Bucket %s is announced by another router: %s", a, strings.Join(ids, ", "))
		}
		if !bt.conflictSince.IsZero() && now.Sub(bt.conflictSince) > 10*time.Second {
			add("Bucket %s is announced by both nodes: the peer does not give way", a)
		}
		if v.known && bv.none && !bt.noHolderSince.IsZero() && now.Sub(bt.noHolderSince) > 30*time.Second {
			add("Bucket %s has no holder", a)
		}
		if bt.held && v.known && bv.a.Own == nil && now.Sub(bt.heldSince) > adoptSettle {
			add("Bucket %s is on %s but this node's router-LSA does not announce it", a, m.b.LinkName(i))
		}
		if m.pinned(i, now) {
			add("Bucket %s is pinned by the flap guard until %s", a, bt.pinnedUntil.UTC().Format(time.RFC3339))
		}
		if len(v.stray[i]) > 0 {
			add("Bucket %s is on %s, not on %s", a, strings.Join(v.stray[i], ", "), m.b.LinkName(i))
		}
	}
	if m.t.drained && len(m.heldIdx()) > 0 {
		add("This node is drained but still holds %s (calls)", strings.Join(m.addrStrings(m.heldIdx()), ", "))
	}
	if m.t.restartGen > m.t.restartDone {
		add("A drained restart of the ePDG is pending: %s", m.t.restartWhy)
	}
	if d := m.prefDisagree(now); len(d) > 0 {
		add("The peer has other preferred nodes for %s: reload the configuration on both nodes", strings.Join(m.addrStrings(d), ", "))
	}
	if ok, at := m.moveBudget(now); !ok {
		add("The move limit (%d per 10 min across the pair) is reached until %s", m.b.MaxMoves, at.UTC().Format(time.RFC3339))
	}
	if m.t.term > ha.TermAlert {
		add("The bucket term %d nears the cost floor", m.t.term)
	}
	slices.Sort(out)
	return out
}
