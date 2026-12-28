package epdg

// The bucket peer channel: UDP on the pair link (node.Link <-> peer.Link,
// buckets.peer_port; TCP on the same port is the image sync's), one
// datagram per message:
//
//	"EOBK" | version (1 byte, 1) | HMAC-SHA256 (32 bytes) | payload (JSON PeerMsg)
//
// The MAC covers the magic, the version and the payload, keyed with
// BucketKey(pair key) = HMAC-SHA256(pair key, "easycore-ha buckets v1"): the
// pair key never goes on the wire and no other key of the pair opens it. A
// receiver takes a datagram only from the peer's link address, with a valid
// MAC, the peer's node id, a sender clock within bucketWindow of its own and
// a sequence above the last one seen from the same boot (replay guard).
//
// Every second each node sends its state (PeerState); requests (a move, a
// drain, a hand-back, a restart) are sent again every second until the
// answer comes, and answered from a cache when repeated. The channel is
// advisory: losing it slows hand-overs down (the database decides alone),
// it never makes a node adopt a bucket another router announces.

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

const (
	bucketMagic   = "EOBK"
	bucketVersion = 1
	bucketHeader  = len(bucketMagic) + 1 + sha256.Size
	bucketMaxDG   = 8192
	// bucketWindow bounds the sender's clock against the receiver's.
	bucketWindow = 60 * time.Second
	// bucketKeyContext is the key's domain.
	bucketKeyContext = "easycore-ha buckets v1"
)

// BucketKey is the peer channel's key, derived from the pair key.
func BucketKey(pairKey []byte) []byte {
	m := hmac.New(sha256.New, pairKey)
	m.Write([]byte(bucketKeyContext))
	return m.Sum(nil)
}

// PeerMsg is one message of the peer channel.
type PeerMsg struct {
	Node string `json:"node"`
	// Boot, Seq and Time are filled by the transport (replay guard).
	Boot  string       `json:"boot,omitempty"`
	Seq   uint64       `json:"seq,omitempty"`
	Time  int64        `json:"t,omitempty"` // Unix milliseconds
	State *PeerState   `json:"state,omitempty"`
	Req   *PeerRequest `json:"req,omitempty"`
	Reply *PeerReply   `json:"reply,omitempty"`
}

// PeerState is what a node tells its peer every second. Buckets are named
// by index; Digest names the bucket list, so a peer with another list is
// not misread.
type PeerState struct {
	Digest string  `json:"cfg"`
	Term   uint64  `json:"term"`
	Phase  string  `json:"phase"`
	Ready  bool    `json:"ready"`
	ReadyS float64 `json:"ready_s,omitempty"` // seconds ready
	// Taking: the node may adopt buckets (serving ready, attached, not
	// drained or restarting, no fault).
	Taking     bool `json:"taking"`
	Drained    bool `json:"drained,omitempty"`
	Restarting bool `json:"restarting,omitempty"`
	// Held are the buckets whose address is on the node.
	Held []int `json:"held"`
	// Moving: a move of these is under way.
	Moving   []int          `json:"moving,omitempty"`
	Released []ReleasedNote `json:"released,omitempty"`
	// Sessions and Calls by index (the ePDG's counts; nil: unknown).
	Sessions     []int          `json:"sessions,omitempty"`
	Calls        []int          `json:"calls,omitempty"`
	NotAccepting []int          `json:"not_accepting,omitempty"`
	HoldDown     []HoldDownNote `json:"hold_down,omitempty"`
	Pinned       []int          `json:"pinned,omitempty"`
	// WantBack: hand the buckets I prefer back now, ignoring hold_down (I
	// was restarted drained or undrained).
	WantBack bool `json:"want_back,omitempty"`
	// RestartPending: a drained restart for changed files waits here (of
	// two at once, node a goes first).
	RestartPending bool `json:"restart_pending,omitempty"`
	// Pref is the preferred node of every bucket as the sender's
	// configuration says ("abab"); Moves its moves of the last 10 minutes
	// (max_moves_per_10m counts both nodes').
	Pref  string `json:"pref"`
	Moves int    `json:"moves"`
}

// ReleasedNote: the sender gave bucket I up for the receiver to adopt
// (AgeMs ago, as the state left).
type ReleasedNote struct {
	I      int    `json:"i"`
	Seq    uint64 `json:"seq"`
	AgeMs  int64  `json:"age_ms"`
	Reason string `json:"why,omitempty"`
}

// HoldDownNote: bucket I goes back to the receiver in S seconds.
type HoldDownNote struct {
	I int     `json:"i"`
	S float64 `json:"s"`
}

// releasedFresh: the state carries a Released signal for bucket i young
// enough to act on.
func (s *PeerState) releasedFresh(i int) (bool, string) {
	for _, r := range s.Released {
		if r.I == i && r.AgeMs < releasedTTL.Milliseconds() {
			return true, r.Reason
		}
	}
	return false, ""
}

// PeerRequest asks the peer to do something: kind move (Addr, To),
// drain, undrain, handback or restart.
type PeerRequest struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"`
	Addr   string `json:"addr,omitempty"`
	To     string `json:"to,omitempty"`
	Force  bool   `json:"force,omitempty"`
	Reason string `json:"why,omitempty"`
	// By is who asked, for the audit file ("uid 0 on a").
	By string `json:"by,omitempty"`
}

// PeerReply answers a request (Done false: it is running).
type PeerReply struct {
	ID     string `json:"id"`
	Done   bool   `json:"done"`
	Result Result `json:"result"`
}

// inbox is what arrives between two ticks (inMu).
type inbox struct {
	kick    chan struct{}
	state   *PeerState
	stateAt time.Time
	reqs    []PeerRequest
	replies map[string]PeerReply
	cmds    []pendingCmd
	// restartGen counts the file changes that ask for a drained restart.
	restartGen uint64
	restartWhy string
}

type pendingCmd struct {
	c     Command
	reply chan Result
}

// Receive takes one authenticated message from the peer.
func (m *Manager) Receive(msg PeerMsg) {
	if msg.Node != string(m.peerID()) {
		return
	}
	m.inMu.Lock()
	defer m.inMu.Unlock()
	if msg.State != nil {
		m.in.state, m.in.stateAt = msg.State, m.now()
	}
	wake := false
	if msg.Req != nil {
		m.in.reqs = append(m.in.reqs, *msg.Req)
		wake = true
	}
	if msg.Reply != nil {
		if m.in.replies == nil {
			m.in.replies = map[string]PeerReply{}
		}
		m.in.replies[msg.Reply.ID] = *msg.Reply
		wake = true
	}
	if wake {
		select {
		case m.in.kick <- struct{}{}:
		default:
		}
	}
}

// RequestRestart asks for a drained restart of the serving unit (a synced
// file it reads changed). Repeated asks before it runs make one restart.
func (m *Manager) RequestRestart(why string) {
	m.inMu.Lock()
	m.in.restartGen++
	m.in.restartWhy = why
	m.inMu.Unlock()
	m.wake()
}

// OnFilesChanged is the file sync's hook: a changed path under one of
// serving.reads asks for a drained restart.
func (m *Manager) OnFilesChanged(changed []string) {
	var hit []string
	for _, p := range changed {
		for _, r := range m.b.Serving.Reads {
			if p == r || (len(p) > len(r) && p[:len(r)] == r && p[len(r)] == '/') {
				hit = append(hit, p)
				break
			}
		}
	}
	if len(hit) > 0 {
		m.log.Info("buckets: files the ePDG reads changed: a drained restart follows", "files", hit)
		m.RequestRestart("synced files changed: " + hit[0])
	}
}

type taken struct {
	state   *PeerState
	stateAt time.Time
	reqs    []PeerRequest
	replies map[string]PeerReply
	cmds    []pendingCmd
}

func (m *Manager) takeInbox() taken {
	m.inMu.Lock()
	defer m.inMu.Unlock()
	t := taken{state: m.in.state, stateAt: m.in.stateAt, reqs: m.in.reqs, replies: m.in.replies, cmds: m.in.cmds}
	m.in.state, m.in.reqs, m.in.replies, m.in.cmds = nil, nil, nil, nil
	if m.in.restartGen > m.t.restartGen {
		m.t.restartGen, m.t.restartWhy = m.in.restartGen, m.in.restartWhy
	}
	return t
}

// notePeer takes the peer's newest state and keeps track of how long it
// has said that it takes buckets (or not).
func (m *Manager) notePeer(in taken, now time.Time) {
	p := &m.t.peer
	if in.state != nil {
		if in.state.Digest != m.b.Digest() {
			if !p.digestBad {
				m.log.Error("buckets: the peer's bucket list differs from this node's: its states are ignored", "peer", in.state.Digest, "own", m.b.Digest())
			}
			p.digestBad, p.state = true, nil
		} else {
			p.digestBad, p.state, p.at, p.heardEver = false, in.state, in.stateAt, true
			if in.state.Ready {
				p.readySince = in.stateAt.Add(-time.Duration(in.state.ReadyS * float64(time.Second)))
			} else {
				p.readySince = time.Time{}
			}
		}
	}
	for id, r := range in.replies {
		m.t.replies[id] = r
	}
	ps := m.freshPeer(now)
	if ps != nil && ps.WantBack {
		if !now.Before(m.t.peerWantsUntil) {
			m.t.nextHandback = time.Time{}
		}
		m.t.peerWantsUntil = now.Add(time.Minute)
	}
	// A state or two lost does not restart hold_down: only the peer saying
	// it does not take buckets, or its silence for the dead interval.
	switch {
	case ps != nil && ps.Taking:
		if p.takingSince.IsZero() {
			p.takingSince = now
		}
		p.notTakingSince = time.Time{}
	case ps != nil:
		if p.notTakingSince.IsZero() {
			p.notTakingSince = now
		}
		p.takingSince = time.Time{}
	case m.silent(now):
		p.takingSince, p.notTakingSince = time.Time{}, time.Time{}
	}
}

// sendState tells the peer this node's state.
func (m *Manager) sendState(now time.Time) {
	m.t.released = slices.DeleteFunc(m.t.released, func(r releasedNote) bool { return now.Sub(r.at) >= releasedTTL })
	s := &PeerState{Digest: m.b.Digest(), Term: m.t.term, Phase: m.t.serving.phase, Ready: m.t.serving.phase == phaseReady,
		Taking: !m.t.takingSince.IsZero(), Drained: m.t.drained, Restarting: m.restarting(), Held: m.heldIdx()}
	if s.Held == nil {
		s.Held = []int{}
	}
	if s.Ready {
		s.ReadyS = now.Sub(m.t.serving.readySince).Seconds()
	}
	s.Moving = m.movingIdx()
	for _, r := range m.t.released {
		s.Released = append(s.Released, ReleasedNote{I: r.i, Seq: r.seq, AgeMs: now.Sub(r.at).Milliseconds(), Reason: r.reason})
	}
	if m.t.daemonOK {
		s.Sessions, s.Calls = make([]int, len(m.addrs)), make([]int, len(m.addrs))
		for i := range m.addrs {
			d := m.t.daemon[i]
			s.Sessions[i], s.Calls[i] = d.Sessions, d.Calls
			if d.Address != "" && !d.Accepting {
				s.NotAccepting = append(s.NotAccepting, i)
			}
		}
	}
	for i, at := range m.holdDownUntil(now) {
		s.HoldDown = append(s.HoldDown, HoldDownNote{I: i, S: max(at.Sub(now).Seconds(), 0)})
	}
	slices.SortFunc(s.HoldDown, func(a, b HoldDownNote) int { return a.I - b.I })
	for i := range m.addrs {
		if m.pinned(i, now) {
			s.Pinned = append(s.Pinned, i)
		}
	}
	s.WantBack = m.wantsBack(now)
	s.Pref, s.Moves = m.b.PrefString(), m.recentMoves(now)
	s.RestartPending = m.t.restartGen > m.t.restartDone
	m.send(PeerMsg{State: s})
}

func (m *Manager) send(msg PeerMsg) {
	if m.link == nil {
		return
	}
	msg.Node = string(m.selfID())
	if err := m.link.Send(msg); err != nil {
		m.log.Debug("buckets: peer channel send", "err", err)
	}
}

// ---------------------------------------------------------------- wire

var (
	errBucketMAC       = errors.New("buckets: bad MAC")
	errBucketMalformed = errors.New("buckets: malformed")
)

func sealBucket(key []byte, msg PeerMsg) ([]byte, error) {
	payload, err := json.Marshal(msg)
	if err != nil {
		return nil, err
	}
	if bucketHeader+len(payload) > bucketMaxDG {
		return nil, fmt.Errorf("buckets: a %d-byte message", len(payload))
	}
	out := make([]byte, 0, bucketHeader+len(payload))
	out = append(out, bucketMagic...)
	out = append(out, bucketVersion)
	out = append(out, bucketMAC(key, bucketVersion, payload)...)
	return append(out, payload...), nil
}

func bucketMAC(key []byte, ver byte, payload []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(bucketMagic))
	h.Write([]byte{ver})
	h.Write(payload)
	return h.Sum(nil)
}

func openBucket(key, pkt []byte) (PeerMsg, error) {
	if len(pkt) < bucketHeader || string(pkt[:len(bucketMagic)]) != bucketMagic {
		return PeerMsg{}, errBucketMalformed
	}
	ver := pkt[len(bucketMagic)]
	payload := pkt[bucketHeader:]
	if !hmac.Equal(pkt[len(bucketMagic)+1:bucketHeader], bucketMAC(key, ver, payload)) {
		return PeerMsg{}, errBucketMAC
	}
	if ver != bucketVersion {
		return PeerMsg{}, fmt.Errorf("%w: version %d", errBucketMalformed, ver)
	}
	var msg PeerMsg
	if err := json.Unmarshal(payload, &msg); err != nil || msg.Boot == "" {
		return PeerMsg{}, errBucketMalformed
	}
	return msg, nil
}

// bucketReplay remembers, per boot id, the highest sequence accepted.
type bucketReplay struct {
	last  map[string]uint64
	order []string
}

func (g *bucketReplay) accept(boot string, seq uint64) bool {
	if g.last == nil {
		g.last = map[string]uint64{}
	}
	if last, ok := g.last[boot]; ok {
		if seq <= last {
			return false
		}
		g.last[boot] = seq
		return true
	}
	g.last[boot] = seq
	g.order = append(g.order, boot)
	if len(g.order) > 16 {
		delete(g.last, g.order[0])
		g.order = g.order[1:]
	}
	return true
}

// UDPPeer is the peer channel's transport.
type UDPPeer struct {
	Key    []byte // BucketKey(pair key)
	Self   string // this node's id
	Peer   string // the peer's id
	Local  netip.AddrPort
	Remote netip.AddrPort
	Boot   string
	Seq    func() uint64
	Now    func() time.Time
	Log    *slog.Logger

	mu     sync.Mutex
	conn   *net.UDPConn
	guard  bucketReplay
	badMAC time.Time
}

// Send implements PeerSender.
func (u *UDPPeer) Send(msg PeerMsg) error {
	u.mu.Lock()
	conn := u.conn
	u.mu.Unlock()
	if conn == nil {
		return errors.New("buckets: the peer channel is not open")
	}
	msg.Boot, msg.Seq, msg.Time = u.Boot, u.Seq(), u.Now().UnixMilli()
	pkt, err := sealBucket(u.Key, msg)
	if err != nil {
		return err
	}
	_, err = conn.WriteToUDPAddrPort(pkt, u.Remote)
	return err
}

// BadMAC is when a datagram last failed authentication (zero: never).
func (u *UDPPeer) BadMAC() time.Time {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.badMAC
}

// Serve listens on the pair link until ctx ends, delivering each accepted
// message. A link address not up yet (ha0 at boot) is retried.
func (u *UDPPeer) Serve(ctx context.Context, deliver func(PeerMsg)) {
	for ctx.Err() == nil {
		conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(u.Local))
		if err != nil {
			u.Log.Warn("buckets: the peer channel cannot listen; retrying", "listen", u.Local, "err", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Second):
			}
			continue
		}
		u.mu.Lock()
		u.conn = conn
		u.mu.Unlock()
		go func() {
			<-ctx.Done()
			conn.Close()
		}()
		u.Log.Info("buckets: the peer channel listens", "listen", u.Local, "peer", u.Remote)
		u.read(conn, deliver)
		u.mu.Lock()
		u.conn = nil
		u.mu.Unlock()
	}
}

func (u *UDPPeer) read(conn *net.UDPConn, deliver func(PeerMsg)) {
	buf := make([]byte, bucketMaxDG)
	for {
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		if msg, ok := u.check(buf[:n], from); ok {
			deliver(msg)
		}
	}
}

// check authenticates one datagram.
func (u *UDPPeer) check(pkt []byte, from netip.AddrPort) (PeerMsg, bool) {
	if from.Addr().Unmap() != u.Remote.Addr() {
		return PeerMsg{}, false
	}
	msg, err := openBucket(u.Key, pkt)
	if errors.Is(err, errBucketMAC) {
		u.mu.Lock()
		u.badMAC = u.Now()
		u.mu.Unlock()
		return PeerMsg{}, false
	}
	if err != nil || msg.Node != u.Peer {
		return PeerMsg{}, false
	}
	if d := u.Now().Sub(time.UnixMilli(msg.Time)); d > bucketWindow || d < -bucketWindow {
		u.Log.Warn("buckets: a peer channel message outside the clock window (are both clocks synchronised?)", "skew", d.Round(time.Second))
		return PeerMsg{}, false
	}
	u.mu.Lock()
	ok := u.guard.accept(msg.Boot, msg.Seq)
	u.mu.Unlock()
	return msg, ok
}

// wantBack has the peer hand back the buckets this node prefers, ignoring
// hold_down, for the next 30 minutes (or until they are all back).
func (m *Manager) wantBack(now time.Time) { m.t.wantBackUntil = now.Add(30 * time.Minute) }

func (m *Manager) wantsBack(now time.Time) bool {
	if !now.Before(m.t.wantBackUntil) {
		return false
	}
	for i := range m.addrs {
		if m.pref[i] == m.selfID() && !m.t.b[i].held {
			return true
		}
	}
	m.t.wantBackUntil = time.Time{}
	return false
}
