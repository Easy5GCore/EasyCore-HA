package epdg

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// tickState is the manager's state between ticks (the tick's goroutine
// only).
type tickState struct {
	inited  bool
	started time.Time
	serving servingState
	// term is the highest bucket term this node knows (persisted before
	// it is ever announced).
	term uint64
	// drained: the operator's drain of this node (persisted).
	drained bool
	// fault: why this node may not hold buckets ("" none): the guard
	// cannot be written.
	fault string
	// attachedSince and takingSince: since when this node is attached, and
	// takes buckets (zero: not).
	attachedSince, takingSince time.Time
	peer                       peerTrack
	b                          []bucketTrack
	cur                        *jobRun
	// handbackUntil: hand back to the peer ignoring hold_down until then
	// (the peer restarted or was undrained, or an operator asked).
	handbackUntil time.Time
	// wantBackUntil: the peer asks for its buckets now (it restarted
	// drained or was undrained): those hand-backs are the tail of that
	// procedure and do not count against max_moves_per_10m.
	peerWantsUntil time.Time
	nextHandback   time.Time
	nextDrain      time.Time
	// restart is the automatic drained restart a file change asked for.
	restartGen, restartDone uint64
	restartWhy              string
	restartRetry            time.Time
	// served are the peer's requests by id, with their answers.
	served map[string]*servedReq
	reqN   uint64
	// guard is the last guard script written; guardCheck when it was
	// last read back.
	guard      string
	guardCheck time.Time
	// cost is the OSPF cost last applied per bucket link (0: unknown).
	cost []int
	// released are this node's recent Released signals.
	released []releasedNote
	relSeq   uint64
	alerts   []string
	lsdbBad  time.Time
	// pending are operator commands waiting for an automatic job to end;
	// replies the peer's answers to this node's requests.
	pending []pendingCmd
	replies map[string]PeerReply
	// restarting: a drained restart runs (this node takes no bucket).
	restarting bool
	// wantBackUntil: the peer is asked to hand back until then.
	wantBackUntil time.Time
	// daemon is the ePDG's last per-address view (daemonOK: read).
	daemon   map[int]DaemonAddress
	daemonOK bool
	// movesMade are this node's moves (not forced) of the last 10 minutes.
	movesMade []time.Time
	// retired: this node leaves dual-active (buckets retire): it holds,
	// serves and changes nothing until the controller restarts.
	retired bool
}

type servingState struct {
	// phase: down, starting, ready, restarting.
	phase        string
	since        time.Time
	readySince   time.Time
	failingSince time.Time
	why          string
	backoffUntil time.Time
	uptime       uptimeRead
}

type peerTrack struct {
	state     *PeerState
	at        time.Time // when the last state arrived
	heardEver bool
	digestBad bool
	// routedKnown, notRoutedSince: the database's view of the peer.
	notRoutedSince time.Time
	// takingSince and notTakingSince: since when a fresh peer state says
	// it takes buckets, or does not (zero: not so, or not known).
	takingSince, notTakingSince time.Time
	readySince                  time.Time
}

type bucketTrack struct {
	// held: the address is this node's (put on by it, or found on it at the
	// start of a node that was serving).
	held      bool
	term      uint64
	heldSince time.Time
	// noHolderSince: since when no router (this node, the peer or another)
	// announces it (zero: one does).
	noHolderSince time.Time
	// releasedAt: when this node released it to the peer.
	releasedAt time.Time
	// placed: an operator put it on this node, which is not its preferred
	// one: no automatic hand-back.
	placed bool
	// lastHolder is the last single routed holder seen ("" none yet);
	// moves are the times it changed (the flap guard).
	lastHolder  string
	moves       []time.Time
	pinnedUntil time.Time
	lastMove    *MoveRecord
	// conflictSince: a dual announce seen since.
	conflictSince time.Time
	// callsUntil: it had a call; not looked at for a hand-back before.
	callsUntil time.Time
	// adoptWhy is the rule (or the peer's reason) it was adopted by.
	adoptWhy string
	// holderSince: since when lastHolder holds it (zero: not known).
	holderSince time.Time
}

// releasedNote is one Released signal: sent in every state while younger
// than releasedTTL.
type releasedNote struct {
	i      int
	seq    uint64
	at     time.Time
	reason string
}

type servedReq struct {
	at   time.Time
	done bool
	res  Result
}

func newTickState(k int) tickState {
	return tickState{b: make([]bucketTrack, k), cost: make([]int, k), served: map[string]*servedReq{},
		replies: map[string]PeerReply{}, serving: servingState{phase: phaseDown}}
}

// Serving phases.
const (
	phaseDown       = "down"
	phaseStarting   = "starting"
	phaseReady      = "ready"
	phaseRestarting = "restarting"
)

// bucketsFile is what survives a restart of the controller and a reboot:
// the term (a newer adoption must always outrank an older one), the drain
// and the operator's placements, and the term each held bucket was adopted
// at.
type bucketsFile struct {
	Term    uint64            `json:"term"`
	Drained bool              `json:"drained,omitempty"`
	Placed  []string          `json:"placed,omitempty"`
	Terms   map[string]uint64 `json:"terms,omitempty"`
}

func (m *Manager) loadState() {
	b, err := os.ReadFile(m.paths.State)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	var f bucketsFile
	if err == nil {
		err = json.Unmarshal(b, &f)
	}
	if err != nil {
		m.log.Warn("buckets: the state file is unreadable: starting from term 0, not drained", "file", m.paths.State, "err", err)
		return
	}
	m.t.term, m.t.drained = f.Term, f.Drained
	for i, a := range m.addrs {
		m.t.b[i].placed = slices.Contains(f.Placed, a.String())
		m.t.b[i].term = f.Terms[a.String()]
	}
}

// saveState writes the state file atomically. A term must be on disk
// before a stub carries it.
func (m *Manager) saveState() error {
	f := bucketsFile{Term: m.t.term, Drained: m.t.drained, Terms: map[string]uint64{}}
	for i, bt := range m.t.b {
		if bt.placed {
			f.Placed = append(f.Placed, m.addrs[i].String())
		}
		if bt.held {
			f.Terms[m.addrs[i].String()] = bt.term
		}
	}
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(m.paths.State), 0o700); err != nil {
		return err
	}
	tmp := m.paths.State + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.paths.State)
}

// initFromHost takes over what the host holds. A node that was serving
// (the marker is there and the unit runs) keeps its bucket addresses: a
// restarted controller must not drop a single call. Anything else holds
// nothing: its bucket addresses come off and every bucket goes into the
// guard.
func (m *Manager) initFromHost(ctx context.Context) {
	m.t.inited = true
	now := m.now()
	m.t.started = now
	m.loadState()
	_, err := os.Stat(m.paths.Serving)
	serving := err == nil && m.unitActive(ctx, m.b.Serving.Unit)
	all, aerr := m.allAddrs()
	if aerr != nil {
		m.log.Warn("buckets: listing the addresses at the start", "err", aerr)
	}
	var keep, drop []int
	for i, a := range m.addrs {
		if !hasPrefix(all[m.b.LinkName(i)], a) {
			continue
		}
		if serving {
			keep = append(keep, i)
		} else {
			drop = append(drop, i)
		}
	}
	for _, i := range keep {
		bt := &m.t.b[i]
		bt.held, bt.heldSince = true, now
		if bt.term == 0 {
			bt.term = m.t.term
		}
	}
	if serving {
		m.t.serving = servingState{phase: phaseStarting, since: now}
		m.log.Info("buckets: resuming: the node serves", "held", m.addrStrings(keep), "term", m.t.term)
	}
	if err := m.writeGuard(ctx, true); err != nil {
		m.t.fault = "the bucket guard cannot be written: " + err.Error()
	}
	if len(drop) > 0 {
		m.log.Warn("buckets: bucket addresses on a node that does not serve: removing them", "addresses", m.addrStrings(drop))
		m.removeAddresses(ctx, drop)
	}
	m.t.started = now
}

func hasPrefix(ps []netip.Prefix, a netip.Addr) bool {
	for _, p := range ps {
		if p.Addr() == a {
			return true
		}
	}
	return false
}

// noteReleased records a Released signal for bucket i.
func (m *Manager) noteReleased(i int, now time.Time, reason string) {
	m.t.relSeq++
	m.t.released = append(m.t.released, releasedNote{i: i, seq: m.t.relSeq, at: now, reason: reason})
	m.t.b[i].releasedAt = now
}

// MoveRecord is a bucket's last change of holder. Reason is in the event
// feed's words (handback, operator, drain, restart, rebalance, failover,
// conflict); Detail is the rule that moved it, in words.
type MoveRecord struct {
	At     time.Time `json:"at"`
	From   string    `json:"from"`
	To     string    `json:"to"`
	Reason string    `json:"reason"`
	Detail string    `json:"detail,omitempty"`
}

// moveRecordReason puts the rule that moved a bucket in the feed's words: a
// move one node ran by its reason, any other change of holder a failover
// (the peer was not routed, silent, not serving, or released it for a
// fault), a dual announcement a conflict.
func moveRecordReason(why string) string {
	if r, ok := strings.CutPrefix(why, "released by the peer ("); ok {
		why = strings.TrimSuffix(r, ")")
	}
	if slices.Contains(peerMoveReasons, why) {
		r, _ := moveEventReason(why)
		return r
	}
	if why == "conflict" {
		return "conflict"
	}
	return "failover"
}

func (r MoveRecord) String() string {
	return fmt.Sprintf("%s to %s (%s)", r.From, r.To, r.Reason)
}
