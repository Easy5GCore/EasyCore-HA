package epdg

import (
	"crypto/rand"
	"encoding/hex"
	"sync"
	"time"
)

// The bucket event feed (easycore-ha buckets events): what happened to the
// buckets, for EasyManager's history. It lives in memory (a ring of
// eventRingSize); BootID names the controller instance, so a reader that
// sees it change starts again from 0 (seq restarts with it).

const (
	eventRingSize = 10000
	// EventsLimit is the most events one read returns.
	EventsLimit = 10000
)

// Event types.
const (
	EventAdopt    = "bucket_adopt"
	EventRelease  = "bucket_release"
	EventMove     = "bucket_move"
	EventConflict = "conflict"
	EventPinned   = "pinned"
	EventWeights  = "weight_change"
)

// Event is one entry of the feed. Fields not of its type are left out.
type Event struct {
	Seq     uint64    `json:"seq"`
	At      time.Time `json:"at"`
	Type    string    `json:"type"`
	Node    string    `json:"node"`
	Address string    `json:"address,omitempty"`
	// bucket_move: From, To, Reason (handback, operator, drain, failover,
	// restart, rebalance), Force, Released and SkippedCalls (SAs released
	// and left alone for their calls), DurationMs (from the first refused
	// IKE_SA_INIT to the target's announce).
	From         string `json:"from,omitempty"`
	To           string `json:"to,omitempty"`
	Reason       string `json:"reason,omitempty"`
	Force        bool   `json:"force,omitempty"`
	Released     *int   `json:"released,omitempty"`
	SkippedCalls *int   `json:"skipped_calls,omitempty"`
	DurationMs   *int64 `json:"duration_ms,omitempty"`
	// bucket_adopt: Reason (failover, with From the node it came from;
	// the reason of a move the peer ran, with From; start: no node held
	// it), Detail (the rule, in words), Term and Cost. bucket_release:
	// Reason (handback, operator, drain, restart, rebalance, serving-down,
	// conflict, fault, address lost, adopt failed).
	Detail string `json:"detail,omitempty"`
	Term   uint64 `json:"term,omitempty"`
	Cost   int    `json:"cost,omitempty"`
	// conflict: Cost (this node's), PeerCost, Action (drop or keep).
	PeerCost int    `json:"peer_cost,omitempty"`
	Action   string `json:"action,omitempty"`
	// pinned: Until, Moves (holder changes in the flap window).
	Until *time.Time `json:"until,omitempty"`
	Moves int        `json:"moves,omitempty"`
	// weight_change: the weights and the preferred nodes ("abab") before
	// and after.
	OldWeights   *Weights `json:"old_weights,omitempty"`
	NewWeights   *Weights `json:"new_weights,omitempty"`
	OldPreferred string   `json:"old_preferred,omitempty"`
	NewPreferred string   `json:"new_preferred,omitempty"`
}

// EventsPage is one read of the feed: Next is the seq to read after.
type EventsPage struct {
	Mode   string  `json:"mode,omitempty"`
	BootID string  `json:"boot_id"`
	Next   uint64  `json:"next"`
	Events []Event `json:"events"`
}

type eventRing struct {
	mu   sync.Mutex
	boot string
	seq  uint64
	buf  []Event
}

func newEventRing() *eventRing {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return &eventRing{boot: hex.EncodeToString(b)}
}

func (r *eventRing) add(e Event) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seq++
	e.Seq, e.At = r.seq, e.At.UTC()
	r.buf = append(r.buf, e)
	if len(r.buf) > eventRingSize {
		r.buf = append(r.buf[:0:0], r.buf[len(r.buf)-eventRingSize:]...)
	}
}

// after returns up to limit events with a seq above after.
func (r *eventRing) after(after uint64, limit int) EventsPage {
	r.mu.Lock()
	defer r.mu.Unlock()
	if limit <= 0 || limit > EventsLimit {
		limit = EventsLimit
	}
	p := EventsPage{BootID: r.boot, Next: min(after, r.seq), Events: []Event{}}
	for _, e := range r.buf {
		if e.Seq <= after {
			continue
		}
		if len(p.Events) == limit {
			break
		}
		p.Events = append(p.Events, e)
		p.Next = e.Seq
	}
	return p
}

// Events reads the feed.
func (m *Manager) Events(after uint64, limit int) EventsPage {
	p := m.events.after(after, limit)
	p.Mode = ModeDualActive
	return p
}

func (m *Manager) emit(e Event) {
	e.Node = string(m.selfID())
	if e.At.IsZero() {
		e.At = m.now()
	}
	m.events.add(e)
}

func intPtr(v int) *int { return &v }

// moveEventReason is the feed's name of a move reason.
func moveEventReason(r string) (string, bool) {
	switch r {
	case reasonForce:
		return "operator", true
	case reasonOperator, reasonHandback, reasonDrain, reasonRestart, reasonRebalance, reasonControl, reasonRetire:
		return r, false
	}
	return r, false
}
