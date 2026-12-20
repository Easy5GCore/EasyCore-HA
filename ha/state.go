package ha

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// persisted is what survives a restart of the controller and of the node
// (StateFile). The role itself does not: a node always boots as standby,
// and a restarted controller finds an active node by its marker under /run.
type persisted struct {
	// Term counts promotions in the pair: a promotion takes
	// max(own, PeerTerm, a plausible LSDB-derived term) + 1, written
	// before anything else of the promotion happens. The active node's
	// floating cost is FloatingCost(Term).
	Term uint64 `json:"term"`
	// PeerTerm is the highest term heard from the peer in any role (an
	// aborted promotion's included): it only raises the next term.
	PeerTerm uint64 `json:"peer_term,omitempty"`
	// ServedTerm is the newest term known to have served: this node's own
	// while active, the peer's heard ACTIVE, or carried by the peer's
	// floating stubs while it was unheard. It is the "newest known term"
	// of the data-term rule.
	ServedTerm uint64 `json:"served_term,omitempty"`
	// DataTerm is the newest term whose data this node holds in full. A
	// node whose DataTerm is below ServedTerm is not eligible until a
	// re-seed or a caught-up replication from the active of the newer
	// term.
	DataTerm uint64 `json:"data_term,omitempty"`
	// ReleasedAt is the term in which this node, as the active, released
	// cleanly (writes stopped): the first peer heard ACTIVE in a later
	// term took over from this node's data, so DataTerm follows it.
	ReleasedAt uint64 `json:"released_at,omitempty"`
	// LastActive: this node was the active one most recently.
	LastActive bool `json:"last_active"`
	// Maintenance is the pair's maintenance mode, MaintVer its version,
	// MaintSince when it was turned on (wall clock).
	Maintenance bool      `json:"maintenance"`
	MaintVer    uint64    `json:"maintenance_version"`
	MaintSince  time.Time `json:"maintenance_since,omitzero"`
	// HealthDemotion is when this node last demoted itself for health
	// (D4): reported to the peer for FlapHold.
	HealthDemotion time.Time `json:"health_demotion,omitzero"`
	// NeedReseed is an open re-seed request (an id), sent in the
	// heartbeats until the active peer reports it done (PeerReseeded on
	// the active side).
	NeedReseed   uint64 `json:"need_reseed,omitempty"`
	PeerReseeded uint64 `json:"peer_reseeded,omitempty"`
	// AskedReseed is the active peer's last operator re-seed ask this
	// node acted on (operator.go).
	AskedReseed uint64 `json:"asked_reseed,omitempty"`
	// Unseeded: this node joined the pair and the active node has not
	// seeded its databases yet. It never promotes.
	Unseeded bool `json:"unseeded,omitempty"`
	// PeerRestart are the peer's last reported GTP-C restart counters by
	// NF, kept across restarts (plan 5.7).
	PeerRestart map[string]uint8 `json:"peer_restart,omitempty"`
	// Boots is the softdog's boot record (the reboot-loop guard).
	Boots []bootRecord `json:"boots,omitempty"`
}

// bootRecord is one boot in which the controller armed the softdog.
type bootRecord struct {
	Boot  string    `json:"boot"`
	At    time.Time `json:"at"`
	Clean bool      `json:"clean"` // the controller stopped cleanly (magic close)
}

func loadState(path string) (persisted, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return persisted{}, nil
	}
	if err != nil {
		return persisted{}, err
	}
	var p persisted
	if err := json.Unmarshal(b, &p); err != nil {
		return persisted{}, fmt.Errorf("%s: %w", path, err)
	}
	return p, nil
}

func saveState(path string, p persisted) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(path, append(b, '\n'), 0o600, -1)
}

// NewSeedRequest returns a re-seed request id: it travels in the
// heartbeats' NeedReseed until the active node reports it done.
func NewSeedRequest() uint64 {
	var b [2]byte
	_, _ = rand.Read(b[:])
	return uint64(time.Now().Unix())<<16 | uint64(binary.BigEndian.Uint16(b[:]))
}

// StateSummary is what the pairing commands read from the persisted state.
type StateSummary struct {
	Exists     bool
	Term       uint64
	DataTerm   uint64
	LastActive bool
	Unseeded   bool
	NeedReseed uint64
}

// ReadState reads the persisted state at path (default StateFile).
func ReadState(path string) (StateSummary, error) {
	if path == "" {
		path = StateFile
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return StateSummary{}, nil
	}
	p, err := loadState(path)
	if err != nil {
		return StateSummary{}, err
	}
	return StateSummary{Exists: true, Term: p.Term, DataTerm: p.DataTerm, LastActive: p.LastActive, Unseeded: p.Unseeded, NeedReseed: p.NeedReseed}, nil
}

// InitAdopted writes the state of a single node converted into node a of a
// pair while it keeps serving: term 1, served and data term 1, the last
// active node. With the active marker in place the controller resumes as
// active. A state that already has a term is left alone (changed false).
func InitAdopted(path string) (changed bool, err error) {
	if path == "" {
		path = StateFile
	}
	cur, err := loadState(path)
	if err != nil {
		return false, err
	}
	if cur.Term > 0 {
		return false, nil
	}
	cur.Term, cur.ServedTerm, cur.DataTerm, cur.LastActive = 1, 1, 1, true
	cur.Unseeded = false
	return true, saveState(path, cur)
}

// InitJoining writes the state of a node that joins a pair: no term,
// unseeded, with a seed request for the active node. An existing state is
// left alone (changed false): a node that already belongs to the pair
// keeps its term.
func InitJoining(path string) (changed bool, err error) {
	if path == "" {
		path = StateFile
	}
	if _, err := os.Stat(path); err == nil {
		return false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	return true, saveState(path, persisted{Unseeded: true, NeedReseed: NewSeedRequest()})
}
