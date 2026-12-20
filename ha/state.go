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
	// Term counts promotions in the pair: a promotion sets it to
	// max(own, peer) + 1.
	Term uint64 `json:"term"`
	// LastActive: this node was the active one most recently.
	LastActive bool `json:"last_active"`
	// Maintenance is the pair's maintenance mode, MaintVer its version.
	Maintenance bool   `json:"maintenance"`
	MaintVer    uint64 `json:"maintenance_version"`
	// Cost is the floating-interface OSPF cost while active.
	Cost int `json:"cost,omitempty"`
	// NeedReseed is set (to the term) whenever this node becomes primary:
	// once it is a standby again its databases are a former primary's and
	// must be rebuilt from the active peer. 0 once the peer re-seeded them.
	NeedReseed uint64 `json:"need_reseed,omitempty"`
	// PeerReseeded is the peer's NeedReseed this node last re-seeded (as
	// the active), echoed in the heartbeats so the peer can clear its flag.
	PeerReseeded uint64 `json:"peer_reseeded,omitempty"`
	// Unseeded: this node joined the pair and the active node has not
	// seeded its databases yet. It never promotes; it clears with
	// NeedReseed once the active node reports the seed done.
	Unseeded bool `json:"unseeded,omitempty"`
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

// NewSeedRequest returns a re-seed request id for a node that was never
// primary (a node that joins, or a standby whose copy cannot follow): it
// travels in the heartbeats' NeedReseed like a former primary's term, and
// is far above any term so the two never meet (terms count promotions).
func NewSeedRequest() uint64 {
	var b [2]byte
	_, _ = rand.Read(b[:])
	return uint64(time.Now().Unix())<<16 | uint64(binary.BigEndian.Uint16(b[:]))
}

// StateSummary is what the pairing commands read from the persisted state.
type StateSummary struct {
	Exists     bool
	Term       uint64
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
	return StateSummary{Exists: true, Term: p.Term, LastActive: p.LastActive, Unseeded: p.Unseeded, NeedReseed: p.NeedReseed}, nil
}

// InitAdopted writes the state of a single node converted into node a of a
// pair while it keeps serving: term 1, the last active node, the normal
// floating cost (no stale LSA of a peer to win over). With the active
// marker in place the controller resumes as active. A state that already
// has a term is left alone (changed false).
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
	cur.Term, cur.LastActive, cur.Cost = 1, true, CostNormal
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
