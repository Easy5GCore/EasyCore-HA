package ha

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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
