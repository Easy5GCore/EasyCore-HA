package release

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// Store is the bookkeeping of a node's releases, under one root such as
// /var/lib/<product>/releases. Each staged release is a directory named by its
// version; state.json records which version is installed and which was
// installed before it. All methods are safe for concurrent use in one process;
// the state file is replaced atomically so a crash never leaves half of it.
type Store struct {
	Root string
	mu   sync.Mutex
}

// State is state.json.
type State struct {
	Installed string    `json:"installed,omitempty"`
	Previous  string    `json:"previous,omitempty"`
	Updated   time.Time `json:"updated"`
	History   []Event   `json:"history,omitempty"`
	// Staged holds the trust each staged release was accepted with.
	Staged map[string]Trust `json:"staged,omitempty"`
}

// Trust is how a staged release was accepted.
type Trust struct {
	SHA256   string    `json:"sha256"`
	SignedBy string    `json:"signed_by,omitempty"`
	Pinned   bool      `json:"pinned,omitempty"`
	StagedAt time.Time `json:"staged_at"`
}

// Event is one history line.
type Event struct {
	At      time.Time `json:"at"`
	Action  string    `json:"action"` // staged, installed, rolled-back, deleted
	Version string    `json:"version"`
}

// Status of a release in a listing.
const (
	StatusStaged    = "staged"
	StatusInstalled = "installed"
	StatusPrevious  = "previous"
)

// Entry is one row of GET /system/releases.
type Entry struct {
	Version  string    `json:"version"`
	Status   string    `json:"status"`
	SHA256   string    `json:"sha256,omitempty"`
	SignedBy string    `json:"signed_by,omitempty"`
	Pinned   bool      `json:"pinned,omitempty"`
	StagedAt time.Time `json:"staged_at,omitzero"`
	Manifest *Manifest `json:"manifest,omitempty"`
}

// Errors.
var (
	ErrNotFound  = errors.New("no such release")
	ErrInUse     = errors.New("the installed and the previous release cannot be deleted")
	ErrNoPrev    = errors.New("there is no previous release to roll back to")
	ErrNotStaged = errors.New("that release is not staged")
)

func (s *Store) statePath() string { return filepath.Join(s.Root, "state.json") }

// Dir is the directory of a version, validated as a plain name.
func (s *Store) Dir(version string) (string, error) {
	if err := ValidVersion(version); err != nil {
		return "", err
	}
	return filepath.Join(s.Root, version), nil
}

func (s *Store) load() (State, error) {
	var st State
	b, err := os.ReadFile(s.statePath())
	if errors.Is(err, os.ErrNotExist) {
		return st, nil
	}
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return st, fmt.Errorf("%s: %w", s.statePath(), err)
	}
	return st, nil
}

func (s *Store) save(st State) error {
	if err := os.MkdirAll(s.Root, 0o755); err != nil {
		return err
	}
	st.Updated = time.Now().UTC()
	if len(st.History) > 100 {
		st.History = st.History[len(st.History)-100:]
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.Root, ".state-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	// CreateTemp makes 0600; the releases dir is root-owned and the products'
	// API servers (not root) must read state.json, so it is world-readable.
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), s.statePath())
}

// State returns a copy of the bookkeeping.
func (s *Store) State() (State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.load()
}

// RecordStaged notes a release Stage accepted.
func (s *Store) RecordStaged(st *Staged) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	state, err := s.load()
	if err != nil {
		return err
	}
	if state.Staged == nil {
		state.Staged = map[string]Trust{}
	}
	now := time.Now().UTC()
	state.Staged[st.Manifest.Version] = Trust{SHA256: st.SHA256, SignedBy: st.SignedBy, Pinned: st.Pinned, StagedAt: now}
	state.History = append(state.History, Event{now, "staged", st.Manifest.Version})
	return s.save(state)
}

// MarkInstalled records a finished install: the old installed version becomes
// the previous one. Installing the version that is already installed changes
// nothing. The release must be staged (its directory exists).
func (s *Store) MarkInstalled(version string) error {
	d, err := s.Dir(version)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := os.Stat(d); err != nil {
		return ErrNotStaged
	}
	state, err := s.load()
	if err != nil {
		return err
	}
	if state.Installed == version {
		return nil
	}
	state.Previous, state.Installed = state.Installed, version
	state.History = append(state.History, Event{time.Now().UTC(), "installed", version})
	return s.save(state)
}

// RollbackTarget is the version a rollback reinstalls.
func (s *Store) RollbackTarget() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state, err := s.load()
	if err != nil {
		return "", err
	}
	if state.Previous == "" {
		return "", ErrNoPrev
	}
	d, _ := s.Dir(state.Previous)
	if _, err := os.Stat(d); err != nil {
		return "", fmt.Errorf("%w: %s is no longer on disk", ErrNoPrev, state.Previous)
	}
	return state.Previous, nil
}

// MarkRolledBack records a finished rollback: the previous release is installed
// again and the one that was installed becomes the previous one, so a second
// rollback goes forward again.
func (s *Store) MarkRolledBack(to string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	state, err := s.load()
	if err != nil {
		return err
	}
	if state.Previous != to {
		return fmt.Errorf("%s is not the previous release", to)
	}
	state.Previous, state.Installed = state.Installed, to
	state.History = append(state.History, Event{time.Now().UTC(), "rolled-back", to})
	return s.save(state)
}

// List returns the releases on disk, newest version first, with the manifest
// of each. A directory whose manifest cannot be read is skipped.
func (s *Store) List() ([]Entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	state, err := s.load()
	if err != nil {
		return nil, err
	}
	ents, err := os.ReadDir(s.Root)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Entry
	for _, e := range ents {
		if !e.IsDir() || ValidVersion(e.Name()) != nil {
			continue
		}
		m, err := ReadManifest(filepath.Join(s.Root, e.Name()))
		if err != nil {
			continue
		}
		t := state.Staged[e.Name()]
		en := Entry{Version: e.Name(), Status: StatusStaged, SHA256: t.SHA256, SignedBy: t.SignedBy, Pinned: t.Pinned, StagedAt: t.StagedAt, Manifest: m}
		switch e.Name() {
		case state.Installed:
			en.Status = StatusInstalled
		case state.Previous:
			en.Status = StatusPrevious
		}
		out = append(out, en)
	}
	sort.Slice(out, func(i, j int) bool { return Compare(out[i].Version, out[j].Version) > 0 })
	return out, nil
}

// Delete removes a staged release. The installed and the previous releases are
// refused.
func (s *Store) Delete(version string) error {
	d, err := s.Dir(version)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	state, err := s.load()
	if err != nil {
		return err
	}
	if version == state.Installed || version == state.Previous {
		return ErrInUse
	}
	if _, err := os.Lstat(d); err != nil {
		return ErrNotFound
	}
	if err := removeAll(d); err != nil {
		return err
	}
	delete(state.Staged, version)
	state.History = append(state.History, Event{time.Now().UTC(), "deleted", version})
	return s.save(state)
}
