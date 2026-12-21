// Package filesync copies a fixed set of files from the active node to the
// standby over the pair link (ha0). It is the Follow pass of a product
// without a database, and the file half of one that has one: every Interval
// (30 s) the standby lists the active's manifest, fetches the files whose
// SHA-256 differs from its own and writes them atomically with the same mode.
//
// The set of files is an allowlist both sides are configured with; the
// server never serves anything outside it and the client never writes
// outside it. Files are never deleted: a path that vanished on the active is
// left alone on the standby.
package filesync

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"time"
)

// DefaultInterval is how often a standby runs a pass.
const DefaultInterval = 30 * time.Second

// MaxFileSize bounds one file (configuration files only).
const MaxFileSize = 8 << 20

// Entry describes one file on the active node.
type Entry struct {
	Path   string      `json:"path"`
	SHA256 string      `json:"sha256"`
	Mode   fs.FileMode `json:"mode"`
	Size   int64       `json:"size"`
}

// Source is the active node as the standby sees it.
type Source interface {
	// Manifest lists the allowlisted files that exist on the active.
	Manifest(ctx context.Context) ([]Entry, error)
	// Fetch returns one file's content.
	Fetch(ctx context.Context, path string) ([]byte, error)
}

// Syncer is the standby side.
type Syncer struct {
	Source Source
	// Paths is the allowlist (absolute, clean paths).
	Paths []string
	// Root, when not empty, is prepended to every path on the standby (tests,
	// chroot-style layouts). The active's paths are unchanged.
	Root string
	// OnChange is called after a pass that wrote files, with their paths (a
	// product reloads or re-renders there). Optional.
	OnChange func(ctx context.Context, changed []string) error
	Interval time.Duration
	Log      *slog.Logger
}

// Result is what one pass did.
type Result struct {
	Checked int
	Changed []string
}

func (s *Syncer) log() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.Default()
}

func (s *Syncer) local(p string) string { return filepath.Join(s.Root, p) }

func (s *Syncer) allowed() map[string]bool {
	m := make(map[string]bool, len(s.Paths))
	for _, p := range s.Paths {
		m[filepath.Clean(p)] = true
	}
	return m
}

// Sum is the hex SHA-256 of b.
func Sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Pass runs one sync: it fetches what differs and calls OnChange. A failing
// file does not stop the others; the first error is returned with the
// partial result.
func (s *Syncer) Pass(ctx context.Context) (Result, error) {
	var res Result
	if s.Source == nil {
		return res, errors.New("filesync: no source")
	}
	man, err := s.Source.Manifest(ctx)
	if err != nil {
		return res, fmt.Errorf("filesync: manifest: %w", err)
	}
	allow := s.allowed()
	sort.Slice(man, func(i, j int) bool { return man[i].Path < man[j].Path })
	var first error
	for _, e := range man {
		p := filepath.Clean(e.Path)
		if !allow[p] {
			s.log().Warn("filesync: the active offered a path outside the allowlist", "path", e.Path)
			continue
		}
		res.Checked++
		cur, rerr := os.ReadFile(s.local(p))
		if rerr == nil && Sum(cur) == e.SHA256 {
			if st, err := os.Stat(s.local(p)); err == nil && st.Mode().Perm() != e.Mode.Perm() {
				_ = os.Chmod(s.local(p), e.Mode.Perm())
			}
			continue
		}
		if rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
			first = keep(first, fmt.Errorf("filesync: read %s: %w", p, rerr))
			continue
		}
		b, err := s.Source.Fetch(ctx, p)
		if err != nil {
			first = keep(first, fmt.Errorf("filesync: fetch %s: %w", p, err))
			continue
		}
		if Sum(b) != e.SHA256 {
			// The file changed between the manifest and the fetch: the next
			// pass takes it.
			s.log().Info("filesync: file changed during the pass; next pass takes it", "path", p)
			continue
		}
		if err := writeAtomic(s.local(p), b, e.Mode.Perm()); err != nil {
			first = keep(first, fmt.Errorf("filesync: write %s: %w", p, err))
			continue
		}
		res.Changed = append(res.Changed, p)
	}
	if len(res.Changed) > 0 {
		s.log().Info("filesync: files updated from the active", "files", len(res.Changed))
		if s.OnChange != nil {
			if err := s.OnChange(ctx, res.Changed); err != nil {
				first = keep(first, fmt.Errorf("filesync: change hook: %w", err))
			}
		}
	}
	return res, first
}

func keep(first, err error) error {
	if first == nil {
		return err
	}
	return first
}

// Run passes every Interval until ctx ends. A failed pass is logged and
// retried at the next tick.
func (s *Syncer) Run(ctx context.Context) {
	iv := s.Interval
	if iv <= 0 {
		iv = DefaultInterval
	}
	t := time.NewTicker(iv)
	defer t.Stop()
	for {
		if _, err := s.Pass(ctx); err != nil {
			s.log().Warn("filesync pass failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func writeAtomic(path string, b []byte, mode fs.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".filesync-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
