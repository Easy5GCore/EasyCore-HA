// Package filesync copies a fixed set of files from the active node to the
// standby over the pair link (ha0). It is the Follow pass of a product
// without a database, and the file half of one that has one: every Interval
// (30 s) the standby lists the active's manifest, fetches the files whose
// SHA-256 differs from its own and writes them atomically with the same mode
// and owner.
//
// What is synced is an allowlist both sides are configured with: single
// files (Paths) and directory trees (Trees). The server never serves anything
// outside it, follows no symbolic link and serves regular files only; the
// client never writes outside it. A single file that vanished on the active
// is left alone on the standby. A file inside a tree that vanished on the
// active is moved to a dated trash folder on the standby (TrashDir), never
// deleted outright, and a pass that would move more than max(10 files, 20 %)
// of a tree's files is refused (ErrMassDelete): an unmounted or emptied
// spool on the active must not empty the standby's copy.
//
// Snapshots: a path listed in Server.Snapshots is read through its function
// (an SQLite online backup, for example), so the standby gets a consistent
// copy of a file the active keeps writing. The manifest's sum is the
// snapshot's; the server keeps the snapshot for the fetch that follows.
//
// Authentication: the product mounts the server on its pair-link listener
// only. Server.Token, when set, must be sent as a bearer token (Token derives
// one from the pair key); the wire carries no other secret.
package filesync

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Version is the wire format of the manifest.
const Version = 2

// DefaultInterval is how often a standby runs a pass.
const DefaultInterval = 30 * time.Second

// DefaultMaxFileSize bounds one file when the side sets no MaxSize.
const DefaultMaxFileSize = 8 << 20

// MaxFileSize is kept for v0.1.0 callers: DefaultMaxFileSize.
const MaxFileSize = DefaultMaxFileSize

// Deletion guard: a pass moves at most max(MassDeleteMin files,
// MassDeleteFraction of the tree's files on the standby) to the trash.
const (
	MassDeleteMin      = 10
	MassDeleteFraction = 0.2
)

// TrashKeep is how long trashed files are kept.
const TrashKeep = 30 * 24 * time.Hour

// ErrMassDelete means a pass refused to move a large part of a tree to the
// trash; the product alerts. Nothing of that tree was moved.
var ErrMassDelete = errors.New("filesync: the active lists far fewer files in a tree than the standby has; nothing was deleted")

// ErrReleaseDiffers means the two nodes run different releases of the
// product (a rolling upgrade is half done): the pass copied nothing. The
// files a release renders differ between releases, so copying them would
// put the files the upgraded node just wrote back to the other release's.
// The passes copy again once both nodes run the same release.
var ErrReleaseDiffers = errors.New("filesync: the nodes run different releases; nothing is copied until they run the same one")

// Entry describes one file or directory on the active node.
type Entry struct {
	Path   string      `json:"path"`
	SHA256 string      `json:"sha256,omitempty"`
	Mode   fs.FileMode `json:"mode"`
	Size   int64       `json:"size"`
	// Owner and Group are names (UIDs differ between installs); "" when the
	// active cannot name them (the standby then keeps root).
	Owner string `json:"owner,omitempty"`
	Group string `json:"group,omitempty"`
	// Dir: a directory inside a tree (or a tree's root).
	Dir bool `json:"dir,omitempty"`
	// Tree is the tree root the entry belongs to ("" for a single file).
	Tree string `json:"tree,omitempty"`
	// Snapshot: the content is a consistent snapshot (SQLite): the standby
	// removes the database's stale -wal and -shm files when it writes it.
	Snapshot bool `json:"snapshot,omitempty"`
}

// Manifest is the active's list.
type Manifest struct {
	Version int     `json:"version"`
	Entries []Entry `json:"entries"`
	// Trees lists the trees that exist on the active (a tree missing there
	// is never cleaned on the standby).
	Trees []string `json:"trees"`
	// Release is the product release the active runs (Server.Release; empty
	// when the active does not say).
	Release string `json:"release,omitempty"`
}

// Source is the active node as the standby sees it.
type Source interface {
	// Manifest lists the allowlisted files that exist on the active.
	Manifest(ctx context.Context) (Manifest, error)
	// Fetch returns one file's content; sum is the manifest's sum of it
	// (the server serves a kept snapshot by it).
	Fetch(ctx context.Context, path, sum string) ([]byte, error)
}

// Syncer is the standby side.
type Syncer struct {
	Source Source
	// Paths are single files, Trees directory trees (absolute, clean).
	Paths []string
	Trees []string
	// Root, when not empty, is prepended to every path on the standby
	// (tests, chroot-style layouts). The active's paths are unchanged.
	Root string
	// TrashDir receives what vanished from a tree on the active:
	// <TrashDir>/<UTC time>/<path>. Empty: tree files are never removed.
	TrashDir string
	// MaxSize bounds one file (DefaultMaxFileSize when 0).
	MaxSize int64
	// Release, when set, is the product release this node runs: a pass
	// copies nothing while the active's manifest names another one
	// (ErrReleaseDiffers). Unset: every pass copies, whatever the active runs.
	Release func() string
	// OnChange is called after a pass that wrote or trashed files, with
	// their paths (a product reloads or re-renders there). Optional.
	OnChange func(ctx context.Context, changed []string) error
	Interval time.Duration
	Log      *slog.Logger
	// Now is the clock (time.Now when nil).
	Now func() time.Time
	// chown is os.Lchown (tests replace it).
	chown func(path string, uid, gid int) error
}

// Result is what one pass did.
type Result struct {
	Checked int
	Changed []string
	Trashed []string
	// Refused lists trees whose deletions the guard refused.
	Refused []string
}

func orUnknown(r string) string {
	if r == "" {
		return "an unknown release"
	}
	return strconv.Quote(r)
}

func (s *Syncer) log() *slog.Logger {
	if s.Log != nil {
		return s.Log
	}
	return slog.Default()
}

func (s *Syncer) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Syncer) local(p string) string { return filepath.Join(s.Root, p) }

func (s *Syncer) maxSize() int64 {
	if s.MaxSize > 0 {
		return s.MaxSize
	}
	return DefaultMaxFileSize
}

// Sum is the hex SHA-256 of b.
func Sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Token is the bearer token of a pair's file sync, derived from the pair key
// (the key itself never goes on the wire).
func Token(pairKey []byte) string {
	m := hmac.New(sha256.New, pairKey)
	m.Write([]byte("easycore-ha filesync v2"))
	return hex.EncodeToString(m.Sum(nil))
}

// allow is a configured allowlist.
type allow struct {
	files map[string]bool
	trees []string
}

func newAllow(paths, trees []string) allow {
	a := allow{files: map[string]bool{}}
	for _, p := range paths {
		a.files[filepath.Clean(p)] = true
	}
	for _, t := range trees {
		a.trees = append(a.trees, filepath.Clean(t))
	}
	sort.Strings(a.trees)
	return a
}

// tree is the tree p lies in ("" if none). p must be clean and absolute.
func (a allow) tree(p string) string {
	for _, t := range a.trees {
		if p == t || strings.HasPrefix(p, t+"/") {
			return t
		}
	}
	return ""
}

// ok reports whether p is allowlisted: a single file, or inside a tree.
func (a allow) ok(p string) bool {
	if !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.Contains(p, "\x00") {
		return false
	}
	return a.files[p] || a.tree(p) != ""
}

// Pass runs one sync: it fetches what differs, trashes what vanished from a
// tree and calls OnChange. A failing file does not stop the others; the
// first error is returned with the partial result (ErrMassDelete when a
// tree's deletions were refused).
func (s *Syncer) Pass(ctx context.Context) (Result, error) {
	var res Result
	if s.Source == nil {
		return res, errors.New("filesync: no source")
	}
	man, err := s.Source.Manifest(ctx)
	if err != nil {
		return res, fmt.Errorf("filesync: manifest: %w", err)
	}
	if man.Version != Version {
		return res, fmt.Errorf("filesync: the active speaks manifest version %d, this node %d", man.Version, Version)
	}
	if s.Release != nil {
		if mine := s.Release(); mine != man.Release {
			return res, fmt.Errorf("%w (the active runs %s, this node %s)", ErrReleaseDiffers, orUnknown(man.Release), orUnknown(mine))
		}
	}
	al := newAllow(s.Paths, s.Trees)
	entries := man.Entries
	// Directories first (parents before children), then files.
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Dir != entries[j].Dir {
			return entries[i].Dir
		}
		return entries[i].Path < entries[j].Path
	})
	var first error
	listed := map[string]bool{}
	for _, e := range entries {
		p := filepath.Clean(e.Path)
		if !al.ok(p) || p != e.Path {
			s.log().Warn("filesync: the active offered a path outside the allowlist", "path", e.Path)
			continue
		}
		listed[p] = true
		if e.Dir {
			if al.tree(p) == "" {
				continue
			}
			if err := s.ensureDir(p, e); err != nil {
				first = keep(first, err)
			}
			continue
		}
		res.Checked++
		if e.Size > s.maxSize() {
			first = keep(first, fmt.Errorf("filesync: %s: %d bytes, over the limit of %d", p, e.Size, s.maxSize()))
			continue
		}
		cur, rerr := s.readLocal(p)
		if rerr == nil && Sum(cur) == e.SHA256 {
			s.fixMeta(p, e)
			continue
		}
		if rerr != nil && !errors.Is(rerr, fs.ErrNotExist) {
			first = keep(first, fmt.Errorf("filesync: read %s: %w", p, rerr))
			continue
		}
		b, err := s.Source.Fetch(ctx, p, e.SHA256)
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
		if err := s.writeFile(p, b, e); err != nil {
			first = keep(first, fmt.Errorf("filesync: write %s: %w", p, err))
			continue
		}
		res.Changed = append(res.Changed, p)
	}
	if s.TrashDir != "" {
		present := map[string]bool{}
		for _, t := range man.Trees {
			present[filepath.Clean(t)] = true
		}
		for _, t := range al.trees {
			if !present[t] {
				continue // missing on the active: never cleaned here
			}
			trashed, err := s.cleanTree(t, listed)
			res.Trashed = append(res.Trashed, trashed...)
			if errors.Is(err, ErrMassDelete) {
				res.Refused = append(res.Refused, t)
			}
			if err != nil {
				first = keep(first, err)
			}
		}
		s.pruneTrash()
	}
	if n := len(res.Changed) + len(res.Trashed); n > 0 {
		s.log().Info("filesync: files updated from the active", "written", len(res.Changed), "trashed", len(res.Trashed))
		if s.OnChange != nil {
			if err := s.OnChange(ctx, append(append([]string{}, res.Changed...), res.Trashed...)); err != nil {
				first = keep(first, fmt.Errorf("filesync: change hook: %w", err))
			}
		}
	}
	return res, first
}

// readLocal reads a regular file without following a symbolic link at the
// path itself.
func (s *Syncer) readLocal(p string) ([]byte, error) {
	st, err := os.Lstat(s.local(p))
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("not a regular file (%s)", st.Mode().Type())
	}
	return os.ReadFile(s.local(p))
}

// ids resolves an entry's owner and group on this node; unknown names give
// root (systemd chowns a DynamicUser's state directory at start).
func ids(e Entry) (int, int) {
	uid, gid := 0, 0
	if e.Owner != "" {
		if u, err := user.Lookup(e.Owner); err == nil {
			uid, _ = strconv.Atoi(u.Uid)
		}
	}
	if e.Group != "" {
		if g, err := user.LookupGroup(e.Group); err == nil {
			gid, _ = strconv.Atoi(g.Gid)
		}
	}
	return uid, gid
}

func (s *Syncer) doChown(path string, e Entry) error {
	if e.Owner == "" && e.Group == "" {
		return nil
	}
	uid, gid := ids(e)
	ch := s.chown
	if ch == nil {
		if os.Geteuid() != 0 {
			return nil // only root can give files away
		}
		ch = os.Lchown
	}
	return ch(path, uid, gid)
}

// fixMeta brings an unchanged file's mode and owner in line.
func (s *Syncer) fixMeta(p string, e Entry) {
	full := s.local(p)
	if st, err := os.Lstat(full); err == nil && st.Mode().Perm() != e.Mode.Perm() {
		_ = os.Chmod(full, e.Mode.Perm())
	}
	if st, err := os.Lstat(full); err == nil {
		if sys, ok := st.Sys().(*syscall.Stat_t); ok {
			uid, gid := ids(e)
			if (e.Owner != "" || e.Group != "") && (int(sys.Uid) != uid || int(sys.Gid) != gid) {
				_ = s.doChown(full, e)
			}
		}
	}
}

func (s *Syncer) ensureDir(p string, e Entry) error {
	full := s.local(p)
	st, err := os.Lstat(full)
	switch {
	case err == nil && st.IsDir():
		if st.Mode().Perm() != e.Mode.Perm() {
			_ = os.Chmod(full, e.Mode.Perm())
		}
		return nil
	case err == nil:
		return fmt.Errorf("filesync: %s exists and is not a directory", p)
	case !errors.Is(err, fs.ErrNotExist):
		return err
	}
	if err := os.MkdirAll(full, 0o755); err != nil {
		return err
	}
	if err := os.Chmod(full, e.Mode.Perm()); err != nil {
		return err
	}
	return s.doChown(full, e)
}

// writeFile writes a fetched file atomically with the entry's mode and
// owner; a snapshot also removes the database's stale -wal and -shm (SQLite
// would replay a foreign write-ahead log onto the new file).
func (s *Syncer) writeFile(p string, b []byte, e Entry) error {
	full := s.local(p)
	if err := writeAtomic(full, b, e.Mode.Perm(), func(tmp string) error { return s.doChown(tmp, e) }); err != nil {
		return err
	}
	if e.Snapshot {
		for _, x := range []string{"-wal", "-shm", "-journal"} {
			if err := os.Remove(full + x); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
	}
	return nil
}

// cleanTree moves the files of tree t that the active did not list to the
// trash, unless that is too many.
func (s *Syncer) cleanTree(t string, listed map[string]bool) ([]string, error) {
	var have, gone []string
	root := s.local(t)
	err := filepath.WalkDir(root, func(full string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		if !d.Type().IsRegular() {
			return nil // directories stay; links and devices are not ours
		}
		p := full
		if s.Root != "" {
			rel, err := filepath.Rel(s.Root, full)
			if err != nil {
				return err
			}
			p = filepath.Clean("/" + rel)
		}
		if strings.HasPrefix(filepath.Base(p), ".filesync-") {
			return nil // a write in progress
		}
		have = append(have, p)
		if !listed[p] {
			gone = append(gone, p)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("filesync: walk %s: %w", t, err)
	}
	if len(gone) == 0 {
		return nil, nil
	}
	limit := max(MassDeleteMin, int(float64(len(have))*MassDeleteFraction))
	if len(gone) > limit {
		s.log().Error("filesync: refused to trash files the active no longer lists", "tree", t, "would_trash", len(gone), "of", len(have))
		return nil, fmt.Errorf("%w (%s: %d of %d files)", ErrMassDelete, t, len(gone), len(have))
	}
	stamp := s.now().UTC().Format("20060102T150405Z")
	var out []string
	for _, p := range gone {
		dst := filepath.Join(s.local(s.TrashDir), stamp, p)
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return out, err
		}
		if err := os.Rename(s.local(p), dst); err != nil {
			return out, fmt.Errorf("filesync: trash %s: %w", p, err)
		}
		out = append(out, p)
	}
	return out, nil
}

// pruneTrash removes trash folders older than TrashKeep.
func (s *Syncer) pruneTrash() {
	dir := s.local(s.TrashDir)
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	cut := s.now().UTC().Add(-TrashKeep)
	for _, e := range ents {
		t, err := time.Parse("20060102T150405Z", e.Name())
		if err != nil || !e.IsDir() || !t.Before(cut) {
			continue
		}
		_ = os.RemoveAll(filepath.Join(dir, e.Name()))
	}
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

func writeAtomic(path string, b []byte, mode fs.FileMode, owner func(tmp string) error) error {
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
	if owner != nil {
		if err := owner(tmp); err != nil {
			return err
		}
	}
	return os.Rename(tmp, path)
}
