package filesync

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Server is the active side: an http.Handler a product mounts on its ha0
// listener.
//
//	GET /manifest                    the Manifest as JSON
//	GET /file?path=<abs>&sha256=<s>  one allowlisted file (a kept snapshot by its sum)
//
// With Token set, every request needs "Authorization: Bearer <Token>".
type Server struct {
	// Paths and Trees are the allowlist, the same as the standby's.
	Paths []string
	Trees []string
	// Root mirrors Syncer.Root.
	Root string
	// Token, when not empty, authenticates the standby (Token(pairKey)).
	Token string
	// MaxSize bounds one file (DefaultMaxFileSize when 0): larger files
	// are left out of the manifest with an error in the log.
	MaxSize int64
	// Snapshots read the listed paths through a function that returns a
	// consistent copy (an SQLite online backup) instead of the raw file.
	Snapshots map[string]func(ctx context.Context, path string) ([]byte, error)
	// Release, when set, names the product release this node runs in the
	// manifest (Manifest.Release), for a standby that checks it.
	Release func() string
	// Log is optional.
	Log interface {
		Warn(msg string, args ...any)
	}

	mu    sync.Mutex
	sums  map[string]sumCache  // path -> sum of a regular file (by size and mtime)
	snaps map[string]snapCache // path -> the last snapshot
}

type sumCache struct {
	size  int64
	mtime time.Time
	sum   string
}

type snapCache struct {
	sum  string
	data []byte
	at   time.Time
}

// snapKeep is how long a snapshot is kept for the fetch after its manifest.
const snapKeep = 2 * time.Minute

func (s *Server) maxSize() int64 {
	if s.MaxSize > 0 {
		return s.MaxSize
	}
	return DefaultMaxFileSize
}

func (s *Server) warn(msg string, args ...any) {
	if s.Log != nil {
		s.Log.Warn(msg, args...)
	}
}

func (s *Server) full(p string) string { return filepath.Join(s.Root, p) }

// names are the owner and group names of a file ("" when unknown).
func names(st fs.FileInfo) (string, string) {
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return "", ""
	}
	var o, g string
	if u, err := user.LookupId(strconv.FormatUint(uint64(sys.Uid), 10)); err == nil {
		o = u.Username
	}
	if gr, err := user.LookupGroupId(strconv.FormatUint(uint64(sys.Gid), 10)); err == nil {
		g = gr.Name
	}
	return o, g
}

// sum is a regular file's SHA-256, from the cache while its size and mtime
// are unchanged.
func (s *Server) sum(p string, st fs.FileInfo) (string, error) {
	s.mu.Lock()
	c, ok := s.sums[p]
	s.mu.Unlock()
	if ok && c.size == st.Size() && c.mtime.Equal(st.ModTime()) {
		return c.sum, nil
	}
	b, err := os.ReadFile(s.full(p))
	if err != nil {
		return "", err
	}
	sum := Sum(b)
	s.mu.Lock()
	if s.sums == nil {
		s.sums = map[string]sumCache{}
	}
	s.sums[p] = sumCache{size: st.Size(), mtime: st.ModTime(), sum: sum}
	s.mu.Unlock()
	return sum, nil
}

// snapshot takes a snapshot of p and keeps it for the fetch.
func (s *Server) snapshot(ctx context.Context, p string) (snapCache, error) {
	b, err := s.Snapshots[p](ctx, s.full(p))
	if err != nil {
		return snapCache{}, err
	}
	c := snapCache{sum: Sum(b), data: b, at: time.Now()}
	s.mu.Lock()
	if s.snaps == nil {
		s.snaps = map[string]snapCache{}
	}
	s.snaps[p] = c
	s.mu.Unlock()
	return c, nil
}

// fileEntry describes one regular file (ok false: left out).
func (s *Server) fileEntry(ctx context.Context, p, tree string, st fs.FileInfo) (Entry, bool) {
	o, g := names(st)
	e := Entry{Path: p, Mode: st.Mode().Perm(), Owner: o, Group: g, Tree: tree}
	if _, snap := s.Snapshots[p]; snap {
		c, err := s.snapshot(ctx, p)
		if err != nil {
			s.warn("filesync: snapshot failed; the file is left out of this pass", "path", p, "err", err)
			return e, false
		}
		e.SHA256, e.Size, e.Snapshot = c.sum, int64(len(c.data)), true
	} else {
		sum, err := s.sum(p, st)
		if err != nil {
			return e, false
		}
		e.SHA256, e.Size = sum, st.Size()
	}
	if e.Size > s.maxSize() {
		s.warn("filesync: file over the size limit is not synced", "path", p, "size", e.Size, "limit", s.maxSize())
		return e, false
	}
	return e, true
}

// BuildManifest lists the allowlisted files and tree directories that exist.
func (s *Server) BuildManifest(ctx context.Context) (Manifest, error) {
	m := Manifest{Version: Version, Entries: []Entry{}, Trees: []string{}}
	if s.Release != nil {
		m.Release = s.Release()
	}
	for _, p := range s.Paths {
		p = filepath.Clean(p)
		st, err := os.Lstat(s.full(p))
		if err != nil || !st.Mode().IsRegular() {
			continue
		}
		if e, ok := s.fileEntry(ctx, p, "", st); ok {
			m.Entries = append(m.Entries, e)
		}
	}
	for _, t := range s.Trees {
		t = filepath.Clean(t)
		st, err := os.Lstat(s.full(t))
		if err != nil || !st.IsDir() {
			continue
		}
		m.Trees = append(m.Trees, t)
		err = filepath.WalkDir(s.full(t), func(full string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil // a file that vanished during the walk
			}
			p := full
			if s.Root != "" {
				rel, rerr := filepath.Rel(s.Root, full)
				if rerr != nil {
					return rerr
				}
				p = filepath.Clean("/" + rel)
			}
			info, err := d.Info()
			if err != nil {
				return nil
			}
			switch {
			case d.IsDir():
				o, g := names(info)
				m.Entries = append(m.Entries, Entry{Path: p, Mode: info.Mode().Perm(), Owner: o, Group: g, Dir: true, Tree: t})
			case d.Type().IsRegular():
				if strings.HasPrefix(d.Name(), ".filesync-") {
					return nil
				}
				if e, ok := s.fileEntry(ctx, p, t, info); ok {
					m.Entries = append(m.Entries, e)
				}
			}
			return nil // links, sockets and devices are never served
		})
		if err != nil {
			return m, err
		}
	}
	return m, nil
}

// allowed reports whether p may be served: allowlisted and, inside a tree,
// reached without a symbolic link.
func (s *Server) allowed(p string) bool {
	al := newAllow(s.Paths, s.Trees)
	if !al.ok(p) {
		return false
	}
	t := al.tree(p)
	if t == "" {
		return true
	}
	// No component between the tree root and the file may be a link.
	rel, err := filepath.Rel(t, p)
	if err != nil || strings.HasPrefix(rel, "..") {
		return false
	}
	cur := t
	for _, part := range strings.Split(rel, "/") {
		cur = filepath.Join(cur, part)
		st, err := os.Lstat(s.full(cur))
		if err != nil || st.Mode()&fs.ModeSymlink != 0 {
			return false
		}
	}
	return true
}

func (s *Server) authorized(r *http.Request) bool {
	if s.Token == "" {
		return true
	}
	got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return ok && subtle.ConstantTimeCompare([]byte(got), []byte(s.Token)) == 1
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !s.authorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	switch r.URL.Path {
	case "/manifest":
		m, err := s.BuildManifest(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(m)
	case "/file":
		p := r.URL.Query().Get("path")
		if !s.allowed(p) {
			http.Error(w, "not allowed", http.StatusForbidden)
			return
		}
		if _, snap := s.Snapshots[p]; snap {
			want := r.URL.Query().Get("sha256")
			s.mu.Lock()
			c, ok := s.snaps[p]
			s.mu.Unlock()
			if !ok || c.sum != want || time.Since(c.at) > snapKeep {
				var err error
				if c, err = s.snapshot(r.Context(), p); err != nil {
					http.Error(w, "snapshot failed", http.StatusInternalServerError)
					return
				}
			}
			_, _ = w.Write(c.data)
			return
		}
		st, err := os.Lstat(s.full(p))
		if err != nil || !st.Mode().IsRegular() {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if st.Size() > s.maxSize() {
			http.Error(w, "too large", http.StatusRequestEntityTooLarge)
			return
		}
		f, err := os.Open(s.full(p))
		if err != nil {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		defer f.Close()
		_, _ = io.Copy(w, io.LimitReader(f, s.maxSize()))
	default:
		http.NotFound(w, r)
	}
}

// HTTPSource is a Source that talks to a Server at Base (for example
// http://10.255.0.1:7844). Token is sent as a bearer token; Client carries
// any other link authentication (http.DefaultClient when nil).
type HTTPSource struct {
	Base    string
	Token   string
	Client  *http.Client
	MaxSize int64
}

func (h HTTPSource) get(ctx context.Context, path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.Base+path, nil)
	if err != nil {
		return nil, err
	}
	if h.Token != "" {
		req.Header.Set("Authorization", "Bearer "+h.Token)
	}
	c := h.Client
	if c == nil {
		c = http.DefaultClient
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", path, resp.Status)
	}
	limit := h.MaxSize
	if limit <= 0 {
		limit = DefaultMaxFileSize
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errors.New(path + ": over the size limit")
	}
	return b, nil
}

// Manifest implements Source.
func (h HTTPSource) Manifest(ctx context.Context) (Manifest, error) {
	lim := h
	if lim.MaxSize < 64<<20 {
		lim.MaxSize = 64 << 20 // a manifest of a large tree
	}
	b, err := lim.get(ctx, "/manifest")
	if err != nil {
		return Manifest{}, err
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

// Fetch implements Source.
func (h HTTPSource) Fetch(ctx context.Context, path, sum string) ([]byte, error) {
	return h.get(ctx, "/file?path="+url.QueryEscape(path)+"&sha256="+url.QueryEscape(sum))
}
