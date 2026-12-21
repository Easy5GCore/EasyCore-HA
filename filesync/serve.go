package filesync

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
)

// Server is the active side: an http.Handler a product mounts on its ha0
// listener (the product authenticates the link; this package does not).
//
//	GET /manifest          the Entry list as JSON
//	GET /file?path=<abs>   one allowlisted file
type Server struct {
	// Paths is the allowlist, the same as the standby's.
	Paths []string
	// Root mirrors Syncer.Root.
	Root string
}

func (s *Server) allowed(p string) bool {
	p = filepath.Clean(p)
	for _, a := range s.Paths {
		if filepath.Clean(a) == p {
			return true
		}
	}
	return false
}

// Manifest builds the list of the allowlisted files that exist.
func (s *Server) Manifest() ([]Entry, error) {
	var out []Entry
	for _, p := range s.Paths {
		p = filepath.Clean(p)
		st, err := os.Stat(filepath.Join(s.Root, p))
		if err != nil || !st.Mode().IsRegular() || st.Size() > MaxFileSize {
			continue
		}
		b, err := os.ReadFile(filepath.Join(s.Root, p))
		if err != nil {
			continue
		}
		out = append(out, Entry{Path: p, SHA256: Sum(b), Mode: st.Mode().Perm(), Size: int64(len(b))})
	}
	return out, nil
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	switch r.URL.Path {
	case "/manifest":
		m, err := s.Manifest()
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
		b, err := os.ReadFile(filepath.Join(s.Root, filepath.Clean(p)))
		if err != nil {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		_, _ = w.Write(b)
	default:
		http.NotFound(w, r)
	}
}

// HTTPSource is a Source that talks to a Server at Base (for example
// http://10.255.0.1:8444). Client carries the product's link authentication
// (mTLS, a pair key header); http.DefaultClient when nil.
type HTTPSource struct {
	Base   string
	Client *http.Client
}

func (h HTTPSource) get(ctx context.Context, path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.Base+path, nil)
	if err != nil {
		return nil, err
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
	return io.ReadAll(io.LimitReader(resp.Body, MaxFileSize+1))
}

// Manifest implements Source.
func (h HTTPSource) Manifest(ctx context.Context) ([]Entry, error) {
	b, err := h.get(ctx, "/manifest")
	if err != nil {
		return nil, err
	}
	var m []Entry
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	return m, nil
}

// Fetch implements Source.
func (h HTTPSource) Fetch(ctx context.Context, path string) ([]byte, error) {
	return h.get(ctx, "/file?path="+url.QueryEscape(path))
}
