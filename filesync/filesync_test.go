package filesync

import (
	"context"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func write(t *testing.T, root, p, body string, mode os.FileMode) {
	t.Helper()
	full := filepath.Join(root, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(full, mode); err != nil {
		t.Fatal(err)
	}
}

// pair wires an active tree and a standby tree through the HTTP handler.
func pair(t *testing.T, paths []string) (act, stby string, s *Syncer) {
	t.Helper()
	act, stby = t.TempDir(), t.TempDir()
	srv := httptest.NewServer(&Server{Paths: paths, Root: act})
	t.Cleanup(srv.Close)
	return act, stby, &Syncer{Source: HTTPSource{Base: srv.URL}, Paths: paths, Root: stby}
}

func TestPassCopiesChangedFilesOnly(t *testing.T) {
	paths := []string{"/etc/app/a.conf", "/etc/app/b.conf", "/etc/app/missing.conf"}
	act, stby, s := pair(t, paths)
	write(t, act, "/etc/app/a.conf", "one", 0o640)
	write(t, act, "/etc/app/b.conf", "two", 0o600)
	var hook []string
	s.OnChange = func(_ context.Context, c []string) error { hook = c; return nil }

	r, err := s.Pass(context.Background())
	if err != nil || r.Checked != 2 || len(r.Changed) != 2 || !slices.Equal(hook, r.Changed) {
		t.Fatalf("first pass %+v %v hook %v", r, err, hook)
	}
	st, err := os.Stat(filepath.Join(stby, "/etc/app/a.conf"))
	if err != nil || st.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v %v", st, err)
	}

	hook = nil
	if r, err = s.Pass(context.Background()); err != nil || len(r.Changed) != 0 || hook != nil {
		t.Fatalf("second pass changed %+v %v", r, err)
	}

	write(t, act, "/etc/app/b.conf", "three", 0o600)
	if r, err = s.Pass(context.Background()); err != nil || !slices.Equal(r.Changed, []string{"/etc/app/b.conf"}) {
		t.Fatalf("third pass %+v %v", r, err)
	}
	if b, _ := os.ReadFile(filepath.Join(stby, "/etc/app/b.conf")); string(b) != "three" {
		t.Fatalf("content %q", b)
	}
}

func TestNeverDeletes(t *testing.T) {
	act, stby, s := pair(t, []string{"/etc/app/a.conf"})
	write(t, act, "/etc/app/a.conf", "one", 0o600)
	if _, err := s.Pass(context.Background()); err != nil {
		t.Fatal(err)
	}
	os.Remove(filepath.Join(act, "/etc/app/a.conf"))
	if _, err := s.Pass(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(stby, "/etc/app/a.conf")); err != nil {
		t.Fatalf("standby copy was removed: %v", err)
	}
}

type fake struct{ man []Entry }

func (f fake) Manifest(context.Context) (Manifest, error) {
	return Manifest{Version: Version, Entries: f.man}, nil
}
func (f fake) Fetch(context.Context, string, string) ([]byte, error) {
	return []byte("x"), nil
}

func TestIgnoresPathsOutsideTheAllowlist(t *testing.T) {
	stby := t.TempDir()
	s := &Syncer{Source: fake{[]Entry{{Path: "/etc/passwd", SHA256: Sum([]byte("x")), Mode: 0o600}}}, Paths: []string{"/etc/app/a.conf"}, Root: stby}
	r, err := s.Pass(context.Background())
	if err != nil || r.Checked != 0 || len(r.Changed) != 0 {
		t.Fatalf("%+v %v", r, err)
	}
	if _, err := os.Stat(filepath.Join(stby, "etc/passwd")); err == nil {
		t.Fatal("wrote outside the allowlist")
	}
}

func TestServerRefusesOtherPaths(t *testing.T) {
	act := t.TempDir()
	write(t, act, "/etc/other", "secret", 0o600)
	srv := httptest.NewServer(&Server{Paths: []string{"/etc/app/a.conf"}, Root: act})
	defer srv.Close()
	if _, err := (HTTPSource{Base: srv.URL}).Fetch(context.Background(), "/etc/other", ""); err == nil {
		t.Fatal("served a path outside the allowlist")
	}
	if _, err := (HTTPSource{Base: srv.URL}).Fetch(context.Background(), "/etc/app/../other", ""); err == nil {
		t.Fatal("served a traversal")
	}
}

func TestChangedBetweenManifestAndFetchWaitsForNextPass(t *testing.T) {
	stby := t.TempDir()
	s := &Syncer{Source: fake{[]Entry{{Path: "/etc/app/a.conf", SHA256: Sum([]byte("y")), Mode: 0o600}}}, Paths: []string{"/etc/app/a.conf"}, Root: stby}
	r, err := s.Pass(context.Background())
	if err != nil || len(r.Changed) != 0 {
		t.Fatalf("%+v %v", r, err)
	}
}
