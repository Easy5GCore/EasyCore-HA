package filesync

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// treePair wires an active and a standby with a tree, a token and a trash.
func treePair(t *testing.T, srv *Server, s *Syncer) (act, stby string) {
	t.Helper()
	act, stby = t.TempDir(), t.TempDir()
	srv.Root = act
	h := httptest.NewServer(srv)
	t.Cleanup(h.Close)
	s.Source = HTTPSource{Base: h.URL, Token: srv.Token}
	s.Root = stby
	return act, stby
}

const vm = "/var/spool/vm"

func TestTreeSyncCreatesDirsAndFiles(t *testing.T) {
	srv := &Server{Trees: []string{vm}, Token: Token([]byte("k"))}
	s := &Syncer{Trees: []string{vm}, TrashDir: "/var/lib/p/ha/trash"}
	act, stby := treePair(t, srv, s)
	write(t, act, vm+"/ctx/1000/INBOX/msg0000.txt", "hello", 0o640)
	write(t, act, vm+"/ctx/1000/INBOX/msg0000.wav", "RIFF", 0o640)
	if err := os.Chmod(filepath.Join(act, vm, "ctx/1000"), 0o750); err != nil {
		t.Fatal(err)
	}
	r, err := s.Pass(context.Background())
	if err != nil || len(r.Changed) != 2 {
		t.Fatalf("%+v %v", r, err)
	}
	st, err := os.Stat(filepath.Join(stby, vm, "ctx/1000"))
	if err != nil || st.Mode().Perm() != 0o750 {
		t.Fatalf("dir mode %v %v", st, err)
	}
	if b, _ := os.ReadFile(filepath.Join(stby, vm, "ctx/1000/INBOX/msg0000.txt")); string(b) != "hello" {
		t.Fatalf("content %q", b)
	}
}

func TestTreeTrashesWhatVanishedAndGuardsMassDeletes(t *testing.T) {
	now := time.Date(2026, 12, 22, 1, 2, 3, 0, time.UTC)
	srv := &Server{Trees: []string{vm}}
	s := &Syncer{Trees: []string{vm}, TrashDir: "/trash", Now: func() time.Time { return now }}
	act, stby := treePair(t, srv, s)
	for i := 0; i < 30; i++ {
		write(t, act, fmt.Sprintf("%s/m%02d", vm, i), "x", 0o600)
	}
	if _, err := s.Pass(context.Background()); err != nil {
		t.Fatal(err)
	}
	// One vanished: trashed, not deleted.
	os.Remove(filepath.Join(act, vm, "m00"))
	r, err := s.Pass(context.Background())
	if err != nil || !slices.Equal(r.Trashed, []string{vm + "/m00"}) {
		t.Fatalf("%+v %v", r, err)
	}
	if _, err := os.Stat(filepath.Join(stby, "/trash/20261222T010203Z", vm, "m00")); err != nil {
		t.Fatalf("not in the trash: %v", err)
	}
	// The active's spool emptied (an unmounted disk): refused.
	for i := 1; i < 30; i++ {
		os.Remove(filepath.Join(act, fmt.Sprintf("%s/m%02d", vm, i)))
	}
	r, err = s.Pass(context.Background())
	if !errors.Is(err, ErrMassDelete) || !slices.Equal(r.Refused, []string{vm}) || len(r.Trashed) != 0 {
		t.Fatalf("mass delete: %+v %v", r, err)
	}
	if ents, _ := os.ReadDir(filepath.Join(stby, vm)); len(ents) != 29 {
		t.Fatalf("standby lost files: %d left", len(ents))
	}
	// A tree missing on the active altogether is never cleaned.
	os.RemoveAll(filepath.Join(act, vm))
	if r, err = s.Pass(context.Background()); err != nil || len(r.Trashed) != 0 {
		t.Fatalf("missing tree: %+v %v", r, err)
	}
	// Old trash is pruned.
	now = now.Add(TrashKeep + time.Hour)
	if _, err := s.Pass(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(stby, "/trash/20261222T010203Z")); !os.IsNotExist(err) {
		t.Fatalf("old trash kept: %v", err)
	}
}

func TestTokenRequired(t *testing.T) {
	srv := &Server{Paths: []string{"/etc/a"}, Token: Token([]byte("pairkey"))}
	act := t.TempDir()
	srv.Root = act
	write(t, act, "/etc/a", "x", 0o600)
	h := httptest.NewServer(srv)
	defer h.Close()
	if _, err := (HTTPSource{Base: h.URL}).Manifest(context.Background()); err == nil {
		t.Fatal("manifest served without the token")
	}
	if _, err := (HTTPSource{Base: h.URL, Token: Token([]byte("other"))}).Fetch(context.Background(), "/etc/a", ""); err == nil {
		t.Fatal("file served with a wrong token")
	}
	if m, err := (HTTPSource{Base: h.URL, Token: srv.Token}).Manifest(context.Background()); err != nil || len(m.Entries) != 1 {
		t.Fatalf("%+v %v", m, err)
	}
	if Token([]byte("pairkey")) == Token([]byte("other")) || strings.Contains(Token([]byte("pairkey")), hexOf("pairkey")) {
		t.Fatal("token not derived from the key")
	}
}

func hexOf(s string) string { return fmt.Sprintf("%x", s) }

func TestSnapshotServedConsistentlyAndWALRemoved(t *testing.T) {
	calls := 0
	db := "/var/lib/smsc/smsc.db"
	srv := &Server{Paths: []string{db}, Snapshots: map[string]func(context.Context, string) ([]byte, error){
		db: func(_ context.Context, full string) ([]byte, error) {
			calls++
			return []byte(fmt.Sprintf("snapshot-%d", calls)), nil
		}}}
	s := &Syncer{Paths: []string{db}}
	act, stby := treePair(t, srv, s)
	write(t, act, db, "raw-db-file", 0o600)
	write(t, stby, db+"-wal", "foreign wal", 0o600)
	write(t, stby, db+"-shm", "shm", 0o600)
	r, err := s.Pass(context.Background())
	if err != nil || len(r.Changed) != 1 {
		t.Fatalf("%+v %v", r, err)
	}
	// The manifest's snapshot was served (not a second one, not the raw file).
	if b, _ := os.ReadFile(filepath.Join(stby, db)); string(b) != "snapshot-1" {
		t.Fatalf("content %q", b)
	}
	for _, x := range []string{"-wal", "-shm"} {
		if _, err := os.Stat(filepath.Join(stby, db+x)); !os.IsNotExist(err) {
			t.Fatalf("stale %s kept", x)
		}
	}
}

func TestTreeRefusesSymlinksAndOversize(t *testing.T) {
	srv := &Server{Trees: []string{vm}, MaxSize: 4}
	s := &Syncer{Trees: []string{vm}, MaxSize: 4}
	act, stby := treePair(t, srv, s)
	write(t, act, "/etc/shadow", "secret", 0o600)
	if err := os.MkdirAll(filepath.Join(act, vm), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(act, "/etc"), filepath.Join(act, vm, "link")); err != nil {
		t.Fatal(err)
	}
	write(t, act, vm+"/big", "123456789", 0o600)
	write(t, act, vm+"/ok", "1234", 0o600)
	r, err := s.Pass(context.Background())
	if err != nil || !slices.Equal(r.Changed, []string{vm + "/ok"}) {
		t.Fatalf("%+v %v", r, err)
	}
	if _, err := (HTTPSource{Base: s.Source.(HTTPSource).Base}).Fetch(context.Background(), vm+"/link/shadow", ""); err == nil {
		t.Fatal("served through a symbolic link")
	}
	if _, err := os.Stat(filepath.Join(stby, vm, "link")); err == nil {
		t.Fatal("standby got the link")
	}
}

func TestOwnerByNameAndChownOnWrite(t *testing.T) {
	var got []string
	srv := &Server{Paths: []string{"/etc/a"}}
	s := &Syncer{Paths: []string{"/etc/a"}, chown: func(p string, uid, gid int) error {
		got = append(got, fmt.Sprintf("%d:%d", uid, gid))
		return nil
	}}
	act, _ := treePair(t, srv, s)
	write(t, act, "/etc/a", "x", 0o600)
	m, err := srv.BuildManifest(context.Background())
	if err != nil || len(m.Entries) != 1 || m.Entries[0].Owner == "" {
		t.Fatalf("manifest %+v %v", m, err)
	}
	if _, err := s.Pass(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("chown calls %v", got)
	}
	// An owner unknown on the standby (a DynamicUser) falls back to root.
	if uid, gid := ids(Entry{Owner: "no-such-user-xyz", Group: "no-such-group-xyz"}); uid != 0 || gid != 0 {
		t.Fatalf("%d %d", uid, gid)
	}
}

func TestManifestVersionChecked(t *testing.T) {
	s := &Syncer{Source: oldSource{}, Paths: []string{"/etc/a"}, Root: t.TempDir()}
	if _, err := s.Pass(context.Background()); err == nil || !strings.Contains(err.Error(), "version") {
		t.Fatalf("%v", err)
	}
}

type oldSource struct{}

func (oldSource) Manifest(context.Context) (Manifest, error) { return Manifest{Version: 1}, nil }
func (oldSource) Fetch(context.Context, string, string) ([]byte, error) {
	return nil, errors.New("no")
}
