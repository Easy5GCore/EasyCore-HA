package hadb

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/Easy5GCore/EasyCore-HA/hanode"
)

// Documentation addresses only.
func testNode(id hanode.ID) hanode.Node {
	a, b := netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")
	n := hanode.Node{ID: id, Link: a, Peer: hanode.Peer{ID: hanode.B, Link: b}}
	if id == hanode.B {
		n = hanode.Node{ID: id, Link: b, Peer: hanode.Peer{ID: hanode.A, Link: a}}
	}
	return n
}

// fakeSQL records statements and answers queries by prefix.
type fakeSQL struct {
	log     []string
	answers map[string][]Row // statement prefix -> rows (successive calls pop)
	multi   map[string][]Row // statement prefix -> every row, on each call
	failOn  string
	closed  bool
}

func (f *fakeSQL) Exec(_ context.Context, stmts ...string) error {
	for _, s := range stmts {
		f.log = append(f.log, s)
		if f.failOn != "" && strings.HasPrefix(s, f.failOn) {
			return errors.New("boom")
		}
	}
	return nil
}

func (f *fakeSQL) Query(_ context.Context, stmt string) ([]Row, error) {
	f.log = append(f.log, stmt)
	for p, rows := range f.multi {
		if strings.HasPrefix(stmt, p) {
			return rows, nil
		}
	}
	for p, rows := range f.answers {
		if strings.HasPrefix(stmt, p) {
			if len(rows) > 1 {
				f.answers[p] = rows[1:]
			}
			if len(rows) == 0 {
				return nil, nil
			}
			return []Row{rows[0]}, nil
		}
	}
	return nil, nil
}
func (f *fakeSQL) Close() error { f.closed = true; return nil }

type mongoCall struct {
	addr string
	name string
	cmd  bson.D
}

// fakeMongo answers commands through handle and records every call.
type fakeMongo struct {
	calls  []mongoCall
	handle func(addr, name string, cmd bson.D) (bson.M, error)
}

func (f *fakeMongo) Run(_ context.Context, addr string, cmd bson.D) (bson.M, error) {
	f.calls = append(f.calls, mongoCall{addr, cmd[0].Key, cmd})
	return f.handle(addr, cmd[0].Key, cmd)
}

func (f *fakeMongo) names() []string {
	var out []string
	for _, c := range f.calls {
		out = append(out, c.addr+" "+c.name)
	}
	return out
}

type fakeHost struct {
	log       []string
	files     map[string][]byte
	pipe      []Command
	exist     map[string]bool
	listed    []string
	toFileErr error
	failed    map[string]bool // units `systemctl is-failed` reports failed
}

func newFakeHost() *fakeHost { return &fakeHost{files: map[string][]byte{}, exist: map[string]bool{}} }

func (h *fakeHost) Systemctl(_ context.Context, verb, unit string) error {
	if verb == "is-failed" { // a query: not logged with the changes
		if h.failed[unit] {
			return nil
		}
		return errors.New("exit status 1")
	}
	h.log = append(h.log, "systemctl "+verb+" "+unit)
	return nil
}
func (h *fakeHost) Pipe(_ context.Context, from, to Command) error {
	h.log = append(h.log, "pipe "+from.Name+" | "+to.Name)
	h.pipe = append(h.pipe, from, to)
	return nil
}
func (h *fakeHost) WriteFile(p string, d []byte, mode uint32) (bool, error) {
	if string(h.files[p]) == string(d) {
		return false, nil
	}
	h.files[p] = d
	h.log = append(h.log, "write "+p)
	return true, nil
}
func (h *fakeHost) ReadFile(p string) ([]byte, error) {
	if d, ok := h.files[p]; ok {
		return d, nil
	}
	return nil, fs.ErrNotExist
}
func (h *fakeHost) Exists(p string) bool { return h.exist[p] }
func (h *fakeHost) Rename(a, b string) error {
	h.log = append(h.log, "rename "+a+" "+b)
	return nil
}
func (h *fakeHost) RemoveAll(p string) error {
	// The real host's guard: only set-aside copies and archives go.
	if !strings.HasSuffix(p, ".old") && !strings.HasPrefix(filepath.Clean(p), ArchiveDir+"/") {
		return fmt.Errorf("refusing to remove %s", p)
	}
	h.log = append(h.log, "remove "+p)
	return nil
}
func (h *fakeHost) MkdirLike(d, l string) error {
	h.log = append(h.log, "mkdir "+d+" like "+l)
	return nil
}
func (h *fakeHost) MkdirAll(d string) error { h.log = append(h.log, "mkdirall "+d); return nil }
func (h *fakeHost) ToFile(_ context.Context, c Command, p string) error {
	h.log = append(h.log, "tofile "+c.Name+" > "+p)
	return h.toFileErr
}
func (h *fakeHost) List(string) ([]string, error) { return h.listed, nil }

type fakeStore map[string]string

func (s fakeStore) Put(_ context.Context, n, v, _ string) (bool, error) { s[n] = v; return true, nil }
func (s fakeStore) Get(_ context.Context, n string) (string, error) {
	if v, ok := s[n]; ok {
		return v, nil
	}
	return "", errors.New("not found")
}

type rig struct {
	db    *DB
	local *fakeSQL
	peer  *fakeSQL
	mongo *fakeMongo
	host  *fakeHost
}

func newRig(t *testing.T, id hanode.ID) *rig {
	t.Helper()
	r := &rig{local: &fakeSQL{answers: map[string][]Row{}}, peer: &fakeSQL{answers: map[string][]Row{}}, mongo: &fakeMongo{}, host: newFakeHost()}
	r.host.files[secretPath(SecretRepl)] = []byte("replpw\n")
	r.host.files[secretPath(SecretAdmin)] = []byte("adminpw\n")
	r.db = New(testNode(id), Deps{
		Local: r.local,
		Peer:  func(context.Context, string) (SQL, error) { return r.peer, nil },
		Mongo: r.mongo, Host: r.host,
		Sleep: func(context.Context, time.Duration) {},
		Now:   func() time.Time { return time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC) },
	})
	return r
}

func has(log []string, want string) bool {
	for _, l := range log {
		if l == want {
			return true
		}
	}
	return false
}
