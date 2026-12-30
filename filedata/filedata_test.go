package filedata

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/filesync"
	"github.com/Easy5GCore/EasyCore-HA/ha"
	"github.com/Easy5GCore/EasyCore-HA/hanode"
)

var key = make([]byte, ha.KeySize)

func node() hanode.Node {
	a := netip.MustParseAddr
	return hanode.Node{ID: hanode.A, Management: a("192.0.2.1"), Transit: a("198.51.100.1"), Loopback: a("203.0.113.1"), Link: a("203.0.113.2"),
		Peer: hanode.Peer{ID: hanode.B, Management: a("192.0.2.2"), Transit: a("198.51.100.2"), Loopback: a("203.0.113.3"), Link: a("203.0.113.4")}}
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

// pair is an active node's files (serverRoot) served over HTTP to a standby
// Data whose files live under standbyRoot.
type pair struct {
	serverRoot, standbyRoot, marker string
	active                          *Data
	standby                         *Data
	ts                              *httptest.Server
	clk                             *clock
}

func newPair(t *testing.T) *pair { t.Helper(); return newPairWith(t, nil) }

// newPairWith lets the test change both nodes' configs before they start.
func newPairWith(t *testing.T, change func(active, standby *Config)) *pair {
	t.Helper()
	p := &pair{serverRoot: t.TempDir(), standbyRoot: t.TempDir(), clk: &clock{time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)}}
	p.marker = filepath.Join(t.TempDir(), "active")
	paths, trees := []string{"/etc/default/epdg"}, []string{"/opt/epdg/config"}
	ac := Config{Node: node(), Key: key, Paths: paths, Trees: trees, Root: p.serverRoot, Marker: p.marker}
	sc := Config{Node: node(), Key: key, Paths: paths, Trees: trees, Root: p.standbyRoot, TrashDir: "/trash",
		Marker: filepath.Join(t.TempDir(), "standby-marker"), Now: p.clk.now}
	if change != nil {
		change(&ac, &sc)
	}
	var err error
	p.active, err = New(ac)
	if err != nil {
		t.Fatal(err)
	}
	p.ts = httptest.NewServer(p.active.Handler())
	t.Cleanup(p.ts.Close)
	sc.Source = filesync.HTTPSource{Base: p.ts.URL, Token: filesync.Token(key)}
	p.standby, err = New(sc)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func write(t *testing.T, root, path, content string) {
	t.Helper()
	full := filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func activate(t *testing.T, p *pair) {
	t.Helper()
	if err := os.WriteFile(p.marker, nil, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestFollowCopiesAndCatchesUp(t *testing.T) {
	p := newPair(t)
	activate(t, p)
	write(t, p.serverRoot, "/etc/default/epdg", "A=1\n")
	write(t, p.serverRoot, "/opt/epdg/config/epdg.yaml", "x: 1\n")
	ctx := t.Context()
	if ok, _ := p.standby.CaughtUp(ctx, ha.Position{}); ok {
		t.Fatal("caught up before any pass")
	}
	if err := p.standby.Follow(ctx); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(p.standbyRoot, "/etc/default/epdg")); string(b) != "A=1\n" {
		t.Fatalf("file: %q", b)
	}
	if b, _ := os.ReadFile(filepath.Join(p.standbyRoot, "/opt/epdg/config/epdg.yaml")); string(b) != "x: 1\n" {
		t.Fatalf("tree file: %q", b)
	}
	if ok, err := p.standby.CaughtUp(ctx, ha.Position{}); !ok || err != nil {
		t.Fatalf("caught up %v %v", ok, err)
	}
	if l, ok := p.standby.Last(); !ok || !l.OK || l.Written != 2 {
		t.Fatalf("last %+v %v", l, ok)
	}
}

func TestFollowIsThrottledAndRetriesFailures(t *testing.T) {
	p := newPair(t)
	activate(t, p)
	write(t, p.serverRoot, "/etc/default/epdg", "A=1\n")
	ctx := t.Context()
	if err := p.standby.Follow(ctx); err != nil {
		t.Fatal(err)
	}
	// Changed on the active, but inside the interval: no new pass.
	write(t, p.serverRoot, "/etc/default/epdg", "A=2\n")
	p.clk.t = p.clk.t.Add(10 * time.Second)
	if err := p.standby.Follow(ctx); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(p.standbyRoot, "/etc/default/epdg")); string(b) != "A=1\n" {
		t.Fatalf("passed again too early: %q", b)
	}
	p.clk.t = p.clk.t.Add(25 * time.Second)
	if err := p.standby.Follow(ctx); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(p.standbyRoot, "/etc/default/epdg")); string(b) != "A=2\n" {
		t.Fatalf("not updated: %q", b)
	}
	// The active stops answering (not active: 503): the pass fails, the node
	// is not caught up, and the retry comes after DefaultRetry.
	os.Remove(p.marker)
	p.clk.t = p.clk.t.Add(time.Minute)
	if err := p.standby.Follow(ctx); err == nil {
		t.Fatal("a pass against a node that is not active succeeded")
	}
	if ok, _ := p.standby.CaughtUp(ctx, ha.Position{}); ok {
		t.Fatal("caught up after a failed pass")
	}
	activate(t, p)
	if err := p.standby.Follow(ctx); err == nil {
		t.Fatal("retried before the retry time")
	}
	p.clk.t = p.clk.t.Add(DefaultRetry + time.Second)
	if err := p.standby.Follow(ctx); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if ok, _ := p.standby.CaughtUp(ctx, ha.Position{}); !ok {
		t.Fatal("not caught up after a good retry")
	}
}

func TestRefusedMassDeleteIsNotCaughtUp(t *testing.T) {
	p := newPair(t)
	activate(t, p)
	for _, n := range []string{"a", "b", "c", "d"} {
		write(t, p.standbyRoot, "/opt/epdg/config/"+n, n)
	}
	// The active's tree is empty (an unmounted directory) while the standby
	// holds 24 files: more than the guard allows to move to the trash.
	for i := 0; i < 20; i++ {
		write(t, p.standbyRoot, "/opt/epdg/config/f"+string(rune('a'+i)), "x")
	}
	if err := os.MkdirAll(filepath.Join(p.serverRoot, "/opt/epdg/config"), 0o755); err != nil {
		t.Fatal(err)
	}
	err := p.standby.Follow(t.Context())
	if !errors.Is(err, filesync.ErrMassDelete) {
		t.Fatalf("want ErrMassDelete, got %v", err)
	}
	if ok, _ := p.standby.CaughtUp(t.Context(), ha.Position{}); ok {
		t.Fatal("caught up after a refused deletion")
	}
	if l, _ := p.standby.Last(); l.OK || len(l.Refused) != 1 {
		t.Fatalf("last %+v", l)
	}
}

func TestPauseStopsSyncingAndForgets(t *testing.T) {
	p := newPair(t)
	activate(t, p)
	write(t, p.serverRoot, "/etc/default/epdg", "A=1\n")
	ctx := t.Context()
	if err := p.standby.Follow(ctx); err != nil {
		t.Fatal(err)
	}
	p.standby.Pause()
	if ok, _ := p.standby.CaughtUp(ctx, ha.Position{}); ok {
		t.Fatal("caught up while paused")
	}
	if err := p.standby.Follow(ctx); !errors.Is(err, ErrPaused) {
		t.Fatalf("follow while paused: %v", err)
	}
	p.standby.Resume()
	if ok, _ := p.standby.CaughtUp(ctx, ha.Position{}); ok {
		t.Fatal("caught up on a result from before the pause")
	}
	if err := p.standby.Follow(ctx); err != nil {
		t.Fatal(err)
	}
	if ok, _ := p.standby.CaughtUp(ctx, ha.Position{}); !ok {
		t.Fatal("not caught up after resuming and following")
	}
}

func TestFollowRefusesWhileActiveMarkerExists(t *testing.T) {
	p := newPair(t)
	m := filepath.Join(t.TempDir(), "m")
	os.WriteFile(m, nil, 0o644)
	p.standby.cfg.Marker = m
	if err := p.standby.Follow(t.Context()); !errors.Is(err, ErrPaused) {
		t.Fatalf("%v", err)
	}
}

func TestServerOnlyWhileActiveAndWithToken(t *testing.T) {
	p := newPair(t)
	get := func(token string) int {
		req, _ := http.NewRequest(http.MethodGet, p.ts.URL+"/manifest", nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if c := get(filesync.Token(key)); c != http.StatusServiceUnavailable {
		t.Fatalf("a standby served its copy: %d", c)
	}
	activate(t, p)
	if c := get(""); c != http.StatusUnauthorized {
		t.Fatalf("no token: %d", c)
	}
	if c := get(filesync.Token(key)); c != http.StatusOK {
		t.Fatalf("active: %d", c)
	}
}

func TestDatabaseMethodsAreNoOps(t *testing.T) {
	p := newPair(t)
	ctx := context.Background()
	d := p.active
	if d.Promote(ctx, true) != nil || d.Demote(ctx) != nil || d.Probe(ctx) != nil || d.Reseed(ctx) != nil {
		t.Fatal("a no-op failed")
	}
	if ch, err := d.Enforce(ctx, ha.RoleActive); ch != nil || err != nil {
		t.Fatalf("enforce %v %v", ch, err)
	}
	if w, err := d.Archive(ctx, "x"); w != "" || err != nil {
		t.Fatalf("archive %q %v", w, err)
	}
	if pos, err := d.Position(ctx); pos != (ha.Position{}) || err != nil {
		t.Fatalf("position %+v %v", pos, err)
	}
}

func TestNewValidates(t *testing.T) {
	if _, err := New(Config{Node: node(), Key: key[:5], Paths: []string{"/x"}}); err == nil {
		t.Error("short key accepted")
	}
	if _, err := New(Config{Node: node(), Key: key}); err == nil {
		t.Error("empty allowlist accepted")
	}
}

func TestDifferentReleasesHoldTheFilesAndStayCaughtUp(t *testing.T) {
	activeRel, standbyRel := "r1", "r2"
	p := newPairWith(t, func(a, s *Config) {
		a.Release = func() string { return activeRel }
		s.Release = func() string { return standbyRel }
	})
	activate(t, p)
	write(t, p.serverRoot, "/etc/default/epdg", "IMAGE=old\n")
	write(t, p.standbyRoot, "/etc/default/epdg", "IMAGE=new\n")
	ctx := t.Context()
	if err := p.standby.Follow(ctx); err != nil {
		t.Fatalf("a held pass is no failure: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(p.standbyRoot, "/etc/default/epdg")); string(b) != "IMAGE=new\n" {
		t.Fatalf("the upgraded standby's file was put back: %q", b)
	}
	if ok, err := p.standby.CaughtUp(ctx, ha.Position{}); !ok || err != nil {
		t.Fatalf("a held standby stays eligible: %v %v", ok, err)
	}
	if l, ok := p.standby.Last(); !ok || !l.OK || l.Held == "" || l.Written != 0 {
		t.Fatalf("last %+v %v", l, ok)
	}
	// The other node upgraded too: the passes copy again.
	activeRel = "r2"
	write(t, p.serverRoot, "/etc/default/epdg", "IMAGE=new\nEDIT=1\n")
	p.clk.t = p.clk.t.Add(time.Minute)
	if err := p.standby.Follow(ctx); err != nil {
		t.Fatal(err)
	}
	if l, _ := p.standby.Last(); l.Held != "" || l.Written != 1 {
		t.Fatalf("last after both upgraded %+v", l)
	}
}
