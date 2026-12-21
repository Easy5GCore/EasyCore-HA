package hactl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Easy5GCore/EasyOpen5GS/internal/ha"
)

const nodeYAML = `id: a
hostname: core-a
management: 192.0.2.10
transit: 198.51.100.10
loopback: 198.51.100.110
link: 192.0.2.110
peer:
  id: b
  hostname: core-b
  management: 192.0.2.11
  transit: 198.51.100.11
  loopback: 198.51.100.111
  link: 192.0.2.111
`

var t0 = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

// fixture writes node.yaml (when paired) and a status file in a short temp dir.
func fixture(t *testing.T, paired bool, st *ha.Status) Control {
	t.Helper()
	dir, err := os.MkdirTemp("", "hc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	c := Control{NodePath: filepath.Join(dir, "node.yaml"), StatusPath: filepath.Join(dir, "status.json"),
		Socket: filepath.Join(dir, "c.sock"), Now: func() time.Time { return t0 }}
	if paired {
		if err := os.WriteFile(c.NodePath, []byte(nodeYAML), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if st != nil {
		b, _ := json.Marshal(st)
		if err := os.WriteFile(c.StatusPath, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return c
}

func TestModeSelection(t *testing.T) {
	act := func(age time.Duration, role ha.Role) *ha.Status {
		return &ha.Status{Node: "a", Role: role, Term: 3, Updated: t0.Add(-age)}
	}
	for _, tc := range []struct {
		name                    string
		paired                  bool
		st                      *ha.Status
		wantActive, wantStandby bool
	}{
		{"single node, no files", false, nil, true, false},
		{"single node ignores a status file", false, act(0, ha.RoleStandby), true, false},
		{"paired, no status", true, nil, false, true},
		{"paired, fresh active", true, act(time.Second, ha.RoleActive), true, false},
		{"paired, active exactly at the stale limit", true, act(ha.StatusStale, ha.RoleActive), true, false},
		{"paired, stale active", true, act(ha.StatusStale+time.Second, ha.RoleActive), false, true},
		{"paired, fresh standby", true, act(0, ha.RoleStandby), false, true},
		{"paired, promoting is not active yet", true, act(0, ha.RolePromoting), false, true},
		{"paired, demoting is not active", true, act(0, ha.RoleDemoting), false, true},
		{"paired, fault", true, act(0, ha.RoleFault), false, true},
		{"paired, isolated active refuses writes", true, func() *ha.Status { st := act(0, ha.RoleActive); st.Isolated = true; return st }(), false, true},
	} {
		m, err := fixture(t, tc.paired, tc.st).Mode()
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if m.Active != tc.wantActive || m.Standby() != tc.wantStandby || m.Paired != tc.paired {
			t.Errorf("%s: %+v", tc.name, m)
		}
	}
}

func TestModeBrokenIdentity(t *testing.T) {
	c := fixture(t, false, nil)
	if err := os.WriteFile(c.NodePath, []byte("id: z\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Mode(); err == nil {
		t.Fatal("an invalid node.yaml must not select a mode")
	}
}

func TestRole(t *testing.T) {
	if r := fixture(t, false, nil).Role(); r.Paired || r.Role != "" {
		t.Fatalf("single node: %+v", r)
	}
	r := fixture(t, true, &ha.Status{Node: "a", Role: ha.RoleStandby, Term: 7, Updated: t0}).Role()
	if !r.Paired || r.Node != "a" || r.Role != "standby" || r.Term != 7 || r.PeerManagement != "192.0.2.11" {
		t.Fatalf("fresh: %+v", r)
	}
	// The answer to a node that leaves the pair: the peer's key, and how
	// long since the controller heard it (on the newer path).
	st := &ha.Status{Node: "a", Role: ha.RoleActive, Term: 7, Updated: t0,
		Peer: ha.PeerView{Lost: true, SeenLink: t0.Add(-40 * time.Second), SeenMgmt: t0.Add(-25 * time.Second)}}
	r = fixture(t, true, st).Role()
	if !r.PeerLost || r.PeerSilentSeconds == nil || *r.PeerSilentSeconds != 25 {
		t.Fatalf("peer lost: %+v", r)
	}
	st.Peer = ha.PeerView{}
	if r = fixture(t, true, st).Role(); r.PeerLost || r.PeerSilentSeconds != nil {
		t.Fatalf("never heard: %+v", r)
	}
	// A missing or stale status reads "unknown": the peer link still shows.
	for _, st := range []*ha.Status{nil, {Node: "a", Role: ha.RoleActive, Term: 7, Updated: t0.Add(-time.Minute)}} {
		r := fixture(t, true, st).Role()
		if r.Role != "unknown" || r.Term != 0 || r.Node != "a" || r.PeerManagement != "192.0.2.11" {
			t.Fatalf("stale: %+v", r)
		}
	}
}

func TestDebounce(t *testing.T) {
	d := &Debounce{UpAfter: 2 * time.Second, DownAfter: 10 * time.Second, Active: false}
	at := func(s int) time.Time { return t0.Add(time.Duration(s) * time.Second) }
	if d.Observe(false, at(0)) {
		t.Fatal("no change")
	}
	if d.Observe(true, at(1)) || d.Observe(true, at(2)) {
		t.Fatal("too early")
	}
	if !d.Observe(true, at(3)) {
		t.Fatal("standby -> active after 2 s of active readings")
	}
	// A blip resets the count.
	d = &Debounce{UpAfter: 2 * time.Second, DownAfter: 10 * time.Second, Active: true}
	d.Observe(false, at(0))
	d.Observe(false, at(8))
	d.Observe(true, at(9))
	if d.Observe(false, at(10)) || d.Observe(false, at(19)) {
		t.Fatal("a controller restart shorter than the window must not restart the API")
	}
	if !d.Observe(false, at(20)) {
		t.Fatal("active -> standby after 10 s not active")
	}
}

// serve starts a fake control socket answering like the controller.
func serve(t *testing.T, c Control, seen *[]string) {
	t.Helper()
	ln, err := net.Listen("unix", c.Socket)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, r *http.Request) {
		*seen = append(*seen, "GET /status")
		_ = json.NewEncoder(w).Encode(ha.Status{Node: "a", Role: ha.RoleActive, Term: 9, Updated: t0})
	})
	mux.HandleFunc("POST /switchover", func(w http.ResponseWriter, r *http.Request) {
		*seen = append(*seen, "POST /switchover")
		_, _ = w.Write([]byte(`{"accepted":false,"reason":"peer not caught up"}`))
	})
	mux.HandleFunc("POST /maintenance", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ On bool }
		_ = json.NewDecoder(r.Body).Decode(&in)
		*seen = append(*seen, "POST /maintenance "+map[bool]string{true: "on", false: "off"}[in.On])
		_ = json.NewEncoder(w).Encode(ha.Status{Node: "a", Maintenance: in.On})
	})
	for _, kind := range []string{"promote", "release"} {
		mux.HandleFunc("POST /"+kind, func(w http.ResponseWriter, r *http.Request) {
			var in ha.ForceRequest
			_ = json.NewDecoder(r.Body).Decode(&in)
			*seen = append(*seen, fmt.Sprintf("POST /%s force=%t override=%t confirm=%q", kind, in.Force, in.OverrideRouting, in.Confirm))
			_, _ = w.Write([]byte(`{"accepted":true}`))
		})
	}
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
}

func TestControlSocket(t *testing.T) {
	c := fixture(t, true, nil)
	ctx := context.Background()
	// No controller: a clear error, and Status falls back to the file.
	if _, err := c.Switchover(ctx); !errors.Is(err, ErrNoController) {
		t.Fatalf("no socket: %v", err)
	}
	if _, _, err := c.Status(ctx); !errors.Is(err, ErrNoController) {
		t.Fatalf("no socket, no file: %v", err)
	}
	var seen []string
	serve(t, c, &seen)
	st, stale, err := c.Status(ctx)
	if err != nil || stale || st.Term != 9 {
		t.Fatalf("status: %+v %v %v", st, stale, err)
	}
	sw, err := c.Switchover(ctx)
	if err != nil || sw.Accepted || sw.Reason != "peer not caught up" {
		t.Fatalf("switchover: %+v %v", sw, err)
	}
	if m, err := c.Maintenance(ctx, true); err != nil || !m.Maintenance {
		t.Fatalf("maintenance: %+v %v", m, err)
	}
	if r, err := c.Force(ctx, "promote", true, ha.OverrideConfirm); err != nil || !r.Accepted {
		t.Fatalf("force promote: %+v %v", r, err)
	}
	if _, err := c.Force(ctx, "release", false, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Force(ctx, "kill", false, ""); err == nil {
		t.Fatal("an unknown forced action was sent")
	}
	want := []string{"GET /status", "POST /switchover", "POST /maintenance on",
		`POST /promote force=true override=true confirm="override routing"`, `POST /release force=true override=false confirm=""`}
	if len(seen) != len(want) {
		t.Fatalf("calls: %v", seen)
	}
	for i := range want {
		if seen[i] != want[i] {
			t.Fatalf("calls: %v", seen)
		}
	}
}

func TestStatusFallsBackToFile(t *testing.T) {
	c := fixture(t, true, &ha.Status{Node: "a", Role: ha.RoleStandby, Term: 2, Updated: t0.Add(-time.Minute)})
	st, stale, err := c.Status(context.Background())
	if err != nil || !stale || st.Term != 2 {
		t.Fatalf("%+v %v %v", st, stale, err)
	}
}
