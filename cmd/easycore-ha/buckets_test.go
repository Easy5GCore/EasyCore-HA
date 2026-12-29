package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/epdg"
	"github.com/Easy5GCore/EasyCore-HA/ha"
)

const dualYAML = `
mode: dual-active
floating: {link: svc0, network_file: 10-svc0.network, addresses: [198.51.100.31/32]}
routes: []
units:
  - name: epdg-aaa.service
    listen: ["tcp 198.51.100.31:3868"]
slice: epdgha.slice
status_url: ""
cleanup: {xfrm_interface: "", flush_xfrm: false, route_protocol: 0}
sync: {paths: [/etc/default/easycore-epdg], trees: [/opt/epdg/epdg, /opt/epdg/aaa]}
buckets:
  link_prefix: swu
  network_file_prefix: 10-swu
  addresses:
    - {address: 198.51.100.30/32, preferred: a}
    - {address: 198.51.100.40/32, preferred: b}
  weights: {a: 60, b: 40}
  serving:
    unit: epdg-serve.service
    slice: epdgserve.slice
    listen: ["udp 198.51.100.30:500", "udp 198.51.100.30:4500", "udp 198.51.100.40:500", "udp 198.51.100.40:4500", "tcp 127.0.0.1:8080"]
    status_url: http://127.0.0.1:8080/api/v1/status
    admin_url: http://127.0.0.1:8080
    reads: [/etc/default/easycore-epdg, /opt/epdg/epdg]
  routes:
    - {to: 203.0.113.0/24, via: 192.0.2.1, dev: ens19}
`

// fakeBuckets answers like the manager's socket.
type fakeBuckets struct {
	st   epdg.BucketsStatus
	page epdg.EventsPage
	got  []epdg.Command
	res  epdg.Result
}

func (f *fakeBuckets) Status(context.Context) (epdg.BucketsStatus, error) { return f.st, nil }
func (f *fakeBuckets) Events(_ context.Context, after uint64, limit int) (epdg.EventsPage, error) {
	return f.page, nil
}
func (f *fakeBuckets) Do(_ context.Context, c epdg.Command) (epdg.Result, error) {
	f.got = append(f.got, c)
	return f.res, nil
}

func withBuckets(t *testing.T, f *fakeBuckets) {
	t.Helper()
	old := newBucketClient
	newBucketClient = func(string) bucketClient { return f }
	t.Cleanup(func() { newBucketClient = old })
}

func writeCfg(t *testing.T, y string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "epdg.yaml")
	if err := os.WriteFile(p, []byte(y), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// An active-standby node answers the bucket view with its mode and exit 0
// (EasyManager tells the two kinds of node apart by it).
func TestBucketsOnActiveStandby(t *testing.T) {
	cfg := writeCfg(t, checkYAML)
	code, out, errs := run(t, "", "buckets", "-json", "-config", cfg)
	if code != 0 || strings.TrimSpace(out) != `{
  "mode": "active-standby"
}` {
		t.Fatalf("%d %q %s", code, out, errs)
	}
	code, out, _ = run(t, "", "buckets", "events", "-after", "3", "-json", "-config", cfg)
	var p epdg.EventsPage
	if code != 0 || json.Unmarshal([]byte(out), &p) != nil || p.Mode != epdg.ModeActiveStandby || p.Events == nil {
		t.Fatalf("%d %s", code, out)
	}
	if code, _, errs := run(t, "", "bucket", "handback", "-config", cfg); code != 1 || !strings.Contains(errs, "active-standby") {
		t.Fatalf("%d %s", code, errs)
	}
}

func TestBucketCommands(t *testing.T) {
	cfg := writeCfg(t, dualYAML)
	f := &fakeBuckets{res: epdg.Result{Accepted: true, Moved: []string{"198.51.100.40"}, SkippedCalls: []string{}}}
	withBuckets(t, f)
	for _, c := range []struct {
		args []string
		want epdg.Command
	}{
		{[]string{"bucket", "move", "-addr", "198.51.100.40", "-to", "a", "-force"}, epdg.Command{Kind: "move", Addr: "198.51.100.40", To: "a", Force: true}},
		{[]string{"bucket", "drain", "-node", "b"}, epdg.Command{Kind: "drain", Node: "b"}},
		{[]string{"bucket", "undrain", "-node", "b"}, epdg.Command{Kind: "undrain", Node: "b"}},
		{[]string{"bucket", "handback"}, epdg.Command{Kind: "handback"}},
		{[]string{"bucket", "rebalance"}, epdg.Command{Kind: "rebalance"}},
		{[]string{"serve", "restart", "-node", "both"}, epdg.Command{Kind: "restart", Node: "both"}},
		{[]string{"buckets", "reload"}, epdg.Command{Kind: "reload"}},
	} {
		f.got = nil
		code, out, errs := run(t, "", append(c.args, "-json", "-config", cfg)...)
		if code != 0 || len(f.got) != 1 || f.got[0] != c.want {
			t.Fatalf("%v: %d %v %s", c.args, code, f.got, errs)
		}
		var r epdg.Result
		if json.Unmarshal([]byte(out), &r) != nil || !r.Accepted {
			t.Fatalf("%v: %s", c.args, out)
		}
	}
	// A refusal: exit 1, the answer printed (the kit reads "accepted").
	f.res = epdg.Result{Reason: "bucket 198.51.100.40 has 1 call (use -force to move it anyway)", Moved: []string{}, SkippedCalls: []string{"198.51.100.40"}}
	code, out, _ := run(t, "", "bucket", "move", "-addr", "198.51.100.40", "-to", "a", "-config", cfg)
	if code != 1 || !strings.Contains(out, "Move: Refused\nReason: bucket 198.51.100.40 has 1 call") || !strings.Contains(out, "Kept For Calls: 198.51.100.40") {
		t.Fatalf("%d %s", code, out)
	}
	code, out, _ = run(t, "", "bucket", "move", "-addr", "198.51.100.40", "-to", "a", "-json", "-config", cfg)
	if code != 1 || !strings.Contains(out, `"accepted": false`) {
		t.Fatalf("%d %s", code, out)
	}
	for _, bad := range [][]string{
		{"bucket", "move", "-addr", "198.51.100.40"},
		{"bucket", "drain"},
		{"bucket", "drain", "-node", "c"},
		{"bucket", "nope"},
		{"serve", "restart", "-node", "x"},
		{"serve", "stop"},
		{"buckets", "nope"},
	} {
		if code, _, _ := run(t, "", append(bad, "-config", cfg)...); code != 2 {
			t.Errorf("%v: exit %d", bad, code)
		}
	}
}

func TestBucketsView(t *testing.T) {
	cfg := writeCfg(t, dualYAML)
	share := 58.3
	at := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	f := &fakeBuckets{
		st: epdg.BucketsStatus{Mode: epdg.ModeDualActive, Node: "b", Peer: "a", Term: 3,
			Serving: map[string]epdg.ServingStatus{
				"a": {Ready: true, Phase: "ready", Taking: true, Sessions: 7, Held: 1, Weight: 60, TargetShare: 60, ActualShare: &share},
				"b": {Ready: true, Phase: "ready", Taking: true, Sessions: 5, Held: 1, Weight: 40, TargetShare: 40},
			},
			Settings: epdg.BucketSettings{Preferred: "ab", AutoHandback: true, HoldDown: "10m0s", MaxMoves: 6},
			Buckets: []epdg.BucketStatus{{Index: 0, Address: "198.51.100.30", Preferred: "a", Holder: "a", State: "held", Cost: 59997},
				{Index: 1, Address: "198.51.100.40", Preferred: "b", Holder: "", State: "free", Cost: 65535,
					LastMove: &epdg.MoveRecord{At: at, From: "b", To: "a", Reason: "drain"}}},
			Channel: epdg.ChannelStatus{Fresh: true, ConfigMatch: true}, Alerts: []string{"bucket 198.51.100.40 has no holder"}},
		page: epdg.EventsPage{BootID: "0123", Next: 9, Events: []epdg.Event{{Seq: 9, At: at, Type: epdg.EventMove, Address: "198.51.100.40", From: "b", To: "a", Reason: "drain"}}},
	}
	withBuckets(t, f)
	code, out, errs := run(t, "", "buckets", "-config", cfg)
	if code != 0 {
		t.Fatal(errs)
	}
	for _, w := range []string{"Mode: Dual-Active", "Node: B (Peer A)", "Node A: Ready, Taking Buckets, Held 1, Sessions 7, Calls 0, Weight 60, Target 60.0%, Actual 58.3%",
		"Actual -", "Bucket 1: 198.51.100.40, Holder None, Preferred B, Free, Cost 65535", "Alert: bucket 198.51.100.40 has no holder", "Last Move"} {
		if !strings.Contains(out, w) {
			t.Errorf("view lacks %q:\n%s", w, out)
		}
	}
	if strings.Contains(out, " · ") {
		t.Error("separator in output")
	}
	_, out, _ = run(t, "", "buckets", "events", "-config", cfg)
	if !strings.Contains(out, "bucket_move 198.51.100.40 B->A (drain)") || !strings.Contains(out, "Next: 9 (Boot 0123)") {
		t.Fatal(out)
	}
}

func TestCheckDualActive(t *testing.T) {
	cfg := writeCfg(t, dualYAML)
	code, out, errs := run(t, "", "check", "-config", cfg, "-node", filepath.Join(t.TempDir(), "missing.yaml"))
	if code != 0 {
		t.Fatal(errs)
	}
	for _, w := range []string{"Mode: Dual-Active", "Bucket 0: 198.51.100.30/32 On swu0, Preferred A", "Weights: A 60, B 40",
		"Serving Unit: epdg-serve.service (Slice epdgserve.slice", "Bucket Route: 203.0.113.0/24 Via 192.0.2.1 Dev ens19 (No Source)",
		"Bucket Peer Channel: UDP 7847", "Hand-Back: Automatic Yes, Hold Down 10m0s, At Most 6 Moves Per 10 Min"} {
		if !strings.Contains(out, w) {
			t.Errorf("check lacks %q:\n%s", w, out)
		}
	}
}

func TestRoleCarriesTheBuckets(t *testing.T) {
	st := ha.Status{Role: ha.RoleActive, Term: 2, Health: ha.Health{OK: true}}
	get := func(rb roleBuckets) roleInfo {
		h := roleHandler(func() ha.Status { return st }, testNode(), nil, nil, rb)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ha/role", nil))
		var got roleInfo
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := get(nil); got.Mode != epdg.ModeActiveStandby || got.Buckets != nil {
		t.Fatalf("%+v", got)
	}
	got := get(func() []epdg.RoleBucket {
		return []epdg.RoleBucket{{Address: "198.51.100.30", Holder: "a", Preferred: "a"}}
	})
	if got.Mode != epdg.ModeDualActive || len(got.Buckets) != 1 || got.Buckets[0].Holder != "a" {
		t.Fatalf("%+v", got)
	}
}

// tableRunner answers nft like a host with or without the bucket guard.
type tableRunner struct {
	table bool
	ran   []string
}

func (r *tableRunner) Run(_ context.Context, name string, args ...string) (string, error) {
	r.ran = append(r.ran, name+" "+strings.Join(args, " "))
	if len(args) > 0 && args[0] == "list" && !r.table {
		return "", errors.New("No such file or directory")
	}
	return "", nil
}

// buckets retire goes to the manager while one runs (a dual-active
// configuration, or the socket still there after the kit rendered
// active-standby); with none it removes a leftover guard and accepts.
func TestBucketsRetire(t *testing.T) {
	f := &fakeBuckets{res: epdg.Result{Accepted: true, Moved: []string{"198.51.100.40"}, SkippedCalls: []string{}}}
	withBuckets(t, f)
	sock := false
	oldSock, oldRun := socketPresent, retireRunner
	socketPresent = func(string) bool { return sock }
	t.Cleanup(func() { socketPresent, retireRunner = oldSock, oldRun })

	dual := writeCfg(t, dualYAML)
	if code, out, errs := run(t, "", "buckets", "retire", "-force", "-config", dual); code != 0 || len(f.got) != 1 ||
		f.got[0] != (epdg.Command{Kind: "retire", Force: true}) || !strings.Contains(out, "Retire: Accepted") {
		t.Fatalf("%d %v %s %s", code, f.got, out, errs)
	}
	f.res = epdg.Result{Reason: "this node holds the control role: Make Active to the peer first", Moved: []string{}, SkippedCalls: []string{}}
	if code, out, _ := run(t, "", "buckets", "retire", "-json", "-config", dual); code != 1 || !strings.Contains(out, `"accepted": false`) {
		t.Fatalf("a refusal: %d %s", code, out)
	}

	as := writeCfg(t, checkYAML)
	sock = true
	f.got = nil
	if code, _, _ := run(t, "", "buckets", "retire", "-config", as); code != 1 || len(f.got) != 1 {
		t.Fatalf("socket present: %d %v", code, f.got)
	}
	sock = false
	f.got = nil
	for _, c := range []struct {
		table bool
		want  string
	}{{false, "nothing to retire"}, {true, "removed the leftover bucket guard"}} {
		r := &tableRunner{table: c.table}
		retireRunner = r
		code, out, errs := run(t, "", "buckets", "retire", "-json", "-config", as)
		var res epdg.Result
		if code != 0 || json.Unmarshal([]byte(out), &res) != nil || !res.Accepted || !strings.Contains(res.Reason, c.want) || len(f.got) > 0 {
			t.Fatalf("table %v: %d %s %s", c.table, code, out, errs)
		}
		if c.table && r.ran[len(r.ran)-1] != "nft delete table inet easycore_epdg_buckets" {
			t.Fatalf("%v", r.ran)
		}
	}
}

// The controller's control view and pair mode come from its status.
func TestControlViewAndPairMode(t *testing.T) {
	now := time.Now()
	v := controlView(func() ha.Status {
		var st ha.Status
		st.Role = ha.RoleActive
		st.Peer.SeenMgmt = now
		st.Peer.Mode = epdg.ModeDualActive
		st.Peer.Released = true
		return st
	})()
	if v != (epdg.ControlView{Active: true, PeerHeard: true, PeerMode: epdg.ModeDualActive, PeerReleased: true}) {
		t.Fatalf("%+v", v)
	}
	if v := controlView(func() ha.Status { return ha.Status{Role: ha.RoleStandby} })(); v != (epdg.ControlView{}) {
		t.Fatalf("%+v", v)
	}
	if pairMode(epdg.Config{}) != "" || pairMode(epdg.Config{Mode: epdg.ModeDualActive}) != epdg.ModeDualActive {
		t.Fatal("pair mode")
	}
}
