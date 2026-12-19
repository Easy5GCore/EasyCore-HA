package ha

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const testToken = "easyopen5gs-ha@pve!fence"
const testSecret = "11111111-2222-3333-4444-555555555555"

// fakePVE serves the few PVE API calls the fencer makes.
type fakePVE struct {
	mu        sync.Mutex
	status    pveStatus
	stops     int
	stopAfter int // status reads after a stop before the VM is stopped
	reads     int
	config    map[string]any
	authFail  bool
}

func (p *fakePVE) handler(t *testing.T) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		if r.Header.Get("Authorization") != "PVEAPIToken="+testToken+"="+testSecret || p.authFail {
			http.Error(w, "authentication failure", http.StatusUnauthorized)
			return
		}
		base := "/api2/json/nodes/pve1/qemu/101"
		var data any
		switch {
		case r.Method == http.MethodGet && r.URL.Path == base+"/status/current":
			p.reads++
			if p.stops > 0 && p.stopAfter > 0 {
				p.stopAfter--
			} else if p.stops > 0 {
				p.status = pveStatus{Status: "stopped", QMPStatus: "stopped"}
			}
			data = p.status
		case r.Method == http.MethodPost && r.URL.Path == base+"/status/stop":
			p.stops++
			data = "UPID:pve1:0001:0002:0003:qmstop:101:test@pve!fence:"
		case r.Method == http.MethodGet && r.URL.Path == base+"/config":
			data = p.config
		default:
			w.WriteHeader(http.StatusNotImplemented)
			_ = json.NewEncoder(w).Encode(map[string]any{"data": nil, "message": "no such call " + r.URL.Path})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
	})
}

func newTestProxmox(t *testing.T, pve *fakePVE) (*Proxmox, *httptest.Server) {
	t.Helper()
	srv := httptest.NewTLSServer(pve.handler(t))
	t.Cleanup(srv.Close)
	sum := sha256.Sum256(srv.Certificate().Raw)
	px, err := NewProxmox(FenceConfig{APIURL: srv.URL, Node: "pve1", TokenID: testToken, Secret: testSecret,
		Fingerprint: fingerprintString(sum[:]), PeerVMID: 101})
	if err != nil {
		t.Fatal(err)
	}
	px.Poll = 10 * time.Millisecond
	return px, srv
}

func TestProxmoxPeerState(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		st          pveStatus
		state, lock string
	}{
		{pveStatus{Status: "running", QMPStatus: "running"}, "running", ""},
		{pveStatus{Status: "stopped", QMPStatus: "stopped"}, "stopped", ""},
		{pveStatus{Status: "running", QMPStatus: "paused"}, "paused", ""},
		{pveStatus{Status: "running", QMPStatus: "running", Lock: "backup"}, "running", "backup"},
		{pveStatus{Status: "running", QMPStatus: "paused", Lock: "snapshot"}, "paused", "snapshot"},
		{pveStatus{Status: "running", QMPStatus: "guest-panicked"}, "running", ""},
		{pveStatus{Status: "running", QMPStatus: "inmigrate", Lock: "migrate"}, "paused", "migrate"},
	} {
		pve := &fakePVE{status: tc.st}
		px, _ := newTestProxmox(t, pve)
		state, lock, err := px.PeerState(ctx)
		if err != nil || state != tc.state || lock != tc.lock {
			t.Errorf("%+v: got %q %q %v, want %q %q", tc.st, state, lock, err, tc.state, tc.lock)
		}
	}
}

func TestProxmoxStop(t *testing.T) {
	pve := &fakePVE{status: pveStatus{Status: "running", QMPStatus: "running"}, stopAfter: 3}
	px, _ := newTestProxmox(t, pve)
	if err := px.StopPeer(context.Background(), 5*time.Second); err != nil {
		t.Fatal(err)
	}
	if pve.stops != 1 || pve.reads < 4 {
		t.Fatalf("stops %d reads %d", pve.stops, pve.reads)
	}
	// A VM that never stops: an error after the timeout.
	pve2 := &fakePVE{status: pveStatus{Status: "running", QMPStatus: "running"}, stopAfter: 1 << 30}
	px2, _ := newTestProxmox(t, pve2)
	if err := px2.StopPeer(context.Background(), 100*time.Millisecond); err == nil || !strings.Contains(err.Error(), "did not stop") {
		t.Fatalf("err %v", err)
	}
}

func TestProxmoxErrors(t *testing.T) {
	pve := &fakePVE{status: pveStatus{Status: "running"}, authFail: true}
	px, srv := newTestProxmox(t, pve)
	if _, _, err := px.PeerState(context.Background()); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("auth failure: %v", err)
	}
	if strings.Contains(func() string { _, _, err := px.PeerState(context.Background()); return err.Error() }(), testSecret) {
		t.Fatal("the secret leaked into an error")
	}
	// A certificate that is not the pinned one.
	bad, err := NewProxmox(FenceConfig{APIURL: srv.URL, Node: "pve1", TokenID: testToken, Secret: testSecret,
		Fingerprint: strings.Repeat("ab", 32), PeerVMID: 101})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := bad.PeerState(context.Background()); err == nil || !strings.Contains(err.Error(), "pinned") {
		t.Fatalf("pin mismatch: %v", err)
	}
}

func TestProxmoxPeerMACs(t *testing.T) {
	pve := &fakePVE{config: map[string]any{
		"net0":    "virtio=02:00:00:AA:BB:01,bridge=vmbr0,firewall=1",
		"net1":    "e1000=02:00:00:aa:bb:02,bridge=vmbr1,tag=253",
		"net2":    "model=virtio,macaddr=02:00:00:AA:BB:03,bridge=vmbr2",
		"name":    "core-b",
		"memory":  8192,
		"ide2":    "none,media=cdrom",
		"netmask": "not a nic",
	}}
	px, _ := newTestProxmox(t, pve)
	macs, err := px.PeerMACs(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(macs, " ") != "02:00:00:aa:bb:01 02:00:00:aa:bb:02 02:00:00:aa:bb:03" {
		t.Fatalf("macs %v", macs)
	}
}

func TestFenceConfig(t *testing.T) {
	dir := t.TempDir()
	good := "api_url: https://pve.example.net:8006\nnode: pve1\ntoken_id: easyopen5gs-ha@pve!fence\nsecret: s3cret\n" +
		"fingerprint: " + strings.Repeat("AB:", 31) + "AB\npeer_vmid: 101\n"
	p := filepath.Join(dir, "fence.yaml")
	if err := os.WriteFile(p, []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	fc, err := LoadFenceConfig(p)
	if err != nil || fc.PeerVMID != 101 || fc.Node != "pve1" {
		t.Fatalf("%+v %v", fc, err)
	}
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFenceConfig(p); err == nil || !strings.Contains(err.Error(), "0600") {
		t.Fatalf("a world-readable fence file was accepted: %v", err)
	}
	for _, bad := range []FenceConfig{
		{APIURL: "http://pve:8006", Node: "pve1", TokenID: testToken, Secret: "x", Fingerprint: strings.Repeat("ab", 32), PeerVMID: 101},
		{APIURL: "https://pve:8006", Node: "pve 1", TokenID: testToken, Secret: "x", Fingerprint: strings.Repeat("ab", 32), PeerVMID: 101},
		{APIURL: "https://pve:8006", Node: "pve1", TokenID: "root", Secret: "x", Fingerprint: strings.Repeat("ab", 32), PeerVMID: 101},
		{APIURL: "https://pve:8006", Node: "pve1", TokenID: testToken, Secret: "", Fingerprint: strings.Repeat("ab", 32), PeerVMID: 101},
		{APIURL: "https://pve:8006", Node: "pve1", TokenID: testToken, Secret: "x", Fingerprint: "abcd", PeerVMID: 101},
		{APIURL: "https://pve:8006", Node: "pve1", TokenID: testToken, Secret: "x", Fingerprint: strings.Repeat("ab", 32), PeerVMID: 0},
	} {
		if err := bad.Validate(); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}
