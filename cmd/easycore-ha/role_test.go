package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/epdg"
	"github.com/Easy5GCore/EasyCore-HA/ha"
	"github.com/Easy5GCore/EasyCore-HA/hanode"
)

func testNode() hanode.Node {
	return hanode.Node{ID: "b", Hostname: "EPDG-B", Management: netip.MustParseAddr("192.0.2.21"),
		Transit: netip.MustParseAddr("198.51.100.21"), Loopback: netip.MustParseAddr("203.0.113.31"), Link: netip.MustParseAddr("203.0.113.30"),
		Peer: hanode.Peer{ID: "a", Hostname: "EPDG-A", Management: netip.MustParseAddr("192.0.2.20"),
			Transit: netip.MustParseAddr("198.51.100.20"), Loopback: netip.MustParseAddr("203.0.113.34"), Link: netip.MustParseAddr("203.0.113.33"), WireGuardKey: "not-reported"}}
}

func TestRoleAnswersTheNodeThePeerAndTheFloatingSet(t *testing.T) {
	seen := time.Now().Add(-1500 * time.Millisecond)
	st := ha.Status{Role: ha.RoleActive, Term: 2, Health: ha.Health{OK: true}, Peer: ha.PeerView{Role: ha.RoleStandby, SeenLink: seen}}
	h := roleHandler(func() ha.Status { return st }, testNode(), []string{"203.0.113.10", "203.0.113.11"}, nil, nil)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ha/role", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("status %d, type %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	if strings.Contains(rec.Body.String(), "not-reported") {
		t.Fatal("the role leaks the WireGuard key")
	}
	var got roleInfo
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Product != "epdg" || !got.Paired || got.Node != "b" || got.Role != string(ha.RoleActive) || got.Term != 2 || !got.Healthy {
		t.Fatalf("own: %+v", got)
	}
	if got.Loopback != "203.0.113.31" || got.Link != "203.0.113.30" || got.Management != "192.0.2.21" || len(got.Floating) != 2 {
		t.Fatalf("own addresses: %+v", got)
	}
	if got.Peer.Node != "a" || got.Peer.Role != string(ha.RoleStandby) || got.Peer.Loopback != "203.0.113.34" || got.Peer.Lost {
		t.Fatalf("peer: %+v", got.Peer)
	}
	if got.Peer.SilentSeconds < 1 || got.Peer.SilentSeconds > 5 {
		t.Fatalf("silent seconds %v", got.Peer.SilentSeconds)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/ha/role", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("other path: %d", rec.Code)
	}
}

func TestRoleListen(t *testing.T) {
	n := testNode()
	for _, c := range []struct{ cfg, want string }{{"", "192.0.2.21:7846"}, {"off", ""}, {"127.0.0.1:9000", "127.0.0.1:9000"}} {
		if got := roleListen(&epdg.Config{RoleListen: c.cfg}, n); got != c.want {
			t.Errorf("role_listen %q: %q, want %q", c.cfg, got, c.want)
		}
	}
	if got := roleListen(&epdg.Config{}, hanode.Node{}); got != "" {
		t.Errorf("no management address: %q", got)
	}
}

// The role says how the pair hears itself: the ha0 link up while heartbeats
// arrive on it, the heartbeat up while either path is heard, and the last pulse.
func TestRoleReportsThePairHealth(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name       string
		peer       ha.PeerView
		link, beat bool
		pulseKnown bool
	}{
		{"both paths heard", ha.PeerView{SeenLink: now.Add(-time.Second), SeenMgmt: now.Add(-time.Second)}, true, true, true},
		{"only management heard", ha.PeerView{SeenLink: now.Add(-time.Minute), SeenMgmt: now.Add(-time.Second)}, false, true, true},
		{"peer lost", ha.PeerView{SeenLink: now.Add(-time.Minute), SeenMgmt: now.Add(-time.Minute), Lost: true}, false, false, true},
		{"never heard", ha.PeerView{}, false, false, false},
	}
	for _, c := range cases {
		got := roleOf(ha.Status{Role: ha.RoleActive, Peer: c.peer}, testNode(), nil, now)
		if got.Health.LinkUp != c.link || got.Health.HeartbeatUp != c.beat || (got.Health.LastPulse != nil) != c.pulseKnown {
			t.Fatalf("%s: %+v", c.name, got.Health)
		}
	}
	b, _ := json.Marshal(roleOf(ha.Status{}, testNode(), nil, now))
	if !strings.Contains(string(b), `"health":{"link_up":false,"heartbeat_up":false}`) {
		t.Fatalf("health in the answer: %s", b)
	}
}
