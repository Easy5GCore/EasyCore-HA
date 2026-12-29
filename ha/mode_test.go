package ha

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"
)

// The identity of a product that names no extra addresses is the floating
// set's, as before (the hash of an older version, pinned).
func TestIdentityUnchangedWithoutExtra(t *testing.T) {
	a, b := netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("198.51.100.2")
	got := IdentityHash(append(slices.Clone(testFloating), Routing{}.IdentityExtra...), testUpstream, a, b)
	if got != IdentityHash(testFloating, testUpstream, a, b) || got != "eddfcd5db71013e3bd7b554c46c39b1c" {
		t.Fatalf("identity %s", got)
	}
}

// An ePDG node in active-standby (floating: the service address and the
// AAA's) and one in dual-active (floating: the AAA's; bucket 0, the service
// address, as an extra) have the same identity.
func TestIdentityAcrossModes(t *testing.T) {
	svc, aaa, b1 := netip.MustParseAddr("192.0.2.30"), netip.MustParseAddr("192.0.2.31"), netip.MustParseAddr("192.0.2.40")
	a, b := netip.MustParseAddr("198.51.100.1"), netip.MustParseAddr("198.51.100.2")
	as := IdentityHash([]netip.Addr{svc, aaa}, testUpstream, a, b)
	aa := IdentityHash(append([]netip.Addr{aaa}, svc), testUpstream, a, b)
	if as != aa {
		t.Fatal("the two modes differ")
	}
	if IdentityHash(append([]netip.Addr{aaa}, svc, b1), testUpstream, a, b) == as {
		t.Fatal("another address does not change the identity")
	}
}

// A heartbeat without a mode is what an older version sends: no "mode" key.
func TestHeartbeatModeIsOptional(t *testing.T) {
	b, err := json.Marshal(Heartbeat{Node: "a", Identity: "x"})
	if err != nil || strings.Contains(string(b), `"mode"`) {
		t.Fatalf("%s %v", b, err)
	}
	var hb Heartbeat
	if err := json.Unmarshal([]byte(`{"node":"a","identity":"x","mode":"dual-active"}`), &hb); err != nil || hb.Mode != "dual-active" {
		t.Fatal(hb, err)
	}
}

// The peer's mode reaches the status, and two modes raise a warning.
func TestPeerModeInStatus(t *testing.T) {
	p := newPair(t, pairSetup{activeA: true, termA: 2})
	p.steady()
	if m := p.a.c.Status().Peer.Mode; m != "" {
		t.Fatalf("peer mode %q", m)
	}
	p.kill(p.b)
	p.b.cfg.Mode = "dual-active"
	p.start(p.b)
	eventually(t, 5*time.Second, "a hears b's mode", func() bool {
		st := p.a.c.Status()
		if st.Peer.Mode != "dual-active" {
			return false
		}
		for _, a := range st.Alerts {
			if a.Key == "pair-mode" && a.Level == "warning" && strings.Contains(a.Text, "this node active-standby, the peer dual-active") {
				return true
			}
		}
		return false
	})
	p.check()
}
