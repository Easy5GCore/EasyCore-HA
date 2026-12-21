package hanode

import (
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
)

func testNode() Node {
	a := netip.MustParseAddr
	return Node{ID: B, Hostname: "b", Management: a("192.0.2.231"), Transit: a("198.51.100.231"), Loopback: a("203.0.113.30"), Link: a("203.0.113.31"),
		Peer: Peer{ID: A, Hostname: "a", Management: a("192.0.2.229"), Transit: a("198.51.100.229"), Loopback: a("203.0.113.47"), Link: a("203.0.113.48")}}
}

const dummyFile = "[Match]\nName=dummy-amf\n\n[Network]\nConfigureWithoutCarrier=yes\n%s\n"

func TestCheckNetFile(t *testing.T) {
	n := testNode()
	for _, c := range []struct {
		name, content, want string // want: substring of the error, "" for accepted
	}{
		{"loopback", strings.Replace(dummyFile, "%s", "Address=203.0.113.30/32", 1), ""},
		{"no address", strings.Replace(dummyFile, "%s", "", 1), ""},
		{"floating on a dummy", strings.Replace(dummyFile, "%s", "Address=192.0.2.32/32", 1), "must not be persistent"},
		{"peer loopback", strings.Replace(dummyFile, "%s", "Address=203.0.113.47/32", 1), "belongs to the peer"},
		{"peer transit", "[Network]\nAddress=198.51.100.229/24\n", "belongs to the peer"},
		{"own transit", "[Network]\nAddress=198.51.100.231/24\n", ""},
		{"a /32 on an ethernet link is the admin's", "[Network]\nAddress=192.0.2.77/32\n", ""},
	} {
		err := n.CheckNetFile("f.network", c.content)
		if (err == nil) != (c.want == "") || (err != nil && !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
}

func TestCheckFRR(t *testing.T) {
	n := testNode()
	ok := "router bgp 65030\n bgp router-id 198.51.100.231\nexit\nrouter ospf\n ospf router-id 198.51.100.231\nexit\n"
	if err := n.CheckFRR(ok); err != nil {
		t.Fatal(err)
	}
	if err := n.CheckFRR(strings.Replace(ok, " ospf router-id 198.51.100.231", " ospf router-id 198.51.100.229", 1)); err == nil {
		t.Fatal("the peer's router ID was accepted")
	}
	if err := n.CheckFRR("router bgp 1\n bgp router-id 10.9.9.9\n"); err == nil {
		t.Fatal("a router ID that is not the node's was accepted")
	}
	// Sources: never one of the peer's addresses.
	own := ok + "router bgp 65030\n neighbor 203.0.113.100 update-source 203.0.113.30\n neighbor 203.0.113.101 update-source ens19\nexit\n" +
		"route-map EASYOPEN5GS-IN permit 10\n set src 203.0.113.30\nexit\n"
	if err := n.CheckFRR(own); err != nil {
		t.Fatalf("this node's sources (or an interface name) were refused: %v", err)
	}
	for _, bad := range []string{
		strings.Replace(own, "update-source 203.0.113.30", "update-source 203.0.113.47", 1), // the peer's loopback
		strings.Replace(own, "update-source 203.0.113.30", "update-source 198.51.100.229", 1),
		strings.Replace(own, " set src 203.0.113.30", " set src 203.0.113.47", 1),
		strings.Replace(own, " set src 203.0.113.30", " set src 203.0.113.48", 1), // the peer's link
	} {
		if err := n.CheckFRR(bad); err == nil || !strings.Contains(err.Error(), "belongs to the peer") {
			t.Errorf("a source of the peer was accepted (%v):\n%s", err, bad)
		}
	}
}

func TestOwn(t *testing.T) {
	n := testNode()
	a := netip.MustParseAddr
	for in, want := range map[string]string{
		"192.0.2.229": "192.0.2.231", "198.51.100.229": "198.51.100.231", "203.0.113.47": "203.0.113.30", // the peer's
		"192.0.2.231": "192.0.2.231", "198.51.100.231": "198.51.100.231", "203.0.113.30": "203.0.113.30", // its own
		"203.0.113.48": "203.0.113.48", "192.0.2.32": "192.0.2.32", // the peer's link, a service address
	} {
		if got := n.Own(a(in)); got != a(want) {
			t.Errorf("Own(%s) = %s, want %s", in, got, want)
		}
	}
}

func TestScrubFloating(t *testing.T) {
	n := testNode()
	in := strings.Replace(dummyFile, "%s", "Address=192.0.2.32/32\nAddress=203.0.113.30/32", 1)
	out := n.ScrubFloating(in)
	if strings.Contains(out, "192.0.2.32") || !strings.Contains(out, "Address=203.0.113.30/32") {
		t.Fatalf("scrubbed:\n%s", out)
	}
	eth := "[Network]\nAddress=192.0.2.77/32\n"
	if n.ScrubFloating(eth) != eth {
		t.Fatal("an ethernet file was changed")
	}
}

func TestAppliedRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "run", "applied.json")
	if _, ok := ReadApplied(p); ok {
		t.Fatal("nothing applied after a boot")
	}
	if err := WriteApplied(p, Applied{Active: true, Cost: 5}); err != nil {
		t.Fatal(err)
	}
	if a, ok := ReadApplied(p); !ok || !a.Active || a.Cost != 5 {
		t.Fatalf("%+v %v", a, ok)
	}
}
