package ospfview

import (
	"net/netip"
	"os"
	"strconv"
	"testing"

	"github.com/Easy5GCore/EasyCore-HA/ha"
)

// The network-LSA sample is synthetic (FRR's layout, documentation
// addresses): the DR (router ID 203.0.113.201, interface 198.51.100.1)
// lists the transit routers of the router
// sample, and a second, MaxAge LSA uses the corrected key spelling and the
// array form.
func TestParseLSDB(t *testing.T) {
	db, err := ParseLSDB(sample(t, "ospf-database-router.json"), sample(t, "ospf-database-network.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(db.Routers) != 6 || len(db.Networks) != 2 {
		t.Fatalf("%d router-LSAs, %d network-LSAs", len(db.Routers), len(db.Networks))
	}
	self := netip.MustParseAddr("198.51.100.229")
	var own *ha.RouterLSA
	for i := range db.Routers {
		if db.Routers[i].Router == self {
			own = &db.Routers[i]
		}
	}
	if own == nil || own.Age != 311 {
		t.Fatalf("own router-LSA: %+v", own)
	}
	stubs, transit := 0, 0
	for _, l := range own.Links {
		switch l.Type {
		case ha.LinkStub:
			stubs++
		case ha.LinkTransit:
			transit++
			if l.ID != netip.MustParseAddr("198.51.100.1") {
				t.Errorf("transit link to %s", l.ID)
			}
		}
	}
	if stubs != 18 || transit != 1 {
		t.Fatalf("%d stub and %d transit links", stubs, transit)
	}
	if n := db.Networks[0]; n.Router != netip.MustParseAddr("203.0.113.201") || len(n.Attached) != 5 || n.Age != 412 {
		t.Fatalf("network-LSA %+v", n)
	}
	if n := db.Networks[1]; n.Age != ha.MaxAge || len(n.Attached) != 2 {
		t.Fatalf("second network-LSA %+v", n)
	}
	// The walk from the sample node: attached through the DR, the floating
	// stubs are its own, and the other transit routers are routed.
	a := ha.Assess(db, self, netip.MustParseAddr("198.51.100.2"), netip.MustParseAddr("203.0.113.201"), floatingSample())
	if !a.Attached || !a.PeerRouted || a.Own == nil || len(a.Own.Addrs) != 17 || a.PeerHolds {
		t.Fatalf("assessment %+v", a)
	}
}

func TestParseLSDBEmptyAndBroken(t *testing.T) {
	if db, err := ParseLSDB("", "{}"); err != nil || len(db.Routers) != 0 {
		t.Fatalf("empty: %+v %v", db, err)
	}
	if _, err := ParseLSDB("{not json", ""); err == nil {
		t.Fatal("broken JSON must be an error (an unknown reading)")
	}
	bad := `{"routerLinkStates":{"areas":{"0.0.0.0":[{"advertisingRouter":"198.51.100.9","routerLinks":{"link0":{"linkType":"Stub Network","networkAddress":"192.0.2.1","networkMask":"255.0.255.0"}}}]}}}`
	if _, err := ParseRouterLSAs(bad); err == nil {
		t.Fatal("a non-contiguous mask must be an error")
	}
	arr := `{"routerLinkStates":{"areas":{"0.0.0.0":[{"advertisingRouter":"198.51.100.9","lsaAge":5,"routerLinks":[{"linkType":"another Router (point-to-point)","neighborRouterId":"198.51.100.8","tos0Metric":10}]}]}}}`
	rs, err := ParseRouterLSAs(arr)
	if err != nil || len(rs) != 1 || len(rs[0].Links) != 1 || rs[0].Links[0].Type != ha.LinkP2P {
		t.Fatalf("array form: %+v %v", rs, err)
	}
}

func TestParseTransitDR(t *testing.T) {
	js := `{"interfaces":{"ens19":{"ipAddress":"198.51.100.229","drId":"198.51.100.1","drAddress":"198.51.100.1","state":"DROther"},"lo":{"ipAddress":"203.0.113.47","drId":"0.0.0.0"}}}`
	dr, err := ParseTransitDR(js, netip.MustParseAddr("198.51.100.229"))
	if err != nil || dr != netip.MustParseAddr("198.51.100.1") {
		t.Fatalf("dr %s %v", dr, err)
	}
	if dr, _ := ParseTransitDR(js, netip.MustParseAddr("203.0.113.47")); dr.IsValid() {
		t.Fatalf("no DR: %s", dr)
	}
}

// sample reads a fixture from testdata.
func sample(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func floatingSample() map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	for i := 30; i <= 46; i++ {
		out[netip.MustParseAddr("192.0.2."+strconv.Itoa(i))] = true
	}
	return out
}
