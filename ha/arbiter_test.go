package ha

import (
	"net/netip"
	"slices"
	"testing"
)

// A synthetic area-0 database (documentation addresses only): the upstream
// router (the DR of the transit network), the pair's nodes a and b, and a
// third router.
var (
	ridUp    = netip.MustParseAddr("198.51.100.254")
	ridA     = netip.MustParseAddr("198.51.100.1")
	ridB     = netip.MustParseAddr("198.51.100.2")
	ridOther = netip.MustParseAddr("198.51.100.3")
	fl1      = netip.MustParseAddr("192.0.2.30")
	fl2      = netip.MustParseAddr("192.0.2.31")
	floatSet = map[netip.Addr]bool{fl1: true, fl2: true}
)

func transit(dr netip.Addr) RouterLink { return RouterLink{Type: LinkTransit, ID: dr, Cost: 65535} }
func stub32(a netip.Addr, cost int) RouterLink {
	return RouterLink{Type: LinkStub, ID: a, Bits: 32, Cost: cost}
}

// lsdb: every router on one transit network whose DR is dr; holders maps a
// router to its floating stub cost.
func lsdb(dr netip.Addr, holders map[netip.Addr]int, routers ...netip.Addr) LSDB {
	var db LSDB
	for _, r := range routers {
		lsa := RouterLSA{Router: r, Links: []RouterLink{transit(dr)}}
		if c, ok := holders[r]; ok {
			lsa.Links = append(lsa.Links, stub32(fl1, c), stub32(fl2, c))
		}
		db.Routers = append(db.Routers, lsa)
	}
	db.Networks = []NetworkLSA{{ID: dr, Router: dr, Attached: slices.Clone(routers)}}
	return db
}

func TestWalkBothAttached(t *testing.T) {
	db := lsdb(ridUp, map[netip.Addr]int{ridA: FloatingCost(5)}, ridUp, ridA, ridB)
	fromB := Assess(db, ridB, ridA, ridUp, floatSet)
	if !fromB.Attached || !fromB.PeerRouted || !fromB.PeerHolds || fromB.Exclusive() {
		t.Fatalf("b's view: %+v", fromB)
	}
	if fromB.Peer.Cost != FloatingCost(5) || len(fromB.Peer.Addrs) != 2 {
		t.Fatalf("peer holder %+v", fromB.Peer)
	}
	fromA := Assess(db, ridA, ridB, ridUp, floatSet)
	if !fromA.Attached || fromA.PeerHolds || !fromA.Exclusive() || fromA.Own == nil || fromA.Own.Cost != FloatingCost(5) {
		t.Fatalf("a's view: %+v", fromA)
	}
}

func TestWalkDetachedPeerIsNotRouted(t *testing.T) {
	db := lsdb(ridUp, map[netip.Addr]int{ridA: FloatingCost(5)}, ridUp, ridA, ridB)
	// The DR dropped a: its network-LSA no longer lists it; a's own stale
	// router-LSA still has the transit link and the stubs.
	db.Networks[0].Attached = []netip.Addr{ridUp, ridB}
	v := Assess(db, ridB, ridA, ridUp, floatSet)
	if v.PeerRouted || v.PeerHolds || !v.Exclusive() || v.Peer == nil {
		t.Fatalf("a dropped by the DR must not be routed, but its stubs are known: %+v", v)
	}
	// One-way the other way: listed by the DR, but a's router-LSA lost its
	// transit link.
	db = lsdb(ridUp, map[netip.Addr]int{ridA: FloatingCost(5)}, ridUp, ridA, ridB)
	db.Routers[1].Links = db.Routers[1].Links[1:]
	if v := Assess(db, ridB, ridA, ridUp, floatSet); v.PeerRouted || !v.Exclusive() {
		t.Fatalf("one-way connectivity must not route: %+v", v)
	}
}

func TestWalkMaxAgeIgnored(t *testing.T) {
	db := lsdb(ridUp, map[netip.Addr]int{ridA: FloatingCost(5)}, ridUp, ridA, ridB)
	db.Routers[1].Age = MaxAge
	if v := Assess(db, ridB, ridA, ridUp, floatSet); v.PeerRouted || v.Peer != nil || !v.Exclusive() {
		t.Fatalf("a MaxAge router-LSA must be ignored: %+v", v)
	}
	db = lsdb(ridUp, nil, ridUp, ridA, ridB)
	db.Networks[0].Age = MaxAge
	if v := Assess(db, ridB, ridA, ridUp, floatSet); v.Attached {
		t.Fatalf("a MaxAge network-LSA must be ignored: %+v", v)
	}
}

func TestWalkOtherDRSameAnswers(t *testing.T) {
	db := lsdb(ridOther, map[netip.Addr]int{ridA: FloatingCost(7)}, ridUp, ridA, ridB, ridOther)
	v := Assess(db, ridB, ridA, ridUp, floatSet)
	if !v.Attached || !v.PeerHolds || v.Exclusive() {
		t.Fatalf("another DR must give the same answers: %+v", v)
	}
	if got := DRs(db, ridB); len(got) != 1 || got[0] != ridOther {
		t.Fatalf("DRs %v, want %v", got, ridOther)
	}
}

func TestWalkNoDRMeansNotAttached(t *testing.T) {
	// The upstream router restarted: no DR, so every router describes the
	// transit network as a stub and there is no network-LSA.
	var db LSDB
	for _, r := range []netip.Addr{ridUp, ridA, ridB} {
		lsa := RouterLSA{Router: r, Links: []RouterLink{{Type: LinkStub, ID: netip.MustParseAddr("198.51.100.0"), Bits: 24, Cost: 10}}}
		if r == ridA {
			lsa.Links = append(lsa.Links, stub32(fl1, FloatingCost(3)))
		}
		db.Routers = append(db.Routers, lsa)
	}
	for _, self := range []netip.Addr{ridA, ridB} {
		v := Assess(db, self, map[netip.Addr]netip.Addr{ridA: ridB, ridB: ridA}[self], ridUp, floatSet)
		if v.Attached || v.PeerRouted || v.Exclusive() {
			t.Fatalf("no DR: %s must read not attached and not exclusive: %+v", self, v)
		}
	}
	// A transit link whose network-LSA is missing is the same.
	db = lsdb(ridUp, nil, ridUp, ridA, ridB)
	db.Networks = nil
	if v := Assess(db, ridB, ridA, ridUp, floatSet); v.Attached || v.Exclusive() {
		t.Fatalf("missing network-LSA: %+v", v)
	}
}

func TestWalkStaleOldDRNotReached(t *testing.T) {
	// The DR moved from the upstream router to the third router. The old
	// DR's network-LSA (still listing a) lingers; the routers re-originated
	// toward the new DR, whose network-LSA no longer lists a.
	db := lsdb(ridOther, map[netip.Addr]int{ridA: FloatingCost(5)}, ridUp, ridB, ridOther)
	db.Routers = append(db.Routers, RouterLSA{Router: ridA, Links: []RouterLink{transit(ridUp), stub32(fl1, FloatingCost(5))}})
	db.Networks = append(db.Networks, NetworkLSA{ID: ridUp, Router: ridUp, Age: 900, Attached: []netip.Addr{ridUp, ridA, ridB}})
	v := Assess(db, ridB, ridA, ridUp, floatSet)
	if v.PeerRouted || v.PeerHolds || !v.Exclusive() {
		t.Fatalf("a stale old-DR network-LSA must not route a: %+v", v)
	}
}

func TestWalkPointToPoint(t *testing.T) {
	db := LSDB{Routers: []RouterLSA{
		{Router: ridB, Links: []RouterLink{{Type: LinkP2P, ID: ridUp, Cost: 10}}},
		{Router: ridUp, Links: []RouterLink{{Type: LinkP2P, ID: ridB, Cost: 10}, {Type: LinkP2P, ID: ridA, Cost: 10}}},
		{Router: ridA, Links: []RouterLink{stub32(fl1, FloatingCost(2))}}, // no link back: one-way
	}}
	v := Assess(db, ridB, ridA, ridUp, floatSet)
	if !v.Attached || v.PeerRouted || !v.Exclusive() {
		t.Fatalf("p2p: %+v", v)
	}
	db.Routers[2].Links = append(db.Routers[2].Links, RouterLink{Type: LinkP2P, ID: ridUp, Cost: 10})
	if v := Assess(db, ridB, ridA, ridUp, floatSet); !v.PeerHolds {
		t.Fatalf("p2p two-way: %+v", v)
	}
}

func TestForeignHolderBlocksXButNeverD1(t *testing.T) {
	db := lsdb(ridUp, map[netip.Addr]int{ridOther: 10}, ridUp, ridA, ridB, ridOther)
	v := Assess(db, ridA, ridB, ridUp, floatSet)
	if v.Exclusive() || len(v.Foreign) != 1 || v.Foreign[0].Router != ridOther {
		t.Fatalf("a foreign holder must block X: %+v", v)
	}
	if v.Outranked(FloatingCost(4), false) || v.Outranked(FloatingCost(4), true) {
		t.Fatal("a foreign holder must never trigger D1")
	}
	// Not reached: not a holder at all.
	db.Networks[0].Attached = []netip.Addr{ridUp, ridA, ridB}
	if v := Assess(db, ridA, ridB, ridUp, floatSet); len(v.Foreign) != 0 || !v.Exclusive() {
		t.Fatalf("an unreached foreign router is not a holder: %+v", v)
	}
}

func TestOutranked(t *testing.T) {
	for _, tc := range []struct {
		own, peer uint64
		selfB     bool
		want      bool
	}{
		{4, 5, false, true},  // the peer's term is newer: lower cost
		{5, 4, false, false}, // this node's is newer
		{5, 5, true, true},   // equal: node b gives way
		{5, 5, false, false},
	} {
		db := lsdb(ridUp, map[netip.Addr]int{ridB: FloatingCost(tc.peer)}, ridUp, ridA, ridB)
		v := Assess(db, ridA, ridB, ridUp, floatSet)
		if got := v.Outranked(FloatingCost(tc.own), tc.selfB); got != tc.want {
			t.Errorf("own term %d, peer term %d, self b %t: outranked %t, want %t", tc.own, tc.peer, tc.selfB, got, tc.want)
		}
	}
}

func TestFloatingCost(t *testing.T) {
	for term := uint64(0); term < 200; term++ {
		if FloatingCost(term+1) >= FloatingCost(term) {
			t.Fatalf("term %d: a newer term must have a lower cost", term+1)
		}
		if got, ok := TermOfCost(FloatingCost(term + 1)); !ok || got != term+1 {
			t.Fatalf("TermOfCost(FloatingCost(%d)) = %d %t", term+1, got, ok)
		}
	}
	if FloatingCost(59999) != 1 || FloatingCost(70000) != 1 {
		t.Fatal("the floor is 1")
	}
	for _, c := range []int{0, CostBase, CostStandby} {
		if _, ok := TermOfCost(c); ok {
			t.Errorf("cost %d is no active node's", c)
		}
	}
}
