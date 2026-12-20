package ha

import (
	"net/netip"
	"slices"
)

// The arbiter (plan 3.1): the routers' own view, recomputed in each node.
//
// Every floating /32 is a stub link in its holder's router-LSA. The upstream
// router forwards to it only if its shortest-path-first run reaches the
// holder across the transit network: the holder's router-LSA has a transit
// link to the network's network-LSA, and that network-LSA lists the holder
// (the two-way check). All routers of the area share the link-state
// database, so a node walks it the same way from its own router-LSA:
// "routed" is reached by the walk, "attached" is that the walk reaches the
// pair's upstream router, whose view it then is.
//
// Everything here is a pure function of one LSDB reading.

// MaxAge is the age at which an LSA is being flushed: it is ignored.
const MaxAge = 3600

// Floating-address OSPF costs (plan 3.3). The active node's floating stubs
// carry CostBase - term, so a newer active always has the lower cost and the
// routers never spread a /32 over holders of different terms. A node that is
// not active renders CostStandby: a leaked stub never outranks an active.
const (
	CostBase    = 60000
	CostStandby = 65535
)

// FloatingCost is the cost of the floating stubs of the active node of term
// term: CostBase - term, never below 1 (the floor is reached at term 59999;
// the controller alerts long before, at TermAlert).
func FloatingCost(term uint64) int {
	if term >= CostBase-1 {
		return 1
	}
	return CostBase - int(term)
}

// TermOfCost is the term a floating cost stands for; false for a cost that
// no active node renders (0, CostBase and above: a standby's or none).
func TermOfCost(cost int) (uint64, bool) {
	if cost < 1 || cost >= CostBase {
		return 0, false
	}
	return uint64(CostBase - cost), true
}

// TermAlert is the term above which the controller alerts that the cost
// floor comes near.
const TermAlert = 50000

// LinkType is the type of a router-LSA link.
type LinkType uint8

// Router-LSA link types (RFC 2328 A.4.2).
const (
	LinkP2P LinkType = iota + 1
	LinkTransit
	LinkStub
	LinkVirtual
)

// RouterLink is one link of a router-LSA.
type RouterLink struct {
	Type LinkType
	// ID: a transit link's designated router interface address (the
	// network-LSA's link state ID); a stub's network address; a
	// point-to-point link's neighbour router ID.
	ID netip.Addr
	// Bits is a stub link's mask length.
	Bits int
	Cost int
}

// RouterLSA is one router-LSA of the area.
type RouterLSA struct {
	Router netip.Addr // advertising router (= link state ID)
	Age    int
	Links  []RouterLink
}

// NetworkLSA is one network-LSA of the area, originated by a transit
// network's designated router.
type NetworkLSA struct {
	ID       netip.Addr // the DR's interface address
	Router   netip.Addr // advertising router: the DR
	Age      int
	Attached []netip.Addr // router IDs
}

// LSDB is the area's link-state database: what the walk needs of it.
type LSDB struct {
	Routers  []RouterLSA
	Networks []NetworkLSA
}

// Holder is a router whose router-LSA carries floating /32s.
type Holder struct {
	Router netip.Addr
	// Cost and MaxCost are its lowest and highest floating stub costs.
	Cost, MaxCost int
	Addrs         []netip.Addr
	Age           int
}

// Assessment is what one LSDB reading says about the pair.
type Assessment struct {
	// SelfLSA: this node's own router-LSA is in the database.
	SelfLSA bool
	// Attached: the walk from this node's router-LSA reaches the upstream
	// router.
	Attached bool
	// PeerRouted: the walk reaches the peer.
	PeerRouted bool
	// Peer is the peer's router-LSA's floating stubs (nil: none), reached
	// or not.
	Peer *Holder
	// PeerHolds: the peer is routed and its router-LSA carries floating
	// stubs. Only the peer is a holder (plan 3.2).
	PeerHolds bool
	// Foreign are reached routers other than this node and the peer whose
	// router-LSA carries one of the pair's floating /32s. They block
	// exclusivity and raise an alert; they never trigger D1 or a term.
	Foreign []Holder
	// Own are the floating stubs of this node's own router-LSA (nil:
	// none), with the LSA's age.
	Own *Holder
}

// Exclusive is X: attached, and no holder but this node (neither the
// routed peer nor a foreign router).
func (a Assessment) Exclusive() bool {
	return a.Attached && !a.PeerHolds && len(a.Foreign) == 0
}

// Outranked is D1 from an active node's side: the peer is a routed holder
// with a lower floating cost than ownCost; on equal costs node b gives way.
func (a Assessment) Outranked(ownCost int, selfIsB bool) bool {
	if !a.PeerHolds || a.Peer == nil {
		return false
	}
	return a.Peer.Cost < ownCost || (a.Peer.Cost == ownCost && selfIsB)
}

// Assess walks db from self and reports the pair's view. floating is the
// pair's floating /32 set; upstream the router ID of the pair's upstream
// router (attached = reached).
func Assess(db LSDB, self, peer, upstream netip.Addr, floating map[netip.Addr]bool) Assessment {
	reached := Walk(db, self)
	var out Assessment
	out.SelfLSA = reached[self]
	out.Attached = upstream.IsValid() && upstream != self && reached[upstream]
	out.PeerRouted = reached[peer]
	for _, r := range db.Routers {
		if r.Age >= MaxAge {
			continue
		}
		h := floatingStubs(r, floating)
		if h == nil {
			continue
		}
		switch r.Router {
		case self:
			out.Own = h
		case peer:
			out.Peer = h
			out.PeerHolds = reached[peer]
		default:
			if reached[r.Router] {
				out.Foreign = append(out.Foreign, *h)
			}
		}
	}
	slices.SortFunc(out.Foreign, func(a, b Holder) int { return a.Router.Compare(b.Router) })
	return out
}

// floatingStubs is r's floating /32 stub links, nil when it has none.
func floatingStubs(r RouterLSA, floating map[netip.Addr]bool) *Holder {
	var h *Holder
	for _, l := range r.Links {
		if l.Type != LinkStub || l.Bits != 32 || !floating[l.ID] {
			continue
		}
		if h == nil {
			h = &Holder{Router: r.Router, Cost: l.Cost, MaxCost: l.Cost, Age: r.Age}
		}
		h.Cost = min(h.Cost, l.Cost)
		h.MaxCost = max(h.MaxCost, l.Cost)
		if !slices.Contains(h.Addrs, l.ID) {
			h.Addrs = append(h.Addrs, l.ID)
		}
	}
	if h != nil {
		slices.SortFunc(h.Addrs, func(a, b netip.Addr) int { return a.Compare(b) })
	}
	return h
}

// Walk returns the routers the shortest-path-first walk reaches from self's
// router-LSA (self included when its LSA is there), following transit links
// to the network-LSA of each link's own designated router and
// point-to-point links, both with the two-way check. LSAs at MaxAge are
// ignored. Link costs do not matter for reachability.
func Walk(db LSDB, self netip.Addr) map[netip.Addr]bool {
	routers := map[netip.Addr]*RouterLSA{}
	for i := range db.Routers {
		r := &db.Routers[i]
		if r.Age >= MaxAge {
			continue
		}
		if old, ok := routers[r.Router]; !ok || r.Age < old.Age {
			routers[r.Router] = r
		}
	}
	nets := map[netip.Addr][]*NetworkLSA{}
	for i := range db.Networks {
		n := &db.Networks[i]
		if n.Age >= MaxAge {
			continue
		}
		nets[n.ID] = append(nets[n.ID], n)
	}
	reached := map[netip.Addr]bool{}
	if routers[self] == nil {
		return reached
	}
	reached[self] = true
	queue := []netip.Addr{self}
	visit := func(r netip.Addr) {
		if !reached[r] && routers[r] != nil {
			reached[r] = true
			queue = append(queue, r)
		}
	}
	for len(queue) > 0 {
		v := queue[0]
		queue = queue[1:]
		for _, l := range routers[v].Links {
			switch l.Type {
			case LinkTransit:
				for _, n := range nets[l.ID] {
					if !slices.Contains(n.Attached, v) {
						continue // the network does not list v: no two-way connectivity
					}
					for _, w := range n.Attached {
						if w != v && hasLink(routers[w], LinkTransit, n.ID) {
							visit(w)
						}
					}
				}
			case LinkP2P:
				if hasLink(routers[l.ID], LinkP2P, v) {
					visit(l.ID)
				}
			}
		}
	}
	return reached
}

func hasLink(r *RouterLSA, t LinkType, id netip.Addr) bool {
	if r == nil {
		return false
	}
	return slices.ContainsFunc(r.Links, func(l RouterLink) bool { return l.Type == t && l.ID == id })
}

// DRs are the designated routers (advertising routers of reachable
// network-LSAs) on the transit links of self's router-LSA.
func DRs(db LSDB, self netip.Addr) []netip.Addr {
	var own *RouterLSA
	for i := range db.Routers {
		if db.Routers[i].Router == self && db.Routers[i].Age < MaxAge {
			own = &db.Routers[i]
		}
	}
	if own == nil {
		return nil
	}
	var out []netip.Addr
	for _, l := range own.Links {
		if l.Type != LinkTransit {
			continue
		}
		for _, n := range db.Networks {
			if n.ID == l.ID && n.Age < MaxAge && slices.Contains(n.Attached, self) && !slices.Contains(out, n.Router) {
				out = append(out, n.Router)
			}
		}
	}
	return out
}
