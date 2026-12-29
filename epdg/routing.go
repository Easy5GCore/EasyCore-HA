package epdg

import (
	"context"
	"fmt"
	"net/netip"
	"slices"

	"github.com/Easy5GCore/EasyCore-HA/ha"
	"github.com/Easy5GCore/EasyCore-HA/ospfview"
)

const vtysh = "vtysh"

// Routing reads this node's view of the area from vtysh (the router- and
// network-LSAs, the transit interface's DR), the floating set from the
// configuration, and the floating addresses present on this node's
// interfaces. Any failure is an "unknown" reading.
func (n *Net) Routing(ctx context.Context) (ha.Routing, error) {
	db, err := readLSDB(ctx, n.run)
	if err != nil {
		return ha.Routing{}, err
	}
	out := ha.Routing{LSDB: db, Floating: sortedAddrs(n.floating)}
	// Dual-active: the identity covers bucket 0 too, the service address
	// the floating set has in active-standby, so the two modes agree while
	// a pair switches (both nodes must also agree on the AAA's addresses).
	if n.cfg.DualActive() && n.cfg.Buckets != nil && !n.legacyIdentity {
		if bs := n.cfg.Buckets.Addrs(); len(bs) > 0 {
			out.IdentityExtra = bs[:1]
		}
	}
	// The DR is informational (an alert when it is not the upstream
	// router): a failed reading leaves it unknown.
	if ij, err := n.run.Run(ctx, vtysh, "-c", "show ip ospf interface json"); err == nil {
		out.DR, _ = ospfview.ParseTransitDR(ij, n.node.Transit)
	}
	all, err := n.allAddrs()
	if err != nil {
		return ha.Routing{}, fmt.Errorf("list the addresses: %w", err)
	}
	for _, iface := range sortedKeys(all) {
		for _, p := range all[iface] {
			if n.floating[p.Addr()] && !slices.Contains(out.Local, p.Addr()) {
				out.Local = append(out.Local, p.Addr())
			}
		}
	}
	return out, nil
}

// ownStubs: this node's own router-LSA still carries a floating stub. A
// failed reading (ospfd down: its adjacency drops, nothing it announced is
// routed) counts as no; the addresses are gone by then anyway.
func (n *Net) ownStubs(ctx context.Context) bool {
	rj, err := n.run.Run(ctx, vtysh, "-c", "show ip ospf database router self-originate json")
	if err != nil {
		n.log.Warn("ePDG network: reading the own router-LSA during a kill", "err", err)
		return false
	}
	rs, err := ospfview.ParseRouterLSAs(rj)
	if err != nil {
		n.log.Warn("ePDG network: reading the own router-LSA during a kill", "err", err)
		return false
	}
	for _, r := range rs {
		if r.Router != n.node.Transit {
			continue
		}
		for _, l := range r.Links {
			if l.Type == ha.LinkStub && l.Bits == 32 && n.floating[netip.Addr(l.ID)] {
				return true
			}
		}
	}
	return false
}

// readLSDB reads area 0's router- and network-LSAs from vtysh (the control
// role and the bucket manager read the same database the same way).
func readLSDB(ctx context.Context, run Runner) (ha.LSDB, error) {
	rj, err := run.Run(ctx, vtysh, "-c", "show ip ospf database router json")
	if err != nil {
		return ha.LSDB{}, err
	}
	nj, err := run.Run(ctx, vtysh, "-c", "show ip ospf database network json")
	if err != nil {
		return ha.LSDB{}, err
	}
	return ospfview.ParseLSDB(rj, nj)
}
