// Package ospfview parses the OSPF link-state database as FRR prints it into
// the ha package's LSDB, for the controller's walk.
package ospfview

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"github.com/Easy5GCore/EasyCore-HA/ha"
)

// The link-state database as FRR's vtysh prints it (`show ip ospf database
// router json`, `... network json`), parsed into ha.LSDB for the walk.
// Only area 0.0.0.0 is read: the pair and its upstream router are in the
// backbone.

const backbone = "0.0.0.0"

type lsaHeader struct {
	Age               int    `json:"lsaAge"`
	LinkStateID       string `json:"linkStateId"`
	AdvertisingRouter string `json:"advertisingRouter"`
}

type routerLinkJSON struct {
	LinkType string `json:"linkType"`
	// Transit: the DR's interface address; stub: the network; p2p: the
	// neighbour router ID.
	DR       string `json:"designatedRouterAddress"`
	Network  string `json:"networkAddress"`
	Mask     string `json:"networkMask"`
	Neighbor string `json:"neighborRouterId"`
	Metric   *int   `json:"tos0Metric"`
}

type routerLSAJSON struct {
	lsaHeader
	// FRR prints the links as an object ("link0": {...}); later versions
	// may print an array. Both are read.
	Links json.RawMessage `json:"routerLinks"`
}

type networkLSAJSON struct {
	lsaHeader
	// FRR spells it "attchedRouters" (sic) in the releases this was written
	// against; the corrected spelling is read too.
	Attached  json.RawMessage `json:"attachedRouters"`
	Attached2 json.RawMessage `json:"attchedRouters"`
}

type lsaDoc[T any] struct {
	Router  *struct{ Areas map[string][]T } `json:"routerLinkStates"`
	Network *struct{ Areas map[string][]T } `json:"networkLinkStates"`
}

// ParseRouterLSAs reads `show ip ospf database router json`.
func ParseRouterLSAs(s string) ([]ha.RouterLSA, error) {
	var d lsaDoc[routerLSAJSON]
	if err := decodeVtysh(s, &d); err != nil {
		return nil, err
	}
	if d.Router == nil {
		return nil, nil
	}
	var out []ha.RouterLSA
	for _, j := range d.Router.Areas[backbone] {
		rid, err := netip.ParseAddr(j.AdvertisingRouter)
		if err != nil {
			return nil, fmt.Errorf("router-LSA: advertising router %q", j.AdvertisingRouter)
		}
		links, err := decodeLinks(j.Links)
		if err != nil {
			return nil, fmt.Errorf("router-LSA %s: %w", rid, err)
		}
		lsa := ha.RouterLSA{Router: rid, Age: j.Age}
		for _, l := range links {
			rl, ok, err := l.link()
			if err != nil {
				return nil, fmt.Errorf("router-LSA %s: %w", rid, err)
			}
			if ok {
				lsa.Links = append(lsa.Links, rl)
			}
		}
		out = append(out, lsa)
	}
	return out, nil
}

func decodeLinks(raw json.RawMessage) ([]routerLinkJSON, error) {
	raw = json.RawMessage(strings.TrimSpace(string(raw)))
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	if raw[0] == '[' {
		var arr []routerLinkJSON
		err := json.Unmarshal(raw, &arr)
		return arr, err
	}
	var m map[string]routerLinkJSON
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]routerLinkJSON, 0, len(m))
	for _, k := range keys {
		out = append(out, m[k])
	}
	return out, nil
}

// link converts one link; ok is false for a type the walk does not use.
func (l routerLinkJSON) link() (ha.RouterLink, bool, error) {
	cost := 0
	if l.Metric != nil {
		cost = *l.Metric
	}
	t := strings.ToLower(l.LinkType)
	parse := func(what, v string) (netip.Addr, error) {
		a, err := netip.ParseAddr(v)
		if err != nil {
			return a, fmt.Errorf("%s link: %s %q", l.LinkType, what, v)
		}
		return a, nil
	}
	switch {
	case strings.Contains(t, "transit"):
		a, err := parse("designated router address", l.DR)
		return ha.RouterLink{Type: ha.LinkTransit, ID: a, Cost: cost}, err == nil, err
	case strings.Contains(t, "stub"):
		a, err := parse("network address", l.Network)
		if err != nil {
			return ha.RouterLink{}, false, err
		}
		m, err := parse("network mask", l.Mask)
		if err != nil {
			return ha.RouterLink{}, false, err
		}
		bits := maskBits(m)
		if bits < 0 {
			return ha.RouterLink{}, false, fmt.Errorf("stub link: mask %q", l.Mask)
		}
		return ha.RouterLink{Type: ha.LinkStub, ID: a, Bits: bits, Cost: cost}, true, nil
	case strings.Contains(t, "point-to-point"):
		a, err := parse("neighbor router id", l.Neighbor)
		return ha.RouterLink{Type: ha.LinkP2P, ID: a, Cost: cost}, err == nil, err
	}
	return ha.RouterLink{}, false, nil
}

// maskBits is the length of a contiguous IPv4 mask, -1 otherwise.
func maskBits(m netip.Addr) int {
	if !m.Is4() {
		return -1
	}
	b := m.As4()
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	n := 0
	for v&0x80000000 != 0 {
		n++
		v <<= 1
	}
	if v != 0 {
		return -1
	}
	return n
}

// ParseNetworkLSAs reads `show ip ospf database network json`.
func ParseNetworkLSAs(s string) ([]ha.NetworkLSA, error) {
	var d lsaDoc[networkLSAJSON]
	if err := decodeVtysh(s, &d); err != nil {
		return nil, err
	}
	if d.Network == nil {
		return nil, nil
	}
	var out []ha.NetworkLSA
	for _, j := range d.Network.Areas[backbone] {
		id, err1 := netip.ParseAddr(j.LinkStateID)
		adv, err2 := netip.ParseAddr(j.AdvertisingRouter)
		if err1 != nil || err2 != nil {
			return nil, fmt.Errorf("network-LSA %q from %q: unreadable addresses", j.LinkStateID, j.AdvertisingRouter)
		}
		raw := j.Attached
		if len(strings.TrimSpace(string(raw))) == 0 {
			raw = j.Attached2
		}
		att, err := attachedRouters(raw)
		if err != nil {
			return nil, fmt.Errorf("network-LSA %s: %w", id, err)
		}
		out = append(out, ha.NetworkLSA{ID: id, Router: adv, Age: j.Age, Attached: att})
	}
	return out, nil
}

// attachedRouters reads {"rid": {"attachedRouterId": "rid"}, ...} or an
// array of such objects or of plain strings.
func attachedRouters(raw json.RawMessage) ([]netip.Addr, error) {
	raw = json.RawMessage(strings.TrimSpace(string(raw)))
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	type entry struct {
		ID string `json:"attachedRouterId"`
	}
	var ids []string
	switch raw[0] {
	case '{':
		var m map[string]json.RawMessage
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, err
		}
		for k, v := range m {
			var e entry
			if json.Unmarshal(v, &e) == nil && e.ID != "" {
				ids = append(ids, e.ID)
			} else {
				ids = append(ids, k)
			}
		}
	case '[':
		var arr []json.RawMessage
		if err := json.Unmarshal(raw, &arr); err != nil {
			return nil, err
		}
		for _, v := range arr {
			var e entry
			var s string
			switch {
			case json.Unmarshal(v, &e) == nil && e.ID != "":
				ids = append(ids, e.ID)
			case json.Unmarshal(v, &s) == nil:
				ids = append(ids, s)
			}
		}
	default:
		return nil, fmt.Errorf("attached routers: unexpected JSON")
	}
	sort.Strings(ids)
	out := make([]netip.Addr, 0, len(ids))
	for _, s := range ids {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("attached router %q", s)
		}
		out = append(out, a)
	}
	return out, nil
}

// ParseLSDB reads both outputs into one database.
func ParseLSDB(routerJSON, networkJSON string) (ha.LSDB, error) {
	r, err := ParseRouterLSAs(routerJSON)
	if err != nil {
		return ha.LSDB{}, err
	}
	n, err := ParseNetworkLSAs(networkJSON)
	if err != nil {
		return ha.LSDB{}, err
	}
	return ha.LSDB{Routers: r, Networks: n}, nil
}

type ospfInterfaceJSON struct {
	Interfaces map[string]struct {
		IPAddress string `json:"ipAddress"`
		DRID      string `json:"drId"`
		DRAddress string `json:"drAddress"`
		State     string `json:"state"`
	} `json:"interfaces"`
}

// ParseTransitDR reads `show ip ospf interface json`: the designated
// router's router ID on the interface whose address is transit (zero when
// there is none or it is unknown).
func ParseTransitDR(s string, transit netip.Addr) (netip.Addr, error) {
	var d ospfInterfaceJSON
	if err := decodeVtysh(s, &d); err != nil {
		return netip.Addr{}, err
	}
	for _, i := range d.Interfaces {
		if i.IPAddress != transit.String() {
			continue
		}
		if a, err := netip.ParseAddr(i.DRID); err == nil && !a.IsUnspecified() {
			return a, nil
		}
	}
	return netip.Addr{}, nil
}

// decodeVtysh decodes vtysh's JSON; an empty answer (ospfd without any
// neighbor or LSA prints "{}" or nothing) is an empty document.
func decodeVtysh(s string, v any) error {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	if err := json.Unmarshal([]byte(s), v); err != nil {
		return errors.New("vtysh: unreadable JSON: " + err.Error())
	}
	return nil
}
