package oscfg

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// Management is the management NIC, rendered as one systemd-networkd file.
// The node keeps the file for the NIC the API listens on; other NICs belong to
// the product's network model.
type Management struct {
	// Interface matches the NIC by name, MAC by hardware address; one of the
	// two (the MAC survives a rename).
	Interface string `json:"interface,omitempty"`
	MAC       string `json:"mac,omitempty"`
	DHCP      bool   `json:"dhcp,omitempty"`
	// Addresses are CIDRs, for example 192.0.2.10/24.
	Addresses []string `json:"addresses,omitempty"`
	Gateway   string   `json:"gateway,omitempty"`
	// GatewayOnLink says the gateway is reachable although no address' subnet
	// contains it (a /32 address with a routed gateway).
	GatewayOnLink bool `json:"gateway_on_link,omitempty"`
	MTU           int  `json:"mtu,omitempty"`
}

var (
	ifaceRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:@-]{0,14}$`)
	macRe   = regexp.MustCompile(`^([0-9a-f]{2}:){5}[0-9a-f]{2}$`)
)

// Validate checks the management settings.
func (m Management) Validate() error {
	if (m.Interface == "") == (m.MAC == "") {
		return errors.New("name the NIC by interface name or by MAC address, one of the two")
	}
	if m.Interface != "" && !ifaceRe.MatchString(m.Interface) {
		return fmt.Errorf("%q is not an interface name", m.Interface)
	}
	if m.MAC != "" && !macRe.MatchString(m.MAC) {
		return fmt.Errorf("%q is not a MAC address (lower-case, colon separated)", m.MAC)
	}
	if m.MTU != 0 && (m.MTU < 576 || m.MTU > 9216) {
		return errors.New("MTU is 576-9216")
	}
	if m.DHCP {
		if len(m.Addresses) > 0 || m.Gateway != "" {
			return errors.New("DHCP and static addresses or a gateway cannot be mixed")
		}
		return nil
	}
	if len(m.Addresses) == 0 {
		return errors.New("give at least one address, or use DHCP")
	}
	var prefixes []netip.Prefix
	seen := map[netip.Addr]bool{}
	for _, a := range m.Addresses {
		p, err := netip.ParsePrefix(a)
		if err != nil || p.Addr().IsUnspecified() || p.Addr().IsMulticast() || p.Addr().IsLoopback() {
			return fmt.Errorf("%q is not an address with a prefix length (CIDR)", a)
		}
		if seen[p.Addr()] {
			return fmt.Errorf("%s is listed twice", p.Addr())
		}
		seen[p.Addr()] = true
		prefixes = append(prefixes, p)
	}
	if m.Gateway == "" {
		return nil
	}
	gw, err := netip.ParseAddr(m.Gateway)
	if err != nil || gw.IsUnspecified() || gw.IsMulticast() {
		return fmt.Errorf("%q is not a gateway address", m.Gateway)
	}
	if seen[gw] {
		return errors.New("the gateway is one of the node's own addresses")
	}
	if !m.GatewayOnLink {
		for _, p := range prefixes {
			if p.Contains(gw) {
				return nil
			}
		}
		return fmt.Errorf("the gateway %s is outside every address' subnet (set gateway_on_link if it is routed)", gw)
	}
	return nil
}

// IPs are the node's own addresses of the NIC, without prefix lengths. A DHCP
// NIC has none known.
func (m Management) IPs() []netip.Addr {
	var out []netip.Addr
	for _, a := range m.Addresses {
		if p, err := netip.ParsePrefix(a); err == nil {
			out = append(out, p.Addr())
		}
	}
	return out
}

// Render returns the networkd .network file.
func (m Management) Render() File {
	var b strings.Builder
	b.WriteString(Header)
	b.WriteString("[Match]\n")
	if m.Interface != "" {
		fmt.Fprintf(&b, "Name=%s\n", m.Interface)
	} else {
		fmt.Fprintf(&b, "MACAddress=%s\n", m.MAC)
	}
	if m.MTU != 0 {
		fmt.Fprintf(&b, "\n[Link]\nMTUBytes=%d\n", m.MTU)
	}
	b.WriteString("\n[Network]\n")
	if m.DHCP {
		b.WriteString("DHCP=ipv4\n")
	} else {
		b.WriteString("DHCP=no\n")
		for _, a := range m.Addresses {
			fmt.Fprintf(&b, "Address=%s\n", a)
		}
	}
	b.WriteString("LinkLocalAddressing=ipv6\nIPv6AcceptRA=no\n")
	if m.Gateway != "" {
		b.WriteString("\n[Route]\n")
		fmt.Fprintf(&b, "Gateway=%s\n", m.Gateway)
		if m.GatewayOnLink {
			b.WriteString("GatewayOnLink=yes\n")
		}
	}
	return File{Path: PathManagement, Mode: 0o644, Content: b.String()}
}

// ParseManagement reads back what Render wrote.
func ParseManagement(content string) Management {
	var m Management
	for _, l := range strings.Split(content, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), "=")
		if !ok {
			continue
		}
		switch k {
		case "Name":
			m.Interface = v
		case "MACAddress":
			m.MAC = v
		case "MTUBytes":
			fmt.Sscanf(v, "%d", &m.MTU)
		case "DHCP":
			m.DHCP = v != "no"
		case "Address":
			m.Addresses = append(m.Addresses, v)
		case "Gateway":
			m.Gateway = v
		case "GatewayOnLink":
			m.GatewayOnLink = v == "yes"
		}
	}
	return m
}
