package oscfg

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Firewall modes.
const (
	FirewallOff       = "off"       // no EasyCore table: the host is as the distribution leaves it
	FirewallAppliance = "appliance" // drop inbound except the node's own ports (from anywhere) and replies
	FirewallScoped    = "scoped"    // as appliance, but the management ports only from ManagementFrom
)

// Paths of the firewall files.
const (
	PathFirewall     = "/etc/easycore/firewall.nft"
	PathFirewallUnit = "/etc/systemd/system/easycore-firewall.service"
	// FirewallTable is the one nftables table the firewall owns; nothing else on the host is touched.
	FirewallTable = "easycore_fw"
)

// Rule is one inbound allow rule.
type Rule struct {
	Name  string `json:"name,omitempty"`
	Proto string `json:"proto"` // tcp, udp, icmp, esp, ospf (89), vrrp (112)
	// Ports for tcp and udp: numbers or ranges ("8443", "5000-5010").
	Ports []string `json:"ports,omitempty"`
	// From limits the rule to these networks (CIDR); empty: anywhere.
	From []string `json:"from,omitempty"`
}

// BaseRule is a port the product itself needs. Management ports are the ones scoped mode limits to
// ManagementFrom (the web UI, the API, SSH); the others (the ePDG's IKE and ESP, for example) stay open.
type BaseRule struct {
	Rule
	Management bool `json:"management,omitempty"`
	// Iface, when set, makes the rule "accept everything arriving on this interface" (the pair link, ha0); Proto and
	// Ports are then ignored.
	Iface string `json:"iface,omitempty"`
}

// Firewall is the operator's setting.
type Firewall struct {
	Mode string `json:"mode"`
	// ManagementFrom are the networks the management ports accept (scoped mode).
	ManagementFrom []string `json:"management_from,omitempty"`
	// Open are extra rules the operator adds.
	Open []Rule `json:"open,omitempty"`
}

var (
	protoOK = map[string]bool{"tcp": true, "udp": true, "icmp": true, "esp": true, "ospf": true, "vrrp": true}
	portRe  = regexp.MustCompile(`^[0-9]{1,5}(-[0-9]{1,5})?$`)
	nameRe  = regexp.MustCompile(`^[A-Za-z0-9 ._-]{0,40}$`)
)

func (b BaseRule) validate() error {
	if b.Iface != "" {
		if !fwIfaceRe.MatchString(b.Iface) {
			return fmt.Errorf("%q is not an interface name", b.Iface)
		}
		return nil
	}
	return b.Rule.validate()
}

var fwIfaceRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$`)

func (r Rule) validate() error {
	if !protoOK[r.Proto] {
		return fmt.Errorf("%q is not a protocol (tcp, udp, icmp, esp, ospf, vrrp)", r.Proto)
	}
	if !nameRe.MatchString(r.Name) {
		return fmt.Errorf("rule name %q has characters that are not allowed", r.Name)
	}
	if r.Proto == "tcp" || r.Proto == "udp" {
		if len(r.Ports) == 0 {
			return fmt.Errorf("%s needs at least one port", r.Proto)
		}
		for _, p := range r.Ports {
			if !portRe.MatchString(p) {
				return fmt.Errorf("%q is not a port or a port range", p)
			}
			lo, hi, _ := strings.Cut(p, "-")
			a, _ := strconv.Atoi(lo)
			b := a
			if hi != "" {
				b, _ = strconv.Atoi(hi)
			}
			if a < 1 || b > 65535 || b < a {
				return fmt.Errorf("%q is outside 1-65535", p)
			}
		}
	} else if len(r.Ports) > 0 {
		return fmt.Errorf("%s has no ports", r.Proto)
	}
	return checkNets(r.From)
}

func checkNets(l []string) error {
	for _, n := range l {
		if _, err := netip.ParsePrefix(n); err != nil {
			return fmt.Errorf("%q is not a network in CIDR form", n)
		}
	}
	return nil
}

// Validate checks the firewall. A scoped firewall with no management networks would lock the operator out, so it
// is refused.
func (f Firewall) Validate() error {
	switch f.Mode {
	case FirewallOff, FirewallAppliance, FirewallScoped:
	default:
		return fmt.Errorf("mode %q is not off, appliance or scoped", f.Mode)
	}
	if err := checkNets(f.ManagementFrom); err != nil {
		return fmt.Errorf("management_from: %w", err)
	}
	if f.Mode == FirewallScoped && len(f.ManagementFrom) == 0 {
		return errors.New("scoped mode needs management_from: with none, nobody could reach the management ports")
	}
	if len(f.Open) > 64 {
		return errors.New("at most 64 extra rules")
	}
	for i, r := range f.Open {
		if err := r.validate(); err != nil {
			return fmt.Errorf("open[%d]: %w", i, err)
		}
	}
	return nil
}

func (r Rule) nft(extraFrom []string, comment string) []string {
	var matches []string
	from := r.From
	if len(extraFrom) > 0 {
		from = extraFrom
	}
	if len(from) > 0 {
		v4, v6 := splitFamilies(from)
		var out []string
		if len(v4) > 0 {
			out = append(out, "ip saddr { "+strings.Join(v4, ", ")+" } ")
		}
		if len(v6) > 0 {
			out = append(out, "ip6 saddr { "+strings.Join(v6, ", ")+" } ")
		}
		// one rule per family
		for _, s := range out {
			matches = append(matches, s+r.proto()+commentOf(comment))
		}
		return matches
	}
	return []string{r.proto() + commentOf(comment)}
}

func splitFamilies(l []string) (v4, v6 []string) {
	for _, n := range l {
		p, _ := netip.ParsePrefix(n)
		if p.Addr().Is4() {
			v4 = append(v4, p.Masked().String())
		} else {
			v6 = append(v6, p.Masked().String())
		}
	}
	return
}

func commentOf(c string) string {
	if c == "" {
		return ""
	}
	return " comment \"" + c + "\""
}

func (r Rule) proto() string {
	switch r.Proto {
	case "tcp", "udp":
		return r.Proto + " dport { " + strings.Join(r.Ports, ", ") + " } accept"
	case "icmp":
		return "meta l4proto { icmp, ipv6-icmp } accept"
	case "esp":
		return "meta l4proto esp accept"
	case "ospf":
		return "ip protocol 89 accept"
	case "vrrp":
		return "ip protocol 112 accept"
	}
	return ""
}

// Render returns the nftables file and the unit that loads it. base are the product's own ports.
func (f Firewall) Render(base []BaseRule) ([]File, error) {
	if err := f.Validate(); err != nil {
		return nil, err
	}
	for i, r := range base {
		if err := r.validate(); err != nil {
			return nil, fmt.Errorf("base rule %d: %w", i, err)
		}
	}
	var b strings.Builder
	b.WriteString(Header)
	fmt.Fprintf(&b, "# Mode: %s. One table (%s); nothing else on the host is touched.\n", f.Mode, FirewallTable)
	fmt.Fprintf(&b, "table inet %s\ndelete table inet %s\n", FirewallTable, FirewallTable)
	if f.Mode != FirewallOff {
		fmt.Fprintf(&b, "table inet %s {\n\tchain input {\n\t\ttype filter hook input priority 0; policy drop;\n", FirewallTable)
		b.WriteString("\t\tiif lo accept\n\t\tct state established,related accept\n\t\tct state invalid drop\n")
		b.WriteString("\t\tmeta l4proto ipv6-icmp accept\n\t\tip protocol icmp icmp type { echo-request, destination-unreachable, time-exceeded } accept\n")
		sorted := append([]BaseRule(nil), base...)
		sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
		for _, r := range sorted {
			if r.Iface != "" {
				b.WriteString("\t\tiifname \"" + r.Iface + "\" accept" + commentOf(r.Name) + "\n")
				continue
			}
			var from []string
			if r.Management && f.Mode == FirewallScoped {
				from = f.ManagementFrom
			}
			for _, l := range r.Rule.nft(from, r.Name) {
				b.WriteString("\t\t" + l + "\n")
			}
		}
		for _, r := range f.Open {
			for _, l := range r.nft(nil, r.Name) {
				b.WriteString("\t\t" + l + "\n")
			}
		}
		b.WriteString("\t}\n}\n")
	}
	unit := "[Unit]\nDescription=EasyCore firewall (nftables table " + FirewallTable + ")\nAfter=network-pre.target\nBefore=network.target\nWants=network-pre.target\n\n" +
		"[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=/usr/sbin/nft -f " + PathFirewall + "\nExecStop=-/usr/sbin/nft delete table inet " + FirewallTable + "\n\n" +
		"[Install]\nWantedBy=multi-user.target\n"
	return []File{{Path: PathFirewall, Mode: 0o644, Content: b.String()}, {Path: PathFirewallUnit, Mode: 0o644, Content: Header + unit}}, nil
}
