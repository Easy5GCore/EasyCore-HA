package oscfg

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// Host is the host name and the extra /etc/hosts lines.
type Host struct {
	// Hostname is the short name (one DNS label).
	Hostname string `json:"hostname"`
	// Domain, when set, makes the FQDN <hostname>.<domain>; the 127.0.1.1 line
	// of /etc/hosts carries both.
	Domain string `json:"domain,omitempty"`
	// Hosts are static name entries (peers, the pair link) kept in /etc/hosts.
	Hosts []HostEntry `json:"hosts,omitempty"`
}

// HostEntry is one /etc/hosts line.
type HostEntry struct {
	Address string   `json:"address"`
	Names   []string `json:"names"`
}

var labelRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// ValidHostname checks one DNS label (RFC 1123, no dots).
func ValidHostname(h string) error {
	if !labelRe.MatchString(h) {
		return fmt.Errorf("%q is not a valid host name (letters, digits and hyphens, 1-63 characters)", h)
	}
	return nil
}

// ValidDomain checks a DNS domain (dot separated labels, up to 253 characters).
func ValidDomain(d string) error {
	if d == "" || len(d) > 253 {
		return fmt.Errorf("%q is not a valid domain", d)
	}
	for _, l := range strings.Split(d, ".") {
		if !labelRe.MatchString(l) {
			return fmt.Errorf("%q is not a valid domain", d)
		}
	}
	return nil
}

// FQDN is the full name.
func (h Host) FQDN() string {
	if h.Domain == "" {
		return h.Hostname
	}
	return h.Hostname + "." + h.Domain
}

// Validate checks the host settings.
func (h Host) Validate() error {
	if err := ValidHostname(h.Hostname); err != nil {
		return err
	}
	if h.Domain != "" {
		if err := ValidDomain(h.Domain); err != nil {
			return err
		}
		if len(h.FQDN()) > 253 {
			return fmt.Errorf("the full name %q is longer than 253 characters", h.FQDN())
		}
	}
	seen := map[string]bool{}
	for _, e := range h.Hosts {
		a, err := netip.ParseAddr(e.Address)
		if err != nil {
			return fmt.Errorf("%q is not an IP address", e.Address)
		}
		if a.IsLoopback() && a.Is4() && a.String() == "127.0.1.1" {
			return fmt.Errorf("127.0.1.1 is the host's own entry and is written by the API")
		}
		if len(e.Names) == 0 {
			return fmt.Errorf("%s has no name", e.Address)
		}
		for _, n := range e.Names {
			if err := ValidDomain(n); err != nil {
				return err
			}
			if seen[strings.ToLower(n)] {
				return fmt.Errorf("%s is listed twice", n)
			}
			seen[strings.ToLower(n)] = true
		}
	}
	return nil
}

// Render returns /etc/hostname and /etc/hosts.
func (h Host) Render() []File {
	var b strings.Builder
	b.WriteString(Header)
	b.WriteString("127.0.0.1 localhost\n")
	own := h.Hostname
	if h.Domain != "" {
		own = h.FQDN() + " " + h.Hostname
	}
	fmt.Fprintf(&b, "127.0.1.1 %s\n", own)
	for _, e := range h.Hosts {
		fmt.Fprintf(&b, "%s %s\n", e.Address, join(e.Names))
	}
	b.WriteString("\n# The following lines are desirable for IPv6 capable hosts\n")
	b.WriteString("::1 localhost ip6-localhost ip6-loopback\nff02::1 ip6-allnodes\nff02::2 ip6-allrouters\n")
	return []File{
		{Path: PathHostname, Mode: 0o644, Content: h.Hostname + "\n"},
		{Path: PathHosts, Mode: 0o644, Content: b.String()},
	}
}
