package oscfg

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// Resolvers are the host's DNS servers (systemd-resolved).
type Resolvers struct {
	Servers []string `json:"servers"`
	// Search are the search domains.
	Search []string `json:"search,omitempty"`
	// Fallback are used when Servers do not answer. Empty: none (the
	// distribution's built-in fallbacks are switched off, so the host never
	// asks a resolver the operator did not name).
	Fallback []string `json:"fallback,omitempty"`
}

func checkIPs(kind string, l []string) error {
	seen := map[string]bool{}
	for _, s := range l {
		a, err := netip.ParseAddr(s)
		if err != nil || a.IsUnspecified() || a.IsMulticast() {
			return fmt.Errorf("%q is not a usable %s address", s, kind)
		}
		if seen[a.String()] {
			return fmt.Errorf("%s is listed twice", s)
		}
		seen[a.String()] = true
	}
	return nil
}

// Validate checks the resolvers.
func (r Resolvers) Validate() error {
	if len(r.Servers) == 0 {
		return errors.New("name at least one resolver")
	}
	if len(r.Servers) > 8 || len(r.Fallback) > 8 {
		return errors.New("at most 8 resolvers")
	}
	if err := checkIPs("resolver", r.Servers); err != nil {
		return err
	}
	if err := checkIPs("fallback resolver", r.Fallback); err != nil {
		return err
	}
	for _, d := range r.Search {
		if err := ValidDomain(d); err != nil {
			return err
		}
	}
	return nil
}

// Render returns the resolved.conf.d drop-in.
func (r Resolvers) Render() File {
	var b strings.Builder
	b.WriteString(Header)
	b.WriteString("[Resolve]\n")
	fmt.Fprintf(&b, "DNS=%s\n", join(r.Servers))
	// FallbackDNS= with no value clears the built-in list.
	fmt.Fprintf(&b, "FallbackDNS=%s\n", join(r.Fallback))
	if len(r.Search) > 0 {
		fmt.Fprintf(&b, "Domains=%s\n", join(r.Search))
	}
	return File{Path: PathResolved, Mode: 0o644, Content: b.String()}
}

// ParseResolvers reads back what Render wrote.
func ParseResolvers(content string) Resolvers {
	r := Resolvers{Servers: []string{}}
	for _, l := range strings.Split(content, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), "=")
		if !ok {
			continue
		}
		switch k {
		case "DNS":
			r.Servers = strings.Fields(v)
		case "FallbackDNS":
			r.Fallback = strings.Fields(v)
		case "Domains":
			r.Search = strings.Fields(v)
		}
	}
	return r
}
