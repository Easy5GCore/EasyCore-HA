package oscfg

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Time is the time zone and the chrony configuration.
type Time struct {
	// Zone is an IANA name such as Europe/Berlin. Empty keeps the host's.
	Zone string `json:"zone,omitempty"`
	// UbuntuPools keeps Ubuntu's own sources (the stock chrony.conf pool lines).
	UbuntuPools bool         `json:"ubuntu_pools"`
	Servers     []TimeServer `json:"servers"`
	// Allow lists networks that may use this host as a time server (for
	// example eNodeBs). Empty: the host serves no one.
	Allow []string `json:"allow,omitempty"`
	// LocalStratum keeps serving time while no source is reachable (0: off).
	LocalStratum int `json:"local_stratum,omitempty"`
}

// TimeServer is one NTP source.
type TimeServer struct {
	Host   string `json:"host"`
	Pool   bool   `json:"pool,omitempty"`
	NTS    bool   `json:"nts,omitempty"`
	Prefer bool   `json:"prefer,omitempty"`
}

var zoneRe = regexp.MustCompile(`^[A-Za-z0-9_+-]+(/[A-Za-z0-9_+-]+){0,2}$`)

// ValidZone checks the shape of a zone name (no traversal). Use ZoneExists to
// check it against the host's zoneinfo.
func ValidZone(z string) error {
	if !zoneRe.MatchString(z) || strings.Contains(z, "..") {
		return fmt.Errorf("%q is not a time zone name such as Europe/Berlin or UTC", z)
	}
	return nil
}

// ZoneExists reports whether zoneinfoDir (usually /usr/share/zoneinfo) has the zone.
func ZoneExists(zoneinfoDir, z string) bool {
	if ValidZone(z) != nil {
		return false
	}
	fi, err := os.Stat(filepath.Join(zoneinfoDir, z))
	return err == nil && fi.Mode().IsRegular()
}

// Validate checks the time settings.
func (t Time) Validate() error {
	if t.Zone != "" {
		if err := ValidZone(t.Zone); err != nil {
			return err
		}
	}
	if !t.UbuntuPools && len(t.Servers) == 0 {
		return errors.New("add at least one time server, or keep Ubuntu's pools")
	}
	seen := map[string]bool{}
	for _, s := range t.Servers {
		h := strings.TrimSpace(s.Host)
		if _, err := netip.ParseAddr(h); err != nil {
			if err := ValidDomain(h); err != nil {
				return fmt.Errorf("%q is not a host name or IP address", s.Host)
			}
		} else if s.Pool || s.NTS {
			return fmt.Errorf("%s is an address: pool and NTS need a name", h)
		}
		if seen[strings.ToLower(h)] {
			return fmt.Errorf("%s is listed twice", h)
		}
		seen[strings.ToLower(h)] = true
	}
	for _, a := range t.Allow {
		if _, err := netip.ParsePrefix(a); err != nil {
			if _, err := netip.ParseAddr(a); err != nil {
				return fmt.Errorf("%q is not a network (CIDR) or address", a)
			}
		}
	}
	if t.LocalStratum < 0 || t.LocalStratum > 15 {
		return errors.New("local stratum is 1-15, or 0 for off")
	}
	return nil
}

// Render returns chrony's sources.d and conf.d files. The zone is applied with
// timedatectl (see ZoneCommand), not by a file.
func (t Time) Render() []File {
	var b strings.Builder
	b.WriteString(Header)
	for _, s := range t.Servers {
		kind, opts := "server", " iburst"
		if s.Pool {
			kind, opts = "pool", opts+" maxsources 4"
		}
		if s.NTS {
			opts += " nts"
		}
		if s.Prefer {
			opts += " prefer"
		}
		fmt.Fprintf(&b, "%s %s%s\n", kind, strings.TrimSpace(s.Host), opts)
	}
	src := b.String()
	b.Reset()
	b.WriteString(Header)
	for _, a := range t.Allow {
		fmt.Fprintf(&b, "allow %s\n", a)
	}
	if t.LocalStratum > 0 {
		fmt.Fprintf(&b, "local stratum %d\n", t.LocalStratum)
	}
	return []File{
		{Path: PathChronySource, Mode: 0o644, Content: src},
		{Path: PathChronyConf, Mode: 0o644, Content: b.String()},
	}
}

// ZoneCommand is the command that applies the zone: argv for exec, never a
// shell string.
func (t Time) ZoneCommand() []string {
	if t.Zone == "" {
		return nil
	}
	return []string{"timedatectl", "set-timezone", t.Zone}
}

// ParseTime reads back what Render wrote.
func ParseTime(sources, conf string, ubuntuPools bool) Time {
	t := Time{UbuntuPools: ubuntuPools, Servers: []TimeServer{}}
	for _, l := range strings.Split(sources, "\n") {
		f := strings.Fields(l)
		if len(f) < 2 || (f[0] != "server" && f[0] != "pool") {
			continue
		}
		s := TimeServer{Host: f[1], Pool: f[0] == "pool"}
		for _, o := range f[2:] {
			switch o {
			case "nts":
				s.NTS = true
			case "prefer":
				s.Prefer = true
			}
		}
		t.Servers = append(t.Servers, s)
	}
	for _, l := range strings.Split(conf, "\n") {
		f := strings.Fields(l)
		switch {
		case len(f) == 2 && f[0] == "allow":
			t.Allow = append(t.Allow, f[1])
		case len(f) == 3 && f[0] == "local" && f[1] == "stratum":
			t.LocalStratum, _ = strconv.Atoi(f[2])
		}
	}
	return t
}
