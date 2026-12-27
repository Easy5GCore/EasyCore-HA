package oscfg

import (
	"errors"
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// PathLogShip is the rsyslog forwarding file.
const PathLogShip = "/etc/rsyslog.d/60-easycore-ship.conf"

// LogDestination is one syslog server.
type LogDestination struct {
	Name string `json:"name"`
	Host string `json:"host"`
	Port int    `json:"port"`
	// Proto is udp or tcp.
	Proto string `json:"proto"`
}

// LogShip is the syslog forwarding setting.
type LogShip struct {
	Destinations []LogDestination `json:"destinations"`
}

// Validate checks the destinations.
func (l LogShip) Validate() error {
	seen := map[string]bool{}
	for _, d := range l.Destinations {
		if !nameRe.MatchString(d.Name) || d.Name == "" {
			return fmt.Errorf("destination name %q is not allowed", d.Name)
		}
		if seen[d.Name] {
			return fmt.Errorf("%s is listed twice", d.Name)
		}
		seen[d.Name] = true
		if _, err := netip.ParseAddr(d.Host); err != nil && !labelOK(d.Host) {
			return fmt.Errorf("%q is not an address or a host name", d.Host)
		}
		if d.Port < 1 || d.Port > 65535 {
			return errors.New("port is 1-65535")
		}
		if d.Proto != "udp" && d.Proto != "tcp" {
			return errors.New("proto is udp or tcp")
		}
	}
	return nil
}

func labelOK(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for _, p := range strings.Split(h, ".") {
		if p == "" || len(p) > 63 || strings.Trim(p, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-") != "" {
			return false
		}
	}
	return true
}

// Render returns the rsyslog forwarding file (an empty file when there are no destinations).
func (l LogShip) Render() (File, error) {
	if err := l.Validate(); err != nil {
		return File{}, err
	}
	ds := append([]LogDestination(nil), l.Destinations...)
	sort.Slice(ds, func(i, j int) bool { return ds[i].Name < ds[j].Name })
	var b strings.Builder
	b.WriteString(Header)
	for _, d := range ds {
		at := "@"
		if d.Proto == "tcp" {
			at = "@@"
		}
		host := d.Host
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		fmt.Fprintf(&b, "# %s\n*.* %s%s:%d\n", d.Name, at, host, d.Port)
	}
	return File{Path: PathLogShip, Mode: 0o644, Content: b.String()}, nil
}
