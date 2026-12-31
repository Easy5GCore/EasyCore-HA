// Package agw is the network and services part of an active/standby pair of
// EasyAGW hosts (the trusted Wi-Fi access gateway, TWAG): an ha.Network for
// the controller of package ha.
//
// The active node holds the floating RADIUS address (TWAG_IP, also the GRE
// tunnel endpoint) on a dummy link announced into OSPF, writes "active" into
// the daemon's role file and runs the daemon (easyagw.service); when the site
// has an access side (a VLAN or the SoftGRE bridge) it announces the virtual
// gateway with gratuitous ARP. The standby holds none of it: no address, the
// daemon stopped, "standby" in the role file, and an egress guard that drops
// anything sent from the floating source. Everything that makes a node
// active lives under /run, so a node that boots is never active. Every host
// change passes the controller's gate (ha.Permit).
//
// Health comes from the daemon's own admin API (GET /api/v1/health: the
// RADIUS listener, the STa peer, the S2a echo, gtp0), so a gateway that runs
// but cannot serve fails over like an ePDG whose services fail.
//
// A node's role is described completely by one YAML file (Config, default
// /etc/agw/ha/agw.yaml), the same on both nodes.
package agw

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/goccy/go-yaml"
)

// DefaultConfigPath is where the controller reads the configuration.
const DefaultConfigPath = "/etc/agw/ha/agw.yaml"

// Config is the EasyAGW host's HA configuration.
type Config struct {
	// Floating are the floating /32s (TWAG_IP) and the dummy link that
	// carries them.
	Floating Floating `yaml:"floating"`
	// OSPFInterface is the interface whose `ip ospf cost` carries the
	// floating cost (default: the floating link).
	OSPFInterface string `yaml:"ospf_interface"`
	// FRRConf is the file the cost is persisted in (default
	// /etc/frr/frr.conf). FRR is never reloaded.
	FRRConf string `yaml:"frr_conf"`
	// Units are started in this order by the active target (and stopped in
	// the reverse order by a release); each waits for its listeners.
	Units []Unit `yaml:"units"`
	// Slice is the systemd slice the daemon lives in: the kill works on its
	// cgroup.
	Slice string `yaml:"slice"`
	// RoleFile is the daemon's role file: the controller writes "active"
	// before it starts the daemon and "standby" before it stops it (the
	// daemon reads it at start and polls it every second).
	RoleFile string `yaml:"role_file"`
	// HealthURL is the daemon's unauthenticated health (GET
	// /api/v1/health): 200 or 503 with {"ok","role","checks":{...}}.
	HealthURL string `yaml:"health_url"`
	// Checks are the daemon's checks that count on the active node (sta,
	// s2a_echo, gtp0, radius_listener, radsec_listener). Empty: every check
	// the daemon reports.
	Checks []string `yaml:"checks"`
	// Access is the access side the virtual gateway lives on (a VLAN
	// interface or the tunnel bridge); empty for an auth_only site without
	// one. The active node announces the gateway there with gratuitous ARP.
	Access Access `yaml:"access"`
	// Cleanup is what a node that gives the service up removes of what a
	// killed daemon leaves behind.
	Cleanup Cleanup `yaml:"cleanup"`
	// Sync is what the standby copies from the active node.
	Sync Sync `yaml:"sync"`
	// Wait is how long each unit may take to start and bind, and the daemon
	// to say it is active (default 60s).
	Wait time.Duration `yaml:"wait"`
	// StopWait is how long a release waits for the daemon to report the
	// standby role (its sessions released at the PGW) before it stops the
	// unit anyway (default 15s).
	StopWait time.Duration `yaml:"stop_wait"`
	// RoleListen is the host:port of the public read-only role (GET
	// /ha/role, for the other appliances' cluster view). Default: the node's
	// management address, TCP 7846; "off" turns it off.
	RoleListen string `yaml:"role_listen"`
}

// Floating is the pair's floating addresses.
type Floating struct {
	// Link is the dummy interface that carries them; its persistent
	// networkd file is NetworkFile.
	Link string `yaml:"link"`
	// NetworkFile is the persistent .network file the drop-in belongs to
	// (default <link>.network).
	NetworkFile string `yaml:"network_file"`
	// Addresses are IPv4 /32 prefixes.
	Addresses []string `yaml:"addresses"`
}

// Unit is one service of the active target.
type Unit struct {
	Name string `yaml:"name"`
	// Listen are the sockets that must be bound before the next unit
	// starts: "udp 198.51.100.30:1812".
	Listen []string `yaml:"listen"`
}

// Access is the access side of the virtual gateway.
type Access struct {
	// Interface is the access interface (the VLAN sub-interface, the NIC,
	// or the tunnel bridge). Empty: no access side, no gratuitous ARP.
	Interface string `yaml:"interface"`
	// Gateway is the virtual gateway's IPv4 address.
	Gateway string `yaml:"gateway"`
	// GARP is how the gateway is announced.
	GARP GARP `yaml:"garp"`
}

// GARP is the gratuitous ARP of a promotion.
type GARP struct {
	// Count frames at Interval apart right after the promotion (default 3,
	// 200ms).
	Count    int           `yaml:"count"`
	Interval time.Duration `yaml:"interval"`
	// RepeatFor: each reconcile of the active node (every 5 s) sends one
	// more for this long after the promotion (default 30s; 0s: none), so an
	// access point whose tunnel is learned a little later gets one too.
	RepeatFor *time.Duration `yaml:"repeat_for"`
}

// Cleanup is what a node removes when it gives the service up.
type Cleanup struct {
	// Links are interfaces the daemon makes (gtp0, the tunnel bridge):
	// deleted when present.
	Links []string `yaml:"links"`
	// LinkPrefixes: every interface whose name starts with one of them is
	// deleted (the per-AP GRE ports, "gre-").
	LinkPrefixes []string `yaml:"link_prefixes"`
}

// Sync is the standby's copy of the active node's files.
type Sync struct {
	Paths []string `yaml:"paths"`
	Trees []string `yaml:"trees"`
	// ReleaseFile, when set, holds the release of the kit this node runs:
	// the standby copies nothing while the active's names another.
	ReleaseFile string `yaml:"release_file"`
}

// Listener is a parsed Unit.Listen entry.
type Listener struct {
	Proto string // "tcp" or "udp"
	Addr  netip.AddrPort
}

func (l Listener) String() string { return l.Proto + " " + l.Addr.String() }

// ParseListener parses "udp 198.51.100.30:1812".
func ParseListener(s string) (Listener, error) {
	f := strings.Fields(s)
	if len(f) != 2 || (f[0] != "tcp" && f[0] != "udp") {
		return Listener{}, fmt.Errorf("listener %q: want \"tcp|udp <IPv4>:<port>\"", s)
	}
	ap, err := netip.ParseAddrPort(f[1])
	if err != nil || !ap.Addr().Is4() || ap.Port() == 0 {
		return Listener{}, fmt.Errorf("listener %q: want an IPv4 address and a port", s)
	}
	return Listener{Proto: f[0], Addr: ap}, nil
}

// Listeners are a unit's parsed listeners (Validate has checked them).
func (u Unit) Listeners() []Listener {
	var out []Listener
	for _, s := range u.Listen {
		if l, err := ParseListener(s); err == nil {
			out = append(out, l)
		}
	}
	return out
}

// LoadConfig reads and validates a configuration file.
func LoadConfig(path string) (Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	return ParseConfig(b, path)
}

// ParseConfig parses and validates a configuration (name is used in errors).
func ParseConfig(b []byte, name string) (Config, error) {
	var c Config
	if err := yaml.UnmarshalWithOptions(b, &c, yaml.Strict()); err != nil {
		return Config{}, fmt.Errorf("%s: %w", name, err)
	}
	c.defaults()
	if err := c.Validate(); err != nil {
		return Config{}, fmt.Errorf("%s: %w", name, err)
	}
	return c, nil
}

// Daemon check names (GET /api/v1/health).
var knownChecks = []string{"sta", "s2a_echo", "gtp0", "radius_listener", "radsec_listener"}

func (c *Config) defaults() {
	if c.Floating.NetworkFile == "" && c.Floating.Link != "" {
		c.Floating.NetworkFile = c.Floating.Link + ".network"
	}
	if c.OSPFInterface == "" {
		c.OSPFInterface = c.Floating.Link
	}
	if c.FRRConf == "" {
		c.FRRConf = "/etc/frr/frr.conf"
	}
	if c.Wait <= 0 {
		c.Wait = 60 * time.Second
	}
	if c.StopWait <= 0 {
		c.StopWait = 15 * time.Second
	}
	if c.Access.GARP.Count <= 0 {
		c.Access.GARP.Count = 3
	}
	if c.Access.GARP.Interval <= 0 {
		c.Access.GARP.Interval = 200 * time.Millisecond
	}
	if c.Access.GARP.RepeatFor == nil {
		d := 30 * time.Second
		c.Access.GARP.RepeatFor = &d
	}
}

var ifaceNameBad = strings.NewReplacer("/", "", " ", "", "\x00", "")

func validIface(n string) bool {
	return n != "" && len(n) <= 15 && ifaceNameBad.Replace(n) == n && n != "." && n != ".."
}

func cleanAbs(p string) bool { return filepath.IsAbs(p) && filepath.Clean(p) == p }

// Validate checks the configuration.
func (c Config) Validate() error {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if !validIface(c.Floating.Link) {
		bad("floating.link: an interface name is required")
	}
	if f := c.Floating.NetworkFile; f == "" || strings.ContainsAny(f, "/\x00") || !strings.HasSuffix(f, ".network") {
		bad("floating.network_file %q: want a file name ending in .network", f)
	}
	if len(c.Floating.Addresses) == 0 {
		bad("floating.addresses: at least one address is required")
	}
	for _, a := range c.Floating.Addresses {
		if p, err := netip.ParsePrefix(a); err != nil || !p.Addr().Is4() || p.Bits() != 32 {
			bad("floating.addresses %q: want an IPv4 /32", a)
		}
	}
	if !validIface(c.OSPFInterface) {
		bad("ospf_interface %q: an interface name is required", c.OSPFInterface)
	}
	if !filepath.IsAbs(c.FRRConf) {
		bad("frr_conf %q: want an absolute path", c.FRRConf)
	}
	if len(c.Units) == 0 {
		bad("units: at least one unit is required")
	}
	seen := map[string]bool{}
	for i, u := range c.Units {
		if !strings.HasSuffix(u.Name, ".service") || strings.ContainsAny(u.Name, "/ \x00") || len(u.Name) <= len(".service") {
			bad("units[%d].name %q: want a .service unit name", i, u.Name)
		}
		if seen[u.Name] {
			bad("units[%d].name %q: listed twice", i, u.Name)
		}
		seen[u.Name] = true
		for _, l := range u.Listen {
			if _, err := ParseListener(l); err != nil {
				bad("units[%d]: %v", i, err)
			}
		}
	}
	if s := c.Slice; !strings.HasSuffix(s, ".slice") || strings.ContainsAny(s, "/ \x00") || len(s) <= len(".slice") {
		bad("slice %q: want a systemd slice name such as agwha.slice", s)
	}
	if !cleanAbs(c.RoleFile) {
		bad("role_file %q: want a clean absolute path", c.RoleFile)
	}
	if !strings.HasPrefix(c.HealthURL, "http://") && !strings.HasPrefix(c.HealthURL, "https://") {
		bad("health_url %q: want an http(s) URL", c.HealthURL)
	}
	for _, k := range c.Checks {
		if !slices.Contains(knownChecks, k) {
			bad("checks: %q is not a check of the daemon (%s)", k, strings.Join(knownChecks, ", "))
		}
	}
	if a := c.Access; a.Interface != "" || a.Gateway != "" {
		if !validIface(a.Interface) {
			bad("access.interface %q: an interface name is required with a gateway", a.Interface)
		}
		if g, err := netip.ParseAddr(a.Gateway); err != nil || !g.Is4() {
			bad("access.gateway %q: want an IPv4 address", a.Gateway)
		}
	}
	if n := c.Access.GARP.Count; n > 20 {
		bad("access.garp.count %d: want 1-20", n)
	}
	if d := *c.Access.GARP.RepeatFor; d < 0 || d > 10*time.Minute {
		bad("access.garp.repeat_for %s: want 0s-10m", d)
	}
	for _, l := range c.Cleanup.Links {
		if !validIface(l) {
			bad("cleanup.links: %q is not a valid interface name", l)
		}
	}
	for _, p := range c.Cleanup.LinkPrefixes {
		if len(p) < 3 || !validIface(p) {
			bad("cleanup.link_prefixes: %q is too short or not part of an interface name", p)
		}
	}
	for _, p := range append(slices.Clone(c.Sync.Paths), c.Sync.Trees...) {
		if !cleanAbs(p) {
			bad("sync: %q is not a clean absolute path", p)
		}
	}
	if f := c.Sync.ReleaseFile; f != "" && !cleanAbs(f) {
		bad("sync.release_file %q is not a clean absolute path", f)
	}
	if len(c.Sync.Paths)+len(c.Sync.Trees) == 0 {
		bad("sync: at least one path or tree is required")
	}
	return errors.Join(errs...)
}

// FloatingSet is the floating addresses as a set.
func (c Config) FloatingSet() map[netip.Addr]bool {
	set := map[netip.Addr]bool{}
	for _, a := range c.Floating.Addresses {
		if p, err := netip.ParsePrefix(a); err == nil {
			set[p.Addr()] = true
		}
	}
	return set
}

// UnitNames are the units in start order.
func (c Config) UnitNames() []string {
	out := make([]string, len(c.Units))
	for i, u := range c.Units {
		out[i] = u.Name
	}
	return out
}

// HasAccess: the site has an access side to announce the gateway on.
func (c Config) HasAccess() bool { return c.Access.Interface != "" && c.Access.Gateway != "" }
