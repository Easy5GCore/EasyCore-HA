// Package epdg is the network and services part of an active/standby pair of
// ePDG hosts (a VectorCore ePDG and AAA running in Docker): an ha.Network for
// the controller of package ha. The active node holds the floating service
// addresses, the route that needs one of them as its source, and runs the
// two services through the active target; the standby holds none of it and
// its egress guard drops anything sent from a floating source. Everything
// that makes a node active lives under /run, so a node that boots is never
// active. Every host change passes the controller's gate (ha.Permit): an
// abandoned action changes nothing more.
//
// A node's role is described completely by one YAML file (Config, default
// /etc/epdg/ha/epdg.yaml): there is no database to render it from.
package epdg

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/goccy/go-yaml"
)

// DefaultConfigPath is where the daemon reads the configuration.
const DefaultConfigPath = "/etc/epdg/ha/epdg.yaml"

// Config is the ePDG host's HA configuration.
type Config struct {
	// Mode is ModeActiveStandby (or empty, the default: exactly the
	// behaviour from before dual-active existed) or ModeDualActive: the
	// control role (the AAA and its address) stays active/standby under the
	// controller, and the bucket manager serves the ePDG on both nodes
	// (Buckets, buckets.go).
	Mode string `yaml:"mode"`
	// Buckets is the dual-active serving configuration. An active-standby
	// configuration has no buckets key at all.
	Buckets *Buckets `yaml:"buckets"`
	// Floating are the floating /32s and the dummy link that carries them.
	Floating Floating `yaml:"floating"`
	// Routes need a floating source: they are added right after the
	// addresses and removed before them.
	Routes []Route `yaml:"routes"`
	// OSPFInterface is the interface whose `ip ospf cost` carries the
	// floating cost (default: the floating link).
	OSPFInterface string `yaml:"ospf_interface"`
	// FRRConf is the file the cost is persisted in (default
	// /etc/frr/frr.conf). FRR is never reloaded.
	FRRConf string `yaml:"frr_conf"`
	// Units are started in this order by the active target (and stopped in
	// the reverse order by a release); each waits for its listeners.
	Units []Unit `yaml:"units"`
	// Slice is the systemd slice every container process lives in
	// (compose cgroup_parent): the kill works on its cgroup.
	Slice string `yaml:"slice"`
	// StatusURL answers 200 with a growing "uptime_seconds" while the ePDG
	// works. Dual-active may leave it empty: the control role's health is
	// then its units active with their listeners bound.
	StatusURL string `yaml:"status_url"`
	// Cleanup is what a node that gives the service up removes.
	Cleanup Cleanup `yaml:"cleanup"`
	// RestartCounter is the ePDG's GTP-C restart counter file: the
	// controller moves it on a promotion.
	RestartCounter string `yaml:"restart_counter"`
	// Sync is what the standby copies from the active node.
	Sync Sync `yaml:"sync"`
	// Wait is how long each unit may take to start and bind (default 60s).
	Wait time.Duration `yaml:"wait"`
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

// Route is one route with a floating source.
type Route struct {
	To  string `yaml:"to"`
	Via string `yaml:"via"`
	Dev string `yaml:"dev"`
	Src string `yaml:"src"`
}

// Unit is one service of the active target.
type Unit struct {
	Name string `yaml:"name"`
	// Listen are the sockets that must be bound before the next unit
	// starts: "tcp 198.51.100.31:3868", "udp 198.51.100.30:500".
	Listen []string `yaml:"listen"`
	// XDP lists the interfaces that must carry an XDP program once the
	// unit is up, TCX the ones with a tcx program.
	XDP []string `yaml:"xdp"`
	TCX []string `yaml:"tcx"`
}

// Cleanup is what a node removes when it gives the service up.
type Cleanup struct {
	// XfrmInterface is an xfrm interface the ePDG creates (deleted).
	XfrmInterface string `yaml:"xfrm_interface"`
	// FlushXfrm flushes every xfrm state and policy of the host.
	FlushXfrm bool `yaml:"flush_xfrm"`
	// RouteProtocol is the routing protocol number the ePDG installs its
	// routes with (`ip route flush proto N`); 0: none.
	RouteProtocol int `yaml:"route_protocol"`
}

// Sync is the standby's copy of the active node's files.
type Sync struct {
	Paths []string `yaml:"paths"`
	Trees []string `yaml:"trees"`
	// ReleaseFile, when set, holds the release of the stack this node runs
	// (the kit writes it at each install): the standby copies nothing while
	// the active's names another (a rolling upgrade half done).
	ReleaseFile string `yaml:"release_file"`
}

// Listener is a parsed Unit.Listen entry.
type Listener struct {
	Proto string // "tcp" or "udp"
	Addr  netip.AddrPort
}

func (l Listener) String() string { return l.Proto + " " + l.Addr.String() }

// ParseListener parses "tcp 198.51.100.31:3868".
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
	if c.Buckets != nil && c.DualActive() {
		c.Buckets.defaults(&c)
	}
	if err := c.Validate(); err != nil {
		return Config{}, fmt.Errorf("%s: %w", name, err)
	}
	return c, nil
}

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
}

var ifaceNameBad = strings.NewReplacer("/", "", " ", "", "\x00", "")

func validIface(n string) bool {
	return n != "" && len(n) <= 15 && ifaceNameBad.Replace(n) == n && n != "." && n != ".."
}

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
	floating := c.FloatingSet()
	for i, r := range c.Routes {
		if p, err := netip.ParsePrefix(r.To); err != nil || !p.Addr().Is4() {
			bad("routes[%d].to %q: want an IPv4 prefix", i, r.To)
		}
		if a, err := netip.ParseAddr(r.Via); err != nil || !a.Is4() {
			bad("routes[%d].via %q: want an IPv4 address", i, r.Via)
		}
		if !validIface(r.Dev) {
			bad("routes[%d].dev: an interface name is required", i)
		}
		if a, err := netip.ParseAddr(r.Src); err != nil || !floating[a] {
			bad("routes[%d].src %q: want one of the floating addresses", i, r.Src)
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
		for _, n := range append(append([]string{}, u.XDP...), u.TCX...) {
			if !validIface(n) {
				bad("units[%d]: interface %q is not valid", i, n)
			}
		}
	}
	if s := c.Slice; !strings.HasSuffix(s, ".slice") || strings.ContainsAny(s, "/ \x00") || len(s) <= len(".slice") {
		bad("slice %q: want a systemd slice name such as epdgha.slice", s)
	}
	if !httpURL(c.StatusURL) && !(c.DualActive() && c.StatusURL == "") {
		bad("status_url %q: want an http(s) URL", c.StatusURL)
	}
	if x := c.Cleanup.XfrmInterface; x != "" && !validIface(x) {
		bad("cleanup.xfrm_interface %q is not a valid interface name", x)
	}
	if p := c.Cleanup.RouteProtocol; p < 0 || p > 255 {
		bad("cleanup.route_protocol %d: want 0-255", p)
	}
	if c.RestartCounter != "" && !filepath.IsAbs(c.RestartCounter) {
		bad("restart_counter %q: want an absolute path", c.RestartCounter)
	}
	for _, p := range append(append([]string{}, c.Sync.Paths...), c.Sync.Trees...) {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p {
			bad("sync: %q is not a clean absolute path", p)
		}
	}
	if f := c.Sync.ReleaseFile; f != "" && (!filepath.IsAbs(f) || filepath.Clean(f) != f) {
		bad("sync.release_file %q is not a clean absolute path", f)
	}
	if len(c.Sync.Paths)+len(c.Sync.Trees) == 0 {
		bad("sync: at least one path or tree is required")
	}
	switch c.Mode {
	case "", ModeActiveStandby:
		if c.Buckets != nil {
			bad("buckets: only a dual-active configuration has buckets (mode is %q)", c.Mode)
		}
	case ModeDualActive:
		errs = append(errs, c.validateDualActive()...)
	default:
		bad("mode %q: want %q or %q", c.Mode, ModeActiveStandby, ModeDualActive)
	}
	return errors.Join(errs...)
}

func httpURL(s string) bool {
	return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://")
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

// XDPInterfaces are the interfaces any unit attaches an XDP program to.
func (c Config) XDPInterfaces() []string {
	var out []string
	for _, u := range c.Units {
		for _, n := range u.XDP {
			if !contains(out, n) {
				out = append(out, n)
			}
		}
	}
	return out
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
