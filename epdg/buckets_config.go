package epdg

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/hanode"
)

// Modes of an ePDG pair.
const (
	// ModeActiveStandby is the classic pair: one active node holds every
	// floating address and runs every unit.
	ModeActiveStandby = "active-standby"
	// ModeDualActive: the control role (the AAA) is active/standby, and the
	// ePDG serves on both nodes, each holding some of the buckets.
	ModeDualActive = "dual-active"
)

// Bucket limits.
const (
	MinBuckets = 2
	MaxBuckets = 16
)

// DualActive reports whether the configuration is dual-active.
func (c Config) DualActive() bool { return c.Mode == ModeDualActive }

// Buckets is the dual-active serving configuration: K service /32s (the
// buckets), each on its own dummy link with its own OSPF cost, held by one
// node at a time, and the ePDG unit that serves all of them on both nodes.
type Buckets struct {
	// LinkPrefix names the dummy links: <prefix>0 .. <prefix><K-1>. The
	// kit creates them (persistent netdev and network files, no address).
	LinkPrefix string `yaml:"link_prefix"`
	// NetworkFilePrefix names their persistent networkd files
	// (<prefix><i>.network); the held address is a runtime drop-in under
	// /run/systemd/network (default "10-" + link_prefix).
	NetworkFilePrefix string `yaml:"network_file_prefix"`
	// Addresses are the buckets, by index; [0] is the address of the
	// active-standby ePDG (EPDG_IP).
	Addresses []BucketAddress `yaml:"addresses"`
	// Serving is the ePDG unit both nodes run.
	Serving Serving `yaml:"serving"`
	// Routes are installed on both nodes once serving is up, with no
	// source (the ePDG's sockets are bound to the bucket addresses).
	Routes []Route `yaml:"routes"`
	// GuardTable is the nftables table of the bucket egress guard (inet).
	GuardTable string `yaml:"guard_table"`
	// PeerPort is the UDP port of the bucket peer channel on the pair link.
	PeerPort int `yaml:"peer_port"`
	// HoldDown is how long a returned preferred node must be ready before
	// its buckets are handed back to it.
	HoldDown time.Duration `yaml:"hold_down"`
	// MoveWindow is the IKE_SA_INIT drop window of a move.
	MoveWindow time.Duration `yaml:"move_window"`
	// DeadInterval is the OSPF dead interval: the failure-detection bound,
	// also how long a node waits at its start (and for a silent peer
	// channel) before it takes buckets the peer would prefer.
	DeadInterval time.Duration `yaml:"dead_interval"`
	// CallFree is what counts as a call-free bucket.
	CallFree CallFree `yaml:"call_free"`
	// DrainWait bounds how long a drained restart waits for calls to end
	// before it gives up (default 5m; a forced restart does not wait).
	DrainWait time.Duration `yaml:"drain_wait"`
	// Weights are the preferred split between the nodes, 0-100 each
	// (default 50/50). The kit computes each bucket's preferred node from
	// them; the manager reports them as each node's target share.
	Weights *Weights `yaml:"weights"`
	// AutoHandback: a returned preferred node gets its buckets back after
	// hold_down (default true). Off, buckets stay where a failover put
	// them until an operator hand-back (a drained restart, an undrain and
	// a reload that changes preferred still hand back).
	AutoHandback *bool `yaml:"auto_handback"`
	// MaxMoves bounds the moves across the pair in any 10 minutes: hand-
	// backs (automatic, operator, after a reload) and operator moves count;
	// forced moves, drains, drained restarts and the hand-backs that end a
	// drained restart or an undrain neither count nor wait (default 6).
	MaxMoves int `yaml:"max_moves_per_10m"`
}

// Weights is the preferred split of the buckets between the nodes.
type Weights struct {
	A int `yaml:"a" json:"a"`
	B int `yaml:"b" json:"b"`
}

// Of is node id's weight.
func (w Weights) Of(id string) int {
	if id == string(hanode.A) {
		return w.A
	}
	return w.B
}

// AutoHandbackOn reports auto_handback (default true).
func (b Buckets) AutoHandbackOn() bool { return b.AutoHandback == nil || *b.AutoHandback }

// Weight is the configured split (default 50/50).
func (b Buckets) Weight() Weights {
	if b.Weights == nil {
		return Weights{A: 50, B: 50}
	}
	return *b.Weights
}

// BucketAddress is one bucket.
type BucketAddress struct {
	// Address is an IPv4 /32.
	Address string `yaml:"address"`
	// Preferred is the node that normally holds it: a or b (default: even
	// indexes a, odd b).
	Preferred string `yaml:"preferred"`
}

// Serving is the ePDG unit that runs on both nodes in dual-active.
type Serving struct {
	// Unit is the systemd unit (it carries ConditionPathExists on the
	// serving marker); the bucket manager is its only starter and stopper.
	Unit string `yaml:"unit"`
	// Slice is the cgroup of its container (not the control role's).
	Slice string `yaml:"slice"`
	// Listen must be bound for serving to be ready: every bucket on UDP
	// 500 and 4500 (the sockets use IP_FREEBIND), the S2b sockets on the
	// node address and the admin API.
	Listen []string `yaml:"listen"`
	// XDP and TCX are the interfaces that must carry the ePDG's programs.
	XDP []string `yaml:"xdp"`
	TCX []string `yaml:"tcx"`
	// StatusURL answers 200 with a growing uptime_seconds.
	StatusURL string `yaml:"status_url"`
	// AdminURL is the ePDG's per-address API (default: the scheme and
	// host of StatusURL).
	AdminURL string `yaml:"admin_url"`
	// Reads are the synced files and trees the unit reads: a file sync
	// pass that changes one of them is followed by a drained restart
	// (default: every sync path and tree).
	Reads []string `yaml:"reads"`
}

// CallFree defines a call-free bucket.
type CallFree struct {
	// Quiet: no RTP-rate ESP traffic for this long.
	Quiet time.Duration `yaml:"quiet"`
	// RTPBps: below this an SA counts as quiet.
	RTPBps int `yaml:"rtp_bps"`
}

// Default values of the bucket configuration.
const (
	DefaultBucketLinkPrefix = "swu"
	DefaultBucketGuardTable = "easycore_epdg_buckets"
	DefaultBucketPeerPort   = 7847
	DefaultServingUnit      = "epdg-serve.service"
	DefaultServingSlice     = "epdgserve.slice"
)

func (b *Buckets) defaults(c *Config) {
	if b.LinkPrefix == "" {
		b.LinkPrefix = DefaultBucketLinkPrefix
	}
	if b.NetworkFilePrefix == "" {
		b.NetworkFilePrefix = "10-" + b.LinkPrefix
	}
	for i := range b.Addresses {
		if b.Addresses[i].Preferred == "" {
			b.Addresses[i].Preferred = string(hanode.A)
			if i%2 == 1 {
				b.Addresses[i].Preferred = string(hanode.B)
			}
		}
	}
	if b.Serving.Unit == "" {
		b.Serving.Unit = DefaultServingUnit
	}
	if b.Serving.Slice == "" {
		b.Serving.Slice = DefaultServingSlice
	}
	if b.Serving.AdminURL == "" && httpURL(b.Serving.StatusURL) {
		rest := b.Serving.StatusURL[strings.Index(b.Serving.StatusURL, "://")+3:]
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			rest = rest[:i]
		}
		b.Serving.AdminURL = b.Serving.StatusURL[:strings.Index(b.Serving.StatusURL, "://")+3] + rest
	}
	b.Serving.AdminURL = strings.TrimRight(b.Serving.AdminURL, "/")
	if b.Serving.Reads == nil {
		b.Serving.Reads = append(append([]string{}, c.Sync.Paths...), c.Sync.Trees...)
	}
	if b.GuardTable == "" {
		b.GuardTable = DefaultBucketGuardTable
	}
	if b.PeerPort == 0 {
		b.PeerPort = DefaultBucketPeerPort
	}
	for _, d := range []struct {
		v   *time.Duration
		def time.Duration
	}{{&b.HoldDown, 10 * time.Minute}, {&b.MoveWindow, 3 * time.Second}, {&b.DeadInterval, 40 * time.Second},
		{&b.CallFree.Quiet, 30 * time.Second}, {&b.DrainWait, 5 * time.Minute}} {
		if *d.v <= 0 {
			*d.v = d.def
		}
	}
	if b.CallFree.RTPBps <= 0 {
		b.CallFree.RTPBps = 8000
	}
	if b.MaxMoves == 0 {
		b.MaxMoves = DefaultMaxMoves
	}
}

// DefaultMaxMoves is max_moves_per_10m's default.
const DefaultMaxMoves = 6

var nftNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

func unitName(n, suffix string) bool {
	return strings.HasSuffix(n, suffix) && !strings.ContainsAny(n, "/ \x00") && len(n) > len(suffix)
}

// validateDualActive checks what dual-active adds, and that the control
// role cannot touch what serves: no programs, no xfrm or route cleanup, no
// restart counter, none of the serving unit, slice or addresses.
func (c Config) validateDualActive() []error {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	for i, u := range c.Units {
		if len(u.XDP)+len(u.TCX) > 0 {
			bad("units[%d] %s: dual-active control units attach no XDP or tcx program (the serving unit does)", i, u.Name)
		}
	}
	if cl := c.Cleanup; cl.XfrmInterface != "" || cl.FlushXfrm || cl.RouteProtocol != 0 {
		bad("cleanup: dual-active must not clean xfrm or routes up (the serving ePDG runs on both nodes)")
	}
	if c.RestartCounter != "" {
		bad("restart_counter: dual-active leaves it empty (each node keeps its own GTP-C restart counter)")
	}
	b := c.Buckets
	if b == nil {
		bad("buckets: required in dual-active")
		return errs
	}
	if n := len(b.Addresses); n < MinBuckets || n > MaxBuckets {
		bad("buckets.addresses: %d buckets, want %d to %d", n, MinBuckets, MaxBuckets)
	}
	if !validIface(b.LinkPrefix + strconv.Itoa(MaxBuckets-1)) {
		bad("buckets.link_prefix %q: <prefix>15 must be a valid interface name", b.LinkPrefix)
	}
	if f := b.NetworkFilePrefix; f == "" || strings.ContainsAny(f, "/ \x00") {
		bad("buckets.network_file_prefix %q: want a file name prefix", f)
	}
	floating := c.FloatingSet()
	seen := map[netip.Addr]bool{}
	for i, a := range b.Addresses {
		p, err := netip.ParsePrefix(a.Address)
		if err != nil || !p.Addr().Is4() || p.Bits() != 32 {
			bad("buckets.addresses[%d] %q: want an IPv4 /32", i, a.Address)
			continue
		}
		if seen[p.Addr()] {
			bad("buckets.addresses[%d] %s: listed twice", i, p.Addr())
		}
		seen[p.Addr()] = true
		if floating[p.Addr()] {
			bad("buckets.addresses[%d] %s: also a floating address of the control role", i, p.Addr())
		}
		if a.Preferred != string(hanode.A) && a.Preferred != string(hanode.B) {
			bad("buckets.addresses[%d].preferred %q: want a or b", i, a.Preferred)
		}
	}
	for i := 0; i < len(b.Addresses); i++ {
		if c.OSPFInterface == b.LinkName(i) || c.Floating.Link == b.LinkName(i) {
			bad("buckets: %s is the control role's interface", b.LinkName(i))
		}
	}
	s := b.Serving
	if !unitName(s.Unit, ".service") {
		bad("buckets.serving.unit %q: want a .service unit name", s.Unit)
	}
	for _, u := range c.Units {
		if u.Name == s.Unit {
			bad("buckets.serving.unit %s: also a unit of the control role", s.Unit)
		}
	}
	if !unitName(s.Slice, ".slice") {
		bad("buckets.serving.slice %q: want a systemd slice name", s.Slice)
	} else if s.Slice == c.Slice {
		bad("buckets.serving.slice %s: the control role's slice (its kill would kill the serving ePDG)", s.Slice)
	}
	bound := map[string]bool{}
	for _, l := range s.Listen {
		ln, err := ParseListener(l)
		if err != nil {
			bad("buckets.serving: %v", err)
			continue
		}
		bound[ln.String()] = true
	}
	for _, a := range b.Addrs() {
		for _, port := range []int{500, 4500} {
			if !bound[fmt.Sprintf("udp %s:%d", a, port)] {
				bad("buckets.serving.listen: no \"udp %s:%d\" (every bucket is served on UDP 500 and 4500)", a, port)
			}
		}
	}
	for _, n := range append(append([]string{}, s.XDP...), s.TCX...) {
		if !validIface(n) {
			bad("buckets.serving: interface %q is not valid", n)
		}
	}
	if !httpURL(s.StatusURL) {
		bad("buckets.serving.status_url %q: want an http(s) URL", s.StatusURL)
	}
	if !httpURL(s.AdminURL) {
		bad("buckets.serving.admin_url %q: want an http(s) URL", s.AdminURL)
	}
	for _, p := range s.Reads {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p {
			bad("buckets.serving.reads: %q is not a clean absolute path", p)
		}
	}
	for i, r := range b.Routes {
		if p, err := netip.ParsePrefix(r.To); err != nil || !p.Addr().Is4() {
			bad("buckets.routes[%d].to %q: want an IPv4 prefix", i, r.To)
		}
		if a, err := netip.ParseAddr(r.Via); err != nil || !a.Is4() {
			bad("buckets.routes[%d].via %q: want an IPv4 address", i, r.Via)
		}
		if !validIface(r.Dev) {
			bad("buckets.routes[%d].dev: an interface name is required", i)
		}
		if r.Src != "" {
			bad("buckets.routes[%d].src %q: bucket routes have no source", i, r.Src)
		}
	}
	if !nftNameRe.MatchString(b.GuardTable) || b.GuardTable == GuardTable {
		bad("buckets.guard_table %q: want a table name of its own ([a-z0-9_], not %s)", b.GuardTable, GuardTable)
	}
	if b.PeerPort < 1 || b.PeerPort > 65535 {
		bad("buckets.peer_port %d: want 1-65535", b.PeerPort)
	}
	if b.MoveWindow > 30*time.Second {
		bad("buckets.move_window %s: at most 30s", b.MoveWindow)
	}
	errs = append(errs, b.validateKnobs()...)
	return errs
}

// validateKnobs checks the settings a reload may change.
func (b Buckets) validateKnobs() []error {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if w := b.Weights; w != nil {
		if w.A < 0 || w.A > 100 || w.B < 0 || w.B > 100 {
			bad("buckets.weights {a: %d, b: %d}: want 0-100 each", w.A, w.B)
		} else if w.A+w.B == 0 {
			bad("buckets.weights: at least one node needs a weight above 0")
		}
	}
	if b.HoldDown < time.Minute || b.HoldDown > 24*time.Hour {
		bad("buckets.hold_down %s: want 1m to 24h", b.HoldDown)
	}
	if b.MaxMoves < 1 || b.MaxMoves > 1000 {
		bad("buckets.max_moves_per_10m %d: want 1-1000", b.MaxMoves)
	}
	if b.CallFree.Quiet < time.Second || b.CallFree.Quiet > 120*time.Second {
		bad("buckets.call_free.quiet %s: want 1s to 120s (the ePDG's quiet_sec)", b.CallFree.Quiet)
	}
	return errs
}

// Addrs are the bucket addresses by index (Validate has checked them).
func (b Buckets) Addrs() []netip.Addr {
	out := make([]netip.Addr, 0, len(b.Addresses))
	for _, a := range b.Addresses {
		if p, err := netip.ParsePrefix(a.Address); err == nil {
			out = append(out, p.Addr())
		}
	}
	return out
}

// LinkName is bucket i's dummy link.
func (b Buckets) LinkName(i int) string { return b.LinkPrefix + strconv.Itoa(i) }

// NetworkFile is bucket i's persistent networkd file.
func (b Buckets) NetworkFile(i int) string {
	return b.NetworkFilePrefix + strconv.Itoa(i) + ".network"
}

// Digest names the bucket list (the addresses, in order): both nodes must
// have the same one for their peer channel states to mean the same
// buckets. The preferred nodes are not in it: a reload changes them on one
// node, then the other (the states carry them, see Manager.prefOf).
func (b Buckets) Digest() string {
	h := sha256.New()
	for _, a := range b.Addresses {
		fmt.Fprintf(h, "%s\n", a.Address)
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// PrefString is the preferred node of every bucket, in order ("abab").
func (b Buckets) PrefString() string {
	var s strings.Builder
	for _, a := range b.Addresses {
		s.WriteString(a.Preferred)
	}
	return s.String()
}
