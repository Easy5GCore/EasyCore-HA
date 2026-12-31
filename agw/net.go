package agw

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/ha"
	"github.com/Easy5GCore/EasyCore-HA/hanode"
	"github.com/Easy5GCore/EasyCore-HA/ospfview"
)

// Paths are the files the node's activation reads and writes (tests change
// them to run without root).
type Paths struct {
	// Marker exists only while the node is active; it holds the time of the
	// promotion.
	Marker string
	// DropinDir holds <network file>.d/ha.conf with the floating addresses.
	DropinDir string
	// Applied records the role the network matches.
	Applied string
	// GuardFile is the nftables script of the egress guard.
	GuardFile string
	// FRRConf is the file the floating cost is persisted in.
	FRRConf string
	// RoleFile is the daemon's role file.
	RoleFile string
	// CgroupRoot is the cgroup2 mount (/sys/fs/cgroup); ProcNet is
	// /proc/net.
	CgroupRoot string
	ProcNet    string
}

// DefaultPaths are the production paths for cfg.
func DefaultPaths(cfg Config) Paths {
	return Paths{Marker: hanode.ActiveMarker, DropinDir: hanode.NetworkDropinDir, Applied: hanode.AppliedFile,
		GuardFile: hanode.RunDir + "/guard.nft", FRRConf: cfg.FRRConf, RoleFile: cfg.RoleFile, CgroupRoot: "/sys/fs/cgroup", ProcNet: "/proc/net"}
}

// Pauser pauses and resumes the standby's file passes (package filedata).
type Pauser interface {
	Pause()
	Resume()
}

// HTTPGetter reads the daemon's health URL: the body and the status code.
type HTTPGetter func(ctx context.Context, url string) (body []byte, status int, err error)

// Net implements ha.Network for one EasyAGW node.
type Net struct {
	node     hanode.Node
	cfg      Config
	floating map[netip.Addr]bool
	run      Runner
	paths    Paths
	log      *slog.Logger
	now      func() time.Time
	sleep    func(ctx context.Context, d time.Duration)
	get      HTTPGetter
	garp     Announcer
	pauser   Pauser
	// addrs lists the addresses of a link; allAddrs every interface's;
	// links every interface's name.
	addrs    func(iface string) ([]netip.Addr, error)
	allAddrs func() (map[string][]netip.Prefix, error)
	links    func() ([]string, error)
	// settle is how long a link may take to take or lose an address;
	// netlinkAfter how long networkd gets before an address is added by
	// netlink.
	settle, netlinkAfter time.Duration

	mu    sync.Mutex
	since map[string]time.Time // check -> first seen failing
}

// Option configures a Net.
type Option func(*Net)

// WithRunner runs host commands through r.
func WithRunner(r Runner) Option { return func(n *Net) { n.run = r } }

// WithPaths changes the paths.
func WithPaths(p Paths) Option { return func(n *Net) { n.paths = p } }

// WithLogger logs the steps to l.
func WithLogger(l *slog.Logger) Option { return func(n *Net) { n.log = l } }

// WithClock replaces the clock.
func WithClock(now func() time.Time) Option { return func(n *Net) { n.now = now } }

// WithSleep replaces the wait between two polls.
func WithSleep(f func(ctx context.Context, d time.Duration)) Option {
	return func(n *Net) { n.sleep = f }
}

// WithHTTPGet replaces the reading of the health URL.
func WithHTTPGet(g HTTPGetter) Option { return func(n *Net) { n.get = g } }

// WithAnnouncer replaces the gratuitous ARP sender.
func WithAnnouncer(a Announcer) Option { return func(n *Net) { n.garp = a } }

// WithPauser pauses the file passes before an activation and resumes them
// once a release or standby succeeded.
func WithPauser(p Pauser) Option { return func(n *Net) { n.pauser = p } }

// WithAddrs replaces the reading of a link's addresses.
func WithAddrs(f func(iface string) ([]netip.Addr, error)) Option {
	return func(n *Net) { n.addrs = f }
}

// WithAllAddrs replaces the listing of every interface's addresses.
func WithAllAddrs(f func() (map[string][]netip.Prefix, error)) Option {
	return func(n *Net) { n.allAddrs = f }
}

// WithLinks replaces the listing of the interface names.
func WithLinks(f func() ([]string, error)) Option { return func(n *Net) { n.links = f } }

// WithSettle sets how long a link may take to take or lose an address, and
// how long networkd gets before an address is added by netlink.
func WithSettle(settle, netlinkAfter time.Duration) Option {
	return func(n *Net) { n.settle, n.netlinkAfter = settle, netlinkAfter }
}

// New returns the network part of node; cfg must be valid (LoadConfig).
func New(node hanode.Node, cfg Config, opts ...Option) *Net {
	n := &Net{node: node, cfg: cfg, floating: cfg.FloatingSet(), run: ExecRunner{}, paths: DefaultPaths(cfg), log: slog.Default(),
		now: time.Now, sleep: sleepCtx, get: httpGet, garp: SendGratuitousARP, addrs: linkAddrs, allAddrs: hostAddrs, links: linkNames,
		settle: 15 * time.Second, netlinkAfter: 3 * time.Second, since: map[string]time.Time{}}
	for _, o := range opts {
		o(n)
	}
	return n
}

var _ ha.Network = (*Net)(nil)

func sleepCtx(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

func linkAddrs(iface string) ([]netip.Addr, error) {
	ifc, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, err
	}
	as, err := ifc.Addrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, a := range as {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p.Addr())
		}
	}
	return out, nil
}

func hostAddrs() (map[string][]netip.Prefix, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := map[string][]netip.Prefix{}
	for _, ifc := range ifs {
		as, err := ifc.Addrs()
		if err != nil {
			return nil, err
		}
		for _, a := range as {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				out[ifc.Name] = append(out[ifc.Name], p)
			}
		}
	}
	return out, nil
}

func linkNames() ([]string, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(ifs))
	for _, ifc := range ifs {
		out = append(out, ifc.Name)
	}
	return out, nil
}

// step runs one host change through the gate: refused (and nothing done)
// once the controller abandoned the action it belongs to. The error wraps
// ha.ErrAbandoned.
func (n *Net) step(ctx context.Context, what string, f func() error) error {
	if err := ha.Permit(ctx); err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	return f()
}

// stopped: err is a refusal of the gate (or the context ended): no further
// change may be made.
func stopped(ctx context.Context, err error) bool {
	return err != nil && (errors.Is(err, ha.ErrAbandoned) || ctx.Err() != nil)
}

// DropinPath is where the floating addresses' drop-in lives.
func (n *Net) DropinPath() string {
	return filepath.Join(n.paths.DropinDir, n.cfg.Floating.NetworkFile+".d", "ha.conf")
}

// DropinContent is the networkd drop-in of the floating addresses.
func DropinContent(addrs []string) string {
	var b strings.Builder
	b.WriteString("# Managed by the EasyAGW HA controller: the floating RADIUS address of the active node. Lives under /run: gone after a reboot.\n[Network]\n")
	sorted := slices.Clone(addrs)
	slices.Sort(sorted)
	for _, a := range sorted {
		b.WriteString("Address=" + a + "\n")
	}
	return b.String()
}

func sortedAddrs(set map[netip.Addr]bool) []netip.Addr {
	out := make([]netip.Addr, 0, len(set))
	for a := range set {
		out = append(out, a)
	}
	slices.SortFunc(out, func(a, b netip.Addr) int { return a.Compare(b) })
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func reversed(s []string) []string {
	out := slices.Clone(s)
	slices.Reverse(out)
	return out
}

func removeIfExists(p string) error {
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// ---------------------------------------------------------------- routing

const vtysh = "vtysh"

// Routing reads this node's view of the area from vtysh (the router- and
// network-LSAs, the transit interface's DR), the floating set from the
// configuration, and the floating addresses present on this node's
// interfaces. Any failure is an "unknown" reading.
func (n *Net) Routing(ctx context.Context) (ha.Routing, error) {
	rj, err := n.run.Run(ctx, vtysh, "-c", "show ip ospf database router json")
	if err != nil {
		return ha.Routing{}, err
	}
	nj, err := n.run.Run(ctx, vtysh, "-c", "show ip ospf database network json")
	if err != nil {
		return ha.Routing{}, err
	}
	db, err := ospfview.ParseLSDB(rj, nj)
	if err != nil {
		return ha.Routing{}, err
	}
	out := ha.Routing{LSDB: db, Floating: sortedAddrs(n.floating)}
	// The DR is informational (an alert when it is not the upstream
	// router): a failed reading leaves it unknown.
	if ij, err := n.run.Run(ctx, vtysh, "-c", "show ip ospf interface json"); err == nil {
		out.DR, _ = ospfview.ParseTransitDR(ij, n.node.Transit)
	}
	all, err := n.allAddrs()
	if err != nil {
		return ha.Routing{}, fmt.Errorf("list the addresses: %w", err)
	}
	for _, iface := range sortedKeys(all) {
		for _, p := range all[iface] {
			if n.floating[p.Addr()] && !slices.Contains(out.Local, p.Addr()) {
				out.Local = append(out.Local, p.Addr())
			}
		}
	}
	return out, nil
}

// ownStubs: this node's own router-LSA still carries a floating stub. A
// failed reading (ospfd down: its adjacency drops, nothing it announced is
// routed) counts as no; the addresses are gone by then anyway.
func (n *Net) ownStubs(ctx context.Context) bool {
	rj, err := n.run.Run(ctx, vtysh, "-c", "show ip ospf database router self-originate json")
	if err != nil {
		n.log.Warn("AGW network: reading the own router-LSA during a kill", "err", err)
		return false
	}
	rs, err := ospfview.ParseRouterLSAs(rj)
	if err != nil {
		n.log.Warn("AGW network: reading the own router-LSA during a kill", "err", err)
		return false
	}
	for _, r := range rs {
		if r.Router != n.node.Transit {
			continue
		}
		for _, l := range r.Links {
			if l.Type == ha.LinkStub && l.Bits == 32 && n.floating[netip.Addr(l.ID)] {
				return true
			}
		}
	}
	return false
}

// ---------------------------------------------------------------- guard

// GuardTable is the egress guard's nftables table. The HA controller is its
// only writer, and nothing else in the package touches any other table.
const GuardTable = "agw_ha_guard"

// GuardScript is the nftables script that sets the guard (on) or removes it
// (off), atomically: the table is created empty if missing, deleted, and (on)
// written again with the floating set.
func GuardScript(on bool, floating []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "add table inet %s\ndelete table inet %s\n", GuardTable, GuardTable)
	if !on {
		return b.String()
	}
	fmt.Fprintf(&b, "table inet %s {\n", GuardTable)
	b.WriteString("\tset floating {\n\t\ttype ipv4_addr\n")
	if len(floating) > 0 {
		fmt.Fprintf(&b, "\t\telements = { %s }\n", strings.Join(floating, ", "))
	}
	b.WriteString("\t}\n")
	b.WriteString("\tchain egress {\n\t\ttype filter hook postrouting priority 300; policy accept;\n")
	b.WriteString("\t\toifname != \"lo\" ip saddr @floating counter drop comment \"EasyAGW HA guard: no floating source leaves a node that is not active\"\n")
	b.WriteString("\t}\n}\n")
	return b.String()
}

// Guard sets (on) or removes (off) the egress guard: packets from a floating
// source that leave through any interface but lo are dropped.
func (n *Net) Guard(ctx context.Context, on bool) error {
	var addrs []string
	if on {
		for _, a := range sortedAddrs(n.floating) {
			addrs = append(addrs, a.String())
		}
	}
	err := n.step(ctx, fmt.Sprintf("egress guard on=%t", on), func() error {
		if err := os.MkdirAll(filepath.Dir(n.paths.GuardFile), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(n.paths.GuardFile, []byte(GuardScript(on, addrs)), 0o600); err != nil {
			return err
		}
		_, err := n.run.Run(ctx, "nft", "-f", n.paths.GuardFile)
		return err
	})
	if err != nil {
		return fmt.Errorf("egress guard (on=%t): %w", on, err)
	}
	return nil
}

// guardState reads the guard: "on" (the table with every floating address),
// "partial" (the table, without some), "off" (no table) or "unknown".
func (n *Net) guardState(ctx context.Context) string {
	out, err := n.run.Run(ctx, "nft", "list", "table", "inet", GuardTable)
	if err != nil {
		if strings.Contains(out+err.Error(), "No such file or directory") {
			return "off"
		}
		return "unknown"
	}
	if !strings.Contains(out, "drop") {
		return "partial"
	}
	for a := range n.floating {
		if !containsWord(out, a.String()) {
			return "partial"
		}
	}
	return "on"
}

// containsWord: s contains w delimited by non-address characters.
func containsWord(s, w string) bool {
	for i := 0; ; {
		j := strings.Index(s[i:], w)
		if j < 0 {
			return false
		}
		j += i
		before := j == 0 || !isAddrChar(s[j-1])
		after := j+len(w) == len(s) || !isAddrChar(s[j+len(w)])
		if before && after {
			return true
		}
		i = j + 1
	}
}

func isAddrChar(c byte) bool { return c == '.' || (c >= '0' && c <= '9') }

// ---------------------------------------------------------------- Activate

// Activate makes the host active with the given floating cost (60000 -
// term): the cost, the floating address, "active" in the daemon's role file,
// the marker, the active target, then each unit in order, waiting until it
// is active with its sockets bound; then until the daemon says it is the
// active node with its RADIUS listeners up; then the gratuitous ARP for the
// access gateway. The controller turned the guard off just before. It can be
// called again and again (the active node's reconcile, every 5 s, which
// restores a wrong cost, a missing address, a stopped daemon or a role file
// that says otherwise, and repeats the gratuitous ARP for a while after the
// promotion).
func (n *Net) Activate(ctx context.Context, cost int) error {
	if cost < 1 || cost > ha.FloatingCost(0) {
		return fmt.Errorf("floating cost %d is not an active node's (1-%d)", cost, ha.FloatingCost(0))
	}
	if n.pauser != nil {
		n.pauser.Pause()
	}
	promotedAt, statErr := n.promotedAt()
	promoting := statErr != nil
	if promoting {
		n.log.Info("AGW network: activating", "cost", cost)
		// A promotion starts from nothing: a process in the slice belongs
		// to an old instance that may still serve. Checked before anything
		// changes, so such an instance never gets the floating address
		// back.
		if pop, err := slicePopulated(n.paths.CgroupRoot, n.cfg.Slice); err != nil {
			return fmt.Errorf("read the slice: %w", err)
		} else if pop {
			return fmt.Errorf("processes are still running in %s: not starting a second instance", n.cfg.Slice)
		}
	}
	if err := n.step(ctx, "record the role", func() error {
		return hanode.WriteApplied(n.paths.Applied, hanode.Applied{Active: true, Cost: cost})
	}); err != nil {
		return err
	}
	if err := n.setCost(ctx, cost); err != nil {
		return err
	}
	if err := n.addAddresses(ctx); err != nil {
		return err
	}
	if err := n.step(ctx, "write active into the role file", func() error {
		changed, err := writeRoleFile(n.paths.RoleFile, "active")
		if changed {
			n.log.Info("AGW network: the daemon's role file says active", "file", n.paths.RoleFile)
		}
		return err
	}); err != nil {
		return err
	}
	if promoting {
		promotedAt = n.now()
	}
	if err := n.step(ctx, "create the active marker", func() error {
		if !promoting {
			return nil
		}
		if err := os.MkdirAll(filepath.Dir(n.paths.Marker), 0o755); err != nil {
			return err
		}
		return os.WriteFile(n.paths.Marker, []byte(promotedAt.UTC().Format(time.RFC3339Nano)+"\n"), 0o644)
	}); err != nil {
		return err
	}
	if err := n.step(ctx, "start the active target", func() error {
		_, err := n.run.Run(ctx, "systemctl", "start", hanode.ActiveTarget)
		return err
	}); err != nil {
		return err
	}
	// Each unit is started here, in the configured order, and is up before
	// the next one starts: the target alone starts only the units enabled
	// for it, and a unit left disabled would never run.
	for _, u := range n.cfg.Units {
		if err := n.step(ctx, "start "+u.Name, func() error {
			_, err := n.run.Run(ctx, "systemctl", "start", u.Name)
			return err
		}); err != nil {
			return err
		}
		if err := n.waitUnit(ctx, u); err != nil {
			return err
		}
	}
	if err := n.waitDaemonActive(ctx); err != nil {
		return err
	}
	if n.cfg.HasAccess() {
		count := 0
		switch {
		case promoting:
			count = n.cfg.Access.GARP.Count
		case n.now().Sub(promotedAt) <= *n.cfg.Access.GARP.RepeatFor:
			count = 1
		}
		if count > 0 {
			n.announce(ctx, count)
		}
	}
	if promoting {
		n.log.Info("AGW network: active", "units", n.cfg.UnitNames())
	}
	return nil
}

// promotedAt is the time the marker holds (an error: no marker, the node is
// not active yet). A marker without a readable time counts as an old
// promotion.
func (n *Net) promotedAt() (time.Time, error) {
	b, err := os.ReadFile(n.paths.Marker)
	if err != nil {
		return time.Time{}, err
	}
	t, perr := time.Parse(time.RFC3339Nano, strings.TrimSpace(string(b)))
	if perr != nil {
		return time.Time{}, nil
	}
	return t, nil
}

// announce sends the gratuitous ARPs for the access gateway. It is not a
// failure of the promotion when it cannot: the daemon announces the gateway
// itself when it turns active, and phones re-ARP.
func (n *Net) announce(ctx context.Context, count int) {
	gw, err := netip.ParseAddr(n.cfg.Access.Gateway)
	if err != nil {
		return
	}
	err = n.step(ctx, "gratuitous ARP for "+gw.String(), func() error {
		return n.garp(ctx, n.cfg.Access.Interface, gw, count, n.cfg.Access.GARP.Interval)
	})
	switch {
	case err == nil:
		n.log.Info("AGW network: announced the access gateway", "gateway", gw, "interface", n.cfg.Access.Interface, "count", count)
	case errors.Is(err, errNoLink):
		n.log.Info("AGW network: no gratuitous ARP: the access interface is not there (yet)", "interface", n.cfg.Access.Interface)
	default:
		n.log.Warn("AGW network: gratuitous ARP failed", "err", err)
	}
}

// waitUnit waits (bounded by cfg.Wait) until the unit is active and its
// sockets are bound.
func (n *Net) waitUnit(ctx context.Context, u Unit) error {
	deadline := n.now().Add(n.cfg.Wait)
	for {
		why := n.unitDown(ctx, u)
		if why == "" {
			return nil
		}
		if n.now().After(deadline) {
			return fmt.Errorf("%s not ready after %s: %s", u.Name, n.cfg.Wait, why)
		}
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("%s not ready: %s: %w", u.Name, why, err)
		}
		if err := ha.Permit(ctx); err != nil {
			return fmt.Errorf("wait for %s: %w", u.Name, err)
		}
		n.sleep(ctx, 200*time.Millisecond)
	}
}

// unitDown is the first reason a unit is not up ("" when it is).
func (n *Net) unitDown(ctx context.Context, u Unit) string {
	if !n.unitActive(ctx, u.Name) {
		return u.Name + " is not active"
	}
	if len(u.Listen) > 0 {
		socks, err := readSockets(n.paths.ProcNet)
		if err != nil {
			return "reading the sockets: " + err.Error()
		}
		for _, l := range u.Listeners() {
			if !bound(socks, l) {
				return "listener " + l.String()
			}
		}
	}
	return ""
}

func (n *Net) unitActive(ctx context.Context, unit string) bool {
	out, _ := n.run.Run(ctx, "systemctl", "is-active", unit)
	return strings.TrimSpace(out) == "active"
}

// waitDaemonActive waits (bounded by cfg.Wait) until the daemon's health
// says role active with its RADIUS (and RadSec) listeners bound. The STa
// peer and the S2a echo are not waited for: they are judged by the health
// readings with the failure window, like any check of an active node.
func (n *Net) waitDaemonActive(ctx context.Context) error {
	deadline := n.now().Add(n.cfg.Wait)
	for {
		d, err := n.daemonHealth(ctx)
		why := ""
		switch {
		case err != nil:
			why = "the daemon's health does not answer: " + err.Error()
		case d.Role != "active":
			why = "the daemon says role " + d.Role
		default:
			for _, k := range []string{"radius_listener", "radsec_listener"} {
				if v, ok := d.Checks[k]; ok && !v {
					why = "the daemon's " + k + " is not up"
				}
			}
		}
		if why == "" {
			return nil
		}
		if n.now().After(deadline) {
			return fmt.Errorf("the daemon is not serving after %s: %s", n.cfg.Wait, why)
		}
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("the daemon is not serving: %s: %w", why, err)
		}
		if err := ha.Permit(ctx); err != nil {
			return fmt.Errorf("wait for the daemon: %w", err)
		}
		n.sleep(ctx, 250*time.Millisecond)
	}
}

// ---------------------------------------------------------------- cost

// setCost applies the floating cost: vtysh first (FRR announces it now), then
// the same line in frr.conf (it survives an FRR restart). `systemctl reload
// frr` and frr-reload are never used.
func (n *Net) setCost(ctx context.Context, cost int) error {
	frrMu.Lock()
	defer frrMu.Unlock()
	if err := n.step(ctx, fmt.Sprintf("set the OSPF cost of %s to %d", n.cfg.OSPFInterface, cost), func() error {
		_, err := n.run.Run(ctx, vtysh, "-c", "configure terminal", "-c", "interface "+n.cfg.OSPFInterface, "-c", fmt.Sprintf("ip ospf cost %d", cost))
		return err
	}); err != nil {
		return err
	}
	return n.step(ctx, "persist the OSPF cost in "+n.paths.FRRConf, func() error {
		changed, err := persistOSPFCost(n.paths.FRRConf, n.cfg.OSPFInterface, cost)
		if changed {
			n.log.Info("AGW network: wrote the floating cost into frr.conf", "interface", n.cfg.OSPFInterface, "cost", cost)
		}
		return err
	})
}

// ---------------------------------------------------------------- addresses

// addAddresses writes the networkd drop-in, has networkd take it and waits
// until every floating address is on the link; an address networkd is slow to
// add is added by netlink.
func (n *Net) addAddresses(ctx context.Context) error {
	link := n.cfg.Floating.Link
	want := DropinContent(n.cfg.Floating.Addresses)
	p := n.DropinPath()
	var changed bool
	if err := n.step(ctx, "write the floating-address drop-in", func() error {
		if old, err := os.ReadFile(p); err == nil && string(old) == want {
			return nil
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		changed = true
		return os.WriteFile(p, []byte(want), 0o644)
	}); err != nil {
		return err
	}
	if changed {
		n.log.Info("AGW network: wrote the floating-address drop-in", "link", link, "addresses", n.cfg.Floating.Addresses)
		if err := n.networkdReload(ctx); err != nil {
			return err
		}
	}
	start := n.now()
	deadline := start.Add(n.settle)
	added := false
	for {
		missing := n.missing()
		if len(missing) == 0 {
			return nil
		}
		if !added && n.now().Sub(start) >= n.netlinkAfter {
			added = true
			for _, m := range missing {
				if err := n.step(ctx, "add "+m+" to "+link, func() error {
					_, err := n.run.Run(ctx, "ip", "-4", "addr", "add", m, "dev", link)
					return err
				}); err != nil {
					if stopped(ctx, err) {
						return err
					}
					n.log.Warn("AGW network: adding an address by netlink", "address", m, "err", err)
				}
			}
			continue
		}
		if n.now().After(deadline) {
			return fmt.Errorf("networkd did not settle: %s lacks %s", link, strings.Join(missing, ", "))
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		n.sleep(ctx, 200*time.Millisecond)
	}
}

// missing are the floating prefixes not (yet) on the link.
func (n *Net) missing() []string {
	have, err := n.addrs(n.cfg.Floating.Link)
	if err != nil {
		return slices.Clone(n.cfg.Floating.Addresses)
	}
	var out []string
	for _, a := range n.cfg.Floating.Addresses {
		if p, err := netip.ParsePrefix(a); err == nil && !slices.Contains(have, p.Addr()) {
			out = append(out, a)
		}
	}
	return out
}

func (n *Net) networkdReload(ctx context.Context) error {
	if err := n.step(ctx, "networkd reload", func() error { _, err := n.run.Run(ctx, "networkctl", "reload"); return err }); err != nil {
		return err
	}
	return n.step(ctx, "networkd reconfigure "+n.cfg.Floating.Link, func() error {
		_, err := n.run.Run(ctx, "networkctl", "reconfigure", n.cfg.Floating.Link)
		return err
	})
}

// removeAddresses takes the floating addresses off: the drop-in is removed
// and every floating address found on any interface is deleted by netlink;
// networkd is told only when something changed.
func (n *Net) removeAddresses(ctx context.Context) error {
	var dropin bool
	if err := n.step(ctx, "remove the floating-address drop-in", func() error {
		p := n.DropinPath()
		if _, err := os.Stat(p); err == nil {
			dropin = true
		}
		if err := removeIfExists(p); err != nil {
			return err
		}
		_ = os.Remove(filepath.Dir(p))
		return nil
	}); err != nil {
		return err
	}
	deleted, err := n.deleteFloating(ctx)
	if err != nil {
		return err
	}
	if dropin || deleted {
		return n.networkdReload(ctx)
	}
	return nil
}

// deleteFloating deletes every floating address found on any interface by
// netlink (ip addr del).
func (n *Net) deleteFloating(ctx context.Context) (bool, error) {
	all, err := n.allAddrs()
	if err != nil {
		return false, fmt.Errorf("list the addresses: %w", err)
	}
	var errs []error
	any := false
	for _, iface := range sortedKeys(all) {
		for _, p := range all[iface] {
			if !n.floating[p.Addr()] {
				continue
			}
			err := n.step(ctx, "delete "+p.String()+" from "+iface, func() error {
				_, err := n.run.Run(ctx, "ip", "-4", "addr", "del", p.String(), "dev", iface)
				return err
			})
			if stopped(ctx, err) {
				return any, err
			}
			if err != nil {
				// networkd may have removed it meanwhile.
				if n.stillHas(iface, p.Addr()) {
					errs = append(errs, err)
				}
				continue
			}
			any = true
			n.log.Warn("AGW network: deleted a floating address", "address", p.String(), "interface", iface)
		}
	}
	return any, errors.Join(errs...)
}

func (n *Net) stillHas(iface string, a netip.Addr) bool {
	all, err := n.allAddrs()
	if err != nil {
		return true
	}
	for _, p := range all[iface] {
		if p.Addr() == a {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- cleanup

// Cleanup removes what a killed daemon leaves in the kernel: its gtp0 link
// (with its PDP contexts) and the tunnel bridge and per-AP GRE ports. A
// daemon that stops normally removes them itself; the next daemon start
// makes them again.
func (n *Net) Cleanup(ctx context.Context) error {
	c := n.cfg.Cleanup
	if len(c.Links)+len(c.LinkPrefixes) == 0 {
		return nil
	}
	names, err := n.links()
	if err != nil {
		return fmt.Errorf("list the links: %w", err)
	}
	var errs []error
	for _, name := range names {
		del := slices.Contains(c.Links, name)
		for _, p := range c.LinkPrefixes {
			del = del || strings.HasPrefix(name, p)
		}
		if !del {
			continue
		}
		err := n.step(ctx, "delete the link "+name, func() error {
			_, err := n.run.Run(ctx, "ip", "link", "del", name)
			return err
		})
		if stopped(ctx, err) {
			return errors.Join(append(errs, err)...)
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		n.log.Info("AGW network: deleted a link the daemon left", "link", name)
	}
	return errors.Join(errs...)
}

// ---------------------------------------------------------------- give up

// toStandbyRole writes "standby" into the daemon's role file.
func (n *Net) toStandbyRole(ctx context.Context) error {
	return n.step(ctx, "write standby into the role file", func() error {
		changed, err := writeRoleFile(n.paths.RoleFile, "standby")
		if changed {
			n.log.Info("AGW network: the daemon's role file says standby", "file", n.paths.RoleFile)
		}
		return err
	})
}

// demoteDaemon tells a running daemon it is the standby (it stops its
// RADIUS listeners and releases its sessions at the PGW) and waits, up to
// cfg.StopWait, until it says so. A daemon that does not answer is stopped
// anyway (its SIGTERM releases the sessions too).
func (n *Net) demoteDaemon(ctx context.Context) error {
	if err := n.toStandbyRole(ctx); err != nil {
		return err
	}
	if pop, err := slicePopulated(n.paths.CgroupRoot, n.cfg.Slice); err != nil || !pop {
		return nil
	}
	deadline := n.now().Add(n.cfg.StopWait)
	for {
		if d, err := n.daemonHealth(ctx); err != nil || d.Role == "standby" {
			if err == nil {
				n.log.Info("AGW network: the daemon is the standby (its sessions are released)")
			}
			return nil
		}
		if n.now().After(deadline) {
			n.log.Warn("AGW network: the daemon did not turn standby in time: stopping it", "wait", n.cfg.StopWait)
			return nil
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := ha.Permit(ctx); err != nil {
			return fmt.Errorf("wait for the daemon to turn standby: %w", err)
		}
		n.sleep(ctx, 250*time.Millisecond)
	}
}

// stopUnits stops the units in reverse start order, then the target.
func (n *Net) stopUnits(ctx context.Context) error {
	var errs []error
	for _, u := range reversed(n.cfg.UnitNames()) {
		err := n.step(ctx, "stop "+u, func() error { _, err := n.run.Run(ctx, "systemctl", "stop", u); return err })
		if stopped(ctx, err) {
			return err
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	err := n.step(ctx, "stop the active target", func() error {
		_, err := n.run.Run(ctx, "systemctl", "stop", hanode.ActiveTarget)
		return err
	})
	if stopped(ctx, err) {
		return err
	}
	if err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// giveBack is the end of every demotion: no marker, the standby role and
// cost recorded, no floating address, then cleanup. Every step runs unless
// the gate refuses; the error reports what failed.
func (n *Net) giveBack(ctx context.Context) error {
	var errs []error
	do := func(err error) bool {
		if err != nil {
			errs = append(errs, err)
		}
		return !stopped(ctx, err)
	}
	if !do(n.step(ctx, "remove the active marker", func() error { return removeIfExists(n.paths.Marker) })) {
		return errors.Join(errs...)
	}
	if !do(n.step(ctx, "record the standby role", func() error {
		return hanode.WriteApplied(n.paths.Applied, hanode.Applied{Active: false, Cost: ha.CostStandby})
	})) {
		return errors.Join(errs...)
	}
	if !do(n.setCost(ctx, ha.CostStandby)) {
		return errors.Join(errs...)
	}
	if !do(n.removeAddresses(ctx)) {
		return errors.Join(errs...)
	}
	do(n.Cleanup(ctx))
	return errors.Join(errs...)
}

// Release gives the service up in release mode: the daemon is told it is the
// standby (it releases its sessions at the PGW and stops answering RADIUS),
// the units are stopped in reverse order, then the target; the guard goes
// on, the address comes off and the cleanup runs.
func (n *Net) Release(ctx context.Context) error {
	n.log.Info("AGW network: releasing")
	var errs []error
	if err := n.demoteDaemon(ctx); err != nil {
		if stopped(ctx, err) {
			return err
		}
		errs = append(errs, err)
	}
	if err := n.stopUnits(ctx); err != nil {
		if stopped(ctx, err) {
			return err
		}
		errs = append(errs, err)
	}
	if err := n.Guard(ctx, true); err != nil {
		if stopped(ctx, err) {
			return err
		}
		errs = append(errs, err)
	}
	err := n.giveBack(ctx)
	errs = append(errs, err)
	if err == nil && len(errs) == 1 && n.pauser != nil {
		n.pauser.Resume()
	}
	return errors.Join(errs...)
}

// Standby makes a node that holds nothing match its role (standby or
// fault): guard on, any process of the slice killed first, "standby" in the
// role file, units and target stopped, no marker, no drop-in, no floating
// address, cleanup. Every step runs; the error reports what failed.
// Idempotent.
func (n *Net) Standby(ctx context.Context, role ha.Role) error {
	if role != ha.RoleStandby && role != ha.RoleFault {
		return fmt.Errorf("role %q holds the service: not a standby role", role)
	}
	var errs []error
	if err := n.Guard(ctx, true); err != nil {
		if stopped(ctx, err) {
			return err
		}
		errs = append(errs, err)
	}
	pop, err := slicePopulated(n.paths.CgroupRoot, n.cfg.Slice)
	if err != nil {
		errs = append(errs, fmt.Errorf("read the slice: %w", err))
	}
	if pop {
		// Never stop the daemon while it runs here: that SIGTERM would
		// release sessions at the PGW that may be the peer's now (with a
		// shared GTP source), and it may still answer RADIUS.
		n.log.Warn("AGW network: the daemon runs on a node that is not active: killing it")
		if err := n.Kill(ctx); err != nil {
			return errors.Join(append(errs, err)...)
		}
	}
	if err := n.toStandbyRole(ctx); err != nil {
		if stopped(ctx, err) {
			return err
		}
		errs = append(errs, err)
	}
	if err := n.resetUnits(ctx); err != nil {
		if stopped(ctx, err) {
			return err
		}
		errs = append(errs, err)
	}
	err = n.giveBack(ctx)
	errs = append(errs, err)
	if err == nil && len(errs) == 1 && n.pauser != nil {
		n.pauser.Resume()
	}
	return errors.Join(errs...)
}

// resetUnits stops the units and the target when they are not running (their
// state only): it refuses while a process lives in the slice.
func (n *Net) resetUnits(ctx context.Context) error {
	if pop, err := slicePopulated(n.paths.CgroupRoot, n.cfg.Slice); err != nil {
		return err
	} else if pop {
		return fmt.Errorf("processes still run in %s: the units are not stopped", n.cfg.Slice)
	}
	// Only what systemd still shows as active, activating or failed: a
	// unit that is inactive needs nothing (and the standby runs this every
	// reconcile).
	var errs []error
	for _, u := range reversed(n.cfg.UnitNames()) {
		out, _ := n.run.Run(ctx, "systemctl", "is-active", u)
		if strings.TrimSpace(out) == "inactive" {
			continue
		}
		err := n.step(ctx, "stop "+u, func() error { _, err := n.run.Run(ctx, "systemctl", "stop", u); return err })
		if stopped(ctx, err) {
			return err
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	if out, _ := n.run.Run(ctx, "systemctl", "is-active", hanode.ActiveTarget); strings.TrimSpace(out) != "inactive" {
		err := n.step(ctx, "stop the active target", func() error {
			_, err := n.run.Run(ctx, "systemctl", "stop", hanode.ActiveTarget)
			return err
		})
		if stopped(ctx, err) {
			return err
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Kill gives the service up in kill mode: guard on, marker removed,
// "standby" in the role file, every process of the slice killed by cgroup
// (cgroup.kill) and waited for, the floating address removed, the cleanup
// done; it returns once this node's own router-LSA carries no floating stub.
// Only then, with the slice empty, are the units and the target stopped (to
// reset their state): a stop while the daemon lives would SIGTERM it and
// release sessions at the PGW. The marker is gone before the kill, so the
// unit's own restart is refused by its ConditionPathExists. The rest
// (frr.conf's standby cost) is Standby's.
func (n *Net) Kill(ctx context.Context) error {
	n.log.Warn("AGW network: killing")
	var errs []error
	keep := func(err error) bool {
		if err == nil {
			return true
		}
		errs = append(errs, err)
		return !stopped(ctx, err)
	}
	if !keep(n.Guard(ctx, true)) {
		return errors.Join(errs...)
	}
	if !keep(n.step(ctx, "remove the active marker", func() error { return removeIfExists(n.paths.Marker) })) {
		return errors.Join(errs...)
	}
	if !keep(n.toStandbyRole(ctx)) {
		return errors.Join(errs...)
	}
	if !keep(n.step(ctx, "kill the slice's processes", func() error {
		kf := filepath.Join(n.paths.CgroupRoot, n.cfg.Slice, "cgroup.kill")
		if _, err := os.Stat(filepath.Dir(kf)); errors.Is(err, os.ErrNotExist) {
			return nil // no cgroup, no process
		}
		f, err := os.OpenFile(kf, os.O_WRONLY|os.O_CREATE, 0o644)
		if err != nil {
			return err
		}
		_, werr := f.WriteString("1")
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		return werr
	})) {
		return errors.Join(errs...)
	}
	// The address removal does not wait long for a stuck process: while
	// the floating address stays, OSPF announces it and the peer cannot
	// take over. A short wait first (SIGKILL is quick), the rest after the
	// address is gone.
	wctx, wcancel := context.WithTimeout(ctx, killFirstWait)
	emptied := n.waitEmpty(wctx) == nil
	wcancel()
	if !keep(n.removeAddresses(ctx)) {
		return errors.Join(errs...)
	}
	if !keep(n.step(ctx, "record the standby role", func() error {
		return hanode.WriteApplied(n.paths.Applied, hanode.Applied{Active: false, Cost: ha.CostStandby})
	})) {
		return errors.Join(errs...)
	}
	for n.ownStubs(ctx) {
		select {
		case <-ctx.Done():
			return errors.Join(append(errs, fmt.Errorf("kill not complete (own floating stubs remain): %w", ctx.Err()))...)
		default:
		}
		n.sleep(ctx, 200*time.Millisecond)
	}
	if !emptied {
		if werr := n.waitEmpty(ctx); werr != nil {
			return errors.Join(append(errs, werr)...)
		}
	}
	if !keep(n.Cleanup(ctx)) {
		return errors.Join(errs...)
	}
	if err := n.resetUnits(ctx); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// killFirstWait bounds Kill's wait for the slice to empty before the
// floating address comes off.
var killFirstWait = 3 * time.Second

// waitEmpty waits until the slice's cgroup.events says populated 0 (bounded
// by ctx).
func (n *Net) waitEmpty(ctx context.Context) error {
	for {
		pop, err := slicePopulated(n.paths.CgroupRoot, n.cfg.Slice)
		if err != nil {
			return err
		}
		if !pop {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("processes still run in %s: %w", n.cfg.Slice, ctx.Err())
		default:
		}
		n.sleep(ctx, 100*time.Millisecond)
	}
}
