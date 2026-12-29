package epdg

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
)

// Paths are the files the node's activation reads and writes (tests change
// them to run without root).
type Paths struct {
	// Marker exists only while the node is active.
	Marker string
	// DropinDir holds <network file>.d/ha.conf with the floating addresses.
	DropinDir string
	// Applied records the role the network matches.
	Applied string
	// GuardFile is the nftables script of the egress guard.
	GuardFile string
	// FRRConf is the file the floating cost is persisted in.
	FRRConf string
	// CgroupRoot is the cgroup2 mount (/sys/fs/cgroup); ProcNet is
	// /proc/net.
	CgroupRoot string
	ProcNet    string
}

// DefaultPaths are the production paths for cfg.
func DefaultPaths(cfg Config) Paths {
	return Paths{Marker: hanode.ActiveMarker, DropinDir: hanode.NetworkDropinDir, Applied: hanode.AppliedFile,
		GuardFile: hanode.RunDir + "/guard.nft", FRRConf: cfg.FRRConf, CgroupRoot: "/sys/fs/cgroup", ProcNet: "/proc/net"}
}

// Pauser pauses and resumes the standby's file passes (package filedata).
type Pauser interface {
	Pause()
	Resume()
}

// HTTPGetter reads the ePDG's status URL: the body and the status code.
type HTTPGetter func(ctx context.Context, url string) (body []byte, status int, err error)

// Net implements ha.Network for one ePDG node.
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
	pauser   Pauser
	images   ImageChecker
	// addrs lists the addresses of a link; allAddrs every interface's.
	addrs    func(iface string) ([]netip.Addr, error)
	allAddrs func() (map[string][]netip.Prefix, error)
	// settle is how long a link may take to take or lose an address;
	// netlinkAfter how long networkd gets before an address is added by
	// netlink.
	settle, netlinkAfter time.Duration

	// hook is told before the control role is given up (dual-active: the
	// bucket manager gives bucket 0 up with it while the peer runs
	// active-standby).
	hook ControlHook
	// legacyIdentity: the identity covers the floating set alone, as
	// v0.6.0-aa.1 did (tests of a pair with such a node).
	legacyIdentity bool

	mu     sync.Mutex
	since  map[string]time.Time // check -> first seen failing
	uptime uptimeRead
}

// ControlHook is told before the control role is given up in dual-active:
// a release (kill false: in order) or a kill (kill true: at once). An error
// of a release makes the controller kill instead.
type ControlHook interface {
	ControlRelease(ctx context.Context, kill bool) error
}

// WithControlHook tells h before the control role is given up (dual-active).
func WithControlHook(h ControlHook) Option { return func(n *Net) { n.hook = h } }

type uptimeRead struct {
	at time.Time
	v  float64
	ok bool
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

// WithHTTPGet replaces the reading of the status URL.
func WithHTTPGet(g HTTPGetter) Option { return func(n *Net) { n.get = g } }

// WithPauser pauses the file passes before an activation and resumes them
// once a release or standby succeeded.
func WithPauser(p Pauser) Option { return func(n *Net) { n.pauser = p } }

// ImageChecker lists the required container images missing on this node.
type ImageChecker interface {
	Missing(ctx context.Context) ([]string, error)
}

// WithImages makes a node that is not active report the container images
// its services need that are missing locally (a list that cannot be read
// is unknown, not missing).
func WithImages(c ImageChecker) Option { return func(n *Net) { n.images = c } }

// WithAddrs replaces the reading of a link's addresses.
func WithAddrs(f func(iface string) ([]netip.Addr, error)) Option {
	return func(n *Net) { n.addrs = f }
}

// WithAllAddrs replaces the listing of every interface's addresses.
func WithAllAddrs(f func() (map[string][]netip.Prefix, error)) Option {
	return func(n *Net) { n.allAddrs = f }
}

// WithSettle sets how long a link may take to take or lose an address, and
// how long networkd gets before an address is added by netlink.
func WithSettle(settle, netlinkAfter time.Duration) Option {
	return func(n *Net) { n.settle, n.netlinkAfter = settle, netlinkAfter }
}

// New returns the network part of node; cfg must be valid (LoadConfig).
func New(node hanode.Node, cfg Config, opts ...Option) *Net {
	n := &Net{node: node, cfg: cfg, floating: cfg.FloatingSet(), run: ExecRunner{}, paths: DefaultPaths(cfg), log: slog.Default(),
		now: time.Now, sleep: sleepCtx, get: httpGet, addrs: linkAddrs, allAddrs: hostAddrs,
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
	b.WriteString("# Managed by the ePDG HA controller: the floating addresses of the active node. Lives under /run: gone after a reboot.\n[Network]\n")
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

// ---------------------------------------------------------------- Activate

// Activate makes the host active with the given floating cost (60000 -
// term): the cost, the floating addresses and routes, the marker, the active
// target, then each unit in order, waiting until it is active with its sockets
// bound and its XDP and tcx programs attached before the next. The controller turned the guard off just
// before. It can be called again and again (the active node's reconcile,
// which restores a wrong cost, a missing address or a missing route).
func (n *Net) Activate(ctx context.Context, cost int) error {
	if cost < 1 || cost > ha.FloatingCost(0) {
		return fmt.Errorf("floating cost %d is not an active node's (1-%d)", cost, ha.FloatingCost(0))
	}
	if n.pauser != nil {
		n.pauser.Pause()
	}
	_, statErr := os.Stat(n.paths.Marker)
	promoting := statErr != nil
	if promoting {
		n.log.Info("ePDG network: activating", "cost", cost)
		// A promotion starts from nothing: a process in the slice, or a
		// live XDP program on the interface, belongs to an old instance
		// that may still serve. Checked before anything changes, so such an
		// instance never gets the floating addresses back.
		if pop, err := slicePopulated(n.paths.CgroupRoot, n.cfg.Slice); err != nil {
			return fmt.Errorf("read the slice: %w", err)
		} else if pop {
			return fmt.Errorf("processes are still running in %s: not starting a second instance", n.cfg.Slice)
		}
		if err := n.noXDP(ctx); err != nil {
			return err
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
	if err := n.addRoutes(ctx); err != nil {
		return err
	}
	if err := n.step(ctx, "create the active marker", func() error {
		if err := os.MkdirAll(filepath.Dir(n.paths.Marker), 0o755); err != nil {
			return err
		}
		return os.WriteFile(n.paths.Marker, []byte(n.now().UTC().Format(time.RFC3339)+"\n"), 0o644)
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
	if promoting {
		n.log.Info("ePDG network: active", "units", n.cfg.UnitNames())
	}
	return nil
}

// noXDP: no XDP program is attached on any configured interface.
func (n *Net) noXDP(ctx context.Context) error {
	ifs := n.cfg.XDPInterfaces()
	if len(ifs) == 0 {
		return nil
	}
	b, err := n.readBpf(ctx)
	if err != nil {
		return err
	}
	var live []string
	for _, i := range ifs {
		if b.xdp[i] {
			live = append(live, i)
		}
	}
	if len(live) > 0 {
		return fmt.Errorf("an XDP program is attached to %s with no process of this node's slice: an old instance may still run", strings.Join(live, ", "))
	}
	return nil
}

func (n *Net) readBpf(ctx context.Context) (bpfNet, error) {
	out, err := n.run.Run(ctx, "bpftool", "net", "-j")
	if err != nil {
		return bpfNet{}, fmt.Errorf("bpftool net: %w", err)
	}
	return parseBpftoolNet(out)
}

// waitUnit waits (bounded by cfg.Wait) until the unit is active, its
// sockets are bound and its programs attached.
func (n *Net) waitUnit(ctx context.Context, u Unit) error {
	deadline := n.now().Add(n.cfg.Wait)
	var why string
	for {
		why = n.unitDown(ctx, u)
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
	if len(u.XDP)+len(u.TCX) > 0 {
		b, err := n.readBpf(ctx)
		if err != nil {
			return err.Error()
		}
		for _, i := range u.XDP {
			if !b.xdp[i] {
				return "xdp " + i
			}
		}
		for _, i := range u.TCX {
			if !b.tcx[i] {
				return "tcx " + i
			}
		}
	}
	return ""
}

func (n *Net) unitActive(ctx context.Context, unit string) bool {
	out, _ := n.run.Run(ctx, "systemctl", "is-active", unit)
	return strings.TrimSpace(out) == "active"
}

// ---------------------------------------------------------------- cost

// setCost applies the floating cost: vtysh first (FRR announces it now), then
// the same line in frr.conf (it survives an FRR restart). `systemctl reload
// frr` and frr-reload are never used.
func (n *Net) setCost(ctx context.Context, cost int) error {
	frrMu.Lock()
	defer frrMu.Unlock()
	if err := n.step(ctx, fmt.Sprintf("set the OSPF cost of %s to %d", n.cfg.OSPFInterface, cost), func() error {
		_, err := n.run.Run(ctx, "vtysh", "-c", "configure terminal", "-c", "interface "+n.cfg.OSPFInterface, "-c", fmt.Sprintf("ip ospf cost %d", cost))
		return err
	}); err != nil {
		return err
	}
	return n.step(ctx, "persist the OSPF cost in "+n.paths.FRRConf, func() error {
		changed, err := persistOSPFCost(n.paths.FRRConf, n.cfg.OSPFInterface, cost)
		if changed {
			n.log.Info("ePDG network: wrote the floating cost into frr.conf", "interface", n.cfg.OSPFInterface, "cost", cost)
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
		n.log.Info("ePDG network: wrote the floating-address drop-in", "link", link, "addresses", n.cfg.Floating.Addresses)
		if err := n.networkdReload(ctx, true); err != nil {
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
					n.log.Warn("ePDG network: adding an address by netlink", "address", m, "err", err)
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

func (n *Net) networkdReload(ctx context.Context, reconfigure bool) error {
	if err := n.step(ctx, "networkd reload", func() error { _, err := n.run.Run(ctx, "networkctl", "reload"); return err }); err != nil {
		return err
	}
	if !reconfigure {
		return nil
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
		return n.networkdReload(ctx, true)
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
				if still := n.stillHas(iface, p.Addr()); still {
					errs = append(errs, err)
				}
				continue
			}
			any = true
			n.log.Warn("ePDG network: deleted a floating address", "address", p.String(), "interface", iface)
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

// ---------------------------------------------------------------- routes

func routeArgs(verb string, r Route, withSrc bool) []string {
	a := []string{"route", verb, r.To, "via", r.Via, "dev", r.Dev}
	if withSrc {
		a = append(a, "src", r.Src)
	}
	return a
}

// addRoutes installs the routes that need a floating source (`ip route
// replace`: it restores a missing or wrong route).
func (n *Net) addRoutes(ctx context.Context) error {
	for _, r := range n.cfg.Routes {
		if err := n.step(ctx, "route "+r.To, func() error {
			_, err := n.run.Run(ctx, "ip", routeArgs("replace", r, true)...)
			return err
		}); err != nil {
			return err
		}
	}
	return nil
}

// removeRoutes removes our routes (those with the floating source) and only
// those: another route to the same prefix (OSPF's) stays.
func (n *Net) removeRoutes(ctx context.Context) error {
	var errs []error
	for _, r := range n.cfg.Routes {
		out, err := n.run.Run(ctx, "ip", "-4", "route", "show", r.To)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		ours := false
		for _, l := range strings.Split(out, "\n") {
			f := strings.Fields(l)
			if slices.Contains(f, "src") && slices.Contains(f, r.Src) && slices.Contains(f, "via") && slices.Contains(f, r.Via) {
				ours = true
			}
		}
		if !ours {
			continue
		}
		if err := n.step(ctx, "remove route "+r.To, func() error {
			_, err := n.run.Run(ctx, "ip", routeArgs("del", r, true)...)
			return err
		}); err != nil {
			if stopped(ctx, err) {
				return err
			}
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// ---------------------------------------------------------------- cleanup

// Cleanup removes what a stopped ePDG leaves in the kernel: its xfrm
// interface, the xfrm states and policies, and the routes it installed with
// its protocol number. It never touches an nftables table (the guard is
// the controller's, nothing else is ours) nor flushes the routing table.
func (n *Net) Cleanup(ctx context.Context) error {
	c := n.cfg.Cleanup
	var errs []error
	do := func(what string, f func() error) bool {
		err := n.step(ctx, what, f)
		if stopped(ctx, err) {
			errs = append(errs, err)
			return false
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", what, err))
		}
		return true
	}
	if c.XfrmInterface != "" {
		if _, err := n.run.Run(ctx, "ip", "link", "show", c.XfrmInterface); err == nil {
			if !do("delete "+c.XfrmInterface, func() error {
				_, err := n.run.Run(ctx, "ip", "link", "del", c.XfrmInterface)
				return err
			}) {
				return errors.Join(errs...)
			}
		}
	}
	if c.FlushXfrm {
		for _, what := range []string{"state", "policy"} {
			if out, err := n.run.Run(ctx, "ip", "xfrm", what); err == nil && strings.TrimSpace(out) == "" {
				continue
			}
			if !do("flush xfrm "+what, func() error { _, err := n.run.Run(ctx, "ip", "xfrm", what, "flush"); return err }) {
				return errors.Join(errs...)
			}
		}
	}
	if c.RouteProtocol > 0 {
		proto := fmt.Sprint(c.RouteProtocol)
		if out, err := n.run.Run(ctx, "ip", "-4", "route", "show", "proto", proto); err != nil || strings.TrimSpace(out) != "" {
			do("flush the routes of protocol "+proto, func() error {
				_, err := n.run.Run(ctx, "ip", "route", "flush", "proto", proto)
				return err
			})
		}
	}
	return errors.Join(errs...)
}

// ---------------------------------------------------------------- give up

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
// cost recorded, no route, no floating address, then cleanup. Every step
// runs unless the gate refuses; the error reports what failed.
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
	if !do(n.removeRoutes(ctx)) {
		return errors.Join(errs...)
	}
	if !do(n.removeAddresses(ctx)) {
		return errors.Join(errs...)
	}
	do(n.Cleanup(ctx))
	return errors.Join(errs...)
}

// Release gives the service up in release mode: the units stopped in reverse
// order (the ePDG first: its SIGTERM releases the sessions with IKE Delete),
// then the target, the guard on, the routes and addresses off and the
// cleanup.
func (n *Net) Release(ctx context.Context) error {
	n.log.Info("ePDG network: releasing")
	// Dual-active with a peer in active-standby: bucket 0 goes with the
	// control role, before the peer is told the service is released.
	if n.cfg.DualActive() && n.hook != nil {
		if err := n.hook.ControlRelease(ctx, false); err != nil {
			return fmt.Errorf("give bucket 0 up with the control role: %w", err)
		}
	}
	var errs []error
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
// fault): guard on, any process of the slice killed first, units and target
// stopped, no marker, no drop-in, no floating address, no route, cleanup.
// Every step runs; the error reports what failed. Idempotent.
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
		// Never stop a unit while a process lives: that SIGTERM would
		// release sessions that may be the peer's now.
		n.log.Warn("ePDG network: processes in the slice on a node that is not active: killing them")
		if err := n.Kill(ctx); err != nil {
			return errors.Join(append(errs, err)...)
		}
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

// Kill gives the service up in kill mode: guard on, marker removed, every
// process of the slice killed by cgroup (cgroup.kill) and waited for, the
// routes and floating addresses removed, the cleanup done; it returns once
// this node's own router-LSA carries no floating stub. Only then, with the
// slice empty, are the units and the target stopped (to reset their state):
// a stop while a container process lives would SIGTERM the ePDG and release
// sessions the peer owns now. The rest (frr.conf's standby cost) is
// Standby's.
func (n *Net) Kill(ctx context.Context) error {
	n.log.Warn("ePDG network: killing")
	var errs []error
	keep := func(err error) bool {
		if err == nil {
			return true
		}
		errs = append(errs, err)
		return !stopped(ctx, err)
	}
	if n.cfg.DualActive() && n.hook != nil {
		if err := n.hook.ControlRelease(ctx, true); err != nil && !keep(fmt.Errorf("give bucket 0 up with the control role: %w", err)) {
			return errors.Join(errs...)
		}
	}
	if !keep(n.Guard(ctx, true)) {
		return errors.Join(errs...)
	}
	if !keep(n.step(ctx, "remove the active marker", func() error { return removeIfExists(n.paths.Marker) })) {
		return errors.Join(errs...)
	}
	emptied := false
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
	// The address and route removal does not wait long for a stuck
	// process: while the floating addresses stay, OSPF announces them and
	// the peer cannot take over. A short wait first (SIGKILL is quick), the
	// rest after the addresses are gone.
	wctx, wcancel := context.WithTimeout(ctx, killFirstWait)
	emptied = n.waitEmpty(wctx) == nil
	wcancel()
	if !keep(n.removeRoutes(ctx)) {
		return errors.Join(errs...)
	}
	if !keep(n.removeAddresses(ctx)) {
		return errors.Join(errs...)
	}
	if !keep(n.step(ctx, "record the standby role", func() error {
		return hanode.WriteApplied(n.paths.Applied, hanode.Applied{Active: false, Cost: ha.CostStandby})
	})) {
		return errors.Join(errs...)
	}
	if !keep(n.Cleanup(ctx)) {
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
	if err := n.resetUnits(ctx); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// killFirstWait bounds Kill's wait for the slice to empty before the
// floating addresses come off.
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
