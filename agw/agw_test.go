package agw

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/ha"
	"github.com/Easy5GCore/EasyCore-HA/hanode"
)

const testYAML = `
floating:
  link: twag0
  network_file: 10-twag0.network
  addresses: [198.51.100.30/32]
ospf_interface: twag0
frr_conf: /etc/frr/frr.conf
units:
  - {name: easyagw.service, listen: ["udp 198.51.100.30:1812", "udp 198.51.100.30:1813"]}
slice: agwha.slice
role_file: /run/easyagw/role
health_url: http://127.0.0.1:8085/api/v1/health
access:
  interface: br-agw
  gateway: 10.10.60.1
cleanup: {links: [gtp0, br-agw], link_prefixes: [gre-]}
sync: {paths: [/var/lib/easyagw-kit/ha/live.yaml]}
wait: 5s
`

func testConfig(t *testing.T) Config {
	t.Helper()
	c, err := ParseConfig([]byte(testYAML), "test")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func testNode() hanode.Node {
	a := netip.MustParseAddr
	return hanode.Node{ID: hanode.B, Hostname: "b", Management: a("192.0.2.231"), Transit: a("198.51.100.231"), Loopback: a("203.0.113.30"), Link: a("203.0.113.31"),
		Peer: hanode.Peer{ID: hanode.A, Hostname: "a", Management: a("192.0.2.229"), Transit: a("198.51.100.229"), Loopback: a("203.0.113.47"), Link: a("203.0.113.48")}}
}

const frrConfText = `frr version 10.0
hostname test
!
interface ens19
 ip ospf area 0
exit
!
interface twag0
 ip ospf area 0
 ip ospf passive
exit
!
router ospf
 ospf router-id 198.51.100.231
exit
!
end
`

// host is a fake host: it records what is done to it, in order, and keeps
// the state the package reads back (the unit, its sockets, the daemon's
// role, the addresses, the links the daemon makes).
type host struct {
	t     *testing.T
	root  string
	cfg   Config
	paths Paths

	mu      sync.Mutex
	events  []string
	changes []string // mutating commands, in order (see readOnly)

	state map[string]string // unit -> systemctl is-active answer
	addr  map[string][]netip.Prefix
	links []string
	guard string
	// populated: the daemon process lives in the slice.
	populated bool
	// noStop: a systemctl stop while the daemon lives is a failure.
	noStop bool
	// stuck: killing the slice does not empty it.
	stuck bool
	// slow: networkd does not add the drop-in's addresses.
	slow bool
	// noBind: the daemon runs but never binds RADIUS.
	noBind bool
	// daemon: the daemon's health answers; its role follows the role file
	// unless lagRole says it lags; checks are its checks (nil: all fine).
	daemonDown bool
	lagRole    bool
	checks     map[string]bool
	stubReads  int
	garps      []string
	after      func(n int)
	out        map[string]string
}

func newHost(t *testing.T) (*host, *Net) {
	t.Helper()
	return newHostCfg(t, testConfig(t))
}

func newHostCfg(t *testing.T, cfg Config) (*host, *Net) {
	t.Helper()
	root := t.TempDir()
	h := &host{t: t, root: root, cfg: cfg, state: map[string]string{}, addr: map[string][]netip.Prefix{}, out: map[string]string{},
		links: []string{"lo", "ens18", "ens19", "twag0", "dummy-node"}}
	h.paths = Paths{Marker: filepath.Join(root, "run/agw/ha/active"), DropinDir: filepath.Join(root, "run/systemd/network"),
		Applied: filepath.Join(root, "run/agw/ha/applied.json"), GuardFile: filepath.Join(root, "run/agw/ha/guard.nft"),
		FRRConf: filepath.Join(root, "etc/frr/frr.conf"), RoleFile: filepath.Join(root, "run/easyagw/role"),
		CgroupRoot: filepath.Join(root, "cgroup"), ProcNet: filepath.Join(root, "proc/net")}
	for _, d := range []string{"run/agw/ha", "etc/frr", "cgroup/agwha.slice", "proc/net"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(h.paths.FRRConf, []byte(frrConfText), 0o640); err != nil {
		t.Fatal(err)
	}
	h.addr["ens19"] = []netip.Prefix{netip.MustParsePrefix("198.51.100.231/24")}
	h.addr["twag0"] = nil
	h.writeEvents()
	h.writeProc()
	n := New(testNode(), cfg, WithRunner(h), WithPaths(h.paths), WithAddrs(h.linkAddrs), WithAllAddrs(h.allAddrs), WithLinks(h.linkNames),
		WithSleep(h.sleep), WithHTTPGet(h.httpGet), WithAnnouncer(h.announce), WithSettle(2*time.Second, 400*time.Millisecond), WithClock(h.clock),
		WithLogger(slog.New(slog.NewTextHandler(io.Discard, nil))))
	return h, n
}

var (
	fakeNow    = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	fakeMu     sync.Mutex
	fakeOffset time.Duration
)

// clock advances only through sleep, so loops end deterministically.
func (h *host) clock() time.Time {
	fakeMu.Lock()
	defer fakeMu.Unlock()
	return fakeNow.Add(fakeOffset)
}

func (h *host) advance(d time.Duration) {
	fakeMu.Lock()
	fakeOffset += d
	fakeMu.Unlock()
}

func (h *host) sleep(ctx context.Context, d time.Duration) {
	h.advance(d)
	h.mu.Lock()
	defer h.mu.Unlock()
	// A killed slice empties on the first wait, unless it is stuck.
	if h.populated && !h.stuck && h.killed() {
		h.populated = false
		h.writeEvents()
		for _, u := range h.cfg.UnitNames() {
			h.state[u] = "failed"
		}
		h.writeProc()
	}
}

func (h *host) killed() bool {
	b, err := os.ReadFile(filepath.Join(h.paths.CgroupRoot, "agwha.slice", "cgroup.kill"))
	return err == nil && strings.TrimSpace(string(b)) == "1"
}

// httpGet is the daemon's health.
func (h *host) httpGet(context.Context, string) ([]byte, int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !h.populated || h.daemonDown {
		return nil, 0, errors.New("connection refused")
	}
	role := readRoleFile(h.paths.RoleFile)
	if role == "" {
		role = "active"
	}
	if h.lagRole {
		role = map[string]string{"active": "standby", "standby": "active"}[role]
	}
	checks := map[string]bool{"sta": true, "s2a_echo": true, "gtp0": true}
	if role == "active" {
		checks["radius_listener"] = !h.noBind
	}
	for k, v := range h.checks {
		checks[k] = v
	}
	ok := true
	var parts []string
	for _, k := range sortedKeys(checks) {
		ok = ok && checks[k]
		parts = append(parts, fmt.Sprintf("%q:%t", k, checks[k]))
	}
	code := 200
	if !ok {
		code = 503
	}
	return []byte(fmt.Sprintf(`{"ok":%t,"role":%q,"version":"test","checks":{%s}}`, ok, role, strings.Join(parts, ","))), code, nil
}

func (h *host) announce(_ context.Context, iface string, gw netip.Addr, count int, _ time.Duration) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.events = append(h.events, fmt.Sprintf("garp %s %s %d", iface, gw, count))
	if !slices.Contains(h.links, iface) {
		return fmt.Errorf("%s: %w", iface, errNoLink)
	}
	h.garps = append(h.garps, fmt.Sprintf("%s %s %d", iface, gw, count))
	return nil
}

func (h *host) linkAddrs(iface string) ([]netip.Addr, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	as, ok := h.addr[iface]
	if !ok {
		return nil, errors.New("no such interface " + iface)
	}
	var out []netip.Addr
	for _, p := range as {
		out = append(out, p.Addr())
	}
	return out, nil
}

func (h *host) allAddrs() (map[string][]netip.Prefix, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := map[string][]netip.Prefix{}
	for k, v := range h.addr {
		out[k] = slices.Clone(v)
	}
	return out, nil
}

func (h *host) linkNames() ([]string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.links), nil
}

func (h *host) writeEvents() {
	v := "populated 0\nfrozen 0\n"
	if h.populated {
		v = "populated 1\nfrozen 0\n"
	}
	if err := os.WriteFile(filepath.Join(h.paths.CgroupRoot, "agwha.slice", "cgroup.events"), []byte(v), 0o644); err != nil {
		h.t.Fatal(err)
	}
}

// writeProc renders /proc/net/{tcp,udp} for the current state: the daemon
// binds RADIUS on the floating address while it is active.
func (h *host) writeProc() {
	row := func(ap string, st string) string {
		return fmt.Sprintf("   0: %s 00000000:0000 %s 00000000:00000000 00:00000000 00000000     0        0 1 1 0\n", ap, st)
	}
	hexAddr := func(a string, port int) string {
		ip := netip.MustParseAddr(a).As4()
		return fmt.Sprintf("%02X%02X%02X%02X:%04X", ip[3], ip[2], ip[1], ip[0], port)
	}
	hdr := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
	tcp, udp := hdr, hdr
	tcp += row(hexAddr("0.0.0.0", 22), "0A")        // sshd, on the wildcard: never counted
	tcp += row(hexAddr("127.0.0.1", 8085), "0A")    // the daemon's admin API: never counted
	udp += row(hexAddr("203.0.113.30", 2123), "07") // S2a GTP-C on the node loopback
	if h.state["easyagw.service"] == "active" && !h.noBind && readRoleFile(h.paths.RoleFile) == "active" {
		udp += row(hexAddr("198.51.100.30", 1812), "07")
		udp += row(hexAddr("198.51.100.30", 1813), "07")
	}
	for name, content := range map[string]string{"tcp": tcp, "udp": udp} {
		if err := os.WriteFile(filepath.Join(h.paths.ProcNet, name), []byte(content), 0o644); err != nil {
			h.t.Fatal(err)
		}
	}
}

// readOnly commands never change the host.
func readOnly(name string, args []string) bool {
	switch {
	case name == "vtysh" && len(args) >= 2 && args[0] == "-c" && strings.HasPrefix(args[1], "show "):
		return true
	case name == "systemctl" && len(args) > 0 && (args[0] == "is-active" || args[0] == "show"):
		return true
	case name == "nft" && len(args) > 0 && args[0] == "list":
		return true
	case name == "ip" && slices.Contains(args, "show"):
		return true
	}
	return false
}

func (h *host) Run(ctx context.Context, name string, args ...string) (string, error) {
	h.mu.Lock()
	cmd := name + " " + strings.Join(args, " ")
	h.events = append(h.events, cmd)
	ro := readOnly(name, args)
	if !ro {
		h.changes = append(h.changes, cmd)
	}
	out, err := h.run(name, args, cmd)
	n := len(h.changes)
	after := h.after
	h.mu.Unlock()
	if !ro && after != nil {
		after(n)
	}
	return out, err
}

func (h *host) run(name string, args []string, cmd string) (string, error) {
	t := h.t
	// Safety properties, checked on every command.
	switch {
	case strings.Contains(cmd, "reload frr") || strings.Contains(cmd, "frr-reload") || (name == "systemctl" && slices.Contains(args, "frr.service")):
		t.Errorf("FRR touched: %s", cmd)
	case name == "nft" && args[0] != "-f" && args[0] != "list":
		t.Errorf("nft: %s", cmd)
	case name == "ip" && slices.Contains(args, "flush"):
		t.Errorf("a flush: %s", cmd)
	case name == "systemctl" && args[0] == "stop" && h.populated && h.noStop:
		t.Errorf("systemctl stop while the daemon lives: %s", cmd)
	case name == "systemctl" && args[0] == "start" && readRoleFile(h.paths.RoleFile) != "active":
		t.Errorf("the daemon started without active in its role file: %s", cmd)
	}
	if v, ok := h.out[cmd]; ok {
		return v, nil
	}
	switch {
	case name == "systemctl" && args[0] == "start":
		if _, err := os.Stat(h.paths.Marker); err != nil {
			t.Errorf("the target started without the active marker")
		}
		if args[1] == hanode.ActiveTarget {
			return "", nil
		}
		h.state[args[1]] = "active"
		h.populated = true
		h.writeEvents()
		for _, l := range []string{"gtp0", "br-agw"} {
			if !slices.Contains(h.links, l) {
				h.links = append(h.links, l)
			}
		}
		h.writeProc()
	case name == "systemctl" && args[0] == "stop":
		for _, u := range args[1:] {
			if u == hanode.ActiveTarget {
				continue
			}
			if h.state[u] == "active" {
				// The daemon's SIGTERM: it cleans its links up itself.
				h.links = slices.DeleteFunc(h.links, func(l string) bool { return l == "gtp0" || l == "br-agw" || strings.HasPrefix(l, "gre-") })
			}
			h.state[u] = "inactive"
			h.populated = false
			h.writeEvents()
		}
		h.writeProc()
	case name == "systemctl" && args[0] == "is-active":
		var o []string
		for _, u := range args[1:] {
			s := h.state[u]
			if s == "" {
				s = "inactive"
			}
			o = append(o, s)
		}
		return strings.Join(o, "\n") + "\n", nil
	case name == "systemctl" && args[0] == "show":
		var b strings.Builder
		for _, u := range args[3:] {
			ls := "loaded"
			if h.state[u] == "missing" {
				ls = "not-found"
			}
			b.WriteString("Id=" + u + "\nLoadState=" + ls + "\n\n")
		}
		return b.String(), nil
	case name == "networkctl" && args[0] == "reload":
		p := filepath.Join(h.paths.DropinDir, "10-twag0.network.d", "ha.conf")
		if b, err := os.ReadFile(p); err == nil && !h.slow {
			for _, l := range strings.Split(string(b), "\n") {
				if a, ok := strings.CutPrefix(l, "Address="); ok {
					h.addAddr("twag0", a)
				}
			}
		}
	case name == "ip" && len(args) == 6 && args[1] == "addr" && args[2] == "add":
		h.addAddr(args[5], args[3])
	case name == "ip" && len(args) == 6 && args[1] == "addr" && args[2] == "del":
		iface := args[5]
		p := netip.MustParsePrefix(args[3])
		h.addr[iface] = slices.DeleteFunc(h.addr[iface], func(q netip.Prefix) bool { return q == p })
	case name == "ip" && args[0] == "link" && args[1] == "del":
		if h.populated {
			t.Errorf("deleted %s while the daemon lives", args[2])
		}
		h.links = slices.DeleteFunc(h.links, func(l string) bool { return l == args[2] })
	case name == "nft" && args[0] == "-f":
		b, err := os.ReadFile(args[1])
		if err != nil {
			return "", err
		}
		if strings.Contains(string(b), "chain egress") {
			h.guard = string(b)
		} else {
			h.guard = ""
		}
	case name == "nft" && args[0] == "list":
		if h.guard == "" {
			return "Error: No such file or directory", errors.New("exit status 1")
		}
		return h.guard, nil
	case cmd == "vtysh -c show ip ospf database router self-originate json":
		if h.stubReads > 0 {
			h.stubReads--
			return `{"routerLinkStates":{"areas":{"0.0.0.0":[{"advertisingRouter":"198.51.100.231","routerLinks":{"link0":{"linkType":"Stub Network","networkAddress":"198.51.100.30","networkMask":"255.255.255.255","tos0Metric":59998}}}]}}}`, nil
		}
		return `{"routerLinkStates":{"areas":{"0.0.0.0":[{"advertisingRouter":"198.51.100.231","routerLinks":{}}]}}}`, nil
	case cmd == "vtysh -c show running-config":
		return "router ospf\n ospf router-id 198.51.100.231\nexit\n", nil
	}
	return "", nil
}

func (h *host) addAddr(iface, a string) {
	p := netip.MustParsePrefix(a)
	if !slices.Contains(h.addr[iface], p) {
		h.addr[iface] = append(h.addr[iface], p)
	}
}

func (h *host) index(prefix string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i, e := range h.events {
		if strings.HasPrefix(e, prefix) {
			return i
		}
	}
	return -1
}

func (h *host) count(prefix string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	c := 0
	for _, e := range h.events {
		if strings.HasPrefix(e, prefix) {
			c++
		}
	}
	return c
}

func (h *host) reset() {
	h.mu.Lock()
	h.events, h.changes, h.garps = nil, nil, nil
	h.mu.Unlock()
}

func (h *host) frr() string {
	b, err := os.ReadFile(h.paths.FRRConf)
	if err != nil {
		h.t.Fatal(err)
	}
	return string(b)
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func mustBefore(t *testing.T, h *host, a, b string) {
	t.Helper()
	i, j := h.index(a), h.index(b)
	if i < 0 || j < 0 || i >= j {
		t.Errorf("want %q before %q, got %d and %d\n%s", a, b, i, j, strings.Join(h.events, "\n"))
	}
}

// ------------------------------------------------------------------ config

func TestConfigDefaultsAndRefusals(t *testing.T) {
	c := testConfig(t)
	if c.Wait != 5*time.Second || c.StopWait != 15*time.Second || c.Access.GARP.Count != 3 || c.Access.GARP.Interval != 200*time.Millisecond ||
		*c.Access.GARP.RepeatFor != 30*time.Second || c.OSPFInterface != "twag0" || !c.HasAccess() {
		t.Errorf("%+v", c)
	}
	for name, bad := range map[string]string{
		"no address":     strings.Replace(testYAML, "addresses: [198.51.100.30/32]", "addresses: []", 1),
		"not a /32":      strings.Replace(testYAML, "198.51.100.30/32", "198.51.100.0/24", 1),
		"bad slice":      strings.Replace(testYAML, "slice: agwha.slice", "slice: system.slice/easyagw.service", 1),
		"relative role":  strings.Replace(testYAML, "role_file: /run/easyagw/role", "role_file: run/role", 1),
		"bad health":     strings.Replace(testYAML, "health_url: http://", "health_url: unix://", 1),
		"unknown check":  strings.Replace(testYAML, "wait: 5s", "wait: 5s\nchecks: [sta, coffee]", 1),
		"gateway only":   strings.Replace(testYAML, "  interface: br-agw\n", "", 1),
		"short prefix":   strings.Replace(testYAML, "link_prefixes: [gre-]", "link_prefixes: [g]", 1),
		"unknown key":    testYAML + "dual_active: true\n",
		"nothing synced": strings.Replace(testYAML, "sync: {paths: [/var/lib/easyagw-kit/ha/live.yaml]}", "sync: {}", 1),
	} {
		if _, err := ParseConfig([]byte(bad), name); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// auth_only without an access side, and no repeat.
	ok := strings.Replace(testYAML, "access:\n  interface: br-agw\n  gateway: 10.10.60.1\n", "access: {garp: {repeat_for: 0s}}\n", 1)
	c2, err := ParseConfig([]byte(ok), "auth_only")
	if err != nil || c2.HasAccess() || *c2.Access.GARP.RepeatFor != 0 {
		t.Errorf("%v %+v", err, c2.Access)
	}
}

func TestGratuitousARPFrame(t *testing.T) {
	mac := []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01}
	f, err := GratuitousARP(mac, netip.MustParseAddr("10.10.60.1"))
	if err != nil {
		t.Fatal(err)
	}
	want := "ffffffffffff020000000001" + "0806" + "0001" + "0800" + "0604" + "0001" + "020000000001" + "0a0a3c01" + "000000000000" + "0a0a3c01"
	if got := fmt.Sprintf("%x", f); got != want {
		t.Errorf("frame\n got %s\nwant %s", got, want)
	}
	if _, err := GratuitousARP(mac, netip.MustParseAddr("2001:db8::1")); err == nil {
		t.Error("IPv6 gateway accepted")
	}
}

// ------------------------------------------------------------------ activate

func TestActivateOrderAndFiles(t *testing.T) {
	h, n := newHost(t)
	if err := n.Activate(t.Context(), 59998); err != nil {
		t.Fatalf("%v\n%s", err, strings.Join(h.events, "\n"))
	}
	cost := "vtysh -c configure terminal -c interface twag0 -c ip ospf cost 59998"
	mustBefore(t, h, cost, "networkctl reload")
	mustBefore(t, h, "networkctl reload", "systemctl start "+hanode.ActiveTarget)
	mustBefore(t, h, "systemctl start "+hanode.ActiveTarget, "systemctl start easyagw.service")
	mustBefore(t, h, "systemctl start easyagw.service", "systemctl is-active easyagw.service")
	mustBefore(t, h, "systemctl is-active easyagw.service", "garp br-agw 10.10.60.1 3")
	if readRoleFile(h.paths.RoleFile) != "active" || !exists(h.paths.Marker) {
		t.Error("no role file or marker")
	}
	if a, ok := hanode.ReadApplied(h.paths.Applied); !ok || !a.Active || a.Cost != 59998 {
		t.Errorf("applied %+v %v", a, ok)
	}
	want := "# Managed by the EasyAGW HA controller: the floating RADIUS address of the active node. Lives under /run: gone after a reboot.\n[Network]\nAddress=198.51.100.30/32\n"
	if b, _ := os.ReadFile(filepath.Join(h.paths.DropinDir, "10-twag0.network.d", "ha.conf")); string(b) != want {
		t.Errorf("drop-in:\n%s", b)
	}
	if !strings.Contains(h.frr(), "interface twag0\n ip ospf area 0\n ip ospf passive\n ip ospf cost 59998\nexit\n") {
		t.Errorf("frr.conf:\n%s", h.frr())
	}
	if len(h.addr["twag0"]) != 1 || len(h.garps) != 1 {
		t.Errorf("addresses %v garps %v", h.addr["twag0"], h.garps)
	}
}

func TestActivateIsIdempotentRestoresAndRepeatsTheARPForAWhile(t *testing.T) {
	h, n := newHost(t)
	ctx := t.Context()
	if err := n.Activate(ctx, 59998); err != nil {
		t.Fatal(err)
	}
	// Drift: the address was removed, the cost is wrong, someone wrote
	// standby into the role file.
	h.addr["twag0"] = nil
	if _, err := writeRoleFile(h.paths.RoleFile, "standby"); err != nil {
		t.Fatal(err)
	}
	h.writeProc()
	h.reset()
	if err := n.Activate(ctx, 59997); err != nil {
		t.Fatalf("%v\n%s", err, strings.Join(h.events, "\n"))
	}
	if len(h.addr["twag0"]) != 1 || !strings.Contains(h.frr(), "ip ospf cost 59997") || readRoleFile(h.paths.RoleFile) != "active" {
		t.Errorf("not restored: %v\n%s", h.addr["twag0"], h.frr())
	}
	if h.count("systemctl stop") != 0 {
		t.Error("a reconcile stopped something")
	}
	if len(h.garps) != 1 || h.garps[0] != "br-agw 10.10.60.1 1" {
		t.Errorf("a reconcile soon after the promotion repeats one ARP: %v", h.garps)
	}
	// Past repeat_for: no more.
	h.advance(time.Minute)
	h.reset()
	if err := n.Activate(ctx, 59997); err != nil {
		t.Fatal(err)
	}
	if len(h.garps) != 0 {
		t.Errorf("ARP long after the promotion: %v", h.garps)
	}
}

func TestActivateWithoutAccessSendsNoARP(t *testing.T) {
	cfg := testConfig(t)
	cfg.Access = Access{GARP: cfg.Access.GARP}
	h, n := newHostCfg(t, cfg)
	if err := n.Activate(t.Context(), 59998); err != nil {
		t.Fatal(err)
	}
	if h.count("garp") != 0 {
		t.Errorf("ARP on an auth_only site: %v", h.events)
	}
}

func TestActivateWithoutTheAccessLinkIsNotAFailure(t *testing.T) {
	cfg := testConfig(t)
	cfg.Access.Interface = "ens20.60"
	h, n := newHostCfg(t, cfg)
	if err := n.Activate(t.Context(), 59998); err != nil {
		t.Fatalf("%v", err)
	}
	if h.count("garp ens20.60") != 1 || len(h.garps) != 0 {
		t.Errorf("%v", h.events)
	}
}

func TestActivateRefusesARunningDaemon(t *testing.T) {
	h, n := newHost(t)
	h.populated = true
	h.writeEvents()
	if err := n.Activate(t.Context(), 59998); err == nil || h.index("systemctl start") >= 0 || h.index("vtysh -c configure") >= 0 {
		t.Fatalf("%v", err)
	}
}

func TestActivateAddsAddressesByNetlinkWhenNetworkdIsSlow(t *testing.T) {
	h, n := newHost(t)
	h.slow = true
	if err := n.Activate(t.Context(), 59998); err != nil {
		t.Fatalf("%v\n%s", err, strings.Join(h.events, "\n"))
	}
	if h.count("ip -4 addr add 198.51.100.30/32 dev twag0") != 1 || len(h.addr["twag0"]) != 1 {
		t.Errorf("%v", h.events)
	}
}

func TestActivateFailsWhenRADIUSNeverBinds(t *testing.T) {
	h, n := newHost(t)
	h.noBind = true
	err := n.Activate(t.Context(), 59998)
	if err == nil || !strings.Contains(err.Error(), "listener udp 198.51.100.30:1812") {
		t.Fatalf("%v", err)
	}
	if h.count("garp") != 0 {
		t.Error("announced a gateway that does not serve")
	}
}

func TestActivateWaitsForTheDaemonsActiveRole(t *testing.T) {
	cfg := testConfig(t)
	cfg.Units[0].Listen = nil // the sockets alone would pass
	h, n := newHostCfg(t, cfg)
	h.lagRole = true
	err := n.Activate(t.Context(), 59998)
	if err == nil || !strings.Contains(err.Error(), "the daemon says role standby") {
		t.Fatalf("%v", err)
	}
	h2, n2 := newHostCfg(t, cfg)
	h2.daemonDown = true
	if err := n2.Activate(t.Context(), 59998); err == nil || !strings.Contains(err.Error(), "does not answer") {
		t.Fatalf("%v", err)
	}
}

func TestActivateRejectsBadCost(t *testing.T) {
	_, n := newHost(t)
	for _, c := range []int{0, ha.CostStandby} {
		if err := n.Activate(t.Context(), c); err == nil {
			t.Errorf("cost %d accepted", c)
		}
	}
}

// ------------------------------------------------------------------ give up

func TestReleaseOrder(t *testing.T) {
	h, n := newHost(t)
	ctx := t.Context()
	if err := n.Activate(ctx, 59998); err != nil {
		t.Fatal(err)
	}
	h.links = append(h.links, "gre-c0000201")
	h.reset()
	if err := n.Release(ctx); err != nil {
		t.Fatalf("%v\n%s", err, strings.Join(h.events, "\n"))
	}
	// The daemon is told it is the standby (its sessions are released at
	// the PGW) before it is stopped.
	if readRoleFile(h.paths.RoleFile) != "standby" {
		t.Error("role file not standby")
	}
	for _, p := range [][2]string{
		{"systemctl stop easyagw.service", "systemctl stop " + hanode.ActiveTarget},
		{"systemctl stop " + hanode.ActiveTarget, "nft -f"},
		{"nft -f", "ip -4 addr del"},
	} {
		mustBefore(t, h, p[0], p[1])
	}
	if exists(h.paths.Marker) || exists(filepath.Join(h.paths.DropinDir, "10-twag0.network.d", "ha.conf")) {
		t.Error("marker or drop-in left")
	}
	if len(h.addr["twag0"]) != 0 || h.guard == "" || slices.Contains(h.links, "gtp0") || slices.Contains(h.links, "gre-c0000201") {
		t.Errorf("not given back: addr=%v links=%v", h.addr["twag0"], h.links)
	}
	if !strings.Contains(h.frr(), "ip ospf cost 65535") {
		t.Errorf("standby cost missing:\n%s", h.frr())
	}
	if a, _ := hanode.ReadApplied(h.paths.Applied); a.Active || a.Cost != ha.CostStandby {
		t.Errorf("applied %+v", a)
	}
}

func TestReleaseWaitsForTheDaemonToTurnStandby(t *testing.T) {
	h, n := newHost(t)
	ctx := t.Context()
	if err := n.Activate(ctx, 59998); err != nil {
		t.Fatal(err)
	}
	// A daemon that never reports standby is stopped after stop_wait.
	h.lagRole = true
	start := h.clock()
	h.reset()
	if err := n.Release(ctx); err != nil {
		t.Fatal(err)
	}
	if waited := h.clock().Sub(start); waited < n.cfg.StopWait {
		t.Errorf("waited %s, want stop_wait %s", waited, n.cfg.StopWait)
	}
	if h.index("systemctl stop easyagw.service") < 0 {
		t.Error("not stopped")
	}
}

func TestKillNeverStopsWhileTheDaemonLives(t *testing.T) {
	h, n := newHost(t)
	ctx := t.Context()
	if err := n.Activate(ctx, 59998); err != nil {
		t.Fatal(err)
	}
	h.links = append(h.links, "gre-c0000201")
	h.stubReads = 2
	h.noStop = true
	h.reset()
	if err := n.Kill(ctx); err != nil { // host.Run fails the test on a stop while populated
		t.Fatalf("%v\n%s", err, strings.Join(h.events, "\n"))
	}
	if !h.killed() || readRoleFile(h.paths.RoleFile) != "standby" {
		t.Error("cgroup.kill was not written, or the role file was not standby")
	}
	mustBefore(t, h, "nft -f", "ip -4 addr del")
	mustBefore(t, h, "ip -4 addr del", "vtysh -c show ip ospf database router self-originate json")
	mustBefore(t, h, "vtysh -c show ip ospf database router self-originate json", "ip link del gtp0")
	mustBefore(t, h, "ip link del gtp0", "systemctl stop easyagw.service")
	if exists(h.paths.Marker) || len(h.addr["twag0"]) != 0 || slices.Contains(h.links, "gtp0") || slices.Contains(h.links, "br-agw") || slices.Contains(h.links, "gre-c0000201") {
		t.Errorf("kill left something: %v %v", h.addr["twag0"], h.links)
	}
	if h.count("vtysh -c show ip ospf database router self-originate json") != 3 {
		t.Errorf("did not wait for the own LSA: %d reads", h.count("vtysh -c show ip ospf database router self-originate json"))
	}
}

func TestKillFreesTheAddressBeforeAStuckDaemonDies(t *testing.T) {
	h, n := newHost(t)
	if err := n.Activate(t.Context(), 59998); err != nil {
		t.Fatal(err)
	}
	old := killFirstWait
	killFirstWait = 60 * time.Millisecond
	t.Cleanup(func() { killFirstWait = old })
	h.stuck, h.noStop = true, true
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	n.sleep = func(c context.Context, d time.Duration) { h.sleep(c, d); time.Sleep(5 * time.Millisecond) }
	h.reset()
	if err := n.Kill(ctx); err == nil {
		t.Fatal("a kill that did not empty the slice succeeded")
	}
	if exists(n.DropinPath()) || len(h.addr["twag0"]) != 0 {
		t.Error("the floating address is still there")
	}
	if h.count("systemctl stop") != 0 || h.count("ip link del") != 0 {
		t.Errorf("stopped or cleaned under a live daemon: %v", h.events)
	}
}

func TestStandbyKillsFirstWhenTheDaemonRuns(t *testing.T) {
	h, n := newHost(t)
	ctx := t.Context()
	if err := n.Activate(ctx, 59998); err != nil {
		t.Fatal(err)
	}
	h.noStop = true
	h.reset()
	if err := n.Standby(ctx, ha.RoleStandby); err != nil {
		t.Fatalf("%v\n%s", err, strings.Join(h.events, "\n"))
	}
	if !h.killed() || h.guard == "" || exists(h.paths.Marker) || len(h.addr["twag0"]) != 0 || readRoleFile(h.paths.RoleFile) != "standby" {
		t.Error("standby incomplete")
	}
	// Idempotent and quiet: nothing to change the second time but the guard
	// and the cost re-assertion.
	h.reset()
	if err := n.Standby(ctx, ha.RoleFault); err != nil {
		t.Fatal(err)
	}
	for _, c := range h.changes {
		if !strings.HasPrefix(c, "nft -f") && !strings.HasPrefix(c, "vtysh -c configure terminal") {
			t.Errorf("a second standby changed %q", c)
		}
	}
	if err := n.Standby(ctx, ha.RoleActive); err == nil {
		t.Error("standby accepted the active role")
	}
}

func TestStandbyOnAFreshNode(t *testing.T) {
	h, n := newHost(t)
	if err := n.Standby(t.Context(), ha.RoleStandby); err != nil {
		t.Fatal(err)
	}
	for _, c := range h.changes {
		if !strings.HasPrefix(c, "nft -f") && !strings.HasPrefix(c, "vtysh -c configure terminal") {
			t.Errorf("a clean standby changed %q", c)
		}
	}
	if !strings.Contains(h.frr(), "ip ospf cost 65535") || readRoleFile(h.paths.RoleFile) != "standby" {
		t.Error("no standby cost or role file")
	}
}

// ------------------------------------------------------------------ the gate

func TestPermitRefusalStopsAtTheFirstStep(t *testing.T) {
	type op struct {
		name  string
		setup func(h *host, n *Net)
		run   func(ctx context.Context, n *Net) error
	}
	active := func(h *host, n *Net) {
		if err := n.Activate(t.Context(), 59998); err != nil {
			t.Fatal(err)
		}
		h.stubReads = 0
	}
	activeNoStop := func(h *host, n *Net) { active(h, n); h.noStop = true }
	ops := []op{
		{"activate", func(*host, *Net) {}, func(ctx context.Context, n *Net) error { return n.Activate(ctx, 59998) }},
		{"release", active, func(ctx context.Context, n *Net) error { return n.Release(ctx) }},
		{"kill", activeNoStop, func(ctx context.Context, n *Net) error { return n.Kill(ctx) }},
		{"standby", activeNoStop, func(ctx context.Context, n *Net) error { return n.Standby(ctx, ha.RoleStandby) }},
		{"guard", func(*host, *Net) {}, func(ctx context.Context, n *Net) error { return n.Guard(ctx, true) }},
	}
	for _, o := range ops {
		h, n := newHost(t)
		o.setup(h, n)
		h.reset()
		if err := o.run(t.Context(), n); err != nil {
			t.Fatalf("%s: %v", o.name, err)
		}
		total := len(h.changes)
		if total < 1 {
			t.Fatalf("%s: no command", o.name)
		}
		for k := 1; k < total; k++ {
			h, n := newHost(t)
			o.setup(h, n)
			h.reset()
			ctx, revoke := ha.NewToken(t.Context())
			var once sync.Once
			h.after = func(c int) {
				if c == k {
					once.Do(revoke)
				}
			}
			err := o.run(ctx, n)
			if !errors.Is(err, ha.ErrAbandoned) {
				t.Errorf("%s revoked after command %d: err = %v", o.name, k, err)
			}
			if len(h.changes) != k {
				t.Errorf("%s revoked after command %d: %d commands ran: %v", o.name, k, len(h.changes), h.changes)
			}
		}
	}
}

func TestPermitRefusedBeforeAnythingChangesNothing(t *testing.T) {
	h, n := newHost(t)
	ctx, revoke := ha.NewToken(t.Context())
	revoke()
	for name, f := range map[string]func() error{
		"activate": func() error { return n.Activate(ctx, 59998) },
		"release":  func() error { return n.Release(ctx) },
		"kill":     func() error { return n.Kill(ctx) },
		"standby":  func() error { return n.Standby(ctx, ha.RoleStandby) },
		"guard":    func() error { return n.Guard(ctx, false) },
	} {
		if err := f(); !errors.Is(err, ha.ErrAbandoned) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(h.changes) != 0 || exists(h.paths.Marker) || exists(h.paths.Applied) || exists(h.paths.GuardFile) || exists(h.paths.RoleFile) || h.frr() != frrConfText {
		t.Errorf("changed: %v", h.changes)
	}
}

type fakePauser struct{ calls []string }

func (p *fakePauser) Pause()  { p.calls = append(p.calls, "pause") }
func (p *fakePauser) Resume() { p.calls = append(p.calls, "resume") }

func TestPauserAroundTheRoles(t *testing.T) {
	h, n := newHost(t)
	p := &fakePauser{}
	WithPauser(p)(n)
	ctx := t.Context()
	if err := n.Activate(ctx, 59998); err != nil {
		t.Fatal(err)
	}
	if err := n.Release(ctx); err != nil {
		t.Fatalf("%v\n%v", err, h.events)
	}
	if err := n.Activate(ctx, 59998); err != nil {
		t.Fatal(err)
	}
	h.noStop = true
	if err := n.Kill(ctx); err != nil {
		t.Fatal(err)
	}
	if err := n.Standby(ctx, ha.RoleStandby); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(p.calls, ","); got != "pause,resume,pause,resume" {
		t.Errorf("calls %s (a kill alone must not resume)", got)
	}
}

func TestGuardScriptAndState(t *testing.T) {
	h, n := newHost(t)
	ctx := t.Context()
	if s := n.guardState(ctx); s != "off" {
		t.Fatalf("state %s", s)
	}
	if err := n.Guard(ctx, true); err != nil {
		t.Fatal(err)
	}
	if s := n.guardState(ctx); s != "on" {
		t.Fatalf("state %s", s)
	}
	for _, w := range []string{"add table inet agw_ha_guard", "delete table inet agw_ha_guard", "198.51.100.30", `oifname != "lo" ip saddr @floating counter drop`, "priority 300"} {
		if !strings.Contains(h.guard, w) {
			t.Errorf("guard lacks %q:\n%s", w, h.guard)
		}
	}
	h.guard = strings.Replace(h.guard, "198.51.100.30", "198.51.100.99", 1)
	if s := n.guardState(ctx); s != "partial" {
		t.Errorf("state %s", s)
	}
	if err := n.Guard(ctx, false); err != nil {
		t.Fatal(err)
	}
	if h.guard != "" {
		t.Error("the guard is not off")
	}
	for _, e := range h.events {
		if strings.Contains(e, "nft") && !strings.HasPrefix(e, "nft -f") && !strings.HasPrefix(e, "nft list table inet agw_ha_guard") {
			t.Errorf("nft: %s", e)
		}
	}
}

func TestRouting(t *testing.T) {
	h, n := newHost(t)
	h.addr["twag0"] = []netip.Prefix{netip.MustParsePrefix("198.51.100.30/32")}
	h.out["vtysh -c show ip ospf database router json"] = `{"routerLinkStates":{"areas":{"0.0.0.0":[{"advertisingRouter":"198.51.100.231","routerLinks":{}}]}}}`
	h.out["vtysh -c show ip ospf database network json"] = `{"networkLinkStates":{"areas":{"0.0.0.0":[]}}}`
	r, err := n.Routing(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Floating) != 1 || len(r.Local) != 1 || r.Local[0] != netip.MustParseAddr("198.51.100.30") || len(r.IdentityExtra) != 0 {
		t.Errorf("%+v", r)
	}
}

// ------------------------------------------------------------------ health

func TestHealthActiveFailingNamesAndWindow(t *testing.T) {
	h, n := newHost(t)
	ctx := t.Context()
	if err := n.Activate(ctx, 59998); err != nil {
		t.Fatal(err)
	}
	hl, err := n.Health(ctx, ha.RoleActive, time.Minute)
	if err != nil || !hl.OK || len(hl.Failing) != 0 {
		t.Fatalf("%+v %v", hl, err)
	}
	// The STa peer drops: down at once, failing only after the window.
	h.checks = map[string]bool{"sta": false}
	hl, _ = n.Health(ctx, ha.RoleActive, time.Minute)
	if hl.OK || len(hl.Failing) != 0 || !strings.Contains(hl.Detail, "daemon sta") {
		t.Fatalf("%+v", hl)
	}
	h.advance(61 * time.Second)
	hl, _ = n.Health(ctx, ha.RoleActive, time.Minute)
	if !slices.Equal(hl.Failing, []string{"daemon sta"}) {
		t.Fatalf("%+v", hl)
	}
	// It comes back: the window starts over.
	h.checks = nil
	hl, _ = n.Health(ctx, ha.RoleActive, time.Minute)
	if !hl.OK || len(hl.Failing) != 0 {
		t.Fatalf("%+v", hl)
	}
	// The daemon dies: the unit, its sockets and the daemon all fail.
	h.daemonDown = true
	h.state["easyagw.service"] = "failed"
	h.writeProc()
	hl, _ = n.Health(ctx, ha.RoleActive, time.Minute)
	h.advance(61 * time.Second)
	hl, _ = n.Health(ctx, ha.RoleActive, time.Minute)
	for _, w := range []string{"easyagw.service", "listener udp 198.51.100.30:1812", "daemon"} {
		if !slices.Contains(hl.Failing, w) {
			t.Errorf("failing %v lacks %q", hl.Failing, w)
		}
	}
}

func TestHealthOnlyTheConfiguredChecksCount(t *testing.T) {
	cfg := testConfig(t)
	cfg.Checks = []string{"radius_listener", "gtp0"}
	h, n := newHostCfg(t, cfg)
	ctx := t.Context()
	if err := n.Activate(ctx, 59998); err != nil {
		t.Fatal(err)
	}
	h.checks = map[string]bool{"sta": false, "s2a_echo": false}
	hl, _ := n.Health(ctx, ha.RoleActive, time.Minute)
	if !hl.OK {
		t.Errorf("an uncounted check failed the node: %+v", hl)
	}
	h.checks = map[string]bool{"gtp0": false}
	hl, _ = n.Health(ctx, ha.RoleActive, time.Minute)
	if hl.OK || !strings.Contains(hl.Detail, "daemon gtp0") {
		t.Errorf("%+v", hl)
	}
}

func TestHealthActiveDaemonInTheWrongRole(t *testing.T) {
	h, n := newHost(t)
	ctx := t.Context()
	if err := n.Activate(ctx, 59998); err != nil {
		t.Fatal(err)
	}
	h.lagRole = true
	hl, _ := n.Health(ctx, ha.RoleActive, time.Minute)
	if hl.OK || !strings.Contains(hl.Detail, "daemon role") {
		t.Errorf("%+v", hl)
	}
}

func TestHealthStandby(t *testing.T) {
	h, n := newHost(t)
	ctx := t.Context()
	if err := n.Standby(ctx, ha.RoleStandby); err != nil {
		t.Fatal(err)
	}
	hl, err := n.Health(ctx, ha.RoleStandby, time.Minute)
	if err != nil || !hl.OK || hl.Guard != "on" || len(hl.Invariants) != 0 {
		t.Fatalf("%+v %v", hl, err)
	}
	// A daemon running on the standby is not a standby.
	h.populated = true
	h.writeEvents()
	hl, _ = n.Health(ctx, ha.RoleStandby, time.Minute)
	if hl.OK || !strings.Contains(hl.Detail, "the daemon runs") {
		t.Errorf("%+v", hl)
	}
	// The guard off on a standby.
	h.populated = false
	h.writeEvents()
	h.guard = ""
	hl, _ = n.Health(ctx, ha.RoleStandby, time.Minute)
	if hl.OK || hl.Guard != "off" || len(hl.Invariants) == 0 {
		t.Errorf("%+v", hl)
	}
	// A unit that is not installed.
	h.state["easyagw.service"] = "missing"
	hl, _ = n.Health(ctx, ha.RolePromoting, time.Minute)
	if hl.OK || !strings.Contains(hl.Detail, "not installed: easyagw.service") {
		t.Errorf("%+v", hl)
	}
}

func TestRoleFileWrite(t *testing.T) {
	p := filepath.Join(t.TempDir(), "run/easyagw/role")
	if ch, err := writeRoleFile(p, "active"); err != nil || !ch {
		t.Fatal(ch, err)
	}
	if ch, _ := writeRoleFile(p, "active"); ch {
		t.Error("rewrote an unchanged role file")
	}
	if err := os.WriteFile(p, []byte(" Standby \n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if readRoleFile(p) != "standby" {
		t.Error("case and blanks")
	}
	if ch, _ := writeRoleFile(p, "standby"); ch {
		t.Error("rewrote an equivalent role file")
	}
	if err := os.WriteFile(p, []byte("leader\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if readRoleFile(p) != "" {
		t.Error("not a role")
	}
}
