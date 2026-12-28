package epdg

import (
	"context"
	"errors"
	"fmt"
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
  link: svc0
  network_file: 10-svc0.network
  addresses: [198.51.100.30/32, 198.51.100.31/32]
routes:
  - {to: 203.0.113.0/24, via: 192.0.2.1, dev: ens19, src: 198.51.100.30}
ospf_interface: svc0
frr_conf: /etc/frr/frr.conf
units:
  - {name: epdg-aaa.service, listen: ["tcp 198.51.100.31:3868"]}
  - {name: epdg-main.service, listen: ["udp 198.51.100.30:500", "udp 198.51.100.30:4500", "udp 198.51.100.30:2123", "udp 198.51.100.30:2152", "tcp 198.51.100.30:8080"], xdp: [ens19], tcx: [vc-xfrm0]}
slice: epdgha.slice
status_url: http://198.51.100.30:8080/api/v1/status
cleanup: {xfrm_interface: vc-xfrm0, flush_xfrm: true, route_protocol: 100}
restart_counter: /var/lib/epdg/state/restart-counter
sync: {paths: [/etc/default/easycore-epdg], trees: [/opt/epdg/config]}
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
 ip ospf cost 10
 ip ospf area 0
exit
!
interface svc0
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
// the state the package reads back (units, sockets, programs, addresses).
type host struct {
	t     *testing.T
	root  string
	cfg   Config
	paths Paths

	mu     sync.Mutex
	events []string
	// mutating commands, in order (see readOnly)
	changes []string

	state    map[string]string // unit -> systemctl is-active answer
	addr     map[string][]netip.Prefix
	routes   []string // "to via V dev D src S" lines of ip route show
	guard    string
	xdp, tcx map[string]bool
	// slow: networkd does not add the drop-in's addresses
	slow bool
	// startFails: the units start but never bind
	noBind bool
	// stuck: killing the slice does not empty it
	stuck bool
	// populated: processes live in the slice; noStop: a systemctl stop
	// while they do is a failure (a kill, a standby)
	populated, noStop bool
	// xfrm leftovers
	xfrmLink bool
	xfrmSA   bool
	protoRts bool
	// stubReads: own floating stubs reported by vtysh for so many reads
	stubReads int
	// after is called after each mutating command (revocation tests)
	after func(n int)
	// out overrides a command's answer
	out map[string]string
}

func newHost(t *testing.T) (*host, *Net) {
	t.Helper()
	return newHostCfg(t, testConfig(t))
}

func newHostCfg(t *testing.T, cfg Config) (*host, *Net) {
	t.Helper()
	root := t.TempDir()
	h := &host{t: t, root: root, cfg: cfg, state: map[string]string{}, addr: map[string][]netip.Prefix{}, xdp: map[string]bool{}, tcx: map[string]bool{}, out: map[string]string{}}
	h.paths = Paths{Marker: filepath.Join(root, "run/epdg/ha/active"), DropinDir: filepath.Join(root, "run/systemd/network"),
		Applied: filepath.Join(root, "run/epdg/ha/applied.json"), GuardFile: filepath.Join(root, "run/epdg/ha/guard.nft"),
		FRRConf: filepath.Join(root, "etc/frr/frr.conf"), CgroupRoot: filepath.Join(root, "cgroup"), ProcNet: filepath.Join(root, "proc/net")}
	for _, d := range []string{"run/epdg/ha", "etc/frr", "cgroup/epdgha.slice", "proc/net"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(h.paths.FRRConf, []byte(frrConfText), 0o640); err != nil {
		t.Fatal(err)
	}
	h.addr["ens19"] = []netip.Prefix{netip.MustParsePrefix("198.51.100.231/24")}
	h.addr["svc0"] = nil
	h.writeEvents()
	h.writeProc()
	n := New(testNode(), cfg, WithRunner(h), WithPaths(h.paths), WithAddrs(h.linkAddrs), WithAllAddrs(h.allAddrs),
		WithSleep(h.sleep), WithHTTPGet(h.httpGet), WithSettle(2*time.Second, 400*time.Millisecond), WithClock(h.clock),
		WithLogger(slogDiscard()))
	return h, n
}

var fakeNow = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
var fakeMu sync.Mutex
var fakeOffset time.Duration

// clock advances only through sleep, so loops end deterministically.
func (h *host) clock() time.Time {
	fakeMu.Lock()
	defer fakeMu.Unlock()
	return fakeNow.Add(fakeOffset)
}

func (h *host) sleep(ctx context.Context, d time.Duration) {
	fakeMu.Lock()
	fakeOffset += d
	fakeMu.Unlock()
	h.mu.Lock()
	defer h.mu.Unlock()
	// A killed slice empties on the first wait, unless it is stuck.
	if h.populated && !h.stuck && h.killed() {
		h.populated = false
		h.writeEvents()
		// Every process is dead: the units show failed, nothing is bound.
		for _, u := range h.cfg.UnitNames() {
			h.state[u] = "failed"
		}
		h.xdp["ens19"], h.tcx["vc-xfrm0"] = false, false
		h.writeProc()
	}
}

func (h *host) killed() bool {
	b, err := os.ReadFile(filepath.Join(h.paths.CgroupRoot, "epdgha.slice", "cgroup.kill"))
	return err == nil && strings.TrimSpace(string(b)) == "1"
}

func (h *host) httpGet(context.Context, string) ([]byte, int, error) {
	if h.out["http"] != "" {
		return []byte(h.out["http"]), 200, nil
	}
	fakeMu.Lock()
	up := int(fakeOffset / time.Second)
	fakeMu.Unlock()
	return []byte(fmt.Sprintf(`{"status":"ok","uptime_seconds":%d}`, up+100)), 200, nil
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

func (h *host) writeEvents() {
	v := "populated 0\nfrozen 0\n"
	if h.populated {
		v = "populated 1\nfrozen 0\n"
	}
	if err := os.WriteFile(filepath.Join(h.paths.CgroupRoot, "epdgha.slice", "cgroup.events"), []byte(v), 0o644); err != nil {
		h.t.Fatal(err)
	}
}

// writeProc renders /proc/net/{tcp,udp} for the current state.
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
	tcp += row(hexAddr("0.0.0.0", 22), "0A") // sshd, on the wildcard: never counted
	if h.state["epdg-aaa.service"] == "active" && !h.noBind {
		tcp += row(hexAddr("198.51.100.31", 3868), "0A")
	}
	if h.state["epdg-main.service"] == "active" && !h.noBind {
		for _, p := range []int{500, 4500, 2123, 2152} {
			udp += row(hexAddr("198.51.100.30", p), "07")
		}
		tcp += row(hexAddr("198.51.100.30", 8080), "0A")
	}
	for name, content := range map[string]string{"tcp": tcp, "udp": udp} {
		if err := os.WriteFile(filepath.Join(h.paths.ProcNet, name), []byte(content), 0o644); err != nil {
			h.t.Fatal(err)
		}
	}
}

func (h *host) bpf() string {
	var xs, ts []string
	for _, i := range sortedKeys(h.xdp) {
		if h.xdp[i] {
			xs = append(xs, fmt.Sprintf(`{"devname":%q,"ifindex":3}`, i))
		}
	}
	for _, i := range sortedKeys(h.tcx) {
		if h.tcx[i] {
			ts = append(ts, fmt.Sprintf(`{"devname":%q,"ifindex":9,"kind":"tcx/ingress"}`, i))
		}
	}
	return fmt.Sprintf(`[{"xdp":[%s],"tc":[%s],"flow_dissector":[],"netfilter":[]}]`, strings.Join(xs, ","), strings.Join(ts, ","))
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
	case name == "bpftool":
		return true
	case name == "ip" && len(args) > 0 && (args[0] == "link" && args[1] == "show"):
		return true
	case name == "ip" && slices.Contains(args, "show"):
		return true
	case name == "ip" && len(args) == 2 && args[0] == "xfrm":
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
	case name == "docker":
		t.Errorf("docker run directly: %s", cmd)
	case name == "nft" && args[0] != "-f" && args[0] != "list":
		t.Errorf("nft: %s", cmd)
	case name == "ip" && slices.Contains(args, "flush") && !slices.Contains(args, "proto") && !slices.Contains(args, "xfrm"):
		t.Errorf("a flush of all routes: %s", cmd)
	case name == "systemctl" && args[0] == "stop" && h.populated && h.noStop:
		t.Errorf("systemctl stop while a process lives in the slice: %s", cmd)
	}
	if v, ok := h.out[cmd]; ok {
		return v, nil
	}
	switch {
	case name == "systemctl" && args[0] == "start":
		if _, err := os.Stat(h.paths.Marker); err != nil {
			t.Errorf("the target started without the active marker")
		}
		for _, u := range h.cfg.UnitNames() {
			h.state[u] = "active"
		}
		h.populated = true
		h.writeEvents()
		h.xdp["ens19"], h.tcx["vc-xfrm0"] = true, true
		h.xfrmLink, h.xfrmSA, h.protoRts = true, true, true
		h.writeProc()
	case name == "systemctl" && args[0] == "stop":
		for _, u := range args[1:] {
			if u == hanode.ActiveTarget {
				continue
			}
			h.state[u] = "inactive"
			if u == "epdg-main.service" {
				h.xdp["ens19"], h.tcx["vc-xfrm0"] = false, false
				h.populated = h.state["epdg-aaa.service"] == "active"
				h.writeEvents()
			}
			if u == "epdg-aaa.service" {
				h.populated = h.state["epdg-main.service"] == "active"
				h.writeEvents()
			}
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
		p := filepath.Join(h.paths.DropinDir, "10-svc0.network.d", "ha.conf")
		if b, err := os.ReadFile(p); err == nil && !h.slow {
			for _, l := range strings.Split(string(b), "\n") {
				if a, ok := strings.CutPrefix(l, "Address="); ok {
					h.addAddr("svc0", a)
				}
			}
		}
	case name == "ip" && len(args) == 6 && args[1] == "addr" && args[2] == "add":
		h.addAddr(args[5], args[3])
	case name == "ip" && len(args) == 6 && args[1] == "addr" && args[2] == "del":
		iface := args[5]
		p := netip.MustParsePrefix(args[3])
		h.addr[iface] = slices.DeleteFunc(h.addr[iface], func(q netip.Prefix) bool { return q == p })
	case name == "ip" && args[0] == "route" && args[1] == "replace":
		h.routes = []string{strings.Join(args[2:], " ")}
	case name == "ip" && args[0] == "route" && args[1] == "del":
		h.routes = nil
	case name == "ip" && args[0] == "-4" && args[1] == "route" && args[2] == "show" && len(args) == 4:
		return strings.Join(h.routes, "\n") + "\n", nil
	case name == "ip" && args[0] == "-4" && args[1] == "route" && args[2] == "show" && args[3] == "proto":
		if h.protoRts {
			return "198.51.100.77 dev vc-xfrm0 proto 100\n", nil
		}
		return "", nil
	case name == "ip" && args[0] == "route" && args[1] == "flush":
		h.protoRts = false
	case name == "ip" && args[0] == "link" && args[1] == "show":
		if h.xfrmLink {
			return "9: vc-xfrm0: <UP>\n", nil
		}
		return "Device does not exist.", errors.New("exit status 1")
	case name == "ip" && args[0] == "link" && args[1] == "del":
		h.xfrmLink = false
	case name == "ip" && args[0] == "xfrm" && len(args) == 2:
		if h.xfrmSA {
			return "src 192.0.2.1 dst 192.0.2.2\n", nil
		}
		return "", nil
	case name == "ip" && args[0] == "xfrm" && args[2] == "flush":
		if args[1] == "policy" {
			h.xfrmSA = false
		}
	case name == "bpftool":
		return h.bpf(), nil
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
	if h.populated && name == "systemctl" && args[0] == "stop" {
		return "", nil
	}
	return "", nil
}

func (h *host) addAddr(iface, a string) {
	p := netip.MustParsePrefix(a)
	if !slices.Contains(h.addr[iface], p) {
		h.addr[iface] = append(h.addr[iface], p)
	}
}

// has: the commands (all, in order) include one that starts with prefix.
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

func (h *host) lastIndex(prefix string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i := len(h.events) - 1; i >= 0; i-- {
		if strings.HasPrefix(h.events[i], prefix) {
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
	h.events, h.changes = nil, nil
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

// ------------------------------------------------------------------ tests

func TestActivateOrderAndFiles(t *testing.T) {
	h, n := newHost(t)
	if err := n.Activate(t.Context(), 59998); err != nil {
		t.Fatalf("%v\n%s", err, strings.Join(h.events, "\n"))
	}
	// The old-instance check (bpftool) first, before anything changes; then
	// cost (vtysh, then frr.conf), addresses, route, marker, target.
	cost := "vtysh -c configure terminal -c interface svc0 -c ip ospf cost 59998"
	mustBefore(t, h, "bpftool net -j", cost)
	mustBefore(t, h, cost, "networkctl reload")
	mustBefore(t, h, "networkctl reload", "ip route replace 203.0.113.0/24 via 192.0.2.1 dev ens19 src 198.51.100.30")
	mustBefore(t, h, "ip route replace", "systemctl start "+hanode.ActiveTarget)
	mustBefore(t, h, "systemctl start "+hanode.ActiveTarget, "systemctl is-active epdg-main.service")
	// Every unit is started by name, in order, the next only once the one
	// before is up (a unit not enabled for the target still runs).
	mustBefore(t, h, "systemctl start "+hanode.ActiveTarget, "systemctl start epdg-aaa.service")
	mustBefore(t, h, "systemctl start epdg-aaa.service", "systemctl is-active epdg-aaa.service")
	mustBefore(t, h, "systemctl is-active epdg-aaa.service", "systemctl start epdg-main.service")
	mustBefore(t, h, "systemctl start epdg-main.service", "systemctl is-active epdg-main.service")
	if !exists(h.paths.Marker) {
		t.Error("no marker")
	}
	if a, ok := hanode.ReadApplied(h.paths.Applied); !ok || !a.Active || a.Cost != 59998 {
		t.Errorf("applied %+v %v", a, ok)
	}
	want := "# Managed by the ePDG HA controller: the floating addresses of the active node. Lives under /run: gone after a reboot.\n[Network]\nAddress=198.51.100.30/32\nAddress=198.51.100.31/32\n"
	if b, _ := os.ReadFile(filepath.Join(h.paths.DropinDir, "10-svc0.network.d", "ha.conf")); string(b) != want {
		t.Errorf("drop-in:\n%s", b)
	}
	conf := h.frr()
	if !strings.Contains(conf, "interface svc0\n ip ospf area 0\n ip ospf passive\n ip ospf cost 59998\nexit\n") ||
		!strings.Contains(conf, "interface ens19\n ip ospf cost 10\n") {
		t.Errorf("frr.conf:\n%s", conf)
	}
	if st, _ := os.Stat(h.paths.FRRConf); st.Mode().Perm() != 0o640 {
		t.Errorf("frr.conf mode %v", st.Mode())
	}
	if ip := h.addr["svc0"]; len(ip) != 2 {
		t.Errorf("addresses %v", ip)
	}
}

func TestActivateIsIdempotentAndRestoresWhatDrifted(t *testing.T) {
	h, n := newHost(t)
	ctx := t.Context()
	if err := n.Activate(ctx, 59998); err != nil {
		t.Fatal(err)
	}
	// Drift: the route vanished, an address was removed, the cost is wrong.
	h.routes = nil
	h.addr["svc0"] = h.addr["svc0"][:1]
	h.reset()
	if err := n.Activate(ctx, 59997); err != nil {
		t.Fatalf("%v\n%s", err, strings.Join(h.events, "\n"))
	}
	if h.count("ip route replace") != 1 || len(h.addr["svc0"]) != 2 || !strings.Contains(h.frr(), "ip ospf cost 59997") {
		t.Errorf("not restored: %v %v\n%s", h.routes, h.addr["svc0"], h.frr())
	}
	// The slice is populated by our own instance and XDP is live: not an error
	// on a node that already is active.
	if h.count("systemctl stop") != 0 {
		t.Error("a reconcile stopped something")
	}
	if strings.Count(h.frr(), "ip ospf cost") != 2 {
		t.Errorf("frr.conf cost lines:\n%s", h.frr())
	}
}

func TestActivateRefusesALiveXDPProgram(t *testing.T) {
	h, n := newHost(t)
	h.xdp["ens19"] = true // an old instance still serves
	err := n.Activate(t.Context(), 59998)
	if err == nil || !strings.Contains(err.Error(), "XDP program is attached to ens19") {
		t.Fatalf("%v", err)
	}
	if h.index("systemctl start") >= 0 {
		t.Error("the target started over a live XDP program")
	}
}

func TestActivateRefusesAPopulatedSlice(t *testing.T) {
	h, n := newHost(t)
	h.populated = true
	h.writeEvents()
	if err := n.Activate(t.Context(), 59998); err == nil || h.index("systemctl start") >= 0 {
		t.Fatalf("%v", err)
	}
}

func TestActivateAddsAddressesByNetlinkWhenNetworkdIsSlow(t *testing.T) {
	h, n := newHost(t)
	h.slow = true
	if err := n.Activate(t.Context(), 59998); err != nil {
		t.Fatalf("%v\n%s", err, strings.Join(h.events, "\n"))
	}
	if h.count("ip -4 addr add 198.51.100.30/32 dev svc0") != 1 || len(h.addr["svc0"]) != 2 {
		t.Errorf("%v", h.events)
	}
}

func TestActivateFailsWhenAListenerNeverBinds(t *testing.T) {
	h, n := newHost(t)
	h.noBind = true
	err := n.Activate(t.Context(), 59998)
	if err == nil || !strings.Contains(err.Error(), "epdg-aaa.service not ready") || !strings.Contains(err.Error(), "listener tcp 198.51.100.31:3868") {
		t.Fatalf("%v", err)
	}
}

func TestActivateRejectsBadCost(t *testing.T) {
	_, n := newHost(t)
	for _, c := range []int{0, -1, 60001} {
		if err := n.Activate(t.Context(), c); err == nil {
			t.Errorf("cost %d accepted", c)
		}
	}
}

func TestReleaseOrder(t *testing.T) {
	h, n := newHost(t)
	ctx := t.Context()
	if err := n.Activate(ctx, 59998); err != nil {
		t.Fatal(err)
	}
	h.reset()
	if err := n.Release(ctx); err != nil {
		t.Fatalf("%v\n%s", err, strings.Join(h.events, "\n"))
	}
	for _, p := range [][2]string{
		{"systemctl stop epdg-main.service", "systemctl stop epdg-aaa.service"},
		{"systemctl stop epdg-aaa.service", "systemctl stop " + hanode.ActiveTarget},
		{"systemctl stop " + hanode.ActiveTarget, "nft -f"},
		{"nft -f", "ip route del"},
		{"ip route del", "ip -4 addr del"},
		{"ip -4 addr del", "ip link del vc-xfrm0"},
	} {
		mustBefore(t, h, p[0], p[1])
	}
	if exists(h.paths.Marker) || exists(filepath.Join(h.paths.DropinDir, "10-svc0.network.d", "ha.conf")) {
		t.Error("marker or drop-in left")
	}
	if len(h.addr["svc0"]) != 0 || h.routes != nil || h.guard == "" || h.xfrmLink || h.xfrmSA || h.protoRts {
		t.Errorf("not given back: addr=%v routes=%v xfrm=%v/%v proto=%v", h.addr["svc0"], h.routes, h.xfrmLink, h.xfrmSA, h.protoRts)
	}
	if !strings.Contains(h.frr(), "ip ospf cost 65535") {
		t.Errorf("standby cost missing:\n%s", h.frr())
	}
	if a, _ := hanode.ReadApplied(h.paths.Applied); a.Active || a.Cost != ha.CostStandby {
		t.Errorf("applied %+v", a)
	}
}

func TestKillNeverStopsWhileTheSliceIsPopulated(t *testing.T) {
	h, n := newHost(t)
	ctx := t.Context()
	if err := n.Activate(ctx, 59998); err != nil {
		t.Fatal(err)
	}
	h.stubReads = 2
	h.noStop = true
	h.reset()
	if err := n.Kill(ctx); err != nil { // host.Run fails the test on a stop while populated
		t.Fatalf("%v\n%s", err, strings.Join(h.events, "\n"))
	}
	if !h.killed() {
		t.Error("cgroup.kill was not written")
	}
	mustBefore(t, h, "nft -f", "ip route del")
	mustBefore(t, h, "ip route del", "ip -4 addr del")
	mustBefore(t, h, "ip -4 addr del", "vtysh -c show ip ospf database router self-originate json")
	mustBefore(t, h, "vtysh -c show ip ospf database router self-originate json", "systemctl stop epdg-main.service")
	if exists(h.paths.Marker) || len(h.addr["svc0"]) != 0 || h.routes != nil || h.xfrmLink {
		t.Errorf("kill left something: %v %v", h.addr["svc0"], h.routes)
	}
	// The state-reset stops come last, reverse order.
	mustBefore(t, h, "systemctl stop epdg-main.service", "systemctl stop epdg-aaa.service")
	if h.count("vtysh -c show ip ospf database router self-originate json") != 3 {
		t.Errorf("did not wait for the own LSA: %d reads", h.count("vtysh -c show ip ospf database router self-originate json"))
	}
}

func TestKillWithAStuckProcessStopsNothingButFreesTheAddresses(t *testing.T) {
	h, n := newHost(t)
	if err := n.Activate(t.Context(), 59998); err != nil {
		t.Fatal(err)
	}
	h.stuck, h.noStop = true, true
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	// The fake clock moves only on sleep; make ctx expire through it.
	n.sleep = func(c context.Context, d time.Duration) { h.sleep(c, d); time.Sleep(20 * time.Millisecond) }
	h.reset()
	err := n.Kill(ctx)
	if err == nil {
		t.Fatal("a kill that did not empty the slice succeeded")
	}
	if h.count("systemctl stop") != 0 {
		t.Errorf("stopped a unit with a live process: %v", h.events)
	}
}

// TestKillFreesTheAddressesBeforeAStuckProcessDies: a process that does not
// die must not keep the floating addresses (and their OSPF stubs) on this
// node: the peer could not take over. The addresses and routes come off
// after a short wait; the units are still never stopped.
func TestKillFreesTheAddressesBeforeAStuckProcessDies(t *testing.T) {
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
	if exists(n.DropinPath()) {
		t.Error("the floating-address drop-in is still there")
	}
	if h.index("ip route del") < 0 && h.index("ip -4 route del") < 0 {
		t.Errorf("no route removed:\n%s", strings.Join(h.events, "\n"))
	}
	if h.count("systemctl stop") != 0 {
		t.Errorf("stopped a unit with a live process: %v", h.events)
	}
}

func TestStandbyKillsFirstWhenTheSliceIsPopulated(t *testing.T) {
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
	if !h.killed() {
		t.Error("no kill")
	}
	if h.guard == "" || exists(h.paths.Marker) || len(h.addr["svc0"]) != 0 || h.routes != nil {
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

func TestHostHasNoLiveProgramAfterStandbyEnforcesGuard(t *testing.T) {
	// A fresh node: Standby sets the guard and the standby cost without
	// touching units it need not.
	h, n := newHost(t)
	if err := n.Standby(t.Context(), ha.RoleStandby); err != nil {
		t.Fatal(err)
	}
	for _, c := range h.changes {
		if !strings.HasPrefix(c, "nft -f") && !strings.HasPrefix(c, "vtysh -c configure terminal") {
			t.Errorf("a clean standby changed %q", c)
		}
	}
	if !strings.Contains(h.frr(), "ip ospf cost 65535") {
		t.Error("no standby cost")
	}
}

// mutating commands in a run, to revoke the token after each of them in turn.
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
		// Count the mutating commands of a full run.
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
	if len(h.changes) != 0 || exists(h.paths.Marker) || exists(h.paths.Applied) || exists(h.paths.GuardFile) || h.frr() != frrConfText {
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
	for _, w := range []string{"add table inet epdg_ha_guard", "delete table inet epdg_ha_guard", "198.51.100.30, 198.51.100.31", `oifname != "lo" ip saddr @floating counter drop`, "priority 300"} {
		if !strings.Contains(h.guard, w) {
			t.Errorf("guard lacks %q:\n%s", w, h.guard)
		}
	}
	h.guard = strings.Replace(h.guard, "198.51.100.31", "198.51.100.99", 1)
	if s := n.guardState(ctx); s != "partial" {
		t.Errorf("state %s", s)
	}
	if err := n.Guard(ctx, false); err != nil {
		t.Fatal(err)
	}
	if h.guard != "" || strings.Contains(GuardScript(false, nil), "chain") {
		t.Error("the guard is not off")
	}
	// No other table is ever named.
	for _, e := range h.events {
		if strings.Contains(e, "nft") && !strings.HasPrefix(e, "nft -f") && !strings.HasPrefix(e, "nft list table inet epdg_ha_guard") {
			t.Errorf("nft: %s", e)
		}
	}
}

func TestRouting(t *testing.T) {
	h, n := newHost(t)
	h.addr["svc0"] = []netip.Prefix{netip.MustParsePrefix("198.51.100.30/32")}
	h.out["vtysh -c show ip ospf database router json"] = `{"routerLinkStates":{"areas":{"0.0.0.0":[{"advertisingRouter":"198.51.100.231","routerLinks":{}}]}}}`
	h.out["vtysh -c show ip ospf database network json"] = `{"networkLinkStates":{"areas":{"0.0.0.0":[]}}}`
	r, err := n.Routing(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Floating) != 2 || len(r.Local) != 1 || r.Local[0] != netip.MustParseAddr("198.51.100.30") {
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
	win := 60 * time.Second
	get := func() ha.Health {
		t.Helper()
		got, err := n.Health(ctx, ha.RoleActive, win)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	advance := func(d time.Duration) { fakeMu.Lock(); fakeOffset += d; fakeMu.Unlock() }
	if got := get(); !got.OK || len(got.Failing) != 0 || got.Guard != "off" || len(got.Invariants) != 0 {
		t.Fatalf("%+v", got)
	}
	// The S2b socket goes away; the ePDG keeps running without it.
	h.mu.Lock()
	h.state["epdg-main.service"] = "active"
	h.mu.Unlock()
	tcp, _ := os.ReadFile(filepath.Join(h.paths.ProcNet, "udp"))
	lines := strings.Split(string(tcp), "\n")
	var keep []string
	for _, l := range lines {
		if !strings.Contains(l, ":084B") { // 2123
			keep = append(keep, l)
		}
	}
	os.WriteFile(filepath.Join(h.paths.ProcNet, "udp"), []byte(strings.Join(keep, "\n")), 0o644)
	advance(3 * time.Second)
	got := get()
	if got.OK || len(got.Failing) != 0 || !strings.Contains(got.Detail, "listener udp 198.51.100.30:2123") {
		t.Fatalf("%+v", got)
	}
	advance(win + time.Second)
	got = get()
	if !slices.Equal(got.Failing, []string{"listener udp 198.51.100.30:2123"}) {
		t.Fatalf("%+v", got)
	}
	// XDP detached, unit down.
	h.xdp["ens19"] = false
	h.state["epdg-aaa.service"] = "failed"
	got = get()
	if got.OK {
		t.Fatalf("%+v", got)
	}
	advance(win + time.Second)
	got = get()
	for _, w := range []string{"epdg-aaa.service", "xdp ens19", "listener udp 198.51.100.30:2123"} {
		if !slices.Contains(got.Failing, w) {
			t.Errorf("failing lacks %q: %v", w, got.Failing)
		}
	}
	// Recovery clears the clock.
	h.xdp["ens19"] = true
	h.state["epdg-aaa.service"] = "active"
	h.writeProc()
	got = get()
	if !got.OK || len(got.Failing) != 0 {
		t.Fatalf("%+v", got)
	}
}

func TestHealthStatusUptimeMustGrow(t *testing.T) {
	h, n := newHost(t)
	ctx := t.Context()
	if err := n.Activate(ctx, 59998); err != nil {
		t.Fatal(err)
	}
	advance := func(d time.Duration) { fakeMu.Lock(); fakeOffset += d; fakeMu.Unlock() }
	get := func() ha.Health { got, _ := n.Health(ctx, ha.RoleActive, 0); return got }
	h.out["http"] = `{"uptime_seconds": 500}`
	advance(10 * time.Second)
	if got := get(); !got.OK { // the first reading only needs 200
		t.Fatalf("first: %+v", got)
	}
	advance(1 * time.Second)
	if got := get(); !got.OK { // too soon to judge
		t.Fatalf("soon: %+v", got)
	}
	advance(5 * time.Second)
	if got := get(); got.OK || !strings.Contains(got.Detail, "status") { // frozen
		t.Fatalf("frozen: %+v", got)
	}
	h.out["http"] = `{"uptime_seconds": 505}`
	advance(5 * time.Second)
	if got := get(); !got.OK {
		t.Fatalf("grown: %+v", got)
	}
	h.out["http"] = `{"uptime_seconds": 3}` // restarted
	advance(5 * time.Second)
	if got := get(); !got.OK {
		t.Fatalf("restarted: %+v", got)
	}
	h.out["http"] = `{"status":"ok"}`
	advance(5 * time.Second)
	if got := get(); got.OK {
		t.Fatalf("no uptime: %+v", got)
	}
}

func TestHealthStandby(t *testing.T) {
	h, n := newHost(t)
	ctx := t.Context()
	if err := n.Standby(ctx, ha.RoleStandby); err != nil {
		t.Fatal(err)
	}
	got, err := n.Health(ctx, ha.RoleStandby, time.Minute)
	if err != nil || !got.OK || got.Guard != "on" || len(got.Invariants) != 0 {
		t.Fatalf("%+v %v", got, err)
	}
	// Anything held breaks it: a socket on a floating address, a process in
	// the slice, an XDP program, the guard off.
	h.state["epdg-main.service"] = "active"
	h.writeProc()
	h.populated = true
	h.writeEvents()
	h.xdp["ens19"] = true
	h.guard = ""
	got, _ = n.Health(ctx, ha.RoleStandby, time.Minute)
	if got.OK {
		t.Fatalf("%+v", got)
	}
	for _, w := range []string{"bound to udp 198.51.100.30:500", "processes in epdgha.slice", "XDP program on ens19", "egress guard is off"} {
		if !strings.Contains(got.Detail, w) {
			t.Errorf("detail lacks %q: %s", w, got.Detail)
		}
	}
	if len(got.Invariants) != 1 || !strings.Contains(got.Invariants[0], "guard") {
		t.Errorf("invariants %v", got.Invariants)
	}
	// A unit that is not installed.
	h2, n2 := newHost(t)
	h2.state["epdg-aaa.service"] = "missing"
	h2.guard = GuardScript(true, []string{"198.51.100.30", "198.51.100.31"})
	got, _ = n2.Health(ctx, ha.RoleStandby, time.Minute)
	if got.OK || !strings.Contains(got.Detail, "not installed: epdg-aaa.service") {
		t.Errorf("%+v", got)
	}
	// Roles in transition only need installed units.
	got, _ = n2.Health(ctx, ha.RolePromoting, time.Minute)
	if got.OK {
		t.Errorf("%+v", got)
	}
}

func TestGracefulRestartInvariant(t *testing.T) {
	_, n := newHost(t)
	h2, _ := newHost(t)
	h2.out["vtysh -c show running-config"] = "router ospf\n graceful-restart\nexit\n"
	n.run = h2
	got, _ := n.Health(t.Context(), ha.RolePromoting, time.Minute)
	found := false
	for _, i := range got.Invariants {
		found = found || strings.Contains(i, "graceful-restart")
	}
	if !found {
		t.Errorf("%+v", got)
	}
}

func slogDiscard() *slogLogger { return newDiscardLogger() }

type fakeImages struct {
	miss []string
	err  error
}

func (f fakeImages) Missing(context.Context) ([]string, error) { return f.miss, f.err }

func TestHealthStandbyReportsMissingImages(t *testing.T) {
	_, n := newHost(t)
	ctx := t.Context()
	if err := n.Standby(ctx, ha.RoleStandby); err != nil {
		t.Fatal(err)
	}
	WithImages(fakeImages{miss: []string{"vowifi-epdg:easycore-e9f5419"}})(n)
	got, err := n.Health(ctx, ha.RoleStandby, time.Minute)
	if err != nil || len(got.MissingImages) != 1 || got.MissingImages[0] != "vowifi-epdg:easycore-e9f5419" {
		t.Fatalf("%+v %v", got, err)
	}
	// An unreadable list is unknown, not missing; the active node never checks.
	WithImages(fakeImages{err: errors.New("docker down")})(n)
	if got, _ = n.Health(ctx, ha.RoleStandby, time.Minute); len(got.MissingImages) != 0 {
		t.Fatalf("%+v", got)
	}
	WithImages(fakeImages{miss: []string{"x:1"}})(n)
	if got, _ = n.Health(ctx, ha.RolePromoting, time.Minute); len(got.MissingImages) != 0 {
		t.Fatalf("%+v", got)
	}
}
