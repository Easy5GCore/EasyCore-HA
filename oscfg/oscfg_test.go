package oscfg

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "rewrite golden files")

func golden(t *testing.T, name, got string) {
	t.Helper()
	p := filepath.Join("testdata", name+".golden")
	if *update {
		if err := os.WriteFile(p, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != got {
		t.Errorf("%s differs from golden:\n--- got\n%s\n--- want\n%s", name, got, want)
	}
}

func goldenFiles(t *testing.T, name string, fs []File) {
	t.Helper()
	var b strings.Builder
	for _, f := range fs {
		fmt.Fprintf(&b, "=== %s %04o\n", f.Path, f.Mode)
		b.WriteString(f.Content)
	}
	golden(t, name, b.String())
}

func fullSettings() Settings {
	return Settings{
		Host:       &Host{Hostname: "ims-a", Domain: "example.test", Hosts: []HostEntry{{Address: "192.0.2.11", Names: []string{"ims-b.example.test", "ims-b"}}}},
		Resolvers:  &Resolvers{Servers: []string{"192.0.2.53", "2001:db8::53"}, Search: []string{"example.test"}},
		Time:       &Time{Zone: "Europe/Berlin", Servers: []TimeServer{{Host: "ntp1.example.test", NTS: true, Prefer: true}, {Host: "pool.example.test", Pool: true}, {Host: "192.0.2.123"}}, Allow: []string{"198.51.100.0/24"}, LocalStratum: 10},
		Management: &Management{Interface: "ens18", Addresses: []string{"192.0.2.10/24"}, Gateway: "192.0.2.1", MTU: 1500},
		Updates:    &Updates{SecurityAuto: true},
	}
}

func TestGoldenAll(t *testing.T) {
	fs, err := fullSettings().Render()
	if err != nil {
		t.Fatal(err)
	}
	goldenFiles(t, "all", fs)
}

func TestGoldenVariants(t *testing.T) {
	f := func(m Management) []File { return []File{m.Render()} }
	goldenFiles(t, "mgmt_mac_onlink", f(Management{MAC: "bc:00:00:00:00:01", Addresses: []string{"203.0.113.5/32"}, Gateway: "203.0.113.1", GatewayOnLink: true}))
	goldenFiles(t, "mgmt_dhcp", f(Management{Interface: "eth0", DHCP: true}))
	goldenFiles(t, "mgmt_dual_stack", f(Management{Interface: "ens18", Addresses: []string{"192.0.2.10/24", "2001:db8::10/64"}, Gateway: "2001:db8::1"}))
	goldenFiles(t, "host_short", (Host{Hostname: "core1"}).Render())
	goldenFiles(t, "time_min", (Time{UbuntuPools: true}).Render())
	goldenFiles(t, "updates_off", (Updates{}).Render())
	goldenFiles(t, "resolvers_nofallback", []File{(Resolvers{Servers: []string{"192.0.2.53"}}).Render()})
}

func TestRoundTrips(t *testing.T) {
	s := fullSettings()
	r := ParseResolvers(s.Resolvers.Render().Content)
	if join(r.Servers) != join(s.Resolvers.Servers) || join(r.Search) != "example.test" || len(r.Fallback) != 0 {
		t.Fatalf("%+v", r)
	}
	tf := s.Time.Render()
	tt := ParseTime(tf[0].Content, tf[1].Content, false)
	if len(tt.Servers) != 3 || !tt.Servers[0].NTS || !tt.Servers[0].Prefer || !tt.Servers[1].Pool || tt.LocalStratum != 10 || tt.Allow[0] != "198.51.100.0/24" {
		t.Fatalf("%+v", tt)
	}
	m := ParseManagement(s.Management.Render().Content)
	if m.Interface != "ens18" || m.Addresses[0] != "192.0.2.10/24" || m.Gateway != "192.0.2.1" || m.MTU != 1500 {
		t.Fatalf("%+v", m)
	}
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestRenderIsDeterministic(t *testing.T) {
	a, _ := fullSettings().Render()
	b, _ := fullSettings().Render()
	for i := range a {
		if a[i] != b[i] {
			t.Fatal("differs")
		}
	}
	if (Settings{}).Validate() != nil {
		t.Fatal("empty settings")
	}
	if fs, _ := (Settings{}).Render(); len(fs) != 0 {
		t.Fatal("empty settings render files")
	}
}

func TestValidation(t *testing.T) {
	bad := map[string]Settings{
		"host underscore":   {Host: &Host{Hostname: "a_b"}},
		"host dot":          {Host: &Host{Hostname: "a.b"}},
		"host long":         {Host: &Host{Hostname: strings.Repeat("a", 64)}},
		"host leading dash": {Host: &Host{Hostname: "-a"}},
		"host newline":      {Host: &Host{Hostname: "a\nb"}},
		"own entry":         {Host: &Host{Hostname: "a", Hosts: []HostEntry{{Address: "127.0.1.1", Names: []string{"x"}}}}},
		"hosts bad ip":      {Host: &Host{Hostname: "a", Hosts: []HostEntry{{Address: "x", Names: []string{"y"}}}}},
		"hosts injection":   {Host: &Host{Hostname: "a", Hosts: []HostEntry{{Address: "192.0.2.1", Names: []string{"y\n10.0.0.1 z"}}}}},
		"hosts dup":         {Host: &Host{Hostname: "a", Hosts: []HostEntry{{Address: "192.0.2.1", Names: []string{"y", "Y"}}}}},
		"no resolvers":      {Resolvers: &Resolvers{}},
		"resolver name":     {Resolvers: &Resolvers{Servers: []string{"dns.example.test"}}},
		"resolver zero":     {Resolvers: &Resolvers{Servers: []string{"0.0.0.0"}}},
		"resolver dup":      {Resolvers: &Resolvers{Servers: []string{"192.0.2.1", "192.0.2.1"}}},
		"search inject":     {Resolvers: &Resolvers{Servers: []string{"192.0.2.1"}, Search: []string{"a b"}}},
		"zone traversal":    {Time: &Time{Zone: "../etc/passwd", UbuntuPools: true}},
		"zone space":        {Time: &Time{Zone: "Europe/Ber lin", UbuntuPools: true}},
		"no sources":        {Time: &Time{}},
		"ntp inject":        {Time: &Time{Servers: []TimeServer{{Host: "a\nallow all"}}}},
		"ntp dup":           {Time: &Time{Servers: []TimeServer{{Host: "a.test"}, {Host: "A.test"}}}},
		"ntp ip pool":       {Time: &Time{Servers: []TimeServer{{Host: "192.0.2.1", Pool: true}}}},
		"allow bad":         {Time: &Time{UbuntuPools: true, Allow: []string{"all"}}},
		"stratum":           {Time: &Time{UbuntuPools: true, LocalStratum: 16}},
		"mgmt no nic":       {Management: &Management{Addresses: []string{"192.0.2.1/24"}}},
		"mgmt both nic":     {Management: &Management{Interface: "a", MAC: "bc:00:00:00:00:01", DHCP: true}},
		"mgmt bad mac":      {Management: &Management{MAC: "BC:00", DHCP: true}},
		"mgmt iface inject": {Management: &Management{Interface: "a\nb", DHCP: true}},
		"mgmt dhcp+addr":    {Management: &Management{Interface: "a", DHCP: true, Addresses: []string{"192.0.2.1/24"}}},
		"mgmt no addr":      {Management: &Management{Interface: "a"}},
		"mgmt no prefix":    {Management: &Management{Interface: "a", Addresses: []string{"192.0.2.1"}}},
		"mgmt loopback":     {Management: &Management{Interface: "a", Addresses: []string{"127.0.0.1/8"}}},
		"mgmt gw outside":   {Management: &Management{Interface: "a", Addresses: []string{"192.0.2.10/24"}, Gateway: "198.51.100.1"}},
		"mgmt gw self":      {Management: &Management{Interface: "a", Addresses: []string{"192.0.2.10/24"}, Gateway: "192.0.2.10"}},
		"mgmt mtu":          {Management: &Management{Interface: "a", DHCP: true, MTU: 100}},
	}
	for name, s := range bad {
		if err := s.Validate(); err == nil {
			t.Errorf("%s accepted", name)
		}
		if _, err := s.Render(); err == nil {
			t.Errorf("%s rendered", name)
		}
	}
	s := Settings{Host: &Host{Hostname: "a_b"}, Resolvers: &Resolvers{}}
	err := s.Validate()
	if err == nil || !strings.Contains(err.Error(), "host:") || !strings.Contains(err.Error(), "resolvers:") {
		t.Fatalf("errors not joined: %v", err)
	}
}

func TestZoneExists(t *testing.T) {
	d := t.TempDir()
	os.MkdirAll(filepath.Join(d, "Europe"), 0o755)
	os.WriteFile(filepath.Join(d, "Europe", "Berlin"), []byte("x"), 0o644)
	if !ZoneExists(d, "Europe/Berlin") || ZoneExists(d, "Europe") || ZoneExists(d, "Europe/Nowhere") || ZoneExists(d, "../x") {
		t.Fatal("ZoneExists")
	}
	if got := (Time{Zone: "UTC"}).ZoneCommand(); strings.Join(got, " ") != "timedatectl set-timezone UTC" {
		t.Fatal(got)
	}
	if (Time{}).ZoneCommand() != nil {
		t.Fatal("zone command without zone")
	}
}

func TestPower(t *testing.T) {
	type c struct {
		role Role
		req  PowerRequest
		want PowerDecision
		err  error
		anyE bool
	}
	cases := []c{
		{role: RoleSingle, req: PowerRequest{Action: Reboot}},
		{role: RoleStandby, req: PowerRequest{Action: Reboot}},
		{role: RoleActive, req: PowerRequest{Action: Reboot}, err: ErrActiveNeedsSwitch},
		{role: RoleActive, req: PowerRequest{Action: Reboot, SwitchFirst: true}, want: PowerDecision{SwitchOverFirst: true}},
		{role: RoleActive, req: PowerRequest{Action: Reboot, Force: true}},
		{role: RoleActive, req: PowerRequest{Action: Shutdown, SwitchFirst: true, Force: true}, want: PowerDecision{SwitchOverFirst: true, RecordPowerOff: true}},
		{role: RoleStandby, req: PowerRequest{Action: Shutdown}, want: PowerDecision{RecordPowerOff: true}},
		{role: RoleSingle, req: PowerRequest{Action: Reboot, SwitchFirst: true}, anyE: true},
		{role: "weird", req: PowerRequest{Action: Reboot}, anyE: true},
		{role: RoleSingle, req: PowerRequest{Action: "halt"}, anyE: true},
	}
	for i, c := range cases {
		got, err := CheckPower(c.role, c.req)
		if c.err != nil && !errors.Is(err, c.err) || c.anyE && err == nil || !c.anyE && c.err == nil && err != nil {
			t.Errorf("%d: %v", i, err)
			continue
		}
		if err == nil && got != c.want {
			t.Errorf("%d: got %+v want %+v", i, got, c.want)
		}
	}
}

func mg(addr, gw string) Management {
	return Management{Interface: "ens18", Addresses: []string{addr}, Gateway: gw}
}

func ip(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestWindowReaddress(t *testing.T) {
	t0 := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	c, err := PlanChange(mg("192.0.2.10/24", "192.0.2.1"), mg("198.51.100.10/24", "198.51.100.1"))
	if err != nil || !c.Readdressed() || len(c.Added) != 1 || len(c.Removed) != 1 {
		t.Fatalf("%+v %v", c, err)
	}
	w := OpenWindow(c, t0, 0)
	if w.Deadline != t0.Add(120*time.Second) {
		t.Fatal(w.Deadline)
	}
	l := w.Listen(t0)
	if len(l) != 2 || l[0] != ip("192.0.2.10") || l[1] != ip("198.51.100.10") {
		t.Fatalf("listen while open: %v", l)
	}
	// A confirm over the old address proves nothing.
	if err := w.Confirm(ip("192.0.2.10"), t0.Add(time.Second)); !errors.Is(err, ErrWrongAddress) {
		t.Fatal(err)
	}
	if w.State(t0) != Open {
		t.Fatal("wrong-address confirm closed the window")
	}
	if err := w.Confirm(netip.MustParseAddr("::ffff:198.51.100.10"), t0.Add(2*time.Second)); err != nil {
		t.Fatal(err)
	}
	if l := w.Listen(t0.Add(3 * time.Second)); len(l) != 1 || l[0] != ip("198.51.100.10") {
		t.Fatalf("listen after confirm: %v", l)
	}
	if err := w.Confirm(ip("198.51.100.10"), t0.Add(3*time.Second)); !errors.Is(err, ErrNotOpen) {
		t.Fatal(err)
	}
	// Second window: expires.
	w = OpenWindow(c, t0, 30*time.Second)
	if err := w.Confirm(ip("198.51.100.10"), t0.Add(30*time.Second)); !errors.Is(err, ErrExpired) {
		t.Fatal(err)
	}
	if w.State(t0.Add(time.Hour)) != Reverted {
		t.Fatal("state")
	}
	if l := w.Listen(t0.Add(time.Hour)); len(l) != 1 || l[0] != ip("192.0.2.10") {
		t.Fatalf("listen after revert: %v", l)
	}
	// Third: cancel.
	w = OpenWindow(c, t0, 0)
	w.Cancel(t0.Add(time.Second))
	if w.State(t0.Add(time.Second)) != Reverted {
		t.Fatal("cancel")
	}
}

func TestWindowNoReaddress(t *testing.T) {
	t0 := time.Now()
	c, err := PlanChange(mg("192.0.2.10/24", "192.0.2.1"), Management{Interface: "ens18", Addresses: []string{"192.0.2.10/24"}, Gateway: "192.0.2.254"})
	if err != nil || c.Readdressed() {
		t.Fatalf("%+v %v", c, err)
	}
	w := OpenWindow(c, t0, 0)
	if err := w.Confirm(ip("203.0.113.9"), t0); !errors.Is(err, ErrWrongAddress) {
		t.Fatal(err)
	}
	if err := w.Confirm(ip("192.0.2.10"), t0); err != nil {
		t.Fatal(err)
	}
}

func TestWindowAddAddress(t *testing.T) {
	t0 := time.Now()
	old := mg("192.0.2.10/24", "")
	nw := Management{Interface: "ens18", Addresses: []string{"192.0.2.10/24", "198.51.100.10/24"}}
	c, _ := PlanChange(old, nw)
	w := OpenWindow(c, t0, 0)
	// The old address is still there but is not the new path.
	if err := w.Confirm(ip("192.0.2.10"), t0); !errors.Is(err, ErrWrongAddress) {
		t.Fatal(err)
	}
	if err := w.Confirm(ip("198.51.100.10"), t0); err != nil {
		t.Fatal(err)
	}
}

func TestPlanChangeDHCP(t *testing.T) {
	if _, err := PlanChange(mg("192.0.2.10/24", ""), Management{Interface: "ens18", DHCP: true}); !errors.Is(err, ErrDynamic) {
		t.Fatal(err)
	}
	c, err := PlanChange(Management{Interface: "ens18", DHCP: true}, mg("192.0.2.10/24", ""))
	if err != nil || !c.Readdressed() {
		t.Fatal(err)
	}
	c, err = PlanChange(Management{Interface: "ens18", DHCP: true}, Management{Interface: "ens18", DHCP: true, MTU: 1400})
	if err != nil {
		t.Fatal(err)
	}
	w := OpenWindow(c, time.Now(), 0)
	if len(w.Listen(time.Now())) != 0 {
		t.Fatal("dhcp has no known addresses")
	}
	if err := w.Confirm(ip("203.0.113.9"), time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := PlanChange(Management{}, mg("192.0.2.10/24", "")); err == nil {
		t.Fatal("invalid current settings")
	}
}

func TestListenAddrs(t *testing.T) {
	got := ListenAddrs([]netip.Addr{ip("192.0.2.10"), ip("2001:db8::10")}, 8443)
	if got[0] != "192.0.2.10:8443" || got[1] != "[2001:db8::10]:8443" {
		t.Fatal(got)
	}
	if got := ListenAddrs(nil, 80); got[0] != ":80" {
		t.Fatal(got)
	}
}

// The new address does not exist on the host yet: FREEBIND lets the API bind
// it anyway. 192.0.2.1 is documentation space and is not configured here.
func TestListenFreebind(t *testing.T) {
	ln, err := ListenFreebind(context.Background(), "192.0.2.77:0")
	if err != nil {
		t.Skipf("IP_FREEBIND not usable here: %v", err)
	}
	defer ln.Close()
	if !strings.HasPrefix(ln.Addr().String(), "192.0.2.77:") {
		t.Fatal(ln.Addr())
	}
	ln6, err := ListenFreebind(context.Background(), "[2001:db8::77]:0")
	if err == nil {
		ln6.Close()
	}
	// LocalAddr on a loopback connection.
	l, _ := ListenFreebind(context.Background(), "127.0.0.1:0")
	defer l.Close()
	go func() {
		c, _ := net.Dial("tcp", l.Addr().String())
		if c != nil {
			defer c.Close()
		}
	}()
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if a, err := LocalAddr(c); err != nil || a != ip("127.0.0.1") {
		t.Fatal(a, err)
	}
}
