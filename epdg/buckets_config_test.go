package epdg

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

// aaYAML is a dual-active configuration as the kit renders it (section 1 of
// the contract), with documentation addresses: AAA_IP 198.51.100.31, the
// buckets 198.51.100.30 and .40 to .46, the node loopback 203.0.113.30.
const aaYAML = `
mode: dual-active
floating: {link: svc0, network_file: 10-svc0.network, addresses: [198.51.100.31/32]}
routes: []
units:
  - name: epdg-aaa.service
    listen: ["tcp 198.51.100.31:3868"]
slice: epdgha.slice
status_url: ""
cleanup: {xfrm_interface: "", flush_xfrm: false, route_protocol: 0}
restart_counter: ""
sync: {paths: [/etc/default/easycore-epdg, /opt/epdg/compose.yml], trees: [/opt/epdg/epdg, /opt/epdg/aaa]}
wait: 5s
buckets:
  link_prefix: swu
  network_file_prefix: 10-swu
  addresses:
    - {address: 198.51.100.30/32, preferred: a}
    - {address: 198.51.100.40/32, preferred: b}
    - {address: 198.51.100.41/32}
    - {address: 198.51.100.42/32}
  serving:
    unit: epdg-serve.service
    slice: epdgserve.slice
    listen: ["udp 198.51.100.30:500", "udp 198.51.100.30:4500", "udp 198.51.100.40:500", "udp 198.51.100.40:4500",
             "udp 198.51.100.41:500", "udp 198.51.100.41:4500", "udp 198.51.100.42:500", "udp 198.51.100.42:4500",
             "udp 203.0.113.30:2123", "udp 203.0.113.30:2152", "tcp 127.0.0.1:8080"]
    xdp: [ens19]
    tcx: [vc-xfrm0]
    status_url: http://127.0.0.1:8080/api/v1/status
    admin_url: http://127.0.0.1:8080
    reads: [/etc/default/easycore-epdg, /opt/epdg/compose.yml, /opt/epdg/epdg]
  routes:
    - {to: 203.0.113.0/24, via: 192.0.2.1, dev: ens19}
  guard_table: easycore_epdg_buckets
  peer_port: 7847
  hold_down: 10m
  move_window: 3s
  dead_interval: 40s
  call_free: {quiet: 30s, rtp_bps: 8000}
`

func aaConfig(t *testing.T) Config {
	t.Helper()
	c, err := ParseConfig([]byte(aaYAML), "aa")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// An active-standby configuration parses to exactly the Config it parsed to
// before dual-active existed: no mode, no buckets, every field as before.
func TestActiveStandbyParsesAsBefore(t *testing.T) {
	want := Config{
		Floating:      Floating{Link: "svc0", NetworkFile: "10-svc0.network", Addresses: []string{"198.51.100.30/32", "198.51.100.31/32"}},
		Routes:        []Route{{To: "203.0.113.0/24", Via: "192.0.2.1", Dev: "ens19", Src: "198.51.100.30"}},
		OSPFInterface: "svc0",
		FRRConf:       "/etc/frr/frr.conf",
		Units: []Unit{
			{Name: "epdg-aaa.service", Listen: []string{"tcp 198.51.100.31:3868"}},
			{Name: "epdg-main.service", Listen: []string{"udp 198.51.100.30:500", "udp 198.51.100.30:4500", "udp 198.51.100.30:2123", "udp 198.51.100.30:2152", "tcp 198.51.100.30:8080"},
				XDP: []string{"ens19"}, TCX: []string{"vc-xfrm0"}},
		},
		Slice:          "epdgha.slice",
		StatusURL:      "http://198.51.100.30:8080/api/v1/status",
		Cleanup:        Cleanup{XfrmInterface: "vc-xfrm0", FlushXfrm: true, RouteProtocol: 100},
		RestartCounter: "/var/lib/epdg/state/restart-counter",
		Sync:           Sync{Paths: []string{"/etc/default/easycore-epdg"}, Trees: []string{"/opt/epdg/config"}},
		Wait:           5 * time.Second,
	}
	got := testConfig(t)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("active-standby config changed:\n got %+v\nwant %+v", got, want)
	}
	if got.DualActive() {
		t.Error("dual-active without a mode")
	}
	// Naming the mode changes nothing else.
	named, err := ParseConfig([]byte("mode: active-standby\n"+testYAML), "t")
	if err != nil {
		t.Fatal(err)
	}
	named.Mode = ""
	if !reflect.DeepEqual(named, want) {
		t.Fatalf("mode: active-standby changed the config: %+v", named)
	}
}

func TestDualActiveParse(t *testing.T) {
	c := aaConfig(t)
	b := c.Buckets
	if !c.DualActive() || b == nil || len(b.Addresses) != 4 || c.StatusURL != "" {
		t.Fatalf("%+v", c)
	}
	// Defaults: preferred by index, the admin URL, timers.
	if b.Addresses[2].Preferred != "a" || b.Addresses[3].Preferred != "b" {
		t.Errorf("preferred %+v", b.Addresses)
	}
	if b.LinkName(3) != "swu3" || b.NetworkFile(3) != "10-swu3.network" || b.Addrs()[1].String() != "198.51.100.40" {
		t.Errorf("names %s %s %v", b.LinkName(3), b.NetworkFile(3), b.Addrs())
	}
	if b.HoldDown != 10*time.Minute || b.MoveWindow != 3*time.Second || b.DeadInterval != 40*time.Second || b.CallFree.RTPBps != 8000 || b.DrainWait != 5*time.Minute {
		t.Errorf("timers %+v", b)
	}
	// Minimal: the defaults fill the rest.
	min := `
mode: dual-active
floating: {link: svc0, addresses: [198.51.100.31/32]}
units: [{name: epdg-aaa.service, listen: ["tcp 198.51.100.31:3868"]}]
slice: epdgha.slice
sync: {paths: [/etc/default/easycore-epdg]}
buckets:
  addresses: [{address: 198.51.100.30/32}, {address: 198.51.100.40/32}]
  serving:
    listen: ["udp 198.51.100.30:500", "udp 198.51.100.30:4500", "udp 198.51.100.40:500", "udp 198.51.100.40:4500"]
    status_url: http://127.0.0.1:8080/api/v1/status
`
	d, err := ParseConfig([]byte(min), "min")
	if err != nil {
		t.Fatal(err)
	}
	db := d.Buckets
	if db.LinkPrefix != "swu" || db.NetworkFilePrefix != "10-swu" || db.Serving.Unit != "epdg-serve.service" || db.Serving.Slice != "epdgserve.slice" ||
		db.Serving.AdminURL != "http://127.0.0.1:8080" || db.GuardTable != "easycore_epdg_buckets" || db.PeerPort != 7847 ||
		db.Addresses[0].Preferred != "a" || db.Addresses[1].Preferred != "b" || len(db.Serving.Reads) != 1 {
		t.Errorf("defaults %+v", db)
	}
	if b.Digest() == db.Digest() || len(b.Digest()) != 16 {
		t.Error("digest")
	}
}

func TestDualActiveRejects(t *testing.T) {
	for name, edit := range map[string][2]string{
		"a-s with buckets":       {"mode: dual-active", "mode: active-standby"},
		"unknown mode":           {"mode: dual-active", "mode: both"},
		"one bucket":             {"    - {address: 198.51.100.40/32, preferred: b}\n    - {address: 198.51.100.41/32}\n    - {address: 198.51.100.42/32}\n", ""},
		"bucket is floating":     {"{address: 198.51.100.40/32, preferred: b}", "{address: 198.51.100.31/32, preferred: b}"},
		"bucket twice":           {"{address: 198.51.100.41/32}", "{address: 198.51.100.40/32}"},
		"not a /32":              {"{address: 198.51.100.41/32}", "{address: 198.51.100.41/24}"},
		"preferred c":            {"preferred: b}", "preferred: c}"},
		"listen misses 4500":     {`"udp 198.51.100.42:4500",`, ""},
		"serving unit is a unit": {"unit: epdg-serve.service", "unit: epdg-aaa.service"},
		"same slice":             {"slice: epdgserve.slice", "slice: epdgha.slice"},
		"route with src":         {"dev: ens19}", "dev: ens19, src: 198.51.100.30}"},
		"xfrm flush":             {"flush_xfrm: false", "flush_xfrm: true"},
		"route cleanup":          {"route_protocol: 0", "route_protocol: 100"},
		"restart counter":        {`restart_counter: ""`, "restart_counter: /var/lib/epdg/state/restart-counter"},
		"control xdp":            {`listen: ["tcp 198.51.100.31:3868"]`, `listen: ["tcp 198.51.100.31:3868"]` + "\n    xdp: [ens19]"},
		"guard table":            {"guard_table: easycore_epdg_buckets", "guard_table: epdg_ha_guard"},
		"no status url":          {"status_url: http://127.0.0.1:8080/api/v1/status", "status_url: \"\""},
		"bad reads":              {"reads: [/etc/default/easycore-epdg,", "reads: [etc/default,"},
		"long move window":       {"move_window: 3s", "move_window: 1m"},
	} {
		if !strings.Contains(aaYAML, edit[0]) {
			t.Fatalf("%s: %q not in the test config", name, edit[0])
		}
		if _, err := ParseConfig([]byte(strings.Replace(aaYAML, edit[0], edit[1], 1)), "t"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParseConfig([]byte(strings.Replace(aaYAML, "mode: dual-active", "", 1)), "t"); err == nil {
		t.Error("buckets without a mode accepted")
	}
	if _, err := ParseConfig([]byte(strings.Replace(testYAML, "slice: epdgha.slice", "mode: dual-active\nslice: epdgha.slice", 1)), "t"); err == nil {
		t.Error("dual-active without buckets accepted")
	}
}

// The control role of a dual-active node runs only the AAA: every Net path
// works with that configuration and never touches the serving unit, its
// slice, the bucket links, the bucket guard, xfrm or the routes.
func TestDualActiveControlRoleNeverTouchesServing(t *testing.T) {
	h, n := newHostCfg(t, aaConfig(t))
	h.out["http"] = "not json" // no status URL is read: a bad body cannot matter
	ctx := t.Context()
	if err := n.Activate(ctx, 59990); err != nil {
		t.Fatal(err)
	}
	hl, err := n.Health(ctx, "active", time.Minute)
	if err != nil || !hl.OK {
		t.Fatalf("active health without a status URL: %+v %v", hl, err)
	}
	if err := n.Release(ctx); err != nil {
		t.Fatal(err)
	}
	if err := n.Activate(ctx, 59989); err != nil {
		t.Fatal(err)
	}
	if err := n.Kill(ctx); err != nil {
		t.Fatal(err)
	}
	if err := n.Standby(ctx, "standby"); err != nil {
		t.Fatal(err)
	}
	if err := n.Cleanup(ctx); err != nil {
		t.Fatal(err)
	}
	for _, c := range h.changes {
		for _, w := range []string{"epdg-serve", "epdgserve", "swu", "easycore_epdg_buckets", "xfrm", "flush", "ip route", "epdg-main"} {
			if strings.Contains(c, w) {
				t.Errorf("the control role ran %q", c)
			}
		}
	}
	if h.index("systemctl start epdg-aaa.service") < 0 || h.index("vtysh -c configure terminal -c interface svc0") < 0 {
		t.Errorf("the control role did not run: %v", h.changes)
	}
}
