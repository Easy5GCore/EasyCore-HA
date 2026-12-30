package epdg

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSetOSPFCost(t *testing.T) {
	for _, tc := range []struct {
		name, in, iface string
		cost            int
		want            string
		changed         bool
	}{
		{"existing line, indentation kept", "interface ens19\n ip ospf cost 10\nexit\n!\ninterface svc0\n  ip ospf area 0\n  ip ospf cost 65535\nexit\n", "svc0", 59998,
			"interface ens19\n ip ospf cost 10\nexit\n!\ninterface svc0\n  ip ospf area 0\n  ip ospf cost 59998\nexit\n", true},
		{"same value is no change", "interface svc0\n ip ospf cost 59998\nexit\n", "svc0", 59998, "interface svc0\n ip ospf cost 59998\nexit\n", false},
		{"missing line is added to the block only", "interface ens19\n ip ospf area 0\nexit\n!\ninterface svc0\n ip ospf area 0\n ip ospf passive\nexit\n!\nrouter ospf\n ospf router-id 192.0.2.1\nexit\n", "svc0", 100,
			"interface ens19\n ip ospf area 0\nexit\n!\ninterface svc0\n ip ospf area 0\n ip ospf passive\n ip ospf cost 100\nexit\n!\nrouter ospf\n ospf router-id 192.0.2.1\nexit\n", true},
		{"a block that ends at the file's end", "interface svc0\n ip ospf area 0", "svc0", 7, "interface svc0\n ip ospf area 0\n ip ospf cost 7\n", true},
		{"an empty block", "interface svc0\nexit\n", "svc0", 7, "interface svc0\n ip ospf cost 7\nexit\n", true},
		{"missing block goes before the final end", "hostname x\n!\nend\n", "svc0", 9, "hostname x\n!\ninterface svc0\n ip ospf cost 9\nexit\n!\nend\n", true},
		{"missing block without end", "hostname x\n", "svc0", 9, "hostname x\ninterface svc0\n ip ospf cost 9\nexit\n!\n", true},
		{"a prefix of the name is another interface", "interface svc01\n ip ospf cost 5\nexit\n", "svc0", 9, "interface svc01\n ip ospf cost 5\nexit\ninterface svc0\n ip ospf cost 9\nexit\n!\n", true},
		{"other cost lines under router ospf stay", "router ospf\n auto-cost reference-bandwidth 1000\nexit\ninterface svc0\n ip ospf cost 1\nexit\n", "svc0", 2, "router ospf\n auto-cost reference-bandwidth 1000\nexit\ninterface svc0\n ip ospf cost 2\nexit\n", true},
	} {
		got, changed := SetOSPFCost(tc.in, tc.iface, tc.cost)
		if got != tc.want || changed != tc.changed {
			t.Errorf("%s:\n got %q %v\nwant %q %v", tc.name, got, changed, tc.want, tc.changed)
		}
		// Idempotent.
		if again, ch := SetOSPFCost(got, tc.iface, tc.cost); again != got || ch {
			t.Errorf("%s: not idempotent: %q %v", tc.name, again, ch)
		}
	}
}

func TestPersistKeepsModeAndLeavesNoTempFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "frr.conf")
	if err := os.WriteFile(p, []byte("interface svc0\n ip ospf cost 1\nexit\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o640); err != nil {
		t.Fatal(err)
	}
	if ch, err := persistOSPFCost(p, "svc0", 2); err != nil || !ch {
		t.Fatalf("%v %v", ch, err)
	}
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0o640 {
		t.Errorf("mode %v", st.Mode())
	}
	if ch, err := persistOSPFCost(p, "svc0", 2); err != nil || ch {
		t.Fatalf("second: %v %v", ch, err)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 1 {
		t.Errorf("leftover files: %v", ents)
	}
	if _, err := persistOSPFCost(filepath.Join(dir, "missing"), "svc0", 2); err == nil {
		t.Error("a missing frr.conf is an error")
	}
}

func TestConfigParse(t *testing.T) {
	c, err := ParseConfig([]byte(testYAML), "t")
	if err != nil {
		t.Fatal(err)
	}
	if c.Wait != 5*time.Second || c.Floating.NetworkFile != "10-svc0.network" || len(c.Units) != 2 || c.Units[1].XDP[0] != "ens19" ||
		c.Cleanup.RouteProtocol != 100 || !c.Cleanup.FlushXfrm || c.Sync.Trees[0] != "/opt/epdg/config" {
		t.Errorf("%+v", c)
	}
	r, err := ParseConfig([]byte(strings.Replace(testYAML, "paths: [/etc/default/easycore-epdg]", "paths: [/etc/default/easycore-epdg], release_file: /var/lib/epdg/state/kit-release", 1)), "t")
	if err != nil || r.Sync.ReleaseFile != "/var/lib/epdg/state/kit-release" {
		t.Errorf("release_file: %v %q", err, r.Sync.ReleaseFile)
	}
	if ls := c.Units[1].Listeners(); len(ls) != 5 || ls[0].String() != "udp 198.51.100.30:500" {
		t.Errorf("%v", ls)
	}
	// Defaults.
	min := strings.Replace(strings.Replace(strings.Replace(strings.Replace(testYAML, "wait: 5s\n", "", 1), "ospf_interface: svc0\n", "", 1), "frr_conf: /etc/frr/frr.conf\n", "", 1), "  network_file: 10-svc0.network\n", "", 1)
	d, err := ParseConfig([]byte(min), "t")
	if err != nil {
		t.Fatal(err)
	}
	if d.Wait != 60*time.Second || d.OSPFInterface != "svc0" || d.FRRConf != "/etc/frr/frr.conf" || d.Floating.NetworkFile != "svc0.network" {
		t.Errorf("defaults %+v", d)
	}
}

func TestConfigRejects(t *testing.T) {
	for name, edit := range map[string][2]string{
		"unknown key":         {"slice: epdgha.slice", "slice: epdgha.slice\nbogus: 1"},
		"not a /32":           {"198.51.100.31/32]", "198.51.100.31/24]"},
		"route src not float": {"src: 198.51.100.30}", "src: 198.51.100.99}"},
		"bad listener":        {`"tcp 198.51.100.31:3868"`, `"sctp 198.51.100.31:3868"`},
		"slice name":          {"slice: epdgha.slice", "slice: a/b.slice"},
		"status url":          {"status_url: http://", "status_url: ftp://"},
		"proto range":         {"route_protocol: 100", "route_protocol: 300"},
		"relative sync path":  {"paths: [/etc/default/easycore-epdg]", "paths: [etc/default]"},
		"relative release":    {"paths: [/etc/default/easycore-epdg]", "paths: [/etc/default/easycore-epdg], release_file: state/kit-release"},
		"unit name":           {"name: epdg-aaa.service", "name: epdg-aaa"},
		"no frr abs":          {"frr_conf: /etc/frr/frr.conf", "frr_conf: frr.conf"},
	} {
		if _, err := ParseConfig([]byte(strings.Replace(testYAML, edit[0], edit[1], 1)), "t"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseBpftoolNet(t *testing.T) {
	b, err := parseBpftoolNet(`[{"xdp":[{"devname":"ens19","ifindex":3,"multi_attachments":[]}],"tc":[{"devname":"vc-xfrm0","kind":"tcx/ingress","name":"p","prog_id":7},{"devname":"eth9","kind":"tc/clsact"}],"flow_dissector":[]}]`)
	if err != nil || !b.xdp["ens19"] || !b.tcx["vc-xfrm0"] || b.tcx["eth9"] || b.xdp["vc-xfrm0"] {
		t.Fatalf("%+v %v", b, err)
	}
	if b, err := parseBpftoolNet(`{"xdp":[],"tc":[]}`); err != nil || len(b.xdp) != 0 {
		t.Errorf("%+v %v", b, err)
	}
	if b, err := parseBpftoolNet(""); err != nil || len(b.xdp) != 0 {
		t.Errorf("%+v %v", b, err)
	}
	if _, err := parseBpftoolNet("not json"); err == nil {
		t.Error("garbage accepted")
	}
}

func TestSocketParsing(t *testing.T) {
	ap, err := parseProcAddr("1E6433C6:01F4")
	if err != nil || ap.String() != "198.51.100.30:500" {
		t.Fatalf("%v %v", ap, err)
	}
	for _, bad := range []string{"", "zz:1", "1E6433C6", "1E6433C6:zz"} {
		if _, err := parseProcAddr(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	l, _ := ParseListener("tcp 198.51.100.30:8080")
	wild := []socket{{proto: "tcp", addr: ap2(t, "0.0.0.0:8080"), listen: true}}
	if !bound(wild, l) {
		t.Error("a wildcard socket serves the address")
	}
	if bound([]socket{{proto: "udp", addr: ap2(t, "198.51.100.30:8080"), listen: true}}, l) || bound([]socket{{proto: "tcp", addr: ap2(t, "198.51.100.30:8080")}}, l) {
		t.Error("wrong protocol or not listening counted")
	}
	if got := boundTo(wild, map[netipAddr]bool{mustAddr("198.51.100.30"): true}); len(got) != 0 {
		t.Error("a wildcard socket is not a socket on a floating address")
	}
}

func TestCleanupDoesOnlyWhatIsThere(t *testing.T) {
	h, n := newHost(t)
	if err := n.Cleanup(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(h.changes) != 0 {
		t.Errorf("a clean host was changed: %v", h.changes)
	}
	h.xfrmLink, h.xfrmSA, h.protoRts = true, true, true
	h.reset()
	if err := n.Cleanup(t.Context()); err != nil {
		t.Fatal(err)
	}
	want := []string{"ip link del vc-xfrm0", "ip xfrm state flush", "ip xfrm policy flush", "ip route flush proto 100"}
	if strings.Join(h.changes, "|") != strings.Join(want, "|") {
		t.Errorf("changes %v", h.changes)
	}
}

func TestLoadConfigFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "epdg.yaml")
	if err := os.WriteFile(p, []byte(testYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(p); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(p + ".missing"); err == nil {
		t.Error("missing file accepted")
	}
}
