package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/ha"
	"github.com/Easy5GCore/EasyCore-HA/hanode"
)

// asAGW runs the test with the EasyAGW build's product name.
func asAGW(t *testing.T) {
	t.Helper()
	old := productName
	productName = "agw"
	t.Cleanup(func() { productName = old })
}

func TestTheDefaultBuildIsTheEPDGs(t *testing.T) {
	p, err := selected()
	if err != nil || p.Name != "epdg" || isAGW() {
		t.Fatalf("%+v %v", p, err)
	}
	asAGW(t)
	p, err = selected()
	if err != nil || p.Name != "agw" || p.Display != "EasyAGW" || len(p.Databases) != 0 || p.Mongo || !isAGW() {
		t.Fatalf("%+v %v", p, err)
	}
	productName = "coffee"
	if _, err := selected(); err == nil {
		t.Error("an unknown product was accepted")
	}
}

func TestAGWRefusesTheDualActiveCommands(t *testing.T) {
	asAGW(t)
	for _, c := range []string{"buckets", "bucket", "serve"} {
		code, _, errs := run(t, "", c)
		if code != 2 || !strings.Contains(errs, "active/standby only") {
			t.Errorf("%s: %d %s", c, code, errs)
		}
	}
}

func TestAGWCheck(t *testing.T) {
	asAGW(t)
	dir := t.TempDir()
	cfg := filepath.Join(dir, "agw.yaml")
	b, err := os.ReadFile("../../packaging/agw/agw.yaml.example")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, b, 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errs := run(t, "", "check", "-config", cfg, "-node", filepath.Join(dir, "node.yaml"))
	if code != 0 {
		t.Fatalf("%d %s", code, errs)
	}
	for _, w := range []string{"Product: EasyAGW (Active-Standby)", "Single Node", "203.0.113.50/32 On twag0", "Role File: /run/easyagw/role",
		"Access Gateway: 10.10.60.1 On br-agw", "Kill By Cgroup: /sys/fs/cgroup/agwha.slice/cgroup.kill", "Guard Table: inet agw_ha_guard"} {
		if !strings.Contains(out, w) {
			t.Errorf("check lacks %q:\n%s", w, out)
		}
	}
	// The ePDG check refuses the file (it is not an ePDG configuration).
	productName = "epdg"
	if code, _, _ := run(t, "", "check", "-config", cfg, "-node", filepath.Join(dir, "node.yaml")); code == 0 {
		t.Error("the ePDG build accepted an EasyAGW configuration")
	}
}

func TestAGWRoleNamesItsProduct(t *testing.T) {
	asAGW(t)
	n := hanode.Node{ID: hanode.A, Peer: hanode.Peer{ID: hanode.B}}
	ri := roleOf(ha.Status{Role: ha.RoleActive}, n, []string{"203.0.113.50"}, time.Now())
	if ri.Product != "agw" || ri.Role != "active" || len(ri.Floating) != 1 {
		t.Errorf("%+v", ri)
	}
}
