package epdg

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const packagingDir = "../packaging/epdg"

func TestDualActiveExampleIsValid(t *testing.T) {
	c, err := LoadConfig(filepath.Join(packagingDir, "epdg.aa.yaml.example"))
	if err != nil {
		t.Fatal(err)
	}
	if !c.DualActive() || len(c.Buckets.Addresses) != 4 || c.Buckets.Serving.Unit != "epdg-serve.service" || c.Buckets.Serving.Slice != "epdgserve.slice" {
		t.Fatalf("%+v", c.Buckets)
	}
}

func TestExampleConfigIsValid(t *testing.T) {
	c, err := LoadConfig(filepath.Join(packagingDir, "epdg.yaml.example"))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Units) != 2 || c.Units[0].Name != "epdg-aaa.service" || c.Units[1].Name != "epdg-main.service" {
		t.Errorf("%+v", c.Units)
	}
}

// The repository is public: the packaging may name documentation addresses
// only (RFC 5737), the wildcard and loopback.
func TestPackagingUsesDocumentationAddressesOnly(t *testing.T) {
	ip := regexp.MustCompile(`\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b`)
	ok := []string{"192.0.2.", "198.51.100.", "203.0.113.", "0.0.0.0", "127.0.0."}
	err := filepath.WalkDir(packagingDir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		for _, m := range ip.FindAllString(string(b), -1) {
			fine := false
			for _, pre := range ok {
				fine = fine || strings.HasPrefix(m, pre)
			}
			if !fine {
				t.Errorf("%s: %s is not a documentation address", p, m)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// The units and the active target agree with the product's names.
func TestUnitsMatchTheProduct(t *testing.T) {
	read := func(n string) string {
		b, err := os.ReadFile(filepath.Join(packagingDir, n))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	for _, n := range []string{"epdg-aaa.service", "epdg-main.service"} {
		u := read(n)
		for _, w := range []string{"PartOf=epdg-ha-active.target", "ConditionPathExists=/run/epdg/ha/active", "WantedBy=epdg-ha-active.target", "Type=simple", "Restart=on-failure", "EnvironmentFile=/etc/default/easycore-epdg", "stop -t 15"} {
			if !strings.Contains(u, w) {
				t.Errorf("%s lacks %q", n, w)
			}
		}
	}
	if !strings.Contains(read("epdg-ha-active.target"), "ConditionPathExists=/run/epdg/ha/active") {
		t.Error("target condition")
	}
	if s := read("easycore-ha.service"); !strings.Contains(s, "Type=notify") || !strings.Contains(s, "WatchdogSec=10s") || !strings.Contains(s, "Restart=always") {
		t.Error("controller unit")
	}
	if s := read("compose.ha.yml"); strings.Count(s, `restart: "no"`) != 2 || strings.Count(s, "cgroup_parent: epdgha.slice") != 2 {
		t.Error("compose override")
	}
	// Dual-active: the serving unit is the bucket manager's alone (its
	// marker, never the active target's), and its container is out of the
	// control role's kill.
	u := read("epdg-serve.service")
	for _, w := range []string{"ConditionPathExists=/run/epdg/ha/serving", "Type=simple", "Restart=on-failure",
		"Environment=EPDG_COMPOSE_AA=/opt/epdg/compose.aa.yml\nEnvironmentFile=/etc/default/easycore-epdg",
		"-f ${EPDG_COMPOSE_AA} up --no-deps epdg", "-f ${EPDG_COMPOSE_AA} stop -t 15 epdg", "After=docker.service network-online.target"} {
		if !strings.Contains(u, w) {
			t.Errorf("epdg-serve.service lacks %q", w)
		}
	}
	// The environment file is the same in both modes (the file sync copies
	// it between nodes that may run different modes during a switch).
	if env := read("easycore-epdg.env.example"); !strings.Contains(env, "EPDG_COMPOSE_HA=/opt/epdg/compose.ha.yml\nEPDG_COMPOSE_AA=/opt/epdg/compose.aa.yml") {
		t.Error("the environment file lacks one of the overrides")
	}
	for _, w := range []string{"PartOf=", "/run/epdg/ha/active", "[Install]", "WantedBy=", "EPDG_COMPOSE_HA"} {
		if strings.Contains(stripComments(u), w) {
			t.Errorf("epdg-serve.service has %q", w)
		}
	}
	if !strings.Contains(read("epdgserve.slice"), "[Slice]") {
		t.Error("epdgserve.slice")
	}
	aa := stripComments(read("compose.aa.yml"))
	for _, w := range []string{"aaa:\n    restart: \"no\"\n    cgroup_parent: epdgha.slice", "epdg:\n    restart: \"no\"\n    cgroup_parent: epdgserve.slice\n    depends_on: !reset []",
		"/var/lib/epdg/state:/var/lib/epdg/state:rw"} {
		if !strings.Contains(aa, w) {
			t.Errorf("compose.aa.yml lacks %q:\n%s", w, aa)
		}
	}
}

// stripComments drops # comment lines (a unit's or a compose file's).
func stripComments(s string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(l), "#") {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}
