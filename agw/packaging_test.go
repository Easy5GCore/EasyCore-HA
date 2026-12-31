package agw

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const packagingDir = "../packaging/agw"

func TestExampleConfigIsValid(t *testing.T) {
	c, err := LoadConfig(filepath.Join(packagingDir, "agw.yaml.example"))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Units) != 1 || c.Units[0].Name != "easyagw.service" || c.Slice != "agwha.slice" || c.RoleFile != "/run/easyagw/role" || !c.HasAccess() {
		t.Errorf("%+v", c)
	}
}

// The units agree with the controller: the marker, the slice and the target
// it names.
func TestUnitsAgreeWithTheController(t *testing.T) {
	read := func(n string) string {
		b, err := os.ReadFile(filepath.Join(packagingDir, n))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if s := read("easyagw.service.d-ha.conf"); !strings.Contains(s, "ConditionPathExists=/run/agw/ha/active") ||
		!strings.Contains(s, "Slice=agwha.slice") || !strings.Contains(s, "PartOf=agw-ha-active.target") {
		t.Errorf("drop-in:\n%s", s)
	}
	if s := read("agw-ha-active.target"); !strings.Contains(s, "ConditionPathExists=/run/agw/ha/active") {
		t.Errorf("target:\n%s", s)
	}
	if s := read("easycore-ha.service"); !strings.Contains(s, "ConditionPathExists=/etc/agw/node.yaml") || strings.Contains(s, "docker") {
		t.Errorf("controller unit:\n%s", s)
	}
}

// The repository is public: the packaging may name documentation addresses
// only (RFC 5737), 10.10.x examples, the wildcard and loopback.
func TestPackagingUsesDocumentationAddressesOnly(t *testing.T) {
	ip := regexp.MustCompile(`\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b`)
	ok := []string{"192.0.2.", "198.51.100.", "203.0.113.", "10.10.", "0.0.0.0", "127.0.0."}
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
