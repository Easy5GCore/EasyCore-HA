package hactl_test

import (
	"testing"

	"github.com/Easy5GCore/EasyCore-HA/ha"
	"github.com/Easy5GCore/EasyCore-HA/hactl"
	"github.com/Easy5GCore/EasyCore-HA/hadb"
	"github.com/Easy5GCore/EasyCore-HA/hanode"
)

// v010 are the paths and names v0.1.0 had as constants: the default product
// (EasyOpen5GS) must keep every one, or a live pair would lose its files on
// the upgrade.
var v010 = map[string]string{
	"hanode.Path":              "/etc/easyopen5gs/node.yaml",
	"hanode.RunDir":            "/run/easyopen5gs/ha",
	"hanode.ActiveMarker":      "/run/easyopen5gs/ha/active",
	"hanode.ActiveTarget":      "easyopen5gs-ha-active.target",
	"hanode.RenderUnit":        "easyopen5gs-ha-render.service",
	"hanode.ConfigDir":         "/etc/easyopen5gs/ha",
	"hanode.WireGuardKeyFile":  "/etc/systemd/network/easyopen5gs-ha0.key",
	"hanode.ActiveTargetWants": "/etc/systemd/system/easyopen5gs-ha-active.target.wants",
	"hanode.AppliedFile":       "/run/easyopen5gs/ha/applied.json",
	"ha.StateFile":             "/var/lib/easyopen5gs/ha/state.json",
	"ha.AuditFile":             "/var/lib/easyopen5gs/ha/audit.log",
	"ha.FaultMarker":           "/run/easyopen5gs/ha/fault-exit",
	"ha.PairKeyFile":           "/etc/easyopen5gs/ha/pair.key",
	"ha.LegacyFenceFile":       "/etc/easyopen5gs/ha/fence.yaml",
	"ha.ControlSocket":         "/run/easyopen5gs/ha/control.sock",
	"ha.StatusFile":            "/run/easyopen5gs/ha/status.json",
	"hactl.ControlSocket":      "/run/easyopen5gs/ha/control.sock",
	"hactl.RedeployRequest":    "/var/lib/easyopen5gs/ha-redeploy.json",
	"hactl.RedeployStatus":     "/var/lib/easyopen5gs/ha-redeploy.status.json",
	"hadb.SecretDir":           "/etc/easyopen5gs/ha",
	"hadb.AppDatabase":         "easyopen5gs",
	"hadb.ArchiveDir":          "/var/lib/easyopen5gs/ha/archive",
	"hadb.ProbeCollection":     "easyopen5gs_ha_probe",
	"hadb.MariaDBDropInPath":   "/etc/mysql/mariadb.conf.d/70-easyopen5gs-ha.cnf",
	"hadb.MariaDBUnitDropIn":   "/etc/systemd/system/mariadb.service.d/10-easyopen5gs-ha.conf",
	"hadb.MongodUnitDropIn":    "/etc/systemd/system/mongod.service.d/10-easyopen5gs-ha.conf",
}

func values() map[string]string {
	return map[string]string{
		"hanode.Path": hanode.Path, "hanode.RunDir": hanode.RunDir, "hanode.ActiveMarker": hanode.ActiveMarker,
		"hanode.ActiveTarget": hanode.ActiveTarget, "hanode.RenderUnit": hanode.RenderUnit,
		"hanode.ConfigDir": hanode.ConfigDir, "hanode.WireGuardKeyFile": hanode.WireGuardKeyFile,
		"hanode.ActiveTargetWants": hanode.ActiveTargetWants, "hanode.AppliedFile": hanode.AppliedFile,
		"ha.StateFile": ha.StateFile, "ha.AuditFile": ha.AuditFile, "ha.FaultMarker": ha.FaultMarker,
		"ha.PairKeyFile": ha.PairKeyFile, "ha.LegacyFenceFile": ha.LegacyFenceFile, "ha.ControlSocket": ha.ControlSocket,
		"ha.StatusFile": ha.StatusFile, "hactl.ControlSocket": hactl.ControlSocket,
		"hactl.RedeployRequest": hactl.RedeployRequestFile, "hactl.RedeployStatus": hactl.RedeployStatusFile,
		"hadb.SecretDir": hadb.SecretDir, "hadb.AppDatabase": hadb.AppDatabase, "hadb.ArchiveDir": hadb.ArchiveDir,
		"hadb.ProbeCollection": hadb.ProbeCollection, "hadb.MariaDBDropInPath": hadb.MariaDBDropInPath,
		"hadb.MariaDBUnitDropIn": hadb.MariaDBUnitDropIn, "hadb.MongodUnitDropIn": hadb.MongodUnitDropIn,
	}
}

func TestDefaultProductKeepsV010Paths(t *testing.T) {
	got := values()
	for k, want := range v010 {
		if got[k] != want {
			t.Errorf("%s = %q, want %q (v0.1.0)", k, got[k], want)
		}
	}
	// The identity hash of the default product is v0.1.0's (a live pair
	// compares it between nodes of different module versions).
	if h := ha.IdentityHash(nil, hanode.Node{}.UpstreamRID, hanode.Node{}.Transit, hanode.Node{}.Transit); h != v010Identity {
		t.Errorf("identity hash %s, want %s", h, v010Identity)
	}
}

// v010Identity is IdentityHash(nil, invalid, invalid, invalid) under v0.1.0.
const v010Identity = "fb74a8f0be5ccbcfff3a9aa8a17b0ed2"

func TestConfigureNamesEverything(t *testing.T) {
	t.Cleanup(func() {
		if err := hanode.Configure(hanode.EasyOpen5GS()); err != nil {
			t.Fatal(err)
		}
	})
	p := hanode.Product{Name: "easyims", Display: "EasyIMS", Databases: []string{"easyims", "pcscf"}, CopyAccounts: true}
	if err := hanode.Configure(p); err != nil {
		t.Fatal(err)
	}
	for k, v := range values() {
		old := v010[k]
		if k == "hadb.AppDatabase" {
			if v != "easyims" {
				t.Errorf("%s = %q", k, v)
			}
			continue
		}
		if v == old || containsAny(v, "easyopen5gs") {
			t.Errorf("%s = %q: still the default product's", k, v)
		}
	}
	if hanode.Path != "/etc/easyims/node.yaml" || ha.StatusFile != "/run/easyims/ha/status.json" ||
		hanode.ActiveTarget != "easyims-ha-active.target" || hadb.ProbeCollection != "easyims_ha_probe" {
		t.Errorf("paths: %s %s %s %s", hanode.Path, ha.StatusFile, hanode.ActiveTarget, hadb.ProbeCollection)
	}
	if got := hanode.Current(); got.Name != "easyims" || got.Mongo || !got.CopyAccounts {
		t.Errorf("current %+v", got)
	}
	for _, bad := range []hanode.Product{{Name: "Easy", Display: "x", Databases: []string{"a"}}, {Name: "easyims", Display: "EasyIMS", Mongo: true},
		{Name: "easyims", Display: "EasyIMS", Databases: []string{"a;b"}}} {
		if err := hanode.Configure(bad); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	if hanode.Path != "/etc/easyims/node.yaml" {
		t.Error("a refused product changed the paths")
	}
}

func containsAny(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
