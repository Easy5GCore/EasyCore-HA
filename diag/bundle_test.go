package diag

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type member struct {
	name string
	data string
}

func readTarGz(t *testing.T, p string) []member {
	t.Helper()
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	var out []member
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(tr)
		out = append(out, member{h.Name, string(b)})
	}
}

func bundleFake() *fakeExec {
	f := newFake()
	for _, p := range []string{"uname", "uptime", "hostnamectl", "timedatectl", "systemctl", "ip", "ss", "sysctl", "nft", "df", "free", "lsblk", "du", "dpkg-query"} {
		f.out[p] = p + " output\n"
	}
	f.out["journalctl"] = "line one\nsecret=hunter2\n"
	f.out["dpkg-query"] = "frr\t10.1\nopen5gs\t2.7.2\n"
	return f
}

func testCfg(t *testing.T, f Exec) *Config {
	t.Helper()
	d := t.TempDir()
	cfgFile := filepath.Join(d, "app.yaml")
	if err := os.WriteFile(cfgFile, []byte("name: app\npassword: hunter2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "tls.key"), []byte("PRIVATE"), 0o600); err != nil {
		t.Fatal(err)
	}
	return &Config{Product: "testprod", JobsDir: filepath.Join(d, "jobs"), Dir: filepath.Join(d, "diag"), GID: -1, NoSystemFiles: true,
		Units: []string{"app.service", "db.service"}, Packages: []string{"frr", "open5gs*"},
		Versions:  func(context.Context) map[string]string { return map[string]string{"app": "1.2.3"} },
		Files:     []FileSpec{{Path: cfgFile}, {Path: filepath.Join(d, "tls.key")}, {Path: filepath.Join(d, "missing.conf")}},
		DiskPaths: []string{"/var/lib/app"},
		Collectors: []Collector{{Name: "ha.json", Collect: func(context.Context) ([]byte, error) { return []byte(`{"role":"active","token":"abc"}`), nil }},
			{Name: "bad.json", Collect: func(context.Context) ([]byte, error) { return nil, os.ErrPermission }}},
		Exec: f}
}

func TestBundleContents(t *testing.T) {
	cfg := testCfg(t, bundleFake())
	a := BundleArgs{Note: "case 42"}
	_ = a.Validate()
	man, file, err := cfg.Runner().BuildBundle(context.Background(), cfg, cfg.BundleDir(), "01J00000000000000000000001", a)
	if err != nil {
		t.Fatal(err)
	}
	ms := readTarGz(t, file)
	if ms[len(ms)-1].name != ManifestName {
		t.Fatalf("manifest is not the last member: %s", ms[len(ms)-1].name)
	}
	var names []string
	all := ""
	for _, m := range ms {
		names = append(names, m.name)
		all += m.data
	}
	for _, want := range []string{"system/versions.json", "units/status.txt", "network/addr.txt", "network/route.txt", "disk/df.txt", "disk/du-var_lib_app.txt",
		"product/ha.json", "journal/app.service.log", "journal/db.service.log", "journal/kernel.log"} {
		found := false
		for _, n := range names {
			found = found || n == want
		}
		if !found {
			t.Errorf("missing member %s in %v", want, names)
		}
	}
	var cfgName string
	for _, n := range names {
		if strings.HasPrefix(n, "config/") && strings.HasSuffix(n, "app.yaml") {
			cfgName = n
		}
		if strings.HasSuffix(n, "tls.key") && strings.HasPrefix(n, "config/") {
			t.Errorf("a key file is in the bundle: %s", n)
		}
	}
	if cfgName == "" {
		t.Fatalf("no config member in %v", names)
	}
	if strings.Contains(all, "hunter2") || strings.Contains(all, `"token":"abc"`) || strings.Contains(all, "PRIVATE") {
		t.Error("a secret is in the bundle")
	}
	if !strings.Contains(all, "app.yaml") && !strings.Contains(all, "name: app") {
		t.Error("config content missing")
	}
	var fromTar Manifest
	if err := json.Unmarshal([]byte(ms[len(ms)-1].data), &fromTar); err != nil {
		t.Fatal(err)
	}
	if fromTar.Schema != BundleSchema || fromTar.Product != "testprod" || fromTar.Note != "case 42" || len(fromTar.Entries) != len(man.Entries) {
		t.Errorf("manifest: %+v", fromTar)
	}
	var sawNever, sawMissing, sawBad bool
	for _, e := range man.Entries {
		switch {
		case strings.HasSuffix(e.Name, "tls.key"):
			sawNever = strings.Contains(e.Error, "never")
		case strings.HasSuffix(e.Name, "missing.conf"):
			sawMissing = e.Error != ""
		case e.Name == "product/bad.json":
			sawBad = e.Error != ""
		}
		if e.Error == "" && e.SHA256 == "" {
			t.Errorf("entry without a checksum: %+v", e)
		}
	}
	if !sawNever || !sawMissing || !sawBad {
		t.Errorf("manifest errors: never=%v missing=%v bad=%v", sawNever, sawMissing, sawBad)
	}
	if pk, _ := man.Versions["packages"].(map[string]string); pk["frr"] != "10.1" {
		t.Errorf("packages %v", man.Versions["packages"])
	}
	if st, _ := os.Stat(file); st.Mode().Perm() != 0o640 && st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st.Mode())
	}
}

// The manifest member and the file listing are stable: a golden of the member names.
func TestBundleMemberListGolden(t *testing.T) {
	cfg := testCfg(t, bundleFake())
	cfg.Files = nil
	a := BundleArgs{}
	_ = a.Validate()
	_, file, err := cfg.Runner().BuildBundle(context.Background(), cfg, cfg.BundleDir(), "01J00000000000000000000002", a)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, m := range readTarGz(t, file) {
		names = append(names, m.name)
	}
	got := strings.Join(names, "\n") + "\n"
	const golden = "testdata/bundle-members.golden"
	if *update {
		_ = os.WriteFile(golden, []byte(got), 0o644)
	}
	want, _ := os.ReadFile(golden)
	if got != string(want) {
		t.Errorf("members changed:\n%s", got)
	}
}

func TestBundleSizeCap(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	f := bundleFake()
	// incompressible journal output, a megabyte per unit, so the 4 MiB floor is reached
	oldMin, oldMax := minBundleBytes, memberMax
	minBundleBytes, memberMax = 256<<10, 64<<10
	defer func() { minBundleBytes, memberMax = oldMin, oldMax }()
	rnd := make([]byte, memberMax)
	for i := range rnd {
		rnd[i] = byte('a' + rng.Intn(26))
	}
	f.out["journalctl"] = string(rnd)
	cfg := testCfg(t, f)
	for i := 0; i < 8; i++ {
		cfg.Units = append(cfg.Units, "u"+itoa(i)+".service")
	}
	a := BundleArgs{MaxMB: 4}
	_ = a.Validate()
	a.MaxMB = 0
	man, file, err := cfg.Runner().BuildBundle(context.Background(), cfg, cfg.BundleDir(), "01J00000000000000000000003", a)
	if err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(file)
	if st.Size() > 256<<10 {
		t.Errorf("bundle is %d bytes, cap is 256 KiB", st.Size())
	}
	if man.Complete || len(man.Skipped) == 0 {
		t.Errorf("a capped bundle must say what it skipped: %+v", man.Skipped)
	}
	ms := readTarGz(t, file)
	if ms[len(ms)-1].name != ManifestName {
		t.Error("manifest missing after the cap")
	}
}

func TestBundlePrunesOld(t *testing.T) {
	cfg := testCfg(t, bundleFake())
	a := BundleArgs{NoJournal: true}
	_ = a.Validate()
	for i := 1; i <= 5; i++ {
		id := "01J0000000000000000000000" + itoa(i)
		if _, _, err := cfg.Runner().BuildBundle(context.Background(), cfg, cfg.BundleDir(), id, a); err != nil {
			t.Fatal(err)
		}
	}
	ents, _ := os.ReadDir(cfg.BundleDir())
	if len(ents) != KeepBundles {
		t.Errorf("%d files kept, want %d", len(ents), KeepBundles)
	}
}
