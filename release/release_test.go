package release

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type tf struct {
	name string
	body string
	typ  byte
	link string
}

func sha(b string) string { s := sha256.Sum256([]byte(b)); return hex.EncodeToString(s[:]) }

func goodManifest(version string, files map[string]string) Manifest {
	m := Manifest{Product: "easyims", Version: version, BuiltAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
		Offline: true, StandbyCompatible: Range{1, 3}, Schema: Schema{3}}
	for p, b := range files {
		m.Files = append(m.Files, File{Path: p, SHA256: sha(b), Size: int64(len(b))})
	}
	return m
}

func buildTar(t *testing.T, entries []tf) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		typ := e.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		h := &tar.Header{Name: e.name, Typeflag: typ, Mode: 0o644, Size: int64(len(e.body)), Linkname: e.link}
		if typ != tar.TypeReg {
			h.Size = 0
		}
		if typ == tar.TypeDir {
			h.Mode = 0o755
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if typ == tar.TypeReg {
			tw.Write([]byte(e.body))
		}
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

type fixture struct {
	tarball []byte
	pub     ed25519.PublicKey
	sigRaw  []byte
	mj      []byte
}

// release builds a signed tarball with payload files.
func release(t *testing.T, prefix string, files map[string]string) fixture {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	m := goodManifest("1.2.0", files)
	mj, _ := json.Marshal(m)
	sig := ed25519.Sign(priv, mj)
	es := []tf{{name: prefix + ManifestName, body: string(mj)}, {name: prefix + SignatureName, body: string(sig)}}
	for p, b := range files {
		es = append(es, tf{name: prefix + p, body: b})
	}
	return fixture{buildTar(t, es), pub, sig, mj}
}

func receive(t *testing.T, b []byte) *Received {
	t.Helper()
	r, err := Receive(bytes.NewReader(b), filepath.Join(tempDir(t), "up"), 0, -1)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func ring(t *testing.T, pub ed25519.PublicKey) *Keyring {
	k := NewKeyring()
	if err := k.Add("org", pub); err != nil {
		t.Fatal(err)
	}
	return k
}

var payload = map[string]string{"install.sh": "#!/bin/sh\n", "bin/app": "binary", "share/a.txt": "a"}

func TestStageSigned(t *testing.T) {
	for _, prefix := range []string{"", "easyims-1.2.0/"} {
		fx := release(t, prefix, payload)
		root := tempDir(t)
		st, err := Stage(receive(t, fx.tarball), root, Policy{Keys: ring(t, fx.pub)}, Limits{})
		if err != nil {
			t.Fatalf("prefix %q: %v", prefix, err)
		}
		if st.SignedBy != "org" || st.Pinned || st.Dir != filepath.Join(root, "1.2.0") {
			t.Fatalf("%+v", st)
		}
		b, err := os.ReadFile(filepath.Join(st.Dir, "bin/app"))
		if err != nil || string(b) != "binary" {
			t.Fatal(err, b)
		}
		fi, _ := os.Stat(filepath.Join(st.Dir, "bin/app"))
		if fi.Mode().Perm()&0o222 != 0 {
			t.Fatal("staged file is writable")
		}
		if _, err := os.Stat(filepath.Join(st.Dir, ManifestName)); err != nil {
			t.Fatal(err)
		}
		// Again: the version is taken.
		if _, err := Stage(receive(t, fx.tarball), root, Policy{Keys: ring(t, fx.pub)}, Limits{}); !errors.Is(err, ErrExists) {
			t.Fatalf("second stage: %v", err)
		}
		left, _ := filepath.Glob(filepath.Join(root, ".stage-*"))
		if len(left) != 0 {
			t.Fatal("temp dir left", left)
		}
		if err := removeAll(root); err != nil {
			t.Fatal(err)
		}
	}
}

func TestStageTrustFailures(t *testing.T) {
	fx := release(t, "", payload)
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	rcv := receive(t, fx.tarball)
	cases := []struct {
		name string
		pol  Policy
		want error
	}{
		{"wrong key", Policy{Keys: ring(t, other)}, ErrBadSignature},
		{"empty keyring", Policy{Keys: NewKeyring()}, ErrBadSignature},
		{"nil keyring", Policy{}, ErrBadSignature},
		{"pin mismatch", Policy{Keys: ring(t, fx.pub), PinnedSHA256: strings.Repeat("0", 64)}, ErrSHAMismatch},
		{"header sig wrong", Policy{Keys: ring(t, fx.pub), Signature: make([]byte, 64)}, ErrBadSignature},
	}
	for _, c := range cases {
		root := tempDir(t)
		_, err := Stage(rcv, root, c.pol, Limits{})
		if !errors.Is(err, c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
		if ents, _ := os.ReadDir(root); len(ents) != 0 {
			t.Errorf("%s: left %v", c.name, ents)
		}
	}
	// A header signature that is right wins over a bad one in the tarball.
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	good := ed25519.Sign(priv, fx.mj)
	st, err := Stage(rcv, tempDir(t), Policy{Keys: ring(t, pub), Signature: []byte(base64.StdEncoding.EncodeToString(good))}, Limits{})
	if err != nil || st.SignedBy != "org" {
		t.Fatal(err)
	}
}

func TestStagePinnedAndUnsigned(t *testing.T) {
	m := goodManifest("2.0.0", payload)
	mj, _ := json.Marshal(m)
	es := []tf{{name: ManifestName, body: string(mj)}}
	for p, b := range payload {
		es = append(es, tf{name: p, body: b})
	}
	rcv := receive(t, buildTar(t, es))
	if _, err := Stage(rcv, tempDir(t), Policy{Keys: NewKeyring()}, Limits{}); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("unsigned, no pin: %v", err)
	}
	st, err := Stage(rcv, tempDir(t), Policy{PinnedSHA256: strings.ToUpper(rcv.SHA256)}, Limits{})
	if err != nil || !st.Pinned || st.SignedBy != "" {
		t.Fatalf("%+v %v", st, err)
	}
}

func TestTamperedManifest(t *testing.T) {
	fx := release(t, "", payload)
	// Edit the manifest after signing: the version.
	mj := bytes.Replace(fx.mj, []byte(`"1.2.0"`), []byte(`"9.9.9"`), 1)
	es := []tf{{name: ManifestName, body: string(mj)}, {name: SignatureName, body: string(fx.sigRaw)}}
	for p, b := range payload {
		es = append(es, tf{name: p, body: b})
	}
	_, err := Stage(receive(t, buildTar(t, es)), tempDir(t), Policy{Keys: ring(t, fx.pub)}, Limits{})
	if !errors.Is(err, ErrBadSignature) {
		t.Fatal(err)
	}
}

func TestTamperedPayload(t *testing.T) {
	fx := release(t, "", payload)
	es := []tf{{name: ManifestName, body: string(fx.mj)}, {name: SignatureName, body: string(fx.sigRaw)}}
	for p, b := range payload {
		if p == "bin/app" {
			b = "evil"
		}
		es = append(es, tf{name: p, body: b})
	}
	root := tempDir(t)
	_, err := Stage(receive(t, buildTar(t, es)), root, Policy{Keys: ring(t, fx.pub)}, Limits{})
	if !errors.Is(err, ErrBadArchive) || !strings.Contains(err.Error(), "bin/app") {
		t.Fatal(err)
	}
	if ents, _ := os.ReadDir(root); len(ents) != 0 {
		t.Fatalf("left behind: %v", ents)
	}
}

func TestMissingAndExtraFiles(t *testing.T) {
	fx := release(t, "", payload)
	base := []tf{{name: ManifestName, body: string(fx.mj)}, {name: SignatureName, body: string(fx.sigRaw)}}
	missing := append([]tf{}, base...)
	missing = append(missing, tf{name: "install.sh", body: payload["install.sh"]}, tf{name: "bin/app", body: payload["bin/app"]})
	extra := append([]tf{}, base...)
	for p, b := range payload {
		extra = append(extra, tf{name: p, body: b})
	}
	extra = append(extra, tf{name: "extra.sh", body: "x"})
	for name, es := range map[string][]tf{"missing": missing, "extra": extra} {
		_, err := Stage(receive(t, buildTar(t, es)), tempDir(t), Policy{Keys: ring(t, fx.pub)}, Limits{})
		if !errors.Is(err, ErrBadArchive) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestPathTraversalAndLinks(t *testing.T) {
	fx := release(t, "", payload)
	head := []tf{{name: ManifestName, body: string(fx.mj)}, {name: SignatureName, body: string(fx.sigRaw)}}
	for p, b := range payload {
		head = append(head, tf{name: p, body: b})
	}
	bad := map[string]tf{
		"dotdot":    {name: "../escape", body: "x"},
		"nested":    {name: "a/../../escape", body: "x"},
		"absolute":  {name: "/etc/passwd", body: "x"},
		"symlink":   {name: "link", typ: tar.TypeSymlink, link: "/etc"},
		"hardlink":  {name: "hl", typ: tar.TypeLink, link: "bin/app"},
		"fifo":      {name: "pipe", typ: tar.TypeFifo},
		"backslash": {name: `a\..\b`, body: "x"},
	}
	for name, e := range bad {
		root := tempDir(t)
		es := append(append([]tf{}, head...), e)
		_, err := Stage(receive(t, buildTar(t, es)), root, Policy{Keys: ring(t, fx.pub)}, Limits{})
		if !errors.Is(err, ErrBadArchive) {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := os.Stat(filepath.Join(filepath.Dir(root), "escape")); err == nil {
			t.Errorf("%s: escaped", name)
		}
		if ents, _ := os.ReadDir(root); len(ents) != 0 {
			t.Errorf("%s: left %v", name, ents)
		}
	}
}

func TestManifestPathTraversal(t *testing.T) {
	for _, p := range []string{"../x", "/abs", "a//b", "a/./b", "a/..", "", "a\\b", "release.json"} {
		m := goodManifest("1.0.0", map[string]string{"ok": "x"})
		m.Files[0].Path = p
		if err := m.Validate(); err == nil {
			t.Errorf("path %q accepted", p)
		}
	}
}

func TestLimits(t *testing.T) {
	fx := release(t, "", payload)
	_, err := Stage(receive(t, fx.tarball), tempDir(t), Policy{Keys: ring(t, fx.pub)}, Limits{MaxFiles: 2})
	if !errors.Is(err, ErrBadArchive) {
		t.Fatal(err)
	}
	_, err = Stage(receive(t, fx.tarball), tempDir(t), Policy{Keys: ring(t, fx.pub)}, Limits{MaxBytes: 5})
	if !errors.Is(err, ErrBadArchive) {
		t.Fatal(err)
	}
}

func TestReceiveCap(t *testing.T) {
	dir := filepath.Join(tempDir(t), "up")
	if _, err := Receive(strings.NewReader(strings.Repeat("x", 101)), dir, 100, -1); !errors.Is(err, ErrTooLarge) {
		t.Fatal(err)
	}
	if _, err := Receive(strings.NewReader("x"), dir, 100, 101); !errors.Is(err, ErrTooLarge) {
		t.Fatal("declared length")
	}
	// An endless stream stops at the cap and leaves nothing.
	if _, err := Receive(zeros{}, dir, 1<<16, -1); !errors.Is(err, ErrTooLarge) {
		t.Fatal(err)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Fatalf("left %v", ents)
	}
	if _, err := Receive(strings.NewReader(""), dir, 100, -1); err == nil {
		t.Fatal("empty accepted")
	}
	r, err := Receive(strings.NewReader(strings.Repeat("x", 100)), dir, 100, 100)
	if err != nil || r.Size != 100 || r.SHA256 != sha(strings.Repeat("x", 100)) {
		t.Fatal(err, r)
	}
}

type zeros struct{}

func (zeros) Read(p []byte) (int, error) { return len(p), nil }

func TestKeyringFormats(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	dir := tempDir(t)
	os.WriteFile(filepath.Join(dir, "a.pub"), []byte(base64.StdEncoding.EncodeToString(pub)+" org key\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "b.pub"), []byte(hex.EncodeToString(pub)), 0o644)
	os.WriteFile(filepath.Join(dir, "ignored.txt"), []byte("junk"), 0o644)
	k, err := LoadDir(dir)
	if err != nil || k.Len() != 2 {
		t.Fatal(err, k.Len())
	}
	name, err := k.Verify([]byte("m"), ed25519.Sign(priv, []byte("m")))
	if err != nil || name != "a" {
		t.Fatal(name, err)
	}
	if _, err := k.Verify([]byte("m2"), ed25519.Sign(priv, []byte("m"))); err == nil {
		t.Fatal("wrong message verified")
	}
	os.WriteFile(filepath.Join(dir, "c.pub"), []byte("nonsense"), 0o644)
	if _, err := LoadDir(dir); err == nil {
		t.Fatal("bad key file accepted")
	}
	if k, err := LoadDir(filepath.Join(dir, "none")); err != nil || k.Len() != 0 {
		t.Fatal("missing dir")
	}
	if Fingerprint(pub) == "" {
		t.Fatal()
	}
}

func TestManifestParse(t *testing.T) {
	m := goodManifest("1.0.0", payload)
	b, _ := json.Marshal(m)
	if _, err := ParseManifest(b); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseManifest(append(b, []byte(`{}`)...)); err == nil {
		t.Fatal("trailing data")
	}
	if _, err := ParseManifest([]byte(strings.Replace(string(b), `"offline"`, `"bogus":1,"offline"`, 1))); err == nil {
		t.Fatal("unknown field")
	}
	for _, mut := range []func(*Manifest){
		func(m *Manifest) { m.Product = "Bad Name" },
		func(m *Manifest) { m.Version = "../1" },
		func(m *Manifest) { m.PairOrder = "random" },
		func(m *Manifest) { m.Files = nil },
		func(m *Manifest) { m.Files[0].SHA256 = "abc" },
		func(m *Manifest) { m.Files = append(m.Files, m.Files[0]) },
		func(m *Manifest) { m.StandbyCompatible = Range{3, 1} },
	} {
		m := goodManifest("1.0.0", payload)
		mut(&m)
		if m.Validate() == nil {
			t.Error("accepted bad manifest")
		}
	}
}

func TestCompareAndInstallable(t *testing.T) {
	order := []string{"0.9.0", "1.0.0-rc.1", "1.0.0-rc.2", "1.0.0-rc.10", "1.0.0", "v1.0.1", "1.2.0", "1.10.0", "2.0.0"}
	for i := range order {
		for j := range order {
			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			if got := Compare(order[i], order[j]); got != want {
				t.Errorf("Compare(%s,%s)=%d want %d", order[i], order[j], got, want)
			}
		}
	}
	// git describe builds come after their tag, by commit count, whatever the count's width.
	builds := []string{"v0.1.0", "v0.1.0-9-g1234abc", "v0.1.0-99-gabcdef0", "v0.1.0-100-g0fedcba-dirty", "v0.1.0-325-gc949518", "v0.2.0-rc.1", "v0.2.0", "v0.2.0-1-g1111111"}
	for i := 1; i < len(builds); i++ {
		if Compare(builds[i-1], builds[i]) != -1 || Compare(builds[i], builds[i-1]) != 1 {
			t.Errorf("want %s < %s", builds[i-1], builds[i])
		}
		if err := ValidVersion(builds[i]); err != nil {
			t.Error(err)
		}
	}
	if Compare("1.0.0+a", "1.0.0+b") != 0 {
		t.Error("build metadata")
	}
	m := goodManifest("1.5.0", payload)
	m.MinUpgradeFrom = "1.2.0"
	if err := m.CheckInstallable("easyims", "1.3.0", false); err != nil {
		t.Error(err)
	}
	for _, c := range []struct{ prod, cur string }{{"easydns", "1.3.0"}, {"easyims", "1.1.0"}, {"easyims", "1.5.0"}, {"easyims", "1.6.0"}} {
		if m.CheckInstallable(c.prod, c.cur, false) == nil {
			t.Errorf("%v accepted", c)
		}
	}
	if err := m.CheckInstallable("easyims", "1.6.0", true); err != nil {
		t.Error("downgrade allowed:", err)
	}
	if err := m.CheckInstallable("easyims", "dev", false); err != nil {
		t.Error(err)
	}
}

func TestStore(t *testing.T) {
	s := &Store{Root: filepath.Join(tempDir(t), "releases")}
	fx := release(t, "", payload)
	st, err := Stage(receive(t, fx.tarball), s.Root, Policy{Keys: ring(t, fx.pub)}, Limits{})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.RecordStaged(st); err != nil {
		t.Fatal(err)
	}
	l, _ := s.List()
	if len(l) != 1 || l[0].Status != StatusStaged || l[0].SignedBy != "org" || l[0].Manifest == nil {
		t.Fatalf("%+v", l)
	}
	if _, err := s.RollbackTarget(); !errors.Is(err, ErrNoPrev) {
		t.Fatal(err)
	}
	if err := s.MarkInstalled("9.9.9"); !errors.Is(err, ErrNotStaged) {
		t.Fatal(err)
	}
	if err := s.MarkInstalled("1.2.0"); err != nil {
		t.Fatal(err)
	}
	// Fake a second release dir.
	d2 := filepath.Join(s.Root, "1.3.0")
	os.MkdirAll(d2, 0o755)
	m2 := goodManifest("1.3.0", payload)
	b, _ := json.Marshal(m2)
	os.WriteFile(filepath.Join(d2, ManifestName), b, 0o644)
	if err := s.MarkInstalled("1.3.0"); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkInstalled("1.3.0"); err != nil {
		t.Fatal(err)
	}
	stt, _ := s.State()
	if stt.Installed != "1.3.0" || stt.Previous != "1.2.0" {
		t.Fatalf("%+v", stt)
	}
	if err := s.Delete("1.2.0"); !errors.Is(err, ErrInUse) {
		t.Fatal(err)
	}
	if err := s.Delete("1.3.0"); !errors.Is(err, ErrInUse) {
		t.Fatal(err)
	}
	if to, err := s.RollbackTarget(); err != nil || to != "1.2.0" {
		t.Fatal(to, err)
	}
	if err := s.MarkRolledBack("1.2.0"); err != nil {
		t.Fatal(err)
	}
	stt, _ = s.State()
	if stt.Installed != "1.2.0" || stt.Previous != "1.3.0" {
		t.Fatalf("%+v", stt)
	}
	if err := s.MarkRolledBack("1.2.0"); err == nil {
		t.Fatal("rolled back to the installed one")
	}
	// A staged third release can be deleted; traversal names cannot.
	d3 := filepath.Join(s.Root, "1.4.0")
	os.MkdirAll(d3, 0o755)
	if err := s.Delete("1.4.0"); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete("1.4.0"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if err := s.Delete("../x"); err == nil {
		t.Fatal("traversal")
	}
	l, _ = s.List()
	if len(l) != 2 || l[0].Version != "1.3.0" || l[0].Status != StatusPrevious || l[1].Status != StatusInstalled {
		t.Fatalf("%+v", l)
	}
	// Delete a locked, staged tree.
	s2 := &Store{Root: s.Root}
	if _, err := s2.State(); err != nil {
		t.Fatal(err)
	}
}

func TestDeleteLockedTree(t *testing.T) {
	s := &Store{Root: tempDir(t)}
	fx := release(t, "", payload)
	if _, err := Stage(receive(t, fx.tarball), s.Root, Policy{Keys: ring(t, fx.pub)}, Limits{}); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete("1.2.0"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(s.Root, "1.2.0")); err == nil {
		t.Fatal("still there")
	}
}

// tempDir is t.TempDir for trees Stage makes read-only: it makes them
// writable again before the testing package removes them, which a non-root
// user (CI) otherwise cannot.
func tempDir(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	t.Cleanup(func() {
		_ = filepath.WalkDir(d, func(p string, e fs.DirEntry, err error) error {
			if err == nil && e.IsDir() {
				_ = os.Chmod(p, 0o755)
			}
			return nil
		})
	})
	return d
}

func TestStateFileWorldReadable(t *testing.T) {
	s := &Store{Root: filepath.Join(tempDir(t), "releases")}
	if err := s.save(State{}); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(s.statePath())
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != 0o644 {
		t.Fatalf("state.json mode = %o, want 644", got)
	}
}
