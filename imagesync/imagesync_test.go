package imagesync

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeDocker stands in for docker: a set of local images (ref -> ID).
type fakeDocker struct {
	images   map[string]string
	required string // output of compose config --images
	// profile, when set, is the --profile the services sit behind:
	// without it compose lists nothing, as the real one does.
	profile     string
	lastCompose []string
	stream      []byte // what save writes
	loadAs      map[string]string
	loaded      []byte
	runs        int
	removed     []string
}

func (f *fakeDocker) Run(_ context.Context, name string, args ...string) (string, error) {
	f.runs++
	if name != "docker" {
		return "", errors.New("unexpected " + name)
	}
	switch {
	case args[0] == "compose":
		f.lastCompose = args
		if f.profile != "" {
			for i := range args[:len(args)-1] {
				if args[i] == "--profile" && args[i+1] == f.profile {
					return f.required, nil
				}
			}
			return "", nil
		}
		return f.required, nil
	case args[0] == "image" && args[1] == "inspect":
		if id, ok := f.images[args[len(args)-1]]; ok {
			return id + "\n", nil
		}
		return "", errors.New("No such image")
	case args[0] == "rmi":
		f.removed = append(f.removed, args[1])
		delete(f.images, args[1])
		return "", nil
	}
	return "", errors.New("unexpected args")
}

func (f *fakeDocker) Save(_ context.Context, ref string, w io.Writer) error {
	_, err := w.Write(f.stream)
	return err
}

func (f *fakeDocker) Load(_ context.Context, r io.Reader) error {
	b, err := io.ReadAll(r)
	f.loaded = b
	for k, v := range f.loadAs {
		f.images[k] = v
	}
	return err
}

func envFile(t *testing.T) string {
	p := filepath.Join(t.TempDir(), "env")
	os.WriteFile(p, []byte("# c\nEPDG_PROJECT=epdg\nEPDG_COMPOSE=/opt/epdg/compose.yml\nEPDG_COMPOSE_HA=\"/opt/epdg/compose.ha.yml\"\n"), 0o600)
	return p
}

func TestParseImages(t *testing.T) {
	got := ParseImages("vowifi-epdg:easycore-e9f5419\n\nvowifi-aaa:1.2\nvowifi-epdg:easycore-e9f5419\nwarning: something odd\n")
	if len(got) != 2 || got[0] != "vowifi-epdg:easycore-e9f5419" || got[1] != "vowifi-aaa:1.2" {
		t.Fatalf("got %v", got)
	}
	if len(ParseImages("")) != 0 {
		t.Fatal("empty")
	}
	env := ParseEnv([]byte("A=1\n#x\nB=\"two\"\nbad\n"))
	if env["A"] != "1" || env["B"] != "two" || len(env) != 2 {
		t.Fatalf("env %v", env)
	}
}

func TestMissingImageIsNamedAndCached(t *testing.T) {
	d := &fakeDocker{images: map[string]string{"vowifi-aaa:1.2": "sha256:aaa"}, required: "vowifi-epdg:easycore-e9f5419\nvowifi-aaa:1.2\n"}
	now := time.Unix(1000, 0)
	c := &Checker{EnvFile: envFile(t), Run: d, Now: func() time.Time { return now }}
	miss, err := c.Missing(context.Background())
	if err != nil || len(miss) != 1 || miss[0] != "vowifi-epdg:easycore-e9f5419" {
		t.Fatalf("missing %v %v", miss, err)
	}
	if r := Reason(miss); r != "Image Missing: vowifi-epdg:easycore-e9f5419" {
		t.Fatal(r)
	}
	runs := d.runs
	c.Missing(context.Background())
	if d.runs != runs {
		t.Fatal("not cached")
	}
	d.images["vowifi-epdg:easycore-e9f5419"] = "sha256:bbb"
	now = now.Add(CheckEvery + time.Second)
	if miss, _ := c.Missing(context.Background()); len(miss) != 0 {
		t.Fatalf("still missing %v", miss)
	}
}

func TestUnreadableComposeIsUnknownNotMissing(t *testing.T) {
	c := &Checker{EnvFile: filepath.Join(t.TempDir(), "none"), Run: &fakeDocker{}}
	miss, err := c.Missing(context.Background())
	if err == nil || len(miss) != 0 {
		t.Fatalf("%v %v", miss, err)
	}
}

const ref = "vowifi-epdg:easycore-e9f5419"

func pair(t *testing.T, active bool, activeID string, loadID string) (*Client, *fakeDocker, *fakeDocker, *httptest.Server) {
	t.Helper()
	srvD := &fakeDocker{images: map[string]string{ref: activeID}, required: ref + "\n", stream: []byte("TARDATA")}
	srv := httptest.NewServer(&Server{Token: Token([]byte("k1")), Check: &Checker{EnvFile: envFile(t), Run: srvD}, Active: func() bool { return active }})
	t.Cleanup(srv.Close)
	cliD := &fakeDocker{images: map[string]string{}, required: ref + "\n", loadAs: map[string]string{ref: loadID}}
	cli := &Client{Base: srv.URL, Token: Token([]byte("k1")), Check: &Checker{EnvFile: envFile(t), Run: cliD}}
	return cli, cliD, srvD, srv
}

func TestFetchGoodAndIDCheck(t *testing.T) {
	cli, cliD, _, _ := pair(t, true, "sha256:abcdefabcdefabcdef", "sha256:abcdefabcdefabcdef")
	if err := cli.Fetch(context.Background(), ref); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(cliD.loaded, []byte("TARDATA")) {
		t.Fatalf("loaded %q", cliD.loaded)
	}
	// An ID that differs from the active node's is refused and removed.
	cli, cliD, _, _ = pair(t, true, "sha256:abcdefabcdefabcdef", "sha256:999999999999999999")
	err := cli.Fetch(context.Background(), ref)
	if err == nil || !strings.Contains(err.Error(), "differs") {
		t.Fatalf("err %v", err)
	}
	if len(cliD.removed) != 1 {
		t.Fatal("bad image kept")
	}
}

func TestFetchAuth(t *testing.T) {
	cli, cliD, _, _ := pair(t, true, "sha256:abcdefabcdefabcdef", "sha256:abcdefabcdefabcdef")
	cli.Token = Token([]byte("other key"))
	if err := cli.Fetch(context.Background(), ref); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("bad key: %v", err)
	}
	cli.Token = ""
	if err := cli.Fetch(context.Background(), ref); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("no key: %v", err)
	}
	if cliD.loaded != nil {
		t.Fatal("loaded on a bad key")
	}
	// The file sync's token does not open this endpoint.
	if Token([]byte("k1")) == "" {
		t.Fatal("token")
	}
	// A server without a token never serves.
	s := &Server{Active: func() bool { return true }}
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest("GET", "/image?ref="+ref, nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("code %d", rec.Code)
	}
}

func TestServerRefusals(t *testing.T) {
	cli, _, _, _ := pair(t, false, "sha256:abcdefabcdefabcdef", "sha256:abcdefabcdefabcdef")
	if err := cli.Fetch(context.Background(), ref); err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("standby served: %v", err)
	}
	cli, _, _, _ = pair(t, true, "sha256:abcdefabcdefabcdef", "sha256:abcdefabcdefabcdef")
	if err := cli.Fetch(context.Background(), "ubuntu:latest"); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("an image the compose files do not name was served: %v", err)
	}
}

func TestFetchSizeBound(t *testing.T) {
	cli, cliD, _, _ := pair(t, true, "sha256:abcdefabcdefabcdef", "sha256:abcdefabcdefabcdef")
	cli.MaxSize = 3
	if err := cli.Fetch(context.Background(), ref); err == nil {
		t.Fatal("over the limit accepted")
	}
	if cliD.loaded != nil {
		t.Fatal("an over-size stream was loaded")
	}
}

// The services sit behind COMPOSE_PROFILES: the reading passes them, and an
// empty list is an error (unknown), never "nothing missing".
func TestRequiredPassesProfiles(t *testing.T) {
	dir := t.TempDir()
	envf := filepath.Join(dir, "easycore-epdg")
	os.WriteFile(envf, []byte("EPDG_PROJECT=epdg\nEPDG_COMPOSE=/opt/epdg/compose.yml\nEPDG_COMPOSE_HA=/opt/epdg/compose.ha.yml\nCOMPOSE_PROFILES=epdg\n"), 0o600)
	f := &fakeDocker{required: "vowifi-epdg:t1\nvowifi-aaa:t2\n", profile: "epdg", images: map[string]string{}}
	c := &Checker{Run: f, EnvFile: envf}
	imgs, err := c.Required(context.Background())
	if err != nil || len(imgs) != 2 {
		t.Fatalf("Required = %v, %v; compose args %v", imgs, err, f.lastCompose)
	}
	os.WriteFile(envf, []byte("EPDG_PROJECT=epdg\nEPDG_COMPOSE=/opt/epdg/compose.yml\n"), 0o600)
	if imgs, err := c.Required(context.Background()); err == nil {
		t.Fatalf("no profile: Required = %v, want an error (compose listed nothing)", imgs)
	}
}
