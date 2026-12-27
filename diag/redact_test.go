package diag

import (
	"flag"
	"os"
	"regexp"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite the golden files")

func TestRedactGolden(t *testing.T) {
	in, err := os.ReadFile("testdata/secrets.in")
	if err != nil {
		t.Fatal(err)
	}
	got := NewRedactor("test").Redact("x.conf", in)
	if *update {
		if err := os.WriteFile("testdata/secrets.golden", got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile("testdata/secrets.golden")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Errorf("redaction changed:\n%s", got)
	}
	for _, leak := range []string{"s3cr3t", "hunter2", "abcdef123456", "topsecretvalue", "12345678", "eyJhbGci", "abc.def", "sharedvalue",
		"465B5CE8", "E8ED289D", "public-ro", "secretbytes", "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"} {
		if strings.Contains(string(got), leak) {
			t.Errorf("leaked %q", leak)
		}
	}
	for _, keep := range []string{"nothing to hide here", "10.0.0.1", "keepalive: 5", "BEGIN CERTIFICATE"} {
		if !strings.Contains(string(got), keep) {
			t.Errorf("over-redacted: lost %q", keep)
		}
	}
}

func TestProductRulesAndChain(t *testing.T) {
	r := NewRedactor("p", Rule{regexp.MustCompile(`imsi-\d+`), "imsi-***"})
	if got := RedactString(r, "x", "attach imsi-001010000000001 password=x"); strings.Contains(got, "0010100") || strings.Contains(got, "=x") {
		t.Errorf("%s", got)
	}
	if RedactString(nil, "x", "token=abc") == "token=abc" {
		t.Error("nil redactor does not redact")
	}
}

func TestNeverFile(t *testing.T) {
	for _, p := range []string{"/etc/x/tls.key", "/etc/x/kek.cred", "/home/u/id_rsa", "/var/lib/a/b.sqlite"} {
		if !neverFile(p) {
			t.Errorf("%s allowed", p)
		}
	}
	if neverFile("/etc/x/app.yaml") {
		t.Error("yaml refused")
	}
}
