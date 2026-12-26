package ownerclaim

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var preInfo = PreseedInfo{Manager: PreseedManager{Name: "EasyManager", URL: "https://manager.example"}, CallerAddresses: []string{"198.51.100.0/24"}}

func preseedOffer(t *testing.T, sp Spec, secret []byte) *Offer {
	t.Helper()
	p, err := sp.NewPreseed(secret, preInfo, t0, 0)
	if err != nil {
		t.Fatal(err)
	}
	o, err := sp.NewPreseedOffer(p, netip.MustParseAddrPort("192.0.2.10:443"), fpA, t0)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func TestPreseedClaim(t *testing.T) {
	for _, sp := range Specs {
		t.Run(sp.Product, func(t *testing.T) {
			secret := NewSecret()
			o := preseedOffer(t, sp, secret)
			if o.Code() != "" || !o.Preseeded() || o.Secret != nil {
				t.Fatal("a preseed offer has no code and no secret")
			}
			c, err := sp.NewPreseedClaimer(secret)
			if err != nil {
				t.Fatal(err)
			}
			h := c.Hello(core, t0)
			hr, err := o.AcceptHello(h, NodeInfo{InstanceID: "n-1"}, t0)
			if err != nil {
				t.Fatal(err)
			}
			if hr.Node.Fingerprint != fpA {
				t.Errorf("hello reply fingerprint %q", hr.Node.Fingerprint)
			}
			if _, err := c.Claim(h, hr, owner(), t0); err == nil {
				t.Error("claim before the reply was checked")
			}
			if err := c.CheckHelloReply(h, hr); err != nil {
				t.Fatal(err)
			}
			if c.NodeFingerprint() != fpA {
				t.Errorf("learnt %q", c.NodeFingerprint())
			}
			cl, err := c.Claim(h, hr, owner(), t0)
			if err != nil {
				t.Fatal(err)
			}
			acc, err := o.AcceptClaim(cl, t0)
			if err != nil {
				t.Fatal(err)
			}
			o.MarkUsed(t0)
			r, err := acc.Reply("tok_secret", "pfx", "acct", NodeInfo{})
			if err != nil {
				t.Fatal(err)
			}
			if tok, err := c.OpenClaimReply(cl, r); err != nil || tok != "tok_secret" {
				t.Fatalf("%q %v", tok, err)
			}
			if _, err := o.AcceptHello(c.Hello(core, t0), NodeInfo{}, t0); !errors.Is(err, ErrUsed) {
				t.Errorf("a used preseed takes another hello: %v", err)
			}
		})
	}
}

func TestPreseedRefusals(t *testing.T) {
	sp := EasyIMS
	secret := NewSecret()
	o := preseedOffer(t, sp, secret)
	// A wrong secret is a bad proof and burns the offer.
	bad, _ := sp.NewPreseedClaimer(NewSecret())
	for i := 0; i < MaxFailures; i++ {
		if _, err := o.AcceptHello(bad.Hello(core, t0), NodeInfo{}, t0); !errors.Is(err, ErrBadProof) {
			t.Fatalf("%d: %v", i, err)
		}
	}
	if err := o.Open(t0); !errors.Is(err, ErrBurnt) {
		t.Errorf("not burnt: %v", err)
	}
	// Expiry: the preseed lives 2 hours, not the code's hour.
	o = preseedOffer(t, sp, secret)
	good, _ := sp.NewPreseedClaimer(secret)
	if _, err := o.AcceptHello(good.Hello(core, t0.Add(90*time.Minute)), NodeInfo{}, t0.Add(90*time.Minute)); err != nil {
		t.Errorf("valid at 90 minutes: %v", err)
	}
	late := t0.Add(2*time.Hour + time.Second)
	if _, err := o.AcceptHello(good.Hello(core, late), NodeInfo{}, late); !errors.Is(err, ErrExpired) {
		t.Errorf("valid at 2 h 1 s: %v", err)
	}
	// Another product's secret and keys do not open it.
	o = preseedOffer(t, sp, secret)
	other, _ := EasyOpen5GS.NewPreseedClaimer(secret)
	h := other.Hello(core, t0)
	h.Product = sp.Product
	if _, err := o.AcceptHello(h, NodeInfo{}, t0); !errors.Is(err, ErrBadProof) {
		t.Errorf("another product's keys: %v", err)
	}
	// An ordinary code's secret is not a preseed secret, and a preseed
	// verifier is no code.
	n := newOffer(t, sp)
	pc, _ := sp.NewPreseedClaimer(n.Secret)
	if _, err := n.AcceptHello(pc.Hello(core, t0), NodeInfo{}, t0); !errors.Is(err, ErrBadProof) {
		t.Errorf("preseed claimer at a coded offer: %v", err)
	}
	// A claimer that was told another fingerprint in the reply fails: a
	// tampered fingerprint breaks the MAC.
	o = preseedOffer(t, sp, secret)
	c, _ := sp.NewPreseedClaimer(secret)
	h = c.Hello(core, t0)
	hr, _ := o.AcceptHello(h, NodeInfo{}, t0)
	hr.Node.Fingerprint = strings.Repeat("11:", 31) + "11"
	if err := c.CheckHelloReply(h, hr); !errors.Is(err, ErrBadProof) {
		t.Errorf("tampered fingerprint: %v", err)
	}
}

func TestPreseedFile(t *testing.T) {
	sp := EasyDNS
	secret := NewSecret()
	p, err := sp.NewPreseed(secret, preInfo, t0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !p.NotAfter.Equal(t0.Add(2 * time.Hour)) {
		t.Error(p.NotAfter)
	}
	b, _ := p.Marshal()
	if strings.Contains(string(b), b64(secret)) {
		t.Fatal("the preseed holds the secret")
	}
	v, _ := sp.PreseedVerifier(secret)
	if len(v) != 32 || string(v) == string(secret) {
		t.Fatal("verifier")
	}
	if _, err := sp.ParsePreseed(b, t0.Add(time.Hour)); err != nil {
		t.Error(err)
	}
	if _, err := sp.ParsePreseed(b, t0.Add(3*time.Hour)); !errors.Is(err, ErrPreseedExpired) {
		t.Errorf("expired: %v", err)
	}
	if _, err := EasyIMS.ParsePreseed(b, t0); !errors.Is(err, ErrPreseedFormat) {
		t.Errorf("another product: %v", err)
	}
	if _, err := sp.NewPreseed(secret, preInfo, t0, 3*time.Hour); err == nil {
		t.Error("ttl over 2 h")
	}
	// A hand-made preseed valid for a day is refused.
	long := p
	long.NotAfter = t0.Add(24 * time.Hour)
	lb, _ := json.Marshal(long)
	if _, err := sp.ParsePreseed(lb, t0); !errors.Is(err, ErrPreseedFormat) {
		t.Errorf("long preseed: %v", err)
	}
	for _, junk := range []string{"", "{", `{"v":1,"product":"easydns","verifier":"AAAA","not_after":"2030-01-01T00:00:00Z"}`} {
		if _, err := sp.ParsePreseed([]byte(junk), t0); err == nil {
			t.Errorf("%q accepted", junk)
		}
	}
}

func TestTakePreseedShreds(t *testing.T) {
	sp := EasyOpen5GS
	dir := t.TempDir()
	path := filepath.Join(dir, "owner-preseed.json")
	copyPath := filepath.Join(dir, "user-data.txt.1")
	ap := netip.MustParseAddrPort("192.0.2.10:443")
	if o, err := sp.TakePreseed(path, nil, ap, fpA, t0); o != nil || err != nil {
		t.Fatalf("no preseed: %v %v", o, err)
	}
	p, _ := sp.NewPreseed(NewSecret(), preInfo, t0, 0)
	b, _ := p.Marshal()
	for _, f := range []string{path, copyPath} {
		if err := os.WriteFile(f, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	o, err := sp.TakePreseed(path, []string{filepath.Join(dir, "user-data.txt*")}, ap, fpA, t0.Add(time.Minute))
	if err != nil || o == nil || !o.Preseeded() || o.Fingerprint != fpA {
		t.Fatalf("%+v %v", o, err)
	}
	for _, f := range []string{path, copyPath} {
		if _, err := os.Stat(f); !os.IsNotExist(err) {
			t.Errorf("%s survived", f)
		}
	}
	// An expired preseed is refused and shredded all the same.
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if o, err := sp.TakePreseed(path, nil, ap, fpA, t0.Add(5*time.Hour)); o != nil || !errors.Is(err, ErrPreseedExpired) {
		t.Errorf("expired: %v %v", o, err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Error("expired preseed survived")
	}
}

func TestShredOverwrites(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "x")
	if err := os.WriteFile(f, []byte("secret-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Keep a handle open to see the overwritten bytes after the unlink.
	h, err := os.Open(f)
	if err != nil {
		t.Fatal(err)
	}
	defer h.Close()
	if err := Shred(f, filepath.Join(dir, "none*")); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 13)
	if _, err := h.Read(b); err != nil || strings.Trim(string(b), "\x00") != "" {
		t.Errorf("not overwritten: %q %v", b, err)
	}
}

func TestCallerAllowed(t *testing.T) {
	o := preseedOffer(t, EasyIMS, NewSecret())
	for ip, want := range map[string]bool{"198.51.100.7": true, "203.0.113.1": false, "junk": false} {
		if o.CallerAllowed(ip) != want {
			t.Errorf("%s", ip)
		}
	}
	if !newOffer(t, EasyIMS).CallerAllowed("203.0.113.1") {
		t.Error("an ordinary offer has no restriction")
	}
}

// TestPreseedOverHTTPS runs the whole claim over TLS: the claimer knows
// the secret and the address only, learns the pin from the reply, and the
// result carries it.
func TestPreseedOverHTTPS(t *testing.T) {
	sp := EasyIMS
	secret := NewSecret()
	var o *Offer
	mux := http.NewServeMux()
	self := NodeInfo{InstanceID: "n-1", Hostname: "n1"}
	mux.HandleFunc(sp.PathHello, func(w http.ResponseWriter, r *http.Request) {
		var h Hello
		_ = json.NewDecoder(r.Body).Decode(&h)
		hr, err := o.AcceptHello(h, self, time.Now())
		if err != nil {
			http.Error(w, `{"code":"owner.bad_proof"}`, http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(hr)
	})
	mux.HandleFunc(sp.PathClaim, func(w http.ResponseWriter, r *http.Request) {
		var c Claim
		_ = json.NewDecoder(r.Body).Decode(&c)
		acc, err := o.AcceptClaim(c, time.Now())
		if err != nil {
			http.Error(w, `{"code":"owner.bad_proof"}`, http.StatusForbidden)
			return
		}
		o.MarkUsed(time.Now())
		rep, _ := acc.Reply("eims_tok", "pfx", "acct", self)
		_ = json.NewEncoder(w).Encode(rep)
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	fp := Fingerprint(srv.Certificate().Raw)
	p, _ := sp.NewPreseed(secret, preInfo, time.Now(), 0)
	var err error
	o, err = sp.NewPreseedOffer(p, netip.MustParseAddrPort(strings.TrimPrefix(srv.URL, "https://")), fp, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cl, err := sp.NewPreseedClient(secret, srv.URL, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	res, err := cl.Claim(context.Background(), core, owner())
	if err != nil {
		t.Fatal(err)
	}
	if res.Token != "eims_tok" || res.Node.Fingerprint != fp {
		t.Errorf("%+v", res)
	}
	// A reply that names another certificate than the connection's is
	// refused (the secret and the caller address, not the pin, protect
	// against someone who read the seed).
	o2, _ := sp.NewPreseedOffer(p, netip.MustParseAddrPort("192.0.2.10:443"), fpA, time.Now())
	o = o2 // answers with fpA, but the connection's certificate is the server's
	cl2, _ := sp.NewPreseedClient(secret, srv.URL, 5*time.Second)
	if _, err := cl2.Claim(context.Background(), core, owner()); !sp.IsFingerprintError(err) {
		t.Errorf("a reply naming another certificate: %v", err)
	}
}

// TestPreseedKeysAreSeparate pins that the preseed and code keys never
// coincide for the same bytes.
func TestPreseedKeysAreSeparate(t *testing.T) {
	secret := []byte("0123456789abcdef")
	v, _ := EasyIMS.PreseedVerifier(secret)
	pk, _ := derivePreseedKeys(v, "easyims", fpA)
	ck, _ := deriveKeys(secret, fpA, "easyims")
	if string(pk.hello) == string(ck.hello) || string(pk.salt) == string(ck.salt) {
		t.Fatal("keys coincide")
	}
	if sha256.Sum256(v) == sha256.Sum256(secret) {
		t.Fatal("verifier")
	}
}

// TestGoldenPreseedWire pins the preseed mode's derivations (made once with
// this code): the verifier of a fixed secret and the hello MAC of a fixed
// exchange. A change here would break a manager and a node of different
// versions.
func TestGoldenPreseedWire(t *testing.T) {
	old := randRead
	s := &stream{seed: 7}
	randRead = s.read
	defer func() { randRead = old }()
	secret := []byte("0123456789abcdef")
	v, _ := EasyIMS.PreseedVerifier(secret)
	c, _ := EasyIMS.NewPreseedClaimer(secret)
	h := c.Hello(core, t0)
	got := b64(v) + " " + h.MAC
	const want = "Add3UvXnB6qXq6DNtc/Zp16N1qDLr6nLplk2peElgkE bbAQFX7/vsgRkPXEHhPcaqdDrVnof+NxrGT6JtuASTc"
	if got != want {
		t.Fatalf("got %q", got)
	}
}
