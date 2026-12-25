package ownerclaim

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/ownerclaim/testdata/legacy"
)

// stream is a deterministic random source: SHA-256 of seed and a counter.
type stream struct {
	seed byte
	n    uint64
}

func (s *stream) read(b []byte) (int, error) {
	for i := 0; i < len(b); {
		var c [9]byte
		c[0] = s.seed
		binary.BigEndian.PutUint64(c[1:], s.n)
		s.n++
		sum := sha256.Sum256(c[:])
		i += copy(b[i:], sum[:])
	}
	return len(b), nil
}

// fix makes both implementations draw the same random bytes.
func fix(t *testing.T) {
	t.Helper()
	oldNew, oldOld := randRead, legacy.RandRead
	a, b := &stream{seed: 7}, &stream{seed: 7}
	randRead, legacy.RandRead = a.read, b.read
	t.Cleanup(func() { randRead, legacy.RandRead = oldNew, oldOld })
}

func j(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// roundtrip converts a message of one implementation into the other's type
// through its JSON, the way the wire does.
func roundtrip(t *testing.T, in, out any) {
	t.Helper()
	if err := json.Unmarshal([]byte(j(t, in)), out); err != nil {
		t.Fatal(err)
	}
}

// Pinned values made once with the old EasyDNS code (random bytes from
// stream seed 7, time t0): the new package must keep producing them.
const (
	goldenCode        = "edns-owner1:AQTAAAIKAburze8BI0VniavN7wEjRWeJq83vASNFZ4mrze8BI0VnictG6HzyG_JHqI66AeaP7zBbpipM"
	goldenHelloMAC    = "IsJFKCtcqBYRLWyZMJtAxoX2BJkYxPDUZ6fX1dL3OPg"
	goldenClaimMAC    = "98kI5cn3WaTO2FSVKGCq1DX6eLZ0IoTkg5j+Sx27pf8"
	goldenSealedToken = "zegzTssBTRRWsnw6LHdyms3rWzwr9e2H7AqKmsyWxlHqUZ45"
)

// TestGoldenEasyDNS runs one whole claim through the frozen old code and
// through the new package with the EasyDNS spec, with the same random
// bytes and the same time, and compares every message byte for byte.
func TestGoldenEasyDNS(t *testing.T) {
	fix(t)
	ap := netip.MustParseAddrPort("192.0.2.10:443")
	const token = "edns_0123abcd_secret"

	// The old code.
	oo, err := legacy.NewOffer(ap, fpA, t0, 0)
	if err != nil {
		t.Fatal(err)
	}
	oc, err := legacy.NewClaimer(oo.Code())
	if err != nil {
		t.Fatal(err)
	}
	oh := oc.Hello(legacy.CoreInfo{InstanceID: "core-1", Name: "core-west", Product: "easyopen5gs", Version: "1.0.0"}, t0.Add(time.Minute))
	oself := legacy.NodeInfo{InstanceID: "dns-1", Hostname: "ns1", Version: "1.0.0", Address: oo.Address, Fingerprint: oo.Fingerprint}
	ohr, err := oo.AcceptHello(oh, oself, t0.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	ocl, err := oc.Claim(oh, ohr, legacy.Owner{InstanceID: "core-1", Name: "core-west", Product: "easyopen5gs", Version: "1.0.0",
		Nodes: []legacy.OwnerNode{{Name: "a", URL: "https://198.51.100.5", Fingerprint: fpA}}, CallerAddresses: []string{"198.51.100.5"}}, t0.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	oacc, err := oo.AcceptClaim(ocl, t0.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	ocr, err := oacc.Reply(token, "0123abcd", "easyopen5gs-owner", oself)
	if err != nil {
		t.Fatal(err)
	}
	otok, err := oc.OpenClaimReply(ocl, ocr)
	if err != nil || otok != token {
		t.Fatalf("old: %q %v", otok, err)
	}

	// The new package, same random bytes (stream restarted).
	randRead = (&stream{seed: 7}).read
	sp := EasyDNS
	no, err := sp.NewOffer(ap, fpA, t0, 0)
	if err != nil {
		t.Fatal(err)
	}
	nc, err := sp.NewClaimer(no.Code())
	if err != nil {
		t.Fatal(err)
	}
	nh := nc.Hello(CoreInfo{InstanceID: "core-1", Name: "core-west", Product: "easyopen5gs", Version: "1.0.0"}, t0.Add(time.Minute))
	nself := NodeInfo{InstanceID: "dns-1", Hostname: "ns1", Version: "1.0.0", Address: no.Address, Fingerprint: no.Fingerprint}
	nhr, err := no.AcceptHello(nh, nself, t0.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	ncl, err := nc.Claim(nh, nhr, Owner{InstanceID: "core-1", Name: "core-west", Product: "easyopen5gs", Version: "1.0.0",
		Nodes: []OwnerNode{{Name: "a", URL: "https://198.51.100.5", Fingerprint: fpA}}, CallerAddresses: []string{"198.51.100.5"}}, t0.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	nacc, err := no.AcceptClaim(ncl, t0.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	ncr, err := nacc.Reply(token, "0123abcd", "easyopen5gs-owner", nself)
	if err != nil {
		t.Fatal(err)
	}
	ntok, err := nc.OpenClaimReply(ncl, ncr)
	if err != nil || ntok != token {
		t.Fatalf("new: %q %v", ntok, err)
	}

	// Byte for byte.
	for _, c := range []struct {
		name     string
		old, new string
	}{
		{"secret", string(oo.Secret), string(no.Secret)},
		{"offer", oo.ID + oo.Address + oo.Fingerprint, no.ID + no.Address + no.Fingerprint},
		{"code", oo.Code(), no.Code()},
		{"hello", j(t, oh), j(t, nh)},
		{"hello reply", j(t, ohr), j(t, nhr)},
		{"claim", j(t, ocl), j(t, ncl)},
		{"claim reply", j(t, ocr), j(t, ncr)},
		{"sealed token", ocr.SealedToken, ncr.SealedToken},
	} {
		if c.old != c.new {
			t.Errorf("%s differs:\nold %q\nnew %q", c.name, c.old, c.new)
		}
	}

	// The pinned vectors.
	if no.Code() != goldenCode || nh.MAC != goldenHelloMAC || ncl.MAC != goldenClaimMAC || ncr.SealedToken != goldenSealedToken {
		t.Errorf("pinned vectors changed:\ncode %s\nhello MAC %s\nclaim MAC %s\nsealed %s", no.Code(), nh.MAC, ncl.MAC, ncr.SealedToken)
	}
}

// TestGoldenCrossFeed shows the two implementations accept each other's
// messages: the old claimer against the new offer and the new claimer
// against the old offer.
func TestGoldenCrossFeed(t *testing.T) {
	fix(t)
	ap := netip.MustParseAddrPort("192.0.2.10:443")
	now := t0.Add(time.Minute)

	// Old claimer, new node.
	no, _ := EasyDNS.NewOffer(ap, fpA, t0, 0)
	oc, err := legacy.NewClaimer(no.Code())
	if err != nil {
		t.Fatal(err)
	}
	oh := oc.Hello(legacy.CoreInfo{InstanceID: "c1", Name: "n"}, now)
	var nh Hello
	roundtrip(t, oh, &nh)
	nhr, err := no.AcceptHello(nh, NodeInfo{Hostname: "ns1"}, now)
	if err != nil {
		t.Fatalf("new node, old hello: %v", err)
	}
	var ohr legacy.HelloReply
	roundtrip(t, nhr, &ohr)
	if err := oc.CheckHelloReply(oh, ohr); err != nil {
		t.Fatalf("old claimer, new reply: %v", err)
	}
	ocl, _ := oc.Claim(oh, ohr, legacy.Owner{InstanceID: "c1", Name: "n"}, now)
	var ncl Claim
	roundtrip(t, ocl, &ncl)
	acc, err := no.AcceptClaim(ncl, now)
	if err != nil {
		t.Fatalf("new node, old claim: %v", err)
	}
	ncr, _ := acc.Reply("tok", "p", "acct", NodeInfo{})
	var ocr legacy.ClaimReply
	roundtrip(t, ncr, &ocr)
	if tok, err := oc.OpenClaimReply(ocl, ocr); err != nil || tok != "tok" {
		t.Fatalf("old claimer, new claim reply: %q %v", tok, err)
	}

	// New claimer, old node.
	oo, _ := legacy.NewOffer(ap, fpA, t0, 0)
	nc, err := EasyDNS.NewClaimer(oo.Code())
	if err != nil {
		t.Fatal(err)
	}
	nh = nc.Hello(CoreInfo{InstanceID: "c1", Name: "n"}, now)
	roundtrip(t, nh, &oh)
	ohr2, err := oo.AcceptHello(oh, legacy.NodeInfo{Hostname: "ns1"}, now)
	if err != nil {
		t.Fatalf("old node, new hello: %v", err)
	}
	roundtrip(t, ohr2, &nhr)
	if err := nc.CheckHelloReply(nh, nhr); err != nil {
		t.Fatalf("new claimer, old reply: %v", err)
	}
	ncl, _ = nc.Claim(nh, nhr, Owner{InstanceID: "c1", Name: "n"}, now)
	roundtrip(t, ncl, &ocl)
	oacc, err := oo.AcceptClaim(ocl, now)
	if err != nil {
		t.Fatalf("old node, new claim: %v", err)
	}
	ocr2, _ := oacc.Reply("tok", "p", "acct", legacy.NodeInfo{})
	roundtrip(t, ocr2, &ncr)
	if tok, err := nc.OpenClaimReply(ncl, ncr); err != nil || tok != "tok" {
		t.Fatalf("new claimer, old claim reply: %q %v", tok, err)
	}
}

// TestGoldenTexts compares the EasyDNS spec's endpoints and error texts
// with the old code's.
func TestGoldenTexts(t *testing.T) {
	sp := EasyDNS
	if sp.PathHello != legacy.PathHello || sp.PathClaim != legacy.PathClaim || sp.CodePrefix != legacy.CodePrefix || sp.Product != legacy.Product {
		t.Errorf("constants: %+v", sp)
	}
	if CodeTTL != legacy.CodeTTL || MaxFailures != legacy.MaxFailures || ClockSkew != legacy.ClockSkew || NonceTTL != legacy.NonceTTL || Version != legacy.Version {
		t.Error("limits differ")
	}
	if len(Errs) != len(legacy.Errs) {
		t.Fatal("error lists differ")
	}
	for i, e := range Errs {
		o := legacy.Errs[i]
		got := sp.Err(e)
		if got.Code != o.Code || got.Status != o.Status || got.Msg != o.Msg {
			t.Errorf("%s: %+v, was %+v", e.Code, got, o)
		}
		if !errors.Is(got, e) {
			t.Errorf("%s does not match the generic error", e.Code)
		}
	}
	// Code format errors.
	for _, in := range []string{"", "eo5glink://x", legacy.CodePrefix + "!!!", legacy.CodePrefix + "AAAA"} {
		_, oerr := legacy.ParseCode(in)
		_, nerr := sp.ParseCode(in)
		if oerr == nil || nerr == nil || oerr.Error() != nerr.Error() || !errors.Is(nerr, ErrCodeFormat) {
			t.Errorf("%q: old %v, new %v", in, oerr, nerr)
		}
	}
	if sp.FingerprintError().Error() != legacy.ErrFingerprint.Error() || !errors.Is(sp.FingerprintError(), ErrFingerprint) {
		t.Error("fingerprint error text")
	}
	if a, b := (&PeerError{Name: "EasyDNS", Status: 403, Code: "owner.bad_proof", Detail: "x"}).Error(), (&legacy.PeerError{Status: 403, Code: "owner.bad_proof", Detail: "x"}).Error(); a != b {
		t.Errorf("peer error: %q, was %q", a, b)
	}
}

// TestCodesAreNotInterchangeable shows a code made for one spec is refused
// by every other, and that the keys are separate even for the same secret
// and certificate.
func TestCodesAreNotInterchangeable(t *testing.T) {
	ap := netip.MustParseAddrPort("192.0.2.10:443")
	for _, a := range Specs {
		o, err := a.NewOffer(ap, fpA, t0, 0)
		if err != nil {
			t.Fatal(err)
		}
		code := o.Code()
		if !strings.HasPrefix(code, a.CodePrefix) {
			t.Fatalf("%s: %s", a.Product, code)
		}
		for _, b := range Specs {
			_, perr := b.ParseCode(code)
			_, cerr := b.NewClaimer(code)
			if a.Product == b.Product {
				if perr != nil || cerr != nil {
					t.Errorf("%s refused its own code: %v %v", a.Product, perr, cerr)
				}
				continue
			}
			if !errors.Is(perr, ErrCodeFormat) || !errors.Is(cerr, ErrCodeFormat) {
				t.Errorf("%s accepted a %s code: %v %v", b.Product, a.Product, perr, cerr)
			}
			if !strings.Contains(perr.Error(), b.Name+" owner code") {
				t.Errorf("text does not name the product: %v", perr)
			}
			// The same secret behind b's prefix: the hello does not verify,
			// and the offer refuses another product's message.
			pc, _ := a.ParseCode(code)
			forged, err := b.NewClaimer(b.Encode(pc))
			if err != nil {
				t.Fatal(err)
			}
			h := forged.Hello(CoreInfo{InstanceID: "c"}, t0)
			if _, err := o.AcceptHello(h, NodeInfo{}, t0); !errors.Is(err, ErrVersion) {
				t.Errorf("%s hello at %s offer: %v", b.Product, a.Product, err)
			}
			h.Product = a.Product
			if _, err := o.AcceptHello(h, NodeInfo{}, t0); !errors.Is(err, ErrBadProof) {
				t.Errorf("%s keys opened %s offer: %v", b.Product, a.Product, err)
			}
		}
	}
}
