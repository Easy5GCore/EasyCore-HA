package ownerclaim

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// node is a claim endpoint of a spec's product, as a product's API would
// mount it.
func node(t *testing.T, sp Spec) (*Offer, *httptest.Server) {
	t.Helper()
	var o *Offer
	mux := http.NewServeMux()
	fail := func(w http.ResponseWriter, err error) {
		var pe *Error
		if !errors.As(err, &pe) {
			pe = ErrMalformed
		}
		w.WriteHeader(pe.Status)
		_ = json.NewEncoder(w).Encode(map[string]any{"code": pe.Code, "detail": err.Error()})
	}
	mux.HandleFunc("POST "+sp.PathHello, func(w http.ResponseWriter, r *http.Request) {
		var h Hello
		_ = json.NewDecoder(r.Body).Decode(&h)
		rep, err := o.AcceptHello(h, NodeInfo{Hostname: "n1", Address: o.Address, Fingerprint: o.Fingerprint}, time.Now())
		if err != nil {
			fail(w, err)
			return
		}
		_ = json.NewEncoder(w).Encode(rep)
	})
	mux.HandleFunc("POST "+sp.PathClaim, func(w http.ResponseWriter, r *http.Request) {
		var c Claim
		_ = json.NewDecoder(r.Body).Decode(&c)
		acc, err := o.AcceptClaim(c, time.Now())
		if err != nil {
			fail(w, err)
			return
		}
		o.MarkUsed(time.Now())
		rep, err := acc.Reply("tok_"+sp.Product, "tok", "acct", NodeInfo{Hostname: "n1"})
		if err != nil {
			fail(w, err)
			return
		}
		_ = json.NewEncoder(w).Encode(rep)
	})
	srv := httptest.NewTLSServer(mux)
	t.Cleanup(srv.Close)
	ap := netip.MustParseAddrPort(strings.TrimPrefix(srv.URL, "https://"))
	var err error
	o, err = sp.NewOffer(ap, Fingerprint(srv.Certificate().Raw), time.Now(), 0)
	if err != nil {
		t.Fatal(err)
	}
	return o, srv
}

// TestClientClaims runs the claim over TLS, pinned, for each product, and
// shows another product's client cannot use the code.
func TestClientClaims(t *testing.T) {
	for _, sp := range Specs {
		t.Run(sp.Product, func(t *testing.T) {
			o, _ := node(t, sp)
			c, err := sp.NewClient(o.Code(), 10*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			res, err := c.Claim(context.Background(), CoreInfo{InstanceID: "c1", Name: "n"}, Owner{InstanceID: "c1", Name: "n"})
			if err != nil || res.Token != "tok_"+sp.Product || res.Account != "acct" {
				t.Fatalf("%+v %v", res, err)
			}
			// Used: a second claim names the product in its text.
			c2, _ := sp.NewClient(o.Code(), 10*time.Second)
			_, err = c2.Claim(context.Background(), CoreInfo{InstanceID: "c1"}, Owner{InstanceID: "c1"})
			var pe *PeerError
			if !errors.Is(err, ErrUsed) || !errors.As(err, &pe) || !strings.Contains(pe.Error(), "the "+sp.Name+" node answered 409") {
				t.Errorf("second claim: %v", err)
			}
			for _, other := range Specs {
				if other.Product != sp.Product {
					if _, err := other.NewClient(o.Code(), time.Second); !errors.Is(err, ErrCodeFormat) {
						t.Errorf("%s client took a %s code: %v", other.Product, sp.Product, err)
					}
				}
			}
		})
	}
}

// TestPinnedClientRefusesAnotherCertificate checks the pin and its text.
func TestPinnedClientRefusesAnotherCertificate(t *testing.T) {
	sp := EasyIMS
	_, srv := node(t, sp)
	hc, err := sp.PinnedClient(strings.Repeat("AB", 32), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, err = hc.Get(srv.URL)
	if !sp.IsFingerprintError(err) || !strings.Contains(err.Error(), "the EasyIMS node's certificate") {
		t.Errorf("%v", err)
	}
}

func TestSpecValidateAndWording(t *testing.T) {
	for _, sp := range Specs {
		if err := sp.Validate(); err != nil {
			t.Errorf("%s: %v", sp.Product, err)
		}
		for _, e := range Errs {
			got := sp.Err(e)
			if !errors.Is(got, e) {
				t.Errorf("%s %s: no match", sp.Product, e.Code)
			}
			switch e.Code {
			case ErrNoCode.Code, ErrExpired.Code, ErrBurnt.Code, ErrStale.Code:
				if !strings.Contains(got.Msg, sp.Name) {
					t.Errorf("%s %s: %q", sp.Product, e.Code, got.Msg)
				}
			}
		}
	}
	for name, sp := range map[string]Spec{
		"no product": {CodePrefix: "x-owner1:", Name: "X", PathHello: "/h", PathClaim: "/c"},
		"no colon":   {Product: "x", CodePrefix: "x-owner1", Name: "X", PathHello: "/h", PathClaim: "/c"},
		"no name":    {Product: "x", CodePrefix: "x-owner1:", PathHello: "/h", PathClaim: "/c"},
		"no path":    {Product: "x", CodePrefix: "x-owner1:", Name: "X", PathHello: "h", PathClaim: "/c"},
		"upper":      {Product: "X", CodePrefix: "x-owner1:", Name: "X", PathHello: "/h", PathClaim: "/c"},
	} {
		if sp.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
		if _, err := sp.NewClaimer("x"); err == nil {
			t.Errorf("%s: claimer made", name)
		}
	}
	// An offer decoded from storage finds its spec by product.
	o := &Offer{}
	if err := json.Unmarshal([]byte(`{"product":"easyims"}`), o); err != nil {
		t.Fatal(err)
	}
	if o.sp().CodePrefix != EasyIMS.CodePrefix {
		t.Error("offer spec")
	}
}

// TestClientLiteralTakesTheClaimersSpec shows a Client built by hand from a
// Claimer, as the EasyOpen5GS core does with its own HTTP client, needs no
// spec of its own.
func TestClientLiteralTakesTheClaimersSpec(t *testing.T) {
	sp := EasyOpen5GS
	o, _ := node(t, sp)
	cl, err := sp.NewClaimer(o.Code())
	if err != nil {
		t.Fatal(err)
	}
	hc, err := sp.PinnedClient(cl.Code().Fingerprint, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	c := &Client{Base: cl.Code().Base(), HTTP: hc, Claimer: cl}
	if res, err := c.Claim(context.Background(), CoreInfo{InstanceID: "c1"}, Owner{InstanceID: "c1"}); err != nil || res.Token != "tok_easyopen5gs" {
		t.Fatalf("%+v %v", res, err)
	}
}
