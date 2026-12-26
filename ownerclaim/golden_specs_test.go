package ownerclaim

import (
	"net/netip"
	"testing"
)

// goldenWire is one whole claim of a spec with the random bytes of stream
// seed 7 and time t0, made once with the code as of v0.4.x. The preseed
// mode must never change these: they pin the code format and the claim
// exchange of the products that are deployed.
type goldenWire struct{ code, helloMAC, claimMAC, sealedToken string }

var goldenWires = map[string]goldenWire{
	"easydns": {
		"edns-owner1:AQTAAAIKAburze8BI0VniavN7wEjRWeJq83vASNFZ4mrze8BI0VnictG6HzyG_JHqI66AeaP7zBbpipM",
		"rigPqouTLniuubmSBKoijZStJZIINF6Rfhckoz8FbKw",
		"QwDjxEkAgrJLlTugi6N7xHMyGX6smV/1989Qdyx5bT0",
		"3OM2YqQAThUEsX09F1tknNz8Sp6airTiGm725HNOTUvZk+8",
	},
	"easyopen5gs": {
		"eo5gs-owner1:AQTAAAIKAburze8BI0VniavN7wEjRWeJq83vASNFZ4mrze8BI0VnictG6HzyG_JHqI66AeaP7zBbpipM",
		"YwzMgzl3p9gFMw1bIIiF088sYCT3hlHxTXrGso2ssjE",
		"m4HymvefqVWQpb7iOUmdv/N9qX8wem4gFp3wKi1Rg4o",
		"i/VHgLco9YC8zfn7CYx9UBS8osuJeOKSYzNsrWfO1GHPpjE",
	},
	"easyims": {
		"eims-owner1:AQTAAAIKAburze8BI0VniavN7wEjRWeJq83vASNFZ4mrze8BI0VnictG6HzyG_JHqI66AeaP7zBbpipM",
		"rxij0NvDZwv1MXcYzHDGpALTvEZ+QWQIEeEB/fOpR4M",
		"O8ZvmJ9GwFdgZmuKTLv17kGTQkWNd8z8eYKnSiEgO3s",
		"a30l1fPkV7TKfkIyokIEErHp6yyz9AWkpDLPUpZSecHwd6I",
	},
}

func runGoldenWire(t *testing.T, sp Spec) goldenWire {
	t.Helper()
	old := randRead
	s := &stream{seed: 7}
	randRead = s.read
	t.Cleanup(func() { randRead = old })
	o, err := sp.NewOffer(netip.MustParseAddrPort("192.0.2.10:443"), fpA, t0, 0)
	if err != nil {
		t.Fatal(err)
	}
	c, err := sp.NewClaimer(o.Code())
	if err != nil {
		t.Fatal(err)
	}
	h := c.Hello(core, t0)
	self := NodeInfo{InstanceID: "n-1", Hostname: "n1", Address: o.Address, Fingerprint: o.Fingerprint}
	hr, err := o.AcceptHello(h, self, t0)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.CheckHelloReply(h, hr); err != nil {
		t.Fatal(err)
	}
	cl, err := c.Claim(h, hr, owner(), t0)
	if err != nil {
		t.Fatal(err)
	}
	acc, err := o.AcceptClaim(cl, t0)
	if err != nil {
		t.Fatal(err)
	}
	r, err := acc.Reply("tok_0123abcd_secret", "0123abcd", "acct", self)
	if err != nil {
		t.Fatal(err)
	}
	return goldenWire{o.Code(), h.MAC, cl.MAC, r.SealedToken}
}

// TestGoldenSpecWires pins the code and the claim exchange of every
// built-in spec.
func TestGoldenSpecWires(t *testing.T) {
	for _, sp := range Specs {
		t.Run(sp.Product, func(t *testing.T) {
			got := runGoldenWire(t, sp)
			want, ok := goldenWires[sp.Product]
			if !ok {
				t.Fatalf("no golden for %s: %#v", sp.Product, got)
			}
			if got != want {
				t.Errorf("wire changed:\n got %#v\nwant %#v", got, want)
			}
		})
	}
}
