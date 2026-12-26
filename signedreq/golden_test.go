package signedreq

import (
	"bytes"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Vectors made with the code that lived in cmd/easycore-ha (package main)
// before it was moved here, for the pair key of 32 bytes of 0x42. They pin
// the wire: a deployed controller and a caller built on this package must
// agree.
const (
	goldenKey    = "03516fe3729cc2976b946372029a7f18a30b08f926fab1eec6597a19de1313c4"
	goldenKeyID  = "78c8649d255851fe"
	goldenReq    = "v1=c1860b885fd270bb51c389eab9ad51ce0bd3fbcf071dfd8d801a84511690a1df"
	goldenReply  = "v1=3044a9b947cf7a2394671ed3c52952431c7b9b1f60a24f561d4727056d96d6a2"
	goldenEmpty  = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	goldenNonce  = "00112233445566778899aabbccddeeff"
	goldenTS     = "1800000000"
	goldenReqBdy = `{"node":"a","user":"admin","origin":"core","via":"ui"}`
	goldenRepBdy = `{"accepted":true,"reason":"r","code":"started","node":"b","role":"active"}`
)

func TestGoldenWire(t *testing.T) {
	k := DeriveKey(bytes.Repeat([]byte{0x42}, 32))
	if hex.EncodeToString(k) != goldenKey || KeyID(k) != goldenKeyID {
		t.Fatalf("key %x id %s", k, KeyID(k))
	}
	if got := RequestMAC(k, "POST", "/ha/switchover", goldenTS, goldenNonce, []byte(goldenReqBdy)); got != goldenReq {
		t.Errorf("request MAC %s", got)
	}
	if got := ReplyMAC(k, goldenNonce, 200, []byte(goldenRepBdy)); got != goldenReply {
		t.Errorf("reply MAC %s", got)
	}
	if BodyDigest(nil) != goldenEmpty {
		t.Error("body digest")
	}
	if Window != 60*time.Second || KeyContext != "easycore-ha epdg switchover v1" || HeaderSignature != "X-EasyCore-Signature" {
		t.Error("constants changed")
	}
}

func TestVerifyGolden(t *testing.T) {
	k, _ := hex.DecodeString(goldenKey)
	v := &Verifier{Key: k, Now: func() time.Time { return time.Unix(1800000010, 0) }}
	h := http.Header{}
	h.Set(HeaderTime, goldenTS)
	h.Set(HeaderNonce, goldenNonce)
	h.Set(HeaderSignature, goldenReq)
	if err := v.Verify("POST", "/ha/switchover", h, []byte(goldenReqBdy)); err != nil {
		t.Fatal(err)
	}
	if v.Reply(goldenNonce, 200, []byte(goldenRepBdy)) != goldenReply {
		t.Error("reply signature")
	}
	err := v.Verify("POST", "/ha/switchover", h, []byte(goldenReqBdy))
	if !errors.Is(err, ErrUnauthorized) || !strings.Contains(err.Error(), "replayed") {
		t.Errorf("replay: %v", err)
	}
}

func TestVerifyRefusals(t *testing.T) {
	k := DeriveKey(bytes.Repeat([]byte{1}, 32))
	now := time.Unix(1800000000, 0)
	body := []byte(`{}`)
	sign := func(key []byte, at time.Time, nonce string) http.Header {
		h := http.Header{}
		s := Signer{Key: key, Now: func() time.Time { return at }}
		n := s.Sign(h, "POST", "/ha/switchover", body)
		if nonce != "" {
			h.Set(HeaderNonce, nonce)
			h.Set(HeaderSignature, RequestMAC(key, "POST", "/ha/switchover", h.Get(HeaderTime), nonce, body))
		} else {
			_ = n
		}
		return h
	}
	cases := []struct {
		name string
		h    http.Header
		want string
	}{
		{"unsigned", http.Header{}, "unsigned request"},
		{"malformed nonce", sign(k, now, "zz"), "malformed time or nonce"},
		{"wrong key", sign(DeriveKey([]byte("other pair key of 32 bytes......")), now, ""), "bad signature"},
		{"old", sign(k, now.Add(-3*Window), ""), "check both clocks"},
		{"future", sign(k, now.Add(3*Window), ""), "check both clocks"},
	}
	for _, c := range cases {
		v := &Verifier{Key: k, Now: func() time.Time { return now }}
		err := v.Verify("POST", "/ha/switchover", c.h, body)
		if !errors.Is(err, ErrUnauthorized) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	// Another path or body is another signature.
	v := &Verifier{Key: k, Now: func() time.Time { return now }}
	h := sign(k, now, "")
	if err := v.Verify("POST", "/ha/other", h, body); err == nil {
		t.Error("path not signed")
	}
	if err := v.Verify("POST", "/ha/switchover", h, []byte(`{"x":1}`)); err == nil {
		t.Error("body not signed")
	}
	if err := v.Verify("POST", "/ha/switchover", h, body); err != nil {
		t.Errorf("good request refused: %v", err)
	}
}

func TestSignerRoundTrip(t *testing.T) {
	k := DeriveKey(bytes.Repeat([]byte{9}, 32))
	now := time.Unix(1800000000, 0)
	s := Signer{Key: k, Now: func() time.Time { return now }}
	v := &Verifier{Key: k, Now: func() time.Time { return now }}
	h := http.Header{}
	nonce := s.Sign(h, "POST", "/ha/switchover", []byte("b"))
	if !ValidNonce(nonce) {
		t.Fatal(nonce)
	}
	if err := v.Verify("POST", "/ha/switchover", h, []byte("b")); err != nil {
		t.Fatal(err)
	}
	rh := http.Header{}
	rh.Set(HeaderSignature, v.Reply(nonce, 200, []byte("ok")))
	if !s.CheckReply(rh, nonce, 200, []byte("ok")) || s.CheckReply(rh, nonce, 409, []byte("ok")) || s.CheckReply(rh, NewNonce(), 200, []byte("ok")) {
		t.Error("reply check")
	}
}

func TestNonceCacheFull(t *testing.T) {
	var c NonceCache
	now := time.Unix(1, 0)
	for i := range NonceMax {
		if ok, _ := c.Add(string(rune(i))+"x", now, time.Minute); !ok {
			t.Fatal(i)
		}
	}
	if ok, why := c.Add("new", now, time.Minute); ok || why == "" {
		t.Error("full cache grew")
	}
	if ok, _ := c.Add("new", now.Add(2*time.Minute), time.Minute); !ok {
		t.Error("expired entries are not dropped")
	}
}
