package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/ha"
	"github.com/Easy5GCore/EasyCore-HA/signedreq"
)

var testPairKey = bytes.Repeat([]byte{0x42}, ha.KeySize)

type swFixture struct {
	st     ha.Status
	calls  int
	res    ha.SwitchoverResult
	err    error
	audits []map[string]any
	sw     *remoteSwitch
	h      http.Handler
	now    time.Time
}

// newSW is the active node b of a pair whose peer a is heard, standby,
// eligible and caught up.
func newSW(t *testing.T) *swFixture {
	t.Helper()
	f := &swFixture{now: time.Unix(1_800_000_000, 0),
		st:  ha.Status{Role: ha.RoleActive, Peer: ha.PeerView{Node: "a", Role: ha.RoleStandby, Eligible: true, CaughtUp: true}},
		res: ha.SwitchoverResult{Accepted: true, Reason: "releasing; the peer promotes when it sees the release"}}
	f.sw = newRemoteSwitch(testPairKey, testNode(), func() ha.Status { return f.st },
		func(context.Context) (ha.SwitchoverResult, error) { f.calls++; return f.res, f.err },
		func(m map[string]any) { f.audits = append(f.audits, m) }, nil)
	f.sw.now = func() time.Time { return f.now }
	f.h = roleHandler(func() ha.Status { return f.st }, testNode(), nil, f.sw, nil)
	return f
}

func newNonce(t *testing.T) string {
	t.Helper()
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// signed builds a request signed with key at time at.
func signed(key []byte, at time.Time, nonce string, body string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, switchoverPath, strings.NewReader(body))
	req.RemoteAddr = "192.0.2.50:41000"
	ts := strconv.FormatInt(at.Unix(), 10)
	req.Header.Set(signedreq.HeaderTime, ts)
	req.Header.Set(signedreq.HeaderNonce, nonce)
	req.Header.Set(signedreq.HeaderSignature, signedreq.RequestMAC(key, http.MethodPost, switchoverPath, ts, nonce, []byte(body)))
	return req
}

func (f *swFixture) do(t *testing.T, req *http.Request) (int, switchoverReply) {
	t.Helper()
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	var rep switchoverReply
	if err := json.Unmarshal(rec.Body.Bytes(), &rep); err != nil {
		t.Fatalf("answer %d %q: %v", rec.Code, rec.Body.String(), err)
	}
	// Every answer is signed for the request's nonce.
	if got, want := rec.Header().Get(signedreq.HeaderSignature), signedreq.ReplyMAC(f.sw.ver.Key, req.Header.Get(signedreq.HeaderNonce), rec.Code, rec.Body.Bytes()); got != want {
		t.Fatalf("reply signature %q, want %q", got, want)
	}
	return rec.Code, rep
}

const toA = `{"node":"a","user":"pat","origin":"EasyOpen5GS core-a","via":"EasyIMS ims-a"}`

func TestSwitchoverKeyIsDerivedAndNamed(t *testing.T) {
	k := signedreq.DeriveKey(testPairKey)
	if len(k) != 32 || bytes.Equal(k, testPairKey) {
		t.Fatal("the switchover key must be a 32-byte derivation, never the pair key")
	}
	if !bytes.Equal(k, signedreq.DeriveKey(testPairKey)) {
		t.Fatal("both nodes must derive the same key")
	}
	if id := signedreq.KeyID(k); len(id) != 16 || strings.Contains(hex.EncodeToString(k), id) {
		t.Fatalf("key id %q", id)
	}
	if bytes.Equal(signedreq.DeriveKey(bytes.Repeat([]byte{1}, 32)), k) {
		t.Fatal("another pair key must give another switchover key")
	}
}

func TestSignedSwitchoverStartsAndAudits(t *testing.T) {
	f := newSW(t)
	code, rep := f.do(t, signed(f.sw.ver.Key, f.now, newNonce(t), toA))
	if code != http.StatusOK || !rep.Accepted || rep.Code != "started" || rep.Node != "b" || rep.Role != "active" || f.calls != 1 {
		t.Fatalf("%d %+v calls %d", code, rep, f.calls)
	}
	if len(f.audits) != 1 {
		t.Fatalf("audits %v", f.audits)
	}
	a := f.audits[0]
	if a["command"] != "remote-switchover" || a["target"] != "a" || a["user"] != "pat" || a["origin"] != "EasyOpen5GS core-a" || a["via"] != "EasyIMS ims-a" ||
		a["accepted"] != true || a["remote"] != "192.0.2.50" {
		t.Fatalf("audit %v", a)
	}
}

func TestSignedSwitchoverRefusesWhatIsNotAuthentic(t *testing.T) {
	f := newSW(t)
	nonce := newNonce(t)
	cases := map[string]*http.Request{
		// The pair key itself is not the switchover key.
		"pair key":     signed(testPairKey, f.now, nonce, toA),
		"another pair": signed(signedreq.DeriveKey(bytes.Repeat([]byte{7}, 32)), f.now, nonce, toA),
		"stale":        signed(f.sw.ver.Key, f.now.Add(-2*time.Minute), nonce, toA),
		"future":       signed(f.sw.ver.Key, f.now.Add(2*time.Minute), nonce, toA),
		"short nonce":  signed(f.sw.ver.Key, f.now, "abcd", toA),
	}
	tampered := signed(f.sw.ver.Key, f.now, nonce, toA)
	tampered.Body = io.NopCloser(strings.NewReader(`{"node":"b","user":"pat","origin":"x","via":"y"}`))
	cases["tampered body"] = tampered
	unsigned := httptest.NewRequest(http.MethodPost, switchoverPath, strings.NewReader(toA))
	unsigned.Header.Set(signedreq.HeaderNonce, nonce)
	cases["unsigned"] = unsigned
	for name, req := range cases {
		code, rep := f.do(t, req)
		if code != http.StatusUnauthorized || rep.Code != "unauthorized" || rep.Accepted {
			t.Errorf("%s: %d %+v", name, code, rep)
		}
	}
	if f.calls != 0 || len(f.audits) != 0 {
		t.Fatalf("an inauthentic request reached the controller (%d) or the audit file (%v)", f.calls, f.audits)
	}
}

func TestSignedSwitchoverRefusesAReplay(t *testing.T) {
	f := newSW(t)
	nonce := newNonce(t)
	if code, _ := f.do(t, signed(f.sw.ver.Key, f.now, nonce, toA)); code != http.StatusOK {
		t.Fatal(code)
	}
	code, rep := f.do(t, signed(f.sw.ver.Key, f.now.Add(time.Second), nonce, toA))
	if code != http.StatusUnauthorized || !strings.Contains(rep.Reason, "replayed") || f.calls != 1 {
		t.Fatalf("replay: %d %+v calls %d", code, rep, f.calls)
	}
	// Past twice the window the nonce is forgotten, but the window refuses it.
	f.now = f.now.Add(3 * signedreq.Window)
	if code, _ := f.do(t, signed(f.sw.ver.Key, f.now.Add(-3*signedreq.Window), nonce, toA)); code != http.StatusUnauthorized {
		t.Fatal(code)
	}
}

func TestSignedSwitchoverChecksTheTarget(t *testing.T) {
	type tc struct {
		name   string
		mod    func(f *swFixture)
		body   string
		code   int
		reply  string
		reason string
	}
	for _, c := range []tc{
		{name: "already active", body: `{"node":"b"}`, code: 200, reply: "already_active", reason: "already active"},
		{name: "standby asks the other node", mod: func(f *swFixture) { f.st.Role = ha.RoleStandby }, body: toA, code: 409, reply: "not_active", reason: "ask the other node"},
		{name: "standby is the target", mod: func(f *swFixture) { f.st.Role = ha.RoleStandby }, body: `{"node":"b"}`, code: 409, reply: "not_active"},
		{name: "peer lost", mod: func(f *swFixture) { f.st.Peer.Lost = true }, body: toA, code: 409, reply: "refused", reason: "Node A is not heard"},
		{name: "peer not standby", mod: func(f *swFixture) { f.st.Peer.Role = ha.RoleFault }, body: toA, code: 409, reply: "refused", reason: "not standby"},
		{name: "peer not eligible", mod: func(f *swFixture) { f.st.Peer.Eligible = false }, body: toA, code: 409, reply: "refused", reason: "not eligible"},
		{name: "peer behind", mod: func(f *swFixture) { f.st.Peer.CaughtUp = false }, body: toA, code: 409, reply: "refused", reason: "not caught up"},
		{name: "action", mod: func(f *swFixture) { f.st.Action = &ha.ActionStatus{Kind: "release"} }, body: toA, code: 409, reply: "refused", reason: "in progress"},
		{name: "controller refuses", mod: func(f *swFixture) { f.res = ha.SwitchoverResult{Reason: "the peer is not heard"} }, body: toA, code: 409, reply: "refused", reason: "not heard"},
		{name: "controller busy", mod: func(f *swFixture) { f.err = errors.New("the controller is busy") }, body: toA, code: 503, reply: "busy"},
		{name: "bad node", body: `{"node":"c"}`, code: 400, reply: "invalid"},
		{name: "unknown field", body: `{"node":"a","force":true}`, code: 400, reply: "invalid"},
	} {
		f := newSW(t)
		if c.mod != nil {
			c.mod(f)
		}
		code, rep := f.do(t, signed(f.sw.ver.Key, f.now, newNonce(t), c.body))
		if code != c.code || rep.Code != c.reply || !strings.Contains(rep.Reason, c.reason) {
			t.Errorf("%s: %d %+v", c.name, code, rep)
		}
		started := c.reply == "started" || (c.reply == "refused" && strings.Contains(c.name, "controller")) || c.reply == "busy"
		if (f.calls > 0) != started {
			t.Errorf("%s: controller called %d times", c.name, f.calls)
		}
	}
}

func TestRoleNamesTheSwitchoverKey(t *testing.T) {
	f := newSW(t)
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ha/role", nil))
	var got roleInfo
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Switchover == nil || got.Switchover.Signed != 1 || got.Switchover.KeyID != signedreq.KeyID(signedreq.DeriveKey(testPairKey)) {
		t.Fatalf("switchover %+v", got.Switchover)
	}
	if strings.Contains(rec.Body.String(), hex.EncodeToString(f.sw.ver.Key)) {
		t.Fatal("the role leaks the switchover key")
	}
	// Without the signed call the role says nothing of it, and a POST is refused.
	h := roleHandler(func() ha.Status { return f.st }, testNode(), nil, nil, nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/ha/role", nil))
	if strings.Contains(rec.Body.String(), "switchover") {
		t.Fatal(rec.Body.String())
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, signed(f.sw.ver.Key, f.now, newNonce(t), toA))
	if rec.Code != http.StatusNotFound {
		t.Fatal(rec.Code)
	}
}

func TestSwitchoverKeyCommand(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "pair.key")
	if err := os.WriteFile(p, []byte(hex.EncodeToString(testPairKey)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	if code := execute(context.Background(), []string{"switchover-key", "-key", p}, nil, &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	k := signedreq.DeriveKey(testPairKey)
	if !strings.Contains(out.String(), "Switchover Key: "+hex.EncodeToString(k)) || !strings.Contains(out.String(), "Key ID: "+signedreq.KeyID(k)) {
		t.Fatal(out.String())
	}
	if strings.Contains(out.String(), hex.EncodeToString(testPairKey)) {
		t.Fatal("the pair key is printed")
	}
}
