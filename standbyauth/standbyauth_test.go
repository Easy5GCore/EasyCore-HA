package standbyauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

type fixture struct {
	g      *Gate
	events []Event
	now    time.Time
	owner  *Owner
	oerr   error
	tokens map[string]*Principal
	terr   error
	reads  int
}

func newFixture() *fixture {
	f := &fixture{now: time.Unix(1_800_000_000, 0),
		owner:  &Owner{AccountID: "7", Name: "EasyManager", CallerAddresses: []string{"198.51.100.0/24"}},
		tokens: map[string]*Principal{"owner-tok": {AccountID: "7", Name: "easymanager-owner", Token: true}, "other-tok": {AccountID: "9", Name: "bot", Token: true}}}
	f.g = &Gate{
		Verifier: VerifierFunc(func(_ context.Context, tok, _ string) (*Principal, error) {
			f.reads++
			if f.terr != nil {
				return nil, f.terr
			}
			if p, ok := f.tokens[tok]; ok {
				return p, nil
			}
			return nil, errors.New("no such token")
		}),
		Owners: OwnerSourceFunc(func(context.Context) (*Owner, error) { return f.owner, f.oerr }),
		Audit:  func(e Event) { f.events = append(f.events, e) },
		Now:    func() time.Time { return f.now },
	}
	return f
}

func req(tok, from string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/api/v1/system", nil)
	r.RemoteAddr = from + ":4444"
	if tok != "" {
		r.Header.Set("Authorization", "Bearer "+tok)
	}
	return r
}

func TestAuthorize(t *testing.T) {
	f := newFixture()
	cases := []struct {
		name   string
		r      *http.Request
		status int
		code   string
		mut    func()
	}{
		{"owner", req("owner-tok", "198.51.100.5"), 0, "", nil},
		{"no token", req("", "198.51.100.5"), 401, CodeAuthRequired, nil},
		{"unknown token", req("nope", "198.51.100.5"), 401, CodeInvalidToken, nil},
		{"another account", req("other-tok", "198.51.100.5"), 403, CodeNotOwner, nil},
		{"wrong address", req("owner-tok", "203.0.113.9"), 403, CodeSource, nil},
		{"unowned", req("owner-tok", "198.51.100.5"), 409, CodeNotOwned, func() { f.owner = nil }},
		{"replica down", req("owner-tok", "198.51.100.5"), 503, CodeUnavailable, func() { f.owner, f.oerr = &Owner{AccountID: "7"}, errors.New("db") }},
		{"rate limited by verifier", req("owner-tok", "198.51.100.5"), 429, CodeRateLimited, func() { f.oerr, f.terr = nil, ErrRateLimited }},
		{"no permission", req("owner-tok", "198.51.100.5"), 403, CodeNotAllowed, func() { f.terr = ErrNotAllowed }},
		{"verifier down", req("owner-tok", "198.51.100.5"), 503, CodeUnavailable, func() { f.terr = ErrUnavailable }},
	}
	for _, c := range cases {
		if c.mut != nil {
			c.mut()
		}
		f.g.fails = nil
		p, d := f.g.Authorize(c.r)
		if c.status == 0 {
			if d != nil || p == nil || p.AccountID != "7" {
				t.Errorf("%s: %v", c.name, d)
			}
			continue
		}
		if d == nil || d.Status != c.status || d.Code != c.code {
			t.Errorf("%s: %+v", c.name, d)
		}
	}
	if len(f.events) != len(cases) || f.events[0].Result != "granted" || f.events[1].Result != "denied" || f.events[0].Account != "easymanager-owner" {
		t.Errorf("audit: %+v", f.events)
	}
}

func TestOwnerWithoutCallerListIsAllowedFromAnywhere(t *testing.T) {
	f := newFixture()
	f.owner.CallerAddresses = nil
	if _, d := f.g.Authorize(req("owner-tok", "203.0.113.9")); d != nil {
		t.Error(d)
	}
}

func TestFailureLimiter(t *testing.T) {
	f := newFixture()
	for range MaxFailures {
		if _, d := f.g.Authorize(req("bad", "198.51.100.5")); d == nil || d.Status != 401 {
			t.Fatal(d)
		}
	}
	// Even the owner token is refused from that address now.
	if _, d := f.g.Authorize(req("owner-tok", "198.51.100.5")); d == nil || d.Status != 429 || d.RetryAfter != 60 {
		t.Fatalf("%+v", d)
	}
	// Another address is unaffected, and the window passes.
	if _, d := f.g.Authorize(req("owner-tok", "198.51.100.6")); d != nil {
		t.Error(d)
	}
	f.now = f.now.Add(FailureWindow + time.Second)
	if _, d := f.g.Authorize(req("owner-tok", "198.51.100.5")); d != nil {
		t.Error(d)
	}
}

func TestMiddleware(t *testing.T) {
	f := newFixture()
	h := f.g.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(PrincipalFrom(r.Context()).Name))
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req("owner-tok", "198.51.100.5"))
	if rec.Code != 200 || rec.Body.String() != "easymanager-owner" {
		t.Errorf("%d %q", rec.Code, rec.Body)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req("", "198.51.100.5"))
	var p struct {
		Status int
		Code   string
		Detail string
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil || rec.Code != 401 || p.Code != CodeAuthRequired || p.Status != 401 ||
		rec.Header().Get("Content-Type") != "application/problem+json" {
		t.Errorf("%d %s %v", rec.Code, rec.Body, err)
	}
}

func TestAllowed(t *testing.T) {
	for _, c := range []struct {
		list []string
		ip   string
		want bool
	}{
		{nil, "1.2.3.4", true},
		{[]string{"192.0.2.1"}, "192.0.2.1", true},
		{[]string{"192.0.2.1"}, "192.0.2.2", false},
		{[]string{"192.0.2.0/24"}, "192.0.2.77", true},
		{[]string{"2001:db8::/32"}, "2001:db8::5", true},
		{[]string{"junk"}, "192.0.2.1", false},
		{[]string{"192.0.2.1"}, "not-an-ip", false},
		{[]string{"192.0.2.1"}, "::ffff:192.0.2.1", true},
	} {
		if got := Allowed(c.list, c.ip); got != c.want {
			t.Errorf("%v %s: %v", c.list, c.ip, got)
		}
	}
}

func TestBearerForms(t *testing.T) {
	for in, want := range map[string]string{"Bearer x": "x", "Bearer  x ": "x", "Basic x": "", "": "", "bearer x": ""} {
		r := httptest.NewRequest("GET", "/", nil)
		if in != "" {
			r.Header.Set("Authorization", in)
		}
		if got := Bearer(r); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
}
