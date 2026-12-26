// Package standbyauth lets a management app (EasyManager) call an HA
// standby node with its owner token. A standby runs a read-only database
// replica: it has no sessions and cannot record anything, so the normal
// sign-in does not work there. The check was first written for EasyDNS's
// Leave the pair (standby_leave.go) and is extracted here so the core, the
// IMS and EasyDNS share one implementation for the standby node scope.
//
// A Gate authorizes a request when, and only when:
//
//   - it carries an "Authorization: Bearer" token (no cookie, no password:
//     a token is not an ambient credential, so no CSRF token is needed);
//   - the product's Verifier accepts the token against the replica
//     without recording its use (it also does the per-address rate limit
//     and the permission check, as the product's sign-in rules say);
//   - the node is owned (the owner record is read from the replica) and
//     the token belongs to the owner's account: no other token, however
//     privileged, opens the standby scope;
//   - the caller's address is among the owner record's caller addresses
//     (addresses or CIDRs; an empty list means from anywhere).
//
// Nothing is written on the standby: every decision, grant or denial, goes
// to the Audit callback (the product appends it to its standby audit
// spool, which the active node imports). Failed attempts from one address
// are limited by the Gate itself (MaxFailures per FailureWindow), so a
// product's Verifier need not be.
//
// The package is generic: it imports no product. The product adapts its
// token check and owner record to the Verifier and OwnerSource interfaces.
package standbyauth

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Errors a Verifier returns (wrapped is fine; match with errors.Is). Any
// other error is "the token is not valid".
var (
	// ErrRateLimited: too many attempts from the address (429).
	ErrRateLimited = errors.New("rate limited")
	// ErrNotAllowed: a valid token without the permission (403).
	ErrNotAllowed = errors.New("the token may not do this")
	// ErrUnavailable: the replica did not answer (503).
	ErrUnavailable = errors.New("the replica did not answer")
)

// Limits of the failure limiter.
const (
	// MaxFailures failed attempts from one address within FailureWindow are
	// answered 429 until the window passes.
	MaxFailures   = 10
	FailureWindow = time.Minute
	// maxTracked bounds the addresses the limiter remembers.
	maxTracked = 4096
)

// Principal is who a token is.
type Principal struct {
	// AccountID is the id of the account the token belongs to, as the owner
	// record names it.
	AccountID string
	// Name is the account's name (for the audit).
	Name string
	// Token is true for an API token (the only kind a standby accepts).
	Token bool
}

// Verifier checks an API token against the standby's replica. It must not
// write: a token's last-used time is not recorded.
type Verifier interface {
	VerifyToken(ctx context.Context, token, ip string) (*Principal, error)
}

// VerifierFunc adapts a function to a Verifier.
type VerifierFunc func(ctx context.Context, token, ip string) (*Principal, error)

// VerifyToken calls f.
func (f VerifierFunc) VerifyToken(ctx context.Context, token, ip string) (*Principal, error) {
	return f(ctx, token, ip)
}

// Owner is the node's owner record as the standby reads it.
type Owner struct {
	// AccountID is the owner's service account.
	AccountID string
	// Name is the owning app's name (for the 409 text).
	Name string
	// CallerAddresses are the addresses or CIDRs the owner token works
	// from (empty: from anywhere).
	CallerAddresses []string
}

// OwnerSource reads the owner record from the replica: nil with no error
// is an unowned node.
type OwnerSource interface {
	OwnerRecord(ctx context.Context) (*Owner, error)
}

// OwnerSourceFunc adapts a function to an OwnerSource.
type OwnerSourceFunc func(ctx context.Context) (*Owner, error)

// OwnerRecord calls f.
func (f OwnerSourceFunc) OwnerRecord(ctx context.Context) (*Owner, error) { return f(ctx) }

// Event is one decision, for the standby audit.
type Event struct {
	Time time.Time
	// Result is "granted" or "denied".
	Result string
	// Code is the denial's problem code ("" when granted).
	Code string
	// Account is the principal's name ("" when unknown).
	Account string
	IP      string
	Method  string
	Path    string
	Detail  string
}

// Denial is a refused request, with the status and problem code to answer.
type Denial struct {
	Status int
	Code   string
	Detail string
	// RetryAfter is the Retry-After of a 429, in seconds.
	RetryAfter int
}

func (d *Denial) Error() string { return d.Code + ": " + d.Detail }

// The denials' problem codes.
const (
	CodeAuthRequired = "standby.auth_required"
	CodeInvalidToken = "standby.invalid_token"
	CodeRateLimited  = "standby.rate_limited"
	CodeNotAllowed   = "standby.forbidden"
	CodeNotOwned     = "standby.not_owned"
	CodeNotOwner     = "standby.not_owner"
	CodeSource       = "standby.source_not_allowed"
	CodeUnavailable  = "standby.unavailable"
)

// Gate is the owner-token check of a standby node. Create one value per
// node and share it between requests.
type Gate struct {
	Verifier Verifier
	Owners   OwnerSource
	// Audit sees every decision (nil: none). It must not block.
	Audit func(Event)
	// Now is the clock (time.Now when nil).
	Now func() time.Time

	mu    sync.Mutex
	fails map[string][]time.Time
}

func (g *Gate) now() time.Time {
	if g.Now != nil {
		return g.Now()
	}
	return time.Now()
}

// RemoteIP is the request's source address without the port.
func RemoteIP(r *http.Request) string {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return ip
}

// Allowed reports whether ip is in one of the addresses or CIDRs (an empty
// list allows every address; an entry that does not parse allows none).
func Allowed(list []string, ip string) bool {
	if len(list) == 0 {
		return true
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap()
	for _, e := range list {
		e = strings.TrimSpace(e)
		if p, err := netip.ParsePrefix(e); err == nil {
			if p.Contains(a) {
				return true
			}
			continue
		}
		if x, err := netip.ParseAddr(e); err == nil && x.Unmap() == a {
			return true
		}
	}
	return false
}

// Bearer is the token of an "Authorization: Bearer" header ("" when
// absent).
func Bearer(r *http.Request) string {
	t, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return ""
	}
	return strings.TrimSpace(t)
}

func (g *Gate) limited(ip string, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.recent(ip, now)) >= MaxFailures
}

// recent drops the failures older than the window (mu held).
func (g *Gate) recent(ip string, now time.Time) []time.Time {
	fs := g.fails[ip]
	i := 0
	for i < len(fs) && now.Sub(fs[i]) >= FailureWindow {
		i++
	}
	fs = fs[i:]
	if len(fs) == 0 {
		delete(g.fails, ip)
		return nil
	}
	g.fails[ip] = fs
	return fs
}

func (g *Gate) fail(ip string, now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.fails == nil {
		g.fails = map[string][]time.Time{}
	}
	if _, ok := g.fails[ip]; !ok && len(g.fails) >= maxTracked {
		for k := range g.fails { // forget one address rather than grow
			delete(g.fails, k)
			break
		}
	}
	g.fails[ip] = append(g.recent(ip, now), now)
}

// Authorize decides whether r may use the standby's owner scope. It
// returns the principal, or a Denial to answer. Every decision is audited.
func (g *Gate) Authorize(r *http.Request) (*Principal, *Denial) {
	now, ip := g.now(), RemoteIP(r)
	ev := Event{Time: now.UTC(), IP: ip, Method: r.Method, Path: r.URL.Path}
	deny := func(d *Denial, account string) (*Principal, *Denial) {
		ev.Result, ev.Code, ev.Account, ev.Detail = "denied", d.Code, account, d.Detail
		if g.Audit != nil {
			g.Audit(ev)
		}
		return nil, d
	}
	if g.limited(ip, now) {
		return deny(&Denial{Status: http.StatusTooManyRequests, Code: CodeRateLimited, RetryAfter: int(FailureWindow / time.Second),
			Detail: "too many failed attempts from this address; try again in a minute"}, "")
	}
	tok := Bearer(r)
	if tok == "" {
		return deny(&Denial{Status: http.StatusUnauthorized, Code: CodeAuthRequired, Detail: "this standby node takes only the owner's API token as a bearer token"}, "")
	}
	p, err := g.Verifier.VerifyToken(r.Context(), tok, ip)
	switch {
	case errors.Is(err, ErrRateLimited):
		return deny(&Denial{Status: http.StatusTooManyRequests, Code: CodeRateLimited, RetryAfter: int(FailureWindow / time.Second), Detail: "too many attempts from this address"}, "")
	case errors.Is(err, ErrNotAllowed):
		g.fail(ip, now)
		return deny(&Denial{Status: http.StatusForbidden, Code: CodeNotAllowed, Detail: err.Error()}, "")
	case errors.Is(err, ErrUnavailable):
		return deny(&Denial{Status: http.StatusServiceUnavailable, Code: CodeUnavailable, Detail: "the token could not be checked (this node's database did not answer)"}, "")
	case err != nil || p == nil || !p.Token:
		g.fail(ip, now)
		return deny(&Denial{Status: http.StatusUnauthorized, Code: CodeInvalidToken, Detail: "invalid API token"}, "")
	}
	rec, err := g.Owners.OwnerRecord(r.Context())
	switch {
	case err != nil:
		return deny(&Denial{Status: http.StatusServiceUnavailable, Code: CodeUnavailable, Detail: "the owner record could not be read (this node's database did not answer)"}, p.Name)
	case rec == nil:
		return deny(&Denial{Status: http.StatusConflict, Code: CodeNotOwned, Detail: "this node has no owner: its standby scope is for the owner's token only"}, p.Name)
	case rec.AccountID == "" || p.AccountID != rec.AccountID:
		g.fail(ip, now)
		return deny(&Denial{Status: http.StatusForbidden, Code: CodeNotOwner, Detail: "only the owner's token (" + rec.Name + ") may use this standby node"}, p.Name)
	case !Allowed(rec.CallerAddresses, ip):
		return deny(&Denial{Status: http.StatusForbidden, Code: CodeSource, Detail: "the owner token may not be used from this address"}, p.Name)
	}
	ev.Result, ev.Account = "granted", p.Name
	if g.Audit != nil {
		g.Audit(ev)
	}
	return p, nil
}

type ctxKey struct{}

// PrincipalFrom is the principal Middleware authorized (nil outside it).
func PrincipalFrom(ctx context.Context) *Principal {
	p, _ := ctx.Value(ctxKey{}).(*Principal)
	return p
}

// WriteDenial answers a Denial as an application/problem+json document
// (the node API's problem shape: code, status, detail).
func WriteDenial(w http.ResponseWriter, d *Denial) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Cache-Control", "no-store")
	if d.RetryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(d.RetryAfter))
	}
	w.WriteHeader(d.Status)
	_, _ = w.Write([]byte(`{"status":` + strconv.Itoa(d.Status) + `,"code":` + quote(d.Code) + `,"detail":` + quote(d.Detail) + `}` + "\n"))
}

// Middleware serves next only to an authorized request; the principal is
// in the request's context (PrincipalFrom).
func (g *Gate) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p, d := g.Authorize(r)
		if d != nil {
			WriteDenial(w, d)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, p)))
	})
}

func quote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
