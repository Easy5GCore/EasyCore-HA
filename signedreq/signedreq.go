// Package signedreq is the HMAC request signing of the EasyCore signed
// switchover: the call POST /ha/switchover that the packet core sends to a
// pair node's public role port (the ePDG pair's easycore-ha controller). It
// was extracted from cmd/easycore-ha so that a caller (EasyManager, the
// packet core) and any other node can sign and verify the same wire. The
// wire is frozen: golden_test.go pins it with vectors made by the code
// before the move, and a deployed controller keeps interoperating.
//
// The key is the switchover key: HMAC-SHA256(pair key, KeyContext). Both
// nodes of a pair derive the same one from the pair key they already share;
// a caller is given the switchover key (never the pair key, which it cannot
// recover from it). The key opens the signed call and nothing else.
//
// A request carries, besides its JSON body:
//
//	X-EasyCore-Time:      the sender's clock, Unix seconds
//	X-EasyCore-Nonce:     16 to 32 random bytes, hex
//	X-EasyCore-Signature: v1=<hex HMAC-SHA256(key, RequestMAC input)>
//
// The signed text is "easycore-ha switchover request v1\n" + method + "\n"
// + path + "\n" + time + "\n" + nonce + "\n" + hex(SHA-256(body)). A
// verifier refuses a time more than Window from its own clock and a nonce
// it saw in the last 2 x Window. Every answer is signed the same way
// (header X-EasyCore-Signature, over "easycore-ha switchover reply v1\n" +
// nonce + "\n" + status + "\n" + hex(SHA-256(body))), so the caller knows
// the answer is the pair's.
//
// Signer is the caller's side (it signs a request and checks the reply);
// Verifier is the node's (it checks a request, in the order the controller
// always did: presence, form, signature, clock, replay). The package uses
// the standard library only.
package signedreq

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"
)

const (
	// KeyContext derives the switchover key from the pair key.
	KeyContext = "easycore-ha epdg switchover v1"
	// KeyIDContext names a key without giving it away.
	KeyIDContext = "easycore-ha switchover key id v1"
	// RequestContext and ReplyContext start the signed texts.
	RequestContext = "easycore-ha switchover request v1"
	ReplyContext   = "easycore-ha switchover reply v1"

	// Window is how far the sender's clock may be from the verifier's.
	Window = 60 * time.Second
	// NonceMax bounds the nonces a cache keeps (a flood is refused, never
	// grown).
	NonceMax = 4096

	// HeaderTime, HeaderNonce and HeaderSignature are the request headers
	// (HeaderSignature is also the reply's).
	HeaderTime      = "X-EasyCore-Time"
	HeaderNonce     = "X-EasyCore-Nonce"
	HeaderSignature = "X-EasyCore-Signature"
)

// DeriveKey derives the switchover key from the pair key.
func DeriveKey(pairKey []byte) []byte {
	m := hmac.New(sha256.New, pairKey)
	m.Write([]byte(KeyContext))
	return m.Sum(nil)
}

// KeyID names a switchover key (16 hex characters): a caller compares it
// with the one a node reports before it signs anything.
func KeyID(key []byte) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(KeyIDContext))
	return hex.EncodeToString(m.Sum(nil))[:16]
}

// BodyDigest is the hex SHA-256 of a body.
func BodyDigest(b []byte) string {
	d := sha256.Sum256(b)
	return hex.EncodeToString(d[:])
}

// RequestMAC is the signature of a request: "v1=" and the hex HMAC.
func RequestMAC(key []byte, method, path, ts, nonce string, body []byte) string {
	m := hmac.New(sha256.New, key)
	fmt.Fprintf(m, "%s\n%s\n%s\n%s\n%s\n%s", RequestContext, method, path, ts, nonce, BodyDigest(body))
	return "v1=" + hex.EncodeToString(m.Sum(nil))
}

// ReplyMAC is the signature of an answer to the request with nonce.
func ReplyMAC(key []byte, nonce string, status int, body []byte) string {
	m := hmac.New(sha256.New, key)
	fmt.Fprintf(m, "%s\n%s\n%d\n%s", ReplyContext, nonce, status, BodyDigest(body))
	return "v1=" + hex.EncodeToString(m.Sum(nil))
}

// ValidNonce reports a nonce of 32 to 64 hex characters.
func ValidNonce(n string) bool {
	if len(n) < 32 || len(n) > 64 {
		return false
	}
	_, err := hex.DecodeString(n)
	return err == nil
}

// NewNonce is 16 random bytes, hex.
func NewNonce() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand never fails on Linux
	}
	return hex.EncodeToString(b)
}

// NonceCache remembers the nonces of recent requests.
type NonceCache struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

// Add reports false, with the reason, for a nonce seen within keep (a
// replay) or when the cache is full.
func (c *NonceCache) Add(nonce string, now time.Time, keep time.Duration) (bool, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seen == nil {
		c.seen = map[string]time.Time{}
	}
	for n, until := range c.seen {
		if now.After(until) {
			delete(c.seen, n)
		}
	}
	if _, ok := c.seen[nonce]; ok {
		return false, "replayed request (nonce already used)"
	}
	if len(c.seen) >= NonceMax {
		return false, "too many requests; try again in a minute"
	}
	c.seen[nonce] = now.Add(keep)
	return true, ""
}

// ErrUnauthorized matches every Refusal.
var ErrUnauthorized = errors.New("unauthorized signed request")

// Refusal is a request that is not authentic. Reason is the text the
// controller answers 401 with.
type Refusal struct{ Reason string }

func (r *Refusal) Error() string { return r.Reason }

// Is matches ErrUnauthorized.
func (r *Refusal) Is(target error) bool { return target == ErrUnauthorized }

// Verifier checks signed requests on the node's side.
type Verifier struct {
	// Key is the switchover key.
	Key []byte
	// Window is the clock tolerance (Window when 0).
	Window time.Duration
	// Now is the clock (time.Now when nil).
	Now    func() time.Time
	nonces NonceCache
}

func (v *Verifier) window() time.Duration {
	if v.Window > 0 {
		return v.Window
	}
	return Window
}

func (v *Verifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

// Verify checks the signature, the clock and the nonce of a request whose
// body was already read. It returns a *Refusal (matching ErrUnauthorized)
// for a request that is not authentic and nil for an authentic one, whose
// nonce is then spent. Check order: headers present, time and nonce
// well-formed, signature, clock, replay.
func (v *Verifier) Verify(method, path string, h http.Header, body []byte) error {
	ts, nonce, sig := h.Get(HeaderTime), h.Get(HeaderNonce), h.Get(HeaderSignature)
	sec, terr := strconv.ParseInt(ts, 10, 64)
	switch {
	case ts == "" || nonce == "" || sig == "":
		return &Refusal{"unsigned request"}
	case terr != nil || !ValidNonce(nonce):
		return &Refusal{"malformed time or nonce"}
	case !hmac.Equal([]byte(sig), []byte(RequestMAC(v.Key, method, path, ts, nonce, body))):
		return &Refusal{"bad signature (wrong switchover key?)"}
	}
	now, w := v.now(), v.window()
	if skew := now.Sub(time.Unix(sec, 0)); skew > w || skew < -w {
		return &Refusal{fmt.Sprintf("the request's time is %s from this node's clock (more than %s): check both clocks", skew.Round(time.Second), w)}
	}
	if ok, why := v.nonces.Add(nonce, now, 2*w); !ok {
		return &Refusal{why}
	}
	return nil
}

// Reply signs an answer to the request with nonce: the value of the reply's
// X-EasyCore-Signature header.
func (v *Verifier) Reply(nonce string, status int, body []byte) string {
	return ReplyMAC(v.Key, nonce, status, body)
}

// Signer signs requests on the caller's side.
type Signer struct {
	// Key is the switchover key.
	Key []byte
	// Now is the clock (time.Now when nil).
	Now func() time.Time
}

// Sign sets the time, nonce and signature headers on h for a request with
// the method, path and body, and returns the nonce (needed to check the
// reply).
func (s Signer) Sign(h http.Header, method, path string, body []byte) string {
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	ts, nonce := strconv.FormatInt(now().Unix(), 10), NewNonce()
	h.Set(HeaderTime, ts)
	h.Set(HeaderNonce, nonce)
	h.Set(HeaderSignature, RequestMAC(s.Key, method, path, ts, nonce, body))
	return nonce
}

// CheckReply reports whether an answer (its signature header, status and
// body) is the pair's answer to the request with nonce.
func (s Signer) CheckReply(h http.Header, nonce string, status int, body []byte) bool {
	return hmac.Equal([]byte(h.Get(HeaderSignature)), []byte(ReplyMAC(s.Key, nonce, status, body)))
}
