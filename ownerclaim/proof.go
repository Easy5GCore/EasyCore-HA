package ownerclaim

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"time"
)

// Version is the protocol version every message carries.
const Version = 1

// Limits of a code.
const (
	// CodeTTL is how long an owner code is valid.
	CodeTTL = time.Hour
	// MaxFailures wrong proofs burn the code.
	MaxFailures = 5
	// ClockSkew is how far a message's time may be from the node's clock.
	ClockSkew = 2 * time.Minute
	// NonceTTL is how long a hello reply's server nonce takes a claim.
	NonceTTL = 5 * time.Minute
)

// Error is an error of the node's side with its problem code and HTTP
// status (the API answers it as application/problem+json). The package's
// Err variables carry a generic text; Spec.Err words one for a product.
// Errors match by Code, so errors.Is works between the generic variable
// and any product's wording of it.
type Error struct {
	Code   string
	Status int
	Msg    string
}

func (e *Error) Error() string { return e.Msg }

// Is matches an Error of the same problem code.
func (e *Error) Is(target error) bool {
	t, ok := target.(*Error)
	return ok && t.Code == e.Code
}

// The node's errors, with a text that names no product (Spec.Err words
// them for one). Match them with errors.Is (the client maps the problem
// codes back to them).
var (
	ErrNoCode    = &Error{"owner.no_code", 404, "this node has no open owner code: make one on the node"}
	ErrExpired   = &Error{"owner.code_expired", 410, "the owner code has expired: make a new one on the node"}
	ErrBurnt     = &Error{"owner.code_burnt", 410, "the owner code was revoked or burnt after too many wrong attempts: make a new one on the node"}
	ErrUsed      = &Error{"owner.code_used", 409, "the owner code was already used"}
	ErrBadProof  = &Error{"owner.bad_proof", 403, "wrong owner code, or not the node whose certificate the code names"}
	ErrReplay    = &Error{"owner.replay", 409, "this message was already received (replay)"}
	ErrStale     = &Error{"owner.stale", 422, "the message's time is too far from the node's clock (check NTP on both sides)"}
	ErrVersion   = &Error{"owner.version", 422, "another owner protocol version or product"}
	ErrMalformed = &Error{"owner.malformed", 422, "malformed owner claim message"}
)

// Errs lists the node's protocol errors (the client maps codes with it).
var Errs = []*Error{ErrNoCode, ErrExpired, ErrBurnt, ErrUsed, ErrBadProof, ErrReplay, ErrStale, ErrVersion, ErrMalformed}

// ------------------------------------------------------------------ keys

// keys are derived from a code's secret, bound to the product and to the
// node's certificate fingerprint.
type keys struct {
	secret, salt, hello []byte
	fp, product         string
	// preseed: secret is the verifier (preseed.go), not a code's secret.
	preseed bool
}

func deriveKeys(secret []byte, fingerprint, product string) (keys, error) {
	if len(secret) != SecretLen {
		return keys{}, errors.New("an owner code's secret has 16 bytes")
	}
	fp, err := NormFingerprint(fingerprint)
	if err != nil {
		return keys{}, err
	}
	salt := sha256.Sum256([]byte(product + "-owner-v1|" + product + "|" + fp))
	h, err := hkdf.Key(sha256.New, secret, salt[:], product+"-owner hello", 32)
	if err != nil {
		return keys{}, err
	}
	return keys{secret: secret, salt: salt[:], hello: h, fp: fp, product: product}, nil
}

// session derives the claim's proof and sealing keys from the secret and
// both nonces of the hello.
func (k keys) session(helloNonce, serverNonce string) (claim, seal []byte, err error) {
	if claim, err = hkdf.Key(sha256.New, k.secret, k.salt, k.product+"-owner claim|"+helloNonce+"|"+serverNonce, 32); err != nil {
		return nil, nil, err
	}
	seal, err = hkdf.Key(sha256.New, k.secret, k.salt, k.product+"-owner seal|"+helloNonce+"|"+serverNonce, 32)
	return claim, seal, err
}

// mac is base64(HMAC-SHA256(key, label + "\n" + JSON of v)); v is the
// message with its mac field empty (omitted).
func mac(key []byte, label string, v any) string {
	b, _ := json.Marshal(v)
	m := hmac.New(sha256.New, key)
	m.Write([]byte(label + "\n"))
	m.Write(b)
	return b64(m.Sum(nil))
}

func checkMAC(key []byte, label string, v any, got string) bool {
	return hmac.Equal([]byte(mac(key, label, v)), []byte(got))
}

// tokenAAD binds the sealed token to the claim.
func tokenAAD(product, serverNonce, claimNonce, fingerprint string) []byte {
	return []byte(product + "-owner-v1 token|" + product + "|" + serverNonce + "|" + claimNonce + "|" + fingerprint)
}

func seal(key, plain, aad []byte) (nonce, sealed string, err error) {
	g, err := gcm(key)
	if err != nil {
		return "", "", err
	}
	n := make([]byte, g.NonceSize())
	if _, err := randRead(n); err != nil {
		return "", "", err
	}
	return b64(n), b64(g.Seal(nil, n, plain, aad)), nil
}

func open(key []byte, nonce, sealed string, aad []byte) ([]byte, error) {
	n, err1 := unb64(nonce)
	c, err2 := unb64(sealed)
	if err1 != nil || err2 != nil {
		return nil, ErrMalformed
	}
	g, err := gcm(key)
	if err != nil {
		return nil, err
	}
	if len(n) != g.NonceSize() {
		return nil, ErrMalformed
	}
	p, err := g.Open(nil, n, c, aad)
	if err != nil {
		return nil, ErrBadProof
	}
	return p, nil
}

func gcm(key []byte) (cipher.AEAD, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

func b64(b []byte) string            { return base64.RawStdEncoding.EncodeToString(b) }
func unb64(s string) ([]byte, error) { return base64.RawStdEncoding.DecodeString(s) }

// randRead is the source of every random value; a test fixes it.
var randRead = rand.Read

// newNonce is 16 random bytes, base64.
func newNonce() string {
	b := make([]byte, 16)
	if _, err := randRead(b); err != nil {
		panic(err)
	}
	return b64(b)
}

// ------------------------------------------------------------------ messages

// CoreInfo describes the claiming core. Nothing in it is secret.
type CoreInfo struct {
	InstanceID string `json:"instance_id" maxLength:"64" doc:"The core's instance ID (an EasyOpen5GS HA pair has one)"`
	Name       string `json:"name" maxLength:"128" doc:"The core's display name, shown on EasyDNS as \"Managed by EasyOpen5GS <name>\""`
	Product    string `json:"product" maxLength:"64" doc:"easyopen5gs"`
	Version    string `json:"version" maxLength:"64"`
}

// NodeInfo describes the EasyDNS node to the core. Nothing in it is secret.
type NodeInfo struct {
	InstanceID  string `json:"instance_id" doc:"The EasyDNS instance ID (both nodes of an EasyDNS HA pair report the same one)"`
	Hostname    string `json:"hostname"`
	Version     string `json:"version"`
	Address     string `json:"address" doc:"The management address and port the code names"`
	Fingerprint string `json:"fingerprint" doc:"The node's HTTPS certificate fingerprint the code names"`
}

// OwnerNode is one node of the core: its API URL and certificate pin.
type OwnerNode struct {
	Name        string `json:"name,omitempty" maxLength:"64" doc:"The node's name on the core (node a, node b), if it has one"`
	URL         string `json:"url" maxLength:"256" doc:"The node's web/API base URL (https)"`
	Fingerprint string `json:"fingerprint" maxLength:"128" doc:"SHA-256 fingerprint of the node's HTTPS certificate"`
}

// Owner is what the core registers as the node's owner.
type Owner struct {
	InstanceID string      `json:"instance_id" maxLength:"64" doc:"The core's instance ID (the hello's)"`
	Name       string      `json:"name" maxLength:"128" doc:"The core's display name"`
	Product    string      `json:"product" maxLength:"64" doc:"easyopen5gs"`
	Version    string      `json:"version" maxLength:"64"`
	Nodes      []OwnerNode `json:"nodes" maxItems:"4" doc:"The core's nodes (one for a standalone core, two for an HA pair)"`
	// CallerAddresses bind the owner token: it works only from them.
	CallerAddresses []string `json:"caller_addresses,omitempty" maxItems:"16" doc:"Addresses or CIDRs the core calls EasyDNS from; the owner token works only from them (absent: from anywhere)"`
}

// Hello is the core's first message: it proves knowledge of the code.
type Hello struct {
	V       int       `json:"v"`
	Product string    `json:"product"`
	Nonce   string    `json:"nonce" maxLength:"64"`
	Time    time.Time `json:"time"`
	Core    CoreInfo  `json:"core"`
	MAC     string    `json:"mac,omitempty" maxLength:"128"`
}

// HelloReply is the node's answer: its own description and a one-time
// server nonce for the claim, authenticated with the same key.
type HelloReply struct {
	V           int       `json:"v"`
	Product     string    `json:"product"`
	Nonce       string    `json:"nonce" doc:"The hello's nonce, echoed"`
	ServerNonce string    `json:"server_nonce"`
	Time        time.Time `json:"time"`
	Node        NodeInfo  `json:"node"`
	MAC         string    `json:"mac,omitempty"`
}

// Claim carries the owner record, bound to the hello's nonces.
type Claim struct {
	V           int       `json:"v"`
	Product     string    `json:"product"`
	HelloNonce  string    `json:"hello_nonce" maxLength:"64"`
	ServerNonce string    `json:"server_nonce" maxLength:"64"`
	Nonce       string    `json:"nonce" maxLength:"64"`
	Time        time.Time `json:"time"`
	Owner       Owner     `json:"owner"`
	MAC         string    `json:"mac,omitempty" maxLength:"128"`
}

// ClaimReply confirms the claim and carries the sealed owner token.
type ClaimReply struct {
	V           int    `json:"v"`
	Product     string `json:"product"`
	Accepted    bool   `json:"accepted"`
	Nonce       string `json:"nonce" doc:"The claim's nonce, echoed"`
	ServerNonce string `json:"server_nonce"`
	// Account and TokenPrefix name the owner's service account and token
	// (nothing secret).
	Account     string   `json:"account"`
	TokenPrefix string   `json:"token_prefix"`
	Node        NodeInfo `json:"node"`
	// SealNonce and SealedToken are the owner token, AES-256-GCM sealed.
	SealNonce   string `json:"seal_nonce"`
	SealedToken string `json:"sealed_token"`
	MAC         string `json:"mac,omitempty"`
}

// ------------------------------------------------------------------ the core

// Claimer is the core's side of one claim.
type Claimer struct {
	spec Spec
	code Code
	k    keys
	// preseed: the claimer knows the secret only (preseed.go); the node's
	// certificate fingerprint comes, authenticated, in the hello reply.
	preseed bool
	bound   bool
}

// NewClaimer parses a code of this product and derives its keys. A code
// of another product is refused as ErrCodeFormat.
func (s Spec) NewClaimer(code string) (*Claimer, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	c, err := s.ParseCode(code)
	if err != nil {
		return nil, err
	}
	k, err := deriveKeys(c.Secret, c.Fingerprint, s.Product)
	if err != nil {
		return nil, err
	}
	return &Claimer{spec: s, code: c, k: k}, nil
}

// Code is the parsed code (its address and fingerprint).
func (c *Claimer) Code() Code { return c.code }

// Hello makes a hello.
func (c *Claimer) Hello(core CoreInfo, now time.Time) Hello {
	h := Hello{V: Version, Product: c.spec.Product, Nonce: newNonce(), Time: now.UTC(), Core: core}
	h.MAC = mac(c.k.hello, "hello", h)
	return h
}

// CheckHelloReply verifies the node's answer to h.
func (c *Claimer) CheckHelloReply(h Hello, r HelloReply) error {
	if r.V != Version || r.Product != c.spec.Product {
		return c.spec.Err(ErrVersion)
	}
	if r.Nonce != h.Nonce || r.ServerNonce == "" {
		return ErrBadProof
	}
	got := r.MAC
	r.MAC = ""
	if !checkMAC(c.k.hello, "hello-reply", r, got) {
		return ErrBadProof
	}
	if c.preseed {
		// The reply's MAC is keyed by the verifier, so the node's
		// fingerprint inside it is the node's own: bind the session to it.
		k, err := c.k.bindFingerprint(r.Node.Fingerprint)
		if err != nil {
			return ErrBadProof
		}
		c.k, c.bound = k, true
	}
	return nil
}

// Claim makes the claim for a checked hello reply.
func (c *Claimer) Claim(h Hello, r HelloReply, owner Owner, now time.Time) (Claim, error) {
	if c.preseed && !c.bound {
		return Claim{}, errors.New("a preseed claim needs its hello reply checked first (CheckHelloReply)")
	}
	ck, _, err := c.k.session(h.Nonce, r.ServerNonce)
	if err != nil {
		return Claim{}, err
	}
	cl := Claim{V: Version, Product: c.spec.Product, HelloNonce: h.Nonce, ServerNonce: r.ServerNonce, Nonce: newNonce(), Time: now.UTC(), Owner: owner}
	cl.MAC = mac(ck, "claim", cl)
	return cl, nil
}

// OpenClaimReply verifies the node's confirmation and opens the token.
func (c *Claimer) OpenClaimReply(cl Claim, r ClaimReply) (string, error) {
	if r.V != Version || r.Product != c.spec.Product {
		return "", c.spec.Err(ErrVersion)
	}
	if !r.Accepted || r.Nonce != cl.Nonce || r.ServerNonce != cl.ServerNonce {
		return "", ErrBadProof
	}
	ck, sk, err := c.k.session(cl.HelloNonce, cl.ServerNonce)
	if err != nil {
		return "", err
	}
	got := r.MAC
	r.MAC = ""
	if !checkMAC(ck, "claim-reply", r, got) {
		return "", ErrBadProof
	}
	tok, err := open(sk, r.SealNonce, r.SealedToken, tokenAAD(c.spec.Product, cl.ServerNonce, cl.Nonce, c.k.fp))
	if err != nil {
		return "", err
	}
	return string(tok), nil
}

// ------------------------------------------------------------------ the node

// Pending is a server nonce handed out in a hello reply.
type Pending struct {
	HelloNonce string    `json:"hello_nonce"`
	Core       CoreInfo  `json:"core"`
	At         time.Time `json:"at"`
}

// Offer is the node's open owner code with what it has seen. Secret is
// the code's secret: the node keeps it encrypted and never shows it again
// after the code was made.
type Offer struct {
	spec        Spec
	ID          string    `json:"id"`
	Product     string    `json:"product"`
	Secret      []byte    `json:"-"`
	Address     string    `json:"address"`
	Fingerprint string    `json:"fingerprint"`
	Created     time.Time `json:"created"`
	Expires     time.Time `json:"expires"`
	Failures    int       `json:"failures"`
	Burnt       bool      `json:"burnt,omitempty"`
	// Used is when a claim with the code succeeded.
	Used time.Time `json:"used,omitzero"`
	// HelloFrom and HelloAt: the last core that proved the code.
	HelloFrom *CoreInfo `json:"hello_from,omitempty"`
	HelloAt   time.Time `json:"hello_at,omitzero"`
	// ServerNonces are the one-time nonces handed out in hello replies.
	ServerNonces map[string]Pending `json:"server_nonces,omitempty"`
	// Seen are the message nonces received (replay), kept until they are
	// older than the clock skew allows.
	Seen map[string]time.Time `json:"seen,omitempty"`
	// Verifier is a preseed offer's one-use verifier (see preseed.go): the
	// node keeps it the way it keeps Secret, encrypted, and never shows it.
	// A preseed offer has no Secret and no code.
	Verifier []byte `json:"-"`
	// Preseed is who preseeded the offer and from where it may be claimed.
	Preseed *PreseedInfo `json:"preseed,omitempty"`
}

// NewOffer opens an offer of this product for the node at addr whose
// certificate has fingerprint, valid ttl (CodeTTL when 0).
func (s Spec) NewOffer(addr netip.AddrPort, fingerprint string, now time.Time, ttl time.Duration) (*Offer, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	fp, err := NormFingerprint(fingerprint)
	if err != nil {
		return nil, err
	}
	if !addr.IsValid() || addr.Port() == 0 || addr.Addr().IsUnspecified() {
		return nil, errors.New("the code needs the node's management address and port")
	}
	if ttl <= 0 {
		ttl = CodeTTL
	}
	id := make([]byte, 6)
	if _, err := randRead(id); err != nil {
		return nil, err
	}
	return &Offer{spec: s, ID: fmt.Sprintf("%x", id), Product: s.Product, Secret: NewSecret(), Address: addr.String(), Fingerprint: fp,
		Created: now.UTC(), Expires: now.UTC().Add(ttl)}, nil
}

// Bind makes o, an offer read back from storage, an offer of this
// product: the stored state carries no spec. It returns o.
func (s Spec) Bind(o *Offer) *Offer {
	o.spec, o.Product = s, s.Product
	return o
}

// sp is the offer's spec. An offer that was never bound (decoded from
// JSON) takes the built-in spec of its Product, or a bare one that has no
// code prefix.
func (o *Offer) sp() Spec {
	if o.spec.Product != "" {
		return o.spec
	}
	for _, s := range Specs {
		if s.Product == o.Product {
			return s
		}
	}
	return Spec{Product: o.Product, Name: o.Product}
}

// Code is the offer's pasteable code.
func (o *Offer) Code() string {
	if o.Preseeded() {
		return ""
	}
	ap, _ := netip.ParseAddrPort(o.Address)
	return o.sp().Encode(Code{Address: ap, Fingerprint: o.Fingerprint, Secret: o.Secret})
}

// Open reports whether the code still takes a hello or a claim.
func (o *Offer) Open(now time.Time) error {
	if o == nil {
		return ErrNoCode
	}
	sp := o.sp()
	switch {
	case o.Burnt:
		return sp.Err(ErrBurnt)
	case !o.Used.IsZero():
		return ErrUsed
	case now.After(o.Expires):
		return sp.Err(ErrExpired)
	}
	return nil
}

// The states of a code (State).
const (
	StateWaiting   = "waiting"
	StateContacted = "contacted"
	StateExpired   = "expired"
	StateBurnt     = "burnt"
	StateUsed      = "used"
)

// States lists every state of a code.
var States = []string{StateWaiting, StateContacted, StateExpired, StateBurnt, StateUsed}

// State words the offer for the UI.
func (o *Offer) State(now time.Time) string {
	switch {
	case o.Burnt:
		return StateBurnt
	case !o.Used.IsZero():
		return StateUsed
	case now.After(o.Expires):
		return StateExpired
	case !o.HelloAt.IsZero():
		return StateContacted
	}
	return StateWaiting
}

func (o *Offer) keys() (keys, error) {
	if o.Preseeded() {
		return derivePreseedKeys(o.Verifier, o.Product, o.Fingerprint)
	}
	return deriveKeys(o.Secret, o.Fingerprint, o.Product)
}

// fresh checks a message's time and nonce, and records the nonce.
func (o *Offer) fresh(nonce string, at, now time.Time) error {
	if nonce == "" {
		return fmt.Errorf("%w: no nonce", ErrMalformed)
	}
	if d := now.Sub(at); d > ClockSkew || d < -ClockSkew {
		return o.sp().Err(ErrStale)
	}
	for n, t := range o.Seen {
		if now.Sub(t) > 2*ClockSkew {
			delete(o.Seen, n)
		}
	}
	if _, ok := o.Seen[nonce]; ok {
		return ErrReplay
	}
	if o.Seen == nil {
		o.Seen = map[string]time.Time{}
	}
	o.Seen[nonce] = now.UTC()
	return nil
}

// fail counts a wrong proof and burns the code at MaxFailures.
func (o *Offer) fail() error {
	o.Failures++
	if o.Failures >= MaxFailures {
		o.Burnt = true
	}
	return ErrBadProof
}

// AcceptHello checks a hello and answers it as self. The caller saves the
// offer whatever the result (failures and nonces count).
func (o *Offer) AcceptHello(h Hello, self NodeInfo, now time.Time) (HelloReply, error) {
	if err := o.Open(now); err != nil {
		return HelloReply{}, err
	}
	if h.V != Version || h.Product != o.Product {
		return HelloReply{}, ErrVersion
	}
	k, err := o.keys()
	if err != nil {
		return HelloReply{}, err
	}
	got := h.MAC
	h.MAC = ""
	if !checkMAC(k.hello, "hello", h, got) {
		return HelloReply{}, o.fail()
	}
	if err := o.fresh(h.Nonce, h.Time, now); err != nil {
		return HelloReply{}, err
	}
	core := h.Core
	o.HelloFrom, o.HelloAt = &core, now.UTC()
	for n, p := range o.ServerNonces {
		if now.Sub(p.At) > NonceTTL {
			delete(o.ServerNonces, n)
		}
	}
	sn := newNonce()
	if o.ServerNonces == nil {
		o.ServerNonces = map[string]Pending{}
	}
	o.ServerNonces[sn] = Pending{HelloNonce: h.Nonce, Core: h.Core, At: now.UTC()}
	if o.Preseeded() {
		// The reply tells the claimer which certificate it reached, inside
		// the MAC: that is how a preseed claim learns its pin.
		self.Fingerprint = o.Fingerprint
	}
	r := HelloReply{V: Version, Product: o.Product, Nonce: h.Nonce, ServerNonce: sn, Time: now.UTC(), Node: self}
	r.MAC = mac(k.hello, "hello-reply", r)
	return r, nil
}

// Accepted is a claim whose proof holds: the caller creates the owner
// record and token, marks the offer used (MarkUsed) and answers with
// Reply.
type Accepted struct {
	Claim Claim
	// Hello is the core the hello described.
	Hello           CoreInfo
	claimKey, sealK []byte
	fp, product     string
}

// AcceptClaim checks a claim. The server nonce it names is spent whatever
// the result; the code stays open until MarkUsed. The caller saves the
// offer whatever the result.
func (o *Offer) AcceptClaim(c Claim, now time.Time) (*Accepted, error) {
	if err := o.Open(now); err != nil {
		return nil, err
	}
	if c.V != Version || c.Product != o.Product {
		return nil, ErrVersion
	}
	p, ok := o.ServerNonces[c.ServerNonce]
	if !ok || c.ServerNonce == "" || p.HelloNonce != c.HelloNonce || now.Sub(p.At) > NonceTTL {
		// Not a nonce this node handed out (for this hello), an old one, or
		// one already used.
		delete(o.ServerNonces, c.ServerNonce)
		return nil, o.fail()
	}
	delete(o.ServerNonces, c.ServerNonce)
	k, err := o.keys()
	if err != nil {
		return nil, err
	}
	ck, sk, err := k.session(c.HelloNonce, c.ServerNonce)
	if err != nil {
		return nil, err
	}
	got := c.MAC
	c.MAC = ""
	if !checkMAC(ck, "claim", c, got) {
		return nil, o.fail()
	}
	if err := o.fresh(c.Nonce, c.Time, now); err != nil {
		return nil, err
	}
	if c.Owner.InstanceID != p.Core.InstanceID {
		return nil, fmt.Errorf("%w: the claim names another core than the hello", ErrMalformed)
	}
	return &Accepted{Claim: c, Hello: p.Core, claimKey: ck, sealK: sk, fp: k.fp, product: o.Product}, nil
}

// MarkUsed spends the code.
func (o *Offer) MarkUsed(now time.Time) {
	o.Used = now.UTC()
	o.ServerNonces = nil
}

// Reply seals the owner token for the core and authenticates the answer.
func (a *Accepted) Reply(token, prefix, account string, node NodeInfo) (ClaimReply, error) {
	n, sealed, err := seal(a.sealK, []byte(token), tokenAAD(a.product, a.Claim.ServerNonce, a.Claim.Nonce, a.fp))
	if err != nil {
		return ClaimReply{}, err
	}
	r := ClaimReply{V: Version, Product: a.product, Accepted: true, Nonce: a.Claim.Nonce, ServerNonce: a.Claim.ServerNonce,
		Account: account, TokenPrefix: prefix, Node: node, SealNonce: n, SealedToken: sealed}
	r.MAC = mac(a.claimKey, "claim-reply", r)
	return r, nil
}

// ExpiresIn is the time left on the code (0 when it no longer takes a
// hello).
func (o *Offer) ExpiresIn(now time.Time) time.Duration {
	if o.Open(now) != nil {
		return 0
	}
	return o.Expires.Sub(now)
}
