package ownerclaim

// Claim-at-birth: the preseed mode.
//
// The normal code is made on a running node and carries the node's
// certificate fingerprint. A node that EasyManager is about to create has
// no certificate yet, and nobody to read a code to. So the manager makes
// the secret S itself and puts only a verifier of it into the node's
// cloud-init seed: /etc/<product>/owner-preseed.json (root, 0600).
//
//   - The verifier V is HKDF-SHA256(S, salt = SHA-256 of the product's
//     preseed label, info = "<product>-owner preseed verifier"). The node
//     never holds S. Whoever reads the seed holds V, which can claim the
//     node, so the seed limits the damage three ways: the preseed expires
//     (PreseedTTL, 2 h), the claim must come from the preseed's caller
//     addresses (the node's API enforces that with Offer.Preseed), and the
//     manager claims within seconds of the node's callback.
//   - On first start the node turns the preseed into an Offer
//     (Spec.TakePreseed), bound to the certificate it just made, and
//     shreds the file (Shred). The offer has no code.
//   - The manager claims with S and the node's address
//     (Spec.NewPreseedClient). Both sides derive the hello key from V
//     alone: it holds no fingerprint. The node's HelloReply names its
//     certificate fingerprint inside the MAC, which is keyed by V, so the
//     pin is authenticated without being known in advance; the claimer
//     checks that the certificate of its TLS connection is that one, and
//     the claim keys (HKDF of V, salted with the product and that
//     fingerprint) bind the claim and the sealed token to it.
//
// The wire of the normal code is untouched; golden_specs_test.go and
// golden_test.go pin it.

import (
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"time"
)

// Limits and versions of a preseed.
const (
	// PreseedTTL is the longest a preseed is valid (and the default).
	PreseedTTL = 2 * time.Hour
	// PreseedVersion is the preseed file's format version.
	PreseedVersion = 1
	// VerifierLen is the verifier's length in bytes.
	VerifierLen = 32
)

// Errors of the preseed.
var (
	ErrPreseedExpired = errors.New("the owner preseed has expired: the manager makes a new one")
	ErrPreseedFormat  = errors.New("not an owner preseed")
)

// PreseedInfo says who preseeded the node and where the claim may come
// from. Nothing in it is secret.
type PreseedInfo struct {
	// Manager is the claiming app's name and URL, for the node's UI.
	Manager PreseedManager `json:"manager"`
	// CallerAddresses are the addresses or CIDRs the claim (and the owner
	// token it makes) must come from; the node refuses others.
	CallerAddresses []string `json:"caller_addresses,omitempty"`
}

// PreseedManager names the manager.
type PreseedManager struct {
	Name string `json:"name"`
	URL  string `json:"url,omitempty"`
}

// Preseed is the content of /etc/<product>/owner-preseed.json.
type Preseed struct {
	V       int    `json:"v"`
	Product string `json:"product"`
	// Verifier is the base64 (raw, standard alphabet) verifier of the
	// secret, VerifierLen bytes.
	Verifier string `json:"verifier"`
	PreseedInfo
	// NotAfter is when the preseed stops being valid.
	NotAfter time.Time `json:"not_after"`
}

// PreseedPath is where the node finds its preseed.
func (s Spec) PreseedPath() string { return "/etc/" + s.Product + "/owner-preseed.json" }

func (s Spec) preseedSalt() []byte {
	h := sha256.Sum256([]byte(s.Product + "-owner-preseed-v1|" + s.Product))
	return h[:]
}

// PreseedVerifier derives the verifier of a secret (NewSecret) for this
// product.
func (s Spec) PreseedVerifier(secret []byte) ([]byte, error) {
	if len(secret) != SecretLen {
		return nil, errors.New("an owner code's secret has 16 bytes")
	}
	return hkdf.Key(sha256.New, secret, s.preseedSalt(), s.Product+"-owner preseed verifier", VerifierLen)
}

// NewPreseed makes the preseed for secret: valid ttl (PreseedTTL when 0,
// never longer) from now. The caller keeps the secret and puts the preseed
// into the node's seed.
func (s Spec) NewPreseed(secret []byte, info PreseedInfo, now time.Time, ttl time.Duration) (Preseed, error) {
	if err := s.Validate(); err != nil {
		return Preseed{}, err
	}
	v, err := s.PreseedVerifier(secret)
	if err != nil {
		return Preseed{}, err
	}
	if ttl <= 0 {
		ttl = PreseedTTL
	}
	if ttl > PreseedTTL {
		return Preseed{}, fmt.Errorf("a preseed is valid at most %s", PreseedTTL)
	}
	return Preseed{V: PreseedVersion, Product: s.Product, Verifier: b64(v), PreseedInfo: info, NotAfter: now.UTC().Add(ttl)}, nil
}

// Marshal is the preseed's file content.
func (p Preseed) Marshal() ([]byte, error) { return json.MarshalIndent(p, "", "  ") }

// ParsePreseed decodes and checks a preseed file for this product at now:
// its version and product, its verifier, and that it has not expired nor
// claims more than PreseedTTL from now.
func (s Spec) ParsePreseed(b []byte, now time.Time) (Preseed, error) {
	var p Preseed
	if err := json.Unmarshal(b, &p); err != nil {
		return Preseed{}, fmt.Errorf("%w: %v", ErrPreseedFormat, err)
	}
	v, err := unb64(p.Verifier)
	switch {
	case p.V != PreseedVersion || p.Product != s.Product:
		return Preseed{}, fmt.Errorf("%w: it is for another product or version", ErrPreseedFormat)
	case err != nil || len(v) != VerifierLen:
		return Preseed{}, fmt.Errorf("%w: its verifier is malformed", ErrPreseedFormat)
	case now.After(p.NotAfter):
		return Preseed{}, ErrPreseedExpired
	case p.NotAfter.After(now.Add(PreseedTTL + ClockSkew)):
		return Preseed{}, fmt.Errorf("%w: it is valid longer than %s", ErrPreseedFormat, PreseedTTL)
	}
	return p, nil
}

// NewPreseedOffer opens the offer of a preseed for the node at addr whose
// certificate has fingerprint. The offer has no code: only the holder of
// the secret can claim it. It expires with the preseed.
func (s Spec) NewPreseedOffer(p Preseed, addr netip.AddrPort, fingerprint string, now time.Time) (*Offer, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	if _, err := s.ParsePreseedStruct(p, now); err != nil {
		return nil, err
	}
	fp, err := NormFingerprint(fingerprint)
	if err != nil {
		return nil, err
	}
	if !addr.IsValid() || addr.Port() == 0 || addr.Addr().IsUnspecified() {
		return nil, errors.New("the offer needs the node's management address and port")
	}
	v, _ := unb64(p.Verifier)
	id := make([]byte, 6)
	if _, err := randRead(id); err != nil {
		return nil, err
	}
	info := p.PreseedInfo
	return &Offer{spec: s, ID: fmt.Sprintf("%x", id), Product: s.Product, Verifier: v, Address: addr.String(), Fingerprint: fp,
		Created: now.UTC(), Expires: p.NotAfter.UTC(), Preseed: &info}, nil
}

// ParsePreseedStruct checks an already decoded preseed like ParsePreseed.
func (s Spec) ParsePreseedStruct(p Preseed, now time.Time) (Preseed, error) {
	b, err := json.Marshal(p)
	if err != nil {
		return Preseed{}, err
	}
	return s.ParsePreseed(b, now)
}

// TakePreseed is the node's first-start step: it reads the preseed at path
// (PreseedPath when empty), makes the offer for the node's address and
// certificate, and shreds the preseed and any extra files (cloud-init's
// copies, as glob patterns) whatever the outcome. It returns (nil, nil)
// when there is no preseed. The caller saves the offer before anything
// else; a crash after the shred but before the save loses the preseed, and
// the manager then makes a new seed.
func (s Spec) TakePreseed(path string, extra []string, addr netip.AddrPort, fingerprint string, now time.Time) (*Offer, error) {
	if path == "" {
		path = s.PreseedPath()
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = Shred(append([]string{path}, extra...)...) }()
	p, err := s.ParsePreseed(b, now)
	if err != nil {
		return nil, err
	}
	return s.NewPreseedOffer(p, addr, fingerprint, now)
}

// Shred overwrites each file (a glob pattern) with zeros, syncs it and
// removes it. A pattern that matches nothing is not an error; the first
// real error is returned after every file was tried.
func Shred(patterns ...string) error {
	var first error
	for _, pat := range patterns {
		files, err := filepath.Glob(pat)
		if err != nil {
			if first == nil {
				first = err
			}
			continue
		}
		for _, f := range files {
			if err := shredFile(f); err != nil && first == nil {
				first = err
			}
		}
	}
	return first
}

func shredFile(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if fi.Mode().IsRegular() {
		if f, err := os.OpenFile(path, os.O_WRONLY, 0); err == nil {
			_, werr := f.Write(make([]byte, fi.Size()))
			if serr := f.Sync(); werr == nil {
				werr = serr
			}
			_ = f.Close()
			if werr != nil {
				_ = os.Remove(path)
				return werr
			}
		}
	}
	return os.Remove(path)
}

// Preseeded reports whether the offer was made from a preseed.
func (o *Offer) Preseeded() bool { return len(o.Verifier) > 0 }

// CallerAllowed reports whether a claim from ip may be accepted: a preseed
// offer names the addresses it may come from (an empty list: anywhere); an
// ordinary offer has no restriction of its own.
func (o *Offer) CallerAllowed(ip string) bool {
	if o.Preseed == nil || len(o.Preseed.CallerAddresses) == 0 {
		return true
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	a = a.Unmap()
	for _, e := range o.Preseed.CallerAddresses {
		if p, err := netip.ParsePrefix(e); err == nil {
			if p.Contains(a) {
				return true
			}
		} else if x, err := netip.ParseAddr(e); err == nil && x.Unmap() == a {
			return true
		}
	}
	return false
}

// ------------------------------------------------------------------ keys

// derivePreseedKeys derives the keys of a preseed claim from the
// verifier. The hello key holds no fingerprint (the claimer does not know
// it yet); the claim keys are salted with the product and fingerprint.
func derivePreseedKeys(verifier []byte, product, fingerprint string) (keys, error) {
	if len(verifier) != VerifierLen {
		return keys{}, errors.New("an owner preseed's verifier has 32 bytes")
	}
	h, err := hkdf.Key(sha256.New, verifier, preseedHelloSalt(product), product+"-owner preseed hello", 32)
	if err != nil {
		return keys{}, err
	}
	k := keys{secret: verifier, hello: h, product: product, preseed: true}
	if fingerprint == "" {
		return k, nil
	}
	return k.bindFingerprint(fingerprint)
}

func preseedHelloSalt(product string) []byte {
	h := sha256.Sum256([]byte(product + "-owner-preseed-v1|" + product + "|hello"))
	return h[:]
}

// bindFingerprint salts the claim keys with the node's fingerprint.
func (k keys) bindFingerprint(fingerprint string) (keys, error) {
	fp, err := NormFingerprint(fingerprint)
	if err != nil {
		return keys{}, err
	}
	salt := sha256.Sum256([]byte(k.product + "-owner-preseed-v1|" + k.product + "|" + fp))
	k.salt, k.fp = salt[:], fp
	return k, nil
}

// ------------------------------------------------------------------ the claimer

// NewPreseedClaimer makes the claiming side for a node preseeded with the
// verifier of secret.
func (s Spec) NewPreseedClaimer(secret []byte) (*Claimer, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	v, err := s.PreseedVerifier(secret)
	if err != nil {
		return nil, err
	}
	k, err := derivePreseedKeys(v, s.Product, "")
	if err != nil {
		return nil, err
	}
	return &Claimer{spec: s, k: k, preseed: true}, nil
}

// NodeFingerprint is the node's certificate fingerprint a preseed claimer
// learnt from the authenticated hello reply ("" before CheckHelloReply).
func (c *Claimer) NodeFingerprint() string { return c.k.fp }

// NewPreseedClient makes a client that claims the preseeded node at base
// (its https URL). No fingerprint is known in advance: Claim learns it
// from the authenticated hello reply, checks that the certificate of the
// connection is that one, and claims over a connection pinned to it. The
// pin is in Result.Node.Fingerprint.
func (s Spec) NewPreseedClient(secret []byte, base string, timeout time.Duration) (*Client, error) {
	c, err := s.NewPreseedClaimer(secret)
	if err != nil {
		return nil, err
	}
	return &Client{Base: base, Claimer: c, timeout: timeout}, nil
}

// captureClient is an HTTPS client that accepts any certificate and
// records the SHA-256 fingerprint of the one the server presented; the
// caller must then check it against an authenticated value.
func captureClient(timeout time.Duration, seen *string) *http.Client {
	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, //nolint:gosec // the leaf is checked against the MAC-authenticated fingerprint
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("the server presented no certificate")
			}
			*seen = Fingerprint(raw[0])
			return nil
		},
	}
	return &http.Client{Timeout: timeout, Transport: &http.Transport{TLSClientConfig: cfg, Proxy: nil, DisableKeepAlives: true}}
}
