package release

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Keyring is a set of trusted ed25519 release keys, by name.
type Keyring struct {
	keys map[string]ed25519.PublicKey
}

// NewKeyring returns an empty keyring.
func NewKeyring() *Keyring { return &Keyring{keys: map[string]ed25519.PublicKey{}} }

// ParsePublicKey reads one key: a PEM "PUBLIC KEY" block (PKIX), or the 32 raw
// bytes as base64 or hex (whitespace and a trailing comment line are ignored).
func ParsePublicKey(b []byte) (ed25519.PublicKey, error) {
	if blk, _ := pem.Decode(b); blk != nil {
		k, err := x509.ParsePKIXPublicKey(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("public key: %w", err)
		}
		pk, ok := k.(ed25519.PublicKey)
		if !ok {
			return nil, errors.New("public key is not ed25519")
		}
		return pk, nil
	}
	s := strings.TrimSpace(string(b))
	if i := strings.IndexAny(s, " \t\r\n"); i >= 0 {
		s = s[:i]
	}
	if raw, err := hex.DecodeString(s); err == nil && len(raw) == ed25519.PublicKeySize {
		return raw, nil
	}
	if raw, err := base64.StdEncoding.DecodeString(s); err == nil && len(raw) == ed25519.PublicKeySize {
		return raw, nil
	}
	return nil, errors.New("public key: not PEM, base64 or hex of 32 bytes")
}

// Add puts a key in the ring under a name.
func (k *Keyring) Add(name string, key ed25519.PublicKey) error {
	if name == "" || strings.ContainsAny(name, "/\\") {
		return fmt.Errorf("bad key name %q", name)
	}
	if len(key) != ed25519.PublicKeySize {
		return errors.New("bad ed25519 key length")
	}
	k.keys[name] = append(ed25519.PublicKey(nil), key...)
	return nil
}

// LoadDir reads every *.pub file in dir (the node's release-keys.d). A file
// that does not parse is an error: a key that silently fails to load would turn
// into "unknown signer" later. A missing directory is an empty keyring.
func LoadDir(dir string) (*Keyring, error) {
	k := NewKeyring()
	ents, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return k, nil
	}
	if err != nil {
		return nil, err
	}
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".pub") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		pk, err := ParsePublicKey(b)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		if err := k.Add(strings.TrimSuffix(e.Name(), ".pub"), pk); err != nil {
			return nil, err
		}
	}
	return k, nil
}

// Len is the number of keys.
func (k *Keyring) Len() int {
	if k == nil {
		return 0
	}
	return len(k.keys)
}

// Names lists the key names, sorted.
func (k *Keyring) Names() []string {
	if k == nil {
		return nil
	}
	out := make([]string, 0, len(k.keys))
	for n := range k.keys {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// Fingerprint is the short sha256 of a key, for display.
func Fingerprint(key ed25519.PublicKey) string {
	s := sha256.Sum256(key)
	return hex.EncodeToString(s[:8])
}

// ErrBadSignature means no key of the ring verifies the signature.
var ErrBadSignature = errors.New("the release signature does not match any trusted key")

// Verify checks sig over msg against every key and returns the name of the key
// that verified it.
func (k *Keyring) Verify(msg, sig []byte) (string, error) {
	if len(sig) != ed25519.SignatureSize {
		return "", ErrBadSignature
	}
	for _, n := range k.Names() {
		if ed25519.Verify(k.keys[n], msg, sig) {
			return n, nil
		}
	}
	return "", ErrBadSignature
}

// ParseSignature reads a detached signature: the raw 64 bytes, or their
// base64 or hex text.
func ParseSignature(b []byte) ([]byte, error) {
	if len(b) == ed25519.SignatureSize {
		return b, nil
	}
	s := strings.TrimSpace(string(b))
	if raw, err := hex.DecodeString(s); err == nil && len(raw) == ed25519.SignatureSize {
		return raw, nil
	}
	if raw, err := base64.StdEncoding.DecodeString(s); err == nil && len(raw) == ed25519.SignatureSize {
		return raw, nil
	}
	return nil, errors.New("signature: not 64 bytes, base64 or hex")
}
