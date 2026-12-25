// Package ownerclaim is the protocol by which an EasyOpen5GS core takes
// ownership of an EasyDNS node (architecture §7.2). The node shows one
// pasteable owner code; the operator pastes it into the core; the core
// proves it knows the code and receives an owner token.
//
//   - The owner code carries the node's management address and web/API
//     port, the SHA-256 fingerprint of its HTTPS certificate and a 128-bit
//     one-time secret. The core connects pinned to that fingerprint.
//   - The secret never crosses the network. Both sides derive keys from it
//     with HKDF-SHA256, salted with the product and the certificate
//     fingerprint: a core that reached another server than the one the code
//     names derives other keys, and the node refuses its proof.
//   - Two round trips, as in the EasyCore HA join (hajoin): the hello proves
//     the code to the node and the node's reply proves it back with a fresh
//     one-time server nonce; the claim is bound to both nonces, and the
//     owner token comes back sealed (AES-256-GCM) under a key derived from
//     the secret and both nonces, not only by TLS.
//   - Every message carries a fresh nonce and its time; the node keeps the
//     nonces it saw (replay) and refuses times more than ClockSkew away.
//   - A code is valid CodeTTL, used once and burnt after MaxFailures wrong
//     proofs. The node rate-limits the claim endpoints per address.
//
// The package uses the standard library only and imports nothing of
// EasyDNS, so the core can copy it verbatim: Claimer and Client are the
// core's side, Offer is the node's. docs/guides/easyopen5gs-ownership.md is
// the contract.
package legacy

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// CodePrefix starts every owner code (version 1).
const CodePrefix = "edns-owner1:"

// SecretLen is the length of a code's one-time secret in bytes (128 bits).
const SecretLen = 16

// ErrCodeFormat is a string that is not an owner code (a typo, a cut-off
// paste, another product's code).
var ErrCodeFormat = errors.New("not an EasyDNS owner code (it starts with " + CodePrefix + "; paste all of it)")

// Code is a decoded owner code.
type Code struct {
	// Address is the node's management address and web/API port.
	Address netip.AddrPort
	// Fingerprint is the SHA-256 fingerprint of the node's HTTPS
	// certificate, upper-case hex pairs separated by colons.
	Fingerprint string
	// Secret is the one-time secret (SecretLen bytes). It never leaves the
	// core: only proofs made with keys derived from it do.
	Secret []byte
}

// NewSecret makes a one-time secret.
func NewSecret() []byte {
	b := make([]byte, SecretLen)
	if _, err := RandRead(b); err != nil {
		panic(err) // crypto/rand never fails on Linux
	}
	return b
}

// String encodes the code: CodePrefix, then the unpadded base64url
// (RFC 4648 §5) of
//
//	version (1 byte, 1) | address length (1 byte, 4 or 16) | address |
//	port (2 bytes, big endian) | certificate SHA-256 (32 bytes) |
//	secret (16 bytes) | checksum (the first 4 bytes of the SHA-256 of
//	everything before it)
func (c Code) String() string {
	a := c.Address.Addr().Unmap()
	var raw []byte
	if a.Is4() {
		v := a.As4()
		raw = append([]byte{1, 4}, v[:]...)
	} else {
		v := a.As16()
		raw = append([]byte{1, 16}, v[:]...)
	}
	raw = binary.BigEndian.AppendUint16(raw, c.Address.Port())
	fp, _ := fingerprintBytes(c.Fingerprint)
	raw = append(raw, fp...)
	raw = append(raw, c.Secret...)
	sum := sha256.Sum256(raw)
	raw = append(raw, sum[:4]...)
	return CodePrefix + base64.RawURLEncoding.EncodeToString(raw)
}

// Base is the node's API base URL (https, the code's address and port).
func (c Code) Base() string {
	if c.Address.Port() == 443 {
		if c.Address.Addr().Is4() {
			return "https://" + c.Address.Addr().String()
		}
		return "https://[" + c.Address.Addr().String() + "]"
	}
	return "https://" + c.Address.String()
}

// ParseCode decodes an owner code as pasted: surrounding and embedded
// white space (a wrapped paste) is ignored.
func ParseCode(s string) (Code, error) {
	s = strings.Join(strings.Fields(s), "")
	rest, ok := strings.CutPrefix(s, CodePrefix)
	if !ok {
		return Code{}, ErrCodeFormat
	}
	raw, err := base64.RawURLEncoding.DecodeString(rest)
	if err != nil || len(raw) < 2 {
		return Code{}, ErrCodeFormat
	}
	if raw[0] != 1 {
		return Code{}, fmt.Errorf("%w: version %d", ErrCodeFormat, raw[0])
	}
	al := int(raw[1])
	if al != 4 && al != 16 {
		return Code{}, ErrCodeFormat
	}
	if len(raw) != 2+al+2+32+SecretLen+4 {
		return Code{}, fmt.Errorf("%w: it is cut off or too long", ErrCodeFormat)
	}
	body, sum := raw[:len(raw)-4], raw[len(raw)-4:]
	if want := sha256.Sum256(body); string(want[:4]) != string(sum) {
		return Code{}, fmt.Errorf("%w: its checksum does not match (a character was changed)", ErrCodeFormat)
	}
	addr, _ := netip.AddrFromSlice(raw[2 : 2+al])
	p := 2 + al
	port := binary.BigEndian.Uint16(raw[p : p+2])
	if port == 0 || !addr.IsValid() || addr.IsUnspecified() {
		return Code{}, ErrCodeFormat
	}
	fp := raw[p+2 : p+2+32]
	secret := append([]byte(nil), raw[p+34:p+34+SecretLen]...)
	return Code{Address: netip.AddrPortFrom(addr.Unmap(), port), Fingerprint: formatFingerprint(fp), Secret: secret}, nil
}

// NormFingerprint canonicalises a SHA-256 certificate fingerprint to
// upper-case hex pairs separated by colons (the System → Certificate form).
// "sha256:" in front, colons, spaces and dashes are accepted.
func NormFingerprint(s string) (string, error) {
	b, err := fingerprintBytes(s)
	if err != nil {
		return "", err
	}
	return formatFingerprint(b), nil
}

// Fingerprint is the SHA-256 fingerprint of a DER certificate.
func Fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return formatFingerprint(sum[:])
}

func fingerprintBytes(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if len(s) >= 7 && strings.EqualFold(s[:7], "sha256:") {
		s = s[7:]
	}
	h := strings.ToUpper(strings.NewReplacer(":", "", " ", "", "-", "").Replace(s))
	if len(h) != 64 {
		return nil, errors.New("a SHA-256 fingerprint has 64 hex digits")
	}
	out := make([]byte, 32)
	for i := range 32 {
		hi, ok1 := hexVal(h[2*i])
		lo, ok2 := hexVal(h[2*i+1])
		if !ok1 || !ok2 {
			return nil, errors.New("a fingerprint is hex digits")
		}
		out[i] = hi<<4 | lo
	}
	return out, nil
}

func hexVal(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

func formatFingerprint(b []byte) string {
	const digits = "0123456789ABCDEF"
	var sb strings.Builder
	for i, v := range b {
		if i > 0 {
			sb.WriteByte(':')
		}
		sb.WriteByte(digits[v>>4])
		sb.WriteByte(digits[v&15])
	}
	return sb.String()
}
