package ha

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"slices"
)

// IdentityHash is what both nodes of a pair must agree on before either
// promotes over the other (E): the floating set, the upstream router and
// the two router IDs (node a's first). It leaves the software version out,
// so a node upgraded first still agrees with the other.
func IdentityHash(floating []netip.Addr, upstream, ridA, ridB netip.Addr) string {
	fl := slices.Clone(floating)
	slices.SortFunc(fl, func(a, b netip.Addr) int { return a.Compare(b) })
	fl = slices.Compact(fl)
	h := sha256.New()
	h.Write([]byte("easyopen5gs-ha-identity-v1\n"))
	for _, a := range fl {
		h.Write([]byte("floating " + a.String() + "\n"))
	}
	h.Write([]byte("upstream " + upstream.String() + "\n"))
	h.Write([]byte("a " + ridA.String() + "\nb " + ridB.String() + "\n"))
	return hex.EncodeToString(h.Sum(nil)[:16])
}
