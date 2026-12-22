package hanode

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// The encrypted pair link between the two nodes of a pair.
const (
	// LinkInterface is the WireGuard interface of the pair link.
	LinkInterface = "ha0"
	// WireGuardPort is the UDP port both nodes listen on for the pair
	// link. The firewall opens it only to the peer's transit address.
	WireGuardPort = 51844
)

// Product-named paths of the pair (product.go).
var (
	// ConfigDir holds the pair's local secrets (root only): /etc/<product>/ha.
	ConfigDir string
	// WireGuardKeyFile is this node's WireGuard private key. It is created
	// at pairing and never leaves the node. networkd reads it by path as
	// the user systemd-network, which cannot enter /etc/<product>: it
	// lives beside the networkd files (root:systemd-network 0640), under a
	// name the network changes never manage
	// (/etc/systemd/network/<product>-ha0.key).
	WireGuardKeyFile string
	// ActiveTargetWants is where the HA-managed units are linked to the
	// active target.
	ActiveTargetWants string
	// AppliedFile records the role the network was last made to match, so
	// a later deployment renders FRR for the same role and cost.
	AppliedFile string
)

// Applied is what the network was last made to match (AppliedFile).
type Applied struct {
	// Active is true for the active role.
	Active bool `json:"active"`
	// Cost is the OSPF cost of the floating interfaces.
	Cost int `json:"cost"`
}

// ReadApplied reads the applied role from path. ok is false when there is
// none: after a reboot (the file lives under /run) a node is a standby.
func ReadApplied(path string) (Applied, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Applied{}, false
	}
	var a Applied
	if json.Unmarshal(b, &a) != nil {
		return Applied{}, false
	}
	return a, true
}

// WriteApplied records the applied role at path, atomically.
func WriteApplied(path string, a Applied) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, _ := json.Marshal(a)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Unit file lines the network files of an HA node must never carry.
var (
	addressLine = regexp.MustCompile(`(?m)^Address=(\S+)\s*$`)
	routerIDRe  = regexp.MustCompile(`(?m)^\s*(?:bgp|ospf|ospf6) router-id (\S+)\s*$`)
	// sourceRe: the local addresses FRR sends from (a BGP session's
	// update source, the set src of the imported routes).
	sourceRe = regexp.MustCompile(`(?m)^\s*(?:neighbor \S+ update-source|set src) (\S+)\s*$`)
)

// isDummyFile reports whether a .network file is that of a dummy interface
// (the only links that carry floating service addresses): the renderer
// gives dummies and bridges ConfigureWithoutCarrier, and a /32 on a bridge
// is not a service address either way.
func isDummyFile(content string) bool {
	return strings.Contains(content, "\nConfigureWithoutCarrier=yes\n")
}

// floating reports whether the address line a of a dummy's file is a
// floating service address of this node: a /32 that is neither the node's
// own loopback nor its link address.
func (n Node) floating(a string) bool {
	p, err := netip.ParsePrefix(a)
	if err != nil || !p.Addr().Is4() || p.Bits() != 32 {
		return false
	}
	return p.Addr() != n.Loopback && p.Addr() != n.Link
}

// CheckNetFile refuses a networkd file that would make this node something
// it is not: an address of the peer (management, transit, loopback, link), or a
// floating service address in a persistent dummy file (those live only
// under /run, written when the node is active).
func (n Node) CheckNetFile(name, content string) error {
	for _, m := range addressLine.FindAllStringSubmatch(content, -1) {
		p, err := netip.ParsePrefix(m[1])
		if err != nil {
			continue
		}
		switch p.Addr() {
		case n.Peer.Management, n.Peer.Transit, n.Peer.Loopback, n.Peer.Link:
			return fmt.Errorf("%s: address %s belongs to the peer node, not to this one (%s)", name, p.Addr(), n.ID)
		}
		if isDummyFile(content) && n.floating(m[1]) {
			return fmt.Errorf("%s: floating address %s must not be persistent on an HA node: it is written under %s only while this node is active", name, p.Addr(), NetworkDropinDir)
		}
	}
	return nil
}

// CheckFRR refuses an FRR configuration whose router ID is not this node's
// transit address, or that sends from an address of the peer (a BGP update
// source or the set src of the imported routes on the peer's management,
// transit, loopback or link address).
func (n Node) CheckFRR(conf string) error {
	for _, m := range routerIDRe.FindAllStringSubmatch(conf, -1) {
		if m[1] != n.Transit.String() {
			return fmt.Errorf("router id %s is not this node's (%s): on an HA pair every node keeps its own", m[1], n.Transit)
		}
	}
	for _, m := range sourceRe.FindAllStringSubmatch(conf, -1) {
		a, err := netip.ParseAddr(m[1])
		if err != nil {
			continue // an interface name
		}
		switch a {
		case n.Peer.Management, n.Peer.Transit, n.Peer.Loopback, n.Peer.Link:
			return fmt.Errorf("source address %s belongs to the peer node, not to this one (%s): on an HA pair every node sends from its own", a, n.ID)
		}
	}
	return nil
}

// ScrubFloating removes the floating service addresses from a persistent
// dummy .network file (a restored snapshot made before the node joined the
// pair). Other files are returned as they are.
func (n Node) ScrubFloating(content string) string {
	if !isDummyFile(content) {
		return content
	}
	var out []string
	for _, l := range strings.Split(content, "\n") {
		if m := addressLine.FindStringSubmatch(l); m != nil && n.floating(m[1]) {
			continue
		}
		out = append(out, l)
	}
	return strings.Join(out, "\n")
}

// LoadOrNil is Load for callers that treat "not paired" as "no HA": nil
// for a single node, an error only for an unreadable or invalid file.
func LoadOrNil(path string) (*Node, error) {
	n, err := Load(path)
	if errors.Is(err, ErrNotPaired) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &n, nil
}
