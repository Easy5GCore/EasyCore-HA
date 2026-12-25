// Package hanode is a node's own identity in a high-availability pair of an
// Easy5GCore appliance: the values that differ between the two VMs of a pair
// and therefore never come from the replicated database.
// /etc/<product>/node.yaml is the authority; a host without the file is a
// single node (no HA). The product that links the module names the paths
// (product.go).
package hanode

import (
	"errors"
	"fmt"
	"net/netip"
	"os"

	"github.com/goccy/go-yaml"
)

// Path is the node identity file (/etc/<product>/node.yaml; product.go).
var Path string

// Runtime paths of the activation state. They live under /run (tmpfs), so a
// rebooted node always comes back with nothing active: fail-closed. The
// product-named ones are set from the product (product.go).
var (
	// RunDir is /run/<product>/ha.
	RunDir string
	// ActiveMarker exists only while this node is the active node. The
	// HA-managed units carry ConditionPathExists on it.
	ActiveMarker string
	// ActiveTarget pulls in every HA-managed unit (<product>-ha-active.target).
	ActiveTarget string
	// RenderUnit renders a standby node's files from the replicated data (a
	// oneshot, on a timer, skipped while ActiveMarker exists). A promotion
	// stops it: the controller owns the host from then on
	// (<product>-ha-render.service).
	RenderUnit string
)

const (
	// NetworkDropinDir is where the floating service addresses are written,
	// as networkd drop-ins of the persistent .network files
	// (<NetworkDropinDir>/<file>.network.d/ha.conf).
	NetworkDropinDir = "/run/systemd/network"
)

// ID names a node within its pair.
type ID string

// Node ids. A is the node the pair was created from.
const (
	A ID = "a"
	B ID = "b"
)

// Node is one node's identity.
type Node struct {
	ID       ID     `yaml:"id"`
	Hostname string `yaml:"hostname"`
	// Management is this node's own management address (the web UI and API
	// of this node; heartbeats' second path).
	Management netip.Addr `yaml:"management"`
	// Transit is this node's address on the OSPF transit network; it is
	// also the OSPF router ID.
	Transit netip.Addr `yaml:"transit"`
	// Loopback is this node's BGP loopback /32 (announced into OSPF, source
	// of its BGP sessions, the `set src` of its OSPF-learned routes).
	Loopback netip.Addr `yaml:"loopback"`
	// Link is this node's address inside the encrypted pair link (WireGuard
	// ha0): heartbeats, database replication, file sync. Not announced.
	Link netip.Addr `yaml:"link"`
	// UpstreamRID is the router ID of the pair's upstream router (the
	// transit network's DR): the HA controller's walk of the OSPF database
	// must reach it for this node to count as attached. Set at adopt and
	// join (or with ha set-upstream); the controller refuses to run without
	// it, renders do not need it. (No omitempty: the YAML encoder drops
	// a netip.Addr marked omitempty even when it is set.)
	UpstreamRID netip.Addr `yaml:"upstream_rid"`
	// TransitBFD turns OSPF BFD on the transit interface back on for this
	// node (off on HA nodes by default until it is tested with the
	// upstream router: it is live the moment it is enabled).
	TransitBFD bool `yaml:"transit_bfd,omitempty"`
	// MACs are this node's own ethernet interfaces (name -> permanent MAC
	// address), recorded at adopt and join. The network model is the
	// pair's (replicated from the node it was planned on): its ethernet
	// interfaces carry that node's MACs, which must not pin this node's
	// names (node b lost its management interface at the first reboot).
	MACs map[string]string `yaml:"macs,omitempty"`
	// Peer is the other node of the pair.
	Peer Peer `yaml:"peer"`
}

// Peer is what a node knows about the other node.
type Peer struct {
	ID         ID         `yaml:"id"`
	Hostname   string     `yaml:"hostname"`
	Management netip.Addr `yaml:"management"`
	Transit    netip.Addr `yaml:"transit"`
	Loopback   netip.Addr `yaml:"loopback"`
	Link       netip.Addr `yaml:"link"`
	// WireGuardKey is the peer's WireGuard public key (base64): the pair
	// link ha0 accepts only this key.
	WireGuardKey string `yaml:"wireguard_public_key"`
}

// Own is the address this node uses where the pair's replicated data (the
// network model, the core plan: saved on whichever node planned them) holds
// a: the peer's management, transit and loopback addresses become this
// node's own; any other address is returned as it is. Both nodes apply it,
// so either node's addresses may be the ones stored.
func (n Node) Own(a netip.Addr) netip.Addr {
	switch a {
	case n.Peer.Management:
		return n.Management
	case n.Peer.Transit:
		return n.Transit
	case n.Peer.Loopback:
		return n.Loopback
	}
	return a
}

// ErrNotPaired means the host has no node identity: a single node.
var ErrNotPaired = errors.New("not part of an HA pair")

// Load reads the node identity from path. A missing file is ErrNotPaired.
func Load(path string) (Node, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return Node{}, ErrNotPaired
	}
	if err != nil {
		return Node{}, err
	}
	var n Node
	if err := yaml.Unmarshal(b, &n); err != nil {
		return Node{}, fmt.Errorf("%s: %w", path, err)
	}
	return n, n.Validate()
}

// Validate checks that the identity is complete and self-consistent.
func (n Node) Validate() error {
	if n.ID != A && n.ID != B {
		return fmt.Errorf("node id %q: want %q or %q", n.ID, A, B)
	}
	if n.Peer.ID == n.ID || (n.Peer.ID != A && n.Peer.ID != B) {
		return fmt.Errorf("peer id %q: want the other of %q and %q", n.Peer.ID, A, B)
	}
	for _, f := range []struct {
		name string
		a    netip.Addr
	}{
		{"management", n.Management}, {"transit", n.Transit}, {"loopback", n.Loopback}, {"link", n.Link},
		{"peer.management", n.Peer.Management}, {"peer.transit", n.Peer.Transit},
		{"peer.loopback", n.Peer.Loopback}, {"peer.link", n.Peer.Link},
	} {
		if !f.a.Is4() {
			return fmt.Errorf("%s: an IPv4 address is required", f.name)
		}
	}
	if n.Management == n.Peer.Management || n.Transit == n.Peer.Transit || n.Loopback == n.Peer.Loopback || n.Link == n.Peer.Link {
		return errors.New("this node and its peer share an address")
	}
	if n.UpstreamRID.IsValid() && (!n.UpstreamRID.Is4() || n.UpstreamRID == n.Transit || n.UpstreamRID == n.Peer.Transit) {
		return errors.New("upstream_rid: the upstream router's IPv4 router ID, not one of the pair's")
	}
	return nil
}
