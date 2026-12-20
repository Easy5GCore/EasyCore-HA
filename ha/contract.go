// Package ha is the high-availability controller of an EasyOpen5GS pair: two
// VMs, one active and one standby. The active node holds the core's floating
// service /32s and runs the core; the standby holds the same configuration and
// replicated data with its services stopped and no service addresses.
//
// This file is the contract between the controller and the parts it drives:
// the network and services (package hanet) and the databases (package hadb).
// The controller decides; Actions carry the decisions out. Every Actions method
// is idempotent: the controller calls them again from its reconcile loop.
package ha

import (
	"context"
	"errors"
	"time"
)

// Role is what a node is doing in the pair.
type Role string

// Roles. Only ACTIVE holds the floating addresses and runs the services.
const (
	RoleStandby   Role = "standby"
	RolePromoting Role = "promoting"
	RoleActive    Role = "active"
	RoleDemoting  Role = "demoting"
	RoleFault     Role = "fault" // cannot serve; never promotes until healthy
)

// Floating-interface OSPF costs. A node always promotes with CostPromoted, so
// it wins over a stale LSA of a peer that died silently, and returns to
// CostNormal once its own LSDB shows the peer's router-LSA without the
// floating stubs.
const (
	CostNormal   = 10
	CostPromoted = 5
)

// OSPF is this node's OSPF view, for the rules and the UI.
type OSPF struct {
	// Full is true when this node has a Full adjacency with the DR or BDR
	// on the transit network.
	Full bool `json:"full"`
	// PeerStubsGone is true when the peer's router-LSA in this node's LSDB
	// carries none of the floating stub links (or the peer has no LSA).
	PeerStubsGone bool `json:"peer_stubs_gone"`
}

// Health is the state of this node's services and data.
type Health struct {
	// OK is true when every critical unit is active (or, on a standby,
	// ready to start) and the databases answer.
	OK bool `json:"ok"`
	// Failing lists the critical units that have not been active for the
	// failure window (active node only).
	Failing []string `json:"failing,omitempty"`
	// Detail is a short reason for the UI when !OK.
	Detail string `json:"detail,omitempty"`
}

// Position is how far a node's replicated data has got: comparable between
// the two nodes of a pair, for the "data current" precondition.
type Position struct {
	// MariaDB is the node's gtid_current_pos (applied on a replica,
	// written on a primary).
	MariaDB string `json:"mariadb"`
	// Mongo is the optime of the last applied operation.
	Mongo time.Time `json:"mongo"`
}

// Network applies a role to the network and the services.
type Network interface {
	// ApplyRole makes the host match role with the given floating-interface
	// OSPF cost. For RoleActive: render and apply frr.conf for the active
	// role and cost, write the floating-address networkd drop-ins under
	// /run and reload networkd, create the active marker and start the
	// active target. For RoleStandby/RoleFault: the reverse in the reverse
	// order (stop the target, remove the marker, remove the drop-ins,
	// render frr.conf for the standby role). Idempotent.
	ApplyRole(ctx context.Context, role Role, cost int) error
	// OSPF reports this node's OSPF view (vtysh JSON).
	OSPF(ctx context.Context) (OSPF, error)
	// Health reports the services' state. failWindow is how long a
	// critical unit may be not active before it counts as failing.
	Health(ctx context.Context, role Role, failWindow time.Duration) (Health, error)
}

// Data moves the databases between the primary and replica roles.
type Data interface {
	// Promote makes this node's databases primary. forced is true for a
	// hard failover (the peer was fenced or is stopped): MongoDB is
	// reconfigured to this node alone. Before turning MariaDB writable it
	// waits until the relay log is applied.
	Promote(ctx context.Context, forced bool) error
	// Demote makes this node's databases read-only (MariaDB read_only=ON;
	// MongoDB steps down). It does not start replication: the active node
	// re-seeds a returning node (Reseed on the active side).
	Demote(ctx context.Context) error
	// Enforce keeps the databases in role's mode; the controller calls it on
	// every reconcile of a node that holds its role (ACTIVE, STANDBY, a FAULT
	// node that holds nothing). A restarted MariaDB comes back with the
	// configured read_only=ON, which on the active node refuses every write:
	// the active node turns it OFF again, a standby keeps it ON; on the
	// active node MongoDB stays the writable primary and only voter. It
	// changes only what differs and returns what it changed (nil: nothing).
	Enforce(ctx context.Context, role Role) ([]string, error)
	// Follow (standby) starts or checks replication from the peer.
	Follow(ctx context.Context) error
	// Reseed (active) rebuilds the peer's copy from scratch: MariaDB dump
	// stream to the peer and replication from the matching GTID; MongoDB
	// non-voting member re-added with an initial sync.
	Reseed(ctx context.Context) error
	// Position reports this node's replication position.
	Position(ctx context.Context) (Position, error)
	// CaughtUp reports whether this node has applied everything up to peer
	// (the last position the peer reported while it was alive).
	CaughtUp(ctx context.Context, peer Position) (bool, error)
}

// ErrNeedsReseed (wrapped) from Data.Follow means this node's copy cannot
// follow the active node as it is: the active node's Reseed must rebuild it.
// The standby then asks for a re-seed in its heartbeats (NeedReseed).
var ErrNeedsReseed = errors.New("this node's database copy must be re-seeded by the active node")

// Fencer reads and stops the peer VM through the hypervisor (Proxmox).
type Fencer interface {
	// PeerState is the peer VM's state: "running", "stopped", "paused",
	// plus any lock ("backup", "snapshot", ...).
	PeerState(ctx context.Context) (state, lock string, err error)
	// StopPeer powers the peer VM off and waits until it is stopped.
	StopPeer(ctx context.Context, timeout time.Duration) error
}

// Actions is everything the controller drives.
type Actions struct {
	Network Network
	Data    Data
	Fencer  Fencer
}

// StatusFile is where the controller publishes this node's view every second
// (written atomically). The API reads it to choose between the normal and the
// standby mode and to answer GET /ha/role; a missing or stale file (older
// than StatusStale) on a paired node means "not active".
const (
	StatusFile  = "/run/easyopen5gs/ha/status.json"
	StatusStale = 5 * time.Second
)

// Status is the controller's published view.
type Status struct {
	Node        string    `json:"node"` // "a" or "b"
	Role        Role      `json:"role"`
	Term        uint64    `json:"term"`
	Maintenance bool      `json:"maintenance"` // the pair's mode, newest change on either node wins; roles frozen
	Updated     time.Time `json:"updated"`
	OSPF        OSPF      `json:"ospf"`
	Health      Health    `json:"health"`
	Position    Position  `json:"position"`
	Peer        PeerView  `json:"peer"`
	// LastTransition is the last role change of this node and why.
	LastTransition Transition `json:"last_transition"`
	// Detail is what the controller is doing or waiting for, when it is
	// not simply holding its role (e.g. why a standby does not promote).
	Detail string `json:"detail,omitempty"`
	// FenceError is the last fencing or hypervisor failure; cleared when
	// fencing next succeeds or the peer is heard again.
	FenceError string `json:"fence_error,omitempty"`
	// Unseeded is true on a node that joined the pair and whose databases
	// the active node has not seeded yet: it never takes over.
	Unseeded bool `json:"unseeded,omitempty"`
}

// PeerView is what this node last heard from its peer.
type PeerView struct {
	Node       string    `json:"node"`
	Role       Role      `json:"role"`
	Term       uint64    `json:"term"`
	Management string    `json:"management"`         // the peer's management address, for the standby page link
	SeenLink   time.Time `json:"seen_link"`          // last valid heartbeat on the pair link
	SeenMgmt   time.Time `json:"seen_mgmt"`          // last valid heartbeat on the management path
	BadMAC     bool      `json:"bad_mac"`            // heartbeats arrive but fail authentication
	Lost       bool      `json:"lost"`               // no valid heartbeat on either path for the peer-lost time
	Maint      bool      `json:"maintenance"`        // the maintenance flag the peer last reported
	Unseeded   bool      `json:"unseeded,omitempty"` // the peer's databases were never seeded by the active node
	Position   Position  `json:"position"`
	OSPF       OSPF      `json:"ospf"`
	Health     Health    `json:"health"`
	VMState    string    `json:"vm_state,omitempty"` // from the hypervisor, when last read
}

// Transition is one role change.
type Transition struct {
	From   Role      `json:"from"`
	To     Role      `json:"to"`
	At     time.Time `json:"at"`
	Reason string    `json:"reason"`
}

// HeartbeatPort is the UDP port of the heartbeat between the two nodes, on
// both paths: the pair link (node.Link <-> peer.Link, on ha0) and management
// (node.Management <-> peer.Management). The firewall accepts it from the
// peer's address of each path only.
const HeartbeatPort = 7843
