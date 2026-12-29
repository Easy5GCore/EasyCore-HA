// Package ha is the high-availability controller of an Easy5GCore appliance
// pair: two VMs, one active and one standby. The active node holds the
// product's floating service /32s and runs its services; the standby holds the
// same configuration and replicated data with its services stopped and no
// service addresses.
//
// There is no fencing: nothing in the pair reaches a hypervisor. Split brain
// is prevented inside each VM: a node promotes only when the
// routers' own view, recomputed from the OSPF link-state database, shows no
// other routed holder of the floating addresses (arbiter.go); an active node
// that is outranked, isolated or unhealthy gives the service up by itself,
// blocking its floating-source egress first (the guard); and one supervisor
// feeds the systemd watchdog and the softdog only while the controller is
// demonstrably working (supervisor.go).
//
// This file is the contract between the controller and the parts it drives:
// the network and services (package hanet) and the databases (package hadb).
// Every side effect those parts make goes through Permit (gate.go).
package ha

import (
	"context"
	"errors"
	"net/netip"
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

// holding: the role holds (or is taking or giving up) the service.
func holding(r Role) bool { return r == RoleActive || r == RolePromoting || r == RoleDemoting }

// Mode is how a node gives the service up.
type Mode string

// Demotion modes.
const (
	// ModeRelease stops the services in order (the MME and AMF last, so
	// their goodbyes go out), then turns the guard on and removes the
	// addresses. Switchover and D4.
	ModeRelease Mode = "release"
	// ModeKill turns the guard on first, kills the services by cgroup and
	// deletes the addresses by netlink: for when the peer may already
	// serve (D1-D3, S1, an abandoned action).
	ModeKill Mode = "kill"
)

// Routing is one reading of this node's routing view (every second).
type Routing struct {
	// LSDB is area 0's link-state database.
	LSDB LSDB
	// Floating is the pair's floating /32 set (from the replicated
	// configuration).
	Floating []netip.Addr
	// Local are the floating addresses present on this node's interfaces.
	Local []netip.Addr
	// IdentityExtra are addresses the pair identity covers besides
	// Floating, though the controller does not hold them. An ePDG in
	// dual-active names its bucket 0 here: the service address that is
	// floating in active-standby, so a node in each mode has the same
	// identity while a pair changes mode. Empty for every other product
	// (the identity hash is then exactly the floating set's).
	IdentityExtra []netip.Addr
	// DR is the designated router's router ID on the transit network
	// (zero: none or unknown).
	DR netip.Addr
}

// Health is the state of this node's services and data (every 5 s).
type Health struct {
	// OK is true when every critical check passes (on a standby: the
	// units are ready to start).
	OK bool `json:"ok"`
	// Failing lists the critical checks that have failed for their window
	// (active node only): units not active for the unit-failure time, the
	// write probe.
	Failing []string `json:"failing,omitempty"`
	// Detail is a short reason for the UI when !OK.
	Detail string `json:"detail,omitempty"`
	// Invariants lists the HA invariants that do not hold (graceful-restart
	// under router ospf, ...).
	Invariants []string `json:"invariants,omitempty"`
	// MissingImages lists the container images the managed services need
	// that are not present on this node (read on a node that is not
	// active): such a node cannot take the service over.
	MissingImages []string `json:"missing_images,omitempty"`
	// Guard is the egress guard table's state: "on", "off" or "" (unknown).
	Guard string `json:"guard,omitempty"`
}

// Position is how far a node's replicated data has got: comparable between
// the two nodes of a pair.
type Position struct {
	// MariaDB is the node's gtid_current_pos.
	MariaDB string `json:"mariadb"`
	// Mongo is the optime of the last applied operation: its wall time,
	// increment and election term.
	Mongo     time.Time `json:"mongo"`
	MongoInc  uint32    `json:"mongo_inc,omitempty"`
	MongoTerm int64     `json:"mongo_term,omitempty"`
}

// Network applies roles to the network and the services. Each method that
// changes the host checks Permit(ctx) before every change it makes and
// stops at the first refusal.
type Network interface {
	// Routing reads the LSDB, the floating set, the local floating
	// addresses and the transit DR. An error is an "unknown" reading.
	Routing(ctx context.Context) (Routing, error)
	// Health reports the services' state and the HA invariants for role.
	// failWindow is how long a critical unit may be not active before it
	// counts as failing.
	Health(ctx context.Context, role Role, failWindow time.Duration) (Health, error)
	// Guard creates (on) or deletes (off) the egress guard: packets from a
	// floating source leaving through any interface but lo are dropped.
	// The controller is its only writer.
	Guard(ctx context.Context, on bool) error
	// Activate makes the host active with the given floating cost: frr.conf
	// with the cost, the floating addresses, the marker, the active
	// target. The guard is already off. Idempotent (the reconcile calls it
	// again, which also restores a wrong cost).
	Activate(ctx context.Context, cost int) error
	// Standby makes a node that holds nothing match its role (standby or
	// fault): guard on, target stopped, no marker, no floating drop-ins or
	// addresses, frr.conf for the standby. Idempotent.
	Standby(ctx context.Context, role Role) error
	// Release gives the service up in release mode: the services stopped
	// in order (MME and AMF last), guard on, addresses off, frr.conf for
	// the standby.
	Release(ctx context.Context) error
	// Kill gives the service up in kill mode: guard on, marker removed,
	// the target's processes killed by cgroup, the floating drop-ins
	// removed and the addresses deleted by netlink; it returns once no
	// target process is left and this node's own router-LSA carries no
	// floating stub. The rest (networkd, frr.conf) is Standby's. S1 runs
	// it too.
	Kill(ctx context.Context) error
}

// StagedReleaser is an optional Network extension that lets the controller
// tell the peer about a planned release as early as it is true. ReleaseStaged
// does what Release does, but calls held(ctx) once, after the services are
// stopped, the guard is on and the floating addresses are off, and before the
// slow rest (the standby frr.conf and its reload). A held error aborts the
// release (the controller kills instead); held does nothing after an
// abandoned release. The peer promotes on seeing Released, so everything
// after held must only ever make this node hold less (never re-take an
// address).
type StagedReleaser interface {
	ReleaseStaged(ctx context.Context, held func(ctx context.Context) error) error
}

// Data moves the databases between the primary and replica roles.
type Data interface {
	// Promote makes this node's databases primary. forced: the peer is not
	// attached (or lost): MongoDB is reconfigured to this node alone at
	// once; otherwise a graceful step-up that falls back to that after 10 s
	// without the peer's mongod. MariaDB waits until the relay log is
	// applied before it turns writable.
	Promote(ctx context.Context, forced bool) error
	// Demote makes this node's databases read-only.
	Demote(ctx context.Context) error
	// Enforce keeps the databases in role's mode; it changes only what
	// differs and returns what it changed.
	Enforce(ctx context.Context, role Role) ([]string, error)
	// Follow (standby) starts or checks replication from the peer. A
	// product without a database implements it as its file sync pass:
	// Follow and CaughtUp succeeding against the active of term T is what
	// sets this node's data term to T (the data-term hook).
	Follow(ctx context.Context) error
	// Reseed (active) rebuilds the peer's copy from scratch.
	Reseed(ctx context.Context) error
	// Archive keeps this node's current data before a re-seed replaces it
	// and returns where it went.
	Archive(ctx context.Context, reason string) (string, error)
	// Probe is the active node's write probe (a probe row, a journaled
	// upsert), bounded by ctx.
	Probe(ctx context.Context) error
	// Position reports this node's replication position.
	Position(ctx context.Context) (Position, error)
	// CaughtUp reports whether this node has applied everything up to
	// peer (the last position the peer reported).
	CaughtUp(ctx context.Context, peer Position) (bool, error)
}

// ErrNeedsReseed (wrapped) from Data.Follow means this node's copy cannot
// follow the active node as it is (errant transactions, no common history):
// the active node's Reseed must rebuild it.
var ErrNeedsReseed = errors.New("this node's database copy must be re-seeded by the active node")

// Actions is everything the controller drives.
type Actions struct {
	Network Network
	Data    Data
}

// StatusFile is where the controller publishes this node's view every second
// (written atomically; <run dir>/status.json, set from the product). The API
// reads it to choose between the normal and the standby mode; a missing or
// stale file (older than StatusStale) on a paired node means "not active".
var StatusFile string

// StatusStale is the age at which a published status no longer counts.
const StatusStale = 5 * time.Second

// Status is the controller's published view.
type Status struct {
	Node        string `json:"node"` // "a" or "b"
	Role        Role   `json:"role"`
	Term        uint64 `json:"term"`
	Cost        int    `json:"cost"`        // the floating cost this node renders: 60000 - term when active, else 65535
	DataTerm    uint64 `json:"data_term"`   // the newest term whose data this node holds in full
	ServedTerm  uint64 `json:"served_term"` // the newest term known to have served
	Maintenance bool   `json:"maintenance"` // the pair's mode, newest change on either node wins
	// Isolated: active but not attached for longer than the isolation
	// time; this node's API refuses writes.
	Isolated bool          `json:"isolated"`
	Updated  time.Time     `json:"updated"`
	Routing  RoutingStatus `json:"routing"`
	Health   Health        `json:"health"`
	Position Position      `json:"position"`
	Peer     PeerView      `json:"peer"`
	// LastTransition is the last role change of this node and why.
	LastTransition Transition `json:"last_transition"`
	// Detail is what the controller is doing or waiting for.
	Detail string `json:"detail,omitempty"`
	// Unseeded: this node joined the pair and the active node has not
	// seeded its databases yet: it never takes over.
	Unseeded bool `json:"unseeded,omitempty"`
	// NeedReseed is this node's open re-seed request (0: none);
	// ReseedAsk the operator's ask the active node carries to its peer.
	NeedReseed uint64 `json:"need_reseed,omitempty"`
	ReseedAsk  uint64 `json:"reseed_ask,omitempty"`
	// Eligible is E for a node that is not active, with why not.
	Eligible    bool   `json:"eligible"`
	NotEligible string `json:"not_eligible,omitempty"`
	// Trigger is the promotion trigger that holds now ("", "gone", "idle")
	// and for how many seconds E, X and it have held together.
	Trigger   string  `json:"trigger,omitempty"`
	Confirmed float64 `json:"confirmed_s,omitempty"`
	// Action is the action in progress (promotion, release, kill).
	Action   *ActionStatus  `json:"action,omitempty"`
	Watchdog WatchdogStatus `json:"watchdog"`
	// MaxStall is the longest time between two decision-loop ticks since
	// the controller started, in seconds (a paused VM or a host stall).
	MaxStall float64 `json:"max_stall_s"`
	Alerts   []Alert `json:"alerts,omitempty"`
}

// RoutingStatus is the arbiter's view for the UI.
type RoutingStatus struct {
	Known      bool      `json:"known"`            // the last reading succeeded and is fresh
	ReadAt     time.Time `json:"read_at,omitzero"` // the last successful reading
	Attached   bool      `json:"attached"`         // the walk reaches the upstream router
	Upstream   string    `json:"upstream"`         // the upstream router's ID
	DR         string    `json:"dr,omitempty"`     // the transit network's DR
	Exclusive  bool      `json:"exclusive"`        // X: no holder but this node
	PeerRouted bool      `json:"peer_routed"`      // the walk reaches the peer
	PeerHolds  bool      `json:"peer_holds"`       // ... and it announces floating /32s
	PeerCost   int       `json:"peer_cost,omitempty"`
	OwnCost    int       `json:"own_cost,omitempty"` // this node's announced floating cost (0: none)
	Foreign    []string  `json:"foreign,omitempty"`  // other routers announcing a pair /32
	Local      []string  `json:"local,omitempty"`    // floating addresses on this node's interfaces
	Floating   []string  `json:"floating,omitempty"` // the pair's floating /32 set (the service addresses)
}

// ActionStatus is a running action.
type ActionStatus struct {
	Kind     string    `json:"kind"`
	Started  time.Time `json:"started"`
	Deadline time.Time `json:"deadline"`
	Reason   string    `json:"reason"`
}

// WatchdogStatus is the supervisor's state.
type WatchdogStatus struct {
	Feeding bool   `json:"feeding"`
	Starved string `json:"starved,omitempty"` // why it does not feed
	Softdog string `json:"softdog"`           // armed, off, unavailable, held (reboot-loop guard)
}

// Alert is one active alert condition.
type Alert struct {
	Key   string    `json:"key"`
	Level string    `json:"level"` // warning, critical
	Text  string    `json:"text"`
	Since time.Time `json:"since"`
}

// PeerView is what this node last heard from its peer.
type PeerView struct {
	Node       string    `json:"node"`
	Role       Role      `json:"role"`
	Term       uint64    `json:"term"`
	DataTerm   uint64    `json:"data_term"`
	Management string    `json:"management"` // the peer's management address, for the standby page link
	SeenLink   time.Time `json:"seen_link"`  // last valid heartbeat on the pair link
	SeenMgmt   time.Time `json:"seen_mgmt"`  // last valid heartbeat on the management path
	BadMAC     bool      `json:"bad_mac"`    // heartbeats arrive but fail authentication
	Lost       bool      `json:"lost"`       // no valid heartbeat on either path for the peer-lost time
	Maint      bool      `json:"maintenance"`
	Unseeded   bool      `json:"unseeded,omitempty"`
	Attached   bool      `json:"attached"`
	Eligible   bool      `json:"eligible"`
	CaughtUp   bool      `json:"caught_up"`
	Released   bool      `json:"released"`
	IdentityOK bool      `json:"identity_ok"` // its identity hash equals this node's
	// Mode is the peer's pair mode as its heartbeat says (Config.Mode;
	// empty: the classic active/standby, or a peer that sends none).
	Mode     string   `json:"mode,omitempty"`
	Position Position `json:"position"`
	Health   Health   `json:"health"`
	// Upstream and TransitBFD are the peer's node.yaml settings as it
	// reports them (empty Upstream: not reported, an older peer).
	Upstream   string `json:"upstream,omitempty"`
	TransitBFD bool   `json:"transit_bfd"`
	// NeedReseed is the peer's open re-seed request (0: none).
	NeedReseed uint64 `json:"need_reseed,omitempty"`
	// Watchdog, MaxStall and Doing as the peer reports them, for its page
	// (nil Watchdog: an older peer that reports none of the three).
	Watchdog *WatchdogStatus `json:"watchdog,omitempty"`
	MaxStall float64         `json:"max_stall_s,omitempty"`
	Doing    string          `json:"doing,omitempty"`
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
// (node.Management <-> peer.Management).
const HeartbeatPort = 7843
