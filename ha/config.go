package ha

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/hanode"
)

// Node-local files. The pair key is a node-local copy (root only), so the
// controller keeps working while MariaDB is down. The paths are named after
// the product that links the module (hanode.Product; product.go).
// The heartbeat port is HeartbeatPort (contract.go).
var (
	// StateFile holds what survives a restart: the terms, the data term,
	// the maintenance mode, the peer's last values, the boot record
	// (/var/lib/<product>/ha/state.json).
	StateFile string
	// AuditFile records the forced commands (promote --force, release
	// --force), one JSON line each (/var/lib/<product>/ha/audit.log).
	AuditFile string
	// FaultMarker: see Config.FaultMarker (<run dir>/fault-exit).
	FaultMarker string
	// PairKeyFile is the 32-byte heartbeat key (64 hex characters), 0600
	// (/etc/<product>/ha/pair.key).
	PairKeyFile string
	// LegacyFenceFile held the Proxmox fencing settings of an earlier
	// version. Fencing is gone: the controller deletes a leftover file at
	// start (/etc/<product>/ha/fence.yaml).
	LegacyFenceFile string
	// ControlSocket is the controller's HTTP API for the product's API
	// service (root:<product> 0660; <run dir>/control.sock).
	ControlSocket string
)

// Timers are the controller's time limits. Zero fields take the
// defaults.
type Timers struct {
	// Heartbeat is the interval between heartbeats on each path.
	Heartbeat time.Duration
	// PeerLost: no valid heartbeat on both paths for this long.
	PeerLost time.Duration
	// Confirm: E, X and a trigger must hold together this long.
	Confirm time.Duration
	// PeerDetached: the peer not a routed holder for this long, counted
	// while this node is attached (Gone).
	PeerDetached time.Duration
	// IsoDemote: an active node not attached for this long, counted while
	// the peer is heard, attached and healthy (D3).
	IsoDemote time.Duration
	// StartupGraceA and StartupGraceB: how long node a and node b wait,
	// from their own attach, for a peer unheard since the start (Idle).
	StartupGraceA, StartupGraceB time.Duration
	// DataGrace: how long a standby waits for replication to catch up with
	// a peer that no longer holds before it promotes anyway (alerted).
	DataGrace time.Duration
	// UnitFail: a critical check failing this long counts (D4).
	UnitFail time.Duration
	// FlapHold: D4 does not hand the service back to a peer that demoted
	// for health this recently.
	FlapHold time.Duration
	// Liveness: both alive, neither holding, for this long: the
	// first-ranked node promotes (Idle).
	Liveness time.Duration
	// OwnCostCritical: the own-LSA cost invariant failing this long is a
	// critical check.
	OwnCostCritical time.Duration
	// S1Settle: a floating stub in this node's own router-LSA counts for
	// S1 only this long after its addresses are gone.
	S1Settle time.Duration
	// Degraded: no eligible standby this long raises "pair degraded".
	Degraded time.Duration
	// MaintLong: maintenance on this long raises an alert.
	MaintLong time.Duration
	// Reconcile is the interval of the reconcile.
	Reconcile time.Duration
	// Tick is the interval of the decision loop.
	Tick time.Duration
	// RoutingRead and HealthRead are the readers' intervals; ReadStale is
	// how old the last successful reading may be before it is "unknown".
	RoutingRead, HealthRead   time.Duration
	RoutingStale, HealthStale time.Duration
	// ReaderAttempt: each reader must finish an attempt (good or not)
	// this often, or the watchdogs starve.
	ReaderAttempt time.Duration
	// LoopStale: the decision loop must tick this often, or the watchdogs
	// starve.
	LoopStale time.Duration
	// Promotion, Release and Kill are the action deadlines; past the
	// first two the loop abandons the action for a kill, past the kill's
	// it triggers sysrq.
	Promotion, Release, Kill time.Duration
	// DeadlineGrace is how far past an action's deadline the supervisor
	// still feeds (the loop acts first).
	DeadlineGrace time.Duration
	// Feed is the supervisor's interval.
	Feed time.Duration
	// PromoteHold keeps a node FAULT after a failed promotion.
	PromoteHold time.Duration
	// ZombieWait is how long (real time) an action waits for the
	// background jobs it abandoned to return before its first change.
	ZombieWait time.Duration
	// Gap: this much time between two ticks of the loop (a paused VM, a
	// clock jump) restarts the timers.
	Gap time.Duration
	// Publish is the interval of the status file.
	Publish time.Duration
}

// DefaultTimers are the production timers.
func DefaultTimers() Timers {
	return Timers{
		Heartbeat:       300 * time.Millisecond,
		PeerLost:        3 * time.Second,
		Confirm:         6 * time.Second,
		PeerDetached:    30 * time.Second,
		IsoDemote:       30 * time.Second,
		StartupGraceA:   60 * time.Second,
		StartupGraceB:   90 * time.Second,
		DataGrace:       30 * time.Second,
		UnitFail:        60 * time.Second,
		FlapHold:        10 * time.Minute,
		Liveness:        15 * time.Second,
		OwnCostCritical: 30 * time.Second,
		S1Settle:        10 * time.Second,
		Degraded:        2 * time.Minute,
		MaintLong:       time.Hour,
		Reconcile:       5 * time.Second,
		Tick:            100 * time.Millisecond,
		RoutingRead:     time.Second,
		HealthRead:      5 * time.Second,
		RoutingStale:    5 * time.Second,
		HealthStale:     20 * time.Second,
		ReaderAttempt:   30 * time.Second,
		LoopStale:       3 * time.Second,
		Promotion:       90 * time.Second,
		Release:         45 * time.Second,
		Kill:            10 * time.Second,
		DeadlineGrace:   3 * time.Second,
		Feed:            time.Second,
		ZombieWait:      5 * time.Second,
		PromoteHold:     2 * time.Minute,
		Gap:             2 * time.Second,
		Publish:         time.Second,
	}
}

func (t Timers) withDefaults() Timers {
	d := DefaultTimers()
	for _, f := range []struct{ v, def *time.Duration }{
		{&t.Heartbeat, &d.Heartbeat}, {&t.PeerLost, &d.PeerLost}, {&t.Confirm, &d.Confirm},
		{&t.PeerDetached, &d.PeerDetached}, {&t.IsoDemote, &d.IsoDemote},
		{&t.StartupGraceA, &d.StartupGraceA}, {&t.StartupGraceB, &d.StartupGraceB},
		{&t.DataGrace, &d.DataGrace}, {&t.UnitFail, &d.UnitFail}, {&t.FlapHold, &d.FlapHold},
		{&t.Liveness, &d.Liveness}, {&t.OwnCostCritical, &d.OwnCostCritical}, {&t.S1Settle, &d.S1Settle},
		{&t.Degraded, &d.Degraded}, {&t.MaintLong, &d.MaintLong}, {&t.Reconcile, &d.Reconcile},
		{&t.Tick, &d.Tick}, {&t.RoutingRead, &d.RoutingRead}, {&t.HealthRead, &d.HealthRead},
		{&t.RoutingStale, &d.RoutingStale}, {&t.HealthStale, &d.HealthStale},
		{&t.ReaderAttempt, &d.ReaderAttempt}, {&t.LoopStale, &d.LoopStale},
		{&t.Promotion, &d.Promotion}, {&t.Release, &d.Release}, {&t.Kill, &d.Kill},
		{&t.DeadlineGrace, &d.DeadlineGrace}, {&t.Feed, &d.Feed}, {&t.ZombieWait, &d.ZombieWait}, {&t.PromoteHold, &d.PromoteHold}, {&t.Gap, &d.Gap}, {&t.Publish, &d.Publish},
	} {
		if *f.v <= 0 {
			*f.v = *f.def
		}
	}
	return t
}

// Clock gives the controller its time. Durations are measured between its
// readings, so it must carry Go's monotonic clock reading (time.Now does).
type Clock interface {
	Now() time.Time
}

type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now() }

// Config is everything a Controller needs. New fills the zero fields with
// the production values.
type Config struct {
	Node    hanode.Node
	Key     []byte // the 32-byte pair key
	Actions Actions
	Log     *slog.Logger
	Timers  Timers

	Port          int    // default HeartbeatPort
	StateFile     string // default StateFile
	StatusFile    string // default StatusFile
	ControlSocket string // default ControlSocket; "-" for none
	ActiveMarker  string // default hanode.ActiveMarker
	// LegacyFenceFile is deleted at start when it exists (default
	// LegacyFenceFile; "-" leaves it alone).
	LegacyFenceFile string
	// SocketGID is the group of the control socket and the run directory
	// (the API's group); -1 leaves them root's.
	SocketGID int
	// AllowedUIDs may use the control socket besides root.
	AllowedUIDs []uint32

	Clock Clock
	// BootID identifies this boot (default: /proc/sys/kernel/random/boot_id).
	BootID string
	// Seq returns the heartbeat sequence: strictly increasing within a boot,
	// across restarts of the controller (default: CLOCK_BOOTTIME in ns).
	Seq func() uint64
	// ChronySynced reports whether the system clock is synchronised
	// (default: chronyc tracking, then timedatectl). An alert only.
	ChronySynced func(ctx context.Context) (bool, error)
	// Upstream is the pair's upstream router ID (node.yaml upstream_rid):
	// attached means the walk reaches it. Default: the node's.
	Upstream netip.Addr
	// Watchdog is the supervisor's outlet: the systemd unit watchdog and
	// the softdog (default: the real ones; tests use fakes).
	Watchdog Watchdog
	// Sysrq reboots the host at once (a kill past its deadline; default:
	// echo b > /proc/sysrq-trigger).
	Sysrq func() error
	// AuditFile records the forced commands (default AuditFile).
	AuditFile string
	// FaultMarker exists after the controller exited because an abandoned
	// action did not return: the restarted controller starts FAULT and
	// gives up anything held (default FaultMarker).
	FaultMarker string
	// RestartCounterDir and RestartCounterFiles (NF -> file name in the
	// directory, or an absolute path) are the NFs' GTP-C restart counters
	// (defaults RestartCounterDir, DefaultRestartCounterFiles; an empty
	// non-nil map turns the feature off).
	RestartCounterDir   string
	RestartCounterFiles map[string]string
	// Mode is the product's pair mode, told to the peer in every heartbeat
	// and shown in its status ("" for the classic active/standby; an ePDG
	// pair can run "dual-active"). The controller decides nothing on it:
	// the product's network part reads the peer's (Status().Peer.Mode).
	Mode string
}

// KeySize is the length of the pair key.
const KeySize = 32

func (c *Config) fill() error {
	if err := c.Node.Validate(); err != nil {
		return fmt.Errorf("node identity: %w", err)
	}
	if len(c.Key) != KeySize {
		return fmt.Errorf("pair key: %d bytes, want %d", len(c.Key), KeySize)
	}
	if !c.Upstream.IsValid() {
		c.Upstream = c.Node.UpstreamRID
	}
	if !c.Upstream.Is4() {
		return errors.New("node identity: upstream_rid (the pair's upstream router ID) is required: the controller cannot tell attached from detached without it (ha set-upstream)")
	}
	if c.Upstream == c.Node.Transit || c.Upstream == c.Node.Peer.Transit {
		return errors.New("node identity: upstream_rid is one of the pair's own router IDs")
	}
	if c.Actions.Network == nil || c.Actions.Data == nil {
		return errors.New("actions: network and data are required")
	}
	if c.Log == nil {
		c.Log = slog.Default()
	}
	c.Timers = c.Timers.withDefaults()
	if c.Port == 0 {
		c.Port = HeartbeatPort
	}
	if c.StateFile == "" {
		c.StateFile = StateFile
	}
	if c.StatusFile == "" {
		c.StatusFile = StatusFile
	}
	if c.ControlSocket == "" {
		c.ControlSocket = ControlSocket
	}
	if c.ActiveMarker == "" {
		c.ActiveMarker = hanode.ActiveMarker
	}
	if c.LegacyFenceFile == "" {
		c.LegacyFenceFile = LegacyFenceFile
	}
	if c.Clock == nil {
		c.Clock = systemClock{}
	}
	if c.BootID == "" {
		id, err := ReadBootID()
		if err != nil {
			return err
		}
		c.BootID = id
	}
	if c.Seq == nil {
		c.Seq = BootTimeSeq
	}
	if c.ChronySynced == nil {
		c.ChronySynced = ChronySynced
	}
	if c.Watchdog == nil {
		c.Watchdog = &systemWatchdog{}
	}
	if c.Sysrq == nil {
		c.Sysrq = sysrqReboot
	}
	if c.AuditFile == "" {
		c.AuditFile = AuditFile
	}
	if c.FaultMarker == "" {
		c.FaultMarker = FaultMarker
	}
	if c.RestartCounterDir == "" {
		c.RestartCounterDir = RestartCounterDir
	}
	if c.RestartCounterFiles == nil {
		if hanode.Current().RestartCounters {
			c.RestartCounterFiles = DefaultRestartCounterFiles()
		} else {
			c.RestartCounterFiles = map[string]string{}
		}
	}
	return nil
}
