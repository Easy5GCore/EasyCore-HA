package ha

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/Easy5GCore/EasyOpen5GS/internal/hanode"
)

// Node-local files and the heartbeat port. The pair key and the fencing
// settings are node-local copies (root only), so the controller keeps
// working while MariaDB is down.
const (
	// Port is the UDP port of the heartbeats, on both paths: the pair link
	// (node.Link <-> peer.Link) and management (node.Management <->
	// peer.Management). The firewall must accept it from the peer only.
	Port = 7843
	// StateFile holds what survives a restart: the term, the maintenance
	// mode, whether this node was the last active one.
	StateFile = "/var/lib/easyopen5gs/ha/state.json"
	// PairKeyFile is the 32-byte heartbeat key (64 hex characters), 0600.
	PairKeyFile = "/etc/easyopen5gs/ha/pair.key"
	// FenceFile holds the Proxmox API settings for fencing, 0600.
	FenceFile = "/etc/easyopen5gs/ha/fence.yaml"
	// ControlSocket is the controller's HTTP API for easyopen5gs-api
	// (root:easyopen5gs 0660).
	ControlSocket = hanode.RunDir + "/control.sock"
)

// Timers are the controller's time limits. Zero fields take the defaults.
type Timers struct {
	// Heartbeat is the interval between heartbeats on each path.
	Heartbeat time.Duration
	// PeerLost: no valid heartbeat on both paths for this long = peer lost.
	PeerLost time.Duration
	// Liveness: both nodes alive, neither active, for this long = one of
	// them promotes (rule 2c).
	Liveness time.Duration
	// OSPFLoss: the active demotes itself when its OSPF has not been Full
	// for this long while the peer was Full and healthy all along.
	OSPFLoss time.Duration
	// UnitFail: a critical unit not active for this long counts as failing.
	UnitFail time.Duration
	// FenceStop is how long a fencing stop may take.
	FenceStop time.Duration
	// LockWait is how long a paused peer VM, or one under a backup or
	// snapshot lock, is waited for before it is fenced.
	LockWait time.Duration
	// StartupGrace: a peer VM that is running but has not been heard since
	// this controller started is given this long (it may still be booting)
	// before it is fenced.
	StartupGrace time.Duration
	// Reconcile is the interval of the reconcile loop.
	Reconcile time.Duration
	// Gap: when the controller's own loop sees this much time pass between
	// two of its ticks (a paused VM, a clock jump), it restarts its timers
	// instead of declaring the peer lost.
	Gap time.Duration
	// Tick is the interval of the decision loop.
	Tick time.Duration
	// Sense is the interval of the OSPF, health and position readings.
	Sense time.Duration
	// Publish is the interval of the status file.
	Publish time.Duration
}

// DefaultTimers are the production timers.
func DefaultTimers() Timers {
	return Timers{
		Heartbeat:    300 * time.Millisecond,
		PeerLost:     8 * time.Second,
		Liveness:     15 * time.Second,
		OSPFLoss:     45 * time.Second,
		UnitFail:     60 * time.Second,
		FenceStop:    20 * time.Second,
		LockWait:     60 * time.Second,
		StartupGrace: 60 * time.Second,
		Reconcile:    5 * time.Second,
		Gap:          2 * time.Second,
		Tick:         100 * time.Millisecond,
		Sense:        time.Second,
		Publish:      time.Second,
	}
}

func (t Timers) withDefaults() Timers {
	d := DefaultTimers()
	set := func(v *time.Duration, def time.Duration) {
		if *v <= 0 {
			*v = def
		}
	}
	set(&t.Heartbeat, d.Heartbeat)
	set(&t.PeerLost, d.PeerLost)
	set(&t.Liveness, d.Liveness)
	set(&t.OSPFLoss, d.OSPFLoss)
	set(&t.UnitFail, d.UnitFail)
	set(&t.FenceStop, d.FenceStop)
	set(&t.LockWait, d.LockWait)
	set(&t.StartupGrace, d.StartupGrace)
	set(&t.Reconcile, d.Reconcile)
	set(&t.Gap, d.Gap)
	set(&t.Tick, d.Tick)
	set(&t.Sense, d.Sense)
	set(&t.Publish, d.Publish)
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

	Port          int    // default Port
	StateFile     string // default StateFile
	StatusFile    string // default StatusFile
	ControlSocket string // default ControlSocket; "-" for none
	ActiveMarker  string // default hanode.ActiveMarker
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
	// (default: chronyc tracking, then timedatectl).
	ChronySynced func(ctx context.Context) (bool, error)
	// LocalMACs lists this VM's NIC MAC addresses, sent in the heartbeats for
	// the fencing test (default: interfaces backed by a device in sysfs).
	LocalMACs func() ([]string, error)
	// RestartCounterDir and RestartCounterFiles (NF -> file name in the
	// directory, or an absolute path) are the NFs' GTP-C restart counters
	// (defaults RestartCounterDir, DefaultRestartCounterFiles; an empty
	// non-nil map turns the feature off).
	RestartCounterDir   string
	RestartCounterFiles map[string]string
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
	if c.Actions.Network == nil || c.Actions.Data == nil {
		return errors.New("actions: network and data are required")
	}
	if c.Log == nil {
		c.Log = slog.Default()
	}
	c.Timers = c.Timers.withDefaults()
	if c.Port == 0 {
		c.Port = Port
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
	if c.LocalMACs == nil {
		c.LocalMACs = LocalMACs
	}
	if c.RestartCounterDir == "" {
		c.RestartCounterDir = RestartCounterDir
	}
	if c.RestartCounterFiles == nil {
		c.RestartCounterFiles = DefaultRestartCounterFiles()
	}
	return nil
}
