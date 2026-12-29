package epdg

// The bucket manager: dual-active serving.
//
// In dual-active the ePDG runs on both nodes (the serving unit), and its
// service addresses are K buckets: /32s on their own dummy links
// (swu0..swu<K-1>), each announced into OSPF by the one node that holds it,
// with its own cost. A phone keeps the address it resolved; moving a bucket
// moves every phone on it at once, because each reconnects to the same
// address, now served by the other node. The control role (the AAA) stays
// active/standby under the generic controller and never touches any of it.
//
// The OSPF link-state database is the authority for who holds a bucket:
// its holder is the router whose router-LSA carries the bucket's /32 stub
// and is routed (ha.Assess, per bucket). The peer channel (UDP on the pair
// link, buckets_peer.go) only speeds things up: Released signals, requests,
// session counts. The rules, per bucket, every tick (1 s):
//
//   - A node adopts a bucket only while it is taking (serving ready, attached,
//     not draining, no fault) for at least takeSettle, and only when no
//     routed holder (the peer's or a foreign router's) shows in its database
//     for bucketConfirm, or the peer signalled Released for it. Of the two
//     nodes, the preferred one adopts on that alone; the other adopts only
//     when the peer released it, the peer is not routed, the peer says it
//     does not take buckets, or the peer channel stays silent. So the two
//     never both decide to adopt a bucket in the same few seconds: never a
//     dual announce on purpose (the timing argument is in the README).
//   - The cost of a held bucket is CostBase - term (a pair-wide counter, one
//     higher than any term either node has seen): on a dual announce the
//     node with the older term (the higher cost; on a tie node b) drops that
//     bucket only, guard first, then the address.
//   - A bucket leaves a node by a move, run by its holder: call-free check,
//     IKE_SA_INIT refused, every tunnel released with the reactivation cause,
//     guard on, address off, stub withdrawn, Released signalled; the peer
//     adopts as soon as its database shows no holder.
//   - Failure: a peer whose router-LSA stops being routed (the OSPF dead
//     interval) loses its buckets to the survivor. A returned preferred node
//     gets them back by hand-back after hold_down, one at a time, call-free
//     only.
//
// The guard (an nftables table of its own) drops every packet from a bucket
// address this node does not hold leaving through any interface but lo;
// buckets start in it (a booted node holds nothing). The manager is the only
// writer of the guard, the serving marker and the serving unit, and shares
// the one frr.conf writer lock with the control role.

import (
	"context"
	"log/slog"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/ha"
	"github.com/Easy5GCore/EasyCore-HA/hanode"
)

// Timing of the bucket rules. The adoption rules are safe when
// takeSettle > peerFresh + the database's propagation delay + a tick (see
// the README): with FRR's 100 ms LSA throttle the delay is well under a
// second.
const (
	bucketTick = time.Second
	// bucketConfirm: no routed holder this long before an adoption that is
	// not a Released hand-over.
	bucketConfirm = 3 * time.Second
	// silentConfirm: with the peer channel silent, the node that does not
	// prefer a bucket waits this long without a holder (the preferred node,
	// if it takes, adopts after bucketConfirm and its stub shows first).
	silentConfirm = 2 * bucketConfirm
	// takeSettle: a node that starts taking adopts nothing this long.
	takeSettle = 8 * time.Second
	// peerFresh: a peer state older than this is not used.
	peerFresh = 3 * time.Second
	// releasedTTL: a Released signal counts this long.
	releasedTTL = 8 * time.Second
	// releaseHold: a node that released a bucket to its peer does not take
	// it back by itself for this long (unless the peer is not routed).
	releaseHold = 20 * time.Second
	// servingFail: serving unhealthy this long gives every bucket up.
	servingFail = 10 * time.Second
	// servingFailAlone: the same when only the status fails and the peer takes no buckets.
	servingFailAlone = 60 * time.Second
	// healthStatus: the serving health when only the status URL fails.
	healthStatus = "status"
	// servingBackoff: the wait before serving is started again.
	servingBackoff = 30 * time.Second
	// adoptSettle: a held bucket's stub must show in the own router-LSA
	// within this, or it counts as not announced.
	adoptSettle = 5 * time.Second
	// moveConfirm: the target of a move must announce within this.
	moveConfirm = 15 * time.Second
	// handBackGap: between two automatic hand-backs.
	handBackGap = 10 * time.Second
	// callRetry: a bucket that had a call is looked at again after this.
	callRetry = 30 * time.Second
	// Flap guard: more than flapMoves holder changes in flapWindow pin a
	// bucket to its holder for flapPin (or until an operator Force).
	flapMoves  = 3
	flapWindow = 10 * time.Minute
	flapPin    = 30 * time.Minute
	// tickBudget bounds one tick (its commands are killed after it).
	tickBudget = 25 * time.Second
)

// BucketPaths are the files the bucket manager reads and writes.
type BucketPaths struct {
	// Serving is the serving marker: the serving unit's
	// ConditionPathExists (/run/epdg/ha/serving).
	Serving string
	// DropinDir holds <network file>.d/ha.conf with a held address.
	DropinDir string
	// GuardFile is the nftables script of the bucket guard.
	GuardFile string
	// FRRConf is the file the bucket costs are persisted in.
	FRRConf string
	// CgroupRoot is the cgroup2 mount, ProcNet /proc/net.
	CgroupRoot string
	ProcNet    string
	// State keeps the term, the drain and the operator's placements across
	// restarts (/var/lib/epdg/ha/buckets.json).
	State string
	// Socket is the CLI's unix socket (/run/epdg/ha/buckets.sock).
	Socket string
}

// DefaultBucketPaths are the production paths for cfg.
func DefaultBucketPaths(cfg Config) BucketPaths {
	return BucketPaths{Serving: hanode.RunDir + "/serving", DropinDir: hanode.NetworkDropinDir, GuardFile: hanode.RunDir + "/buckets-guard.nft",
		FRRConf: cfg.FRRConf, CgroupRoot: "/sys/fs/cgroup", ProcNet: "/proc/net",
		State: filepath.Join(filepath.Dir(ha.StateFile), "buckets.json"), Socket: hanode.RunDir + "/buckets.sock"}
}

// PeerSender sends one message to the peer's bucket manager (best effort:
// the channel is advisory).
type PeerSender interface {
	Send(msg PeerMsg) error
}

// Manager is the bucket manager of one dual-active node.
type Manager struct {
	node     hanode.Node
	cfg      Config
	b        Buckets
	addrs    []netip.Addr
	pref     []hanode.ID
	index    map[netip.Addr]int
	run      Runner
	paths    BucketPaths
	log      *slog.Logger
	now      func() time.Time
	get      HTTPGetter
	daemon   Daemon
	readDB   func(ctx context.Context) (ha.LSDB, error)
	allAddrs func() (map[string][]netip.Prefix, error)
	images   ImageChecker
	link     PeerSender
	upstream netip.Addr
	boot     string
	audit    func(map[string]any)
	load     func() (Config, error)
	events   *eventRing
	control  func() ControlView

	// ctl is the tick's control view (ctlKnown: WithControl gave one).
	ctlMu    sync.Mutex
	ctl      ControlView
	ctlKnown bool
	// giveUp: the control role is being given up (rule M: bucket 0 goes).
	giveUp atomic.Bool
	// tickLock is held by a tick, and by the control release hook.
	tickLock chan struct{}

	inMu sync.Mutex
	in   inbox

	stMu   sync.Mutex
	status BucketsStatus

	// t is the tick's state: only the goroutine that ticks touches it.
	t tickState
}

// BucketOption configures a Manager.
type BucketOption func(*Manager)

// WithBucketRunner runs host commands through r.
func WithBucketRunner(r Runner) BucketOption { return func(m *Manager) { m.run = r } }

// WithBucketPaths changes the paths.
func WithBucketPaths(p BucketPaths) BucketOption { return func(m *Manager) { m.paths = p } }

// WithBucketLogger logs to l.
func WithBucketLogger(l *slog.Logger) BucketOption { return func(m *Manager) { m.log = l } }

// WithBucketClock replaces the clock.
func WithBucketClock(now func() time.Time) BucketOption { return func(m *Manager) { m.now = now } }

// WithBucketHTTPGet replaces the reading of the serving status URL.
func WithBucketHTTPGet(g HTTPGetter) BucketOption { return func(m *Manager) { m.get = g } }

// WithDaemon replaces the ePDG's per-address API client.
func WithDaemon(d Daemon) BucketOption { return func(m *Manager) { m.daemon = d } }

// WithLSDB replaces the reading of the OSPF database.
func WithLSDB(f func(ctx context.Context) (ha.LSDB, error)) BucketOption {
	return func(m *Manager) { m.readDB = f }
}

// WithBucketAllAddrs replaces the listing of every interface's addresses.
func WithBucketAllAddrs(f func() (map[string][]netip.Prefix, error)) BucketOption {
	return func(m *Manager) { m.allAddrs = f }
}

// WithBucketImages makes serving wait for the container images.
func WithBucketImages(c ImageChecker) BucketOption { return func(m *Manager) { m.images = c } }

// WithPeer sends the peer channel's messages through s.
func WithPeer(s PeerSender) BucketOption { return func(m *Manager) { m.link = s } }

// WithBoot sets the boot id of the peer channel's request ids.
func WithBoot(boot string) BucketOption { return func(m *Manager) { m.boot = boot } }

// WithConfigLoader is how a reload reads the configuration file again.
func WithConfigLoader(f func() (Config, error)) BucketOption { return func(m *Manager) { m.load = f } }

// WithAudit records each operator command (local or the peer's).
func WithAudit(f func(map[string]any)) BucketOption { return func(m *Manager) { m.audit = f } }

// NewManager returns the bucket manager of node; cfg must be a valid
// dual-active configuration.
func NewManager(node hanode.Node, cfg Config, opts ...BucketOption) *Manager {
	b := *cfg.Buckets
	// The manager's own copy: a reload changes it in place.
	b.Addresses = slices.Clone(b.Addresses)
	if b.Weights != nil {
		w := *b.Weights
		b.Weights = &w
	}
	m := &Manager{node: node, cfg: cfg, b: b, addrs: b.Addrs(), index: map[netip.Addr]int{}, run: ExecRunner{}, paths: DefaultBucketPaths(cfg),
		log: slog.Default(), now: time.Now, get: httpGet, allAddrs: hostAddrs, upstream: node.UpstreamRID, events: newEventRing()}
	for i, a := range m.addrs {
		m.index[a] = i
		m.pref = append(m.pref, hanode.ID(b.Addresses[i].Preferred))
	}
	m.daemon = &HTTPDaemon{Base: b.Serving.AdminURL}
	m.readDB = func(ctx context.Context) (ha.LSDB, error) { return readLSDB(ctx, m.run) }
	for _, o := range opts {
		o(m)
	}
	if m.boot == "" {
		if id, err := ha.ReadBootID(); err == nil {
			m.boot = id
		} else {
			m.boot = "unknown"
		}
	}
	m.t = newTickState(len(m.addrs))
	m.in.kick = make(chan struct{}, 1)
	m.tickLock = make(chan struct{}, 1)
	return m
}

// Run initialises from what the host holds and ticks every second until
// ctx ends. A controller that stops changes nothing (the node keeps serving
// what it holds); a host that shuts down tells the peer its buckets are
// released, so it adopts them as soon as this node's stubs are gone.
func (m *Manager) Run(ctx context.Context) error {
	t := time.NewTicker(bucketTick)
	defer t.Stop()
	m.Tick(ctx)
	for {
		select {
		case <-ctx.Done():
			m.shutdown()
			return nil
		case <-t.C:
			m.Tick(ctx)
		case <-m.in.kick:
			// A command or a peer request: handled at once.
			m.Tick(ctx)
		}
	}
}

// wake has the Run loop tick at once.
func (m *Manager) wake() {
	select {
	case m.in.kick <- struct{}{}:
	default:
	}
}

// shutdown: only when the host is shutting down (not when the controller
// alone stops or restarts), every held bucket is signalled Released.
func (m *Manager) shutdown() {
	m.tickLock <- struct{}{}
	defer func() { <-m.tickLock }()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, _ := m.run.Run(ctx, "systemctl", "is-system-running")
	if strings.TrimSpace(out) != "stopping" {
		return
	}
	now := m.now()
	for _, i := range m.heldIdx() {
		m.noteReleased(i, now, "shutdown")
	}
	m.sendState(now)
	m.log.Info("buckets: the host shuts down: every held bucket signalled released")
}

// Tick is one pass of the manager (exported for the simulated pair of the
// tests): read, decide, act, tell the peer, publish.
func (m *Manager) Tick(ctx context.Context) {
	m.tickLock <- struct{}{}
	defer func() { <-m.tickLock }()
	ctx, cancel := context.WithTimeout(ctx, tickBudget)
	defer cancel()
	m.readControl()
	if !m.t.inited {
		m.initFromHost(ctx)
	}
	in := m.takeInbox()
	if m.t.retired {
		m.retiredTick(ctx, in)
		return
	}
	now := m.now()
	m.notePeer(in, now)
	m.zeroStep(ctx)
	v := m.observe(ctx, now)
	m.track(v)
	m.servingStep(ctx, v)
	m.trackTaking(v)
	m.answerRequests(v, in)
	m.answerCommands(ctx, v, in)
	if m.t.retired {
		m.sendState(now)
		m.publish(v)
		return
	}
	m.jobStep(ctx, v)
	m.conflicts(ctx, v)
	m.adoptions(ctx, v)
	m.background(ctx, v)
	m.reconcile(ctx, v)
	m.sendState(now)
	m.publish(v)
}

func (m *Manager) selfID() hanode.ID { return m.node.ID }
func (m *Manager) peerID() hanode.ID { return m.node.Peer.ID }

// heldIdx are the buckets this node holds, in index order.
func (m *Manager) heldIdx() []int {
	var out []int
	for i := range m.t.b {
		if m.t.b[i].held {
			out = append(out, i)
		}
	}
	return out
}

func (m *Manager) addrStrings(idx []int) []string {
	out := []string{}
	for _, i := range idx {
		out = append(out, m.addrs[i].String())
	}
	return out
}

func sortedInts(set map[int]bool) []int {
	var out []int
	for i, ok := range set {
		if ok {
			out = append(out, i)
		}
	}
	slices.Sort(out)
	return out
}
