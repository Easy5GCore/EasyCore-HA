package ha

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Easy5GCore/EasyCore-HA/hanode"
)

// Controller decides this node's role in the pair and drives Actions.
//
// Goroutines: one receiver per heartbeat path, a sender, three readers
// (routing every second, health every 5 s, data position every second),
// the supervisor (watchdogs), the status publisher, the state saver, the
// control socket and the decision loop. Only the decision loop changes the
// role. It never waits on the host: promotions, releases, kills, reconciles
// and replication jobs run in their own goroutines (actions.go), each with
// a token for the gate, and the loop enforces their deadlines.
type Controller struct {
	cfg   Config
	log   *slog.Logger
	act   Actions
	clock Clock
	start time.Time
	paths [numPaths]*hbPath
	isB   bool

	kick chan struct{}
	// healthKick asks the health loop for a reading now (InvalidateHealth).
	healthKick chan struct{}
	reqs       chan request
	ops        operatorState
	saveCh     chan struct{}
	saveMu     sync.Mutex
	fatal      chan error
	jobsWG     sync.WaitGroup

	mu sync.Mutex
	// async: Run started the saver (saves leave the loop).
	async bool
	// This node.
	role       Role
	st         persisted
	detail     string
	transition Transition
	// released: this node gave the service up and holds nothing (sent to
	// the peer); pendingRelease: a kill finished, released once the
	// databases are read-only.
	released, pendingRelease bool
	// dataClean: the databases were made read-only since this controller
	// started (or it never held them).
	dataClean bool
	// unclean: a demotion's cleanup failed; retried by the reconcile.
	unclean string
	// sticky is a fault that holds until its own condition clears
	// (an abandoned action until a clean reconcile; the reboot-loop guard).
	sticky     string
	stickyTill time.Time
	exitFault  bool // started after a fault exit
	// Readings (readers.go).
	rd   routingReading
	hd   healthReading
	data dataReading
	// The peer.
	peer peerState
	// Decision state (rules.go).
	eligible, xNow, attachedNow bool
	notEligible                 string
	trigger                     string
	confirmSince                time.Time
	lastTick                    time.Time
	maxStall                    time.Duration // longest time between two ticks since the start
	gapAt                       time.Time
	actionEndAt                 time.Time
	attachSince                 time.Time
	activeDetachedSince         time.Time
	notRoutedFor, isoFor        time.Duration
	idleSince                   time.Time
	// maintAt is the last tick in maintenance mode: the clocks maintenance
	// freezes (Gone, Idle, D3, D4) count only time after it.
	maintAt             time.Time
	goneSince           time.Time
	ownCostBadSince     time.Time
	routingUnknownSince time.Time
	healthUnknownSince  time.Time
	probeBadSince       time.Time
	addrsGoneAt         time.Time
	s1Last              time.Time
	s1Count             int
	degradedSince       time.Time
	lastReconcile       time.Time
	reconciled          time.Time // the first reconcile since the start ended
	// followBadSince: the follow job (this standby's replication) has
	// failed since then (zero: it works); followErr is the last error.
	followBadSince time.Time
	followErr      string
	seedReqAt      time.Time
	ident          string
	// Jobs (actions.go).
	action  *job
	bg      map[string]*job
	zombies []*job
	sysrqAt time.Time
	// Supervisor (supervisor.go).
	wd       WatchdogStatus
	softdog  bool // armed
	held     bool // the reboot-loop guard holds
	heldTill time.Time
	// Alerts (alerts.go) and log de-duplication.
	alerts map[string]*alertState
	logged map[string]string
}

type peerState struct {
	hb       Heartbeat // last valid heartbeat (newest boot, newest sequence)
	heard    bool      // a valid heartbeat arrived since this controller started
	seen     [numPaths]time.Time
	baseline time.Time // origin of the peer-lost timer when nothing was heard since
	badMAC   time.Time // last datagram from the peer's address with a bad MAC
	badAt    time.Time // last authenticated heartbeat that made no sense
	badWhy   string
	protoAt  time.Time // last authenticated heartbeat of another protocol version
	protoWhy string
	replay   [numPaths]replayGuard
	retired  map[string]bool // boot ids the peer has left behind
	lost     bool            // declared lost (logged once)
	// holding is the belief that the peer holds the service: its last
	// heard role, or seen as a routed holder in this node's walk.
	holding bool
}

type request struct {
	kind  string // "switchover", "maintenance", "promote", "release", "reseed"
	on    bool
	force *forceRequest
	reply chan response
}

type response struct {
	Accepted bool   `json:"accepted"`
	Reason   string `json:"reason"`
	status   Status
}

// New prepares a controller: it reads the persisted state and, when this
// node's active marker exists (a restart of the controller on the active
// node), resumes as active; otherwise it starts as standby. After a fault
// exit (an abandoned action that did not return) it starts FAULT and gives
// up anything held, whatever the marker says.
func New(cfg Config) (*Controller, error) {
	if err := cfg.fill(); err != nil {
		return nil, err
	}
	st, err := loadState(cfg.StateFile)
	if err != nil {
		return nil, fmt.Errorf("state: %w", err)
	}
	c := &Controller{
		cfg:        cfg,
		log:        cfg.Log.With("component", "ha", "node", string(cfg.Node.ID)),
		act:        cfg.Actions,
		clock:      cfg.Clock,
		isB:        cfg.Node.ID == hanode.B,
		kick:       make(chan struct{}, 1),
		healthKick: make(chan struct{}, 1),
		reqs:       make(chan request),
		saveCh:     make(chan struct{}, 1),
		fatal:      make(chan error, 1),
		st:         st,
		role:       RoleStandby,
		dataClean:  true,
		bg:         map[string]*job{},
		alerts:     map[string]*alertState{},
		logged:     map[string]string{},
	}
	c.start = c.clock.Now()
	c.lastTick = c.start
	c.rd.attemptAt, c.hd.attemptAt = c.start, c.start
	c.peer.baseline = c.start
	c.peer.retired = map[string]bool{}
	_, markerErr := os.Stat(cfg.ActiveMarker)
	_, faultErr := os.Stat(cfg.FaultMarker)
	switch {
	case faultErr == nil:
		c.role = RoleFault
		c.exitFault = true
		c.dataClean = false
		c.sticky = "the controller exited because an abandoned action did not return; giving up anything held"
		c.transition = Transition{From: RoleStandby, To: RoleFault, At: wall(c.start), Reason: c.sticky}
	case markerErr == nil:
		// The controller restarted on the active node: /run survived, so
		// the node still holds the service. Resume instead of undoing it.
		c.role = RoleActive
		c.transition = Transition{From: RoleStandby, To: RoleActive, At: wall(c.start), Reason: "controller restarted on the active node"}
	default:
		c.transition = Transition{To: RoleStandby, At: wall(c.start), Reason: "started"}
		// A standby whose databases may be writable (it was active in an
		// earlier boot): demoted at the first reconcile.
		c.dataClean = false
	}
	n := cfg.Node
	c.paths[pathLink] = &hbPath{id: pathLink, local: netip.AddrPortFrom(n.Link, uint16(cfg.Port)), peer: netip.AddrPortFrom(n.Peer.Link, uint16(cfg.Port))}
	c.paths[pathMgmt] = &hbPath{id: pathMgmt, local: netip.AddrPortFrom(n.Management, uint16(cfg.Port)), peer: netip.AddrPortFrom(n.Peer.Management, uint16(cfg.Port))}
	return c, nil
}

// errFatal ends Run with an error so that systemd restarts the controller.
var errFatal = errors.New("ha controller: fatal")

// Run runs the controller until ctx is done. Stopping it changes nothing on
// the host: the role stays as it is (an active node keeps serving). It
// returns an error when the controller must be restarted fail-closed.
func (c *Controller) Run(ctx context.Context) error {
	if err := c.prepareRunDir(); err != nil {
		return err
	}
	c.removeLegacyFence()
	c.mu.Lock()
	c.async = true
	c.mu.Unlock()
	c.bootGuard()
	c.log.Info("HA controller starting", "role", c.Role(), "term", c.Term(), "port", c.cfg.Port,
		"link", c.paths[pathLink].local.String(), "management", c.paths[pathMgmt].local.String(), "upstream", c.cfg.Upstream.String())
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	gos := func(f func(context.Context)) {
		wg.Add(1)
		go func() { defer wg.Done(); f(ctx) }()
	}
	for _, p := range c.paths {
		gos(func(ctx context.Context) { c.receiveLoop(ctx, p) })
	}
	gos(c.sendLoop)
	gos(c.routingLoop)
	gos(c.healthLoop)
	gos(c.dataLoop)
	gos(c.publishLoop)
	gos(c.saveLoop)
	gos(c.superviseLoop)
	var ctlErr error
	if c.cfg.ControlSocket != "-" {
		l, err := c.listenControl()
		if err != nil {
			ctlErr = err
			c.log.Error("control socket", "err", err)
		} else {
			gos(func(ctx context.Context) { c.serveControl(ctx, l) })
		}
	}
	_ = c.cfg.Watchdog.Notify("READY=1")
	t := time.NewTicker(c.cfg.Timers.Tick)
	defer t.Stop()
	var fatal error
loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case fatal = <-c.fatal:
			break loop
		case r := <-c.reqs:
			c.handle(r)
		case <-t.C:
			c.step()
		}
	}
	_ = c.cfg.Watchdog.Notify("STOPPING=1")
	cancel()
	for _, p := range c.paths {
		p.close()
	}
	wg.Wait()
	if fatal != nil {
		// No magic close: if the restart does not come, the softdog
		// reboots the node (fail-closed).
		c.log.Error("HA controller exiting for a fail-closed restart", "err", fatal)
		return fmt.Errorf("%w: %v", errFatal, fatal)
	}
	c.cancelJobs()
	c.publish()
	c.closeWatchdogClean()
	if err := c.flushState(); err != nil {
		c.log.Error("saving the HA state", "err", err)
	}
	c.log.Info("HA controller stopped", "role", c.Role())
	if ctlErr != nil {
		return fmt.Errorf("control socket: %w", ctlErr)
	}
	return nil
}

// fatalExit makes Run return an error (systemd restarts the controller):
// first the fault marker, so the restarted controller starts FAULT and gives
// up whatever is held.
func (c *Controller) fatalExit(why string) {
	if err := os.MkdirAll(filepath.Dir(c.cfg.FaultMarker), 0o755); err == nil {
		_ = os.WriteFile(c.cfg.FaultMarker, []byte(why+"\n"), 0o644)
	}
	_ = os.Remove(c.cfg.ActiveMarker)
	select {
	case c.fatal <- errors.New(why):
	default:
	}
}

// removeLegacyFence deletes the Proxmox fencing settings an earlier version
// kept (an API token): nothing reads them any more.
func (c *Controller) removeLegacyFence() {
	p := c.cfg.LegacyFenceFile
	if p == "-" {
		return
	}
	switch err := os.Remove(p); {
	case err == nil:
		c.log.Warn("deleted the fencing settings of an earlier version: fencing is gone, the node never reaches a hypervisor", "file", p)
	case !errors.Is(err, os.ErrNotExist):
		c.log.Error("deleting the fencing settings of an earlier version", "file", p, "err", err)
	}
}

// prepareRunDir makes the run directory (status file, control socket,
// active marker) readable by the API's group.
func (c *Controller) prepareRunDir() error {
	dirs := map[string]bool{filepath.Dir(c.cfg.StatusFile): true}
	if c.cfg.ControlSocket != "-" {
		dirs[filepath.Dir(c.cfg.ControlSocket)] = true
	}
	for d := range dirs {
		if err := os.MkdirAll(d, 0o750); err != nil {
			return err
		}
		if c.cfg.SocketGID >= 0 {
			if err := os.Chown(d, 0, c.cfg.SocketGID); err != nil {
				return err
			}
			if err := os.Chmod(d, 0o750); err != nil {
				return err
			}
		}
	}
	return nil
}

// keepRunDirAccess gives the run directory and the control socket back to
// the API's group when something took them. The agent's unit owns
// /run/easyopen5gs (RuntimeDirectory=): systemd chowns it recursively to
// root:root whenever the agent starts, which left the API unable to reach
// this controller. On the lab pair the active node's web UI then served
// the standby page until the controller restarted.
func (c *Controller) keepRunDirAccess() {
	if c.cfg.SocketGID < 0 {
		return
	}
	paths := []string{filepath.Dir(c.cfg.StatusFile)}
	if c.cfg.ControlSocket != "-" {
		paths = append(paths, filepath.Dir(c.cfg.ControlSocket), c.cfg.ControlSocket)
	}
	fixed := false
	for _, p := range paths {
		fi, err := os.Stat(p)
		if err != nil {
			continue
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok && int(st.Gid) != c.cfg.SocketGID {
			if err := os.Chown(p, 0, c.cfg.SocketGID); err != nil {
				c.logOnce("rundir", slog.LevelError, "giving the run directory back to the API's group", "path", p, "err", err)
				return
			}
			fixed = true
		}
	}
	if fixed {
		c.log.Warn("the run directory or the control socket had lost the API's group (an agent restart): given back")
	}
}

// Role is this node's current role.
func (c *Controller) Role() Role {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.role
}

// Term is this node's current term.
func (c *Controller) Term() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.st.Term
}

// ------------------------------------------------------------- heartbeats

type path int

const (
	pathLink path = iota
	pathMgmt
	numPaths
)

func (p path) String() string {
	if p == pathLink {
		return "link"
	}
	return "management"
}

// hbPath is one heartbeat path: this node's socket and the peer's address.
type hbPath struct {
	id    path
	local netip.AddrPort
	peer  netip.AddrPort

	mu     sync.Mutex
	conn   *net.UDPConn
	closed bool
}

func (p *hbPath) get() *net.UDPConn {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.conn
}

func (p *hbPath) set(c *net.UDPConn) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	p.conn = c
	return true
}

func (p *hbPath) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	if p.conn != nil {
		p.conn.Close()
		p.conn = nil
	}
}

// listenUDP binds with IP_FREEBIND, so the socket opens before its address
// is configured (the pair link comes up with WireGuard, maybe later).
func listenUDP(ctx context.Context, a netip.AddrPort) (*net.UDPConn, error) {
	lc := net.ListenConfig{Control: func(_, _ string, rc syscall.RawConn) error {
		var serr error
		err := rc.Control(func(fd uintptr) {
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_FREEBIND, 1)
		})
		if err != nil {
			return err
		}
		return serr
	}}
	pc, err := lc.ListenPacket(ctx, "udp4", a.String())
	if err != nil {
		return nil, err
	}
	return pc.(*net.UDPConn), nil
}

func (c *Controller) receiveLoop(ctx context.Context, p *hbPath) {
	buf := make([]byte, maxDatagram)
	for ctx.Err() == nil {
		conn, err := listenUDP(ctx, p.local)
		if err != nil {
			c.logOnce("listen-"+p.id.String(), slog.LevelError, "heartbeat socket", "path", p.id.String(), "addr", p.local.String(), "err", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
			}
			continue
		}
		if !p.set(conn) {
			conn.Close()
			return
		}
		c.logOnce("listen-"+p.id.String(), slog.LevelInfo, "heartbeat socket open", "path", p.id.String(), "addr", p.local.String())
		for {
			n, from, err := conn.ReadFromUDPAddrPort(buf)
			if err != nil {
				if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
					return
				}
				c.log.Warn("heartbeat receive", "path", p.id.String(), "err", err)
				break
			}
			c.receive(p.id, from.Addr().Unmap(), buf[:n])
		}
		conn.Close()
	}
}

// receive handles one datagram that arrived on path p from address from.
func (c *Controller) receive(p path, from netip.Addr, pkt []byte) {
	if from != c.paths[p].peer.Addr() {
		return // not the peer: not ours to judge
	}
	hb, err := unseal(c.cfg.Key, pkt)
	now := c.clock.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case errors.Is(err, errBadMAC):
		c.peer.badMAC = now
		c.logOnceLocked("badmac", slog.LevelError, "heartbeat from the peer fails authentication: the pair keys differ (FAULT)", "path", p.String())
		return
	case errors.Is(err, errVersion):
		c.peer.protoAt = now
		c.peer.protoWhy = "the peer runs another HA protocol version (" + err.Error() + "): upgrade both nodes"
		c.logOnceLocked("proto", slog.LevelError, c.peer.protoWhy, "path", p.String())
		return
	case err != nil:
		return
	}
	if hb.Node != c.cfg.Node.Peer.ID {
		c.peer.badAt = now
		c.peer.badWhy = fmt.Sprintf("the peer's heartbeat says node %q, expected %q: node identities are misconfigured", hb.Node, c.cfg.Node.Peer.ID)
		c.logOnceLocked("badnode", slog.LevelError, c.peer.badWhy, "path", p.String())
		return
	}
	if c.peer.retired[hb.Boot] || !c.peer.replay[p].accept(hb.Boot, hb.Seq) {
		return
	}
	c.logOnceLocked("badmac", slog.LevelInfo, "")
	c.logOnceLocked("proto", slog.LevelInfo, "")
	prev := c.peer.hb
	switch {
	case !c.peer.heard && prev.Boot == "":
		c.peer.hb = hb
	case hb.Boot != prev.Boot:
		c.peer.retired[prev.Boot] = true
		c.log.Info("peer restarted (new boot id)", "peer", string(hb.Node), "role", string(hb.Role))
		c.peer.hb = hb
	case hb.Seq > prev.Seq:
		c.peer.hb = hb
	}
	cur := c.peer.hb
	c.peer.seen[p] = now
	c.peer.heard = true
	c.peer.holding = holding(cur.Role)
	if c.peer.lost {
		c.peer.lost = false
		c.log.Info("peer heard again", "peer", string(hb.Node), "role", string(hb.Role), "path", p.String())
	}
	c.notePeerLocked(cur)
}

// notePeerLocked records what a heartbeat proves: the peer's terms, its
// GTP-C counters, a re-seed done, the maintenance mode.
func (c *Controller) notePeerLocked(hb Heartbeat) {
	c.noteAskLocked(hb)
	dirty := false
	if hb.Term > c.st.PeerTerm {
		c.st.PeerTerm = hb.Term
		dirty = true
	}
	if hb.Role == RoleActive {
		// A term heard ACTIVE served (a PROMOTING-only term just raises
		// the next term, through PeerTerm).
		if hb.Term > c.st.ServedTerm {
			c.st.ServedTerm = hb.Term
			dirty = true
		}
		if c.role != RoleActive {
			c.released = false
			if c.st.LastActive {
				c.st.LastActive = false
				dirty = true
			}
			// Data-term event 4: this node released cleanly in term
			// ReleasedAt and the peer took over in a later term.
			if c.st.ReleasedAt != 0 && hb.Term > c.st.ReleasedAt {
				c.log.Info("the peer took over from this node's released data: data term follows it", "data_term", hb.Term, "released_at", c.st.ReleasedAt)
				c.st.DataTerm = max(c.st.DataTerm, hb.Term)
				c.st.ReleasedAt = 0
				dirty = true
			}
			// Data-term event 2: the active peer re-seeded this node.
			if c.st.NeedReseed != 0 && hb.Reseeded == c.st.NeedReseed {
				c.log.Info("the active peer re-seeded this node's databases", "request", c.st.NeedReseed, "data_term", hb.Term, "first_seed", c.st.Unseeded)
				c.st.NeedReseed = 0
				c.st.Unseeded = false
				c.st.DataTerm = max(c.st.DataTerm, hb.Term)
				dirty = true
			}
		}
	}
	for nf, v := range hb.GTPCRestart {
		if c.st.PeerRestart == nil {
			c.st.PeerRestart = map[string]uint8{}
		}
		if old, ok := c.st.PeerRestart[nf]; !ok || old != v {
			c.st.PeerRestart[nf] = v
			dirty = true
		}
	}
	// The pair's maintenance mode: the newer change wins; on a tie, on.
	if hb.MaintVer > c.st.MaintVer || (hb.MaintVer == c.st.MaintVer && hb.Maint && !c.st.Maintenance) {
		if hb.Maint != c.st.Maintenance {
			c.log.Info("maintenance mode changed on the peer", "maintenance", hb.Maint)
			if hb.Maint {
				c.st.MaintSince = wall(c.clock.Now())
			}
		}
		c.st.Maintenance, c.st.MaintVer = hb.Maint, hb.MaintVer
		dirty = true
	}
	if dirty {
		c.saveLocked()
	}
}

func (c *Controller) sendLoop(ctx context.Context) {
	t := time.NewTicker(c.cfg.Timers.Heartbeat)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-c.kick:
		}
		c.send()
	}
}

// send sends one heartbeat on both paths.
func (c *Controller) send() {
	hb := c.heartbeat()
	pkt, err := seal(c.cfg.Key, hb)
	if err != nil {
		c.logOnce("seal", slog.LevelError, "heartbeat", "err", err)
		return
	}
	for _, p := range c.paths {
		conn := p.get()
		if conn == nil {
			continue
		}
		if _, err := conn.WriteToUDPAddrPort(pkt, p.peer); err != nil {
			c.logOnce("send-"+p.id.String(), slog.LevelWarn, "heartbeat send", "path", p.id.String(), "err", err)
		} else {
			c.logOnce("send-"+p.id.String(), slog.LevelInfo, "")
		}
	}
}

func (c *Controller) heartbeat() Heartbeat {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.clock.Now()
	wd := c.wd
	role := c.role
	if j := c.action; j != nil && j.kind == "release" && j.held.Load() {
		role = j.final // released and holding nothing; only the standby routing config is still being applied
	}
	return Heartbeat{
		Node: c.cfg.Node.ID, Boot: c.cfg.BootID, Seq: c.cfg.Seq(),
		Role: role, Term: c.st.Term, DataTerm: c.st.DataTerm, ServedTerm: c.st.ServedTerm,
		Attached: c.attachedNow, Eligible: c.eligible, CaughtUp: c.data.caughtUp,
		Health: c.hd.h, Position: c.data.pos, Released: c.released, LostHold: c.lostHoldLocked(),
		HealthDemoted: !c.st.HealthDemotion.IsZero() && now.Sub(c.st.HealthDemotion) < c.cfg.Timers.FlapHold,
		Identity:      c.ident,
		NeedReseed:    c.st.NeedReseed, Reseeded: c.st.PeerReseeded, Unseeded: c.st.Unseeded,
		AskReseed: c.askLocked(now), Upstream: c.cfg.Upstream.String(), TransitBFD: c.cfg.Node.TransitBFD,
		Maint: c.st.Maintenance, MaintVer: c.st.MaintVer,
		GTPCRestart: c.data.restart,
		Watchdog:    &wd, Stall: c.maxStall.Seconds(), Doing: c.doingLocked(),
		Mode: c.cfg.Mode,
	}
}

// doingLocked words what the controller is doing for the peer's page: the
// action in progress, or else its detail.
func (c *Controller) doingLocked() string {
	if j := c.action; j != nil {
		if j.reason != "" {
			return j.kind + ": " + j.reason
		}
		return j.kind
	}
	return c.detail
}

// kickSend sends a heartbeat now (a role change), not at the next tick.
func (c *Controller) kickSend() {
	select {
	case c.kick <- struct{}{}:
	default:
	}
}

// ------------------------------------------------------------------ status

func (c *Controller) publishLoop(ctx context.Context) {
	t := time.NewTicker(c.cfg.Timers.Publish)
	defer t.Stop()
	for {
		c.publish()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (c *Controller) publish() {
	c.keepRunDirAccess()
	st := c.Status()
	b, err := marshalStatus(st)
	if err == nil {
		err = writeAtomic(c.cfg.StatusFile, b, 0o640, c.cfg.SocketGID)
	}
	if err != nil {
		c.logOnce("publish", slog.LevelError, "publishing the status", "file", c.cfg.StatusFile, "err", err)
	} else {
		c.logOnce("publish", slog.LevelInfo, "")
	}
}

// Status is this node's view, as published in the status file.
func (c *Controller) Status() Status {
	now := c.clock.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	p := c.peer
	pv := PeerView{
		Node:       string(c.cfg.Node.Peer.ID),
		Management: c.cfg.Node.Peer.Management.String(),
		SeenLink:   wall(p.seen[pathLink]),
		SeenMgmt:   wall(p.seen[pathMgmt]),
		BadMAC:     c.badMACLocked(now),
		Lost:       c.peerLostLocked(now),
	}
	if p.heard {
		h := p.hb
		pv.Role, pv.Term, pv.DataTerm, pv.Maint, pv.Unseeded = h.Role, h.Term, h.DataTerm, h.Maint, h.Unseeded
		pv.Attached, pv.Eligible, pv.CaughtUp, pv.Released = h.Attached, h.Eligible, h.CaughtUp, h.Released
		pv.IdentityOK = c.ident != "" && h.Identity == c.ident
		pv.Mode = h.Mode
		pv.Position, pv.Health = h.Position, h.Health
		pv.Upstream, pv.TransitBFD, pv.NeedReseed = h.Upstream, h.TransitBFD, h.NeedReseed
		pv.Watchdog, pv.MaxStall, pv.Doing = h.Watchdog, h.Stall, h.Doing
	}
	rs := RoutingStatus{Known: c.routingKnownLocked(now), ReadAt: wall(c.rd.at), Upstream: c.cfg.Upstream.String()}
	if c.rd.ok {
		a := c.rd.asm
		rs.Attached, rs.Exclusive, rs.PeerRouted, rs.PeerHolds = a.Attached, a.Exclusive(), a.PeerRouted, a.PeerHolds
		if a.Peer != nil {
			rs.PeerCost = a.Peer.Cost
		}
		if a.Own != nil {
			rs.OwnCost = a.Own.Cost
		}
		for _, f := range a.Foreign {
			rs.Foreign = append(rs.Foreign, f.Router.String())
		}
		if c.rd.r.DR.IsValid() {
			rs.DR = c.rd.r.DR.String()
		}
		for _, l := range c.rd.r.Local {
			rs.Local = append(rs.Local, l.String())
		}
		for _, f := range c.rd.r.Floating {
			rs.Floating = append(rs.Floating, f.String())
		}
	}
	detail := c.detail
	if p.badWhy != "" && now.Sub(p.badAt) < c.cfg.Timers.PeerLost {
		detail = p.badWhy
	}
	st := Status{
		Node:           string(c.cfg.Node.ID),
		Role:           c.role,
		Term:           c.st.Term,
		Cost:           c.costLocked(),
		DataTerm:       c.st.DataTerm,
		ServedTerm:     c.st.ServedTerm,
		Maintenance:    c.st.Maintenance,
		Isolated:       c.isolatedLocked(now),
		Updated:        wall(now),
		Routing:        rs,
		Health:         c.hd.h,
		Position:       c.data.pos,
		Peer:           pv,
		LastTransition: c.transition,
		Detail:         detail,
		Unseeded:       c.st.Unseeded,
		NeedReseed:     c.st.NeedReseed,
		ReseedAsk:      c.askLocked(now),
		Eligible:       c.eligible,
		NotEligible:    c.notEligible,
		Trigger:        c.trigger,
		Watchdog:       c.wd,
		MaxStall:       c.maxStall.Seconds(),
		Alerts:         c.alertListLocked(),
	}
	if !c.confirmSince.IsZero() {
		st.Confirmed = now.Sub(c.confirmSince).Seconds()
	}
	if j := c.action; j != nil {
		st.Action = &ActionStatus{Kind: j.kind, Started: wall(j.started), Deadline: wall(j.deadline), Reason: j.reason}
	}
	return st
}

// costLocked is the floating cost this node renders.
func (c *Controller) costLocked() int {
	if holding(c.role) {
		return FloatingCost(c.st.Term)
	}
	return CostStandby
}

// wall strips the monotonic reading (for JSON and comparisons by value).
func wall(t time.Time) time.Time { return t.Round(0) }

// ---------------------------------------------------------------- logging

// logOnce logs msg at level unless the same key last logged the same
// message; an empty msg resets the key (the condition cleared), logging
// "recovered" at info when something had been logged.
func (c *Controller) logOnce(key string, level slog.Level, msg string, args ...any) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.logOnceLocked(key, level, msg, args...)
}

func (c *Controller) logOnceLocked(key string, level slog.Level, msg string, args ...any) {
	text := msg + fmt.Sprint(args...)
	prev := c.logged[key]
	if msg == "" {
		if prev != "" {
			delete(c.logged, key)
			c.log.Info("recovered", "what", key)
		}
		return
	}
	if prev == text {
		return
	}
	c.logged[key] = text
	c.log.Log(context.Background(), level, msg, args...)
}

// ------------------------------------------------------------------- state

// saveLocked persists the state: through the saver goroutine while Run
// runs (state saves stay off the decision loop), at once otherwise.
func (c *Controller) saveLocked() {
	if c.async {
		select {
		case c.saveCh <- struct{}{}:
		default:
		}
		return
	}
	if err := saveState(c.cfg.StateFile, c.st); err != nil {
		c.log.Error("saving the HA state", "file", c.cfg.StateFile, "err", err)
	}
}

func (c *Controller) saveLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.saveCh:
		}
		if err := c.flushState(); err != nil {
			c.logOnce("save", slog.LevelError, "saving the HA state", "file", c.cfg.StateFile, "err", err)
		} else {
			c.logOnce("save", slog.LevelInfo, "")
		}
	}
}

// flushState writes the current state now (the newest snapshot wins: the
// snapshot is taken under the save lock).
func (c *Controller) flushState() error {
	c.saveMu.Lock()
	defer c.saveMu.Unlock()
	c.mu.Lock()
	snap := c.st
	snap.PeerRestart = cloneCounters(c.st.PeerRestart)
	snap.Boots = slices.Clone(c.st.Boots)
	c.mu.Unlock()
	return saveState(c.cfg.StateFile, snap)
}

func cloneCounters(m map[string]uint8) map[string]uint8 {
	if m == nil {
		return nil
	}
	out := make(map[string]uint8, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}
