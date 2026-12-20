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
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Controller decides this node's role in the pair and drives Actions.
//
// Goroutines: one receiver per heartbeat path, a sender, a sensor loop
// (OSPF, health, replication position, clock sync), a pulse (detects a
// stalled process), the status publisher, the control socket and the
// decision loop. Only the decision loop changes the role; every Actions call
// that changes the host is made from it (Reseed and Follow run beside it,
// one at a time each).
type Controller struct {
	cfg   Config
	log   *slog.Logger
	act   Actions
	clock Clock
	start time.Time
	paths [numPaths]*hbPath

	kick chan struct{}
	reqs chan request

	asyncMu sync.Mutex
	asyncWG sync.WaitGroup
	running map[string]context.CancelFunc

	mu sync.Mutex
	// This node.
	role       Role
	st         persisted
	cost       int
	released   bool // the last demotion was clean (published to the peer)
	unclean    bool // a demotion failed: this node may still hold the service
	dataClean  bool // the databases were demoted since this controller started
	ospfFault  bool // self-demoted on OSPF loss; clears when OSPF is Full again
	promFault  string
	promFaultT time.Time
	detail     string
	transition Transition
	sense      sensed
	// Timers (monotonic readings of the clock).
	lastPulse     time.Time
	lastReconcile time.Time
	ospfBadSince  time.Time
	peerGoodSince time.Time
	noActiveSince time.Time
	seedReqAt     time.Time // the last re-seed this node asked for
	dualActive    bool
	// The peer.
	peer peerState
	// Log de-duplication: the last message logged per key.
	logged map[string]string
}

type sensed struct {
	ok       bool // a first full reading was taken
	ospf     OSPF
	health   Health
	pos      Position
	chrony   bool
	chronyAt time.Time
	restart  map[string]uint8 // GTP-C restart counters by NF
}

type peerState struct {
	hb       Heartbeat // last valid heartbeat (newest boot, newest sequence)
	heard    bool      // a valid heartbeat arrived since this controller started
	seen     [numPaths]time.Time
	baseline time.Time // origin of the peer-lost timer when nothing was heard since
	badMAC   time.Time // last datagram from the peer's address with a bad MAC
	badAt    time.Time // last authenticated heartbeat that made no sense
	badWhy   string
	replay   [numPaths]replayGuard
	retired  map[string]bool  // boot ids the peer has left behind
	lost     bool             // declared lost (logged once)
	restart  map[string]uint8 // the last GTP-C restart counter the peer reported, by NF
}

type request struct {
	kind  string // "switchover", "maintenance"
	on    bool
	reply chan response
}

type response struct {
	Accepted bool   `json:"accepted"`
	Reason   string `json:"reason"`
	status   Status
}

// New prepares a controller: it reads the persisted state and, when this
// node's active marker exists (a restart of the controller on the active
// node), resumes as active; otherwise it starts as standby.
func New(cfg Config) (*Controller, error) {
	if err := cfg.fill(); err != nil {
		return nil, err
	}
	st, err := loadState(cfg.StateFile)
	if err != nil {
		return nil, fmt.Errorf("state: %w", err)
	}
	c := &Controller{
		cfg:     cfg,
		log:     cfg.Log.With("component", "ha", "node", string(cfg.Node.ID)),
		act:     cfg.Actions,
		clock:   cfg.Clock,
		kick:    make(chan struct{}, 1),
		reqs:    make(chan request),
		running: map[string]context.CancelFunc{},
		st:      st,
		role:    RoleStandby,
		cost:    CostNormal,
		logged:  map[string]string{},
	}
	c.start = c.clock.Now()
	c.lastPulse = c.start
	c.peer.baseline = c.start
	c.peer.retired = map[string]bool{}
	if _, err := os.Stat(cfg.ActiveMarker); err == nil {
		// The controller restarted on the active node: /run survived, so
		// the node still holds the service. Resume instead of undoing it.
		c.role = RoleActive
		c.cost = st.Cost
		if c.cost == 0 {
			c.cost = CostPromoted
		}
		c.dataClean = true
		c.transition = Transition{From: RoleStandby, To: RoleActive, At: c.start, Reason: "controller restarted on the active node"}
		if c.st.NeedReseed == 0 {
			// The primary: once a standby again, it needs a re-seed.
			c.st.NeedReseed = max(c.st.Term, 1)
			c.saveLocked()
		}
	} else {
		c.transition = Transition{To: RoleStandby, At: c.start, Reason: "started"}
	}
	n := cfg.Node
	c.paths[pathLink] = &hbPath{id: pathLink, local: netip.AddrPortFrom(n.Link, uint16(cfg.Port)), peer: netip.AddrPortFrom(n.Peer.Link, uint16(cfg.Port))}
	c.paths[pathMgmt] = &hbPath{id: pathMgmt, local: netip.AddrPortFrom(n.Management, uint16(cfg.Port)), peer: netip.AddrPortFrom(n.Peer.Management, uint16(cfg.Port))}
	return c, nil
}

// Run runs the controller until ctx is done. Stopping it changes nothing on
// the host: the role stays as it is (an active node keeps serving).
func (c *Controller) Run(ctx context.Context) error {
	if err := c.prepareRunDir(); err != nil {
		return err
	}
	c.removeLegacyFence()
	c.log.Info("HA controller starting", "role", c.Role(), "term", c.Term(), "port", c.cfg.Port,
		"link", c.paths[pathLink].local.String(), "management", c.paths[pathMgmt].local.String())
	var wg sync.WaitGroup
	gos := func(f func(context.Context)) {
		wg.Add(1)
		go func() { defer wg.Done(); f(ctx) }()
	}
	for _, p := range c.paths {
		gos(func(ctx context.Context) { c.receiveLoop(ctx, p) })
	}
	gos(c.sendLoop)
	gos(c.senseLoop)
	gos(c.pulseLoop)
	gos(c.publishLoop)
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
	t := time.NewTicker(c.cfg.Timers.Tick)
	defer t.Stop()
loop:
	for {
		select {
		case <-ctx.Done():
			break loop
		case r := <-c.reqs:
			c.handle(ctx, r)
		case <-t.C:
			c.step(ctx)
		}
	}
	c.stopAsync()
	for _, p := range c.paths {
		p.close()
	}
	wg.Wait()
	c.asyncWG.Wait()
	c.publish()
	c.log.Info("HA controller stopped", "role", c.Role())
	if ctlErr != nil {
		return fmt.Errorf("control socket: %w", ctlErr)
	}
	return nil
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
		c.logOnceLocked("badmac", slog.LevelError, "heartbeat from the peer fails authentication: the pair keys differ (FAULT, never a fencing trigger)", "path", p.String())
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
	if c.peer.hb.Seq == hb.Seq && c.peer.hb.Boot == hb.Boot {
		for nf, v := range hb.GTPCRestart {
			if c.peer.restart == nil {
				c.peer.restart = map[string]uint8{}
			}
			c.peer.restart[nf] = v
		}
	}
	if c.role != RoleActive && hb.Role == RoleActive && c.st.NeedReseed != 0 && hb.Reseeded == c.st.NeedReseed {
		c.log.Info("the active peer re-seeded this node's databases", "request", c.st.NeedReseed, "first_seed", c.st.Unseeded)
		c.st.NeedReseed = 0
		c.st.Unseeded = false
		c.saveLocked()
	}
	c.peer.seen[p] = now
	c.peer.heard = true
	if c.peer.lost {
		c.peer.lost = false
		c.log.Info("peer heard again", "peer", string(hb.Node), "role", string(hb.Role), "path", p.String())
	}
	// The pair's maintenance mode: the newer change wins; on a tie, on.
	if hb.MaintVer > c.st.MaintVer || (hb.MaintVer == c.st.MaintVer && hb.Maint && !c.st.Maintenance) {
		if hb.Maint != c.st.Maintenance {
			c.log.Info("maintenance mode changed on the peer", "maintenance", hb.Maint)
		}
		c.st.Maintenance, c.st.MaintVer = hb.Maint, hb.MaintVer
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
	return Heartbeat{
		Node: c.cfg.Node.ID, Boot: c.cfg.BootID, Seq: c.cfg.Seq(),
		Role: c.role, Term: c.st.Term, LastActive: c.st.LastActive,
		OSPF: c.sense.ospf, Health: c.sense.health, Position: c.sense.pos, Chrony: c.sense.chrony,
		Released: c.released, Unclean: c.unclean,
		NeedReseed: c.st.NeedReseed, Reseeded: c.st.PeerReseeded, Unseeded: c.st.Unseeded,
		Maint: c.st.Maintenance, MaintVer: c.st.MaintVer,
		GTPCRestart: c.sense.restart,
	}
}

// kickSend sends a heartbeat now (a role change), not at the next tick.
func (c *Controller) kickSend() {
	select {
	case c.kick <- struct{}{}:
	default:
	}
}

// ----------------------------------------------------------------- sensors

func (c *Controller) senseLoop(ctx context.Context) {
	t := time.NewTicker(c.cfg.Timers.Sense)
	defer t.Stop()
	for {
		c.senseOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// senseOnce reads OSPF, health, the replication position and (every
// reconcile interval) the clock's sync state.
func (c *Controller) senseOnce(ctx context.Context) {
	c.mu.Lock()
	role := c.role
	needChrony := !c.sense.ok || c.clock.Now().Sub(c.sense.chronyAt) >= c.cfg.Timers.Reconcile
	c.mu.Unlock()
	call := func(f func(context.Context)) {
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		f(cctx)
	}
	var (
		ospf   OSPF
		health Health
		pos    Position
		posErr error
		chrony bool
	)
	call(func(ctx context.Context) {
		var err error
		if ospf, err = c.act.Network.OSPF(ctx); err != nil {
			ospf = OSPF{}
			c.logOnce("ospf", slog.LevelWarn, "reading OSPF", "err", err)
		} else {
			c.logOnce("ospf", slog.LevelInfo, "")
		}
	})
	call(func(ctx context.Context) {
		var err error
		if health, err = c.act.Network.Health(ctx, role, c.cfg.Timers.UnitFail); err != nil {
			health = Health{OK: false, Detail: "health check: " + err.Error()}
		}
	})
	call(func(ctx context.Context) {
		if pos, posErr = c.act.Data.Position(ctx); posErr != nil {
			c.logOnce("position", slog.LevelWarn, "reading the replication position", "err", posErr)
		} else {
			c.logOnce("position", slog.LevelInfo, "")
		}
	})
	if needChrony {
		call(func(ctx context.Context) {
			var err error
			if chrony, err = c.cfg.ChronySynced(ctx); err != nil {
				c.logOnce("chrony", slog.LevelWarn, "reading the clock's sync state", "err", err)
			} else {
				c.logOnce("chrony", slog.LevelInfo, "")
			}
		})
	}
	restart := c.readRestartCounters()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sense.restart = restart
	c.sense.ospf = ospf
	c.sense.health = health
	if posErr == nil {
		c.sense.pos = pos
	}
	if needChrony {
		c.sense.chrony = chrony
		c.sense.chronyAt = c.clock.Now()
	}
	c.sense.ok = true
}

// pulseLoop notices a stalled process (a paused VM, a clock jump) even
// while the decision loop is busy in a long action.
func (c *Controller) pulseLoop(ctx context.Context) {
	t := time.NewTicker(c.cfg.Timers.Tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		now := c.clock.Now()
		c.mu.Lock()
		c.observeGapLocked(now)
		c.mu.Unlock()
	}
}

// observeGapLocked restarts the timers when too much time passed since the
// last tick: whatever happened meanwhile was not observed, so it must not
// count (the peer is not "lost" because this process did not run).
func (c *Controller) observeGapLocked(now time.Time) {
	if gap := now.Sub(c.lastPulse); gap > c.cfg.Timers.Gap {
		c.log.Warn("controller stalled (paused VM or clock jump): restarting the timers", "gap", gap.Round(time.Millisecond).String())
		c.peer.baseline = now
		c.ospfBadSince = time.Time{}
		c.peerGoodSince = time.Time{}
		c.noActiveSince = time.Time{}
	}
	c.lastPulse = now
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
	st := c.Status()
	b, err := marshalStatus(st)
	if err == nil {
		gid := c.cfg.SocketGID
		err = writeAtomic(c.cfg.StatusFile, b, 0o640, gid)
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
		SeenLink:   p.seen[pathLink],
		SeenMgmt:   p.seen[pathMgmt],
		BadMAC:     c.badMACLocked(now),
		Lost:       c.peerLostLocked(now),
	}
	if p.heard {
		pv.Role, pv.Term, pv.Maint, pv.Unseeded = p.hb.Role, p.hb.Term, p.hb.Maint, p.hb.Unseeded
		pv.Position, pv.OSPF, pv.Health = p.hb.Position, p.hb.OSPF, p.hb.Health
	}
	detail := c.detail
	if p.badWhy != "" && now.Sub(p.badAt) < c.cfg.Timers.PeerLost {
		detail = p.badWhy
	}
	return Status{
		Node:           string(c.cfg.Node.ID),
		Role:           c.role,
		Term:           c.st.Term,
		Maintenance:    c.st.Maintenance,
		Updated:        wall(now),
		OSPF:           c.sense.ospf,
		Health:         c.sense.health,
		Position:       c.sense.pos,
		Peer:           pv,
		LastTransition: c.transition,
		Detail:         detail,
		Unseeded:       c.st.Unseeded,
	}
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

func (c *Controller) saveLocked() {
	if err := saveState(c.cfg.StateFile, c.st); err != nil {
		c.log.Error("saving the HA state", "file", c.cfg.StateFile, "err", err)
	}
}
