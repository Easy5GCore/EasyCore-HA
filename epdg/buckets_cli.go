package epdg

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Easy5GCore/EasyCore-HA/ha"
)

// The bucket socket (HTTP over a unix socket, root only) is how the CLI
// (easycore-ha buckets, bucket ..., serve restart) and the kit's management
// API, which shells out to the CLI, reach the bucket manager:
//
//	GET  /buckets                       -> BucketsStatus
//	GET  /events?after=<seq>&limit=<n>  -> EventsPage
//	POST /command  Command              -> Result

// Command is one operator command: Kind move (Addr, To), drain or undrain
// (Node), handback, rebalance, restart (Node a, b or both), reload (this
// node's configuration file again).
type Command struct {
	Kind  string `json:"kind"`
	Addr  string `json:"addr,omitempty"`
	To    string `json:"to,omitempty"`
	Node  string `json:"node,omitempty"`
	Force bool   `json:"force,omitempty"`
	// By is who asked (filled in by the socket).
	By string `json:"by,omitempty"`
}

// Result answers a command. Moved and SkippedCalls are bucket addresses
// (never IMSIs): those that moved, and those kept for their calls.
type Result struct {
	Accepted     bool     `json:"accepted"`
	Reason       string   `json:"reason"`
	Moved        []string `json:"moved"`
	SkippedCalls []string `json:"skipped_calls"`
}

// BucketsStatus is the bucket manager's view (easycore-ha buckets -json).
type BucketsStatus struct {
	Mode    string    `json:"mode"`
	Node    string    `json:"node"`
	Peer    string    `json:"peer"`
	Term    uint64    `json:"term"`
	Updated time.Time `json:"updated"`
	// Serving is by node id: this node's own view, and the peer's as its
	// last state said (Heard: when).
	Serving       map[string]ServingStatus `json:"serving"`
	Balance       Balance                  `json:"balance"`
	Settings      BucketSettings           `json:"settings"`
	Buckets       []BucketStatus           `json:"buckets"`
	HoldDownUntil map[string]time.Time     `json:"hold_down_until"`
	Channel       ChannelStatus            `json:"channel"`
	Alerts        []string                 `json:"alerts"`
	// The mixed pair (a mode switch under way): the peer's pair mode as
	// its control role's heartbeat said last ("" not heard, else
	// active-standby or dual-active), whether this node's control role is
	// active, and whether bucket 0 follows the control role now (the peer
	// is not known to be dual-active). Retired: buckets retire ran, the
	// manager is idle until the controller restarts.
	PeerMode       string `json:"peer_mode"`
	ControlActive  bool   `json:"control_active"`
	Bucket0Follows bool   `json:"bucket0_follows_control"`
	Retired        bool   `json:"retired"`
}

// Balance is the pair's split of the sessions against the weights, in
// percent: Target by the weights, Actual by the sessions now (absent while
// the pair has none), DeviationPct the largest difference of a node.
type Balance struct {
	Target       map[string]float64 `json:"target"`
	Actual       map[string]float64 `json:"actual"`
	DeviationPct float64            `json:"deviation_pct"`
}

// BucketSettings are the settings a reload changes, as applied now.
type BucketSettings struct {
	Weights      Weights `json:"weights"`
	Preferred    string  `json:"preferred"`
	AutoHandback bool    `json:"auto_handback"`
	HoldDown     string  `json:"hold_down"`
	MaxMoves     int     `json:"max_moves_per_10m"`
	MovesRecent  int     `json:"moves_last_10m"`
	CallQuiet    string  `json:"call_quiet"`
	CallRTPBps   int     `json:"call_rtp_bps"`
}

// ServingStatus is one node's serving.
type ServingStatus struct {
	Ready bool `json:"ready"`
	// Since: ready since (absent when not ready or not known).
	Since    *time.Time `json:"since,omitempty"`
	Sessions int        `json:"sessions"`
	Calls    int        `json:"calls"`
	Held     int        `json:"held"`
	Draining bool       `json:"draining"`
	// Phase: down, starting, ready, restarting (unknown: the peer never
	// heard); Taking: it may adopt buckets now.
	Phase  string     `json:"phase"`
	Taking bool       `json:"taking"`
	Detail string     `json:"detail,omitempty"`
	Heard  *time.Time `json:"heard,omitempty"`
	// Weight (0-100), TargetShare (percent, from the weights) and
	// ActualShare (percent of the pair's sessions; absent with none).
	Weight      int      `json:"weight"`
	TargetShare float64  `json:"target_share"`
	ActualShare *float64 `json:"actual_share"`
}

// BucketStatus is one bucket. State: held, adopting (held here, the stub
// not in the database yet), releasing (given up, no holder yet), moving, free
// (no holder), conflict (two routers announce it), pinned (the flap guard),
// unknown (the database cannot be read). Holder: a, b, foreign or "" (none).
type BucketStatus struct {
	Index       int         `json:"index"`
	Address     string      `json:"address"`
	Preferred   string      `json:"preferred"`
	Holder      string      `json:"holder"`
	State       string      `json:"state"`
	Cost        int         `json:"cost"`
	Since       *time.Time  `json:"since,omitempty"`
	Sessions    int         `json:"sessions"`
	Calls       int         `json:"calls"`
	Accepting   bool        `json:"accepting"`
	LastMove    *MoveRecord `json:"last_move,omitempty"`
	PinnedUntil *time.Time  `json:"pinned_until,omitempty"`
}

// ChannelStatus is the peer channel: when a state last came, whether it is
// fresh, and whether both nodes have the same bucket list.
type ChannelStatus struct {
	Heard       *time.Time `json:"heard,omitempty"`
	Fresh       bool       `json:"fresh"`
	ConfigMatch bool       `json:"config_match"`
}

// RoleBucket is a bucket in the public role document (no counts, no IMSIs).
type RoleBucket struct {
	Address   string `json:"address"`
	Holder    string `json:"holder"`
	Preferred string `json:"preferred"`
}

// Status is the last published view.
func (m *Manager) Status() BucketsStatus {
	m.stMu.Lock()
	defer m.stMu.Unlock()
	return m.status
}

// RoleBuckets is the role document's bucket list.
func (m *Manager) RoleBuckets() []RoleBucket {
	st := m.Status()
	out := []RoleBucket{}
	for _, b := range st.Buckets {
		out = append(out, RoleBucket{Address: b.Address, Holder: b.Holder, Preferred: b.Preferred})
	}
	return out
}

func timePtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	u := t.UTC()
	return &u
}

// publish builds the view the socket serves.
func (m *Manager) publish(v *view) {
	now := v.now
	self, peer := string(m.selfID()), string(m.peerID())
	st := BucketsStatus{Mode: ModeDualActive, Node: self, Peer: peer, Term: m.t.term, Updated: now.UTC(),
		Serving: map[string]ServingStatus{}, Buckets: []BucketStatus{}, HoldDownUntil: map[string]time.Time{}}
	ps := m.t.peer.state
	moving := m.movingIdx()
	if ps != nil {
		moving = append(moving, ps.Moving...)
	}
	own := ServingStatus{Ready: m.t.serving.phase == phaseReady, Phase: m.t.serving.phase, Taking: !m.t.takingSince.IsZero(),
		Draining: m.t.drained, Held: len(m.heldIdx()), Detail: m.t.serving.why}
	if own.Ready {
		own.Since = timePtr(m.t.serving.readySince)
	}
	pst := ServingStatus{Phase: "unknown"}
	if ps != nil {
		pst = ServingStatus{Ready: ps.Ready, Phase: ps.Phase, Taking: ps.Taking && m.freshPeer(now) != nil, Draining: ps.Drained,
			Held: len(ps.Held), Heard: timePtr(m.t.peer.at)}
		if ps.Ready {
			pst.Since = timePtr(m.t.peer.readySince)
		}
		if ps.Restarting {
			pst.Detail = "drained restart"
		}
	}
	for i := range m.addrs {
		b := m.bucketStatus(i, v, moving)
		if d, ok := m.t.daemon[i]; ok && m.t.daemonOK {
			own.Sessions += d.Sessions
			own.Calls += d.Calls
		}
		if ps != nil && i < len(ps.Sessions) && i < len(ps.Calls) {
			pst.Sessions += ps.Sessions[i]
			pst.Calls += ps.Calls[i]
		}
		st.Buckets = append(st.Buckets, b)
	}
	m.shares(&own, &pst)
	st.Serving[self], st.Serving[peer] = own, pst
	if cv, ok := m.controlView(); ok {
		st.ControlActive, st.Bucket0Follows = cv.Active, m.zeroFollows()
		if cv.PeerHeard {
			st.PeerMode = ModeActiveStandby
			if cv.PeerMode == ModeDualActive {
				st.PeerMode = ModeDualActive
			}
		}
	}
	st.Retired = m.t.retired
	st.Balance = balanceOf(map[string]ServingStatus{self: own, peer: pst})
	w := m.b.Weight()
	moves := m.recentMoves(now)
	if ps := m.freshPeer(now); ps != nil {
		moves += ps.Moves
	}
	st.Settings = BucketSettings{Weights: w, Preferred: m.b.PrefString(), AutoHandback: m.b.AutoHandbackOn(), HoldDown: m.b.HoldDown.String(),
		MaxMoves: m.b.MaxMoves, MovesRecent: moves, CallQuiet: m.b.CallFree.Quiet.String(), CallRTPBps: m.b.CallFree.RTPBps}
	for i, at := range m.holdDownUntil(now) {
		st.HoldDownUntil[m.addrs[i].String()] = at.UTC()
	}
	if ps != nil && m.freshPeer(now) != nil {
		for _, h := range ps.HoldDown {
			if h.I >= 0 && h.I < len(m.addrs) {
				st.HoldDownUntil[m.addrs[h.I].String()] = m.t.peer.at.Add(time.Duration(h.S * float64(time.Second))).UTC()
			}
		}
	}
	st.Channel = ChannelStatus{Heard: timePtr(m.t.peer.at), Fresh: m.freshPeer(now) != nil, ConfigMatch: !m.t.peer.digestBad}
	st.Alerts = m.alertsOf(v)
	if st.Alerts == nil {
		st.Alerts = []string{}
	}
	m.stMu.Lock()
	m.status = st
	m.stMu.Unlock()
}

func (m *Manager) bucketStatus(i int, v *view, moving []int) BucketStatus {
	now, bt, bv := v.now, &m.t.b[i], v.b[i]
	self := string(m.selfID())
	b := BucketStatus{Index: i, Address: m.addrs[i].String(), Preferred: string(m.pref[i]), Accepting: true, LastMove: bt.lastMove}
	switch {
	case !v.known:
		b.State = "unknown"
		if bt.held {
			b.Holder = self
		}
	default:
		b.Holder, b.Cost = bv.holder, bv.cost
		if bt.held && bv.a.Own == nil && !bv.a.PeerHolds {
			b.Holder, b.Cost = self, ha.FloatingCost(bt.term)
		}
		b.State = m.stateOf(i, v, moving)
	}
	if b.Holder != "" && b.Holder == bt.lastHolder {
		b.Since = timePtr(bt.holderSince)
	} else if b.Holder == self {
		b.Since = timePtr(bt.heldSince)
	}
	if m.pinned(i, now) {
		b.PinnedUntil = timePtr(bt.pinnedUntil)
	}
	ps := m.t.peer.state
	switch {
	case b.Holder == self || (b.Holder != string(m.peerID()) && m.t.daemonOK):
		if d, ok := m.t.daemon[i]; ok {
			b.Sessions, b.Calls, b.Accepting = d.Sessions, d.Calls, d.Accepting
		}
	case ps != nil:
		if i < len(ps.Sessions) && i < len(ps.Calls) {
			b.Sessions, b.Calls = ps.Sessions[i], ps.Calls[i]
		}
		b.Accepting = !slices.Contains(ps.NotAccepting, i)
	}
	return b
}

func (m *Manager) stateOf(i int, v *view, moving []int) string {
	bt, bv := &m.t.b[i], v.b[i]
	switch {
	case bv.conflict:
		return "conflict"
	case slices.Contains(moving, i):
		return "moving"
	case bt.held && bv.a.Own == nil:
		return "adopting"
	case bv.none && m.releasedRecently(i, v.now):
		return "releasing"
	case bv.none && !bt.held:
		return "free"
	case m.pinned(i, v.now):
		return "pinned"
	}
	return "held"
}

// releasedRecently: a Released signal for bucket i (either node's) counts.
func (m *Manager) releasedRecently(i int, now time.Time) bool {
	for _, r := range m.t.released {
		if r.i == i && now.Sub(r.at) < releasedTTL {
			return true
		}
	}
	if ps := m.freshPeer(now); ps != nil {
		ok, _ := ps.releasedFresh(i)
		return ok
	}
	return false
}

// adoptReason is the reason the peer gave bucket i up with (the move's
// reason, for the record), if it still says so.
func (s *PeerState) adoptReason(i int) string {
	for _, r := range s.Released {
		if r.I == i {
			return r.Reason
		}
	}
	return ""
}

// Do runs one command and waits for its answer (or ctx).
func (m *Manager) Do(ctx context.Context, c Command) Result {
	reply := make(chan Result, 1)
	m.inMu.Lock()
	m.in.cmds = append(m.in.cmds, pendingCmd{c: c, reply: reply})
	m.inMu.Unlock()
	m.wake()
	select {
	case r := <-reply:
		return r
	case <-ctx.Done():
		return Result{Reason: "no answer in time: the command may still be running; see easycore-ha buckets", Moved: []string{}, SkippedCalls: []string{}}
	}
}

// CommandTimeout is how long the socket waits for a command's answer.
func CommandTimeout(c Command) time.Duration {
	switch c.Kind {
	case "move":
		return moveTimeout + 10*time.Second
	case "drain":
		return drainTimeout + 10*time.Second
	case "restart":
		if c.Node == "both" {
			return 2*restartTimeout + 10*time.Second
		}
		return restartTimeout + 10*time.Second
	case "handback", "rebalance":
		return handbackTimeout + 10*time.Second
	}
	return 30 * time.Second
}

// ServeSocket serves the bucket socket at path until ctx ends (root only).
func (m *Manager) ServeSocket(ctx context.Context, path string, log *slog.Logger) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	_ = os.Remove(path)
	l, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	if err := os.Chmod(path, 0o660); err != nil {
		l.Close()
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /buckets", func(w http.ResponseWriter, _ *http.Request) {
		writeBucketJSON(w, http.StatusOK, m.Status())
	})
	mux.HandleFunc("GET /events", func(w http.ResponseWriter, r *http.Request) {
		after, _ := strconv.ParseUint(r.URL.Query().Get("after"), 10, 64)
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		writeBucketJSON(w, http.StatusOK, m.Events(after, limit))
	})
	mux.HandleFunc("POST /command", func(w http.ResponseWriter, r *http.Request) {
		var c Command
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&c); err != nil || c.Kind == "" {
			writeBucketJSON(w, http.StatusBadRequest, Result{Reason: "want a command", Moved: []string{}, SkippedCalls: []string{}})
			return
		}
		uid, _ := r.Context().Value(bucketCredKey{}).(uint32)
		c.By = fmt.Sprintf("uid %d on %s", uid, m.selfID())
		ctx, cancel := context.WithTimeout(r.Context(), CommandTimeout(c))
		defer cancel()
		writeBucketJSON(w, http.StatusOK, m.Do(ctx, c))
	})
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			uid, ok := r.Context().Value(bucketCredKey{}).(uint32)
			if !ok || uid != 0 {
				log.Warn("buckets socket: rejected peer", "uid", uid, "path", r.URL.Path)
				writeBucketJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
				return
			}
			mux.ServeHTTP(w, r)
		}),
		ReadHeaderTimeout: 10 * time.Second,
		ConnContext: func(ctx context.Context, conn net.Conn) context.Context {
			if uid, ok := socketUID(conn); ok {
				return context.WithValue(ctx, bucketCredKey{}, uid)
			}
			return ctx
		},
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	err = srv.Serve(l)
	_ = os.Remove(path)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

type bucketCredKey struct{}

func socketUID(conn net.Conn) (uint32, bool) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return 0, false
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, false
	}
	var cred *unix.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil || credErr != nil || cred == nil {
		return 0, false
	}
	return cred.Uid, true
}

func writeBucketJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// ErrNoBucketManager: the bucket socket does not answer (not dual-active,
// or the controller does not run).
var ErrNoBucketManager = errors.New("the bucket manager does not answer (is the mode dual-active and easycore-ha running?)")

// BucketClient talks to the bucket socket.
type BucketClient struct{ Socket string }

// Status reads the bucket manager's view.
func (c BucketClient) Status(ctx context.Context) (BucketsStatus, error) {
	var out BucketsStatus
	err := c.call(ctx, http.MethodGet, "/buckets", nil, &out, 10*time.Second)
	return out, err
}

// Events reads the event feed after seq (limit 0: the most one read
// returns).
func (c BucketClient) Events(ctx context.Context, after uint64, limit int) (EventsPage, error) {
	var out EventsPage
	err := c.call(ctx, http.MethodGet, fmt.Sprintf("/events?after=%d&limit=%d", after, limit), nil, &out, 10*time.Second)
	return out, err
}

// Do sends a command and waits for its answer.
func (c BucketClient) Do(ctx context.Context, cmd Command) (Result, error) {
	var out Result
	err := c.call(ctx, http.MethodPost, "/command", cmd, &out, CommandTimeout(cmd)+5*time.Second)
	return out, err
}

func (c BucketClient) call(ctx context.Context, method, path string, in, out any, timeout time.Duration) error {
	sock := c.Socket
	cl := &http.Client{Timeout: timeout, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", sock)
	}}}
	defer cl.CloseIdleConnections()
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://buckets"+path, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := cl.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNoBucketManager, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("the bucket manager answered %d: %s", resp.StatusCode, bytes.TrimSpace(b))
	}
	return json.Unmarshal(b, out)
}

// shares fills each node's weight, target share and actual share.
func (m *Manager) shares(own, peer *ServingStatus) {
	w := m.b.Weight()
	own.Weight, peer.Weight = w.Of(string(m.selfID())), w.Of(string(m.peerID()))
	if sum := own.Weight + peer.Weight; sum > 0 {
		own.TargetShare = round1(100 * float64(own.Weight) / float64(sum))
		peer.TargetShare = round1(100 - own.TargetShare)
	}
	if sum := own.Sessions + peer.Sessions; sum > 0 {
		a := round1(100 * float64(own.Sessions) / float64(sum))
		b := round1(100 - a)
		own.ActualShare, peer.ActualShare = &a, &b
	}
}

func balanceOf(s map[string]ServingStatus) Balance {
	b := Balance{Target: map[string]float64{}, Actual: map[string]float64{}}
	for id, n := range s {
		b.Target[id] = n.TargetShare
		if n.ActualShare != nil {
			b.Actual[id] = *n.ActualShare
			b.DeviationPct = max(b.DeviationPct, round1(abs(*n.ActualShare-n.TargetShare)))
		}
	}
	return b
}

func round1(f float64) float64 { return float64(int64(f*10+0.5)) / 10 }

func abs(f float64) float64 {
	if f < 0 {
		return -f
	}
	return f
}
