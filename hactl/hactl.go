// Package hactl is the API's side of the high-availability controller: it
// decides whether this node's API runs in normal or standby mode (from the
// node identity and the controller's published status), reads the status, and
// talks to the controller's control socket. A host without
// /etc/easyopen5gs/node.yaml is a single node and never uses any of it.
package hactl

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/ha"
	"github.com/Easy5GCore/EasyCore-HA/hanode"
)

// ControlSocket is the controller's control socket (HTTP over a unix socket):
// <run dir>/control.sock, set from the product (redeploy.go).
var ControlSocket string

// ErrNoController means the control socket does not answer: the controller is
// not running.
var ErrNoController = errors.New("the HA controller is not running (no answer on its control socket)")

// SwitchoverResult is the answer of POST /switchover.
type SwitchoverResult struct {
	Accepted bool   `json:"accepted"`
	Reason   string `json:"reason"`
}

// Control reaches the controller of this node. The zero value uses the
// default paths.
type Control struct {
	NodePath   string // default hanode.Path
	StatusPath string // default ha.StatusFile
	Socket     string // default ControlSocket
	// Now is the clock (tests); default time.Now.
	Now func() time.Time
}

func (c Control) nodePath() string   { return or(c.NodePath, hanode.Path) }
func (c Control) statusPath() string { return or(c.StatusPath, ha.StatusFile) }
func (c Control) socket() string     { return or(c.Socket, ControlSocket) }
func (c Control) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func or(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// Mode is how this node's API runs.
type Mode struct {
	// Paired is true when node.yaml exists.
	Paired bool
	// Active is true on a single node, and on a paired node whose status
	// file is fresh and says role "active" and not isolated (an isolated
	// active node is not attached to its routers: its API refuses writes
	// until it is attached again or released).
	Active bool
	Node   hanode.Node
}

// Standby is true on a paired node that is not active.
func (m Mode) Standby() bool { return m.Paired && !m.Active }

// Mode selects the API mode. A node.yaml that exists but is invalid is an
// error (the API refuses to guess).
func (c Control) Mode() (Mode, error) {
	n, err := hanode.Load(c.nodePath())
	if errors.Is(err, hanode.ErrNotPaired) {
		return Mode{Active: true}, nil
	}
	if err != nil {
		return Mode{}, err
	}
	st, fresh, _ := c.ReadStatus()
	return Mode{Paired: true, Active: fresh && st.Role == ha.RoleActive && !st.Isolated, Node: n}, nil
}

// ReadStatus reads the status file. fresh is false when the file is missing,
// unreadable or older than ha.StatusStale; the returned Status is then the
// last content (zero when unreadable).
func (c Control) ReadStatus() (st ha.Status, fresh bool, err error) {
	b, err := os.ReadFile(c.statusPath())
	if err != nil {
		return ha.Status{}, false, err
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return ha.Status{}, false, fmt.Errorf("%s: %w", c.statusPath(), err)
	}
	return st, c.now().Sub(st.Updated) <= ha.StatusStale, nil
}

// Role is the answer of GET /ha/role.
type Role struct {
	Paired bool
	Node   string
	Role   string // a ha.Role, or "unknown" when the status is missing or stale
	Term   uint64
	// PeerManagement is the other node's management address.
	PeerManagement string
	// PeerWireGuardKey is the WireGuard public key this node accepts from
	// its peer (node.yaml): a node that left the pair compares it with its
	// own to learn whether the other node replaced it.
	PeerWireGuardKey string
	// PeerLost: the controller hears the peer on neither path (fresh status
	// only). PeerSilentSeconds is how long since it last heard it on either
	// path; nil when it never did since it started, or the status is stale.
	PeerLost          bool
	PeerSilentSeconds *int64
}

// Role reports this node's role for the public role endpoint and the web
// UI's standby gate. The peer's management address comes from node.yaml.
func (c Control) Role() Role {
	n, err := hanode.Load(c.nodePath())
	if errors.Is(err, hanode.ErrNotPaired) {
		return Role{}
	}
	r := Role{Paired: true, Node: string(n.ID), Role: "unknown"}
	if err == nil {
		r.PeerManagement = n.Peer.Management.String()
		r.PeerWireGuardKey = n.Peer.WireGuardKey
	}
	if st, fresh, _ := c.ReadStatus(); fresh {
		r.Role, r.Term = string(st.Role), st.Term
		if st.Node != "" {
			r.Node = st.Node
		}
		r.PeerLost = st.Peer.Lost
		last := st.Peer.SeenLink
		if st.Peer.SeenMgmt.After(last) {
			last = st.Peer.SeenMgmt
		}
		if !last.IsZero() {
			sec := int64(max(c.now().Sub(last), 0) / time.Second)
			r.PeerSilentSeconds = &sec
		}
	}
	return r
}

// Paired reports whether this host is part of a pair.
func (c Control) Paired() bool {
	_, err := hanode.Load(c.nodePath())
	return !errors.Is(err, hanode.ErrNotPaired)
}

// Status is this node's status: from the controller's control socket, else
// from the published file. stale is true when it came from an old file.
func (c Control) Status(ctx context.Context) (st ha.Status, stale bool, err error) {
	if err := c.call(ctx, http.MethodGet, "/status", nil, &st); err == nil {
		return st, false, nil
	}
	st, fresh, ferr := c.ReadStatus()
	if ferr != nil {
		return ha.Status{}, true, ErrNoController
	}
	return st, !fresh, nil
}

// Switchover asks the controller for a planned switchover.
func (c Control) Switchover(ctx context.Context) (SwitchoverResult, error) {
	var out SwitchoverResult
	err := c.call(ctx, http.MethodPost, "/switchover", nil, &out)
	return out, err
}

// Force asks the controller for a forced promotion or release ("promote",
// "release"): root only (the control socket refuses other users), audited.
// overrideRouting (promote) also overrides X and needs the typed
// confirmation ha.OverrideConfirm.
func (c Control) Force(ctx context.Context, kind string, overrideRouting bool, confirm string) (SwitchoverResult, error) {
	if kind != "promote" && kind != "release" {
		return SwitchoverResult{}, fmt.Errorf("force: unknown action %q", kind)
	}
	var out SwitchoverResult
	err := c.call(ctx, http.MethodPost, "/"+kind, ha.ForceRequest{Force: true, OverrideRouting: overrideRouting, Confirm: confirm}, &out)
	return out, err
}

// Maintenance turns maintenance mode on or off.
func (c Control) Maintenance(ctx context.Context, on bool) (ha.Status, error) {
	var out ha.Status
	err := c.call(ctx, http.MethodPost, "/maintenance", map[string]bool{"on": on}, &out)
	return out, err
}

func (c Control) call(ctx context.Context, method, path string, in, out any) error {
	sock := c.socket()
	cl := &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sock)
		}},
	}
	defer cl.CloseIdleConnections()
	var body io.Reader
	if in != nil {
		b, _ := json.Marshal(in)
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://ha"+path, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := cl.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrNoController, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("the HA controller answered %d: %s", resp.StatusCode, bytes.TrimSpace(b))
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(b, out)
}

// Debounce turns the raw "is this node active" readings into mode changes
// without flapping: a standby API becomes active after UpAfter of readings
// that say active, an active API becomes standby after DownAfter of readings
// that say not active (a restarting controller leaves a stale file for a few
// seconds and must not restart the API).
type Debounce struct {
	UpAfter, DownAfter time.Duration
	// Active is the mode the API runs in.
	Active bool
	since  time.Time
	seen   bool
}

// Observe feeds one reading and reports whether the mode must change.
func (d *Debounce) Observe(active bool, now time.Time) bool {
	if active == d.Active {
		d.seen = false
		return false
	}
	if !d.seen {
		d.seen, d.since = true, now
	}
	need := d.UpAfter
	if d.Active {
		need = d.DownAfter
	}
	return now.Sub(d.since) >= need
}

// Watch polls the status every second until this API's mode (active =
// normal mode) must change, then returns true; false when ctx ends first.
func (c Control) Watch(ctx context.Context, active bool) bool {
	d := &Debounce{UpAfter: 2 * time.Second, DownAfter: 10 * time.Second, Active: active}
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-t.C:
			m, err := c.Mode()
			if err != nil {
				continue
			}
			if d.Observe(m.Active, c.now()) {
				return true
			}
		}
	}
}
