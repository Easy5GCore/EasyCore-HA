package agw

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/epdg"
	"github.com/Easy5GCore/EasyCore-HA/ha"
)

func httpGet(ctx context.Context, url string) ([]byte, int, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, 0, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return b, resp.StatusCode, err
}

// DaemonHealth is the daemon's GET /api/v1/health.
type DaemonHealth struct {
	OK      bool            `json:"ok"`
	Role    string          `json:"role"`
	Version string          `json:"version"`
	Checks  map[string]bool `json:"checks"`
}

// daemonHealth reads the health URL: 200 or 503, both with the JSON body.
func (n *Net) daemonHealth(ctx context.Context) (DaemonHealth, error) {
	body, code, err := n.get(ctx, n.cfg.HealthURL)
	if err != nil {
		return DaemonHealth{}, err
	}
	if code != http.StatusOK && code != http.StatusServiceUnavailable {
		return DaemonHealth{}, fmt.Errorf("HTTP %d", code)
	}
	var d DaemonHealth
	if err := json.Unmarshal(body, &d); err != nil {
		return DaemonHealth{}, fmt.Errorf("unreadable answer: %w", err)
	}
	return d, nil
}

// Health reports the node's services for role. On the active node every
// check below must hold for failWindow before it counts as failing (the
// unit restarts on failure, so a daemon that is down for a moment is not a
// failed one):
//
//   - each unit is active;
//   - each unit's sockets are bound (the RADIUS sockets on the floating
//     address);
//   - the daemon's health answers ("daemon");
//   - the daemon says it is the active node ("daemon role");
//   - each of the daemon's checks that counts (cfg.Checks, else every check
//     it reports) holds: "daemon sta", "daemon s2a_echo", "daemon gtp0",
//     "daemon radius_listener", "daemon radsec_listener".
//
// A standby (or fault) node is healthy while it holds nothing: no socket on a
// floating address, no process in the slice and the guard on. Any other
// role only needs its units installed.
func (n *Net) Health(ctx context.Context, role ha.Role, failWindow time.Duration) (ha.Health, error) {
	var h ha.Health
	var err error
	switch role {
	case ha.RoleActive:
		h, err = n.activeHealth(ctx, failWindow)
	case ha.RoleStandby, ha.RoleFault:
		n.resetFailures()
		h, err = n.standbyHealth(ctx)
	default:
		n.resetFailures()
		h = n.installed(ctx)
	}
	if err != nil {
		return h, err
	}
	h.Guard = n.guardState(ctx)
	h.Invariants = n.invariants(ctx, role, h.Guard)
	if role == ha.RoleStandby || role == ha.RoleFault {
		if h.Guard != "on" && h.Guard != "unknown" {
			h.OK = false
			h.Detail = join(h.Detail, "the egress guard is "+h.Guard)
		}
	}
	return h, nil
}

func join(a, b string) string {
	if a == "" {
		return b
	}
	return a + "; " + b
}

// invariants are the HA invariants that do not hold.
func (n *Net) invariants(ctx context.Context, role ha.Role, guard string) []string {
	var out []string
	if cfg, err := n.run.Run(ctx, vtysh, "-c", "show running-config"); err == nil && epdg.GracefulRestartOn(cfg) {
		out = append(out, "graceful-restart is configured under router ospf (grace-LSAs would keep a dead node routed)")
	}
	holds := role == ha.RoleActive || role == ha.RolePromoting || role == ha.RoleDemoting
	switch {
	case holds && guard != "off" && guard != "unknown":
		out = append(out, "the egress guard is "+guard+" on a node that holds the service")
	case !holds && guard != "on" && guard != "unknown":
		out = append(out, "the egress guard is "+guard+" on a node that does not hold the service")
	}
	return out
}

func (n *Net) resetFailures() {
	n.mu.Lock()
	clear(n.since)
	n.mu.Unlock()
}

// check is one named active check.
type check struct {
	name string
	ok   bool
}

func (n *Net) activeHealth(ctx context.Context, failWindow time.Duration) (ha.Health, error) {
	var checks []check
	units := n.cfg.UnitNames()
	out, _ := n.run.Run(ctx, "systemctl", append([]string{"is-active"}, units...)...)
	states := strings.Fields(out)
	if len(states) != len(units) {
		return ha.Health{}, fmt.Errorf("systemctl is-active: %d answers for %d units", len(states), len(units))
	}
	for i, u := range units {
		checks = append(checks, check{u, states[i] == "active"})
	}
	socks, serr := readSockets(n.paths.ProcNet)
	if serr != nil {
		return ha.Health{}, fmt.Errorf("read the sockets: %w", serr)
	}
	for _, u := range n.cfg.Units {
		for _, l := range u.Listeners() {
			checks = append(checks, check{"listener " + l.String(), bound(socks, l)})
		}
	}
	d, derr := n.daemonHealth(ctx)
	checks = append(checks, check{"daemon", derr == nil})
	if derr == nil {
		checks = append(checks, check{"daemon role", d.Role == "active"})
		for _, k := range sortedKeys(d.Checks) {
			if len(n.cfg.Checks) > 0 && !slices.Contains(n.cfg.Checks, k) {
				continue
			}
			checks = append(checks, check{"daemon " + k, d.Checks[k]})
		}
	}

	now := n.now()
	var down, failing []string
	n.mu.Lock()
	seen := map[string]bool{}
	for _, c := range checks {
		seen[c.name] = true
		if c.ok {
			delete(n.since, c.name)
			continue
		}
		down = append(down, c.name)
		first, ok := n.since[c.name]
		if !ok {
			first = now
			n.since[c.name] = first
		}
		if now.Sub(first) > failWindow {
			failing = append(failing, c.name)
		}
	}
	// A check the daemon no longer reports (it was down, or its mode
	// changed) starts over.
	for k := range n.since {
		if !seen[k] {
			delete(n.since, k)
		}
	}
	n.mu.Unlock()
	h := ha.Health{OK: len(down) == 0, Failing: failing}
	if len(down) > 0 {
		h.Detail = "not working: " + strings.Join(down, ", ")
	}
	return h, nil
}

// standbyHealth: the node holds nothing.
func (n *Net) standbyHealth(ctx context.Context) (ha.Health, error) {
	var bad []string
	socks, err := readSockets(n.paths.ProcNet)
	if err != nil {
		return ha.Health{}, fmt.Errorf("read the sockets: %w", err)
	}
	for _, s := range boundTo(socks, n.floating) {
		bad = append(bad, "bound to "+s.proto+" "+s.addr.String())
	}
	if pop, err := slicePopulated(n.paths.CgroupRoot, n.cfg.Slice); err != nil {
		return ha.Health{}, err
	} else if pop {
		bad = append(bad, "the daemon runs ("+n.cfg.Slice+")")
	}
	h := n.installed(ctx)
	if len(bad) > 0 {
		h.OK = false
		h.Detail = join(h.Detail, "a standby holds something: "+strings.Join(bad, ", "))
	}
	return h, nil
}

// installed: every unit can be loaded, so the promotion can start it.
func (n *Net) installed(ctx context.Context) ha.Health {
	units := n.cfg.UnitNames()
	out, err := n.run.Run(ctx, "systemctl", append([]string{"show", "-p", "Id,LoadState"}, units...)...)
	if err != nil {
		return ha.Health{OK: false, Detail: "systemctl show: " + err.Error()}
	}
	var bad []string
	id := ""
	for _, l := range strings.Split(out, "\n") {
		switch k, v, _ := strings.Cut(strings.TrimSpace(l), "="); k {
		case "Id":
			id = v
		case "LoadState":
			if v != "loaded" {
				bad = append(bad, id)
			}
		}
	}
	if len(bad) > 0 {
		return ha.Health{OK: false, Detail: "not installed: " + strings.Join(bad, ", ")}
	}
	return ha.Health{OK: true}
}
