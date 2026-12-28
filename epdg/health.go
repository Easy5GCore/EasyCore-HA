package epdg

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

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

// Health reports the node's services for role. On the active node every
// check below must hold for failWindow before it counts as failing (the
// units restart on failure, so a unit that is down for a moment is not a
// failed one):
//
//   - each unit is active;
//   - each unit's sockets are bound (the GTP-C socket matters: the ePDG keeps
//     running without it);
//   - the XDP and tcx programs are attached;
//   - the status URL answers 200 with an uptime_seconds that grows between
//     two readings.
//
// Failing names are the unit name, "listener <proto> <addr:port>",
// "xdp <interface>", "tcx <interface>" and "status".
//
// A standby (or fault) node is healthy while it holds nothing: no socket on a
// floating address, an empty slice, no XDP program on the interfaces and the
// guard on. Any other role only needs its units installed.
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
	if n.images != nil && (role == ha.RoleStandby || role == ha.RoleFault) {
		if miss, ierr := n.images.Missing(ctx); ierr == nil {
			h.MissingImages = miss
		}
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
	if cfg, err := n.run.Run(ctx, vtysh, "-c", "show running-config"); err == nil && GracefulRestartOn(cfg) {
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

// GracefulRestartOn reports whether a running configuration has
// graceful-restart under router ospf (or ospf6).
func GracefulRestartOn(cfg string) bool {
	in := false
	for _, l := range strings.Split(cfg, "\n") {
		t := strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(l, "router ospf"):
			in = true
		case in && (t == "exit" || t == "!" || (l != "" && l[0] != ' ')):
			in = false
		case in && strings.HasPrefix(t, "graceful-restart"):
			return true
		}
	}
	return false
}

func (n *Net) resetFailures() {
	n.mu.Lock()
	clear(n.since)
	n.uptime = uptimeRead{}
	n.mu.Unlock()
}

// check is one named active check.
type check struct {
	name string
	ok   bool
}

func (n *Net) activeHealth(ctx context.Context, failWindow time.Duration) (ha.Health, error) {
	var checks []check
	var units []string
	for _, u := range n.cfg.Units {
		units = append(units, u.Name)
	}
	out, _ := n.run.Run(ctx, "systemctl", append([]string{"is-active"}, units...)...)
	states := strings.Fields(out)
	if len(states) != len(units) {
		return ha.Health{}, fmt.Errorf("systemctl is-active: %d answers for %d units", len(states), len(units))
	}
	for i, u := range n.cfg.Units {
		checks = append(checks, check{u.Name, states[i] == "active"})
	}
	socks, serr := readSockets(n.paths.ProcNet)
	if serr != nil {
		return ha.Health{}, fmt.Errorf("read the sockets: %w", serr)
	}
	var bpf bpfNet
	var berr error
	if len(n.cfg.XDPInterfaces())+n.tcxCount() > 0 {
		bpf, berr = n.readBpf(ctx)
		if berr != nil {
			return ha.Health{}, berr
		}
	}
	for _, u := range n.cfg.Units {
		for _, l := range u.Listeners() {
			checks = append(checks, check{"listener " + l.String(), bound(socks, l)})
		}
		for _, i := range u.XDP {
			checks = append(checks, check{"xdp " + i, bpf.xdp[i]})
		}
		for _, i := range u.TCX {
			checks = append(checks, check{"tcx " + i, bpf.tcx[i]})
		}
	}
	// Dual-active may have no status URL for the control role (the AAA has
	// none): its health is then its units and their listeners.
	if n.cfg.StatusURL != "" {
		checks = append(checks, check{"status", n.statusOK(ctx)})
	}

	now := n.now()
	var down, failing []string
	n.mu.Lock()
	for _, c := range checks {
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
	n.mu.Unlock()
	h := ha.Health{OK: len(down) == 0, Failing: failing}
	if len(down) > 0 {
		h.Detail = "not working: " + strings.Join(down, ", ")
	}
	return h, nil
}

func (n *Net) tcxCount() int {
	c := 0
	for _, u := range n.cfg.Units {
		c += len(u.TCX)
	}
	return c
}

// statusOK reads the status URL: 200 with an uptime_seconds. The first
// reading only needs the 200 and the field; later ones (at least a second
// apart) need an uptime that grew, or restarted from a smaller value.
func (n *Net) statusOK(ctx context.Context) bool {
	body, code, err := n.get(ctx, n.cfg.StatusURL)
	if err != nil || code != http.StatusOK {
		return false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.uptime.next(body, n.now())
}

// next judges one status body against the previous reading (kept in r):
// an uptime_seconds must be there; a reading at least 2 s after the
// baseline must show it grown, or restarted from a smaller value.
func (r *uptimeRead) next(body []byte, now time.Time) bool {
	var doc any
	if json.Unmarshal(body, &doc) != nil {
		return false
	}
	v, ok := findUptime(doc)
	if !ok {
		return false
	}
	prev := *r
	if prev.ok && now.Sub(prev.at) < 2*time.Second {
		return true // too soon to tell; keep the baseline
	}
	*r = uptimeRead{at: now, v: v, ok: true}
	if !prev.ok || v < prev.v {
		return true // the first reading, or a restart
	}
	return v > prev.v
}

func findUptime(v any) (float64, bool) {
	switch t := v.(type) {
	case map[string]any:
		if f, ok := t["uptime_seconds"].(float64); ok {
			return f, true
		}
		for _, x := range t {
			if f, ok := findUptime(x); ok {
				return f, true
			}
		}
	}
	return 0, false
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
		bad = append(bad, "processes in "+n.cfg.Slice)
	}
	if ifs := n.cfg.XDPInterfaces(); len(ifs) > 0 {
		b, err := n.readBpf(ctx)
		if err != nil {
			return ha.Health{}, err
		}
		for _, i := range ifs {
			if b.xdp[i] {
				bad = append(bad, "XDP program on "+i)
			}
		}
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
