package epdg

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/ha"
)

// step runs one host change through the gate (ha.Permit): refused, and
// nothing done, once the tick's context ended.
func (m *Manager) step(ctx context.Context, what string, f func() error) error {
	if err := ha.Permit(ctx); err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	if err := f(); err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	return nil
}

func (m *Manager) unitActive(ctx context.Context, unit string) bool {
	out, _ := m.run.Run(ctx, "systemctl", "is-active", unit)
	return strings.TrimSpace(out) == "active"
}

// ---------------------------------------------------------------- serving

// servingHealth is the first reason serving is not ready ("" when it is):
// the unit active, every listener bound (each bucket on 500 and 4500, with
// IP_FREEBIND they are bound whether the address is here or not), the
// programs attached, and the status URL's uptime growing.
func (m *Manager) servingHealth(ctx context.Context) string {
	s := m.b.Serving
	if !m.unitActive(ctx, s.Unit) {
		return s.Unit + " is not active"
	}
	socks, err := readSockets(m.paths.ProcNet)
	if err != nil {
		return "reading the sockets: " + err.Error()
	}
	for _, l := range s.Listen {
		if ln, err := ParseListener(l); err == nil && !bound(socks, ln) {
			return "listener " + ln.String()
		}
	}
	if len(s.XDP)+len(s.TCX) > 0 {
		out, err := m.run.Run(ctx, "bpftool", "net", "-j")
		if err != nil {
			return "bpftool net: " + err.Error()
		}
		b, err := parseBpftoolNet(out)
		if err != nil {
			return err.Error()
		}
		for _, i := range s.XDP {
			if !b.xdp[i] {
				return "xdp " + i
			}
		}
		for _, i := range s.TCX {
			if !b.tcx[i] {
				return "tcx " + i
			}
		}
	}
	body, code, err := m.get(ctx, s.StatusURL)
	if err != nil || code != http.StatusOK || !m.t.serving.uptime.next(body, m.now()) {
		return healthStatus
	}
	return ""
}

// canServe: the node may start serving (images there or unknown, no fault).
func (m *Manager) canServe(ctx context.Context) (bool, string) {
	if m.t.fault != "" {
		return false, m.t.fault
	}
	if m.images != nil {
		if miss, err := m.images.Missing(ctx); err == nil && len(miss) > 0 {
			return false, "image missing: " + strings.Join(miss, ", ")
		}
	}
	return true, ""
}

// servingStep runs the serving lifecycle: down -> starting -> ready, and
// back to down (every bucket given up first) when serving fails.
func (m *Manager) servingStep(ctx context.Context, v *view) {
	s := &m.t.serving
	now := v.now
	switch s.phase {
	case phaseDown:
		if now.Before(s.backoffUntil) {
			return
		}
		if ok, why := m.canServe(ctx); !ok {
			s.why = why
			return
		}
		m.startServing(ctx, now)
	case phaseStarting, phaseRestarting:
		if v.health == "" {
			s.phase, s.since, s.readySince, s.failingSince, s.why = phaseReady, now, now, time.Time{}, ""
			m.log.Info("buckets: serving is ready", "unit", m.b.Serving.Unit)
			m.installRoutes(ctx)
			return
		}
		s.why = "not ready: " + v.health
		if now.Sub(s.since) > m.cfg.Wait+30*time.Second {
			m.servingDown(ctx, now, fmt.Sprintf("%s not ready after %s: %s", m.b.Serving.Unit, m.cfg.Wait+30*time.Second, v.health))
		}
	case phaseReady:
		if v.health == "" {
			s.failingSince, s.why = time.Time{}, ""
			return
		}
		if s.failingSince.IsZero() {
			s.failingSince = now
			m.log.Warn("buckets: serving is unhealthy", "why", v.health)
		}
		s.why = "unhealthy: " + v.health
		limit := servingFail
		if v.health == healthStatus && !m.peerTaking(now) {
			// The unit runs, its sockets are bound and its programs attached, only the status does not answer, and
			// no peer takes the buckets: giving them up ends every session here and helps no one. A daemon waiting
			// on a slow AAA answers late (the lab, 2026-12-29: the node flapped every minute after a failover).
			limit = servingFailAlone
		}
		if now.Sub(s.failingSince) >= limit {
			m.servingDown(ctx, now, fmt.Sprintf("serving unhealthy for %s: %s", limit, v.health))
		}
	}
}

// startServing creates the marker and starts the unit.
func (m *Manager) startServing(ctx context.Context, now time.Time) {
	s := &m.t.serving
	err := m.step(ctx, "create the serving marker", func() error {
		if err := os.MkdirAll(filepath.Dir(m.paths.Serving), 0o755); err != nil {
			return err
		}
		return os.WriteFile(m.paths.Serving, []byte(now.UTC().Format(time.RFC3339)+"\n"), 0o644)
	})
	if err == nil {
		err = m.step(ctx, "start "+m.b.Serving.Unit, func() error {
			_, err := m.run.Run(ctx, "systemctl", "start", m.b.Serving.Unit)
			return err
		})
	}
	if err != nil {
		s.why, s.backoffUntil = err.Error(), now.Add(servingBackoff)
		m.log.Warn("buckets: starting serving", "err", err)
		return
	}
	*s = servingState{phase: phaseStarting, since: now, why: "starting"}
	m.log.Info("buckets: serving starts", "unit", m.b.Serving.Unit)
}

// servingDown gives every bucket up (guard first, then the addresses, the
// stubs, a Released signal for the peer), then stops serving: the marker
// goes, the unit stops (its SIGTERM releases what tunnels are left).
func (m *Manager) servingDown(ctx context.Context, now time.Time, why string) {
	m.log.Warn("buckets: serving down: giving every bucket up", "why", why, "held", m.addrStrings(m.heldIdx()))
	if held := m.heldIdx(); len(held) > 0 {
		m.release(ctx, held, releaseOpts{reason: "serving-down", signal: true})
		m.sendState(now)
	}
	m.stopServing(ctx)
	m.t.serving = servingState{phase: phaseDown, since: now, why: why, backoffUntil: now.Add(servingBackoff)}
}

func (m *Manager) stopServing(ctx context.Context) {
	if err := m.step(ctx, "remove the serving marker", func() error { return removeIfExists(m.paths.Serving) }); err != nil {
		m.log.Warn("buckets: stopping serving", "err", err)
	}
	if err := m.step(ctx, "stop "+m.b.Serving.Unit, func() error {
		_, err := m.run.Run(ctx, "systemctl", "stop", m.b.Serving.Unit)
		return err
	}); err != nil {
		m.log.Warn("buckets: stopping serving", "err", err)
	}
}

// ---------------------------------------------------------------- adopt and release

// adopt takes the buckets idx: one new term for all of them (persisted
// first), their cost, their addresses, then the guard lets them out and the
// ePDG accepts on them.
func (m *Manager) adopt(ctx context.Context, v *view, idx []int, why map[int]string) {
	now := v.now
	term := max(m.t.term, v.lsdbMax)
	if ps := m.t.peer.state; ps != nil {
		term = max(term, ps.Term)
	}
	term++
	m.t.term = term
	for _, i := range idx {
		bt := &m.t.b[i]
		bt.held, bt.term, bt.heldSince, bt.adoptWhy = true, term, now, why[i]
		bt.conflictSince = time.Time{}
	}
	m.applyPlacement(idx)
	if err := m.saveState(); err != nil {
		// Without the term on disk, a restart could reuse it: adopt nothing.
		m.log.Error("buckets: writing the state: not adopting", "err", err)
		for _, i := range idx {
			m.t.b[i].held = false
		}
		return
	}
	costs := map[int]int{}
	for _, i := range idx {
		costs[i] = ha.FloatingCost(term)
	}
	err := m.setCosts(ctx, costs)
	if err == nil {
		err = m.addAddresses(ctx, idx)
	}
	if err == nil {
		err = m.writeGuard(ctx, false)
	}
	if err != nil {
		m.log.Error("buckets: adopting failed: giving the buckets back", "addresses", m.addrStrings(idx), "err", err)
		m.release(ctx, idx, releaseOpts{reason: "adopt failed"})
		return
	}
	for _, i := range idx {
		m.log.Info("buckets: adopted", "address", m.addrs[i], "term", term, "cost", ha.FloatingCost(term), "why", why[i])
		m.adoptEvents(i, term, why[i], now)
	}
	m.accept(ctx, idx, true)
}

// peerMoveReasons are the Released reasons of a move the peer ran (its own
// bucket_move event records it); any other adoption of a bucket the peer
// held is a failover.
var peerMoveReasons = []string{reasonHandback, reasonOperator, reasonForce, reasonDrain, reasonRestart, reasonRebalance, reasonControl, reasonRetire}

// adoptEvents records an adoption: bucket_adopt with the reason the feed
// knows it by (failover with the node it came from, the move reason of a
// move the peer ran, or start: nobody held it), and, for a failover, a
// bucket_move from the peer (EasyManager closes the sessions and calls the
// dead node left at that time: a dead node records nothing).
func (m *Manager) adoptEvents(i int, term uint64, why string, now time.Time) {
	bt := &m.t.b[i]
	e := Event{Type: EventAdopt, Address: m.addrs[i].String(), Reason: "start", Detail: why, Term: term, Cost: ha.FloatingCost(term)}
	failover := bt.lastHolder == string(m.peerID())
	for _, r := range peerMoveReasons {
		if why == "released by the peer ("+r+")" {
			e.Reason, _ = moveEventReason(r)
			e.From, failover = string(m.peerID()), false
		}
	}
	if why == whyControl {
		// From an active-standby peer's control role: its takeover, not a
		// failover of a bucket.
		e.Reason, failover = reasonControl, false
	}
	if failover {
		e.Reason, e.From = "failover", string(m.peerID())
	}
	m.emit(e)
	if !failover {
		return
	}
	mv := Event{Type: EventMove, Address: m.addrs[i].String(), From: string(m.peerID()), To: string(m.selfID()), Reason: "failover",
		Released: intPtr(0), SkippedCalls: intPtr(0)}
	if !bt.noHolderSince.IsZero() {
		d := now.Sub(bt.noHolderSince).Milliseconds()
		mv.DurationMs = &d
	}
	m.emit(mv)
}

// applyPlacement keeps the operator's placement: a bucket moved here by an
// operator to a node it does not prefer stays (no automatic hand-back); a
// forced move also lifts the flap guard's pin.
func (m *Manager) applyPlacement(idx []int) {
	for _, i := range idx {
		bt := &m.t.b[i]
		w := bt.adoptWhy
		bt.placed = m.pref[i] != m.selfID() && (strings.Contains(w, reasonOperator) || strings.Contains(w, reasonForce))
		if strings.Contains(w, reasonForce) {
			bt.pinnedUntil, bt.moves = time.Time{}, nil
		}
	}
}

type releaseOpts struct {
	reason string
	// signal: tell the peer it may adopt at once (Released).
	signal bool
}

// release gives the buckets idx up: the guard drops them first, then the
// addresses come off and the cost goes to the standby's. Every step runs;
// an address that cannot be removed is retried by the reconcile.
func (m *Manager) release(ctx context.Context, idx []int, o releaseOpts) {
	now := m.now()
	for _, i := range idx {
		bt := &m.t.b[i]
		bt.held, bt.placed = false, false
	}
	if err := m.writeGuard(ctx, false); err != nil {
		m.log.Error("buckets: the guard for a release", "err", err)
	}
	if err := m.removeAddresses(ctx, idx); err != nil {
		m.log.Error("buckets: removing addresses", "err", err)
	}
	costs := map[int]int{}
	for _, i := range idx {
		costs[i] = ha.CostStandby
	}
	if err := m.setCosts(ctx, costs); err != nil {
		m.log.Warn("buckets: the standby cost", "err", err)
	}
	if o.signal {
		for _, i := range idx {
			m.noteReleased(i, now, o.reason)
		}
	}
	if err := m.saveState(); err != nil {
		m.log.Warn("buckets: writing the state", "err", err)
	}
	for _, i := range idx {
		m.log.Info("buckets: released", "address", m.addrs[i], "why", o.reason, "signalled", o.signal)
		m.emit(Event{At: now, Type: EventRelease, Address: m.addrs[i].String(), Reason: o.reason})
	}
	// Accept again: it only matters while the address is local, and the
	// ePDG forgets it on a restart anyway.
	m.accept(ctx, idx, true)
}

func (m *Manager) accept(ctx context.Context, idx []int, on bool) {
	for _, i := range idx {
		if err := m.daemon.Accept(ctx, m.addrs[i], on); err != nil && m.t.serving.phase == phaseReady {
			m.log.Warn("buckets: the ePDG's accept switch", "address", m.addrs[i], "accept", on, "err", err)
		}
	}
}

// dropinPath is bucket i's networkd drop-in.
func (m *Manager) dropinPath(i int) string {
	return filepath.Join(m.paths.DropinDir, m.b.NetworkFile(i)+".d", "ha.conf")
}

func bucketDropin(addr string) string {
	return "# Managed by the ePDG bucket manager: the bucket this node holds. Lives under /run: gone after a reboot.\n[Network]\nAddress=" + addr + "/32\n"
}

// addAddresses writes each bucket's drop-in, adds the address by netlink
// at once (a move has a 3 s window; networkd is not waited for) and has
// networkd read the drop-ins, so a later reconfigure keeps the address.
func (m *Manager) addAddresses(ctx context.Context, idx []int) error {
	all, _ := m.allAddrs()
	for _, i := range idx {
		a := m.addrs[i].String()
		if err := m.step(ctx, "write the drop-in of "+a, func() error {
			p := m.dropinPath(i)
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				return err
			}
			return os.WriteFile(p, []byte(bucketDropin(a)), 0o644)
		}); err != nil {
			return err
		}
		if hasPrefix(all[m.b.LinkName(i)], m.addrs[i]) {
			continue
		}
		if err := m.step(ctx, "add "+a+" to "+m.b.LinkName(i), func() error {
			_, err := m.run.Run(ctx, "ip", "-4", "addr", "add", a+"/32", "dev", m.b.LinkName(i))
			return err
		}); err != nil {
			return err
		}
	}
	return m.step(ctx, "networkd reload", func() error { _, err := m.run.Run(ctx, "networkctl", "reload"); return err })
}

// removeAddresses removes the drop-ins and deletes the addresses by netlink
// (from any interface: a bucket address belongs on its link only); networkd
// is told when a drop-in went.
func (m *Manager) removeAddresses(ctx context.Context, idx []int) error {
	var errs []error
	dropins := false
	all, aerr := m.allAddrs()
	if aerr != nil {
		errs = append(errs, aerr)
	}
	for _, i := range idx {
		a := m.addrs[i]
		if err := m.step(ctx, "remove the drop-in of "+a.String(), func() error {
			p := m.dropinPath(i)
			if _, err := os.Stat(p); err == nil {
				dropins = true
			}
			if err := removeIfExists(p); err != nil {
				return err
			}
			_ = os.Remove(filepath.Dir(p))
			return nil
		}); err != nil {
			errs = append(errs, err)
		}
		for _, iface := range sortedKeys(all) {
			if !hasPrefix(all[iface], a) {
				continue
			}
			if err := m.step(ctx, "delete "+a.String()+" from "+iface, func() error {
				_, err := m.run.Run(ctx, "ip", "-4", "addr", "del", a.String()+"/32", "dev", iface)
				return err
			}); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if dropins {
		if err := m.step(ctx, "networkd reload", func() error { _, err := m.run.Run(ctx, "networkctl", "reload"); return err }); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// BucketGuardScript is the nftables script of the bucket guard: the table
// replaced atomically, with the set of the buckets this node does not hold
// and a postrouting drop of their source on every interface but lo.
func BucketGuardScript(table string, notHeld []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "add table inet %s\ndelete table inet %s\n", table, table)
	fmt.Fprintf(&b, "table inet %s {\n", table)
	b.WriteString("\tset notheld {\n\t\ttype ipv4_addr\n")
	if len(notHeld) > 0 {
		fmt.Fprintf(&b, "\t\telements = { %s }\n", strings.Join(notHeld, ", "))
	}
	b.WriteString("\t}\n")
	b.WriteString("\tchain egress {\n\t\ttype filter hook postrouting priority 300; policy accept;\n")
	b.WriteString("\t\toifname != \"lo\" ip saddr @notheld counter drop comment \"ePDG buckets guard: no packet from a bucket this node does not hold\"\n")
	b.WriteString("\t}\n}\n")
	return b.String()
}

// writeGuard writes the guard for what this node holds now (force: even
// when it is the script written last).
func (m *Manager) writeGuard(ctx context.Context, force bool) error {
	var not []string
	for i, a := range m.addrs {
		if !m.t.b[i].held {
			not = append(not, a.String())
		}
	}
	script := BucketGuardScript(m.b.GuardTable, not)
	if !force && script == m.t.guard {
		return nil
	}
	err := m.step(ctx, "the bucket guard", func() error {
		if err := os.MkdirAll(filepath.Dir(m.paths.GuardFile), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(m.paths.GuardFile, []byte(script), 0o600); err != nil {
			return err
		}
		_, err := m.run.Run(ctx, "nft", "-f", m.paths.GuardFile)
		return err
	})
	if err != nil {
		m.t.guard = ""
		return err
	}
	m.t.guard = script
	return nil
}

// guardOK reads the guard back: the table with its drop and every
// not-held bucket in its set.
func (m *Manager) guardOK(ctx context.Context) bool {
	out, err := m.run.Run(ctx, "nft", "list", "table", "inet", m.b.GuardTable)
	if err != nil || !strings.Contains(out, "drop") {
		return false
	}
	for i, a := range m.addrs {
		if !m.t.b[i].held && !containsWord(out, a.String()) {
			return false
		}
	}
	return true
}

// setCosts applies bucket costs: vtysh first (FRR announces them now), then
// the same lines in frr.conf, under the one frr.conf writer lock. FRR is
// never reloaded.
func (m *Manager) setCosts(ctx context.Context, costs map[int]int) error {
	if len(costs) == 0 {
		return nil
	}
	frrMu.Lock()
	defer frrMu.Unlock()
	idx := make([]int, 0, len(costs))
	for i := range costs {
		idx = append(idx, i)
	}
	slices.Sort(idx)
	args := []string{"-c", "configure terminal"}
	byIface := map[string]int{}
	for _, i := range idx {
		args = append(args, "-c", "interface "+m.b.LinkName(i), "-c", fmt.Sprintf("ip ospf cost %d", costs[i]))
		byIface[m.b.LinkName(i)] = costs[i]
	}
	if err := m.step(ctx, "set the bucket costs", func() error {
		_, err := m.run.Run(ctx, vtysh, args...)
		return err
	}); err != nil {
		for _, i := range idx {
			m.t.cost[i] = 0
		}
		return err
	}
	for _, i := range idx {
		m.t.cost[i] = costs[i]
	}
	return m.step(ctx, "persist the bucket costs in "+m.paths.FRRConf, func() error {
		_, err := persistOSPFCosts(m.paths.FRRConf, byIface)
		return err
	})
}

// installRoutes installs the routes that are missing (no source: the
// ePDG's sockets are bound to the bucket addresses).
func (m *Manager) installRoutes(ctx context.Context) {
	for _, r := range m.b.Routes {
		out, err := m.run.Run(ctx, "ip", "-4", "route", "show", r.To)
		if err == nil && routePresent(out, r) {
			continue
		}
		if err := m.step(ctx, "route "+r.To, func() error {
			_, err := m.run.Run(ctx, "ip", routeArgs("replace", r, false)...)
			return err
		}); err != nil {
			m.log.Warn("buckets: a route", "to", r.To, "err", err)
		}
	}
}

// routePresent: a line of `ip route show` is r (its via and dev, from no
// routing protocol).
func routePresent(out string, r Route) bool {
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) == 0 || slices.Contains(f, "proto") {
			continue
		}
		i, j := slices.Index(f, "via"), slices.Index(f, "dev")
		if i >= 0 && j >= 0 && i+1 < len(f) && j+1 < len(f) && f[i+1] == r.Via && f[j+1] == r.Dev {
			return true
		}
	}
	return false
}

// reconcile restores what drifted: the guard (read back every 10 s), the
// bucket costs, the routes, a bucket address on an interface it does not
// belong to, and a bucket address this node does not hold.
func (m *Manager) reconcile(ctx context.Context, v *view) {
	now := v.now
	if m.t.guard == "" || now.Sub(m.t.guardCheck) >= 10*time.Second {
		m.t.guardCheck = now
		if m.t.guard == "" || !m.guardOK(ctx) {
			if err := m.writeGuard(ctx, true); err != nil {
				m.t.fault = "the bucket guard cannot be written: " + err.Error()
				m.log.Error("buckets: the guard", "err", err)
				if held := m.heldIdx(); len(held) > 0 {
					m.release(ctx, held, releaseOpts{reason: "fault", signal: true})
				}
			} else {
				m.t.fault = ""
			}
		}
	}
	costs := map[int]int{}
	for i := range m.addrs {
		bt := &m.t.b[i]
		want := ha.CostStandby
		if bt.held {
			want = ha.FloatingCost(bt.term)
		}
		own := v.b[i].a.Own
		drift := bt.held && v.known && own != nil && own.Cost != want
		if m.t.cost[i] != want || drift {
			costs[i] = want
		}
	}
	if err := m.setCosts(ctx, costs); err != nil {
		m.log.Warn("buckets: restoring the bucket costs", "err", err)
	}
	if m.t.serving.phase == phaseReady {
		m.installRoutes(ctx)
	}
	// The addresses again: this tick's adoptions and releases changed them.
	all, err := m.allAddrs()
	if err != nil {
		return
	}
	var stray, missing, lost []int
	for i, a := range m.addrs {
		local := hasPrefix(all[m.b.LinkName(i)], a)
		elsewhere := false
		for iface, ps := range all {
			if iface != m.b.LinkName(i) && hasPrefix(ps, a) {
				elsewhere = true
			}
		}
		held := m.t.b[i].held
		switch {
		case elsewhere || (local && !held):
			stray = append(stray, i)
		case held && !local && v.b[i].a.PeerHolds:
			lost = append(lost, i) // gone, and the peer has it now
		case held && !local:
			missing = append(missing, i)
		}
	}
	if len(lost) > 0 {
		m.log.Warn("buckets: a held bucket lost its address and the peer announces it: giving it up", "addresses", m.addrStrings(lost))
		m.release(ctx, lost, releaseOpts{reason: "address lost"})
	}
	if len(stray) > 0 {
		m.log.Warn("buckets: bucket addresses this node does not hold (or on the wrong link): removing them", "addresses", m.addrStrings(stray))
		if err := m.removeAddresses(ctx, stray); err != nil {
			m.log.Warn("buckets: removing stray addresses", "err", err)
		}
	}
	if len(missing) > 0 {
		m.log.Warn("buckets: a held bucket lost its address: adding it again", "addresses", m.addrStrings(missing))
		if err := m.addAddresses(ctx, missing); err != nil {
			m.log.Warn("buckets: adding the address again", "err", err)
		}
	}
}
