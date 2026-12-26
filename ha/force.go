package ha

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// ForceRequest is the body of POST /promote and POST /release.
type ForceRequest struct {
	Force bool `json:"force"`
	// OverrideRouting (promote) also overrides X, for an upstream router
	// that keeps a dead node attached. Confirm must then be
	// OverrideConfirm.
	OverrideRouting bool   `json:"override_routing,omitempty"`
	Confirm         string `json:"confirm,omitempty"`
}

// OverrideConfirm is the typed confirmation of --override-routing.
const OverrideConfirm = "override routing"

type forceRequest struct {
	ForceRequest
	kind  string
	uid   uint32
	reply chan response
}

// handle runs a control request in the decision loop.
func (c *Controller) handle(r request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.clock.Now()
	switch r.kind {
	case "switchover":
		accepted, reason := c.switchoverCheckLocked(now)
		if accepted {
			c.startReleaseLocked("switchover requested", RoleStandby)
		}
		r.reply <- response{Accepted: accepted, Reason: reason}
	case "maintenance":
		c.setMaintenanceLocked(r.on, now)
		c.mu.Unlock()
		st := c.Status()
		c.mu.Lock()
		r.reply <- response{Accepted: true, status: st}
	case "reseed":
		r.reply <- c.reseedRequestLocked(now)
	case "promote", "release":
		f := r.force
		f.reply = r.reply
		if c.action != nil {
			r.reply <- response{Reason: "an action is in progress (" + c.action.kind + "); try again"}
			return
		}
		c.runForceLocked(f)
	}
}

// switchoverCheckLocked: only an active node switches over, to a peer that
// can take over (D5; allowed in maintenance).
func (c *Controller) switchoverCheckLocked(now time.Time) (bool, string) {
	hb := c.peer.hb
	switch {
	case c.role != RoleActive:
		return false, "this node is " + string(c.role) + ", not active"
	case c.action != nil:
		return false, "an action is in progress (" + c.action.kind + ")"
	case !c.peerAliveLocked(now):
		return false, "the peer is not heard"
	case !c.peerCanTakeLocked(now):
		return false, fmt.Sprintf("the peer cannot take over (role %s, eligible %t, caught up %t, same identity %t)",
			hb.Role, hb.Eligible, hb.CaughtUp, c.identityOKLocked())
	}
	return true, "releasing; the peer promotes when it sees the release"
}

// setMaintenanceLocked turns the pair's maintenance mode on or off. The
// change carries a version above both nodes' so it wins on the peer too.
func (c *Controller) setMaintenanceLocked(on bool, now time.Time) {
	c.st.MaintVer = max(c.st.MaintVer, c.peer.hb.MaintVer) + 1
	if on && !c.st.Maintenance {
		c.st.MaintSince = wall(now)
	}
	c.st.Maintenance = on
	c.saveLocked()
	c.log.Warn("maintenance mode", "on", on)
	c.kickSend()
}

// runForceLocked runs a forced command: promote --force
// overrides E only (warns on an old data term), --override-routing also X;
// release --force releases when the peer can take over, else kills.
func (c *Controller) runForceLocked(f *forceRequest) {
	now := c.clock.Now()
	reply := func(ok bool, why string) {
		c.audit(f, ok, why)
		if f.reply != nil {
			f.reply <- response{Accepted: ok, Reason: why}
		}
	}
	switch f.kind {
	case "promote":
		switch {
		case holding(c.role):
			reply(false, "this node is "+string(c.role))
			return
		case f.OverrideRouting && f.Confirm != OverrideConfirm:
			reply(false, fmt.Sprintf("--override-routing needs the typed confirmation %q", OverrideConfirm))
			return
		case !f.OverrideRouting && !(c.routingKnownLocked(now) && c.rd.asm.Exclusive()):
			reply(false, "not exclusive ("+c.notExclusiveLocked(now)+"); --override-routing overrides that")
			return
		}
		why := "forced promotion (operator)"
		if f.OverrideRouting {
			why += ", routing overridden"
			c.raiseLocked("override-routing", "critical", "a promotion overrode the routing check (operator)", time.Hour)
		}
		if c.st.DataTerm < c.st.ServedTerm {
			why += fmt.Sprintf("; WARNING: data term %d is below the newest served term %d", c.st.DataTerm, c.st.ServedTerm)
			c.raiseLocked("data-behind", "critical", "forced promotion with an old data term", time.Hour)
		}
		c.log.Warn(why)
		c.startPromotionLocked(why, c.forcedLocked(now), f.OverrideRouting, false)
		reply(true, why)
	case "release":
		if c.role != RoleActive {
			reply(false, "this node is "+string(c.role)+", not active")
			return
		}
		if c.peerCanTakeLocked(now) {
			c.startReleaseLocked("forced release (operator)", RoleStandby)
			reply(true, "releasing; the peer can take over")
			return
		}
		c.startKillLocked("forced release (operator); the peer cannot take over", RoleStandby, time.Time{})
		reply(true, "killing (the peer cannot take over): the service stops")
	}
}

// audit appends a forced command to the audit file.
func (c *Controller) audit(f *forceRequest, ok bool, why string) {
	c.RecordAudit(map[string]any{"command": f.kind, "override_routing": f.OverrideRouting, "uid": f.uid, "accepted": ok, "detail": why})
	c.log.Warn("forced command", "command", f.kind, "accepted", ok, "detail", why)
}

// RecordAudit appends one JSON line to the audit file (Config.AuditFile,
// 0600): the fields given, with "at" and this node's "node" added. The
// forced commands and the signed remote switchover of a product's public
// role use it.
func (c *Controller) RecordAudit(fields map[string]any) {
	line := map[string]any{"at": wall(c.clock.Now()), "node": string(c.cfg.Node.ID)}
	for k, v := range fields {
		line[k] = v
	}
	b, err := json.Marshal(line)
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(c.cfg.AuditFile), 0o700); err == nil {
		af, err := os.OpenFile(c.cfg.AuditFile, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
		if err == nil {
			_, _ = af.Write(append(b, '\n'))
			_ = af.Close()
		}
	}
}
