package ha

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// Alerts are published in the status file (and logged when
// they start): standing alerts hold while their condition does; event
// alerts hold for a while after the event.

type alertState struct {
	Alert
	until time.Time // event alerts: shown until then; zero: standing
	// logged is when the alert was last logged (raised, or its text
	// changed): a standing alert whose text keeps changing is logged again
	// at most every alertRelog.
	logged time.Time
}

// alertRelog: a standing alert whose text changes (an error message that
// varies) is logged again at most this often. Every line is an event in the
// journal and the History tab: a text that changed every second (the
// replication alert carried its running duration) logged one line a second,
// 432 rows in one History list on the lab pair.
const alertRelog = 5 * time.Minute

// raiseLocked raises an event alert for ttl.
func (c *Controller) raiseLocked(key, level, text string, ttl time.Duration) {
	now := c.clock.Now()
	a := c.alerts[key]
	if a == nil || a.Text != text {
		c.log.Warn("alert", "key", key, "level", level, "text", text)
		c.alerts[key] = &alertState{Alert: Alert{Key: key, Level: level, Text: text, Since: wall(now)}, until: now.Add(ttl)}
		return
	}
	a.until = now.Add(ttl)
	a.Level = level
}

// standLocked sets or clears a standing alert.
func (c *Controller) standLocked(key string, on bool, level, text string) {
	a := c.alerts[key]
	if !on {
		if a != nil && a.until.IsZero() {
			delete(c.alerts, key)
			c.log.Info("alert cleared", "key", key)
		}
		return
	}
	if a == nil || !a.until.IsZero() || a.Text != text || a.Level != level {
		now := c.clock.Now()
		since, logged := now, time.Time{}
		if a != nil {
			since, logged = a.Since, a.logged
		}
		if a == nil || !a.until.IsZero() || a.Level != level || now.Sub(logged) >= alertRelog {
			c.log.Warn("alert", "key", key, "level", level, "text", text)
			logged = now
		}
		c.alerts[key] = &alertState{Alert: Alert{Key: key, Level: level, Text: text, Since: wall(since)}, logged: logged}
	}
}

// alertsLocked evaluates the standing alerts and expires the events.
// pathDownAlert: a heartbeat path unheard this long, while the other path
// carries the heartbeats, raises the heartbeat-path alert.
const pathDownAlert = 10 * time.Second

// replicationAlert: the standby's replication failing this long raises the
// replication alert.
const replicationAlert = 30 * time.Second

func (c *Controller) alertsLocked(now time.Time) {
	for k, a := range c.alerts {
		if !a.until.IsZero() && now.After(a.until) {
			delete(c.alerts, k)
		}
	}
	t := c.cfg.Timers
	rKnown := c.routingKnownLocked(now)
	a := c.rd.asm
	alive := c.peerAliveLocked(now)
	lost := c.peerLostLocked(now)
	hb := c.peer.hb

	c.standLocked("peer-silent-routed", lost && rKnown && a.PeerRouted, "warning",
		"peer silent but routed: no heartbeat on either path, but the routers still reach it")
	// One heartbeat path down while the other carries the heartbeats: no
	// failover, but the pair has lost its path redundancy (and with the
	// link path, ha0, its replication).
	var downPaths []string
	if alive && now.Sub(c.start) >= pathDownAlert {
		for _, p := range []path{pathLink, pathMgmt} {
			if s := c.peer.seen[p]; now.Sub(maxTime(s, c.start)) >= pathDownAlert {
				downPaths = append(downPaths, p.String())
			}
		}
	}
	// Replication broken (T8: ha0 down): no failover, but the standby's
	// copy falls behind; a switchover and D4 are refused meanwhile.
	broken := c.role != RoleActive && !c.followBadSince.IsZero() && now.Sub(c.followBadSince) >= replicationAlert
	c.standLocked("replication", broken, "warning",
		"replication from the active is broken (since "+wall(c.followBadSince).UTC().Format("15:04:05")+" UTC): "+c.followErr)
	c.standLocked("heartbeat-path", len(downPaths) == 1, "warning",
		"one heartbeat path is down ("+strings.Join(downPaths, ", ")+"): the peer is heard on the other only")
	var foreign []string
	for _, f := range a.Foreign {
		foreign = append(foreign, fmt.Sprintf("%s (%v)", f.Router, f.Addrs))
	}
	c.standLocked("foreign-holder", rKnown && len(foreign) > 0, "critical",
		"a router outside the pair announces floating addresses: "+strings.Join(foreign, ", ")+"; no promotion while it does")
	dr := c.rd.r.DR
	c.standLocked("dr-not-upstream", rKnown && dr.IsValid() && dr != c.cfg.Upstream, "warning",
		fmt.Sprintf("the transit network's DR is %s, not the upstream router %s", dr, c.cfg.Upstream))
	c.standLocked("waiting-routers", c.role != RoleActive && !c.attachedNow && now.Sub(c.start) > t.PeerDetached, "warning",
		"waiting for the routers: this node is not attached")
	c.standLocked("isolated", c.isolatedLocked(now), "critical",
		"the active node is not attached: isolated, its API refuses writes")

	// Pair degraded: no eligible standby for Degraded.
	var degraded string
	switch c.role {
	case RoleActive:
		switch {
		case !alive:
			degraded = "the peer is not heard"
		case !hb.Eligible:
			degraded = "the peer is not eligible"
		}
	case RoleStandby, RoleFault:
		if !c.eligible {
			degraded = c.notEligible
		}
	}
	if degraded == "" {
		c.degradedSince = time.Time{}
	} else if c.degradedSince.IsZero() {
		c.degradedSince = now
	}
	c.standLocked("pair-degraded", degraded != "" && now.Sub(c.degradedSince) >= t.Degraded, "warning",
		"pair degraded: no eligible standby ("+degraded+")")

	missing := c.role != RoleActive && c.hd.ok && len(c.hd.h.MissingImages) > 0
	c.standLocked("image-missing", missing, "critical",
		"a required container image is missing on this node: it cannot take the service over ("+strings.Join(c.hd.h.MissingImages, ", ")+")")
	c.standLocked("maintenance-long", c.st.Maintenance && !c.st.MaintSince.IsZero() && now.Sub(c.st.MaintSince) > t.MaintLong, "warning",
		"maintenance mode has been on for more than "+t.MaintLong.String())
	c.standLocked("term-high", c.st.Term > TermAlert, "warning",
		fmt.Sprintf("term %d: the floating cost nears its floor (term 59999)", c.st.Term))
	c.standLocked("clock", c.hd.chronyOK && !c.hd.chrony, "warning", "the clock is not synchronised")
	c.standLocked("identity", c.peer.heard && hb.Identity != "" && c.ident != "" && hb.Identity != c.ident, "critical",
		"the pair identity differs from the peer's (floating set, upstream router or router IDs): neither promotes over the other")
	c.standLocked("pair-mode", c.peer.heard && hb.Mode != c.cfg.Mode, "warning", fmt.Sprintf("the nodes run different pair modes (this node %s, the peer %s): a mode switch is under way",
		modeName(c.cfg.Mode), modeName(hb.Mode)))
	c.standLocked("bad-peer", c.peerBadLocked(now), "critical", c.badPeerTextLocked(now))
	if c.role == RoleActive && !c.ownCostBadSince.IsZero() {
		level := "warning"
		if now.Sub(c.ownCostBadSince) >= t.OwnCostCritical {
			level = "critical"
		}
		c.standLocked("own-cost", true, level, fmt.Sprintf("this node's router-LSA does not carry every floating /32 at cost %d (the reconcile corrects it)", FloatingCost(c.st.Term)))
	} else {
		c.standLocked("own-cost", false, "", "")
	}
	c.standLocked("watchdog", !c.wd.Feeding && c.wd.Starved != "", "critical", "the watchdogs are not fed: "+c.wd.Starved)
	c.standLocked("reboot-loop", c.held, "critical", "reboot-loop guard: three unclean boots within 30 minutes; the softdog is not armed")
}

func (c *Controller) badPeerTextLocked(now time.Time) string {
	switch {
	case c.badMACLocked(now):
		return "the peer's heartbeats fail authentication: the pair keys differ"
	case c.protoBadLocked(now):
		return c.peer.protoWhy
	}
	return c.peer.badWhy
}

func (c *Controller) alertListLocked() []Alert {
	out := make([]Alert, 0, len(c.alerts))
	for _, a := range c.alerts {
		out = append(out, a.Alert)
	}
	slices.SortFunc(out, func(a, b Alert) int { return strings.Compare(a.Key, b.Key) })
	if len(out) == 0 {
		return nil
	}
	return out
}

// modeName words a pair mode for an alert.
func modeName(m string) string {
	if m == "" {
		return "active-standby"
	}
	return m
}
