package ha

import "time"

// The operator's re-seed of the standby (POST /reseed on the control socket;
// the web UI's Actions tab, `easyopen5gs-agent ha reseed`).
//
// On the standby the request archives this node's data and asks the active
// node for a re-seed, exactly as a copy that cannot follow does. The web UI
// runs on the active node, which cannot reach the standby's controller: there
// the request is carried to the standby in the heartbeats (AskReseed) until
// the standby has asked for its re-seed, or for askReseedFor. A standby acts
// on each ask once (persisted AskedReseed), so a restart never repeats it.

// askReseedFor is how long the active node carries an operator's ask.
const askReseedFor = 10 * time.Minute

// operatorState is the active node's open ask (not persisted: a restarted
// controller forgets it, and the operator asks again).
type operatorState struct {
	ask   uint64
	askAt time.Time
}

// reseedRequestLocked handles POST /reseed.
func (c *Controller) reseedRequestLocked(now time.Time) response {
	switch c.role {
	case RoleActive:
		switch {
		case c.action != nil:
			return response{Reason: "an action is in progress (" + c.action.kind + "); try again"}
		case !c.peerAliveLocked(now):
			return response{Reason: "the peer is not heard: there is no standby to re-seed"}
		case c.askLocked(now) != 0:
			return response{Accepted: true, Reason: "a re-seed was already asked: the standby archives its data first"}
		}
		c.ops.ask, c.ops.askAt = NewSeedRequest(), now
		c.log.Warn("the operator asked for a re-seed of the peer", "request", c.ops.ask)
		c.kickSend()
		return response{Accepted: true, Reason: "the standby archives its data, then this node re-seeds it"}
	case RoleStandby, RoleFault:
		if c.st.NeedReseed != 0 {
			return response{Accepted: true, Reason: "a re-seed is already requested from the active node"}
		}
		c.log.Warn("the operator asked for a re-seed of this node")
		c.seedReqAt = time.Time{}
		c.requestReseedLocked("the operator asked for a re-seed")
		return response{Accepted: true, Reason: "archiving this node's data, then asking the active node for a re-seed"}
	}
	return response{Reason: "this node is " + string(c.role) + ": try again once the role change is done"}
}

// askLocked is the open ask the heartbeats carry (0: none).
func (c *Controller) askLocked(now time.Time) uint64 {
	if c.role != RoleActive || c.ops.ask == 0 || now.Sub(c.ops.askAt) > askReseedFor {
		return 0
	}
	return c.ops.ask
}

// noteAskLocked reads the re-seed ask in a heartbeat: the active node drops
// its ask once the standby asked for the re-seed; a standby acts on a new
// ask of its active peer.
func (c *Controller) noteAskLocked(hb Heartbeat) {
	if c.role == RoleActive {
		if c.ops.ask != 0 && hb.NeedReseed != 0 {
			c.ops.ask = 0
		}
		return
	}
	if hb.Role != RoleActive || hb.AskReseed == 0 || hb.AskReseed == c.st.AskedReseed {
		return
	}
	c.st.AskedReseed = hb.AskReseed
	c.saveLocked()
	c.log.Warn("the active peer asks for a re-seed of this node (the operator's request)", "request", hb.AskReseed)
	c.seedReqAt = time.Time{}
	c.requestReseedLocked("the operator asked for a re-seed on the active node")
}
