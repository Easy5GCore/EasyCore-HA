package ha

import (
	"testing"
	"time"
)

// A node that joined and was never seeded holds no data: it never promotes,
// not on a release and not on a lost peer.
func TestUnseededNeverPromotes(t *testing.T) {
	r := newRig(t, asNodeB(), withState(persisted{Unseeded: true, NeedReseed: 42}))
	r.run(2*time.Second, r.beats(func(h *Heartbeat) { h.Role, h.Term, h.Released = RoleStandby, 1, true }))
	if r.data.count("promote") != 0 {
		t.Fatalf("an unseeded node promoted on a release: %v", r.data.Calls())
	}
	r.fence.set(func(f *fakeFencer) { f.state = "stopped" })
	r.run(15*time.Second, nil)
	if r.data.count("promote") != 0 || r.c.Role() == RoleActive {
		t.Fatalf("an unseeded node took over a lost peer: role %s, %v", r.c.Role(), r.data.Calls())
	}
	if st := r.c.Status(); !st.Unseeded {
		t.Fatal("status does not say the node is unseeded")
	}
}

// The active node seeds a joined peer that is FAULT (its files are not
// rendered before it has the data), once per seed request.
func TestActiveSeedsAJoinedPeer(t *testing.T) {
	r := newRig(t, withMarker(), withState(persisted{Term: 1, LastActive: true, Cost: CostNormal}))
	r.wantRole(RoleActive)
	joined := func(h *Heartbeat) { h.Role, h.Unseeded, h.NeedReseed = RoleFault, true, 42 }
	r.run(5*time.Second, r.beats(joined))
	r.waitAsync()
	if n := r.data.count("reseed"); n != 1 {
		t.Fatalf("seeded the joined peer %d times, want 1", n)
	}
	if hb := r.c.heartbeat(); hb.Reseeded != 42 {
		t.Fatalf("the seed is not acknowledged: reseeded %d", hb.Reseeded)
	}
	r.run(5*time.Second, r.beats(joined))
	r.waitAsync()
	if n := r.data.count("reseed"); n != 1 {
		t.Fatalf("seeded the same request %d times", n)
	}
	r.wantRole(RoleActive)
}

// The joined node is seeded when the active node acknowledges its request:
// it can then take over.
func TestUnseededClearsOnAcknowledgement(t *testing.T) {
	r := newRig(t, asNodeB(), withState(persisted{Unseeded: true, NeedReseed: 42}))
	r.deliver(r.peerHB(func(h *Heartbeat) { activePeer(1)(h); h.Reseeded = 41 }), nil)
	if !r.c.heartbeat().Unseeded {
		t.Fatal("cleared by the acknowledgement of another request")
	}
	r.deliver(r.peerHB(func(h *Heartbeat) { activePeer(1)(h); h.Reseeded = 42 }), nil)
	hb := r.c.heartbeat()
	if hb.Unseeded || hb.NeedReseed != 0 {
		t.Fatalf("not seeded after the acknowledgement: unseeded %t, need %d", hb.Unseeded, hb.NeedReseed)
	}
	st, err := ReadState(r.cfg.StateFile)
	if err != nil || st.Unseeded || st.NeedReseed != 0 {
		t.Fatalf("persisted %+v %v", st, err)
	}
}

// A standby whose copy cannot follow the active node (no replication set
// up, a broken copy) asks to be re-seeded.
func TestFollowFailureRequestsASeed(t *testing.T) {
	r := newRig(t, asNodeB(), withState(persisted{Term: 1}))
	r.data.set(func(d *fakeData) { d.followErr = ErrNeedsReseed })
	r.run(3*time.Second, r.beats(activePeer(1)))
	r.waitAsync()
	first := r.c.heartbeat().NeedReseed
	if first == 0 {
		t.Fatal("no seed request after the copy failed to follow")
	}
	r.run(3*time.Second, r.beats(activePeer(1)))
	r.waitAsync()
	if again := r.c.heartbeat().NeedReseed; again != first {
		t.Fatalf("the request changed while pending: %d, then %d", first, again)
	}
}
