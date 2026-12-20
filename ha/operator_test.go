package ha

import (
	"testing"
	"time"
)

func ask(r *rig) response {
	resp := make(chan response, 1)
	r.c.handle(request{kind: "reseed", reply: resp})
	return <-resp
}

// The operator's re-seed on the active node travels to the standby in the
// heartbeats until the standby has asked for it.
func TestOperatorReseedOnTheActive(t *testing.T) {
	r := newRig(t, activeAt(2))
	r.run(time.Second, r.beats(nil))
	got := ask(r)
	if !got.Accepted {
		t.Fatalf("refused: %s", got.Reason)
	}
	id := r.c.heartbeat().AskReseed
	if id == 0 || r.c.Status().ReseedAsk != id {
		t.Fatalf("no ask in the heartbeat or status: %d", id)
	}
	// Asking again while one is open changes nothing.
	if again := ask(r); !again.Accepted || r.c.heartbeat().AskReseed != id {
		t.Fatalf("a second ask replaced the first: %+v", again)
	}
	// The standby asked for its re-seed: the ask is dropped.
	r.run(time.Second, r.beats(func(h *Heartbeat) { h.NeedReseed = 77 }))
	if r.c.heartbeat().AskReseed != 0 {
		t.Fatal("the ask stays after the standby asked for its re-seed")
	}
}

func TestOperatorReseedNeedsAPeer(t *testing.T) {
	r := newRig(t, activeAt(2))
	r.wantRole(RoleActive)
	if got := ask(r); got.Accepted {
		t.Fatal("accepted with no peer heard")
	}
}

// A standby acts on a new ask of its active peer once: it archives its data
// and asks for a re-seed; the same ask again does nothing.
func TestStandbyActsOnTheAskOnce(t *testing.T) {
	r := newRig(t, asNodeB(), withState(persisted{Term: 1, DataTerm: 1}))
	asking := func(h *Heartbeat) { activePeer(1)(h); h.AskReseed = 555 }
	r.run(2*time.Second, r.beats(asking))
	r.settle()
	if r.data.count("archive") != 1 || r.c.heartbeat().NeedReseed == 0 {
		t.Fatalf("no archive and request: %v", r.data.Calls())
	}
	st, err := loadState(r.cfg.StateFile)
	if err != nil || st.AskedReseed != 555 {
		t.Fatalf("persisted %+v %v", st, err)
	}
	r.run(5*time.Second, r.beats(asking))
	r.settle()
	if n := r.data.count("archive"); n != 1 {
		t.Fatalf("archived %d times for one ask", n)
	}
}

// The standby's own request (the CLI on the standby).
func TestOperatorReseedOnTheStandby(t *testing.T) {
	r := newRig(t, asNodeB(), withState(persisted{Term: 1, DataTerm: 1}))
	r.run(2*time.Second, r.beats(activePeer(1)))
	if got := ask(r); !got.Accepted {
		t.Fatalf("refused: %s", got.Reason)
	}
	r.settle()
	r.run(time.Second, r.beats(activePeer(1)))
	r.settle()
	if r.data.count("archive") != 1 || r.c.heartbeat().NeedReseed == 0 {
		t.Fatalf("no archive and request: %v", r.data.Calls())
	}
	if got := ask(r); !got.Accepted {
		t.Fatalf("a second ask with a request open: %s", got.Reason)
	}
}

// The heartbeat carries this node's upstream router and transit BFD, and
// the status shows the peer's.
func TestPeerSettingsInStatus(t *testing.T) {
	r := newRig(t, activeAt(1))
	hb := r.c.heartbeat()
	if hb.Upstream != r.cfg.Upstream.String() {
		t.Fatalf("heartbeat upstream %q", hb.Upstream)
	}
	r.run(time.Second, r.beats(func(h *Heartbeat) { h.Upstream, h.TransitBFD = "198.51.100.1", true }))
	pv := r.c.Status().Peer
	if pv.Upstream != "198.51.100.1" || !pv.TransitBFD {
		t.Fatalf("peer view %+v", pv)
	}
}
