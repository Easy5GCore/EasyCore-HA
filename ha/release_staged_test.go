package ha

import (
	"context"
	"errors"
	"testing"
	"time"
)

// stagedNet is the fake network with a staged release: the guard goes on and
// the addresses go off, held is called, then the standby routing config is
// applied (blocked on "frr" so a test can look in between; it fails when
// frrErr is set).
type stagedNet struct {
	*fakeNetwork
	frrErr error
}

func (n *stagedNet) ReleaseStaged(ctx context.Context, held func(context.Context) error) error {
	if err := n.giveUp(ctx, "release"); err != nil {
		return err
	}
	if err := held(ctx); err != nil {
		return err
	}
	n.blk.wait("frr")
	if err := Permit(ctx); err != nil {
		return err
	}
	_ = n.rec("frr:standby")
	return n.frrErr
}

func withStagedNet(frrErr error, block bool) rigOpt {
	return func(r *rig, c *Config) {
		c.Actions.Network = &stagedNet{fakeNetwork: r.net, frrErr: frrErr}
		if block {
			r.blk.block("frr")
		}
	}
}

func startRelease(t *testing.T, r *rig) {
	t.Helper()
	r.run(time.Second, r.beats(nil))
	resp := make(chan response, 1)
	r.c.handle(request{kind: "switchover", reply: resp})
	if got := <-resp; !got.Accepted {
		t.Fatalf("switchover refused: %s", got.Reason)
	}
	for i := 0; i < 300 && !r.c.heartbeat().Released; i++ {
		time.Sleep(10 * time.Millisecond)
	}
}

// Released goes out once the guard is on and the addresses are off, while the
// standby routing config is still being applied: the heartbeat then says
// standby and released although the action is not finished.
func TestReleaseSignalledBeforeTheStandbyRouting(t *testing.T) {
	r := newRig(t, activeAt(2), withStagedNet(nil, true))
	startRelease(t, r)
	hb := r.c.heartbeat()
	if !hb.Released || hb.Role != RoleStandby {
		t.Fatalf("heartbeat while the routing config is applied: role %s released %v", hb.Role, hb.Released)
	}
	if r.c.Role() != RoleDemoting || r.net.count("frr:standby") != 0 {
		t.Fatalf("the release must still be running: role %s calls %v", r.c.Role(), r.net.Calls())
	}
	if r.data.count("demote") != 1 {
		t.Fatalf("the databases are demoted before Released: %v", r.data.Calls())
	}
	st, _ := loadState(r.cfg.StateFile)
	if st.ReleasedAt != 2 {
		t.Fatalf("released_at %d, want the term 2", st.ReleasedAt)
	}
	r.blk.release("frr")
	r.settle()
	r.run(time.Second, r.beats(nil))
	r.wantRole(RoleStandby)
	if hb := r.c.heartbeat(); !hb.Released || hb.Role != RoleStandby || activatedAfterRelease(r) {
		t.Fatalf("after the release: %+v %v", hb.Role, r.net.Calls())
	}
}

// The standby routing config failing after Released: the release becomes a
// kill (Released is withdrawn) and this node never takes an address back.
func TestStandbyRoutingFailureAfterReleaseKills(t *testing.T) {
	r := newRig(t, activeAt(2), withStagedNet(errors.New("frr-reload failed"), false))
	startRelease(t, r)
	r.settle()
	r.run(2*time.Second, r.beats(nil))
	if r.net.count("kill") != 1 {
		t.Fatalf("a failed standby routing config must end in a kill: %v", r.net.Calls())
	}
	if activatedAfterRelease(r) || r.c.Role() == RoleActive {
		t.Fatalf("the releasing node must never take the service back: %s %v", r.c.Role(), r.net.Calls())
	}
}

// activatedAfterRelease: an Activate came after the release in the call log.
func activatedAfterRelease(r *rig) bool {
	calls := r.net.Calls()
	rel := indexOf(calls, "release")
	for _, c := range calls[rel+1:] {
		if len(c) >= 8 && c[:8] == "activate" {
			return true
		}
	}
	return rel < 0
}
