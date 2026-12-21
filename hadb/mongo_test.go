package hadb

import (
	"errors"
	"strings"
	"testing"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/Easy5GCore/EasyOpen5GS/internal/hanode"
)

const (
	hostA = "192.0.2.1:27017"
	hostB = "192.0.2.2:27017"
	local = "127.0.0.1:27017"
)

// statusReply is a replSetGetStatus answer: myState, applied optime seconds
// and the members as (name, state, health).
func statusReply(myState int, secs uint32, members []bson.M) bson.M {
	return bson.M{
		"set": "rs0", "myState": int32(myState),
		"optimes": bson.M{"appliedOpTime": bson.M{"ts": bson.Timestamp{T: secs, I: 1}, "t": int64(3)}},
		"members": toA(members),
	}
}

func toA(ms []bson.M) bson.A {
	a := bson.A{}
	for _, m := range ms {
		a = append(a, m)
	}
	return a
}

func member(id int, host string, votes int) bson.M {
	return bson.M{"_id": int32(id), "host": host, "votes": int32(votes), "priority": int32(votes)}
}

func cfgReply(version int, ms ...bson.M) bson.M {
	return bson.M{"config": bson.M{"_id": "rs0", "version": int32(version), "members": toA(ms)}}
}

func lastReconfig(t *testing.T, f *fakeMongo) (mongoCall, bson.M) {
	t.Helper()
	for i := len(f.calls) - 1; i >= 0; i-- {
		if f.calls[i].name == "replSetReconfig" {
			return f.calls[i], asM(f.calls[i].cmd[0].Value)
		}
	}
	t.Fatal("no replSetReconfig sent")
	return mongoCall{}, nil
}

func isForce(c mongoCall) bool {
	for _, e := range c.cmd {
		if e.Key == "force" {
			return e.Value == true
		}
	}
	return false
}

func TestMongoPromoteForced(t *testing.T) {
	r := newRig(t, hanode.B)
	primary := false
	r.mongo.handle = func(addr, name string, cmd bson.D) (bson.M, error) {
		switch name {
		case "hello":
			return bson.M{"isWritablePrimary": primary}, nil
		case "replSetGetConfig":
			return cfgReply(7, member(0, hostA, 1), member(1, hostB, 0)), nil
		case "replSetReconfig":
			primary = true
			return bson.M{"ok": 1}, nil
		}
		return nil, errors.New("unexpected " + name)
	}
	if err := r.db.mongoPromote(ctx, true); err != nil {
		t.Fatal(err)
	}
	c, cfg := lastReconfig(t, r.mongo)
	ms := asList(cfg["members"])
	if c.addr != local || !isForce(c) || len(ms) != 1 || ms[0]["host"] != hostB || asInt(ms[0]["votes"]) != 1 || asInt(ms[0]["priority"]) != 1 || asInt(cfg["version"]) != 8 {
		t.Errorf("reconfig %v force=%t addr=%s", cfg, isForce(c), c.addr)
	}
	// Idempotent: primary and the only voter -> nothing more is sent.
	r.mongo.calls = nil
	r.mongo.handle = func(addr, name string, cmd bson.D) (bson.M, error) {
		if name == "hello" {
			return bson.M{"isWritablePrimary": true}, nil
		}
		return cfgReply(8, member(1, hostB, 1)), nil
	}
	if err := r.db.mongoPromote(ctx, true); err != nil {
		t.Fatal(err)
	}
	for _, n := range r.mongo.names() {
		if strings.HasSuffix(n, "replSetReconfig") {
			t.Error("reconfig on the second call")
		}
	}
}

func TestMongoPromoteGraceful(t *testing.T) {
	r := newRig(t, hanode.B)
	stepped := false
	r.mongo.handle = func(addr, name string, cmd bson.D) (bson.M, error) {
		switch {
		case name == "hello" && addr == local:
			return bson.M{"isWritablePrimary": stepped}, nil
		case name == "hello" && addr == hostA:
			return bson.M{"isWritablePrimary": !stepped, "setName": "rs0"}, nil
		case name == "replSetGetConfig" && addr == hostA:
			return cfgReply(3, member(0, hostA, 1), member(1, hostB, 0)), nil
		case name == "replSetGetConfig" && addr == local:
			return cfgReply(5, member(0, hostA, 1), member(1, hostB, 1)), nil
		case name == "replSetReconfig":
			return bson.M{"ok": 1}, nil
		case name == "replSetStepDown":
			stepped = true
			return nil, errors.New("connection closed")
		case name == "replSetFreeze" && addr == local:
			return bson.M{"ok": 1}, nil
		}
		return nil, errors.New("unexpected " + addr + " " + name)
	}
	if err := r.db.mongoPromote(ctx, false); err != nil {
		t.Fatal(err)
	}
	want := []string{
		local + " hello", local + " replSetGetConfig", local + " replSetFreeze", hostA + " hello", hostA + " replSetGetConfig",
		hostA + " replSetReconfig", hostA + " replSetStepDown", local + " hello", local + " replSetGetConfig", local + " replSetReconfig",
	}
	if strings.Join(r.mongo.names(), "|") != strings.Join(want, "|") {
		t.Fatalf("sequence\n got %q\nwant %q", r.mongo.names(), want)
	}
	// First reconfig (on the active): this node becomes a voter; second (here): the peer loses its vote.
	var recs []mongoCall
	for _, c := range r.mongo.calls {
		if c.name == "replSetReconfig" {
			recs = append(recs, c)
		}
	}
	m1 := asList(asM(recs[0].cmd[0].Value)["members"])
	if asInt(m1[1]["votes"]) != 1 || asInt(m1[1]["priority"]) != 1 || isForce(recs[0]) {
		t.Errorf("first reconfig %v", m1)
	}
	m2 := asList(asM(recs[1].cmd[0].Value)["members"])
	if asInt(m2[0]["votes"]) != 0 || asInt(m2[0]["priority"]) != 0 || m2[0]["host"] != hostA || isForce(recs[1]) {
		t.Errorf("second reconfig %v", m2)
	}
	// The step down waits for a caught-up secondary (no force).
	for _, e := range r.mongo.calls[6].cmd {
		if e.Key == "force" {
			t.Error("graceful step down must not force")
		}
	}
}

// The released peer already stepped down (its release demotes first). When
// this node has applied the peer's last write the peer stays in the set as a
// non-voting member: it follows on, no archive and no re-seed (throwaway
// pair: every planned switchover re-seeded the old active). When this node
// stays behind, the peer is dropped (forced reconfig to this node alone).
func TestMongoPromoteGracefulPeerAlreadyDemoted(t *testing.T) {
	status := func(sec uint32) bson.M {
		return bson.M{"optimes": bson.M{"appliedOpTime": bson.M{"ts": bson.Timestamp{T: sec, I: 1}, "t": int64(4)}}}
	}
	for _, tc := range []struct {
		name    string
		mine    uint32
		members int
	}{{"caught up", 100, 2}, {"behind", 99, 1}} {
		r := newRig(t, hanode.B)
		primary := false
		r.mongo.handle = func(addr, name string, cmd bson.D) (bson.M, error) {
			switch {
			case name == "hello" && addr == local:
				return bson.M{"isWritablePrimary": primary}, nil
			case name == "hello":
				return bson.M{"isWritablePrimary": false}, nil
			case name == "replSetGetStatus" && addr == local:
				return status(tc.mine), nil
			case name == "replSetGetStatus":
				return status(100), nil
			case name == "replSetGetConfig":
				return cfgReply(3, member(0, hostA, 1), member(1, hostB, 0)), nil
			case name == "replSetReconfig":
				primary = tc.members == 1 // a one-member set elects itself
				return bson.M{"ok": 1}, nil
			case name == "replSetStepUp" && addr == local:
				primary = true // a kept peer: no 10 s election timeout
				return bson.M{"ok": 1}, nil
			}
			return nil, errors.New("unexpected " + name)
		}
		if err := r.db.mongoPromote(ctx, false); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if up := strings.Contains(strings.Join(r.mongo.names(), "|"), local+" replSetStepUp"); up != (tc.members == 2) {
			t.Errorf("%s: replSetStepUp called %t", tc.name, up)
		}
		c, cfg := lastReconfig(t, r.mongo)
		ms := asList(cfg["members"])
		if !isForce(c) || c.addr != local || len(ms) != tc.members {
			t.Fatalf("%s: reconfig %v force=%t addr=%s", tc.name, cfg, isForce(c), c.addr)
		}
		for _, m := range ms {
			want := 0
			if asStr(m["host"]) == hostB {
				want = 1
			}
			if asInt(m["votes"]) != int64(want) || asInt(m["priority"]) != int64(want) {
				t.Errorf("%s: member %v, want votes/priority %d", tc.name, m, want)
			}
		}
	}
}

// A node that stepped down less than two minutes ago (its own release: a
// switchover and back) stands for no election until its stepdown period
// ends: the promotion ends the period first (replSetFreeze 0), on the
// forced and the graceful paths.
func TestMongoPromoteEndsStepdownPeriod(t *testing.T) {
	status := bson.M{"optimes": bson.M{"appliedOpTime": bson.M{"ts": bson.Timestamp{T: 100, I: 1}, "t": int64(4)}}}
	for _, forced := range []bool{false, true} {
		r := newRig(t, hanode.B)
		primary, frozen := false, true
		elect := func() {
			if !frozen {
				primary = true
			}
		}
		r.mongo.handle = func(addr, name string, cmd bson.D) (bson.M, error) {
			switch {
			case name == "hello" && addr == local:
				return bson.M{"isWritablePrimary": primary}, nil
			case name == "hello":
				return bson.M{"isWritablePrimary": false}, nil
			case name == "replSetGetStatus":
				return status, nil
			case name == "replSetGetConfig":
				return cfgReply(3, member(0, hostA, 1), member(1, hostB, 0)), nil
			case name == "replSetFreeze" && addr == local:
				if v, _ := cmd[0].Value.(int); v == 0 {
					frozen = false
				}
				return bson.M{"ok": 1}, nil
			case name == "replSetReconfig":
				if forced {
					elect() // a one-member set elects itself, unless frozen
				}
				return bson.M{"ok": 1}, nil
			case name == "replSetStepUp" && addr == local:
				if frozen {
					return nil, &CommandError{Code: 125, Message: "Election failed."}
				}
				elect()
				return bson.M{"ok": 1}, nil
			}
			return nil, errors.New("unexpected " + name)
		}
		if err := r.db.mongoPromote(ctx, forced); err != nil {
			t.Fatalf("forced=%t: %v (%v)", forced, err, r.mongo.names())
		}
		names := strings.Join(r.mongo.names(), "|")
		if i, j := strings.Index(names, local+" replSetFreeze"), strings.Index(names, local+" replSetReconfig"); i < 0 || i > j {
			t.Errorf("forced=%t: the stepdown period is not ended before the reconfig: %s", forced, names)
		}
	}
}

// The released peer's mongod does not answer for 10 s: the set is
// reconfigured to this node alone (it takes no writes: the peer holds
// nothing).
func TestMongoPromoteGracefulPeerAway(t *testing.T) {
	r := newRig(t, hanode.B)
	writable := false
	r.mongo.handle = func(addr, name string, cmd bson.D) (bson.M, error) {
		if addr == hostA {
			return nil, errors.New("no route")
		}
		switch name {
		case "hello":
			return bson.M{"isWritablePrimary": writable}, nil
		case "replSetReconfig":
			writable = true
			return bson.M{"ok": 1}, nil
		}
		return cfgReply(3, member(0, hostA, 1), member(1, hostB, 0)), nil
	}
	if err := r.db.mongoPromote(ctx, false); err != nil {
		t.Fatal(err)
	}
	c, cfg := lastReconfig(t, r.mongo)
	if !isForce(c) || len(asList(cfg["members"])) != 1 {
		t.Fatalf("want a forced reconfig to this node alone: %v", cfg)
	}
	tries := 0
	for _, c := range r.mongo.calls {
		if c.addr == hostA {
			tries++
		}
	}
	if tries != peerWait {
		t.Fatalf("asked the peer %d times, want %d (10 s)", tries, peerWait)
	}
}

func TestMongoDemote(t *testing.T) {
	r := newRig(t, hanode.A)
	stepped := false
	r.mongo.handle = func(addr, name string, cmd bson.D) (bson.M, error) {
		switch name {
		case "hello":
			return bson.M{"isWritablePrimary": !stepped}, nil
		case "replSetStepDown":
			stepped = true
			return bson.M{"ok": 1}, nil
		}
		return nil, errors.New("unexpected")
	}
	if err := r.db.mongoDemote(ctx); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(r.mongo.names(), "|"), local+" replSetStepDown") {
		t.Error("no step down")
	}
	forced := false
	for _, e := range r.mongo.calls[1].cmd {
		forced = forced || (e.Key == "force" && e.Value == true)
	}
	if !forced {
		t.Error("the standby is non-voting: the step down must be forced")
	}
	// Idempotent: a secondary is left alone.
	r.mongo.calls = nil
	if err := r.db.mongoDemote(ctx); err != nil || len(r.mongo.calls) != 1 {
		t.Errorf("%v %v", err, r.mongo.names())
	}
}

// A mongod that has crashed (mongod.service failed: the old active's mongod
// aborts when it cannot roll back after an unplanned failover) takes no
// writes: the demotion succeeds without it, so the node can leave FAULT and
// have its copy re-seeded. A mongod that is merely down still fails it.
func TestMongoDemoteCrashed(t *testing.T) {
	for _, crashed := range []bool{true, false} {
		r := newRig(t, hanode.A)
		r.host.failed = map[string]bool{mongod: crashed}
		r.mongo.handle = func(addr, name string, cmd bson.D) (bson.M, error) {
			return nil, errors.New("dial tcp 127.0.0.1:27017: connect: connection refused")
		}
		err := r.db.mongoDemote(ctx)
		if (err == nil) != crashed {
			t.Errorf("crashed=%t: err = %v", crashed, err)
		}
		if len(r.host.log) != 0 {
			t.Errorf("crashed=%t: the demotion changed the host: %q", crashed, r.host.log)
		}
	}
	// A command error from a running mongod is never taken for a crash.
	r := newRig(t, hanode.A)
	r.host.failed = map[string]bool{mongod: true}
	r.mongo.handle = func(addr, name string, cmd bson.D) (bson.M, error) {
		return nil, &CommandError{Code: 13, Message: "unauthorized"}
	}
	if err := r.db.mongoDemote(ctx); err == nil {
		t.Error("a command error passed as demoted")
	}
}

func TestMongoFollow(t *testing.T) {
	sec := func(primary string) bson.M {
		ms := []bson.M{{"name": hostB, "state": int32(2)}}
		if primary != "" {
			ms = append(ms, bson.M{"name": primary, "state": int32(1)})
		}
		return statusReply(2, 10, ms)
	}
	peerPrimary := bson.M{"isWritablePrimary": true, "setName": "rs0"}
	cases := []struct {
		name    string
		status  bson.M
		serr    error
		peer    bson.M
		peerEr  error
		crashed bool // mongod.service failed
		reseed  bool
		fail    bool
	}{
		{name: "healthy", status: sec(hostA), peer: peerPrimary},
		{name: "uninitialised", serr: &CommandError{Code: 94}, reseed: true, fail: true},
		{name: "removed", serr: &CommandError{Code: 93}, peer: peerPrimary, reseed: true, fail: true},
		{name: "removed, peer away", serr: &CommandError{Code: 93}, peerEr: errors.New("no route"), fail: true},
		{name: "own primary", status: statusReply(1, 10, []bson.M{{"name": hostB, "state": int32(1)}}), peer: peerPrimary, reseed: true, fail: true},
		{name: "own primary, peer away", status: statusReply(1, 10, nil), peerEr: errors.New("no route"), fail: true},
		{name: "no primary", status: sec(""), fail: true},
		{name: "fatal", status: statusReply(4, 10, nil), peer: peerPrimary, reseed: true, fail: true},
		{name: "other primary", status: sec("198.51.100.7:27017"), peer: peerPrimary, reseed: true, fail: true},
		// An old active's mongod that aborted on the rollback after an
		// unplanned failover: re-seeded (it aborts again on every start).
		{name: "crashed", serr: errors.New("connection refused"), crashed: true, peer: peerPrimary, reseed: true, fail: true},
		{name: "crashed, peer away", serr: errors.New("connection refused"), crashed: true, peerEr: errors.New("no route"), fail: true},
		// Down without a crash (stopped, starting): an error, no re-seed.
		{name: "down", serr: errors.New("connection refused"), peer: peerPrimary, fail: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, hanode.B)
			r.host.failed = map[string]bool{mongod: c.crashed}
			r.mongo.handle = func(addr, name string, cmd bson.D) (bson.M, error) {
				switch {
				case name == "replSetGetStatus":
					return c.status, c.serr
				case name == "hello" && addr == hostA:
					return c.peer, c.peerEr
				case name == "hello":
					return bson.M{"isWritablePrimary": false}, nil
				}
				return nil, errors.New("unexpected " + name)
			}
			err := r.db.mongoFollow(ctx)
			if (err != nil) != c.fail || errors.Is(err, ErrNeedsReseed) != c.reseed {
				t.Fatalf("err = %v", err)
			}
			// Follow never sets data aside: the controller archives first.
			if len(r.host.log) != 0 {
				t.Fatalf("follow touched the host: %q", r.host.log)
			}
		})
	}
}

// Archive: the dump, then MongoDB's data directory moved into the archive
// (only with the peer the writable primary), the oldest archives pruned.
func TestArchive(t *testing.T) {
	r := newRig(t, hanode.B)
	peerPrimary := true
	r.mongo.handle = func(addr, name string, cmd bson.D) (bson.M, error) {
		if name == "hello" && addr == hostA {
			return bson.M{"isWritablePrimary": peerPrimary, "setName": "rs0"}, nil
		}
		return bson.M{"ok": 1}, nil
	}
	r.host.listed = []string{"20250101T000000Z", "20250201T000000Z", "20250301T000000Z", "20260102T030405Z"}
	dir, err := r.db.Archive(ctx, "follow failed")
	if err != nil {
		t.Fatal(err)
	}
	want := ArchiveDir + "/20260102T030405Z"
	if dir != want {
		t.Fatalf("dir %q", dir)
	}
	steps := []string{
		"mkdirall " + want, "write " + want + "/REASON", "tofile mariadb-dump > " + want + "/mariadb.sql",
		"systemctl stop mongod.service", "rename /var/lib/mongodb " + want + "/mongodb",
		"mkdir /var/lib/mongodb like " + want + "/mongodb", "systemctl start mongod.service",
		"remove " + ArchiveDir + "/20250101T000000Z",
	}
	if strings.Join(r.host.log, "|") != strings.Join(steps, "|") {
		t.Fatalf("steps:\n%q\nwant\n%q", r.host.log, steps)
	}
	// The replica stops, so the active node's re-seed rebuilds MariaDB too
	// (it leaves a running replica alone).
	if got := strings.Join(r.local.log, "|"); !strings.Contains(got, "STOP REPLICA|RESET REPLICA ALL") {
		t.Errorf("the archive left MariaDB replicating: %q", r.local.log)
	}
	// Not with the only good copy at stake.
	r2 := newRig(t, hanode.B)
	peerPrimary = false
	r2.mongo.handle = r.mongo.handle
	if _, err := r2.db.Archive(ctx, "x"); err == nil || len(r2.host.log) != 0 {
		t.Fatalf("archived without a writable peer: %v %q", err, r2.host.log)
	}
	// A failed dump: nothing moved.
	r3 := newRig(t, hanode.B)
	peerPrimary = true
	r3.mongo.handle = r.mongo.handle
	r3.host.toFileErr = errors.New("disk full")
	if _, err := r3.db.Archive(ctx, "x"); err == nil || has(r3.host.log, "systemctl stop mongod.service") || has(r3.local.log, "STOP REPLICA") {
		t.Fatalf("a failed dump went on: %v %q %q", err, r3.host.log, r3.local.log)
	}
}

func TestProbe(t *testing.T) {
	r := newRig(t, hanode.A)
	r.mongo.handle = func(addr, name string, cmd bson.D) (bson.M, error) {
		return bson.M{"ok": 1, "n": int32(1)}, nil
	}
	if err := r.db.Probe(ctx); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(r.local.log, "|"), "REPLACE INTO easyopen5gs.ha_probe") || r.mongo.calls[0].name != "update" {
		t.Fatalf("probe: %q %v", r.local.log, r.mongo.names())
	}
	r.mongo.handle = func(addr, name string, cmd bson.D) (bson.M, error) {
		return bson.M{"ok": 1, "writeErrors": bson.A{bson.M{"errmsg": "not primary"}}}, nil
	}
	if err := r.db.Probe(ctx); err == nil {
		t.Fatal("a write error passed the probe")
	}
}

// reseedRig is an active node whose set holds the given members.
func reseedRig(t *testing.T, version int, peerState int, peerHealth int, ms ...bson.M) (*rig, *int) {
	r := newRig(t, hanode.A)
	cur := append([]bson.M{}, ms...)
	ver := version
	r.mongo.handle = func(addr, name string, cmd bson.D) (bson.M, error) {
		switch name {
		case "hello":
			return bson.M{"isWritablePrimary": true}, nil
		case "replSetGetConfig":
			return cfgReply(ver, cur...), nil
		case "replSetGetStatus":
			return statusReply(1, 10, []bson.M{{"name": hostB, "state": int32(peerState), "health": int32(peerHealth)}}), nil
		case "replSetReconfig":
			cfg := asM(cmd[0].Value)
			cur = asList(cfg["members"])
			ver = int(asInt(cfg["version"]))
			return bson.M{"ok": 1}, nil
		}
		return nil, errors.New("unexpected " + name)
	}
	return r, &ver
}

func TestMongoReseedAddsPeer(t *testing.T) {
	r, _ := reseedRig(t, 4, 0, 0, member(0, hostA, 1))
	if err := r.db.mongoReseed(ctx); err != nil {
		t.Fatal(err)
	}
	_, cfg := lastReconfig(t, r.mongo)
	ms := asList(cfg["members"])
	if len(ms) != 2 || ms[1]["host"] != hostB || asInt(ms[1]["_id"]) != 1 || asInt(ms[1]["votes"]) != 0 || asInt(ms[1]["priority"]) != 0 {
		t.Errorf("members %v", ms)
	}
	// Idempotent: a syncing or synced non-voting peer is left alone.
	for _, st := range []int{2, 5} {
		r2, _ := reseedRig(t, 5, st, 1, member(0, hostA, 1), member(1, hostB, 0))
		if err := r2.db.mongoReseed(ctx); err != nil {
			t.Fatal(err)
		}
		for _, n := range r2.mongo.names() {
			if strings.HasSuffix(n, "replSetReconfig") {
				t.Errorf("state %d: reconfig sent", st)
			}
		}
	}
}

func TestMongoReseedReplacesUnhealthyPeer(t *testing.T) {
	r, ver := reseedRig(t, 5, 6, 0, member(0, hostA, 1), member(3, hostB, 0))
	if err := r.db.mongoReseed(ctx); err != nil {
		t.Fatal(err)
	}
	var recs []bson.M
	for _, c := range r.mongo.calls {
		if c.name == "replSetReconfig" {
			recs = append(recs, asM(c.cmd[0].Value))
			if isForce(c) {
				t.Error("reseed reconfigs without force")
			}
		}
	}
	if len(recs) != 2 || len(asList(recs[0]["members"])) != 1 {
		t.Fatalf("remove, then add: %v", recs)
	}
	ms := asList(recs[1]["members"])
	if len(ms) != 2 || ms[1]["host"] != hostB || asInt(ms[1]["_id"]) != 1 || *ver != 7 {
		t.Errorf("re-added as %v (version %d)", ms, *ver)
	}
}

func TestMongoReseedInitiates(t *testing.T) {
	r := newRig(t, hanode.A)
	initiated := false
	var cur []bson.M
	r.mongo.handle = func(addr, name string, cmd bson.D) (bson.M, error) {
		switch name {
		case "replSetGetConfig":
			if !initiated {
				return nil, &CommandError{Code: 94}
			}
			return cfgReply(1, cur...), nil
		case "replSetInitiate":
			initiated = true
			doc := asM(cmd[0].Value)
			cur = asList(doc["members"])
			return bson.M{"ok": 1}, nil
		case "hello":
			return bson.M{"isWritablePrimary": initiated}, nil
		case "replSetGetStatus":
			return statusReply(1, 1, nil), nil
		case "replSetReconfig":
			cur = asList(asM(cmd[0].Value)["members"])
			return bson.M{"ok": 1}, nil
		}
		return nil, errors.New("unexpected " + name)
	}
	if err := r.db.mongoReseed(ctx); err != nil {
		t.Fatal(err)
	}
	var init mongoCall
	for _, c := range r.mongo.calls {
		if c.name == "replSetInitiate" {
			init = c
		}
	}
	doc := asM(init.cmd[0].Value)
	ms := asList(doc["members"])
	if doc["_id"] != "rs0" || len(ms) != 1 || ms[0]["host"] != hostA {
		t.Errorf("initiate %v: the member host is the link address", doc)
	}
	if len(cur) != 2 || cur[1]["host"] != hostB || asInt(cur[1]["votes"]) != 0 {
		t.Errorf("peer not added: %v", cur)
	}
}

func TestMongoReseedNotPrimary(t *testing.T) {
	r := newRig(t, hanode.A)
	r.mongo.handle = func(addr, name string, cmd bson.D) (bson.M, error) {
		if name == "hello" {
			return bson.M{"isWritablePrimary": false}, nil
		}
		return cfgReply(1, member(0, hostA, 1)), nil
	}
	if err := r.db.mongoReseed(ctx); err == nil {
		t.Fatal("a secondary must not re-seed")
	}
}

// A single node converted into node a: the forced promotion turns its
// standalone mongod into the one-member set; a graceful one refuses.
func TestMongoPromoteForcedInitiatesStandalone(t *testing.T) {
	for _, forced := range []bool{true, false} {
		r := newRig(t, hanode.A)
		initiated := false
		var cur []bson.M
		r.mongo.handle = func(addr, name string, cmd bson.D) (bson.M, error) {
			switch name {
			case "replSetGetConfig":
				if !initiated {
					return nil, &CommandError{Code: 94}
				}
				return cfgReply(1, cur...), nil
			case "replSetInitiate":
				initiated = true
				cur = asList(asM(cmd[0].Value)["members"])
				return bson.M{"ok": 1}, nil
			case "hello":
				return bson.M{"isWritablePrimary": initiated}, nil
			}
			return nil, errors.New("unexpected " + name)
		}
		err := r.db.mongoPromote(ctx, forced)
		if !forced {
			if err == nil || initiated {
				t.Fatalf("graceful promotion of a standalone: err %v, initiated %t", err, initiated)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if !initiated || len(cur) != 1 || cur[0]["host"] != hostA || asInt(cur[0]["votes"]) != 1 {
			t.Fatalf("initiated %t, members %v", initiated, cur)
		}
		// Idempotent: promoting again changes nothing.
		n := len(r.mongo.calls)
		if err := r.db.mongoPromote(ctx, true); err != nil {
			t.Fatal(err)
		}
		for _, c := range r.mongo.calls[n:] {
			if c.name == "replSetInitiate" || c.name == "replSetReconfig" {
				t.Fatalf("second promotion ran %s", c.name)
			}
		}
	}
}

// A released set (this node alone at 127.0.0.1) gets its pair-link host
// back when the node pairs again, or the new peer could not reach it.
func TestMongoPromoteReclaimsReleasedSet(t *testing.T) {
	for _, forced := range []bool{true, false} {
		r := newRig(t, hanode.A)
		cur := cfgReply(12, member(0, local, 1))
		r.mongo.handle = func(addr, name string, cmd bson.D) (bson.M, error) {
			switch name {
			case "hello":
				return bson.M{"isWritablePrimary": true}, nil
			case "replSetGetConfig":
				return cur, nil
			case "replSetReconfig":
				cur = bson.M{"config": cmd[0].Value}
				return bson.M{"ok": 1}, nil
			}
			return nil, errors.New("unexpected " + name)
		}
		if err := r.db.mongoPromote(ctx, forced); err != nil {
			t.Fatal(err)
		}
		c, cfg := lastReconfig(t, r.mongo)
		if ms := asList(cfg["members"]); isForce(c) || len(ms) != 1 || ms[0]["host"] != hostA || asInt(ms[0]["votes"]) != 1 {
			t.Errorf("forced=%t: reconfig %v force=%t", forced, cfg, isForce(c))
		}
	}
}

// The active node's set became 127.0.0.1 alone (a joining peer's released
// copy handed its config over through the heartbeats; seen on a replace):
// the re-seed gives this node its pair-link host back before it adds the
// peer, which MongoDB would refuse next to 127.0.0.1.
func TestMongoReseedReclaimsReleasedSet(t *testing.T) {
	r, _ := reseedRig(t, 1597386, 0, 0, member(0, local, 1))
	if err := r.db.mongoReseed(ctx); err != nil {
		t.Fatal(err)
	}
	var recs []bson.M
	for _, c := range r.mongo.calls {
		if c.name == "replSetReconfig" {
			recs = append(recs, asM(c.cmd[0].Value))
		}
	}
	if len(recs) != 2 {
		t.Fatalf("reclaim, then add the peer: %v", recs)
	}
	if ms := asList(recs[0]["members"]); len(ms) != 1 || ms[0]["host"] != hostA {
		t.Errorf("reclaimed as %v", ms)
	}
	for _, m := range asList(recs[1]["members"]) {
		if m["host"] == local {
			t.Errorf("the peer added next to 127.0.0.1: %v", recs[1]["members"])
		}
	}
}

// A joining node sets a released copy aside before its mongod listens on
// the pair link, and only that: a set that is the pair's, or none, stays.
func TestSetAsideReleased(t *testing.T) {
	for _, tc := range []struct {
		name    string
		cfg     bson.M
		cfgErr  error
		archive bool
	}{
		{"released", cfgReply(1597386, member(0, local, 1)), nil, true},
		{"the pair's set", cfgReply(9, member(0, hostA, 1), member(1, hostB, 0)), nil, false},
		{"never initiated", nil, &CommandError{Code: codeNotYetInitialized, Message: "no replset config has been received"}, false},
		{"standalone (fresh install)", nil, &CommandError{Code: codeNoReplicationEnabled, Name: "NoReplicationEnabled", Message: "not running with --replSet"}, false},
	} {
		r := newRig(t, hanode.B)
		r.mongo.handle = func(addr, name string, cmd bson.D) (bson.M, error) {
			switch {
			case name == "replSetGetConfig":
				return tc.cfg, tc.cfgErr
			case name == "hello" && addr == hostA:
				return bson.M{"isWritablePrimary": true, "setName": "rs0"}, nil
			}
			return bson.M{"ok": 1}, nil
		}
		dir, err := r.db.SetAsideReleased(ctx)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		moved := has(r.host.log, "rename /var/lib/mongodb "+dir+"/mongodb")
		if tc.archive != (dir != "" && moved) {
			t.Errorf("%s: archive %q, steps %q", tc.name, dir, r.host.log)
		}
		if !tc.archive && len(r.host.log) != 0 {
			t.Errorf("%s: touched the host: %q", tc.name, r.host.log)
		}
	}
}
