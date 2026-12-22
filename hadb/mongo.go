package hadb

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
)

// Mongo runs one command on the mongod at addr (host:port, a direct
// connection, database admin).
type Mongo interface {
	Run(ctx context.Context, addr string, cmd bson.D) (bson.M, error)
}

// CommandError is a MongoDB command that the server refused.
type CommandError struct {
	Code    int
	Name    string
	Message string
}

func (e *CommandError) Error() string {
	return fmt.Sprintf("mongodb: %s (code %d): %s", e.Name, e.Code, e.Message)
}

// Server error codes the package reacts to.
const (
	codeNoReplicationEnabled    = 76 // a standalone mongod (no replSetName)
	codeInvalidReplicaSetConfig = 93 // removed from the set
	codeNotYetInitialized       = 94 // no replica set config yet
)

// Replica set member states (replSetGetStatus.myState).
const (
	statePrimary   = 1
	stateSecondary = 2
	stateFatal     = 4
	stateRemoved   = 10
)

func cmdCode(err error) int {
	var ce *CommandError
	if errors.As(err, &ce) {
		return ce.Code
	}
	return 0
}

// norm turns every nested bson.D/bson.A of a reply into bson.M/[]any, so the
// helpers below read replies the same way whatever the driver decoded.
func norm(v any) any {
	switch t := v.(type) {
	case bson.D:
		m := bson.M{}
		for _, e := range t {
			m[e.Key] = norm(e.Value)
		}
		return m
	case bson.M:
		m := bson.M{}
		for k, e := range t {
			m[k] = norm(e)
		}
		return m
	case bson.A:
		return norm([]any(t))
	case []any:
		a := make([]any, len(t))
		for i, e := range t {
			a[i] = norm(e)
		}
		return a
	}
	return v
}

func asM(v any) bson.M {
	m, _ := norm(v).(bson.M)
	return m
}

func asList(v any) []bson.M {
	l, _ := norm(v).([]any)
	out := make([]bson.M, 0, len(l))
	for _, e := range l {
		if m, ok := e.(bson.M); ok {
			out = append(out, m)
		}
	}
	return out
}

func asInt(v any) int64 {
	switch t := v.(type) {
	case int32:
		return int64(t)
	case int64:
		return t
	case int:
		return int64(t)
	case float64:
		return int64(t)
	}
	return 0
}

func asStr(v any) string { s, _ := v.(string); return s }
func asBool(v any) bool  { b, _ := v.(bool); return b }

func (db *DB) run(ctx context.Context, addr string, cmd bson.D) (bson.M, error) {
	r, err := db.d.Mongo.Run(ctx, addr, cmd)
	if err != nil {
		return nil, err
	}
	return asM(r), nil
}

func (db *DB) hello(ctx context.Context, addr string) (bson.M, error) {
	return db.run(ctx, addr, bson.D{{Key: "hello", Value: 1}})
}

func (db *DB) getConfig(ctx context.Context, addr string) (bson.M, error) {
	r, err := db.run(ctx, addr, bson.D{{Key: "replSetGetConfig", Value: 1}})
	if err != nil {
		return nil, err
	}
	cfg := asM(r["config"])
	if cfg == nil {
		return nil, errors.New("replSetGetConfig: no config")
	}
	return cfg, nil
}

// reconfig installs cfg with its version raised by one.
func (db *DB) reconfig(ctx context.Context, addr string, cfg bson.M, force bool) error {
	cfg["version"] = asInt(cfg["version"]) + 1
	cmd := bson.D{{Key: "replSetReconfig", Value: cfg}}
	if force {
		cmd = append(cmd, bson.E{Key: "force", Value: true})
	}
	_, err := db.run(ctx, addr, cmd)
	return err
}

func memberByHost(cfg bson.M, host string) (bson.M, int) {
	for i, m := range asList(cfg["members"]) {
		if asStr(m["host"]) == host {
			return m, i
		}
	}
	return nil, -1
}

func setMembers(cfg bson.M, members []bson.M) {
	l := make([]any, len(members))
	for i, m := range members {
		l[i] = m
	}
	cfg["members"] = l
}

func voter(m bson.M, on bool) bson.M {
	if on {
		m["votes"], m["priority"] = 1, 1
	} else {
		m["votes"], m["priority"] = 0, 0
	}
	return m
}

func (db *DB) waitWritable(ctx context.Context, addr string) error {
	ok, err := db.poll(ctx, waitPrimary, func() (bool, error) {
		h, err := db.hello(ctx, addr)
		if err != nil {
			return false, nil // the server may be between elections
		}
		return asBool(h["isWritablePrimary"]), nil
	})
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%s did not become the writable primary in %ds", addr, waitPrimary)
	}
	return nil
}

// optime is a MongoDB operation time: the election term, then the
// timestamp (seconds, increment).
type optime struct {
	at   time.Time
	inc  uint32
	term int64
}

// before orders optimes (term, seconds, increment); an unknown term (0, a
// heartbeat of an older controller) compares by the timestamp alone.
func (o optime) before(p optime) bool {
	if o.term != p.term && o.term != 0 && p.term != 0 {
		return o.term < p.term
	}
	if !o.at.Equal(p.at) {
		return o.at.Before(p.at)
	}
	return o.inc < p.inc
}

// mongoOptime is the last operation this node applied; zero while the node
// is no member of a set.
func (db *DB) mongoOptime(ctx context.Context) (optime, error) {
	r, err := db.run(ctx, localMongo(), bson.D{{Key: "replSetGetStatus", Value: 1}})
	if err != nil {
		if c := cmdCode(err); c == codeNotYetInitialized || c == codeInvalidReplicaSetConfig {
			return optime{}, nil
		}
		return optime{}, err
	}
	return appliedOptime(r)
}

// appliedOptime reads the applied optime from a replSetGetStatus reply.
func appliedOptime(r bson.M) (optime, error) {
	ap := asM(asM(r["optimes"])["appliedOpTime"])
	ts, ok := ap["ts"].(bson.Timestamp)
	if !ok {
		return optime{}, errors.New("replSetGetStatus: no applied optime")
	}
	return optime{at: time.Unix(int64(ts.T), 0).UTC(), inc: ts.I, term: asInt(ap["t"])}, nil
}

// mongoPromote makes this node the replica set's primary. forced: the peer
// is fenced, so the set is reconfigured to this node alone. Graceful: this
// node becomes a voter, the peer steps down and becomes non-voting.
func (db *DB) mongoPromote(ctx context.Context, forced bool) error {
	self, peer := db.selfMongo(), db.peerMongo()
	h, err := db.hello(ctx, localMongo())
	if err != nil {
		return err
	}
	cfg, err := db.getConfig(ctx, localMongo())
	if cmdCode(err) == codeNotYetInitialized && forced {
		// A single node converted into the first node of a pair (or a
		// node alone that lost its set): its data becomes the set.
		if err := db.initiateAlone(ctx, self); err != nil {
			return err
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("this node is no member of a replica set: %w", err)
	}
	if cfg, err = db.reclaimReleased(ctx, cfg, asBool(h["isWritablePrimary"])); err != nil {
		return err
	}
	if asBool(h["isWritablePrimary"]) {
		pm, _ := memberByHost(cfg, peer)
		if pm == nil || (asInt(pm["votes"]) == 0 && asInt(pm["priority"]) == 0) {
			return nil // already primary and the only voter
		}
	}
	if !asBool(h["isWritablePrimary"]) {
		db.unfreeze(ctx)
	}
	if forced {
		return db.forceAlone(ctx, cfg, self)
	}

	// Graceful: the peer released. Its mongod should answer; if it does
	// not within 10 s, it takes no writes (the peer holds nothing), so the
	// set is reconfigured to this node alone.
	var hp bson.M
	answered, _ := db.poll(ctx, peerWait, func() (bool, error) {
		var err error
		hp, err = db.hello(ctx, peer)
		return err == nil, nil
	})
	if !answered {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		db.log.Warn("the released peer's mongod does not answer: reconfiguring the set to this node alone", "peer", peer, "after", fmt.Sprintf("%ds", peerWait))
		return db.forceAlone(ctx, cfg, self)
	}
	if !asBool(hp["isWritablePrimary"]) {
		// The peer already stepped down (its release ran Demote first):
		// nobody can reconfigure the set normally, and the peer takes no
		// writes. Once this node has applied the peer's last write, the
		// peer stays in the set as a non-voting member and follows on, as
		// MariaDB's released node does; dropping it meant an archive and a
		// full re-seed of the old active after every planned switchover.
		// A node that cannot catch up drops the peer (it re-seeds).
		if db.caughtUpWith(ctx, peer) {
			return db.forceKeepPeer(ctx, cfg, self, peer)
		}
		db.log.Warn("this node did not catch up with the released peer's last write: reconfiguring the set to this node alone", "peer", peer, "after", fmt.Sprintf("%ds", peerWait))
		return db.forceAlone(ctx, cfg, self)
	}
	pcfg, err := db.getConfig(ctx, peer)
	if err != nil {
		return err
	}
	me, i := memberByHost(pcfg, self)
	if me == nil {
		return fmt.Errorf("%s is not a member of the active node's set", self)
	}
	ms := asList(pcfg["members"])
	ms[i] = voter(me, true)
	setMembers(pcfg, ms)
	if err := db.reconfig(ctx, peer, pcfg, false); err != nil {
		return fmt.Errorf("make this node a voter: %w", err)
	}
	_, err = db.run(ctx, peer, bson.D{{Key: "replSetStepDown", Value: 120}, {Key: "secondaryCatchUpPeriodSecs", Value: 15}})
	if err != nil && !isConnErr(err) {
		return fmt.Errorf("the peer's step down: %w", err)
	}
	if err := db.waitWritable(ctx, localMongo()); err != nil {
		return err
	}
	cfg, err = db.getConfig(ctx, localMongo())
	if err != nil {
		return err
	}
	pm, pi := memberByHost(cfg, peer)
	if pm == nil {
		return nil
	}
	ms = asList(cfg["members"])
	ms[pi] = voter(pm, false)
	setMembers(cfg, ms)
	return db.reconfig(ctx, localMongo(), cfg, false)
}

// releaseMongo makes the set this node alone at 127.0.0.1 (dissolve and
// leave). Its config named the pair link's addresses, which go with the
// pair: a client that discovers the set (the API's subscriber store, the
// NFs' default db_uri) found no reachable member, and a node left as a
// secondary had no primary at all. A set never initiated stays as it is.
func (db *DB) releaseMongo(ctx context.Context) error {
	cfg, err := db.getConfig(ctx, localMongo())
	if cmdCode(err) == codeNotYetInitialized {
		return nil
	}
	if err != nil {
		return fmt.Errorf("read the replica set (is mongod running? run this again once it is): %w", err)
	}
	if isReleased(cfg) {
		return db.waitWritable(ctx, localMongo())
	}
	me, _ := memberByHost(cfg, db.selfMongo())
	if me == nil {
		me = bson.M{"_id": 0}
	}
	me["host"] = localMongo()
	setMembers(cfg, []bson.M{voter(me, true)})
	if err := db.reconfig(ctx, localMongo(), cfg, true); err != nil {
		return fmt.Errorf("reconfigure the set to this node alone at %s: %w", localMongo(), err)
	}
	return db.waitWritable(ctx, localMongo())
}

// reclaimReleased gives a released set (this node alone at 127.0.0.1, see
// releaseMongo) its pair-link host again when the node pairs anew, so the
// peer can reach it. It returns the config in force.
func (db *DB) reclaimReleased(ctx context.Context, cfg bson.M, writable bool) (bson.M, error) {
	self := db.selfMongo()
	if me, _ := memberByHost(cfg, self); me != nil || !isReleased(cfg) {
		return cfg, nil
	}
	ms := asList(cfg["members"])
	ms[0]["host"] = self
	setMembers(cfg, []bson.M{voter(ms[0], true)})
	if err := db.reconfig(ctx, localMongo(), cfg, !writable); err != nil {
		return nil, fmt.Errorf("give the released set its pair-link host %s: %w", self, err)
	}
	if err := db.waitWritable(ctx, localMongo()); err != nil {
		return nil, err
	}
	return db.getConfig(ctx, localMongo())
}

// isReleased: the set is this node alone at 127.0.0.1 (releaseMongo).
func isReleased(cfg bson.M) bool {
	ms := asList(cfg["members"])
	return len(ms) == 1 && asStr(ms[0]["host"]) == localMongo()
}

// SetAsideReleased runs on a joining node before its mongod listens on the
// pair link. A copy that a dissolve or a leave released (rs0 alone at
// 127.0.0.1) still carries the pair's set id, and its forced reconfig gave
// it a version that is usually above the active node's. Once the active
// node lists this node, the heartbeats hand that config over and the
// active node installs it. On the lab pair a replace left the active's set
// as 127.0.0.1 alone, and it could not add the peer back. So such a copy
// is set aside first (Archive, which runs only while the peer is the
// writable primary); the active node then adds this node, and it syncs
// from scratch. It returns the archive, or "" when there was nothing to
// set aside.
func (db *DB) SetAsideReleased(ctx context.Context) (string, error) {
	if !db.mongo {
		return "", nil
	}
	cfg, err := db.getConfig(ctx, localMongo())
	// A fresh install runs mongod standalone (NoReplicationEnabled), and a
	// set that was never initiated has no config: neither was released.
	if c := cmdCode(err); c == codeNotYetInitialized || c == codeNoReplicationEnabled {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read the replica set (is mongod running?): %w", err)
	}
	if !isReleased(cfg) {
		return "", nil
	}
	return db.Archive(ctx, "joining a pair: this node's MongoDB was released by an earlier dissolve or leave (rs0 alone at 127.0.0.1); set aside before it listens on the pair link")
}

// initiateAlone turns a standalone mongod into the one-member set rs0 and
// waits until it is the writable primary. The member host is the link
// address, never the default host name.
func (db *DB) initiateAlone(ctx context.Context, self string) error {
	init := bson.D{{Key: "replSetInitiate", Value: bson.M{
		"_id":     ReplSet,
		"members": []any{bson.M{"_id": 0, "host": self, "votes": 1, "priority": 1}},
	}}}
	if _, err := db.run(ctx, localMongo(), init); err != nil {
		return fmt.Errorf("replSetInitiate: %w", err)
	}
	return db.waitWritable(ctx, localMongo())
}

// unfreeze ends this node's stepdown period. A mongod that stepped down
// (replSetStepDown 120 on a release) stands for no election until the
// period ends, so a switchover back within two minutes could not make it
// primary: the promotion timed out and the core stayed down.
func (db *DB) unfreeze(ctx context.Context) {
	if _, err := db.run(ctx, localMongo(), bson.D{{Key: "replSetFreeze", Value: 0}}); err != nil {
		db.log.Warn("replSetFreeze 0 (ending this node's stepdown period)", "err", err)
	}
}

// caughtUpWith polls (peerWait) until this node has applied the last
// operation the (stepped down) peer applied.
func (db *DB) caughtUpWith(ctx context.Context, peer string) bool {
	ok, _ := db.poll(ctx, peerWait, func() (bool, error) {
		r, err := db.run(ctx, peer, bson.D{{Key: "replSetGetStatus", Value: 1}})
		if err != nil {
			return false, nil
		}
		theirs, err := appliedOptime(r)
		if err != nil {
			return false, nil
		}
		mine, err := db.mongoOptime(ctx)
		if err != nil || mine.at.IsZero() {
			return false, nil
		}
		return !mine.before(theirs), nil
	})
	return ok
}

// forceKeepPeer reconfigures the set, with force, to self as its voter and
// the peer as a non-voting member (the standby's place in the set).
func (db *DB) forceKeepPeer(ctx context.Context, cfg bson.M, self, peer string) error {
	me, _ := memberByHost(cfg, self)
	pm, _ := memberByHost(cfg, peer)
	if me == nil || pm == nil {
		return db.forceAlone(ctx, cfg, self)
	}
	setMembers(cfg, []bson.M{voter(me, true), voter(pm, false)})
	if err := db.reconfig(ctx, localMongo(), cfg, true); err != nil {
		return fmt.Errorf("forced reconfig to this node as the voter: %w", err)
	}
	// A set of more than one member waits out the election timeout (10 s)
	// before its only voter stands; a one-member set elects itself at once.
	if _, err := db.run(ctx, localMongo(), bson.D{{Key: "replSetStepUp", Value: 1}}); err != nil {
		db.log.Warn("replSetStepUp after the forced reconfig (the election timeout elects this node)", "err", err)
	}
	return db.waitWritable(ctx, localMongo())
}

// forceAlone reconfigures the set to self alone, as voter, with force.
func (db *DB) forceAlone(ctx context.Context, cfg bson.M, self string) error {
	me, _ := memberByHost(cfg, self)
	if me == nil {
		return fmt.Errorf("%s is not a member of its own replica set config", self)
	}
	setMembers(cfg, []bson.M{voter(me, true)})
	if err := db.reconfig(ctx, localMongo(), cfg, true); err != nil {
		return fmt.Errorf("forced reconfig to this node alone: %w", err)
	}
	return db.waitWritable(ctx, localMongo())
}

// isConnErr is true for a refused or dropped connection (a primary closes
// its connections when it steps down).
func isConnErr(err error) bool {
	if err == nil {
		return false
	}
	var ce *CommandError
	return !errors.As(err, &ce)
}

// mongodCrashed reports whether mongod.service has failed: it exited on a
// crash or an abort and systemd does not start it again. An old active's
// mongod does that after an unplanned failover when it cannot roll back to
// the new primary's history (it held the only vote, so its last writes
// count as committed and MongoDB aborts on an invariant rather than undo
// them); it aborts again on every start.
func (db *DB) mongodCrashed(ctx context.Context) bool {
	return db.d.Host.Systemctl(ctx, "is-failed", mongod) == nil
}

// mongoDemote steps this node down when it is primary. force: the standby is
// non-voting, so no electable secondary exists to wait for. A mongod that
// has crashed takes no writes: it is demoted as it is (Follow then has its
// copy re-seeded).
func (db *DB) mongoDemote(ctx context.Context) error {
	h, err := db.hello(ctx, localMongo())
	if err != nil {
		if isConnErr(err) && db.mongodCrashed(ctx) {
			db.log.Warn("MongoDB is down (mongod.service failed): it takes no writes, there is nothing to step down", "err", err)
			return nil
		}
		return err
	}
	if !asBool(h["isWritablePrimary"]) {
		return nil
	}
	_, err = db.run(ctx, localMongo(), bson.D{{Key: "replSetStepDown", Value: 120}, {Key: "force", Value: true}})
	if err != nil && !isConnErr(err) {
		return err
	}
	ok, err := db.poll(ctx, 10, func() (bool, error) {
		h, err := db.hello(ctx, localMongo())
		if err != nil {
			return false, nil
		}
		return !asBool(h["isWritablePrimary"]), nil
	})
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("still primary after the step down")
	}
	return nil
}

// mongoFollow (standby) checks that this mongod is a healthy member of the
// active node's set. A copy that is primary of its own old set, removed from
// the set, fatally behind or crashed (mongod.service failed) is set aside and replaced by an empty database:
// the active node adds it back and it syncs from scratch.
func (db *DB) mongoFollow(ctx context.Context) error {
	peer := db.peerMongo()
	st, serr := db.run(ctx, localMongo(), bson.D{{Key: "replSetGetStatus", Value: 1}})
	switch c := cmdCode(serr); {
	case c == codeNotYetInitialized:
		return fmt.Errorf("not a member of any replica set yet: %w", ErrNeedsReseed)
	case c == codeInvalidReplicaSetConfig:
		return db.reseedIfPeerPrimary(ctx, peer, "removed from the set")
	case serr != nil && isConnErr(serr) && db.mongodCrashed(ctx):
		return db.reseedIfPeerPrimary(ctx, peer, "mongod.service failed (a copy that cannot roll back to the active node's history aborts on every start)")
	case serr != nil:
		return serr
	}
	if name := asStr(st["set"]); name != ReplSet {
		return db.reseedIfPeerPrimary(ctx, peer, fmt.Sprintf("member of replica set %q", name))
	}
	state := asInt(st["myState"])
	primary := ""
	for _, m := range asList(st["members"]) {
		if asInt(m["state"]) == statePrimary {
			primary = asStr(m["name"])
		}
	}
	switch {
	case state == statePrimary:
		return db.reseedIfPeerPrimary(ctx, peer, "primary of its own old set")
	case state == stateFatal || state == stateRemoved:
		return db.reseedIfPeerPrimary(ctx, peer, "fatal or removed")
	case primary == "":
		return errors.New("the replica set has no primary")
	case primary != peer:
		return db.reseedIfPeerPrimary(ctx, peer, "follows "+primary+", not the peer")
	}
	return nil
}

// reseedIfPeerPrimary: this node's copy cannot follow; it needs a re-seed
// (ErrNeedsReseed: the controller archives it first, Archive moves it
// aside), but only once the peer answers as the writable primary of rs0
// (never with the only good copy at stake).
func (db *DB) reseedIfPeerPrimary(ctx context.Context, peer, why string) error {
	hp, err := db.hello(ctx, peer)
	if err != nil {
		return fmt.Errorf("%s, and the peer does not answer: %w", why, err)
	}
	if !asBool(hp["isWritablePrimary"]) || asStr(hp["setName"]) != ReplSet {
		return fmt.Errorf("%s, but the peer is not the writable primary of %s", why, ReplSet)
	}
	return fmt.Errorf("%s: %w", why, ErrNeedsReseed)
}

// mongoReseed (active) makes sure the peer is a healthy non-voting member:
// when it is not, it is removed from the set and added again, and it then
// initial-syncs on its own.
func (db *DB) mongoReseed(ctx context.Context) error {
	self, peer := db.selfMongo(), db.peerMongo()
	cfg, err := db.getConfig(ctx, localMongo())
	if cmdCode(err) == codeNotYetInitialized {
		if err := db.initiateAlone(ctx, self); err != nil {
			return err
		}
		cfg, err = db.getConfig(ctx, localMongo())
	}
	if err != nil {
		return err
	}
	h, err := db.hello(ctx, localMongo())
	if err != nil {
		return err
	}
	if !asBool(h["isWritablePrimary"]) {
		return errors.New("re-seeding runs on the active node, which is not the primary")
	}
	// A released config (this node alone at 127.0.0.1) cannot take the
	// peer: MongoDB refuses to mix 127.0.0.1 with other hosts. The active
	// node gets one from a dissolve or, through the heartbeats, from a
	// joining peer's released copy. It gets its pair-link host back first.
	if cfg, err = db.reclaimReleased(ctx, cfg, true); err != nil {
		return err
	}
	pm, _ := memberByHost(cfg, peer)
	if pm != nil && asInt(pm["votes"]) == 0 && asInt(pm["priority"]) == 0 {
		st, err := db.run(ctx, localMongo(), bson.D{{Key: "replSetGetStatus", Value: 1}})
		if err != nil {
			return err
		}
		for _, m := range asList(st["members"]) {
			if asStr(m["name"]) != peer {
				continue
			}
			switch s := asInt(m["state"]); {
			case asInt(m["health"]) == 1 && (s == stateSecondary || s == 3 || s == 5 || s == 0):
				return nil // syncing or synced: nothing to redo
			}
		}
	}
	if pm != nil {
		var keep []bson.M
		for _, m := range asList(cfg["members"]) {
			if asStr(m["host"]) != peer {
				keep = append(keep, m)
			}
		}
		setMembers(cfg, keep)
		if err := db.reconfig(ctx, localMongo(), cfg, false); err != nil {
			return fmt.Errorf("remove the peer: %w", err)
		}
		if cfg, err = db.getConfig(ctx, localMongo()); err != nil {
			return err
		}
	}
	var maxID int64
	for _, m := range asList(cfg["members"]) {
		maxID = max(maxID, asInt(m["_id"]))
	}
	ms := append(asList(cfg["members"]), bson.M{"_id": maxID + 1, "host": peer, "votes": 0, "priority": 0})
	setMembers(cfg, ms)
	if err := db.reconfig(ctx, localMongo(), cfg, false); err != nil {
		return fmt.Errorf("add the peer as a non-voting member: %w", err)
	}
	db.log.Info("MongoDB peer added as a non-voting member", "member", strconv.FormatInt(maxID+1, 10))
	return nil
}
