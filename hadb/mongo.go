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

// mongoOptime is the time of the last operation this node applied; zero
// while the node is no member of a set.
func (db *DB) mongoOptime(ctx context.Context) (time.Time, error) {
	r, err := db.run(ctx, localMongo(), bson.D{{Key: "replSetGetStatus", Value: 1}})
	if err != nil {
		if c := cmdCode(err); c == codeNotYetInitialized || c == codeInvalidReplicaSetConfig {
			return time.Time{}, nil
		}
		return time.Time{}, err
	}
	ts, ok := asM(asM(r["optimes"])["appliedOpTime"])["ts"].(bson.Timestamp)
	if !ok {
		return time.Time{}, errors.New("replSetGetStatus: no applied optime")
	}
	return time.Unix(int64(ts.T), 0).UTC(), nil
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
	if asBool(h["isWritablePrimary"]) {
		pm, _ := memberByHost(cfg, peer)
		if pm == nil || (asInt(pm["votes"]) == 0 && asInt(pm["priority"]) == 0) {
			return nil // already primary and the only voter
		}
	}
	if forced {
		return db.forceAlone(ctx, cfg, self)
	}

	hp, perr := db.hello(ctx, peer)
	if perr != nil {
		return fmt.Errorf("graceful promotion needs the peer: %w", perr)
	}
	if !asBool(hp["isWritablePrimary"]) {
		// The peer already stepped down (Demote ran first): nobody can
		// reconfigure the set normally, and the peer takes no writes.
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

// mongoDemote steps this node down when it is primary. force: the standby is
// non-voting, so no electable secondary exists to wait for.
func (db *DB) mongoDemote(ctx context.Context) error {
	h, err := db.hello(ctx, localMongo())
	if err != nil {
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
// the set or fatally behind is set aside and replaced by an empty database:
// the active node adds it back and it syncs from scratch.
func (db *DB) mongoFollow(ctx context.Context) error {
	peer := db.peerMongo()
	st, serr := db.run(ctx, localMongo(), bson.D{{Key: "replSetGetStatus", Value: 1}})
	switch c := cmdCode(serr); {
	case c == codeNotYetInitialized:
		return fmt.Errorf("not a member of any replica set yet: %w", ErrNeedsReseed)
	case c == codeInvalidReplicaSetConfig:
		return db.wipeIfPeerPrimary(ctx, peer, "removed from the set")
	case serr != nil:
		return serr
	}
	if name := asStr(st["set"]); name != ReplSet {
		return db.wipeIfPeerPrimary(ctx, peer, fmt.Sprintf("member of replica set %q", name))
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
		return db.wipeIfPeerPrimary(ctx, peer, "primary of its own old set")
	case state == stateFatal || state == stateRemoved:
		return db.wipeIfPeerPrimary(ctx, peer, "fatal or removed")
	case primary == "":
		return errors.New("the replica set has no primary")
	case primary != peer:
		return db.wipeIfPeerPrimary(ctx, peer, "follows "+primary+", not the peer")
	}
	return nil
}

// wipeIfPeerPrimary replaces this node's data with an empty database, but
// only after the peer answers as the writable primary of rs0 (never with the
// only good copy at stake).
func (db *DB) wipeIfPeerPrimary(ctx context.Context, peer, why string) error {
	hp, err := db.hello(ctx, peer)
	if err != nil {
		return fmt.Errorf("%s, and the peer does not answer: %w", why, err)
	}
	if !asBool(hp["isWritablePrimary"]) || asStr(hp["setName"]) != ReplSet {
		return fmt.Errorf("%s, but the peer is not the writable primary of %s", why, ReplSet)
	}
	db.log.Warn("setting the MongoDB data aside: it cannot follow the active node", "reason", why)
	if err := db.wipeMongo(ctx); err != nil {
		return err
	}
	return fmt.Errorf("%s: data set aside: %w", why, ErrNeedsReseed)
}

// wipeMongo stops mongod, moves its data directory to <dbPath>.old (keeping
// that one copy only) and starts mongod on an empty directory.
func (db *DB) wipeMongo(ctx context.Context) error {
	h, path := db.d.Host, db.d.MongoDBPath
	old := path + ".old"
	if err := h.Systemctl(ctx, "stop", "mongod.service"); err != nil {
		return err
	}
	if h.Exists(old) {
		if err := h.RemoveAll(old); err != nil {
			return err
		}
	}
	if err := h.Rename(path, old); err != nil {
		return err
	}
	if err := h.MkdirLike(path, old); err != nil {
		return err
	}
	if err := h.Systemctl(ctx, "start", "mongod.service"); err != nil {
		return err
	}
	ok, err := db.poll(ctx, waitReplica, func() (bool, error) {
		_, err := db.hello(ctx, localMongo())
		return err == nil, nil
	})
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("mongod does not answer after the restart on an empty directory")
	}
	return nil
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
