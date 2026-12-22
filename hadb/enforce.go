package hadb

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/Easy5GCore/EasyCore-HA/ha"
)

// Enforce keeps this node's databases in role's mode; the controller calls it
// on every reconcile. MariaDB starts with the HA drop-in's read_only=ON (the
// fail-closed default), so a restart of MariaDB on the active node would
// refuse every write of the API until something turns it off again: the
// active node keeps it OFF, a standby (or a FAULT node that holds nothing)
// keeps it ON. On the active node MongoDB stays the set's writable primary
// and only voter. Only what differs is changed; the result says what.
func (db *DB) Enforce(ctx context.Context, role ha.Role) ([]string, error) {
	var (
		changed []string
		errs    []error
	)
	switch role {
	case ha.RoleActive:
		if did, err := db.mariaReadOnly(ctx, false); err != nil {
			errs = append(errs, fmt.Errorf("mariadb: %w", err))
		} else if did {
			changed = append(changed, "MariaDB read_only turned OFF (it was ON, e.g. after a MariaDB restart)")
		}
		if !db.mongo {
			break
		}
		if what, err := db.mongoKeepPrimary(ctx); err != nil {
			errs = append(errs, fmt.Errorf("mongodb: %w", err))
		} else if what != "" {
			changed = append(changed, what)
		}
	case ha.RoleStandby, ha.RoleFault:
		if did, err := db.mariaReadOnly(ctx, true); err != nil {
			errs = append(errs, fmt.Errorf("mariadb: %w", err))
		} else if did {
			changed = append(changed, "MariaDB read_only turned ON (it was OFF on a node that is not active)")
		}
	}
	return changed, errors.Join(errs...)
}

// mariaReadOnly sets the server's read_only to on when it differs and reports
// whether it changed it. MariaDB has no super_read_only (that is MySQL's).
func (db *DB) mariaReadOnly(ctx context.Context, on bool) (bool, error) {
	rows, err := db.d.Local.Query(ctx, "SELECT @@global.read_only AS ro")
	if err != nil {
		return false, err
	}
	if len(rows) != 1 {
		return false, errors.New("read_only: no answer")
	}
	cur := rows[0]["ro"] == "1" || strings.EqualFold(rows[0]["ro"], "ON")
	if cur == on {
		return false, nil
	}
	stmt := "SET GLOBAL read_only=OFF"
	if on {
		stmt = "SET GLOBAL read_only=ON"
	}
	if err := db.d.Local.Exec(ctx, stmt); err != nil {
		return false, err
	}
	return true, nil
}

// mongoKeepPrimary (active node) keeps this node the writable primary and
// the only voter of rs0. A restarted mongod elects itself again on its own
// (it is the only voter); when it sits as a secondary, replSetStepUp only
// shortens the wait. A standby left voting (an interrupted graceful
// promotion) is made non-voting again with a normal reconfig, which only a
// primary with a majority can make. A mongod still starting (neither
// primary nor secondary) and one that is no member of a set yet are left
// alone; a set in which another member votes is never forced from here
// (that is the failover's job, after fencing).
func (db *DB) mongoKeepPrimary(ctx context.Context) (string, error) {
	h, err := db.hello(ctx, localMongo())
	if err != nil {
		return "", err
	}
	cfg, err := db.getConfig(ctx, localMongo())
	if cmdCode(err) == codeNotYetInitialized {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	self, peer := db.selfMongo(), db.peerMongo()
	me, _ := memberByHost(cfg, self)
	if me == nil {
		return "", fmt.Errorf("%s is not a member of its own replica set config", self)
	}
	if !asBool(h["isWritablePrimary"]) {
		if !asBool(h["secondary"]) {
			return "", nil // starting up or recovering: it elects itself once it can
		}
		for _, m := range asList(cfg["members"]) {
			if asStr(m["host"]) != self && asInt(m["votes"]) > 0 {
				return "", fmt.Errorf("not the writable primary, and %s votes too: not forcing the set from the reconcile", asStr(m["host"]))
			}
		}
		if asInt(me["votes"]) == 0 {
			return "", errors.New("not the writable primary, and this node does not vote")
		}
		if _, err := db.run(ctx, localMongo(), bson.D{{Key: "replSetStepUp", Value: 1}}); err != nil {
			return "", fmt.Errorf("replSetStepUp: %w", err)
		}
		return "MongoDB: this node, the set's only voter, was a secondary: asked it to step up as primary", nil
	}
	pm, i := memberByHost(cfg, peer)
	if pm == nil || (asInt(pm["votes"]) == 0 && asInt(pm["priority"]) == 0) {
		return "", nil
	}
	ms := asList(cfg["members"])
	ms[i] = voter(pm, false)
	setMembers(cfg, ms)
	if err := db.reconfig(ctx, localMongo(), cfg, false); err != nil {
		return "", fmt.Errorf("make the standby non-voting: %w", err)
	}
	return "MongoDB: the standby voted in the set: made non-voting again", nil
}
