package hadb

import (
	"errors"
	"strings"
	"testing"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/Easy5GCore/EasyOpen5GS/internal/ha"
	"github.com/Easy5GCore/EasyOpen5GS/internal/hanode"
)

// primaryAlone answers like a healthy active node A: the writable primary and
// the only voter (B non-voting).
func primaryAlone(addr, name string, _ bson.D) (bson.M, error) {
	switch name {
	case "hello":
		return bson.M{"isWritablePrimary": true, "secondary": false}, nil
	case "replSetGetConfig":
		return cfgReply(4, member(0, hostA, 1), member(1, hostB, 0)), nil
	}
	return nil, errors.New("unexpected " + name)
}

// A MariaDB restarted on the active node comes back with read_only=ON (the
// drop-in's default): Enforce turns it OFF, once; when it is already OFF it
// changes nothing.
func TestEnforceActiveTurnsReadOnlyOff(t *testing.T) {
	r := newRig(t, hanode.A)
	r.mongo.handle = primaryAlone
	r.local.answers["SELECT @@global.read_only"] = []Row{{"ro": "1"}, {"ro": "0"}}
	changed, err := r.db.Enforce(ctx, ha.RoleActive)
	if err != nil {
		t.Fatal(err)
	}
	if len(changed) != 1 || !strings.Contains(changed[0], "read_only turned OFF") {
		t.Fatalf("changed %q", changed)
	}
	if !has(r.local.log, "SET GLOBAL read_only=OFF") || has(r.local.log, "SET GLOBAL read_only=ON") {
		t.Fatalf("statements %v", r.local.log)
	}
	r.local.log = nil
	changed, err = r.db.Enforce(ctx, ha.RoleActive)
	if err != nil || len(changed) != 0 {
		t.Fatalf("second call: changed %q err %v", changed, err)
	}
	if strings.Join(r.local.log, "|") != "SELECT @@global.read_only AS ro" {
		t.Fatalf("second call statements %v: want the check only", r.local.log)
	}
	for _, n := range r.mongo.names() {
		if strings.HasSuffix(n, "replSetReconfig") || strings.HasSuffix(n, "replSetStepUp") {
			t.Fatalf("mongo calls %v on a healthy primary", r.mongo.names())
		}
	}
}

// A standby (and a FAULT node that holds nothing) is kept read-only; MongoDB
// is left to Follow.
func TestEnforceStandbyKeepsReadOnly(t *testing.T) {
	for _, role := range []ha.Role{ha.RoleStandby, ha.RoleFault} {
		r := newRig(t, hanode.B)
		r.mongo.handle = func(_, name string, _ bson.D) (bson.M, error) {
			return nil, errors.New("unexpected " + name)
		}
		r.local.answers["SELECT @@global.read_only"] = []Row{{"ro": "0"}}
		changed, err := r.db.Enforce(ctx, role)
		if err != nil || len(changed) != 1 || !strings.Contains(changed[0], "read_only turned ON") {
			t.Fatalf("%s: changed %q err %v", role, changed, err)
		}
		if !has(r.local.log, "SET GLOBAL read_only=ON") || len(r.mongo.calls) != 0 {
			t.Fatalf("%s: statements %v mongo %v", role, r.local.log, r.mongo.names())
		}
	}
	// Transitions are the controller's: nothing is enforced while promoting
	// or demoting.
	r := newRig(t, hanode.B)
	for _, role := range []ha.Role{ha.RolePromoting, ha.RoleDemoting} {
		if changed, err := r.db.Enforce(ctx, role); err != nil || len(changed) != 0 || len(r.local.log) != 0 {
			t.Fatalf("%s: changed %q err %v statements %v", role, changed, err, r.local.log)
		}
	}
}

// MongoDB on the active node: a restarted mongod that sits as a secondary
// while it is the only voter is asked to step up; one still starting is left
// alone; a set in which the standby votes too is never forced, but a primary
// makes such a standby non-voting again.
func TestEnforceActiveMongo(t *testing.T) {
	r := newRig(t, hanode.A)
	r.local.answers["SELECT @@global.read_only"] = []Row{{"ro": "0"}}

	// A secondary, the only voter: replSetStepUp.
	r.mongo.handle = func(_, name string, _ bson.D) (bson.M, error) {
		switch name {
		case "hello":
			return bson.M{"isWritablePrimary": false, "secondary": true}, nil
		case "replSetGetConfig":
			return cfgReply(4, member(0, hostA, 1), member(1, hostB, 0)), nil
		case "replSetStepUp":
			return bson.M{"ok": 1}, nil
		}
		return nil, errors.New("unexpected " + name)
	}
	changed, err := r.db.Enforce(ctx, ha.RoleActive)
	if err != nil || len(changed) != 1 || !strings.Contains(changed[0], "step up") {
		t.Fatalf("secondary: changed %q err %v", changed, err)
	}

	// Still starting (neither primary nor secondary): nothing.
	r.mongo.calls = nil
	r.mongo.handle = func(_, name string, _ bson.D) (bson.M, error) {
		switch name {
		case "hello":
			return bson.M{"isWritablePrimary": false, "secondary": false}, nil
		case "replSetGetConfig":
			return cfgReply(4, member(0, hostA, 1), member(1, hostB, 0)), nil
		}
		return nil, errors.New("unexpected " + name)
	}
	if changed, err := r.db.Enforce(ctx, ha.RoleActive); err != nil || len(changed) != 0 {
		t.Fatalf("starting: changed %q err %v", changed, err)
	}

	// A secondary while the standby votes too: an error, no step up, no
	// forced reconfig.
	r.mongo.calls = nil
	r.mongo.handle = func(_, name string, _ bson.D) (bson.M, error) {
		switch name {
		case "hello":
			return bson.M{"isWritablePrimary": false, "secondary": true}, nil
		case "replSetGetConfig":
			return cfgReply(4, member(0, hostA, 1), member(1, hostB, 1)), nil
		}
		return nil, errors.New("unexpected " + name)
	}
	if _, err := r.db.Enforce(ctx, ha.RoleActive); err == nil || !strings.Contains(err.Error(), "votes too") {
		t.Fatalf("two voters: err %v", err)
	}
	for _, n := range r.mongo.names() {
		if strings.HasSuffix(n, "replSetStepUp") || strings.HasSuffix(n, "replSetReconfig") {
			t.Fatalf("calls %v: the set must not be forced from the reconcile", r.mongo.names())
		}
	}

	// The primary while the standby votes: a normal reconfig makes it
	// non-voting.
	r.mongo.calls = nil
	r.mongo.handle = func(_, name string, _ bson.D) (bson.M, error) {
		switch name {
		case "hello":
			return bson.M{"isWritablePrimary": true}, nil
		case "replSetGetConfig":
			return cfgReply(4, member(0, hostA, 1), member(1, hostB, 1)), nil
		case "replSetReconfig":
			return bson.M{"ok": 1}, nil
		}
		return nil, errors.New("unexpected " + name)
	}
	changed, err = r.db.Enforce(ctx, ha.RoleActive)
	if err != nil || len(changed) != 1 || !strings.Contains(changed[0], "non-voting") {
		t.Fatalf("voting standby: changed %q err %v", changed, err)
	}
	c, cfg := lastReconfig(t, r.mongo)
	if isForce(c) || c.addr != local {
		t.Fatalf("reconfig force=%t addr=%s", isForce(c), c.addr)
	}
	for _, m := range asList(cfg["members"]) {
		if m["host"] == hostB && (asInt(m["votes"]) != 0 || asInt(m["priority"]) != 0) {
			t.Fatalf("standby still votes: %v", m)
		}
	}

	// A standalone mongod (no set yet): left alone.
	r.mongo.calls = nil
	r.mongo.handle = func(_, name string, _ bson.D) (bson.M, error) {
		switch name {
		case "hello":
			return bson.M{"isWritablePrimary": true}, nil
		case "replSetGetConfig":
			return nil, &CommandError{Code: codeNotYetInitialized, Name: "NotYetInitialized"}
		}
		return nil, errors.New("unexpected " + name)
	}
	if changed, err := r.db.Enforce(ctx, ha.RoleActive); err != nil || len(changed) != 0 {
		t.Fatalf("standalone: changed %q err %v", changed, err)
	}
}
