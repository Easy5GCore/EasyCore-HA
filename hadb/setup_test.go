package hadb

import (
	"errors"
	"strings"
	"testing"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/Easy5GCore/EasyOpen5GS/internal/hanode"
)

func TestRenderMariaDBDropIn(t *testing.T) {
	a := newRig(t, hanode.A).db.RenderMariaDBDropIn()
	b := newRig(t, hanode.B).db.RenderMariaDBDropIn()
	wantA := `# Managed by EasyOpen5GS high availability: this file is rewritten.
# Put local settings in a file that sorts later, such as 80-local.cnf.
[mysqld]
server_id = 1
bind-address = 127.0.0.1,192.0.2.1
log_bin = mariadb-bin
binlog_format = ROW
gtid_strict_mode = ON
log_slave_updates = ON
binlog_expire_logs_seconds = 259200
sync_binlog = 1
innodb_flush_log_at_trx_commit = 1
read_only = ON
slave_net_timeout = 10
`
	if a != wantA {
		t.Errorf("node a:\n%s", a)
	}
	if !strings.Contains(b, "server_id = 2\n") || !strings.Contains(b, "bind-address = 127.0.0.1,192.0.2.2\n") {
		t.Errorf("node b:\n%s", b)
	}
}

func TestRenderMongodConf(t *testing.T) {
	got := newRig(t, hanode.B).db.RenderMongodConf()
	want := `# Managed by EasyOpen5GS (high availability). Do not edit.
storage:
  dbPath: /var/lib/mongodb

systemLog:
  destination: file
  logAppend: true
  path: /var/log/mongodb/mongod.log

net:
  port: 27017
  bindIp: 127.0.0.1,192.0.2.2

replication:
  replSetName: rs0

processManagement:
  timeZoneInfo: /usr/share/zoneinfo
`
	if got != want {
		t.Errorf("mongod.conf:\n%s", got)
	}
}

func TestInstallIdempotent(t *testing.T) {
	r := newRig(t, hanode.A)
	changed, err := r.db.Install(ctx)
	if err != nil || !changed {
		t.Fatalf("%v %t", err, changed)
	}
	want := "systemctl daemon-reload |systemctl restart mariadb.service|systemctl restart mongod.service"
	var sc []string
	for _, l := range r.host.log {
		if strings.HasPrefix(l, "systemctl") {
			sc = append(sc, l)
		}
	}
	if strings.Join(sc, "|") != want {
		t.Errorf("units %q", sc)
	}
	r.host.log = nil
	changed, err = r.db.Install(ctx)
	if err != nil || changed || len(r.host.log) != 0 {
		t.Errorf("second run: %v %t %q", err, changed, r.host.log)
	}
	if !strings.Contains(string(r.host.files[MariaDBUnitDropIn]), `" 192.0.2.1/"`) {
		t.Errorf("link wait drop-in: %s", r.host.files[MariaDBUnitDropIn])
	}
}

func TestEnsureSecretsAndUsers(t *testing.T) {
	r := newRig(t, hanode.A)
	r.host.files = map[string][]byte{}
	store := fakeStore{}
	r.db.d.Store = store
	if err := r.db.EnsureSecrets(ctx); err != nil {
		t.Fatal(err)
	}
	repl := strings.TrimSpace(string(r.host.files[secretPath(SecretRepl)]))
	admin := strings.TrimSpace(string(r.host.files[secretPath(SecretAdmin)]))
	if len(repl) != 48 || len(admin) != 48 || repl == admin || store["ha.mariadb-repl"] != repl || store["ha.mariadb-admin"] != admin {
		t.Fatal("secrets are not 48 hex characters, distinct and stored")
	}
	if err := r.db.EnsureSecrets(ctx); err != nil || strings.TrimSpace(string(r.host.files[secretPath(SecretRepl)])) != repl {
		t.Fatal("secrets changed")
	}
	if err := r.db.ProvisionUsers(ctx); err != nil {
		t.Fatal(err)
	}
	if r.local.log[0] != "SET SESSION sql_log_bin=0" || !has(r.local.log, "GRANT REPLICATION SLAVE ON *.* TO 'ha_repl'@'192.0.2.2'") ||
		!has(r.local.log, "GRANT ALL PRIVILEGES ON *.* TO 'ha_admin'@'192.0.2.2'") {
		t.Errorf("users %q", r.local.log)
	}
	// A node without the file takes the secret from the store.
	r2 := newRig(t, hanode.B)
	r2.host.files = map[string][]byte{}
	r2.db.d.Store = store
	if v, err := r2.db.secret(ctx, SecretAdmin); err != nil || v != admin {
		t.Error("the secret is not restored from the store")
	}
	if string(r2.host.files[secretPath(SecretAdmin)]) != admin+"\n" {
		t.Error("the restored secret is written to the node-local file")
	}
	r3 := newRig(t, hanode.B)
	r3.host.files = map[string][]byte{}
	if _, err := r3.db.secret(ctx, SecretAdmin); err == nil {
		t.Error("a missing secret must be an error")
	}
}

const operatorConf = `# local tuning
storage:
  dbPath: /var/lib/mongodb
  wiredTiger:
    engineConfig:
      cacheSizeGB: 2   # keep small

net:
  port: 27017
  bindIp: 127.0.0.1,198.51.100.5

operationProfiling:
  mode: slowOp
`

func TestInstallKeepsOperatorMongodConf(t *testing.T) {
	r := newRig(t, hanode.A)
	r.host.files[MongodConfPath] = []byte(operatorConf)
	if _, err := r.db.Install(ctx); err != nil {
		t.Fatal(err)
	}
	got := string(r.host.files[MongodConfPath])
	for _, keep := range []string{"# local tuning", "cacheSizeGB: 2", "# keep small", "operationProfiling:", "mode: slowOp", "port: 27017", "bindIp: 127.0.0.1,198.51.100.5,192.0.2.1", "replSetName: rs0"} {
		if !strings.Contains(got, keep) {
			t.Errorf("lost %q:\n%s", keep, got)
		}
	}
	r.host.log = nil
	if changed, err := r.db.Install(ctx); err != nil || changed || has(r.host.log, "write "+MongodConfPath) {
		t.Errorf("second run: %v %t %q", err, changed, r.host.log)
	}
}

func TestInstallMongodConfConflict(t *testing.T) {
	r := newRig(t, hanode.A)
	r.host.files[MongodConfPath] = []byte("replication:\n  replSetName: other\n")
	if _, err := r.db.Install(ctx); err == nil || !strings.Contains(err.Error(), "other") {
		t.Fatalf("want a conflict error, got %v", err)
	}
	if string(r.host.files[MongodConfPath]) != "replication:\n  replSetName: other\n" {
		t.Error("the file was changed")
	}
}

func TestInstallMongodConfSectionsMissing(t *testing.T) {
	r := newRig(t, hanode.B)
	r.host.files[MongodConfPath] = []byte("storage:\n  dbPath: /data\n")
	if _, err := r.db.Install(ctx); err != nil {
		t.Fatal(err)
	}
	got := string(r.host.files[MongodConfPath])
	for _, w := range []string{"dbPath: /data", "bindIp: 127.0.0.1,192.0.2.2", "replSetName: rs0"} {
		if !strings.Contains(got, w) {
			t.Errorf("missing %q:\n%s", w, got)
		}
	}
}

// A node that left its pair: MariaDB stops replicating and is writable now
// and at every start, the units no longer wait for the pair link, and
// mongod.conf no longer binds to its address. Run twice, it changes
// nothing more.
func TestRelease(t *testing.T) {
	r := newRig(t, hanode.B)
	r.host.files[MongodConfPath] = []byte(operatorConf)
	if _, err := r.db.Install(ctx); err != nil {
		t.Fatal(err)
	}
	r.host.exist[MariaDBUnitDropIn], r.host.exist[MongodUnitDropIn] = true, true
	r.host.log, r.local.log = nil, nil
	// Node b left as a secondary of the pair's set: the set becomes this
	// node alone at 127.0.0.1 (seen live: a dissolved node's API could not
	// reach MongoDB, its set still named the pair link's addresses).
	primary := false
	cur := cfgReply(9, member(0, hostA, 1), member(1, hostB, 0))
	r.mongo.handle = func(addr, name string, cmd bson.D) (bson.M, error) {
		switch name {
		case "hello":
			return bson.M{"isWritablePrimary": primary}, nil
		case "replSetGetConfig":
			return cur, nil
		case "replSetReconfig":
			primary = true
			cur = bson.M{"config": cmd[0].Value}
			return bson.M{"ok": 1}, nil
		}
		return nil, errors.New("unexpected " + name)
	}
	if err := r.db.Release(ctx); err != nil {
		t.Fatal(err)
	}
	c, cfg := lastReconfig(t, r.mongo)
	if ms := asList(cfg["members"]); c.addr != local || !isForce(c) || len(ms) != 1 || ms[0]["host"] != local || asInt(ms[0]["_id"]) != 1 || asInt(ms[0]["votes"]) != 1 {
		t.Errorf("mongo release reconfig %v force=%t", cfg, isForce(c))
	}
	if got := strings.Join(r.local.log, "|"); got != "STOP REPLICA|RESET REPLICA ALL|SET GLOBAL read_only=OFF" {
		t.Errorf("mariadb %q", got)
	}
	cnf := string(r.host.files[MariaDBDropInPath])
	if strings.Contains(cnf, "read_only = ON") || !strings.Contains(cnf, "read_only = OFF") || !strings.Contains(cnf, "bind-address = 127.0.0.1\n") || strings.Contains(cnf, "192.0.2.") {
		t.Errorf("mariadb drop-in:\n%s", cnf)
	}
	conf := string(r.host.files[MongodConfPath])
	if !strings.Contains(conf, "bindIp: 127.0.0.1,198.51.100.5\n") || !strings.Contains(conf, "# local tuning") || !strings.Contains(conf, "replSetName: rs0") {
		t.Errorf("mongod.conf:\n%s", conf)
	}
	for _, want := range []string{"rename " + MariaDBUnitDropIn + " " + MariaDBUnitDropIn + ".old", "rename " + MongodUnitDropIn + " " + MongodUnitDropIn + ".old", "systemctl daemon-reload "} {
		if !has(r.host.log, want) {
			t.Errorf("missing %q in %q", want, r.host.log)
		}
	}
	for _, l := range r.host.log {
		if strings.HasPrefix(l, "systemctl restart") {
			t.Errorf("a release restarts nothing: %q", l)
		}
	}
	r.host.exist = map[string]bool{}
	r.host.log = nil
	if err := r.db.Release(ctx); err != nil || len(r.host.log) != 0 {
		t.Errorf("second run: %v %q", err, r.host.log)
	}
	// Again: nothing more to reconfigure.
	r.mongo.calls = nil
	if err := r.db.Release(ctx); err != nil {
		t.Fatal(err)
	}
	for _, n := range r.mongo.names() {
		if strings.HasSuffix(n, "replSetReconfig") {
			t.Error("a second release reconfigured the set again")
		}
	}
}
