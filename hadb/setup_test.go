package hadb

import (
	"strings"
	"testing"

	"github.com/Easy5GCore/EasyOpen5GS/internal/hanode"
)

func TestRenderMariaDBDropIn(t *testing.T) {
	a := newRig(t, hanode.A).db.RenderMariaDBDropIn()
	b := newRig(t, hanode.B).db.RenderMariaDBDropIn()
	wantA := `# Managed by EasyOpen5GS (high availability). Do not edit.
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
