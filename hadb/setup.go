package hadb

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"
)

// Paths of the files an HA node renders (the product-named ones are in
// product.go).
const (
	MongodConfPath      = "/etc/mongod.conf"
	mariadbUnit, mongod = "mariadb.service", "mongod.service"
)

// serverID is the MariaDB server_id of a node: a is 1, b is 2.
func (db *DB) serverID() int {
	if db.node.ID == "b" {
		return 2
	}
	return 1
}

// ReplicaNetTimeout (seconds) bounds the replica's connect and read on the
// pair link: a promotion's STOP REPLICA waits for a connect attempt to the
// dead active to time out (T10 on the throwaway pair: 44 s with MariaDB's
// default of 60 s).
const ReplicaNetTimeout = 10

// RenderMariaDBDropIn is the MariaDB configuration of an HA node: binary log
// with GTIDs over the pair link, read-only until the controller promotes the
// node. A single node never gets this file.
func (db *DB) RenderMariaDBDropIn() string {
	var b strings.Builder
	b.WriteString("# Managed by " + display + " high availability: this file is rewritten.\n")
	b.WriteString("# Put local settings in a file that sorts later, such as 80-local.cnf.\n")
	b.WriteString("[mysqld]\n")
	fmt.Fprintf(&b, "server_id = %d\n", db.serverID())
	fmt.Fprintf(&b, "bind-address = 127.0.0.1,%s\n", db.node.Link)
	b.WriteString("log_bin = mariadb-bin\n")
	b.WriteString("binlog_format = ROW\n")
	b.WriteString("gtid_strict_mode = ON\n")
	b.WriteString("log_slave_updates = ON\n")
	b.WriteString("binlog_expire_logs_seconds = 259200\n")
	b.WriteString("sync_binlog = 1\n")
	b.WriteString("innodb_flush_log_at_trx_commit = 1\n")
	b.WriteString("read_only = ON\n")
	// The replica's connect and read timeout (MariaDB's 60 s by default):
	// STOP REPLICA waits for a connect to a dead active, so it bounded a
	// promotion by up to a minute.
	fmt.Fprintf(&b, "slave_net_timeout = %d\n", ReplicaNetTimeout)
	return b.String()
}

// RenderMariaDBReleased is the MariaDB drop-in of a node that left its pair
// (dissolve, leave): the binary log stays (a later pairing goes on from its
// GTIDs), but the node starts writable and binds to localhost only (the
// pair link is gone). Without it a dissolved node came back read-only after
// its next restart: its web UI could not sign anyone in.
func (db *DB) RenderMariaDBReleased() string {
	var b strings.Builder
	b.WriteString("# Written by " + display + " when this node left its high-availability pair.\n")
	b.WriteString("# A new pairing rewrites it; local settings go in a file that sorts later.\n")
	b.WriteString("[mysqld]\n")
	fmt.Fprintf(&b, "server_id = %d\n", db.serverID())
	b.WriteString("bind-address = 127.0.0.1\n")
	b.WriteString("log_bin = mariadb-bin\n")
	b.WriteString("binlog_format = ROW\n")
	b.WriteString("gtid_strict_mode = ON\n")
	b.WriteString("log_slave_updates = ON\n")
	b.WriteString("binlog_expire_logs_seconds = 259200\n")
	b.WriteString("read_only = OFF\n")
	return b.String()
}

// RenderMongodConf is /etc/mongod.conf of an HA node: the packaged settings
// plus the replica set name and the pair link address.
func (db *DB) RenderMongodConf() string {
	var b strings.Builder
	b.WriteString("# Managed by " + display + " (high availability). Do not edit.\n")
	fmt.Fprintf(&b, "storage:\n  dbPath: %s\n\n", db.d.MongoDBPath)
	b.WriteString("systemLog:\n  destination: file\n  logAppend: true\n  path: /var/log/mongodb/mongod.log\n\n")
	fmt.Fprintf(&b, "net:\n  port: %d\n  bindIp: 127.0.0.1,%s\n\n", MongoPort, db.node.Link)
	fmt.Fprintf(&b, "replication:\n  replSetName: %s\n\n", ReplSet)
	b.WriteString("processManagement:\n  timeZoneInfo: /usr/share/zoneinfo\n")
	return b.String()
}

// renderUnitDropIn holds a database unit back until the pair link address
// exists (both servers bind to it).
func (db *DB) renderUnitDropIn() string {
	return fmt.Sprintf(`# Managed by `+display+` (high availability). Do not edit.
[Service]
ExecStartPre=/bin/sh -c 'for i in $(seq 1 60); do ip -4 -o addr show | grep -q " %s/" && exit 0; sleep 1; done; echo "the pair link address %s is not up" >&2; exit 1'
`, db.node.Link, db.node.Link)
}

// Install writes the HA database configuration and restarts the databases
// whose configuration changed. It reports whether anything changed. A single
// node never calls it.
func (db *DB) Install(ctx context.Context) (bool, error) {
	h := db.d.Host
	var changed bool
	write := func(path, content string, mode uint32) (bool, error) {
		c, err := h.WriteFile(path, []byte(content), mode)
		changed = changed || c
		return c, err
	}
	m1, err := write(MariaDBDropInPath, db.RenderMariaDBDropIn(), 0o644)
	if err != nil {
		return false, err
	}
	m2, err := write(MariaDBUnitDropIn, db.renderUnitDropIn(), 0o644)
	if err != nil {
		return false, err
	}
	var g1, g2 bool
	if db.mongo {
		if g1, err = db.installMongodConf(write); err != nil {
			return false, err
		}
		if g2, err = write(MongodUnitDropIn, db.renderUnitDropIn(), 0o644); err != nil {
			return false, err
		}
	}
	if m2 || g2 {
		if err := h.Systemctl(ctx, "daemon-reload", ""); err != nil {
			return changed, err
		}
	}
	if m1 || m2 {
		if err := h.Systemctl(ctx, "restart", mariadbUnit); err != nil {
			return changed, err
		}
	}
	if g1 || g2 {
		if err := h.Systemctl(ctx, "restart", mongod); err != nil {
			return changed, err
		}
	}
	return changed, nil
}

// Release turns this node's databases into a single node's after it left
// its pair (dissolve on the node that stays, leave on the node that goes):
// MariaDB stops replicating, forgets its source and is writable at once and
// at every start; the units no longer wait for the pair link's address
// (they failed after 60 s once ha0 was gone: no database after a reboot);
// mongod.conf no longer binds to that address (mongod would not start).
// The data stays as it is, and so does MongoDB's replica set (the next
// pairing re-seeds the node or adds its peer back). Nothing restarts: the
// files take effect at the next start.
func (db *DB) Release(ctx context.Context) error {
	h := db.d.Host
	if err := db.d.Local.Exec(ctx, "STOP REPLICA", "RESET REPLICA ALL", "SET GLOBAL read_only=OFF"); err != nil {
		return fmt.Errorf("mariadb: %w", err)
	}
	if _, err := h.WriteFile(MariaDBDropInPath, []byte(db.RenderMariaDBReleased()), 0o644); err != nil {
		return err
	}
	if db.mongo {
		if err := db.releaseMongo(ctx); err != nil {
			return fmt.Errorf("mongodb: %w", err)
		}
	}
	// The units' link wait is set aside as *.old (systemd reads *.conf
	// only; a new pairing writes it again), never deleted.
	reload := false
	dropins := []string{MariaDBUnitDropIn}
	if db.mongo {
		dropins = append(dropins, MongodUnitDropIn)
	}
	for _, p := range dropins {
		if h.Exists(p) {
			if err := h.Rename(p, p+".old"); err != nil {
				return err
			}
			reload = true
		}
	}
	if reload {
		if err := h.Systemctl(ctx, "daemon-reload", ""); err != nil {
			return err
		}
	}
	if !db.mongo {
		return nil
	}
	cur, err := h.ReadFile(MongodConfPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	out, changed, err := unbindMongodConf(cur, db.node.Link.String())
	if err != nil || !changed {
		return err
	}
	_, err = h.WriteFile(MongodConfPath, out, 0o644)
	return err
}

// installMongodConf sets the replica set name and the link address in
// /etc/mongod.conf and keeps the operator's other settings; a missing file
// becomes the stock file plus those two settings.
func (db *DB) installMongodConf(write func(string, string, uint32) (bool, error)) (bool, error) {
	cur, err := db.d.Host.ReadFile(MongodConfPath)
	if errors.Is(err, fs.ErrNotExist) {
		return write(MongodConfPath, db.RenderMongodConf(), 0o644)
	}
	if err != nil {
		return false, err
	}
	out, changed, err := mergeMongodConf(cur, db.node.Link.String())
	if err != nil || !changed {
		return false, err
	}
	return write(MongodConfPath, string(out), 0o644)
}

// secretPath is the node-local file of a secret.
func secretPath(name string) string { return filepath.Join(SecretDir, name+".pass") }

// SecretPath is the node-local file of the HA password name (SecretRepl,
// SecretAdmin): the pairing copies both to the other node.
func SecretPath(name string) string { return secretPath(name) }

// secret returns a password from the node-local file, or, when the file is
// missing, from the secret store (and writes the file).
func (db *DB) secret(ctx context.Context, name string) (string, error) {
	b, err := db.d.Host.ReadFile(secretPath(name))
	if err == nil {
		if v := strings.TrimSpace(string(b)); v != "" {
			return v, nil
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	if db.d.Store != nil {
		if v, err := db.d.Store.Get(ctx, "ha."+name); err == nil && v != "" {
			if _, err := db.d.Host.WriteFile(secretPath(name), []byte(v+"\n"), 0o600); err != nil {
				return "", err
			}
			return v, nil
		}
	}
	return "", fmt.Errorf("the HA password %q is missing (%s): pair the nodes again", name, secretPath(name))
}

func newPassword() (string, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// EnsureSecrets creates the replication and admin passwords when this node
// has none (mode 0600 under SecretDir) and records them in the secret store.
// The pairing copies the files to the other node: both nodes must hold the
// same passwords.
func (db *DB) EnsureSecrets(ctx context.Context) error {
	for _, name := range []string{SecretRepl, SecretAdmin} {
		v, err := db.secret(ctx, name)
		if err != nil {
			if v, err = newPassword(); err != nil {
				return err
			}
			if _, err := db.d.Host.WriteFile(secretPath(name), []byte(v+"\n"), 0o600); err != nil {
				return err
			}
		}
		if db.d.Store != nil {
			if _, err := db.d.Store.Put(ctx, "ha."+name, v, display+" high availability: MariaDB "+strings.TrimPrefix(name, "mariadb-")+" password"); err != nil {
				return err
			}
		}
	}
	return nil
}

// ProvisionUsers creates (or updates) the two MariaDB accounts the peer
// uses to reach this node, limited to the peer's link address. They are
// created without binary logging: they exist on each node on their own.
func (db *DB) ProvisionUsers(ctx context.Context) error {
	repl, err := db.secret(ctx, SecretRepl)
	if err != nil {
		return err
	}
	admin, err := db.secret(ctx, SecretAdmin)
	if err != nil {
		return err
	}
	host := sqlQuote(db.node.Peer.Link.String())
	acct := func(user string) string { return sqlQuote(user) + "@" + host }
	grantAdmin := "GRANT ALL PRIVILEGES ON *.* TO " + acct(AdminUser)
	if db.accounts {
		// The re-seed copies the product's accounts to the peer: their
		// grants need the grant option.
		grantAdmin += " WITH GRANT OPTION"
	}
	return db.d.Local.Exec(ctx,
		"SET SESSION sql_log_bin=0",
		"CREATE USER IF NOT EXISTS "+acct(ReplUser)+" IDENTIFIED BY "+sqlQuote(repl),
		"ALTER USER "+acct(ReplUser)+" IDENTIFIED BY "+sqlQuote(repl),
		"GRANT REPLICATION SLAVE ON *.* TO "+acct(ReplUser),
		"CREATE USER IF NOT EXISTS "+acct(AdminUser)+" IDENTIFIED BY "+sqlQuote(admin),
		"ALTER USER "+acct(AdminUser)+" IDENTIFIED BY "+sqlQuote(admin),
		grantAdmin,
	)
}
