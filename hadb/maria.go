package hadb

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// sqlQuote makes s a SQL string literal.

// setReplicaNetTimeout applies ReplicaNetTimeout before a replica starts (a
// node whose server predates the drop-in setting gets it without a restart).
var setReplicaNetTimeout = fmt.Sprintf("SET GLOBAL slave_net_timeout=%d", ReplicaNetTimeout)

func sqlQuote(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `'`, `\'`, "\x00", `\0`, "\n", `\n`, "\r", `\r`, "\x1a", `\Z`)
	return "'" + r.Replace(s) + "'"
}

// replicaStatus is the part of SHOW REPLICA STATUS the package reads; ok is
// false when the server is not configured as a replica.
type replicaStatus struct {
	ok                     bool
	io, sql                bool
	masterHost             string
	gtidIOPos              string
	ioErrno                string
	lastIOError, lastSQLEr string
}

func (db *DB) replicaStatus(ctx context.Context, s SQL) (replicaStatus, error) {
	rows, err := s.Query(ctx, "SHOW REPLICA STATUS")
	if err != nil {
		return replicaStatus{}, err
	}
	if len(rows) == 0 {
		return replicaStatus{}, nil
	}
	r := rows[0]
	return replicaStatus{
		ok: true, io: r["Slave_IO_Running"] == "Yes", sql: r["Slave_SQL_Running"] == "Yes",
		masterHost: r["Master_Host"], gtidIOPos: r["Gtid_IO_Pos"], ioErrno: r["Last_IO_Errno"],
		lastIOError: r["Last_IO_Error"], lastSQLEr: r["Last_SQL_Error"],
	}, nil
}

func (db *DB) mariaPosition(ctx context.Context) (string, error) {
	rows, err := db.d.Local.Query(ctx, "SELECT @@global.gtid_current_pos AS pos")
	if err != nil {
		return "", err
	}
	if len(rows) != 1 {
		return "", errors.New("gtid_current_pos: no answer")
	}
	return rows[0]["pos"], nil
}

// mariaPromote waits until everything the replica received is applied, stops
// replication and turns the server writable. A graceful promotion fails when
// the relay log is not applied in time; a forced one (the peer is fenced, so
// nothing more will arrive) goes on with what it has.
func (db *DB) mariaPromote(ctx context.Context, forced bool) error {
	st, err := db.replicaStatus(ctx, db.d.Local)
	if err != nil {
		return err
	}
	stmts := []string{}
	if st.ok {
		if st.gtidIOPos != "" {
			rows, err := db.d.Local.Query(ctx, fmt.Sprintf("SELECT MASTER_GTID_WAIT(%s, %d) AS r", sqlQuote(st.gtidIOPos), gtidWaitSecs))
			if err != nil {
				return err
			}
			if len(rows) != 1 || rows[0]["r"] != "0" {
				if !forced {
					return fmt.Errorf("the relay log up to %s is not applied after %ds", st.gtidIOPos, gtidWaitSecs)
				}
				db.log.Warn("promoting with an unapplied relay log: the peer is fenced", "received", st.gtidIOPos)
			}
		}
		stmts = append(stmts, "STOP REPLICA", "RESET REPLICA ALL")
	}
	stmts = append(stmts, "SET GLOBAL read_only=OFF")
	return db.d.Local.Exec(ctx, stmts...)
}

func (db *DB) mariaDemote(ctx context.Context) error {
	return db.d.Local.Exec(ctx, "SET GLOBAL read_only=ON")
}

// mariaFollow (standby) reports whether this server replicates from the
// peer, and starts a stopped replication thread once.
func (db *DB) mariaFollow(ctx context.Context) error {
	if err := db.d.Local.Exec(ctx, "SET GLOBAL read_only=ON"); err != nil {
		return err
	}
	st, err := db.replicaStatus(ctx, db.d.Local)
	if err != nil {
		return err
	}
	if !st.ok {
		return db.mariaRejoin(ctx)
	}
	if st.masterHost != db.node.Peer.Link.String() {
		return fmt.Errorf("replicates from %q, not the peer: %w", st.masterHost, ErrNeedsReseed)
	}
	if st.sql && st.io {
		return nil
	}
	if !st.sql && st.lastSQLEr != "" {
		return fmt.Errorf("the SQL thread stopped (%s): %w", st.lastSQLEr, ErrNeedsReseed)
	}
	if err := db.d.Local.Exec(ctx, "START REPLICA"); err != nil {
		return err
	}
	st, err = db.replicaStatus(ctx, db.d.Local)
	if err != nil {
		return err
	}
	if st.sql && st.io {
		return nil
	}
	// 1236: the master cannot serve the position (the copies diverged).
	if st.ioErrno == "1236" {
		return fmt.Errorf("the peer cannot serve this position (%s): %w", st.lastIOError, ErrNeedsReseed)
	}
	return fmt.Errorf("replication is not running (io=%t sql=%t): %s", st.io, st.sql, strings.TrimSpace(st.lastIOError+" "+st.lastSQLEr))
}

// mariaRejoin (standby without replication: a node that released, or was
// the active before a failover) replicates from the active peer from where
// its own data ends, if that is a prefix of the peer's history. Errant
// transactions (written here, never on the peer: a failover lost them) mean
// a re-seed; so does a position the peer cannot serve.
func (db *DB) mariaRejoin(ctx context.Context) error {
	admin, err := db.secret(ctx, SecretAdmin)
	if err != nil {
		return err
	}
	repl, err := db.secret(ctx, SecretRepl)
	if err != nil {
		return err
	}
	peer, err := db.d.Peer(ctx, admin)
	if err != nil {
		return err
	}
	defer peer.Close()
	state := func(s SQL) (string, error) {
		rows, err := s.Query(ctx, "SELECT @@global.gtid_binlog_state AS st")
		if err != nil {
			return "", err
		}
		if len(rows) != 1 {
			return "", errors.New("gtid_binlog_state: no answer")
		}
		return rows[0]["st"], nil
	}
	mine, err := state(db.d.Local)
	if err != nil {
		return err
	}
	theirs, err := state(peer)
	if err != nil {
		return fmt.Errorf("peer: %w", err)
	}
	bad, err := ErrantGTIDs(mine, theirs)
	if err != nil {
		return err
	}
	if len(bad) > 0 {
		return fmt.Errorf("this node has transactions the active node never had (%s): %w", strings.Join(bad, ","), ErrNeedsReseed)
	}
	change := fmt.Sprintf("CHANGE MASTER TO MASTER_HOST=%s, MASTER_PORT=%d, MASTER_USER=%s, MASTER_PASSWORD=%s, MASTER_USE_GTID=current_pos, MASTER_CONNECT_RETRY=5",
		sqlQuote(db.node.Peer.Link.String()), MariaDBPort, sqlQuote(ReplUser), sqlQuote(repl))
	if err := db.d.Local.Exec(ctx, setReplicaNetTimeout, change, "START REPLICA"); err != nil {
		return err
	}
	var last replicaStatus
	ok, err := db.poll(ctx, rejoinWait, func() (bool, error) {
		st, err := db.replicaStatus(ctx, db.d.Local)
		last = st
		return st.ok && ((st.io && st.sql) || st.ioErrno == "1236"), err
	})
	if err != nil {
		return err
	}
	switch {
	case ok && last.ioErrno == "1236":
		return fmt.Errorf("the peer cannot serve this node's position (%s): %w", last.lastIOError, ErrNeedsReseed)
	case !ok:
		return fmt.Errorf("replication from the peer did not start: %s", strings.TrimSpace(last.lastIOError+" "+last.lastSQLEr))
	}
	db.log.Info("MariaDB replicates from the active peer again (rejoined from its own position)")
	return nil
}

// mariaReseed streams a consistent dump of the app database into the peer and
// starts replication from the GTID the dump ends at.
func (db *DB) mariaReseed(ctx context.Context) error {
	admin, err := db.secret(ctx, SecretAdmin)
	if err != nil {
		return err
	}
	repl, err := db.secret(ctx, SecretRepl)
	if err != nil {
		return err
	}
	// What is dumped is known before the peer is touched.
	dbs, err := db.dumpDatabases(ctx)
	if err != nil {
		return err
	}
	peer, err := db.d.Peer(ctx, admin)
	if err != nil {
		return err
	}
	defer peer.Close()

	if st, err := db.replicaStatus(ctx, peer); err != nil {
		return fmt.Errorf("peer: %w", err)
	} else if st.ok && st.io && st.sql && st.masterHost == db.node.Link.String() {
		return nil // already replicating from this node
	}
	// The pair's GTID history goes with the dump, not only the last
	// position: the peer's binlog state starts as this node's. Without it,
	// a re-seeded node lost the record of the transactions it had written
	// itself as the active node (0-2-N on node b). At the next switchover
	// the old active, now the standby, still had them, so its copy looked
	// errant and was archived and re-seeded for nothing (lab pair, the
	// first switchover after a replace).
	rows, err := db.d.Local.Query(ctx, "SELECT @@global.gtid_binlog_state AS st")
	if err != nil {
		return fmt.Errorf("gtid_binlog_state: %w", err)
	}
	history := ""
	if len(rows) == 1 {
		history = strings.TrimSpace(rows[0]["st"])
	}
	// An empty position and no binlog: the dump brings the position.
	prelude := []string{"STOP REPLICA", "RESET REPLICA ALL", "RESET MASTER", "SET GLOBAL gtid_slave_pos=''"}
	if history != "" {
		prelude = append(prelude, "SET GLOBAL gtid_binlog_state="+sqlQuote(history))
	}
	if err := peer.Exec(ctx, prelude...); err != nil {
		return fmt.Errorf("peer: %w", err)
	}
	dump := Command{Name: "mariadb-dump", Args: []string{
		"--socket=/run/mysqld/mysqld.sock", "--user=root",
		"--single-transaction", "--gtid", "--master-data=1",
		"--add-drop-database", "--routines", "--events", "--triggers", "--hex-blob",
		"--databases",
	}}
	dump.Args = append(dump.Args, dbs...)
	load := Command{Name: "mariadb", Args: []string{
		"--host=" + db.node.Peer.Link.String(), fmt.Sprintf("--port=%d", MariaDBPort), "--user=" + AdminUser,
		"--init-command=SET SESSION sql_log_bin=0",
	}, Env: []string{"MYSQL_PWD=" + admin}}
	if err := db.d.Host.Pipe(ctx, dump, load); err != nil {
		return fmt.Errorf("dump into the peer: %w", err)
	}
	if db.accounts {
		if err := db.copyAccounts(ctx, peer, dbs); err != nil {
			return fmt.Errorf("copy the accounts of %s to the peer: %w", strings.Join(dbs, ", "), err)
		}
	}
	change := fmt.Sprintf("CHANGE MASTER TO MASTER_HOST=%s, MASTER_PORT=%d, MASTER_USER=%s, MASTER_PASSWORD=%s, MASTER_USE_GTID=slave_pos, MASTER_CONNECT_RETRY=5",
		sqlQuote(db.node.Link.String()), MariaDBPort, sqlQuote(ReplUser), sqlQuote(repl))
	if err := peer.Exec(ctx, setReplicaNetTimeout, change, "START REPLICA", "SET GLOBAL read_only=ON"); err != nil {
		return fmt.Errorf("peer: %w", err)
	}
	ok, err := db.poll(ctx, waitReplica, func() (bool, error) {
		st, err := db.replicaStatus(ctx, peer)
		return st.ok && st.io && st.sql, err
	})
	if err != nil {
		return fmt.Errorf("peer: %w", err)
	}
	if !ok {
		return errors.New("the peer's replication did not start after the dump")
	}
	return nil
}
