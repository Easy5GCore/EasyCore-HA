package hadb

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// dumpDatabases are the product's databases that exist on this server, in
// the product's order. The app database must exist.
func (db *DB) dumpDatabases(ctx context.Context) ([]string, error) {
	if len(Databases) <= 1 {
		// One database (EasyOpen5GS): it is the app database, which
		// exists on every node; no query.
		return []string{AppDatabase}, nil
	}
	rows, err := db.d.Local.Query(ctx, "SHOW DATABASES")
	if err != nil {
		return nil, fmt.Errorf("mariadb: list the databases: %w", err)
	}
	have := map[string]bool{}
	for _, r := range rows {
		for _, v := range r {
			have[v] = true
		}
	}
	var out []string
	for _, d := range Databases {
		if have[d] {
			out = append(out, d)
		}
	}
	if !slices.Contains(out, AppDatabase) {
		return nil, fmt.Errorf("mariadb: the app database %s does not exist", AppDatabase)
	}
	return out, nil
}

// peerWritable checks, for a product without MongoDB, that the peer's
// MariaDB is the writable primary (read_only OFF) before this node sets its
// own copy aside for a re-seed.
func (db *DB) peerWritable(ctx context.Context) error {
	admin, err := db.secret(ctx, SecretAdmin)
	if err != nil {
		return err
	}
	peer, err := db.d.Peer(ctx, admin)
	if err != nil {
		return fmt.Errorf("the peer's MariaDB does not answer: %w", err)
	}
	defer peer.Close()
	rows, err := peer.Query(ctx, "SELECT @@global.read_only AS ro")
	if err != nil {
		return fmt.Errorf("the peer's MariaDB does not answer: %w", err)
	}
	if len(rows) != 1 {
		return errors.New("the peer's MariaDB: read_only: no answer")
	}
	if ro := rows[0]["ro"]; ro == "1" || strings.EqualFold(ro, "ON") {
		return errors.New("the peer's MariaDB is read-only (not the active node's primary): nothing is set aside")
	}
	return nil
}

// account is one MariaDB account.
type account struct{ user, host string }

func (a account) sql() string { return sqlQuote(a.user) + "@" + sqlQuote(a.host) }

// skipAccount: the pair's own accounts and the server's built-in ones are
// never copied (each node keeps its own).
func skipAccount(a account) bool {
	switch a.user {
	case "", ReplUser, AdminUser, "root", "mariadb.sys", "mysql", "PUBLIC":
		return true
	}
	return false
}

// productAccounts are the accounts that hold privileges on one of dbs (at
// database, table or routine level), sorted.
func (db *DB) productAccounts(ctx context.Context, dbs []string) ([]account, error) {
	if len(dbs) == 0 {
		return nil, nil
	}
	q := make([]string, len(dbs))
	for i, d := range dbs {
		q[i] = sqlQuote(d)
	}
	in := strings.Join(q, ",")
	rows, err := db.d.Local.Query(ctx, "SELECT DISTINCT User AS u, Host AS h FROM mysql.db WHERE Db IN ("+in+")"+
		" UNION SELECT DISTINCT User, Host FROM mysql.tables_priv WHERE Db IN ("+in+")"+
		" UNION SELECT DISTINCT User, Host FROM mysql.procs_priv WHERE Db IN ("+in+")")
	if err != nil {
		return nil, err
	}
	var out []account
	for _, r := range rows {
		a := account{user: r["u"], host: r["h"]}
		if skipAccount(a) || slices.Contains(out, a) {
			continue
		}
		out = append(out, a)
	}
	slices.SortFunc(out, func(x, y account) int { return strings.Compare(x.user+"@"+x.host, y.user+"@"+y.host) })
	return out, nil
}

// single is the one value of a one-column row.
func single(r Row) string {
	for _, v := range r {
		return v
	}
	return ""
}

// accountStatements are the statements that recreate a on another server:
// its CREATE USER (with the password hash) and its grants.
func (db *DB) accountStatements(ctx context.Context, a account) ([]string, error) {
	rows, err := db.d.Local.Query(ctx, "SHOW CREATE USER "+a.sql())
	if err != nil {
		return nil, err
	}
	if len(rows) != 1 || !strings.HasPrefix(strings.ToUpper(single(rows[0])), "CREATE USER") {
		return nil, fmt.Errorf("SHOW CREATE USER %s: unexpected answer", a.sql())
	}
	out := []string{"DROP USER IF EXISTS " + a.sql(), single(rows[0])}
	grants, err := db.d.Local.Query(ctx, "SHOW GRANTS FOR "+a.sql())
	if err != nil {
		return nil, err
	}
	for _, g := range grants {
		s := single(g)
		if !strings.HasPrefix(strings.ToUpper(s), "GRANT ") {
			return nil, fmt.Errorf("SHOW GRANTS FOR %s: unexpected answer", a.sql())
		}
		// The password is in CREATE USER; an IDENTIFIED BY clause in an
		// older server's GRANT output would be the same.
		out = append(out, s)
	}
	return out, nil
}

// copyAccounts recreates the product's accounts on the peer, outside its
// binary log (each node holds them on its own, as before the pair existed):
// accounts the product created before the pair's binary log existed never
// reach the peer through replication, and a re-seed copies the databases
// only. Later CREATE/ALTER USER statements on the active node replicate.
func (db *DB) copyAccounts(ctx context.Context, peer SQL, dbs []string) error {
	accts, err := db.productAccounts(ctx, dbs)
	if err != nil {
		return err
	}
	stmts := []string{"SET SESSION sql_log_bin=0"}
	for _, a := range accts {
		s, err := db.accountStatements(ctx, a)
		if err != nil {
			return err
		}
		stmts = append(stmts, s...)
	}
	if len(stmts) == 1 {
		return nil
	}
	if err := peer.Exec(ctx, stmts...); err != nil {
		return err
	}
	names := make([]string, len(accts))
	for i, a := range accts {
		names[i] = a.user + "@" + a.host
	}
	db.log.Info("copied the product's database accounts to the peer", "accounts", strings.Join(names, ", "))
	return nil
}
