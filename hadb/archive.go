package hadb

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"go.mongodb.org/mongo-driver/v2/bson"
)

// ArchiveDir keeps what a re-seed replaced: one directory per archive
// (UTC time), with mariadb.sql (a consistent dump of the app database),
// mongodb/ (mongod's data directory, moved aside) and REASON.
const ArchiveDir = "/var/lib/easyopen5gs/ha/archive"

// ArchiveKeep is how many archives are kept (the oldest go first).
const ArchiveKeep = 3

// Archive keeps this node's data before the active node re-seeds it, and
// returns where it went. MongoDB's data directory is moved aside only when
// the peer answers as the writable primary of rs0 (never with the only good
// copy at stake); mongod then starts empty, ready for the initial sync.
// Any failure leaves the data where it is and is an error: the controller
// then asks for no re-seed.
func (db *DB) Archive(ctx context.Context, reason string) (string, error) {
	h := db.d.Host
	hp, err := db.hello(ctx, db.peerMongo())
	if err != nil {
		return "", fmt.Errorf("the peer's MongoDB does not answer: %w", err)
	}
	if !asBool(hp["isWritablePrimary"]) || asStr(hp["setName"]) != ReplSet {
		return "", fmt.Errorf("the peer's MongoDB is not the writable primary of %s: nothing is set aside", ReplSet)
	}
	dir := filepath.Join(ArchiveDir, db.d.Now().UTC().Format("20060102T150405Z"))
	if err := h.MkdirAll(dir); err != nil {
		return "", err
	}
	if _, err := h.WriteFile(filepath.Join(dir, "REASON"), []byte(reason+"\n"), 0o600); err != nil {
		return "", err
	}
	dump := Command{Name: "mariadb-dump", Args: []string{
		"--socket=/run/mysqld/mysqld.sock", "--user=root",
		"--single-transaction", "--gtid", "--routines", "--events", "--triggers", "--hex-blob",
		"--databases", AppDatabase,
	}}
	if err := h.ToFile(ctx, dump, filepath.Join(dir, "mariadb.sql")); err != nil {
		return "", fmt.Errorf("mariadb dump: %w", err)
	}
	// The active node's re-seed rebuilds MariaDB only once this node no
	// longer replicates from it (mariaReseed leaves a running replica
	// alone). On the lab pair a re-seed from the web UI of a healthy
	// standby rebuilt MongoDB only, and the standby's MariaDB kept its own
	// GTID state. The replica stops here, so every re-seed rebuilds both
	// databases from a dump that carries the pair's GTID history. While
	// its request is pending, the standby does not follow.
	if err := db.d.Local.Exec(ctx, "STOP REPLICA", "RESET REPLICA ALL"); err != nil {
		return "", fmt.Errorf("mariadb: stop replicating before the re-seed: %w", err)
	}
	if err := db.archiveMongo(ctx, filepath.Join(dir, "mongodb")); err != nil {
		return "", fmt.Errorf("mongodb: %w", err)
	}
	db.prune()
	db.log.Warn("archived this node's data before a re-seed", "dir", dir, "reason", reason)
	return dir, nil
}

// archiveMongo stops mongod, moves its data directory to to and starts it
// on an empty directory.
func (db *DB) archiveMongo(ctx context.Context, to string) error {
	h, path := db.d.Host, db.d.MongoDBPath
	if err := h.Systemctl(ctx, "stop", "mongod.service"); err != nil {
		return err
	}
	if err := h.Rename(path, to); err != nil {
		_ = h.Systemctl(ctx, "start", "mongod.service")
		return err
	}
	if err := h.MkdirLike(path, to); err != nil {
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

// prune keeps the newest ArchiveKeep archives.
func (db *DB) prune() {
	names, err := db.d.Host.List(ArchiveDir)
	if err != nil {
		return
	}
	slices.Sort(names)
	for len(names) > ArchiveKeep {
		p := filepath.Join(ArchiveDir, names[0])
		if err := db.d.Host.RemoveAll(p); err != nil {
			db.log.Warn("removing an old archive", "dir", p, "err", err)
		}
		names = names[1:]
	}
}

// ProbeCollection is the write probe's collection (admin database).
const ProbeCollection = "easyopen5gs_ha_probe"

// Probe is the active node's write probe: a journaled upsert into MongoDB
// and a row into MariaDB, bounded by ctx.
func (db *DB) Probe(ctx context.Context) error {
	now := db.d.Now().UTC()
	if err := db.d.Local.Exec(ctx,
		"CREATE TABLE IF NOT EXISTS "+AppDatabase+".ha_probe (id TINYINT PRIMARY KEY, at DATETIME(3) NOT NULL)",
		fmt.Sprintf("REPLACE INTO %s.ha_probe (id, at) VALUES (1, %s)", AppDatabase, sqlQuote(now.Format("2006-01-02 15:04:05.000")))); err != nil {
		return fmt.Errorf("mariadb: %w", err)
	}
	r, err := db.run(ctx, localMongo(), bson.D{
		{Key: "update", Value: ProbeCollection},
		{Key: "updates", Value: bson.A{bson.M{"q": bson.M{"_id": 1}, "u": bson.M{"$set": bson.M{"at": now}}, "upsert": true}}},
		{Key: "writeConcern", Value: bson.M{"w": 1, "j": true}},
	})
	if err != nil {
		return fmt.Errorf("mongodb: %w", err)
	}
	if we := asList(r["writeErrors"]); len(we) > 0 {
		return fmt.Errorf("mongodb: write error: %s", asStr(we[0]["errmsg"]))
	}
	if wc := asM(r["writeConcernError"]); len(wc) > 0 {
		return fmt.Errorf("mongodb: write concern error: %s", asStr(wc["errmsg"]))
	}
	return nil
}

// ErrantGTIDs compares two gtid_binlog_state values: the (domain, server)
// pairs whose sequence in mine is beyond the peer's (transactions this node
// wrote that the active node never had). Empty when mine is a prefix of
// the peer's history.
func ErrantGTIDs(mine, peer string) ([]string, error) {
	parse := func(s string) (map[[2]uint64]uint64, error) {
		out := map[[2]uint64]uint64{}
		for _, g := range strings.Split(strings.TrimSpace(s), ",") {
			if g = strings.TrimSpace(g); g == "" {
				continue
			}
			var d, srv, seq uint64
			if _, err := fmt.Sscanf(g, "%d-%d-%d", &d, &srv, &seq); err != nil {
				return nil, fmt.Errorf("GTID %q: %w", g, err)
			}
			k := [2]uint64{d, srv}
			out[k] = max(out[k], seq)
		}
		return out, nil
	}
	m, err := parse(mine)
	if err != nil {
		return nil, err
	}
	p, err := parse(peer)
	if err != nil {
		return nil, err
	}
	var bad []string
	for k, seq := range m {
		if seq > p[k] {
			bad = append(bad, fmt.Sprintf("%d-%d-%d", k[0], k[1], seq))
		}
	}
	slices.Sort(bad)
	return bad, nil
}
