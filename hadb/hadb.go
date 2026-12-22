// Package hadb is the database side of a high-availability pair of an
// Easy5GCore appliance: it moves this node's MariaDB (the product's databases)
// and, for a product that has one, its MongoDB (EasyOpen5GS: the Open5GS
// subscribers) between the primary and the replica role and keeps the
// replica's copy current. It implements ha.Data; the controller decides, this
// package carries the decisions out. Every method is idempotent.
//
// MariaDB replicates asynchronously with GTIDs over the pair link
// (node.Link, the encrypted ha0 address); MongoDB is a replica set (rs0) over
// the same addresses in which only the active node votes. A node that returns
// after a failover is never rolled back: the active node re-seeds it
// (a dump stream for MariaDB, an initial sync for MongoDB).
package hadb

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/ha"
	"github.com/Easy5GCore/EasyCore-HA/hanode"
)

// Fixed names and ports.
const (
	// ReplSet is the MongoDB replica set name.
	ReplSet = "rs0"
	// MongoPort and MariaDBPort are the database ports on every address.
	MongoPort   = 27017
	MariaDBPort = 3306
	// ReplUser replicates; AdminUser is what the active node uses to
	// re-seed the peer's MariaDB. Both are limited to the peer's link
	// address.
	ReplUser  = "ha_repl"
	AdminUser = "ha_admin"
)

// Secret names (file names under SecretDir, and names in the secret store).
const (
	SecretRepl  = "mariadb-repl"
	SecretAdmin = "mariadb-admin"
)

// ErrNeedsReseed means this node's copy cannot follow the active node as it
// is: the active node's Reseed must rebuild it. It is the controller's
// ha.ErrNeedsReseed: a standby whose Follow returns it asks the active node
// for a re-seed.
var ErrNeedsReseed = ha.ErrNeedsReseed

// Row is one result row of a query, every column as text ("" for NULL).
type Row map[string]string

// SQL runs statements on one MariaDB.
type SQL interface {
	// Exec runs the statements in order on one connection (so SET SESSION
	// applies to what follows).
	Exec(ctx context.Context, stmts ...string) error
	// Query runs one statement that returns rows.
	Query(ctx context.Context, stmt string) ([]Row, error)
	Close() error
}

// Command is a process to run.
type Command struct {
	Name string
	Args []string
	// Env are extra KEY=VALUE entries (secrets go here, never in Args).
	Env []string
}

// Host is what the package needs from the operating system.
type Host interface {
	// Systemctl runs `systemctl verb unit`.
	Systemctl(ctx context.Context, verb, unit string) error
	// Pipe runs from and to with from's stdout as to's stdin; both must
	// succeed.
	Pipe(ctx context.Context, from, to Command) error
	// WriteFile writes data atomically with mode when the content differs
	// and reports whether it did.
	WriteFile(path string, data []byte, mode uint32) (bool, error)
	// ReadFile returns the file's content; a missing file is
	// fs.ErrNotExist.
	ReadFile(path string) ([]byte, error)
	// Exists reports whether path exists.
	Exists(path string) bool
	// Rename moves a path.
	Rename(oldPath, newPath string) error
	// RemoveAll deletes a path and what is below it.
	RemoveAll(path string) error
	// MkdirLike creates dir with the owner and mode of like.
	MkdirLike(dir, like string) error
	// MkdirAll creates dir (0700) and its parents.
	MkdirAll(dir string) error
	// ToFile runs cmd with its stdout written to path (0600).
	ToFile(ctx context.Context, cmd Command, path string) error
	// List returns the names in dir.
	List(dir string) ([]string, error)
}

// SecretStore is the product's encrypted secret store, passed in by the
// consumer (EasyOpen5GS's secretstore.Store satisfies it). It is optional: the node-local files are what replication
// reads.
type SecretStore interface {
	Put(ctx context.Context, name, value, description string) (bool, error)
	Get(ctx context.Context, name string) (string, error)
}

// Deps are the parts New needs; a nil field gets the real implementation.
type Deps struct {
	// Local is this node's MariaDB (root over the Unix socket).
	Local SQL
	// Peer opens the peer's MariaDB over the link as AdminUser.
	Peer func(ctx context.Context, password string) (SQL, error)
	// Mongo runs commands on a mongod by address.
	Mongo Mongo
	Host  Host
	// Store is optional.
	Store SecretStore
	// Log is slog.Default() when nil.
	Log *slog.Logger
	// Sleep waits between polls (time.Sleep by context when nil).
	Sleep func(ctx context.Context, d time.Duration)
	// MongoDBPath is mongod's dbPath (/var/lib/mongodb when "").
	MongoDBPath string
	// Now is the clock (time.Now when nil).
	Now func() time.Time
	// WithoutMongo leaves MongoDB out whatever the product says (tests;
	// a product without MongoDB sets hanode.Product.Mongo false).
	WithoutMongo bool
}

// DB is this node's database role manager. It implements ha.Data.
type DB struct {
	node hanode.Node
	d    Deps
	log  *slog.Logger
	// mongo: the product keeps data in MongoDB (rs0); else MariaDB alone.
	mongo bool
	// accounts: a re-seed copies the accounts of the replicated databases.
	accounts bool
}

var _ ha.Data = (*DB)(nil)

// Waits are poll counts at one second each (the fake sleep makes them free).
const (
	waitPrimary  = 30
	waitReplica  = 30
	gtidWaitSecs = 30
	// peerWait: a graceful promotion waits this long for the released
	// peer's mongod before it reconfigures the set alone.
	peerWait = 10
	// rejoinWait: a released node's replication must run within this.
	rejoinWait = 10
)

// ErrNoDatabase means the configured product has no database: there is
// nothing for hadb to manage (a files-only product such as the ePDG host
// uses package filedata instead).
var ErrNoDatabase = errors.New("hadb: the configured product has no database (hanode.Product.Databases is empty)")

// NewChecked is New for a caller that cannot rule out a product without a
// database: it returns ErrNoDatabase instead of panicking.
func NewChecked(node hanode.Node, d Deps) (*DB, error) {
	if len(Databases) == 0 {
		return nil, ErrNoDatabase
	}
	return New(node, d), nil
}

// New returns the database role manager of node. It panics with
// ErrNoDatabase when the configured product has no database: that is a
// programming error (use NewChecked, or package filedata for such a
// product), and a manager with nothing to manage would only fail later and
// less clearly.
func New(node hanode.Node, d Deps) *DB {
	if len(Databases) == 0 {
		panic(ErrNoDatabase)
	}
	if d.Local == nil {
		d.Local = newSocketSQL("/run/mysqld/mysqld.sock")
	}
	if d.Peer == nil {
		peer := net.JoinHostPort(node.Peer.Link.String(), fmt.Sprint(MariaDBPort))
		d.Peer = func(ctx context.Context, password string) (SQL, error) {
			return newTCPSQL(peer, AdminUser, password), nil
		}
	}
	if d.Mongo == nil {
		d.Mongo = newMongoClients()
	}
	if d.Host == nil {
		d.Host = osHost{}
	}
	if d.Log == nil {
		d.Log = slog.Default()
	}
	if d.Sleep == nil {
		d.Sleep = sleepCtx
	}
	if d.MongoDBPath == "" {
		d.MongoDBPath = "/var/lib/mongodb"
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	return &DB{node: node, d: d, log: d.Log, mongo: useMongo && !d.WithoutMongo, accounts: copyAccounts}
}

func sleepCtx(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// poll calls fn up to n times, a second apart, until it reports done.
func (db *DB) poll(ctx context.Context, n int, fn func() (bool, error)) (bool, error) {
	for i := 0; i < n; i++ {
		done, err := fn()
		if done || err != nil {
			return done, err
		}
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		db.d.Sleep(ctx, time.Second)
	}
	return false, nil
}

// Promote makes this node's databases primary.
func (db *DB) Promote(ctx context.Context, forced bool) error {
	if err := db.mariaPromote(ctx, forced); err != nil {
		return fmt.Errorf("mariadb: %w", err)
	}
	if !db.mongo {
		return nil
	}
	if err := db.mongoPromote(ctx, forced); err != nil {
		return fmt.Errorf("mongodb: %w", err)
	}
	return nil
}

// Demote makes this node's databases read-only. Both are tried; the errors
// are joined.
func (db *DB) Demote(ctx context.Context) error {
	var errs []error
	if err := db.mariaDemote(ctx); err != nil {
		errs = append(errs, fmt.Errorf("mariadb: %w", err))
	}
	if !db.mongo {
		return errors.Join(errs...)
	}
	if err := db.mongoDemote(ctx); err != nil {
		errs = append(errs, fmt.Errorf("mongodb: %w", err))
	}
	return errors.Join(errs...)
}

// Follow checks (and where it can, restores) that this standby replicates
// from the active peer. ErrNeedsReseed in the result means the active node
// must call Reseed.
func (db *DB) Follow(ctx context.Context) error {
	var errs []error
	if err := db.mariaFollow(ctx); err != nil {
		errs = append(errs, fmt.Errorf("mariadb: %w", err))
	}
	if !db.mongo {
		return errors.Join(errs...)
	}
	if err := db.mongoFollow(ctx); err != nil {
		errs = append(errs, fmt.Errorf("mongodb: %w", err))
	}
	return errors.Join(errs...)
}

// Reseed (active node) rebuilds the peer's copy of both databases.
func (db *DB) Reseed(ctx context.Context) error {
	var errs []error
	if err := db.mariaReseed(ctx); err != nil {
		errs = append(errs, fmt.Errorf("mariadb: %w", err))
	}
	if !db.mongo {
		return errors.Join(errs...)
	}
	if err := db.mongoReseed(ctx); err != nil {
		errs = append(errs, fmt.Errorf("mongodb: %w", err))
	}
	return errors.Join(errs...)
}

// Position reports this node's replication position.
func (db *DB) Position(ctx context.Context) (ha.Position, error) {
	m, err := db.mariaPosition(ctx)
	if err != nil {
		return ha.Position{}, fmt.Errorf("mariadb: %w", err)
	}
	if !db.mongo {
		return ha.Position{MariaDB: m}, nil
	}
	o, err := db.mongoOptime(ctx)
	if err != nil {
		return ha.Position{}, fmt.Errorf("mongodb: %w", err)
	}
	return ha.Position{MariaDB: m, Mongo: o.at, MongoInc: o.inc, MongoTerm: o.term}, nil
}

// CaughtUp reports whether this node has applied everything up to peer.
func (db *DB) CaughtUp(ctx context.Context, peer ha.Position) (bool, error) {
	if peer.MariaDB != "" {
		mine, err := db.mariaPosition(ctx)
		if err != nil {
			return false, fmt.Errorf("mariadb: %w", err)
		}
		ok, err := GTIDCoversAll(mine, peer.MariaDB)
		if err != nil || !ok {
			return false, err
		}
	}
	if !peer.Mongo.IsZero() && db.mongo {
		o, err := db.mongoOptime(ctx)
		if err != nil {
			return false, fmt.Errorf("mongodb: %w", err)
		}
		if o.before(optime{at: peer.Mongo, inc: peer.MongoInc, term: peer.MongoTerm}) {
			return false, nil
		}
	}
	return true, nil
}

// Close releases the connections.
func (db *DB) Close() error {
	var errs []error
	if err := db.d.Local.Close(); err != nil {
		errs = append(errs, err)
	}
	if c, ok := db.d.Mongo.(io.Closer); ok {
		if err := c.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (db *DB) selfMongo() string {
	return net.JoinHostPort(db.node.Link.String(), fmt.Sprint(MongoPort))
}
func (db *DB) peerMongo() string {
	return net.JoinHostPort(db.node.Peer.Link.String(), fmt.Sprint(MongoPort))
}
func localMongo() string { return net.JoinHostPort("127.0.0.1", fmt.Sprint(MongoPort)) }
