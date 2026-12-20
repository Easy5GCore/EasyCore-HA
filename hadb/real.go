package hadb

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/go-sql-driver/mysql"
	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
)

// sqlConn is SQL over database/sql.
type sqlConn struct{ db *sql.DB }

func newSocketSQL(socket string) SQL {
	cfg := mysql.NewConfig()
	cfg.User, cfg.Net, cfg.Addr = "root", "unix", socket
	return openSQL(cfg)
}

func newTCPSQL(addr, user, password string) SQL {
	cfg := mysql.NewConfig()
	cfg.User, cfg.Passwd, cfg.Net, cfg.Addr = user, password, "tcp", addr
	cfg.Timeout = 5 * time.Second
	return openSQL(cfg)
}

func openSQL(cfg *mysql.Config) SQL {
	cfg.MultiStatements = false
	conn, _ := mysql.NewConnector(cfg) // only fails for an invalid DSN part, which is built here
	d := sql.OpenDB(conn)
	d.SetMaxOpenConns(2)
	d.SetConnMaxLifetime(time.Minute)
	return &sqlConn{db: d}
}

func (c *sqlConn) Exec(ctx context.Context, stmts ...string) error {
	conn, err := c.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	for _, s := range stmts {
		if _, err := conn.ExecContext(ctx, s); err != nil {
			first, _, _ := strings.Cut(s, " ")
			return fmt.Errorf("%s: %w", first, err)
		}
	}
	return nil
}

func (c *sqlConn) Query(ctx context.Context, stmt string) ([]Row, error) {
	rows, err := c.db.QueryContext(ctx, stmt)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	var out []Row
	for rows.Next() {
		vals := make([]sql.NullString, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		r := Row{}
		for i, c := range cols {
			r[c] = vals[i].String
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (c *sqlConn) Close() error { return c.db.Close() }

// mongoClients is Mongo over the official driver, one direct connection per
// address.
type mongoClients struct {
	mu sync.Mutex
	cs map[string]*mongo.Client
}

func newMongoClients() *mongoClients { return &mongoClients{cs: map[string]*mongo.Client{}} }

func (m *mongoClients) client(addr string) (*mongo.Client, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if c := m.cs[addr]; c != nil {
		return c, nil
	}
	c, err := mongo.Connect(options.Client().ApplyURI("mongodb://" + addr + "/?directConnection=true").
		SetServerSelectionTimeout(5 * time.Second).SetConnectTimeout(5 * time.Second).SetAppName("easyopen5gs-ha"))
	if err != nil {
		return nil, err
	}
	m.cs[addr] = c
	return c, nil
}

func (m *mongoClients) Run(ctx context.Context, addr string, cmd bson.D) (bson.M, error) {
	c, err := m.client(addr)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	var out bson.M
	if err := c.Database("admin").RunCommand(ctx, cmd).Decode(&out); err != nil {
		var ce mongo.CommandError
		if errors.As(err, &ce) {
			return nil, &CommandError{Code: int(ce.Code), Name: ce.Name, Message: ce.Message}
		}
		return nil, err
	}
	return out, nil
}

func (m *mongoClients) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for a, c := range m.cs {
		_ = c.Disconnect(context.Background())
		delete(m.cs, a)
	}
	return nil
}

// osHost is Host on the real system.
type osHost struct{}

func (osHost) Systemctl(ctx context.Context, verb, unit string) error {
	args := []string{verb}
	if unit != "" {
		args = append(args, unit)
	}
	out, err := exec.CommandContext(ctx, "systemctl", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl %s %s: %w: %s", verb, unit, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (osHost) Pipe(ctx context.Context, from, to Command) error {
	a := exec.CommandContext(ctx, from.Name, from.Args...)
	b := exec.CommandContext(ctx, to.Name, to.Args...)
	a.Env = append(os.Environ(), from.Env...)
	b.Env = append(os.Environ(), to.Env...)
	pr, pw := io.Pipe()
	var aerr, berr bytes.Buffer
	a.Stdout, a.Stderr = pw, &aerr
	b.Stdin, b.Stderr = pr, &berr
	if err := b.Start(); err != nil {
		return fmt.Errorf("%s: %w", to.Name, err)
	}
	aRun := a.Run()
	_ = pw.Close()
	bRun := b.Wait()
	_ = pr.Close()
	var errs []error
	if aRun != nil {
		errs = append(errs, fmt.Errorf("%s: %w: %s", from.Name, aRun, strings.TrimSpace(aerr.String())))
	}
	if bRun != nil {
		errs = append(errs, fmt.Errorf("%s: %w: %s", to.Name, bRun, strings.TrimSpace(berr.String())))
	}
	return errors.Join(errs...)
}

func (osHost) WriteFile(path string, data []byte, mode uint32) (bool, error) {
	if cur, err := os.ReadFile(path); err == nil && bytes.Equal(cur, data) {
		return false, os.Chmod(path, fs.FileMode(mode))
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return false, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".hadb-*")
	if err != nil {
		return false, err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return false, err
	}
	if err := tmp.Chmod(fs.FileMode(mode)); err != nil {
		tmp.Close()
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	return true, os.Rename(tmp.Name(), path)
}

func (osHost) ReadFile(path string) ([]byte, error) { return os.ReadFile(path) }

func (osHost) Exists(path string) bool { _, err := os.Lstat(path); return err == nil }

func (osHost) Rename(oldPath, newPath string) error { return os.Rename(oldPath, newPath) }

func (osHost) RemoveAll(path string) error {
	if !strings.HasSuffix(path, ".old") && !strings.HasPrefix(filepath.Clean(path), ArchiveDir+"/") {
		return fmt.Errorf("refusing to remove %s: only a set-aside copy (*.old) or an old archive is removed", path)
	}
	return os.RemoveAll(path)
}

func (osHost) MkdirAll(dir string) error { return os.MkdirAll(dir, 0o700) }

func (osHost) List(dir string) ([]string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(ents))
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out, nil
}

func (osHost) ToFile(ctx context.Context, c Command, path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, c.Name, c.Args...)
	cmd.Env = append(os.Environ(), c.Env...)
	var stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = f, &stderr
	runErr := cmd.Run()
	closeErr := f.Close()
	if runErr != nil {
		return fmt.Errorf("%s: %w: %s", c.Name, runErr, strings.TrimSpace(stderr.String()))
	}
	return closeErr
}

func (osHost) MkdirLike(dir, like string) error {
	fi, err := os.Stat(like)
	if err != nil {
		return err
	}
	if err := os.Mkdir(dir, fi.Mode().Perm()); err != nil {
		return err
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return os.Chown(dir, int(st.Uid), int(st.Gid))
	}
	return nil
}
