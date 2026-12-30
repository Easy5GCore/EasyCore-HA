// Package filedata is ha.Data for a product that keeps no database: the
// pair's data is a set of files and directory trees, copied from the active
// node to the standby over the pair link by package filesync.
//
// The active node serves its files (Serve, Handler): a filesync.Server on
// its own link address, answered only while the node is active. The standby's
// Follow is one filesync pass from the peer's link address; CaughtUp is true
// while the last pass succeeded and refused nothing. Nothing is ever synced
// while this node is active or becoming active (Pause, which the network
// part calls before it activates; Resume once it is a standby again).
//
// Everything a database would do (promote, demote, re-seed, probe,
// positions) is a no-op: there is no replication position, so the zero
// ha.Position stands for "files".
package filedata

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/filesync"
	"github.com/Easy5GCore/EasyCore-HA/ha"
	"github.com/Easy5GCore/EasyCore-HA/hanode"
)

// DefaultPort is the TCP port of the file server on the pair link (the same
// as the other Easy5GCore products' file sync).
const DefaultPort = 7845

// Defaults.
const (
	// DefaultInterval is how often a standby passes while it succeeds.
	DefaultInterval = filesync.DefaultInterval
	// DefaultRetry is how soon a failed pass is tried again.
	DefaultRetry = 5 * time.Second
	// DefaultTrashDir keeps what vanished from a tree on the active.
	DefaultTrashDir = "/var/lib/%s/ha/trash"
)

// ErrPaused means the node is active, becoming active or paused: it syncs
// nothing.
var ErrPaused = errors.New("file sync is paused: this node is active or becoming active")

// Config is what Data needs.
type Config struct {
	Node hanode.Node
	// Key is the pair key (the file sync token derives from it).
	Key []byte
	// Paths and Trees are the allowlist both sides use.
	Paths, Trees []string
	// TrashDir receives what vanished from a tree on the active (default
	// /var/lib/<product>/ha/trash).
	TrashDir string
	// Port is the file server's port on the link address (DefaultPort).
	Port int
	// MaxSize bounds one file (filesync's default when 0).
	MaxSize int64
	// Release, when set, is the product release this node runs (read at
	// each pass): it goes into the manifest this node serves, and a standby
	// copies nothing while the active runs another one. A rolling upgrade
	// then never puts the files the upgraded node wrote back to the other
	// release's; such a pass counts as caught up (LastPass.Held says why).
	Release func() string
	// Interval and Retry: the time between two passes after a success and
	// after a failure (DefaultInterval, DefaultRetry).
	Interval, Retry time.Duration
	Log             *slog.Logger

	// Marker is the active marker (default hanode.ActiveMarker). Root
	// prefixes every synced path (tests). Source replaces the peer (tests).
	// Now is the clock (tests).
	Marker string
	Root   string
	Source filesync.Source
	Now    func() time.Time
	// OnChange is called after a pass that wrote files (filesync.Syncer).
	OnChange func(ctx context.Context, changed []string) error
}

// Data implements ha.Data for a files-only product.
type Data struct {
	cfg   Config
	token string
	log   *slog.Logger

	mu       sync.Mutex // serialises the passes
	state    sync.Mutex // guards the fields below
	paused   bool
	cancel   context.CancelFunc
	followed time.Time // first Follow since the last reset: passes must end after it
	last     pass
}

// pass is the result of the last pass.
type pass struct {
	started, ended time.Time
	err            error
	refused        []string
	// held: the nodes run different releases, the pass copied nothing.
	held string
	res  filesync.Result
}

var _ ha.Data = (*Data)(nil)

// New returns the data part of a node.
func New(cfg Config) (*Data, error) {
	if len(cfg.Key) != ha.KeySize {
		return nil, fmt.Errorf("filedata: pair key: %d bytes, want %d", len(cfg.Key), ha.KeySize)
	}
	if len(cfg.Paths) == 0 && len(cfg.Trees) == 0 {
		return nil, errors.New("filedata: nothing to sync (no paths and no trees)")
	}
	if cfg.Port == 0 {
		cfg.Port = DefaultPort
	}
	if cfg.Interval <= 0 {
		cfg.Interval = DefaultInterval
	}
	if cfg.Retry <= 0 {
		cfg.Retry = DefaultRetry
	}
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.Marker == "" {
		cfg.Marker = hanode.ActiveMarker
	}
	if cfg.TrashDir == "" {
		cfg.TrashDir = fmt.Sprintf(DefaultTrashDir, hanode.Current().Name)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Data{cfg: cfg, token: filesync.Token(cfg.Key), log: cfg.Log}, nil
}

func (d *Data) activeMarker() bool {
	_, err := os.Stat(d.cfg.Marker)
	return err == nil
}

// Handler serves this node's files to the standby while the node is active
// (503 otherwise: a standby never serves its copy).
func (d *Data) Handler() http.Handler {
	srv := &filesync.Server{Paths: d.cfg.Paths, Trees: d.cfg.Trees, Root: d.cfg.Root, Token: d.token, MaxSize: d.cfg.MaxSize, Release: d.cfg.Release, Log: d.log}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !d.activeMarker() {
			http.Error(w, "this node is not active", http.StatusServiceUnavailable)
			return
		}
		srv.ServeHTTP(w, r)
	})
}

// Serve listens on this node's link address until ctx ends, retrying while
// the pair link is not up yet.
func (d *Data) Serve(ctx context.Context) {
	addr := net.JoinHostPort(d.cfg.Node.Link.String(), strconv.Itoa(d.cfg.Port))
	hs := &http.Server{Handler: d.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = hs.Shutdown(sctx)
	}()
	for ctx.Err() == nil {
		l, err := net.Listen("tcp", addr)
		if err != nil {
			d.log.Debug("file sync: the pair link is not up yet", "addr", addr, "err", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Second):
			}
			continue
		}
		if err := hs.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
			d.log.Warn("file sync server stopped", "err", err)
		}
	}
}

func (d *Data) syncer() *filesync.Syncer {
	src := d.cfg.Source
	if src == nil {
		base := "http://" + net.JoinHostPort(d.cfg.Node.Peer.Link.String(), strconv.Itoa(d.cfg.Port))
		src = filesync.HTTPSource{Base: base, Token: d.token, MaxSize: d.cfg.MaxSize, Client: &http.Client{Timeout: 2 * time.Minute}}
	}
	return &filesync.Syncer{Source: src, Paths: d.cfg.Paths, Trees: d.cfg.Trees, Root: d.cfg.Root, TrashDir: d.cfg.TrashDir,
		MaxSize: d.cfg.MaxSize, Release: d.cfg.Release, OnChange: d.cfg.OnChange, Log: d.log}
}

// Pause stops the passes (the node is becoming active): a running pass is
// cancelled and waited for, and what the last pass said is forgotten, so the
// node is not "caught up" until it follows again. Resume undoes it.
func (d *Data) Pause() {
	d.state.Lock()
	d.paused = true
	cancel := d.cancel
	d.followed, d.last = time.Time{}, pass{}
	d.state.Unlock()
	if cancel != nil {
		cancel()
	}
	d.mu.Lock() // a running pass has returned
	d.mu.Unlock()
}

// Resume allows the passes again (the node is a standby).
func (d *Data) Resume() {
	d.state.Lock()
	d.paused = false
	d.state.Unlock()
}

// Follow (standby) runs one filesync pass from the peer's link address, at
// most every Interval after a success and every Retry after a failure; in
// between it returns what the last pass said. An error means the pass failed
// (or refused a mass deletion, filesync.ErrMassDelete).
func (d *Data) Follow(ctx context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.state.Lock()
	if d.paused || d.activeMarker() {
		d.state.Unlock()
		return ErrPaused
	}
	now := d.cfg.Now()
	if d.followed.IsZero() {
		d.followed = now
	}
	last := d.last
	wait := d.cfg.Interval
	if last.err != nil {
		wait = d.cfg.Retry
	}
	if !last.ended.IsZero() && now.Sub(last.started) < wait {
		d.state.Unlock()
		return last.err
	}
	pctx, cancel := context.WithCancel(ctx)
	d.cancel = cancel
	d.state.Unlock()
	defer cancel()

	p := pass{started: now}
	p.res, p.err = d.syncer().Pass(pctx)
	p.refused = p.res.Refused
	p.ended = d.cfg.Now()
	if errors.Is(p.err, filesync.ErrReleaseDiffers) {
		// Half a rolling upgrade: this node keeps its own release's files.
		// Not a failure: the standby stays eligible.
		p.held, p.err = p.err.Error(), nil
	}
	if p.err != nil {
		p.err = fmt.Errorf("file sync from the peer: %w", p.err)
	}
	d.state.Lock()
	d.cancel = nil
	wasHeld := d.last.held
	if !d.paused {
		d.last = p
	}
	d.state.Unlock()
	switch {
	case p.held != "" && wasHeld == "":
		d.log.Info("file sync: holding, nothing is copied until both nodes run the same release", "why", p.held)
	case p.held == "" && wasHeld != "" && p.err == nil:
		d.log.Info("file sync: both nodes run the same release again: copying")
	}
	switch {
	case errors.Is(p.err, filesync.ErrMassDelete):
		d.log.Error("file sync: refused to trash files the active no longer lists", "trees", p.refused)
	case p.err != nil && pctx.Err() == nil:
		d.log.Warn("file sync pass failed", "err", p.err)
	}
	return p.err
}

// CaughtUp: the last pass succeeded, ended after Follow started, and
// refused nothing. The peer's position carries nothing for files.
func (d *Data) CaughtUp(_ context.Context, _ ha.Position) (bool, error) {
	d.state.Lock()
	defer d.state.Unlock()
	l := d.last
	return !d.paused && !l.ended.IsZero() && l.err == nil && len(l.refused) == 0 && !l.ended.Before(d.followed), nil
}

// LastPass is the last pass's outcome for status output.
type LastPass struct {
	At      time.Time
	OK      bool
	Error   string
	Checked int
	Written int
	Trashed int
	Refused []string
	// Held: the nodes run different releases, the pass copied nothing.
	Held string
}

// Last reports the last pass (false: none since the node last followed).
func (d *Data) Last() (LastPass, bool) {
	d.state.Lock()
	defer d.state.Unlock()
	l := d.last
	if l.ended.IsZero() {
		return LastPass{}, false
	}
	out := LastPass{At: l.ended, OK: l.err == nil, Checked: l.res.Checked, Written: len(l.res.Changed), Trashed: len(l.res.Trashed), Refused: l.refused, Held: l.held}
	if l.err != nil {
		out.Error = l.err.Error()
	}
	return out, true
}

// The rest of ha.Data has nothing to do for files.

// Promote does nothing: a promotion pauses the passes through the network
// part, there is no database role.
func (d *Data) Promote(context.Context, bool) error { return nil }

// Demote does nothing.
func (d *Data) Demote(context.Context) error { return nil }

// Enforce does nothing and changes nothing.
func (d *Data) Enforce(context.Context, ha.Role) ([]string, error) { return nil, nil }

// Probe does nothing: there is no write to probe.
func (d *Data) Probe(context.Context) error { return nil }

// Reseed does nothing: the next pass copies whatever differs.
func (d *Data) Reseed(context.Context) error { return nil }

// Archive keeps nothing and returns no location.
func (d *Data) Archive(context.Context, string) (string, error) { return "", nil }

// Position is the zero position.
func (d *Data) Position(context.Context) (ha.Position, error) { return ha.Position{}, nil }
