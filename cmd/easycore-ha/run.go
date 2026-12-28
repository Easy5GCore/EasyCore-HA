package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/epdg"
	"github.com/Easy5GCore/EasyCore-HA/filedata"
	"github.com/Easy5GCore/EasyCore-HA/ha"
	"github.com/Easy5GCore/EasyCore-HA/hanode"
	"github.com/Easy5GCore/EasyCore-HA/imagesync"
)

// errUsage: the flag package already printed the problem.
var errUsage = errors.New("usage")

func newFlags(name string, stderr io.Writer) *flag.FlagSet {
	fs := flag.NewFlagSet("easycore-ha "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs
}

func parse(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return errUsage
		}
		return errUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(fs.Output(), "easycore-ha %s: unexpected argument %q\n", fs.Name(), fs.Arg(0))
		return errUsage
	}
	return nil
}

// cmdRun is `easycore-ha run`: the controller. A host without a node
// identity is a single node and has nothing to do.
func cmdRun(ctx context.Context, args []string, stderr io.Writer) error {
	fs := newFlags("run", stderr)
	cfgPath := fs.String("config", epdg.DefaultConfigPath, "ePDG HA configuration file")
	nodePath := fs.String("node", hanode.Path, "node identity file")
	keyPath := fs.String("key", ha.PairKeyFile, "pair key file")
	if err := parse(fs, args); err != nil {
		return err
	}
	log := slog.New(slog.NewTextHandler(stderr, nil))
	node, err := hanode.Load(*nodePath)
	if errors.Is(err, hanode.ErrNotPaired) {
		log.Info("single node (no node identity): the HA controller has nothing to do", "file", *nodePath)
		return nil
	}
	if err != nil {
		return fmt.Errorf("node identity: %w", err)
	}
	key, err := ha.LoadPairKey(*keyPath)
	if err != nil {
		return fmt.Errorf("pair key: %w", err)
	}
	cfg, err := epdg.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}

	// The files the standby copies (served while this node is active,
	// fetched while it is not, never while it is becoming active), and the
	// network part that pauses them around an activation.
	// When a pass writes files (the env and compose files name the images the
	// services need), the health reading taken before no longer describes this
	// node, and a newly named image must be fetched at once: the hook drops
	// the kept image reading, invalidates the health reading and kicks the
	// image loop. The controller does not exist yet: the hook reads it through
	// a variable set after ha.New, and does the rest without it until then.
	var (
		ctlMu sync.Mutex
		ctl   *ha.Controller
	)
	// In dual-active the bucket manager serves the SWu addresses on both
	// nodes; the controller below keeps the control role (the AAA).
	var mgr *epdg.Manager
	imgKick := make(chan struct{}, 1)
	imgCheck := &imagesync.Checker{Run: imagesync.ExecRunner{}, Log: log}
	onFilesChanged := func(_ context.Context, changed []string) error {
		imgCheck.Forget()
		ctlMu.Lock()
		c, bm := ctl, mgr
		ctlMu.Unlock()
		// A synced file the serving unit reads: a drained restart of it
		// (the manager ignores every other file).
		if bm != nil {
			bm.OnFilesChanged(changed)
		}
		if c != nil {
			c.InvalidateHealth()
		}
		select {
		case imgKick <- struct{}{}:
		default:
		}
		return nil
	}
	data, err := filedata.New(filedata.Config{Node: node, Key: key, Paths: cfg.Sync.Paths, Trees: cfg.Sync.Trees, Log: log, OnChange: onFilesChanged})
	if err != nil {
		return err
	}
	go data.Serve(ctx)
	// The container images the services need: a standby without one is not
	// eligible, and copies it from the active node over the pair link.
	network := epdg.New(node, cfg, epdg.WithLogger(log), epdg.WithPauser(data), epdg.WithImages(imgCheck))
	actions, err := ha.NewActions(network, data)
	if err != nil {
		return err
	}
	hc := ha.Config{Node: node, Key: key, Actions: actions, Log: log, SocketGID: -1, RestartCounterFiles: map[string]string{}}
	if cfg.RestartCounter != "" {
		hc.RestartCounterDir = filepath.Dir(cfg.RestartCounter)
		hc.RestartCounterFiles = map[string]string{"epdg": cfg.RestartCounter}
	}
	c, err := ha.New(hc)
	if err != nil {
		return err
	}
	ctlMu.Lock()
	ctl = c
	ctlMu.Unlock()
	// The public role, and on it the signed switchover the packet core
	// sends (its key derived from the pair key; switchover.go).
	imgActive := func() bool { _, err := os.Stat(hanode.ActiveMarker); return err == nil }
	imgToken := imagesync.Token(key)
	go imagesync.Serve(ctx, imagesync.Addr(node.Link.String(), imagesync.DefaultPort),
		&imagesync.Server{Token: imgToken, Check: imgCheck, Active: imgActive, Log: log, Audit: ctl.RecordAudit}, log)
	go imagesync.LoopKick(ctx, &imagesync.Client{Base: "http://" + imagesync.Addr(node.Peer.Link.String(), imagesync.DefaultPort),
		Token: imgToken, Check: imgCheck, Log: log, Audit: ctl.RecordAudit}, imgActive, 30*time.Second, 5*time.Minute, imgKick, log)
	var buckets roleBuckets
	var mgrDone chan struct{}
	if cfg.DualActive() {
		m, done := startBuckets(ctx, *cfgPath, cfg, node, key, imgCheck, ctl.RecordAudit, log)
		ctlMu.Lock()
		mgr = m
		ctlMu.Unlock()
		buckets, mgrDone = m.RoleBuckets, done
	}
	sw := newRemoteSwitch(key, node, ctl.Status, ctl.Switchover, ctl.RecordAudit, log)
	go serveRole(ctx, roleListen(&cfg, node), roleHandler(ctl.Status, node, cfg.Floating.Addresses, sw, buckets), log)
	log.Info("starting the HA controller", "version", version, "node", string(node.ID), "peer", string(node.Peer.ID), "mode", cfg.Mode)
	err = ctl.Run(ctx)
	if mgrDone != nil {
		// On a host shutdown the manager signals its buckets Released
		// before the process ends (bounded inside the manager).
		select {
		case <-mgrDone:
		case <-time.After(5 * time.Second):
		}
	}
	return err
}

// startBuckets starts the dual-active bucket manager: its peer channel on
// the pair link, its CLI socket and its loop. It runs until ctx ends.
func startBuckets(ctx context.Context, cfgPath string, cfg epdg.Config, node hanode.Node, key []byte, images epdg.ImageChecker,
	audit func(map[string]any), log *slog.Logger) (*epdg.Manager, chan struct{}) {
	b := cfg.Buckets
	boot, err := ha.ReadBootID()
	if err != nil {
		boot = "unknown"
	}
	peer := &epdg.UDPPeer{Key: epdg.BucketKey(key), Self: string(node.ID), Peer: string(node.Peer.ID),
		Local:  netip.AddrPortFrom(node.Link, uint16(b.PeerPort)),
		Remote: netip.AddrPortFrom(node.Peer.Link, uint16(b.PeerPort)),
		// CLOCK_BOOTTIME only grows within a boot, so a restarted
		// controller passes the peer's replay check at once.
		Boot: boot, Seq: ha.BootTimeSeq, Now: time.Now, Log: log}
	m := epdg.NewManager(node, cfg, epdg.WithBucketLogger(log), epdg.WithPeer(peer), epdg.WithBoot(boot), epdg.WithBucketImages(images),
		epdg.WithAudit(audit), epdg.WithConfigLoader(func() (epdg.Config, error) { return epdg.LoadConfig(cfgPath) }))
	go peer.Serve(ctx, m.Receive)
	go func() {
		if err := m.ServeSocket(ctx, epdg.DefaultBucketPaths(cfg).Socket, log); err != nil {
			log.Error("the bucket socket stopped", "err", err)
		}
	}()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = m.Run(ctx)
	}()
	log.Info("starting the bucket manager", "buckets", len(b.Addresses), "peer_port", b.PeerPort)
	return m, done
}
