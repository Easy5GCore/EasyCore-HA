package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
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
	data, err := filedata.New(filedata.Config{Node: node, Key: key, Paths: cfg.Sync.Paths, Trees: cfg.Sync.Trees, Log: log})
	if err != nil {
		return err
	}
	go data.Serve(ctx)
	// The container images the services need: a standby without one is not
	// eligible, and copies it from the active node over the pair link.
	imgCheck := &imagesync.Checker{Run: imagesync.ExecRunner{}, Log: log}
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
	ctl, err := ha.New(hc)
	if err != nil {
		return err
	}
	// The public role, and on it the signed switchover the packet core
	// sends (its key derived from the pair key; switchover.go).
	imgActive := func() bool { _, err := os.Stat(hanode.ActiveMarker); return err == nil }
	imgToken := imagesync.Token(key)
	go imagesync.Serve(ctx, imagesync.Addr(node.Link.String(), imagesync.DefaultPort),
		&imagesync.Server{Token: imgToken, Check: imgCheck, Active: imgActive, Log: log, Audit: ctl.RecordAudit}, log)
	go imagesync.Loop(ctx, &imagesync.Client{Base: "http://" + imagesync.Addr(node.Peer.Link.String(), imagesync.DefaultPort),
		Token: imgToken, Check: imgCheck, Log: log, Audit: ctl.RecordAudit}, imgActive, 30*time.Second, 5*time.Minute, log)
	sw := newRemoteSwitch(key, node, ctl.Status, ctl.Switchover, ctl.RecordAudit, log)
	go serveRole(ctx, roleListen(&cfg, node), roleHandler(ctl.Status, node, cfg.Floating.Addresses, sw), log)
	log.Info("starting the HA controller", "version", version, "node", string(node.ID), "peer", string(node.Peer.ID))
	return ctl.Run(ctx)
}
