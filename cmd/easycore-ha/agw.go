package main

// The EasyAGW pair (built with -ldflags "-X main.productName=agw"): the same
// controller, heartbeats, file sync, public role and signed switchover as the
// ePDG pair in active-standby, with package agw as the network part. No
// container images, no buckets.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"

	"github.com/Easy5GCore/EasyCore-HA/agw"
	"github.com/Easy5GCore/EasyCore-HA/filedata"
	"github.com/Easy5GCore/EasyCore-HA/ha"
	"github.com/Easy5GCore/EasyCore-HA/hanode"
)

// cmdRunAGW is `easycore-ha run` of an EasyAGW node. A host without a node
// identity is a single node and has nothing to do.
func cmdRunAGW(ctx context.Context, args []string, stderr io.Writer) error {
	fs := newFlags("run", stderr)
	cfgPath := fs.String("config", agw.DefaultConfigPath, "EasyAGW HA configuration file")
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
	cfg, err := agw.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	// The files the standby copies (the daemon's live settings, which the
	// kit's management API exports on the active node and merges on the
	// standby), served while this node is active, fetched while it is not.
	data, err := filedata.New(filedata.Config{Node: node, Key: key, Paths: cfg.Sync.Paths, Trees: cfg.Sync.Trees, Log: log,
		Release: releaseReader(cfg.Sync.ReleaseFile)})
	if err != nil {
		return err
	}
	go data.Serve(ctx)
	network := agw.New(node, cfg, agw.WithLogger(log), agw.WithPauser(data))
	actions, err := ha.NewActions(network, data)
	if err != nil {
		return err
	}
	// Each node is its own GTP peer of the SMF (S2a from its own loopback)
	// and keeps its own GTP-C restart counter: the controller moves none.
	ctl, err := ha.New(ha.Config{Node: node, Key: key, Actions: actions, Log: log, SocketGID: -1, RestartCounterFiles: map[string]string{}})
	if err != nil {
		return err
	}
	sw := newRemoteSwitch(key, node, ctl.Status, ctl.Switchover, ctl.RecordAudit, log)
	go serveRole(ctx, roleListenAt(cfg.RoleListen, node), roleHandler(ctl.Status, node, cfg.Floating.Addresses, sw, nil), log)
	log.Info("starting the HA controller", "product", "agw", "version", version, "node", string(node.ID), "peer", string(node.Peer.ID))
	return ctl.Run(ctx)
}

// cmdCheckAGW validates the EasyAGW configuration and the node identity and
// says what the controller would manage. It changes nothing.
func cmdCheckAGW(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("check", stderr)
	cfgPath := fs.String("config", agw.DefaultConfigPath, "EasyAGW HA configuration file")
	nodePath := fs.String("node", hanode.Path, "node identity file")
	if err := parse(fs, args); err != nil {
		return err
	}
	cfg, err := agw.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	p := func(label, value string) { fmt.Fprintf(stdout, "%s: %s\n", label, value) }
	p("Product", "EasyAGW (Active-Standby)")
	p("Configuration", *cfgPath+" Is Valid")
	n, paired, err := nodeFor(*nodePath)
	if err != nil {
		return err
	}
	if paired {
		p("Node Identity", fmt.Sprintf("%s Is Valid (Node %s, Peer %s)", *nodePath, strings.ToUpper(string(n.ID)), strings.ToUpper(string(n.Peer.ID))))
	} else {
		p("Node Identity", *nodePath+" Not Found (A Single Node: The Controller Would Do Nothing)")
	}
	p("Floating Addresses", fmt.Sprintf("%s On %s (Drop-In In %s)", strings.Join(cfg.Floating.Addresses, ", "), cfg.Floating.Link, hanode.NetworkDropinDir+"/"+cfg.Floating.NetworkFile+".d/ha.conf"))
	p("Floating Cost Carried By", fmt.Sprintf("Interface %s In %s (Applied With vtysh, Never A Reload)", cfg.OSPFInterface, cfg.FRRConf))
	for i, u := range cfg.Units {
		p(fmt.Sprintf("Unit %d", i+1), fmt.Sprintf("%s (Waits Up To %s)", u.Name, cfg.Wait))
		for _, l := range u.Listen {
			p("  Listener", l)
		}
	}
	p("Role File", cfg.RoleFile+" (Active Before The Daemon Starts, Standby Before It Stops)")
	p("Daemon Health", cfg.HealthURL)
	if len(cfg.Checks) == 0 {
		p("Checks That Count", "Every Check The Daemon Reports")
	} else {
		p("Checks That Count", strings.Join(cfg.Checks, ", "))
	}
	if cfg.HasAccess() {
		g := cfg.Access.GARP
		p("Access Gateway", fmt.Sprintf("%s On %s (Gratuitous ARP: %d At Promotion, %s Apart, Then One Per Reconcile For %s)",
			cfg.Access.Gateway, cfg.Access.Interface, g.Count, g.Interval, *g.RepeatFor))
	} else {
		p("Access Gateway", "None (No Access Side: No Gratuitous ARP)")
	}
	p("Active Target", hanode.ActiveTarget)
	p("Active Marker", hanode.ActiveMarker)
	p("Kill By Cgroup", "/sys/fs/cgroup/"+cfg.Slice+"/cgroup.kill")
	if c := cfg.Cleanup; len(c.Links)+len(c.LinkPrefixes) > 0 {
		p("Cleanup", fmt.Sprintf("Links %s, Link Prefixes %s", strings.Join(c.Links, ", "), strings.Join(c.LinkPrefixes, ", ")))
	}
	p("Guard Table", "inet "+agw.GuardTable)
	p("File Sync Paths", strings.Join(cfg.Sync.Paths, ", "))
	p("File Sync Trees", strings.Join(cfg.Sync.Trees, ", "))
	p("Mode", "Active-Standby")
	return nil
}
