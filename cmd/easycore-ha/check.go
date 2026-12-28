package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/Easy5GCore/EasyCore-HA/epdg"
	"github.com/Easy5GCore/EasyCore-HA/hanode"
)

// cmdCheck validates the ePDG configuration and the node identity and says
// what the controller would manage. It changes nothing.
func cmdCheck(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("check", stderr)
	cfgPath := fs.String("config", epdg.DefaultConfigPath, "ePDG HA configuration file")
	nodePath := fs.String("node", hanode.Path, "node identity file")
	if err := parse(fs, args); err != nil {
		return err
	}
	cfg, err := epdg.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	p := func(label, value string) { fmt.Fprintf(stdout, "%s: %s\n", label, value) }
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
	for _, r := range cfg.Routes {
		p("Route", fmt.Sprintf("%s Via %s Dev %s Src %s", r.To, r.Via, r.Dev, r.Src))
	}
	p("Floating Cost Carried By", fmt.Sprintf("Interface %s In %s (Applied With vtysh, Never A Reload)", cfg.OSPFInterface, cfg.FRRConf))
	for i, u := range cfg.Units {
		p(fmt.Sprintf("Unit %d", i+1), fmt.Sprintf("%s (Waits Up To %s)", u.Name, cfg.Wait))
		for _, l := range u.Listen {
			p("  Listener", l)
		}
		for _, x := range u.XDP {
			p("  XDP Program On", x)
		}
		for _, x := range u.TCX {
			p("  Tcx Program On", x)
		}
	}
	p("Active Target", hanode.ActiveTarget)
	p("Active Marker", hanode.ActiveMarker)
	p("Kill By Cgroup", "/sys/fs/cgroup/"+cfg.Slice+"/cgroup.kill")
	p("Status URL", cfg.StatusURL)
	c := cfg.Cleanup
	p("Cleanup", fmt.Sprintf("Xfrm Interface %q, Flush Xfrm %s, Route Protocol %d", c.XfrmInterface, yesNo(c.FlushXfrm), c.RouteProtocol))
	if cfg.RestartCounter != "" {
		p("GTP-C Restart Counter", cfg.RestartCounter)
	}
	p("Guard Table", "inet "+epdg.GuardTable)
	p("File Sync Paths", strings.Join(cfg.Sync.Paths, ", "))
	p("File Sync Trees", strings.Join(cfg.Sync.Trees, ", "))
	if !cfg.DualActive() {
		p("Mode", "Active-Standby")
		return nil
	}
	p("Mode", "Dual-Active (The AAA Active-Standby, The SWu Addresses As Buckets On Both Nodes)")
	checkBuckets(p, cfg)
	return nil
}

// checkBuckets prints the dual-active part: the buckets, the serving unit
// and the bucket manager's settings.
func checkBuckets(p func(label, value string), cfg epdg.Config) {
	b := cfg.Buckets
	paths := epdg.DefaultBucketPaths(cfg)
	for i, a := range b.Addresses {
		p(fmt.Sprintf("Bucket %d", i), fmt.Sprintf("%s On %s, Preferred %s (Drop-In %s)", a.Address, b.LinkName(i), strings.ToUpper(a.Preferred),
			hanode.NetworkDropinDir+"/"+b.NetworkFile(i)+".d/ha.conf"))
	}
	w := b.Weight()
	p("Weights", fmt.Sprintf("A %d, B %d", w.A, w.B))
	p("Serving Unit", fmt.Sprintf("%s (Slice %s, Marker %s)", b.Serving.Unit, b.Serving.Slice, paths.Serving))
	for _, l := range b.Serving.Listen {
		p("  Listener", l)
	}
	for _, x := range b.Serving.XDP {
		p("  XDP Program On", x)
	}
	for _, x := range b.Serving.TCX {
		p("  Tcx Program On", x)
	}
	p("  Status URL", b.Serving.StatusURL)
	p("  Admin URL", b.Serving.AdminURL)
	p("  Restarted Drained When These Change", strings.Join(b.Serving.Reads, ", "))
	for _, r := range b.Routes {
		p("Bucket Route", fmt.Sprintf("%s Via %s Dev %s (No Source)", r.To, r.Via, r.Dev))
	}
	p("Bucket Guard Table", "inet "+b.GuardTable)
	p("Bucket Peer Channel", fmt.Sprintf("UDP %d On The Pair Link", b.PeerPort))
	p("Bucket Socket", paths.Socket)
	p("Bucket State", paths.State)
	p("Hand-Back", fmt.Sprintf("Automatic %s, Hold Down %s, At Most %d Moves Per 10 Min", yesNo(b.AutoHandbackOn()), b.HoldDown, b.MaxMoves))
	p("Move Window", b.MoveWindow.String())
	p("Dead Interval", b.DeadInterval.String())
	p("Call Free", fmt.Sprintf("Quiet %s Below %d Bit/s", b.CallFree.Quiet, b.CallFree.RTPBps))
	p("Drain Wait", b.DrainWait.String())
}
