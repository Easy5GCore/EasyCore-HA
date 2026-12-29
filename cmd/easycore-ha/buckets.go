package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/epdg"
	"github.com/Easy5GCore/EasyCore-HA/hanode"
)

// The dual-active commands: the bucket manager's view, its event feed, the
// reload of its settings, and the operator's commands. Each talks to the
// bucket socket of this node; the manager forwards a command to the node it
// belongs to over the peer channel, so either node accepts every command.
//
//	easycore-ha buckets [-json]
//	easycore-ha buckets events [-after SEQ] [-limit N] [-json]
//	easycore-ha buckets reload [-json]
//	easycore-ha buckets retire [-force] [-json]
//	easycore-ha bucket move -addr A -to a|b [-force] [-json]
//	easycore-ha bucket drain -node a|b [-force] [-json]
//	easycore-ha bucket undrain -node a|b [-json]
//	easycore-ha bucket handback [-json]
//	easycore-ha bucket rebalance [-json]
//	easycore-ha serve restart -node a|b|both [-force] [-json]

// errRefused: the manager refused; the answer is printed already.
var errRefused = errors.New("refused")

// bucketClient is the part of epdg.BucketClient the commands use (tests
// fake it).
type bucketClient interface {
	Status(ctx context.Context) (epdg.BucketsStatus, error)
	Events(ctx context.Context, after uint64, limit int) (epdg.EventsPage, error)
	Do(ctx context.Context, c epdg.Command) (epdg.Result, error)
}

// newBucketClient is replaced by tests.
var newBucketClient = func(socket string) bucketClient { return epdg.BucketClient{Socket: socket} }

// loadMode reads the configuration for its mode (and the socket path); a
// node in active-standby has no bucket manager.
var loadMode = func(path string) (epdg.Config, error) { return epdg.LoadConfig(path) }

func printJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// cmdBuckets is `easycore-ha buckets [events|reload|retire]`.
func cmdBuckets(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	sub := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub, args = args[0], args[1:]
	}
	fs := newFlags("buckets", stderr)
	cfgPath := fs.String("config", epdg.DefaultConfigPath, "ePDG HA configuration file")
	asJSON := fs.Bool("json", false, "print JSON")
	after := fs.Uint64("after", 0, "events: the sequence number to read after")
	limit := fs.Int("limit", 0, "events: at most this many (default and most: 10000)")
	force := fs.Bool("force", false, "retire: release the buckets even with calls on them (they drop)")
	if err := parse(fs, args); err != nil {
		return err
	}
	cfg, err := loadMode(*cfgPath)
	if err != nil {
		return err
	}
	if sub == "retire" {
		return cmdRetire(ctx, cfg, *force, *asJSON, stdout)
	}
	if !cfg.DualActive() {
		// EasyManager reads this to tell a kit that supports buckets on an
		// active-standby node.
		switch {
		case *asJSON && sub == "events":
			return printJSON(stdout, epdg.EventsPage{Mode: epdg.ModeActiveStandby, Events: []epdg.Event{}})
		case *asJSON:
			return printJSON(stdout, map[string]string{"mode": epdg.ModeActiveStandby})
		}
		fmt.Fprintln(stdout, "Mode: Active-Standby (No Buckets)")
		return nil
	}
	c := newBucketClient(epdg.DefaultBucketPaths(cfg).Socket)
	switch sub {
	case "":
		ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		st, err := c.Status(ctx)
		if err != nil {
			return err
		}
		if *asJSON {
			return printJSON(stdout, st)
		}
		printBuckets(stdout, st)
		return nil
	case "events":
		ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		p, err := c.Events(ctx, *after, *limit)
		if err != nil {
			return err
		}
		if *asJSON {
			return printJSON(stdout, p)
		}
		printEvents(stdout, p)
		return nil
	case "reload":
		return runBucketCommand(ctx, c, epdg.Command{Kind: "reload"}, "Reload", *asJSON, stdout)
	}
	fmt.Fprintf(stderr, "easycore-ha buckets: unknown %q (events, reload or retire)\n", sub)
	return errUsage
}

// cmdRetire is `easycore-ha buckets retire`: this node leaves dual-active
// (before its controller restarts in active-standby). The running bucket
// manager does it, whatever the file says by now (a render may have come
// first); with none running there is nothing to retire but a leftover
// bucket guard.
func cmdRetire(ctx context.Context, cfg epdg.Config, force, asJSON bool, stdout io.Writer) error {
	sock := epdg.DefaultBucketPaths(cfg).Socket
	if !cfg.DualActive() && !socketPresent(sock) {
		r := epdg.Result{Accepted: true, Reason: "no bucket manager runs: nothing to retire", Moved: []string{}, SkippedCalls: []string{}}
		if removed, err := epdg.RemoveBucketGuard(ctx, retireRunner, ""); err != nil {
			return err
		} else if removed {
			r.Reason = "no bucket manager runs: removed the leftover bucket guard"
		}
		if asJSON {
			return printJSON(stdout, r)
		}
		fmt.Fprintf(stdout, "Retire: Accepted\nReason: %s\n", r.Reason)
		return nil
	}
	return runBucketCommand(ctx, newBucketClient(sock), epdg.Command{Kind: "retire", Force: force}, "Retire", asJSON, stdout)
}

// socketPresent and retireRunner are replaced by tests.
var (
	socketPresent = func(path string) bool {
		fi, err := os.Stat(path)
		return err == nil && fi.Mode()&os.ModeSocket != 0
	}
	retireRunner epdg.Runner = epdg.ExecRunner{}
)

// cmdBucket is `easycore-ha bucket move|drain|undrain|handback|rebalance`.
func cmdBucket(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "easycore-ha bucket: move, drain, undrain, handback or rebalance")
		return errUsage
	}
	kind, args := args[0], args[1:]
	fs := newFlags("bucket "+kind, stderr)
	cfgPath := fs.String("config", epdg.DefaultConfigPath, "ePDG HA configuration file")
	asJSON := fs.Bool("json", false, "print the answer as JSON")
	var addr, to, node *string
	var force *bool
	switch kind {
	case "move":
		addr = fs.String("addr", "", "the bucket's address")
		to = fs.String("to", "", "the node to move it to: a or b")
		force = fs.Bool("force", false, "move it even with calls on it (they drop)")
	case "drain":
		node = fs.String("node", "", "the node: a or b")
		force = fs.Bool("force", false, "move every bucket, calls or not (they drop)")
	case "undrain":
		node = fs.String("node", "", "the node: a or b")
	case "handback", "rebalance":
	default:
		fmt.Fprintf(stderr, "easycore-ha bucket: unknown %q (move, drain, undrain, handback, rebalance)\n", kind)
		return errUsage
	}
	if err := parse(fs, args); err != nil {
		return err
	}
	c := epdg.Command{Kind: kind}
	if addr != nil {
		if *addr == "" || *to == "" {
			fmt.Fprintln(stderr, "easycore-ha bucket move: -addr and -to are required")
			return errUsage
		}
		c.Addr, c.To = *addr, *to
	}
	if node != nil {
		if *node != string(hanode.A) && *node != string(hanode.B) {
			fmt.Fprintf(stderr, "easycore-ha bucket %s: -node a or b\n", kind)
			return errUsage
		}
		c.Node = *node
	}
	if force != nil {
		c.Force = *force
	}
	bc, err := dualActiveClient(*cfgPath)
	if err != nil {
		return err
	}
	return runBucketCommand(ctx, bc, c, Title(kind), *asJSON, stdout)
}

// cmdServe is `easycore-ha serve restart -node a|b|both`.
func cmdServe(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] != "restart" {
		fmt.Fprintln(stderr, "easycore-ha serve: restart -node a|b|both [-force]")
		return errUsage
	}
	fs := newFlags("serve restart", stderr)
	cfgPath := fs.String("config", epdg.DefaultConfigPath, "ePDG HA configuration file")
	asJSON := fs.Bool("json", false, "print the answer as JSON")
	node := fs.String("node", "", "the node: a, b or both (one after the other)")
	force := fs.Bool("force", false, "restart even with calls (they drop), or with the peer not taking buckets")
	if err := parse(fs, args[1:]); err != nil {
		return err
	}
	if *node != "a" && *node != "b" && *node != "both" {
		fmt.Fprintln(stderr, "easycore-ha serve restart: -node a, b or both")
		return errUsage
	}
	bc, err := dualActiveClient(*cfgPath)
	if err != nil {
		return err
	}
	return runBucketCommand(ctx, bc, epdg.Command{Kind: "restart", Node: *node, Force: *force}, "Drained Restart", *asJSON, stdout)
}

func dualActiveClient(cfgPath string) (bucketClient, error) {
	cfg, err := loadMode(cfgPath)
	if err != nil {
		return nil, err
	}
	if !cfg.DualActive() {
		return nil, errors.New("this node is active-standby: it has no buckets")
	}
	return newBucketClient(epdg.DefaultBucketPaths(cfg).Socket), nil
}

// runBucketCommand sends c and prints the answer; a refusal exits 1 (the
// JSON answer is printed either way).
func runBucketCommand(ctx context.Context, bc bucketClient, c epdg.Command, what string, asJSON bool, stdout io.Writer) error {
	ctx, cancel := context.WithTimeout(ctx, epdg.CommandTimeout(c)+10*time.Second)
	defer cancel()
	r, err := bc.Do(ctx, c)
	if err != nil {
		return err
	}
	if asJSON {
		if err := printJSON(stdout, r); err != nil {
			return err
		}
	} else {
		state := "Accepted"
		if !r.Accepted {
			state = "Refused"
		}
		fmt.Fprintf(stdout, "%s: %s\n", what, state)
		if r.Reason != "" {
			fmt.Fprintf(stdout, "Reason: %s\n", r.Reason)
		}
		if len(r.Moved) > 0 {
			fmt.Fprintf(stdout, "Moved: %s\n", strings.Join(r.Moved, ", "))
		}
		if len(r.SkippedCalls) > 0 {
			fmt.Fprintf(stdout, "Kept For Calls: %s\n", strings.Join(r.SkippedCalls, ", "))
		}
	}
	if !r.Accepted {
		return errRefused
	}
	return nil
}

func up(s string) string { return strings.ToUpper(s) }

func printBuckets(w io.Writer, st epdg.BucketsStatus) {
	p := func(label, f string, a ...any) { fmt.Fprintf(w, "%s: %s\n", label, fmt.Sprintf(f, a...)) }
	p("Mode", "Dual-Active")
	p("Node", "%s (Peer %s)", up(st.Node), up(st.Peer))
	p("Term", "%d", st.Term)
	for _, id := range []string{st.Node, st.Peer} {
		s := st.Serving[id]
		state := Title(s.Phase)
		if s.Draining {
			state += ", Drained"
		}
		if s.Taking {
			state += ", Taking Buckets"
		}
		actual := "-"
		if s.ActualShare != nil {
			actual = fmt.Sprintf("%.1f%%", *s.ActualShare)
		}
		p("Node "+up(id), "%s, Held %d, Sessions %d, Calls %d, Weight %d, Target %.1f%%, Actual %s", state, s.Held, s.Sessions, s.Calls, s.Weight, s.TargetShare, actual)
		if s.Detail != "" && s.Phase != "ready" {
			p("  Detail", "%s", s.Detail)
		}
	}
	p("Balance", "Deviation %.1f%%", st.Balance.DeviationPct)
	set := st.Settings
	p("Settings", "Preferred %s, Auto Hand-Back %s, Hold Down %s, Moves %d Of %d Per 10 Min", up(set.Preferred), yesNo(set.AutoHandback), set.HoldDown, set.MovesRecent, set.MaxMoves)
	for _, b := range st.Buckets {
		holder := up(b.Holder)
		if holder == "" {
			holder = "None"
		}
		p(fmt.Sprintf("Bucket %d", b.Index), "%s, Holder %s, Preferred %s, %s, Cost %d, Sessions %d, Calls %d, Accepting %s",
			b.Address, holder, up(b.Preferred), Title(b.State), b.Cost, b.Sessions, b.Calls, yesNo(b.Accepting))
		if b.LastMove != nil {
			p("  Last Move", "%s %s To %s (%s)", b.LastMove.At.Local().Format("2006-01-02 15:04:05"), up(b.LastMove.From), up(b.LastMove.To), b.LastMove.Reason)
		}
	}
	keys := make([]string, 0, len(st.HoldDownUntil))
	for k := range st.HoldDownUntil {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		p("Hand-Back", "%s At %s", k, st.HoldDownUntil[k].Local().Format("2006-01-02 15:04:05"))
	}
	p("Peer Channel", "%s, Bucket Lists %s", map[bool]string{true: "Fresh", false: "Silent"}[st.Channel.Fresh],
		map[bool]string{true: "Match", false: "Differ"}[st.Channel.ConfigMatch])
	for _, a := range st.Alerts {
		p("Alert", "%s", a)
	}
}

func printEvents(w io.Writer, p epdg.EventsPage) {
	for _, e := range p.Events {
		line := fmt.Sprintf("%d %s %s", e.Seq, e.At.Local().Format("2006-01-02 15:04:05.000"), e.Type)
		if e.Address != "" {
			line += " " + e.Address
		}
		if e.From != "" || e.To != "" {
			line += fmt.Sprintf(" %s->%s", up(e.From), up(e.To))
		}
		if e.Reason != "" {
			line += " (" + e.Reason + ")"
		}
		fmt.Fprintln(w, line)
	}
	fmt.Fprintf(w, "Next: %d (Boot %s)\n", p.Next, p.BootID)
}
