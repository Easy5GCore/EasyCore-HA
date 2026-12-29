// Command easycore-ha is the active/standby controller of an ePDG host pair
// and the command line that drives it.
//
//	easycore-ha run [-config FILE] [-node FILE] [-key FILE]   the daemon
//	easycore-ha status [-json]
//	easycore-ha switchover
//	easycore-ha maintenance on|off [-reason TEXT]
//	easycore-ha release
//	easycore-ha promote -force [-override-routing -confirm TEXT]
//	easycore-ha init -node a|b ...                            write the node identity and the pair key
//	easycore-ha switchover-key [-key FILE]                    print the key of the signed remote switchover
//	easycore-ha check [-config FILE] [-node FILE]             validate, change nothing
//	easycore-ha buckets [events|reload|retire] [-json]        dual-active: the buckets (buckets.go)
//	easycore-ha bucket move|drain|undrain|handback|rebalance  dual-active: operator commands
//	easycore-ha serve restart -node a|b|both [-force]         dual-active: drained restart of the ePDG
//	easycore-ha version
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/Easy5GCore/EasyCore-HA/hanode"
)

// version is set at build time (-ldflags "-X main.version=...").
var version = "dev"

// product is the ePDG host as the HA module sees it: no database, files
// only; the GTP-C restart counter is passed to the controller explicitly.
var product = hanode.Product{Name: "epdg", Display: "ePDG"}

func main() {
	if err := hanode.Configure(product); err != nil {
		fmt.Fprintln(os.Stderr, "easycore-ha:", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(execute(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

const usage = `usage: easycore-ha <command> [flags]

commands:
  run          run the HA controller (the systemd service)
  status       show this node's role and the pair's state (-json for the raw status)
  switchover   hand the service to the peer in an orderly way
  maintenance  on|off: stop (or allow) automatic failover for the pair
  release      give the service up on this node (graceful)
  promote      take the service over now (needs -force)
  init         write this node's identity and the pair key
  switchover-key  print the key the packet core signs a remote switchover with
  check        validate the configuration and show what it would manage
  buckets      dual-active: the buckets, who holds them and why (-json); events, reload, retire
  bucket       dual-active: move -addr A -to a|b, drain -node N, undrain -node N, handback, rebalance
  serve        dual-active: restart -node a|b|both (drained: the buckets move first)
  version      print the version
`

// execute runs one command and returns the exit status.
func execute(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	var err error
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "run":
		err = cmdRun(ctx, rest, stderr)
	case "status", "switchover", "maintenance", "release", "promote":
		err = cmdControl(ctx, cmd, rest, stdout, stderr)
	case "init":
		err = cmdInit(rest, stdin, stdout, stderr)
	case "switchover-key":
		err = cmdSwitchoverKey(rest, stdout, stderr)
	case "check":
		err = cmdCheck(rest, stdout, stderr)
	case "buckets":
		err = cmdBuckets(ctx, rest, stdout, stderr)
	case "bucket":
		err = cmdBucket(ctx, rest, stdout, stderr)
	case "serve":
		err = cmdServe(ctx, rest, stdout, stderr)
	case "version", "-version", "--version":
		fmt.Fprintf(stdout, "easycore-ha %s\n", version)
	case "help", "-h", "-help", "--help":
		fmt.Fprint(stdout, usage)
	default:
		fmt.Fprintf(stderr, "easycore-ha: unknown command %q\n\n%s", cmd, usage)
		return 2
	}
	if err != nil {
		if err == errUsage {
			return 2
		}
		if err == errRefused {
			return 1 // the answer says why
		}
		fmt.Fprintln(stderr, "easycore-ha:", err)
		return 1
	}
	return 0
}
