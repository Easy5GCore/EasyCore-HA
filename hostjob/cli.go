package hostjob

import (
	"context"
	"fmt"
	"io"
)

// RunCLI implements the product ctl's "hostjob" subcommands, given the arguments after "hostjob":
//
//	run <id>      run one job in this process (the detached unit's command)
//	revert <id>   revert a pending change (the revert timer's command)
//	confirm <id>  confirm a pending change
//	process       sweep the job directory (the path unit's command)
//	guard         boot guard: revert unconfirmed changes, settle detached jobs
//	reconcile     settle jobs left unfinished by a crash
//
// It returns the process exit code.
func RunCLI(ctx context.Context, e *Executor, args []string, out io.Writer) int {
	fail := func(err error) int { fmt.Fprintln(out, "hostjob:", err); return 1 }
	if len(args) == 0 {
		return fail(fmt.Errorf("usage: hostjob run|revert|confirm <id> | process | guard | reconcile"))
	}
	needID := func() (string, bool) {
		if len(args) != 2 || !ValidID(args[1]) {
			fmt.Fprintln(out, "hostjob:", args[0], "needs one job id")
			return "", false
		}
		return args[1], true
	}
	var err error
	switch args[0] {
	case "run", "revert", "confirm":
		id, ok := needID()
		if !ok {
			return 2
		}
		switch args[0] {
		case "run":
			err = e.Run(ctx, id)
		case "revert":
			err = e.Revert(ctx, id)
		default:
			err = e.Confirm(ctx, id)
		}
	case "process":
		err = e.Sweep(ctx)
	case "guard", "reconcile":
		var oc []Outcome
		if args[0] == "guard" {
			oc, err = e.GuardBoot(ctx)
		} else {
			oc, err = e.Reconcile(ctx)
		}
		for _, o := range oc {
			fmt.Fprintf(out, "%s %s: %s", o.ID, o.Kind, o.Action)
			if o.Err != nil {
				fmt.Fprintf(out, " (error: %v)", o.Err)
				if err == nil {
					err = o.Err
				}
			}
			fmt.Fprintln(out)
		}
	default:
		return fail(fmt.Errorf("unknown subcommand %q", args[0]))
	}
	if err != nil {
		return fail(err)
	}
	return 0
}
