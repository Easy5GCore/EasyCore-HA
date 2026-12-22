package epdg

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
)

// Runner runs host commands. Everything the package does to the host that is
// not a file write goes through it, so tests run without root.
type Runner interface {
	// Run returns the command's combined output.
	Run(ctx context.Context, name string, args ...string) (string, error)
}

// ExecRunner runs real commands with a fixed environment.
type ExecRunner struct{}

// Run implements Runner.
func (ExecRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}
