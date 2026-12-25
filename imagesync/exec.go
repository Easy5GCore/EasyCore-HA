package imagesync

import (
	"context"
	"fmt"
	"io"
	"os/exec"
	"strings"
)

// ExecRunner runs the real docker.
type ExecRunner struct{}

var env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}

// Run implements Runner (stdout only: a warning on stderr is not an image).
func (ExecRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = env
	var se strings.Builder
	cmd.Stderr = &se
	out, err := cmd.Output()
	if err != nil {
		return string(out), fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(se.String()))
	}
	return string(out), nil
}

// Save implements Runner.
func (ExecRunner) Save(ctx context.Context, ref string, w io.Writer) error {
	cmd := exec.CommandContext(ctx, "docker", "save", ref)
	cmd.Env = env
	cmd.Stdout = w
	var se strings.Builder
	cmd.Stderr = &se
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("docker save: %w: %s", err, strings.TrimSpace(se.String()))
	}
	return nil
}

// Load implements Runner.
func (ExecRunner) Load(ctx context.Context, r io.Reader) error {
	cmd := exec.CommandContext(ctx, "docker", "load")
	cmd.Env = env
	cmd.Stdin = r
	var se strings.Builder
	cmd.Stderr = &se
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(se.String()))
	}
	return nil
}
