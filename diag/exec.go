package diag

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// Exec runs one program. The real one never uses a shell; tests use a fake.
type Exec interface {
	Run(ctx context.Context, argv []string, o ExecOpts) ExecResult
}

// ExecOpts bound one run.
type ExecOpts struct {
	// MaxOut caps the captured output (stdout and stderr together); 0 means DefaultMaxOut.
	MaxOut int
}

// ExecResult is what a run did.
type ExecResult struct {
	Out       []byte
	Truncated bool
	// ExitCode is -1 when the program could not be started or was killed.
	ExitCode int
	// Err is set when the program could not start (missing tool) or the context ended.
	Err error
}

// DefaultMaxOut is the output cap of one program run.
const DefaultMaxOut = 96 << 10

// toolDirs is where the programs are looked for; PATH is not used.
var toolDirs = []string{"/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"}

// ErrNoTool says a program is not installed.
var ErrNoTool = errors.New("diag: the tool is not installed on this node")

// ResolveTool finds name (a bare program name) in the fixed directories.
func ResolveTool(name string) (string, error) {
	if name == "" || filepath.Base(name) != name {
		return "", fmt.Errorf("diag: bad tool name %q", name)
	}
	for _, d := range toolDirs {
		p := filepath.Join(d, name)
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() && st.Mode()&0o111 != 0 {
			return p, nil
		}
	}
	return "", fmt.Errorf("%w: %s", ErrNoTool, name)
}

// SysExec is the real Exec.
type SysExec struct{}

type capWriter struct {
	mu   sync.Mutex
	buf  bytes.Buffer
	max  int
	over bool
}

func (w *capWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if room := w.max - w.buf.Len(); room < len(p) {
		w.over = true
		if room > 0 {
			w.buf.Write(p[:room])
		}
		return len(p), nil
	}
	w.buf.Write(p)
	return len(p), nil
}

// Run starts argv[0] (a bare name) with the rest as its arguments, in its own process group, with
// a minimal environment. The group is killed when ctx ends.
func (SysExec) Run(ctx context.Context, argv []string, o ExecOpts) ExecResult {
	if len(argv) == 0 {
		return ExecResult{ExitCode: -1, Err: errors.New("diag: empty command")}
	}
	prog, err := ResolveTool(argv[0])
	if err != nil {
		return ExecResult{ExitCode: -1, Err: err}
	}
	max := o.MaxOut
	if max <= 0 {
		max = DefaultMaxOut
	}
	w := &capWriter{max: max}
	cmd := exec.CommandContext(ctx, prog, argv[1:]...) //nolint:gosec // argv only, program from a fixed directory list
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C", "SYSTEMD_PAGER=", "SYSTEMD_COLORS=0"}
	cmd.Stdout, cmd.Stderr = w, w
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 2 * time.Second
	err = cmd.Run()
	res := ExecResult{Out: w.buf.Bytes(), Truncated: w.over, ExitCode: 0}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			res.ExitCode = ee.ExitCode()
			if ctx.Err() != nil {
				res.Err = ctx.Err()
			}
		} else {
			res.ExitCode, res.Err = -1, err
		}
	}
	return res
}
