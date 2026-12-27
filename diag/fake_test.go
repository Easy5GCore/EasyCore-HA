package diag

import (
	"context"
	"os"
	"strconv"
	"strings"
	"sync"
)

// fakeExec answers programs from a table keyed by the joined argv (or its first word).
type fakeExec struct {
	mu    sync.Mutex
	calls [][]string
	out   map[string]string
	exit  map[string]int
	// onRun runs when argv[0] matches (a capture writes its file here).
	onRun map[string]func(argv []string)
	block map[string]chan struct{}
}

func newFake() *fakeExec {
	return &fakeExec{out: map[string]string{}, exit: map[string]int{}, onRun: map[string]func([]string){}, block: map[string]chan struct{}{}}
}

func (f *fakeExec) Run(ctx context.Context, argv []string, o ExecOpts) ExecResult {
	f.mu.Lock()
	f.calls = append(f.calls, append([]string{}, argv...))
	key := strings.Join(argv, " ")
	out, ok := f.out[key]
	if !ok {
		out, ok = f.out[argv[0]]
	}
	code := f.exit[key]
	hook := f.onRun[argv[0]]
	blk := f.block[argv[0]]
	f.mu.Unlock()
	if !ok {
		return ExecResult{ExitCode: -1, Err: ErrNoTool}
	}
	if hook != nil {
		hook(argv)
	}
	if blk != nil {
		select {
		case <-blk:
		case <-ctx.Done():
			return ExecResult{Out: []byte(out), ExitCode: -1, Err: ctx.Err()}
		}
	}
	res := ExecResult{Out: []byte(out), ExitCode: code}
	if o.MaxOut > 0 && len(res.Out) > o.MaxOut {
		res.Out, res.Truncated = res.Out[:o.MaxOut], true
	}
	return res
}

func (f *fakeExec) last(prog string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := len(f.calls) - 1; i >= 0; i-- {
		if f.calls[i][0] == prog {
			return f.calls[i]
		}
	}
	return nil
}

func writeSized(path string, n int) {
	_ = os.WriteFile(path, make([]byte, n), 0o600)
}

func itoa(n int) string { return strconv.Itoa(n) }
