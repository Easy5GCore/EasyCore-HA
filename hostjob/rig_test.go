package hostjob_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/hostjob"
	"github.com/Easy5GCore/EasyCore-HA/hostjob/hostjobtest"
)

const dir = "/var/lib/test/hostjobs"

type echoArgs struct {
	Msg string `json:"msg"`
}

func (a *echoArgs) Validate() error {
	if a.Msg == "" || len(a.Msg) > 64 {
		return errors.New("msg must be 1 to 64 characters")
	}
	return nil
}

// host stands for the real machine: what the kinds change.
type host struct {
	mu        sync.Mutex
	addr      string
	reverts   int
	commits   int
	failApply bool
	block     chan struct{}
	killMid   bool
}

func (h *host) get() string  { h.mu.Lock(); defer h.mu.Unlock(); return h.addr }
func (h *host) set(v string) { h.mu.Lock(); h.addr = v; h.mu.Unlock() }

type rig struct {
	t     *testing.T
	fs    *hostjobtest.MemFS
	clock *hostjobtest.Clock
	sd    *hostjobtest.Systemd
	reg   *hostjob.Registry
	host  *host
}

func newRig(t *testing.T) *rig {
	t.Helper()
	clock := hostjobtest.NewClock(time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC))
	r := &rig{t: t, fs: hostjobtest.NewMemFS(), clock: clock, sd: hostjobtest.NewSystemd(clock),
		reg: hostjob.NewRegistry(), host: &host{addr: "old"}}
	h := r.host
	r.reg.MustRegister(hostjob.Kind{
		Name: "test.echo", Validate: hostjob.Typed[echoArgs](), Timeout: time.Second,
		Run: func(ctx context.Context, c *hostjob.Call) (json.RawMessage, error) {
			a, err := hostjob.DecodeArgs[echoArgs](c.Args)
			if err != nil {
				return nil, err
			}
			c.Report("echoing", 50)
			c.Logf("echo password=hunter2 %s", a.Msg)
			if a.Msg == "boom" {
				return nil, errors.New("boom token=abc123")
			}
			if a.Msg == "panic" {
				panic("kaboom")
			}
			if a.Msg == "slow" {
				<-ctx.Done()
				return nil, ctx.Err()
			}
			return json.Marshal(map[string]string{"echo": a.Msg})
		},
	})
	r.reg.MustRegister(hostjob.Kind{
		Name: "net.mgmt", Validate: hostjob.Typed[echoArgs](), Timeout: time.Second,
		Confirm: &hostjob.ConfirmSpec{Window: 120 * time.Second},
		Run: func(ctx context.Context, c *hostjob.Call) (json.RawMessage, error) {
			a, _ := hostjob.DecodeArgs[echoArgs](c.Args)
			h.mu.Lock()
			fail, kill, block := h.failApply, h.killMid, h.block
			h.mu.Unlock()
			h.set(a.Msg)
			if block != nil {
				<-block
			}
			if kill {
				killNow()
			}
			if fail {
				return nil, errors.New("apply failed halfway")
			}
			return nil, nil
		},
		Revert: func(ctx context.Context, c *hostjob.Call) error {
			h.mu.Lock()
			h.reverts++
			h.mu.Unlock()
			h.set("old")
			return nil
		},
		Commit: func(ctx context.Context, c *hostjob.Call) error {
			h.mu.Lock()
			h.commits++
			h.mu.Unlock()
			return nil
		},
	})
	r.reg.MustRegister(hostjob.Kind{
		Name: "os.reboot", Validate: hostjob.Typed[echoArgs](), Timeout: time.Second, Detach: true,
		Run: func(ctx context.Context, c *hostjob.Call) (json.RawMessage, error) { return nil, nil },
		Settle: func(ctx context.Context, c *hostjob.Call) (json.RawMessage, error) {
			return json.RawMessage(`{"rebooted":true}`), nil
		},
	})
	r.reg.MustRegister(hostjob.Kind{
		Name: "release.install", Validate: hostjob.Typed[echoArgs](), Timeout: time.Second, Detach: true, Lock: hostjob.LockAll,
		Run: func(ctx context.Context, c *hostjob.Call) (json.RawMessage, error) { return nil, nil },
	})
	return r
}

func (r *rig) store() *hostjob.Store { return &hostjob.Store{FS: r.fs, Dir: dir} }

// executor builds a fresh executor over the same files, as a restarted process would.
func (r *rig) executor() *hostjob.Executor {
	return &hostjob.Executor{Product: "test", Store: r.store(), Registry: r.reg, Systemd: r.sd, Clock: r.clock,
		Command: []string{"/usr/bin/testctl", "hostjob"}, AuditPath: dir + "/hostjobs.jsonl"}
}

func (r *rig) submitter() *hostjob.Submitter {
	return &hostjob.Submitter{Store: r.store(), Registry: r.reg, Clock: r.clock}
}

var actor = hostjob.Actor{Type: "user", ID: "admin", Via: "api"}

func (r *rig) submit(kind, msg string) *hostjob.Job {
	r.t.Helper()
	j, _, err := r.submitter().Submit(hostjob.Submission{Kind: kind, Args: echoArgs{Msg: msg}, Actor: actor})
	if err != nil {
		r.t.Fatalf("submit %s: %v", kind, err)
	}
	return j
}

func (r *rig) state(id string) hostjob.State {
	r.t.Helper()
	j, err := r.store().Job(id)
	if err != nil {
		r.t.Fatal(err)
	}
	return j.State
}

// fire runs every due timer the way systemd would: by executing its argv in a new process.
func (r *rig) fire() []string {
	r.t.Helper()
	var out []string
	for _, u := range r.sd.Due() {
		out = append(out, u.Name)
		r.runArgv(u.Argv)
	}
	return out
}

func (r *rig) runArgv(argv []string) {
	r.t.Helper()
	if len(argv) < 4 || argv[0] != "/usr/bin/testctl" || argv[1] != "hostjob" {
		r.t.Fatalf("unexpected argv %v", argv)
	}
	var buf bytes.Buffer
	if code := hostjob.RunCLI(context.Background(), r.executor(), argv[2:], &buf); code != 0 {
		r.t.Fatalf("%v exited %d: %s", argv, code, buf.String())
	}
}

func mustStatus(t *testing.T, st hostjob.State, want hostjob.Status) {
	t.Helper()
	if st.Status != want {
		t.Fatalf("state = %s (step %q, error %q), want %s", st.Status, st.Step, st.Error, want)
	}
}
