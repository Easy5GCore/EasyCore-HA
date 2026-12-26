package hostjob_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/hostjob"
)

func TestStateMachine(t *testing.T) {
	all := []hostjob.Status{hostjob.Queued, hostjob.Running, hostjob.AwaitingConfirm, hostjob.Succeeded,
		hostjob.Failed, hostjob.Reverted, hostjob.Canceled}
	allowed := map[[2]hostjob.Status]bool{
		{hostjob.Queued, hostjob.Running}:            true,
		{hostjob.Queued, hostjob.Canceled}:           true,
		{hostjob.Queued, hostjob.Failed}:             true,
		{hostjob.Running, hostjob.AwaitingConfirm}:   true,
		{hostjob.Running, hostjob.Succeeded}:         true,
		{hostjob.Running, hostjob.Failed}:            true,
		{hostjob.Running, hostjob.Reverted}:          true,
		{hostjob.AwaitingConfirm, hostjob.Succeeded}: true,
		{hostjob.AwaitingConfirm, hostjob.Reverted}:  true,
		{hostjob.AwaitingConfirm, hostjob.Failed}:    true,
	}
	for _, a := range all {
		for _, b := range all {
			if got := hostjob.CanTransition(a, b); got != allowed[[2]hostjob.Status{a, b}] {
				t.Errorf("%s -> %s = %v", a, b, got)
			}
		}
		term := a == hostjob.Succeeded || a == hostjob.Failed || a == hostjob.Reverted || a == hostjob.Canceled
		if a.Terminal() != term {
			t.Errorf("%s terminal = %v", a, a.Terminal())
		}
	}
	if hostjob.Status("bogus").Terminal() || hostjob.Status("bogus").Valid() || hostjob.Status("").Terminal() {
		t.Error("unknown status accepted")
	}
}

func TestRegistry(t *testing.T) {
	ok := func(context.Context, *hostjob.Call) (json.RawMessage, error) { return nil, nil }
	v := func(json.RawMessage) error { return nil }
	rv := func(context.Context, *hostjob.Call) error { return nil }
	good := hostjob.Kind{Name: "a.b", Validate: v, Run: ok, Timeout: time.Second}
	reg := hostjob.NewRegistry()
	if err := reg.Register(good); err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(good); err == nil {
		t.Error("duplicate accepted")
	}
	bad := map[string]hostjob.Kind{
		"name":           {Name: "Bad Name", Validate: v, Run: ok, Timeout: time.Second},
		"no dot":         {Name: "nodot", Validate: v, Run: ok, Timeout: time.Second},
		"validator":      {Name: "a.c", Run: ok, Timeout: time.Second},
		"runner":         {Name: "a.c", Validate: v, Timeout: time.Second},
		"timeout":        {Name: "a.c", Validate: v, Run: ok},
		"lock":           {Name: "a.c", Validate: v, Run: ok, Timeout: time.Second, Lock: "x y"},
		"no revert":      {Name: "a.c", Validate: v, Run: ok, Timeout: time.Second, Confirm: &hostjob.ConfirmSpec{Window: time.Minute}},
		"window short":   {Name: "a.c", Validate: v, Run: ok, Timeout: time.Second, Revert: rv, Confirm: &hostjob.ConfirmSpec{Window: time.Second}},
		"window long":    {Name: "a.c", Validate: v, Run: ok, Timeout: time.Second, Revert: rv, Confirm: &hostjob.ConfirmSpec{Window: 2 * time.Hour}},
		"detach+confirm": {Name: "a.c", Validate: v, Run: ok, Timeout: time.Second, Revert: rv, Detach: true, Confirm: &hostjob.ConfirmSpec{Window: time.Minute}},
	}
	for n, k := range bad {
		if err := reg.Register(k); err == nil {
			t.Errorf("%s accepted", n)
		}
	}
	if _, err := reg.Get("a.zzz"); !errors.Is(err, hostjob.ErrUnknownKind) {
		t.Error(err)
	}
	if got := reg.Names(); len(got) != 1 || got[0] != "a.b" {
		t.Error(got)
	}
	defer func() {
		if recover() == nil {
			t.Error("MustRegister did not panic")
		}
	}()
	reg.MustRegister(good)
}

func TestSubmitValidationAndIdempotency(t *testing.T) {
	r := newRig(t)
	s := r.submitter()
	if _, _, err := s.Submit(hostjob.Submission{Kind: "no.such", Actor: actor}); !errors.Is(err, hostjob.ErrUnknownKind) {
		t.Fatalf("unknown kind: %v", err)
	}
	for _, args := range []any{echoArgs{}, json.RawMessage(`{"msg":"a","bogus":1}`), json.RawMessage(`[1]`), json.RawMessage(`{`),
		json.RawMessage(`{"msg":"` + strings.Repeat("a", hostjob.MaxArgsBytes) + `"}`)} {
		if _, _, err := s.Submit(hostjob.Submission{Kind: "test.echo", Args: args, Actor: actor}); !errors.Is(err, hostjob.ErrInvalid) {
			t.Errorf("args %.30v: %v", args, err)
		}
	}
	if _, _, err := s.Submit(hostjob.Submission{Kind: "test.echo", Args: echoArgs{Msg: "a"}}); !errors.Is(err, hostjob.ErrInvalid) {
		t.Errorf("no actor: %v", err)
	}
	sub := hostjob.Submission{Kind: "test.echo", Args: echoArgs{Msg: "a"}, Actor: actor, IdempotencyKey: "retry-1"}
	j1, created, err := s.Submit(sub)
	if err != nil || !created {
		t.Fatal(err, created)
	}
	j2, created, err := s.Submit(sub)
	if err != nil || created || j2.Request.ID != j1.Request.ID {
		t.Fatalf("retry: %v %v", err, created)
	}
	sub.Args = echoArgs{Msg: "different"}
	if _, _, err := s.Submit(sub); !errors.Is(err, hostjob.ErrIdempotency) {
		t.Fatalf("mismatch: %v", err)
	}
	// Same key survives completion (EasyManager retries a finished call).
	_ = r.executor().Sweep(bg)
	sub.Args = echoArgs{Msg: "a"}
	if j3, created, err := s.Submit(sub); err != nil || created || j3.State.Status != hostjob.Queued && j3.State.Status != hostjob.Succeeded {
		t.Fatalf("after completion: %v %v", err, created)
	}
	if l, _ := s.List(); len(l) != 1 {
		t.Fatalf("%d jobs", len(l))
	}
	if _, err := s.Get("nonsense"); !errors.Is(err, hostjob.ErrNotFound) {
		t.Fatal(err)
	}
}

func TestExecutorConfigErrors(t *testing.T) {
	r := newRig(t)
	e := r.executor()
	e.Product = "Bad Product"
	if err := e.Sweep(bg); err == nil {
		t.Error("bad product accepted")
	}
	e = r.executor()
	e.Command = nil
	if _, err := e.GuardBoot(bg); err == nil {
		t.Error("missing command accepted")
	}
}

func TestCLI(t *testing.T) {
	r := newRig(t)
	id := r.submit("net.mgmt", "new").Request.ID
	run := func(args ...string) (int, string) {
		var b bytes.Buffer
		c := hostjob.RunCLI(bg, r.executor(), args, &b)
		return c, b.String()
	}
	if c, o := run("process"); c != 0 {
		t.Fatal(o)
	}
	mustStatus(t, r.state(id), hostjob.AwaitingConfirm)
	if c, o := run("confirm", id); c != 0 {
		t.Fatal(o)
	}
	if c, _ := run("revert", id); c != 0 {
		t.Fatal("revert of finished job must be a no-op")
	}
	for _, args := range [][]string{{}, {"run"}, {"run", "not-an-id"}, {"frobnicate"}} {
		if c, _ := run(args...); c == 0 {
			t.Errorf("%v exited 0", args)
		}
	}
	id2 := r.submit("net.mgmt", "x").Request.ID
	_, _ = run("process")
	r.sd.Reboot()
	c, o := run("guard")
	if c != 0 || !strings.Contains(o, id2) || !strings.Contains(o, "reverted") {
		t.Fatalf("guard: %d %s", c, o)
	}
	if c, _ := run("reconcile"); c != 0 {
		t.Fatal("reconcile")
	}
}

func TestOSFS(t *testing.T) {
	d := t.TempDir()
	var f hostjob.OSFS
	p := filepath.Join(d, "a.json")
	if err := f.WriteFileAtomic(p, []byte("one"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := f.WriteFileAtomic(p, []byte("two"), 0o640); err != nil {
		t.Fatal(err)
	}
	if b, _ := f.ReadFile(p); string(b) != "two" {
		t.Fatal(string(b))
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o640 {
		t.Fatal(fi.Mode())
	}
	if err := f.Append(filepath.Join(d, "log"), []byte("a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = f.Append(filepath.Join(d, "log"), []byte("b\n"), 0o600)
	if b, _ := f.ReadFile(filepath.Join(d, "log")); string(b) != "a\nb\n" {
		t.Fatal(string(b))
	}
	names, _ := f.ReadDir(d)
	if len(names) != 2 || names[0] != "a.json" { // no temp files left behind
		t.Fatal(names)
	}
	if uid, err := f.Owner(p); err != nil || uid != os.Getuid() {
		t.Fatal(uid, err)
	}
	if err := os.Symlink(p, filepath.Join(d, "link")); err == nil {
		if _, err := f.Owner(filepath.Join(d, "link")); err == nil {
			t.Fatal("Owner followed a symlink")
		}
	}
	l := filepath.Join(d, ".lock")
	u1, err := f.Lock(l, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Lock(l, false); !errors.Is(err, hostjob.ErrLocked) {
		t.Fatalf("second lock: %v", err)
	}
	u1()
	u2, err := f.Lock(l, false)
	if err != nil {
		t.Fatal(err)
	}
	u3, err := f.Lock(l, false)
	if err != nil {
		t.Fatal("shared locks must coexist")
	}
	u2()
	u3()
	if err := f.Remove(p); err != nil {
		t.Fatal(err)
	}
}

func TestExecSystemdArgv(t *testing.T) {
	var calls [][]string
	sd := hostjob.ExecSystemd{Exec: func(_ context.Context, name string, args ...string) ([]byte, error) {
		calls = append(calls, append([]string{name}, args...))
		if name == "systemctl" && args[0] == "stop" && args[1] == "gone.timer" {
			return []byte("Unit gone.timer not loaded."), errors.New("exit 5")
		}
		if name == "systemctl" && args[0] == "is-active" {
			return []byte("active\n"), nil
		}
		return nil, nil
	}}
	_ = sd.RunAfter(bg, "p-revert-x", "d", 120*time.Second, []string{"/bin/c", "hostjob", "revert", "x"})
	_ = sd.RunNow(bg, "p-job-x", "d", []string{"/bin/c", "hostjob", "run", "x"})
	if err := sd.Stop(bg, "gone.timer"); err != nil {
		t.Fatal("stop of an unloaded unit must not fail")
	}
	if on, _ := sd.Active(bg, "u"); !on {
		t.Fatal("active")
	}
	want := "systemd-run --unit=p-revert-x --description=d --on-active=120s --timer-property=AccuracySec=1s --collect -- /bin/c hostjob revert x"
	if got := strings.Join(calls[0], " "); got != want {
		t.Fatalf("%s\nwant %s", got, want)
	}
	if got := strings.Join(calls[1], " "); got != "systemd-run --unit=p-job-x --description=d --collect -- /bin/c hostjob run x" {
		t.Fatal(got)
	}
	bad := hostjob.ExecSystemd{Exec: func(context.Context, string, ...string) ([]byte, error) {
		return []byte("denied"), errors.New("exit 1")
	}}
	if bad.RunAfter(bg, "u", "d", time.Second, []string{"x"}) == nil || bad.Stop(bg, "u") == nil {
		t.Fatal("errors swallowed")
	}
}
