package diag

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/hostjob"
	"github.com/Easy5GCore/EasyCore-HA/hostjob/hostjobtest"
)

// rig runs the API side (Manager) and the root side (Executor) over one real temporary directory.
type rig struct {
	cfg *Config
	m   *Manager
	ex  *hostjob.Executor
	f   *fakeExec
}

func newRig(t *testing.T) *rig {
	t.Helper()
	f := bundleFake()
	cfg := testCfg(t, f)
	if err := os.MkdirAll(cfg.JobsDir, 0o770); err != nil {
		t.Fatal(err)
	}
	if err := cfg.PrepareDirs(); err != nil {
		t.Fatal(err)
	}
	reg := hostjob.NewRegistry()
	if err := Register(reg, cfg); err != nil {
		t.Fatal(err)
	}
	clock := hostjobtest.NewClock(time.Now())
	r := &rig{cfg: cfg, f: f}
	r.ex = &hostjob.Executor{Product: "testprod", Store: &hostjob.Store{FS: hostjob.OSFS{}, Dir: cfg.JobsDir}, Registry: reg,
		Systemd: hostjobtest.NewSystemd(clock), Clock: hostjob.SystemClock{}, Command: []string{"/bin/true"}}
	r.m = &Manager{Cfg: cfg, Kick: func(ctx context.Context, id string) error { return r.ex.Run(ctx, id) }}
	return r
}

var actor = hostjob.Actor{Type: "user", ID: "tester", Via: "test"}

func TestManagerPingRoundTrip(t *testing.T) {
	r := newRig(t)
	r.f.out["ping"] = "1 packets transmitted, 1 received"
	j, err := r.m.Submit(context.Background(), KindPing, PingArgs{Host: "10.0.0.1", Count: 1}, actor, "")
	if err != nil {
		t.Fatal(err)
	}
	j, err = r.m.Wait(context.Background(), j.Request.ID, 10*time.Millisecond)
	if err != nil || j.State.Status != hostjob.Succeeded {
		t.Fatalf("%v %+v", err, j.State)
	}
	var res Result
	if err := ResultOf(j, &res); err != nil || res.Tool != "ping" || res.Output != "1 packets transmitted, 1 received" {
		t.Errorf("%v %+v", err, res)
	}
	recent, _ := r.m.Recent(10)
	if len(recent) != 1 {
		t.Errorf("recent %d", len(recent))
	}
}

func TestManagerRefusesBadArgsAndUnknownKinds(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	if _, err := r.m.Submit(ctx, KindPing, map[string]any{"host": "-f"}, actor, ""); !errors.Is(err, hostjob.ErrInvalid) {
		t.Errorf("bad host: %v", err)
	}
	if _, err := r.m.Submit(ctx, KindPing, map[string]any{"host": "h", "argv": []string{"x"}}, actor, ""); !errors.Is(err, hostjob.ErrInvalid) {
		t.Errorf("unknown field: %v", err)
	}
	if _, err := r.m.Submit(ctx, "os.reboot", nil, actor, ""); !errors.Is(err, hostjob.ErrUnknownKind) {
		t.Errorf("kind: %v", err)
	}
	if _, err := r.m.Submit(ctx, KindJournal, JournalArgs{Unit: "sshd.service"}, actor, ""); !errors.Is(err, hostjob.ErrInvalid) {
		t.Errorf("journal outside the allow-list: %v", err)
	}
	if _, err := r.m.Job("../../etc/passwd"); err == nil {
		t.Error("path in a job id accepted")
	}
}

func TestMissingToolFailsTheJobWithAMessage(t *testing.T) {
	r := newRig(t)
	j, _ := r.m.Submit(context.Background(), KindDig, DigArgs{Name: "x.org"}, actor, "")
	j, _ = r.m.Wait(context.Background(), j.Request.ID, 10*time.Millisecond)
	if j.State.Status != hostjob.Failed || j.State.Error == "" {
		t.Errorf("%+v", j.State)
	}
}

func TestOneCaptureAtATime(t *testing.T) {
	r := newRig(t)
	r.f.out["tcpdump"] = ""
	r.f.onRun["tcpdump"] = func(argv []string) { writeSized(argv[len(argv)-1], 100) }
	// a queued capture that has not started yet holds the lock class
	r.m.Kick = nil
	first, err := r.m.Submit(context.Background(), KindCapture, CaptureArgs{Iface: "any"}, actor, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.m.Submit(context.Background(), KindCapture, CaptureArgs{Iface: "eth0"}, actor, ""); !errors.Is(err, hostjob.ErrConflict) {
		t.Errorf("second capture: %v", err)
	}
	if err := r.ex.Run(context.Background(), first.Request.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := r.m.Submit(context.Background(), KindCapture, CaptureArgs{Iface: "eth0"}, actor, ""); err != nil {
		t.Errorf("after the first finished: %v", err)
	}
}

func TestCaptureAndBundleFilesAndPurge(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	r.f.out["tcpdump"] = ""
	r.f.onRun["tcpdump"] = func(argv []string) { writeSized(argv[len(argv)-1], 2048) }
	cj, _ := r.m.Submit(ctx, KindCapture, CaptureArgs{Iface: "any"}, actor, "")
	cj, _ = r.m.Wait(ctx, cj.Request.ID, 10*time.Millisecond)
	bj, _ := r.m.Submit(ctx, KindBundle, BundleArgs{NoJournal: true}, actor, "")
	bj, _ = r.m.Wait(ctx, bj.Request.ID, 10*time.Millisecond)
	if cj.State.Status != hostjob.Succeeded || bj.State.Status != hostjob.Succeeded {
		t.Fatalf("%+v %+v", cj.State, bj.State)
	}
	cf, err := r.m.Open(cj.Request.ID)
	if err != nil || cf.Kind != "capture" || cf.Size != 2048 || filepath.Dir(cf.Path) != r.cfg.CaptureDir() {
		t.Fatalf("%+v %v", cf, err)
	}
	bf, err := r.m.Open(bj.Request.ID)
	if err != nil || bf.Kind != "bundle" || bf.ContentType != "application/gzip" {
		t.Fatalf("%+v %v", bf, err)
	}
	var br BundleResult
	if err := ResultOf(bj, &br); err != nil || br.Manifest == nil || br.SHA256 == "" || br.Bytes != bf.Size {
		t.Errorf("%+v %v", br, err)
	}
	// purge
	pj, err := r.m.Submit(ctx, KindPurge, PurgeArgs{Kind: "capture", ID: cj.Request.ID}, actor, "")
	if err != nil {
		t.Fatal(err)
	}
	if pj, _ = r.m.Wait(ctx, pj.Request.ID, 10*time.Millisecond); pj.State.Status != hostjob.Succeeded {
		t.Errorf("%+v", pj.State)
	}
	if _, err := r.m.Open(cj.Request.ID); !errors.Is(err, ErrNoFile) {
		t.Errorf("after purge: %v", err)
	}
	// a ping job has no file
	r.f.out["ping"] = "x"
	pg, _ := r.m.Submit(ctx, KindPing, PingArgs{Host: "h"}, actor, "")
	pg, _ = r.m.Wait(ctx, pg.Request.ID, 10*time.Millisecond)
	if _, err := r.m.Open(pg.Request.ID); !errors.Is(err, hostjob.ErrNotFound) {
		t.Errorf("open on a ping job: %v", err)
	}
}

func TestCatalog(t *testing.T) {
	r := newRig(t)
	c := r.m.Catalog()
	if c.Product != "testprod" || len(c.Units) != 2 || !c.Limits.OneCapturePerRun || c.Limits.CaptureSeconds != MaxCaptureSeconds {
		t.Errorf("%+v", c)
	}
}

func TestEveryKindIsRegisteredAndNamed(t *testing.T) {
	reg := hostjob.NewRegistry()
	if err := Register(reg, &Config{Product: "x"}); err != nil {
		t.Fatal(err)
	}
	if got := len(reg.Names()); got != len(Kinds) {
		t.Errorf("%d registered, %d listed", got, len(Kinds))
	}
	for _, k := range Kinds {
		if _, err := reg.Get(k); err != nil {
			t.Error(err)
		}
	}
}
