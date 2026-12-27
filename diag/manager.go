package diag

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/hostjob"
)

// Manager is the API's side: it queues the diagnostic jobs, reads their state from the job files
// (so it works on a standby with a read-only database and across a restart of the API) and opens
// the files they made.
type Manager struct {
	Cfg *Config
	// Kick asks the agent to start a queued job now (the agent also sweeps by itself); may be nil.
	Kick func(ctx context.Context, id string) error
	// Registry overrides the registry (tests); nil builds it from Cfg.
	Registry *hostjob.Registry
	// FS overrides the job file system (tests); nil is the real one.
	FS hostjob.FS
}

func (m *Manager) fs() hostjob.FS {
	if m.FS != nil {
		return m.FS
	}
	return hostjob.OSFS{}
}

func (m *Manager) submitter() *hostjob.Submitter {
	reg := m.Registry
	if reg == nil {
		reg = hostjob.NewRegistry()
		if err := Register(reg, m.Cfg); err != nil {
			panic(err) // the kinds are static
		}
	}
	return &hostjob.Submitter{Store: &hostjob.Store{FS: m.fs(), Dir: m.Cfg.JobsDir}, Registry: reg, Clock: hostjob.SystemClock{}}
}

// Submit queues a job. idem makes a retried call return the first job.
func (m *Manager) Submit(ctx context.Context, kind string, args any, actor hostjob.Actor, idem string) (*hostjob.Job, error) {
	if !IsKind(kind) {
		return nil, fmt.Errorf("%w: %q", hostjob.ErrUnknownKind, kind)
	}
	j, created, err := m.submitter().Submit(hostjob.Submission{Kind: kind, Args: args, Actor: actor, IdempotencyKey: idem})
	if err != nil {
		return nil, err
	}
	if created && m.Kick != nil {
		_ = m.Kick(ctx, j.Request.ID)
	}
	return j, nil
}

// Job returns one diagnostic job; a job of another kind is not found.
func (m *Manager) Job(id string) (*hostjob.Job, error) {
	j, err := m.submitter().Get(id)
	if err != nil {
		return nil, err
	}
	if !IsKind(j.Request.Kind) {
		return nil, hostjob.ErrNotFound
	}
	return j, nil
}

// Act asks root to cancel a diagnostic job (a capture that runs too long).
func (m *Manager) Act(id, action string, actor hostjob.Actor) error {
	if _, err := m.Job(id); err != nil {
		return err
	}
	return m.submitter().Act(id, action, actor)
}

// Recent returns the newest limit diagnostic jobs, newest first.
func (m *Manager) Recent(limit int) ([]hostjob.Job, error) {
	all, err := m.submitter().List()
	if err != nil {
		return nil, err
	}
	var out []hostjob.Job
	for i := len(all) - 1; i >= 0 && len(out) < limit; i-- {
		if IsKind(all[i].Request.Kind) {
			out = append(out, all[i])
		}
	}
	sort.SliceStable(out, func(a, b int) bool { return out[a].Request.Created.After(out[b].Request.Created) })
	return out, nil
}

// Wait polls a job until it is finished or ctx is done; it returns the last state it read.
func (m *Manager) Wait(ctx context.Context, id string, every time.Duration) (*hostjob.Job, error) {
	if every <= 0 {
		every = 100 * time.Millisecond
	}
	for {
		j, err := m.Job(id)
		if err != nil {
			return j, err
		}
		if j.State.Status.Terminal() {
			return j, nil
		}
		select {
		case <-ctx.Done():
			return j, ctx.Err()
		case <-time.After(every):
		}
	}
}

// File is a capture or a bundle on disk.
type File struct {
	Path        string
	Name        string
	Size        int64
	ContentType string
	Kind        string // capture or bundle
}

// ErrNoFile says the job has no file (it did not finish, it failed, or the file was removed).
var ErrNoFile = errors.New("diag: there is no file for this job")

// Open finds the file a finished capture or bundle job made. The path comes from the job id alone.
func (m *Manager) Open(id string) (*File, error) {
	if !hostjob.ValidID(id) {
		return nil, hostjob.ErrNotFound
	}
	j, err := m.Job(id)
	if err != nil {
		return nil, err
	}
	var f File
	switch j.Request.Kind {
	case KindCapture:
		f = File{Kind: "capture", Path: filepath.Join(m.Cfg.CaptureDir(), id+".pcap"), Name: m.Cfg.Product + "-" + id + ".pcap", ContentType: "application/vnd.tcpdump.pcap"}
	case KindBundle:
		f = File{Kind: "bundle", Path: filepath.Join(m.Cfg.BundleDir(), id+".tar.gz"), Name: m.Cfg.Product + "-support-" + id + ".tar.gz", ContentType: "application/gzip"}
	default:
		return nil, hostjob.ErrNotFound
	}
	if j.State.Status != hostjob.Succeeded {
		return nil, fmt.Errorf("%w: the job is %s", ErrNoFile, j.State.Status)
	}
	st, err := os.Stat(f.Path)
	if err != nil || !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: it was removed", ErrNoFile)
	}
	f.Size = st.Size()
	return &f, nil
}

// Catalog describes the node's diagnostic tools for a client.
type Catalog struct {
	Product string   `json:"product"`
	Units   []string `json:"units" doc:"The units whose journal can be read."`
	Tools   []string `json:"tools"`
	Limits  Limits   `json:"limits"`
}

// Limits are the caps a client should show.
type Limits struct {
	PingCount        int      `json:"ping_count_max"`
	TracerouteHops   int      `json:"traceroute_hops_max"`
	CaptureSeconds   int      `json:"capture_seconds_max"`
	CapturePackets   int      `json:"capture_packets_max"`
	CaptureBytes     int      `json:"capture_bytes_max"`
	JournalLines     int      `json:"journal_lines_max"`
	BundleMB         int      `json:"bundle_mb_max"`
	KeepCaptures     int      `json:"captures_kept"`
	KeepBundles      int      `json:"bundles_kept"`
	DigTypes         []string `json:"dig_types"`
	DumpKinds        []string `json:"dump_kinds"`
	OneCapturePerRun bool     `json:"one_capture_at_a_time"`
}

// Catalog returns the catalog.
func (m *Manager) Catalog() Catalog {
	return Catalog{Product: m.Cfg.Product, Units: append([]string{}, m.Cfg.Units...),
		Tools: []string{"ping", "traceroute", "dig", "port", "dump", "sockets", "journal", "capture", "bundle"},
		Limits: Limits{PingCount: 20, TracerouteHops: 30, CaptureSeconds: MaxCaptureSeconds, CapturePackets: MaxCapturePackets,
			CaptureBytes: MaxCaptureBytes, JournalLines: 2000, BundleMB: MaxBundleMB, KeepCaptures: KeepCaptures, KeepBundles: KeepBundles,
			DigTypes: DigTypes, DumpKinds: DumpWhat, OneCapturePerRun: true}}
}

// ResultOf decodes a finished job's result into v.
func ResultOf(j *hostjob.Job, v any) error {
	if len(j.State.Result) == 0 {
		return errors.New("diag: the job has no result")
	}
	return json.Unmarshal(j.State.Result, v)
}
