package diag

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/hostjob"
)

// Kind names. Every one is a root job of the node's hostjob executor.
const (
	KindPing       = "diag.ping"
	KindTraceroute = "diag.traceroute"
	KindDig        = "diag.dig"
	KindPort       = "diag.port"
	KindDump       = "diag.dump"
	KindSockets    = "diag.sockets"
	KindJournal    = "diag.journal"
	KindCapture    = "diag.capture"
	KindPurge      = "diag.purge"
	KindBundle     = "support.bundle"
)

// Kinds lists every kind of the package.
var Kinds = []string{KindPing, KindTraceroute, KindDig, KindPort, KindDump, KindSockets, KindJournal, KindCapture, KindPurge, KindBundle}

// IsKind reports whether kind is one of this package's.
func IsKind(kind string) bool {
	for _, k := range Kinds {
		if k == kind {
			return true
		}
	}
	return false
}

// Config is what a product tells the package about itself. The agent (root) and the API (through
// the Manager) build the same Config.
type Config struct {
	// Product is the product name, for example "easyopen5gs".
	Product string
	// JobsDir is the hostjob directory of the node.
	JobsDir string
	// Dir holds the files the jobs produce (captures/, bundles/): 0750 root:GID.
	Dir string
	// GID is the group of the API user, who reads the files; -1 leaves the group alone.
	GID int
	// Units are the systemd units whose journal and status can be read, and the bundle carries.
	Units []string
	// Packages are dpkg patterns for the bundle's version list.
	Packages []string
	// Versions adds product component versions to the bundle.
	Versions func(ctx context.Context) map[string]string
	// Files are the configuration files (or globs) of the bundle.
	Files []FileSpec
	// NoSystemFiles leaves /etc/os-release, resolv.conf and hosts out of the bundle (tests).
	NoSystemFiles bool
	// DiskPaths are directories whose size the bundle reports.
	DiskPaths []string
	// Collectors add product state to the bundle (the HA state).
	Collectors []Collector
	// Redactor masks secrets in the bundle and the journal output; nil uses Default.
	Redactor Redactor
	// Exec runs programs; nil is the real one.
	Exec Exec
}

// Runner returns the tool runner of this configuration.
func (c *Config) Runner() *Runner {
	return &Runner{Exec: c.Exec, Redact: c.Redactor, Units: c.Units}
}

// CaptureDir and BundleDir are the output directories.
func (c *Config) CaptureDir() string { return filepath.Join(c.Dir, "captures") }
func (c *Config) BundleDir() string  { return filepath.Join(c.Dir, "bundles") }

// PrepareDirs creates the output directories (root, at agent start).
func (c *Config) PrepareDirs() error {
	for _, d := range []string{c.Dir, c.CaptureDir(), c.BundleDir()} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			return err
		}
		if c.GID >= 0 {
			if err := os.Chown(d, 0, c.GID); err != nil {
				return err
			}
		}
		if err := os.Chmod(d, 0o750); err != nil {
			return err
		}
	}
	return nil
}

func (c *Config) shareFile(p string) {
	_ = os.Chmod(p, 0o640)
	if c.GID >= 0 {
		_ = os.Chown(p, 0, c.GID)
	}
}

// ---------------------------------------------------------------- journal

// JournalArgs are the arguments of diag.journal.
type JournalArgs struct {
	// Unit is one of the node's units, or "kernel".
	Unit     string `json:"unit"`
	Lines    int    `json:"lines,omitempty"`     // 1 to 2000, default 200
	SinceMin int    `json:"since_min,omitempty"` // only the last N minutes, 0 to 10080
	Priority string `json:"priority,omitempty"`  // emerg, alert, crit, err, warning, notice, info or debug
	Grep     string `json:"grep,omitempty"`      // a pattern (letters, digits and . : / _ @ = , - space)
}

var priorities = map[string]bool{"emerg": true, "alert": true, "crit": true, "err": true, "warning": true, "notice": true, "info": true, "debug": true}

func (a *JournalArgs) Validate() error {
	if a.Unit != "kernel" {
		if err := ValidUnit(a.Unit); err != nil {
			return err
		}
	}
	if a.Lines == 0 {
		a.Lines = 200
	}
	if err := inRange("lines", a.Lines, 1, 2000); err != nil {
		return err
	}
	if err := inRange("since_min", a.SinceMin, 0, 10080); err != nil {
		return err
	}
	if a.Priority != "" && !priorities[a.Priority] {
		return errors.New("priority must be emerg, alert, crit, err, warning, notice, info or debug")
	}
	if a.Grep != "" && !grepRe.MatchString(a.Grep) {
		return errors.New("the pattern has characters outside letters, digits and . : / _ @ = , - space")
	}
	return nil
}

// Journal reads the journal of an allowed unit. The output is redacted.
func (r *Runner) Journal(ctx context.Context, a JournalArgs) (Result, error) {
	if a.Unit != "kernel" {
		ok := false
		for _, u := range r.Units {
			ok = ok || u == a.Unit
		}
		if !ok {
			return Result{}, fmt.Errorf("%w: the unit %s is not one of this node's units", hostjob.ErrInvalid, a.Unit)
		}
	}
	argv := []string{"journalctl", "--no-pager", "-o", "short-iso", "-n", strconv.Itoa(a.Lines)}
	if a.Unit == "kernel" {
		argv = append(argv, "-k")
	} else {
		argv = append(argv, "-u", a.Unit)
	}
	if a.SinceMin > 0 {
		argv = append(argv, "--since=-"+strconv.Itoa(a.SinceMin)+"min")
	}
	if a.Priority != "" {
		argv = append(argv, "-p", a.Priority)
	}
	if a.Grep != "" {
		argv = append(argv, "--grep="+a.Grep)
	}
	res := r.run(ctx, "journal", argv, 30*time.Second, 160<<10)
	res.Output = RedactString(r.Redact, a.Unit, res.Output)
	return res, nil
}

// ---------------------------------------------------------------- purge

// PurgeArgs are the arguments of diag.purge: delete one capture or bundle file.
type PurgeArgs struct {
	Kind string `json:"kind"` // capture or bundle
	ID   string `json:"id"`   // the id of the job that made it
}

func (a *PurgeArgs) Validate() error {
	if a.Kind != "capture" && a.Kind != "bundle" {
		return errors.New("kind must be capture or bundle")
	}
	if !hostjob.ValidID(a.ID) {
		return errors.New("id is not a job id")
	}
	return nil
}

// ---------------------------------------------------------------- registration

// maxResult keeps a result well inside the job state file's limit.
const maxResult = 200 << 10

func marshalResult(res Result) (json.RawMessage, error) {
	for {
		b, err := json.Marshal(res)
		if err != nil || len(b) <= maxResult || len(res.Output) < 1024 {
			return b, err
		}
		res.Output, res.Truncated = res.Output[:len(res.Output)/2], true
	}
}

// resultOf turns a tool Result into a job outcome. A tool that ran and failed (a host that does not
// answer a ping) is a successful job: the result carries the exit code and the output. Only a missing
// tool fails the job.
func resultOf(res Result) (json.RawMessage, error) { return marshalResult(res) }

// Register adds the package's kinds to reg.
func Register(reg *hostjob.Registry, c *Config) error {
	typed := func(name string, validate func(json.RawMessage) error, to time.Duration, run func(ctx context.Context, call *hostjob.Call) (json.RawMessage, error)) error {
		return reg.Register(hostjob.Kind{Name: name, Validate: validate, Run: run, Timeout: to})
	}
	r := c.Runner()
	simple := func(f func(context.Context, *hostjob.Call) Result) func(context.Context, *hostjob.Call) (json.RawMessage, error) {
		return func(ctx context.Context, call *hostjob.Call) (json.RawMessage, error) {
			res := f(ctx, call)
			if res.ExitCode == -1 {
				return nil, errors.New(trim(strings.TrimSpace(res.Output), 300))
			}
			return resultOf(res)
		}
	}
	steps := []func() error{
		func() error {
			return typed(KindPing, hostjob.Typed[PingArgs](), 100*time.Second, simple(func(ctx context.Context, call *hostjob.Call) Result {
				a, _ := hostjob.DecodeArgs[PingArgs](call.Args)
				return r.Ping(ctx, a)
			}))
		},
		func() error {
			return typed(KindTraceroute, hostjob.Typed[TracerouteArgs](), 140*time.Second, simple(func(ctx context.Context, call *hostjob.Call) Result {
				a, _ := hostjob.DecodeArgs[TracerouteArgs](call.Args)
				return r.Traceroute(ctx, a)
			}))
		},
		func() error {
			return typed(KindDig, hostjob.Typed[DigArgs](), 30*time.Second, simple(func(ctx context.Context, call *hostjob.Call) Result {
				a, _ := hostjob.DecodeArgs[DigArgs](call.Args)
				return r.Dig(ctx, a)
			}))
		},
		func() error {
			return typed(KindPort, hostjob.Typed[PortArgs](), 30*time.Second, simple(func(ctx context.Context, call *hostjob.Call) Result {
				a, _ := hostjob.DecodeArgs[PortArgs](call.Args)
				return r.Port(ctx, a)
			}))
		},
		func() error {
			return typed(KindDump, hostjob.Typed[DumpArgs](), 60*time.Second, simple(func(ctx context.Context, call *hostjob.Call) Result {
				a, _ := hostjob.DecodeArgs[DumpArgs](call.Args)
				return r.Dump(ctx, a)
			}))
		},
		func() error {
			return typed(KindSockets, hostjob.Typed[SocketsArgs](), 30*time.Second, simple(func(ctx context.Context, call *hostjob.Call) Result {
				a, _ := hostjob.DecodeArgs[SocketsArgs](call.Args)
				return r.Sockets(ctx, a)
			}))
		},
		func() error {
			return typed(KindJournal, func(raw json.RawMessage) error {
				a, err := hostjob.DecodeArgs[JournalArgs](raw)
				if err != nil {
					return err
				}
				if a.Unit != "kernel" && !c.hasUnit(a.Unit) {
					return fmt.Errorf("%w: the unit %s is not one of this node's units", hostjob.ErrInvalid, a.Unit)
				}
				return nil
			}, 60*time.Second, func(ctx context.Context, call *hostjob.Call) (json.RawMessage, error) {
				a, _ := hostjob.DecodeArgs[JournalArgs](call.Args)
				res, err := r.Journal(ctx, a)
				if err != nil {
					return nil, err
				}
				if res.ExitCode == -1 {
					return nil, errors.New(trim(strings.TrimSpace(res.Output), 300))
				}
				return resultOf(res)
			})
		},
		func() error {
			return typed(KindCapture, hostjob.Typed[CaptureArgs](), (MaxCaptureSeconds+30)*time.Second, func(ctx context.Context, call *hostjob.Call) (json.RawMessage, error) {
				a, _ := hostjob.DecodeArgs[CaptureArgs](call.Args)
				call.Report("capturing on "+a.Iface, 10)
				res, err := r.Capture(ctx, c.CaptureDir(), call.ID, a)
				if err != nil {
					return nil, err
				}
				c.shareFile(filepath.Join(c.CaptureDir(), res.File))
				return json.Marshal(res)
			})
		},
		func() error {
			return typed(KindBundle, hostjob.Typed[BundleArgs](), 8*time.Minute, func(ctx context.Context, call *hostjob.Call) (json.RawMessage, error) {
				a, _ := hostjob.DecodeArgs[BundleArgs](call.Args)
				call.Report("collecting", 10)
				man, file, err := r.BuildBundle(ctx, c, c.BundleDir(), call.ID, a)
				if err != nil {
					return nil, err
				}
				c.shareFile(file)
				sum, _ := fileSum(file)
				return json.Marshal(BundleResult{File: filepath.Base(file), Bytes: man.Bytes, SHA256: sum, Complete: man.Complete, Manifest: man})
			})
		},
		func() error {
			return reg.Register(hostjob.Kind{Name: KindPurge, Lock: "diag.files", Validate: hostjob.Typed[PurgeArgs](), Timeout: 30 * time.Second,
				Run: func(_ context.Context, call *hostjob.Call) (json.RawMessage, error) {
					a, _ := hostjob.DecodeArgs[PurgeArgs](call.Args)
					dir, ext := c.CaptureDir(), ".pcap"
					if a.Kind == "bundle" {
						dir, ext = c.BundleDir(), ".tar.gz"
					}
					err := os.Remove(filepath.Join(dir, a.ID+ext))
					if err != nil && !errors.Is(err, os.ErrNotExist) {
						return nil, err
					}
					return json.Marshal(map[string]any{"removed": err == nil})
				}})
		},
	}
	for _, s := range steps {
		if err := s(); err != nil {
			return err
		}
	}
	return nil
}

func (c *Config) hasUnit(u string) bool {
	for _, x := range c.Units {
		if x == u {
			return true
		}
	}
	return false
}

// BundleResult is the job result of support.bundle.
type BundleResult struct {
	File     string    `json:"file"`
	Bytes    int64     `json:"bytes"`
	SHA256   string    `json:"sha256"`
	Complete bool      `json:"complete"`
	Manifest *Manifest `json:"manifest"`
}
