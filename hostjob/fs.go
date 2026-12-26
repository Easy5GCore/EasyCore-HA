package hostjob

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

// FS is the file system the job directory lives on. OSFS is the real one;
// package hostjobtest has an in-memory one.
type FS interface {
	ReadFile(name string) ([]byte, error)
	// WriteFileAtomic writes to a temporary file, syncs, then renames.
	WriteFileAtomic(name string, data []byte, perm fs.FileMode) error
	// Append adds data to the file, creating it.
	Append(name string, data []byte, perm fs.FileMode) error
	Remove(name string) error
	MkdirAll(dir string, perm fs.FileMode) error
	// ReadDir returns the file names (not paths) in dir, sorted.
	ReadDir(dir string) ([]string, error)
	// Owner returns the numeric owner of the file.
	Owner(name string) (int, error)
	// Lock takes a non-blocking lock; ErrLocked if held. It is released by unlock or when the
	// process dies. A shared lock excludes an exclusive one.
	Lock(name string, exclusive bool) (unlock func(), err error)
}

// OSFS is the real file system.
type OSFS struct{}

var _ FS = OSFS{}

func (OSFS) ReadFile(name string) ([]byte, error) { return os.ReadFile(name) }
func (OSFS) Remove(name string) error             { return os.Remove(name) }
func (OSFS) MkdirAll(d string, p fs.FileMode) error {
	return os.MkdirAll(d, p)
}

func (OSFS) WriteFileAtomic(name string, data []byte, perm fs.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(name), "."+filepath.Base(name)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmp)
		}
	}()
	if _, err = f.Write(data); err == nil {
		err = f.Chmod(perm)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(tmp, name); err != nil {
		return err
	}
	ok = true
	if d, derr := os.Open(filepath.Dir(name)); derr == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func (OSFS) Append(name string, data []byte, perm fs.FileMode) error {
	f, err := os.OpenFile(name, os.O_APPEND|os.O_CREATE|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

func (OSFS) ReadDir(dir string) ([]string, error) {
	es, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(es))
	for _, e := range es {
		if !e.IsDir() {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out, nil
}

func (OSFS) Owner(name string) (int, error) {
	fi, err := os.Lstat(name)
	if err != nil {
		return 0, err
	}
	if !fi.Mode().IsRegular() {
		return 0, fmt.Errorf("%s is not a regular file", name)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, errors.New("owner not available")
	}
	return int(st.Uid), nil
}

func (OSFS) Lock(name string, exclusive bool) (func(), error) {
	f, err := os.OpenFile(name, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	how := syscall.LOCK_SH
	if exclusive {
		how = syscall.LOCK_EX
	}
	if err := syscall.Flock(int(f.Fd()), how|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrLocked
		}
		return nil, err
	}
	return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); _ = f.Close() }, nil
}

// Systemd is the part of systemd the runner needs: transient units.
type Systemd interface {
	// RunAfter starts a transient timer that runs argv once, delay from now.
	// The timer unit is "<unit>.timer".
	RunAfter(ctx context.Context, unit, description string, delay time.Duration, argv []string) error
	// RunNow starts a transient service "<unit>.service" that runs argv, and returns at once.
	RunNow(ctx context.Context, unit, description string, argv []string) error
	// Stop stops a unit by its full name. A unit that is not loaded is not an error.
	Stop(ctx context.Context, name string) error
	// Active reports whether the unit (full name) is active or activating.
	Active(ctx context.Context, name string) (bool, error)
}

// ExecSystemd drives systemd-run and systemctl.
type ExecSystemd struct {
	// Exec runs a command and returns its combined output. Nil uses os/exec.
	Exec func(ctx context.Context, name string, args ...string) ([]byte, error)
}

var _ Systemd = ExecSystemd{}

func (e ExecSystemd) run(ctx context.Context, name string, args ...string) ([]byte, error) {
	if e.Exec != nil {
		return e.Exec(ctx, name, args...)
	}
	return exec.CommandContext(ctx, name, args...).CombinedOutput()
}

func (e ExecSystemd) RunAfter(ctx context.Context, unit, desc string, delay time.Duration, argv []string) error {
	secs := int((delay + time.Second - 1) / time.Second)
	if secs < 1 {
		secs = 1
	}
	args := []string{"--unit=" + unit, "--description=" + desc, fmt.Sprintf("--on-active=%ds", secs),
		"--timer-property=AccuracySec=1s", "--collect", "--"}
	if out, err := e.run(ctx, "systemd-run", append(args, argv...)...); err != nil {
		return fmt.Errorf("systemd-run %s: %w: %s", unit, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (e ExecSystemd) RunNow(ctx context.Context, unit, desc string, argv []string) error {
	args := append([]string{"--unit=" + unit, "--description=" + desc, "--collect", "--"}, argv...)
	if out, err := e.run(ctx, "systemd-run", args...); err != nil {
		return fmt.Errorf("systemd-run %s: %w: %s", unit, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (e ExecSystemd) Stop(ctx context.Context, name string) error {
	out, err := e.run(ctx, "systemctl", "stop", name)
	if err != nil && !strings.Contains(string(out), "not loaded") && !strings.Contains(string(out), "not found") {
		return fmt.Errorf("systemctl stop %s: %w: %s", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (e ExecSystemd) Active(ctx context.Context, name string) (bool, error) {
	out, err := e.run(ctx, "systemctl", "is-active", name)
	s := strings.TrimSpace(string(out))
	if s == "active" || s == "activating" || s == "reloading" {
		return true, nil
	}
	var ee *exec.ExitError
	if err == nil || errors.As(err, &ee) {
		return false, nil
	}
	return false, err
}

// Clock is time and sleeping, replaceable in tests.
type Clock interface {
	Now() time.Time
	Sleep(d time.Duration)
}

// SystemClock is the real clock.
type SystemClock struct{}

func (SystemClock) Now() time.Time        { return time.Now() }
func (SystemClock) Sleep(d time.Duration) { time.Sleep(d) }
