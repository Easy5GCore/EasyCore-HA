// Package hostjobtest has in-memory fakes of the hostjob file system, systemd and clock, so a
// product can test its job kinds without root.
package hostjobtest

import (
	"context"
	"io/fs"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/hostjob"
)

// MemFS is an in-memory hostjob.FS.
type MemFS struct {
	mu    sync.Mutex
	files map[string][]byte
	owner map[string]int
	locks map[string]*lockState
	// DefaultOwner is the owner given to files written without SetOwner.
	DefaultOwner int
}

type lockState struct {
	excl   bool
	shared int
}

var _ hostjob.FS = (*MemFS)(nil)

// NewMemFS returns an empty file system.
func NewMemFS() *MemFS {
	return &MemFS{files: map[string][]byte{}, owner: map[string]int{}, locks: map[string]*lockState{}}
}

// SetOwner sets the owner Owner reports for a file.
func (m *MemFS) SetOwner(name string, uid int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.owner[name] = uid
}

func (m *MemFS) ReadFile(name string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.files[name]
	if !ok {
		return nil, &fs.PathError{Op: "read", Path: name, Err: fs.ErrNotExist}
	}
	return append([]byte(nil), b...), nil
}

func (m *MemFS) WriteFileAtomic(name string, data []byte, _ fs.FileMode) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.files[name] = append([]byte(nil), data...)
	if _, ok := m.owner[name]; !ok {
		m.owner[name] = m.DefaultOwner
	}
	return nil
}

func (m *MemFS) Append(name string, data []byte, _ fs.FileMode) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.files[name] = append(m.files[name], data...)
	return nil
}

func (m *MemFS) Remove(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.files[name]; !ok {
		return &fs.PathError{Op: "remove", Path: name, Err: fs.ErrNotExist}
	}
	delete(m.files, name)
	delete(m.owner, name)
	return nil
}

func (m *MemFS) MkdirAll(string, fs.FileMode) error { return nil }

func (m *MemFS) ReadDir(dir string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for n := range m.files {
		if path.Dir(n) == dir {
			out = append(out, path.Base(n))
		}
	}
	sort.Strings(out)
	return out, nil
}

func (m *MemFS) Owner(name string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.files[name]; !ok {
		return 0, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrNotExist}
	}
	return m.owner[name], nil
}

func (m *MemFS) Lock(name string, exclusive bool) (func(), error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	l := m.locks[name]
	if l == nil {
		l = &lockState{}
		m.locks[name] = l
	}
	if l.excl || (exclusive && l.shared > 0) {
		return nil, hostjob.ErrLocked
	}
	if exclusive {
		l.excl = true
	} else {
		l.shared++
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			m.mu.Lock()
			defer m.mu.Unlock()
			if exclusive {
				l.excl = false
			} else {
				l.shared--
			}
		})
	}, nil
}

// Names returns every file path, sorted.
func (m *MemFS) Names() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []string
	for n := range m.files {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// Clock is a manual clock. Sleep advances it.
type Clock struct {
	mu sync.Mutex
	t  time.Time
}

var _ hostjob.Clock = (*Clock)(nil)

// NewClock starts the clock at t.
func NewClock(t time.Time) *Clock { return &Clock{t: t} }

func (c *Clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }

// Advance moves the clock forward.
func (c *Clock) Advance(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

func (c *Clock) Sleep(d time.Duration) { c.Advance(d) }

// Unit is a transient unit started through the fake.
type Unit struct {
	Name  string // full name, with .timer or .service
	Desc  string
	Argv  []string
	Due   time.Time // timers only
	Timer bool
}

// Systemd is a fake hostjob.Systemd. A timer never fires by itself; the test calls Due.
type Systemd struct {
	mu    sync.Mutex
	clock *Clock
	units map[string]Unit
	// FailRunAfter and FailRunNow make the next call of that kind fail.
	FailRunAfter, FailRunNow error
	// FailStop makes Stop fail.
	FailStop error
	// Log is every call, in order: "run-after <unit>", "run-now <unit>", "stop <name>".
	Log []string
}

var _ hostjob.Systemd = (*Systemd)(nil)

// NewSystemd returns a fake that reads the time from clock.
func NewSystemd(clock *Clock) *Systemd { return &Systemd{clock: clock, units: map[string]Unit{}} }

func (s *Systemd) RunAfter(_ context.Context, unit, desc string, delay time.Duration, argv []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Log = append(s.Log, "run-after "+unit)
	if s.FailRunAfter != nil {
		return s.FailRunAfter
	}
	n := unit + ".timer"
	s.units[n] = Unit{Name: n, Desc: desc, Argv: append([]string(nil), argv...), Due: s.clock.Now().Add(delay), Timer: true}
	return nil
}

func (s *Systemd) RunNow(_ context.Context, unit, desc string, argv []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Log = append(s.Log, "run-now "+unit)
	if s.FailRunNow != nil {
		return s.FailRunNow
	}
	n := unit + ".service"
	s.units[n] = Unit{Name: n, Desc: desc, Argv: append([]string(nil), argv...)}
	return nil
}

func (s *Systemd) Stop(_ context.Context, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Log = append(s.Log, "stop "+name)
	if s.FailStop != nil {
		return s.FailStop
	}
	delete(s.units, name)
	return nil
}

func (s *Systemd) Active(_ context.Context, name string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.units[name]
	return ok, nil
}

// Units returns the units now loaded, by name.
func (s *Systemd) Units() map[string]Unit {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]Unit{}
	for k, v := range s.units {
		out[k] = v
	}
	return out
}

// Due removes and returns the timers whose time has come.
func (s *Systemd) Due() []Unit {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Unit
	for n, u := range s.units {
		if u.Timer && !s.clock.Now().Before(u.Due) {
			out = append(out, u)
			delete(s.units, n)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Reboot drops every transient unit, as a reboot does.
func (s *Systemd) Reboot() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.units = map[string]Unit{}
}

// Has reports whether a unit whose name contains sub is loaded.
func (s *Systemd) Has(sub string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for n := range s.units {
		if strings.Contains(n, sub) {
			return true
		}
	}
	return false
}
