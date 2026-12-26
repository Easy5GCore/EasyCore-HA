package hostjob

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"sync"
	"time"
)

// ConfirmSpec makes a kind confirmable: the change stays pending for Window and
// reverts unless it is confirmed.
type ConfirmSpec struct {
	Window time.Duration
}

// Confirm window limits.
const (
	MinConfirmWindow     = 5 * time.Second
	MaxConfirmWindow     = time.Hour
	DefaultConfirmWindow = 120 * time.Second
)

// LockAll is the lock class that excludes every other kind.
const LockAll = "*"

// Call is what a kind's functions get. Report and Logf update the job state.
type Call struct {
	ID    string
	Kind  string
	Args  json.RawMessage
	Actor Actor

	ex *Executor
	st *State
}

// Report sets the step and progress (0 to 100) and persists the state.
func (c *Call) Report(step string, progress int) {
	if progress < 0 {
		progress = 0
	}
	if progress > 100 {
		progress = 100
	}
	c.st.Step, c.st.Progress = c.ex.redact(c.Kind, step), progress
	c.ex.persist(c.st)
}

// Logf appends a redacted line to the job's log tail (kept to MaxLogLines).
func (c *Call) Logf(format string, a ...any) {
	c.ex.addLog(c.st, c.Kind, fmt.Sprintf(format, a...))
}

// Kind is one registered job type.
type Kind struct {
	// Name is dotted lower case, for example "os.host" or "release.install".
	Name string
	// Validate checks the typed arguments. Required. [Typed] builds one.
	Validate func(args json.RawMessage) error
	// Run does the work. The result, if any, is stored as the job's result.
	Run func(ctx context.Context, c *Call) (json.RawMessage, error)
	// Lock is the lock class; empty means the kind name. [LockAll] excludes every other kind.
	Lock string
	// Timeout bounds Run. Required.
	Timeout time.Duration
	// Detach runs the job in its own transient service unit, so it outlives a restart of the API.
	Detach bool
	// Confirm, when set, makes the job wait for a confirm after Run succeeds.
	Confirm *ConfirmSpec
	// Revert undoes Run. Required with Confirm. It must be idempotent and must work after a crash
	// in the middle of Run.
	Revert func(ctx context.Context, c *Call) error
	// Commit runs after a confirm (for example, to delete the saved snapshot). Optional.
	Commit func(ctx context.Context, c *Call) error
	// Settle decides the outcome of a detached job whose unit has gone (for example a reboot that
	// worked). Optional; without it the job fails as interrupted.
	Settle func(ctx context.Context, c *Call) (json.RawMessage, error)
	// Redact further masks the job's log lines and error text. Optional; [DefaultRedact] always runs.
	Redact func(string) string
}

func (k *Kind) class() string {
	if k.Lock != "" {
		return k.Lock
	}
	return k.Name
}

func (k *Kind) check() error {
	switch {
	case !kindRe.MatchString(k.Name) || len(k.Name) > maxFieldLen:
		return fmt.Errorf("hostjob: bad kind name %q", k.Name)
	case k.Validate == nil:
		return fmt.Errorf("hostjob: kind %s has no validator", k.Name)
	case k.Run == nil:
		return fmt.Errorf("hostjob: kind %s has no runner", k.Name)
	case k.Timeout <= 0:
		return fmt.Errorf("hostjob: kind %s has no timeout", k.Name)
	case k.Lock != "" && k.Lock != LockAll && !kindRe.MatchString(k.Lock):
		return fmt.Errorf("hostjob: kind %s has a bad lock class", k.Name)
	}
	if c := k.Confirm; c != nil {
		if c.Window < MinConfirmWindow || c.Window > MaxConfirmWindow {
			return fmt.Errorf("hostjob: kind %s: confirm window outside %s to %s", k.Name, MinConfirmWindow, MaxConfirmWindow)
		}
		if k.Revert == nil {
			return fmt.Errorf("hostjob: kind %s is confirmable but has no revert", k.Name)
		}
		if k.Detach {
			return fmt.Errorf("hostjob: kind %s cannot be both detached and confirmable", k.Name)
		}
	}
	return nil
}

// Registry is the closed set of kinds a product supports.
type Registry struct {
	mu    sync.RWMutex
	kinds map[string]*Kind
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry { return &Registry{kinds: map[string]*Kind{}} }

// Register adds a kind. It fails on a duplicate or an incomplete kind.
func (r *Registry) Register(k Kind) error {
	if err := k.check(); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, dup := r.kinds[k.Name]; dup {
		return fmt.Errorf("hostjob: kind %s registered twice", k.Name)
	}
	r.kinds[k.Name] = &k
	return nil
}

// MustRegister is Register that panics; use it at start-up.
func (r *Registry) MustRegister(k Kind) {
	if err := r.Register(k); err != nil {
		panic(err)
	}
}

// Get returns the kind or ErrUnknownKind.
func (r *Registry) Get(name string) (*Kind, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	k, ok := r.kinds[name]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownKind, name)
	}
	return k, nil
}

// Names lists the registered kinds, sorted.
func (r *Registry) Names() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, 0, len(r.kinds))
	for n := range r.kinds {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// Validator is implemented by typed argument structs.
type Validator interface{ Validate() error }

// Typed returns a Validate function for a kind: it decodes the arguments strictly into T
// (unknown fields are errors) and calls T.Validate.
func Typed[T any, P interface {
	*T
	Validator
}]() func(json.RawMessage) error {
	return func(raw json.RawMessage) error {
		_, err := DecodeArgs[T, P](raw)
		return err
	}
}

// DecodeArgs decodes and validates the arguments of a call into T.
func DecodeArgs[T any, P interface {
	*T
	Validator
}](raw json.RawMessage) (T, error) {
	var v T
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		return v, fmt.Errorf("%w: args: %v", ErrInvalid, err)
	}
	if err := P(&v).Validate(); err != nil {
		return v, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	return v, nil
}
