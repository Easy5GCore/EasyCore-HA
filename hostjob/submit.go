package hostjob

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"time"
)

// DefaultTTL is how long a queued request stays valid when no not_after is given.
const DefaultTTL = 15 * time.Minute

// Submitter is the API side: it validates and queues requests and asks for
// actions. It only writes request and action files, which the API user may do.
type Submitter struct {
	Store    *Store
	Registry *Registry
	Clock    Clock
	Rand     io.Reader // nil: crypto/rand
}

// Submission is a request to queue.
type Submission struct {
	Kind           string
	Args           any // json.RawMessage, []byte or a value to marshal; nil means {}
	Actor          Actor
	IdempotencyKey string
	NotAfter       time.Time // zero: DefaultTTL from now
}

func rawArgs(a any) (json.RawMessage, error) {
	switch v := a.(type) {
	case nil:
		return json.RawMessage("{}"), nil
	case json.RawMessage:
		return v, nil
	case []byte:
		return json.RawMessage(v), nil
	}
	return json.Marshal(a)
}

func conflicts(a, b *Kind) bool {
	ca, cb := a.class(), b.class()
	return ca == LockAll || cb == LockAll || ca == cb
}

// Submit validates and queues the request. created is false when the idempotency key
// matched an earlier identical request, whose job is returned. ErrConflict means an
// unfinished job holds the lock class.
func (s *Submitter) Submit(sub Submission) (j *Job, created bool, err error) {
	k, err := s.Registry.Get(sub.Kind)
	if err != nil {
		return nil, false, err
	}
	args, err := rawArgs(sub.Args)
	if err != nil {
		return nil, false, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if len(bytes.TrimSpace(args)) == 0 {
		args = json.RawMessage("{}")
	}
	if len(args) > MaxArgsBytes {
		return nil, false, fmt.Errorf("%w: args too large", ErrInvalid)
	}
	if err := k.Validate(args); err != nil {
		return nil, false, err
	}
	now := s.Clock.Now().UTC()
	if sub.NotAfter.IsZero() {
		sub.NotAfter = now.Add(DefaultTTL)
	}
	id, err := NewID(now, s.Rand)
	if err != nil {
		return nil, false, err
	}
	req := Request{ID: id, Kind: sub.Kind, Args: args, Actor: sub.Actor, IdempotencyKey: sub.IdempotencyKey,
		Created: now, NotAfter: sub.NotAfter.UTC()}
	if err := req.check(); err != nil {
		return nil, false, err
	}
	all, err := s.Store.List()
	if err != nil {
		return nil, false, err
	}
	for i := range all {
		o := &all[i]
		if sub.IdempotencyKey != "" && o.Request.IdempotencyKey == sub.IdempotencyKey {
			if o.Request.Kind == req.Kind && sameJSON(o.Request.Args, req.Args) {
				return o, false, nil
			}
			return nil, false, ErrIdempotency
		}
	}
	for i := range all {
		o := &all[i]
		if o.State.Status.Terminal() {
			continue
		}
		if ok, err := s.Registry.Get(o.Request.Kind); err == nil && conflicts(k, ok) {
			return nil, false, fmt.Errorf("%w: %s is %s (%s)", ErrConflict, o.Request.Kind, o.State.Status, o.Request.ID)
		}
	}
	if err := s.Store.PutRequest(&req); err != nil {
		return nil, false, err
	}
	j, err = s.Store.Job(id)
	return j, err == nil, err
}

func sameJSON(a, b json.RawMessage) bool {
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	xa, _ := json.Marshal(x)
	ya, _ := json.Marshal(y)
	return bytes.Equal(xa, ya)
}

// Get returns one job.
func (s *Submitter) Get(id string) (*Job, error) { return s.Store.Job(id) }

// List returns every job, oldest first.
func (s *Submitter) List() ([]Job, error) { return s.Store.List() }

// Act asks root to confirm, revert or cancel the job. Root applies it on its next sweep and
// records the outcome in the job's log tail. A finished job is refused here.
func (s *Submitter) Act(id, action string, actor Actor) error {
	j, err := s.Store.Job(id)
	if err != nil {
		return err
	}
	if j.State.Status.Terminal() {
		return fmt.Errorf("%w: job is %s", ErrState, j.State.Status)
	}
	a := &Action{Action: action, Actor: actor}
	if b, err := json.Marshal(a); err != nil {
		return err
	} else if _, err := DecodeAction(b); err != nil {
		return err
	}
	return s.Store.PutAction(id, a)
}
