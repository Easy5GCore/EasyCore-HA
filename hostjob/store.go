package hostjob

import (
	"encoding/json"
	"errors"
	"io/fs"
	"path"
	"strings"
)

const (
	reqSuffix   = ".req.json"
	stateSuffix = ".state.json"
	actSuffix   = ".act.json"
)

// Store reads and writes the job files in one directory.
type Store struct {
	FS  FS
	Dir string
}

func (s *Store) p(id, suffix string) string { return path.Join(s.Dir, id+suffix) }

// PutRequest writes the request file (the API user's file, mode 0640).
func (s *Store) PutRequest(r *Request) error {
	b, err := r.Encode()
	if err != nil {
		return err
	}
	return s.FS.WriteFileAtomic(s.p(r.ID, reqSuffix), b, 0o640)
}

// Request reads and checks a request file.
func (s *Store) Request(id string) (*Request, error) {
	if !ValidID(id) {
		return nil, ErrNotFound
	}
	b, err := s.FS.ReadFile(s.p(id, reqSuffix))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	r, err := DecodeRequest(b)
	if err != nil {
		return nil, err
	}
	if r.ID != id {
		return nil, ErrInvalid
	}
	return r, nil
}

// State reads a state file; (nil, nil) when there is none (the job is queued).
func (s *Store) State(id string) (*State, error) {
	b, err := s.FS.ReadFile(s.p(id, stateSuffix))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	return DecodeState(b)
}

// PutState writes the state file (root only, mode 0644 so the API user can read it).
func (s *Store) PutState(st *State) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return s.FS.WriteFileAtomic(s.p(st.ID, stateSuffix), b, 0o644)
}

// Job returns the request with its state; a job with no state file is queued.
func (s *Store) Job(id string) (*Job, error) {
	r, err := s.Request(id)
	if err != nil {
		return nil, err
	}
	st, err := s.State(id)
	if err != nil {
		return nil, err
	}
	if st == nil {
		st = &State{ID: r.ID, Kind: r.Kind, Status: Queued, Updated: r.Created}
	}
	return &Job{Request: *r, State: *st}, nil
}

// IDs lists the job ids that have a request file, oldest first.
func (s *Store) IDs() ([]string, error) {
	names, err := s.FS.ReadDir(s.Dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var ids []string
	for _, n := range names {
		if id, ok := strings.CutSuffix(n, reqSuffix); ok && ValidID(id) {
			ids = append(ids, id)
		}
	}
	return ids, nil
}

// List returns every readable job, oldest first. Files that do not decode are skipped.
func (s *Store) List() ([]Job, error) {
	ids, err := s.IDs()
	if err != nil {
		return nil, err
	}
	var out []Job
	for _, id := range ids {
		if j, err := s.Job(id); err == nil {
			out = append(out, *j)
		}
	}
	return out, nil
}

// NonTerminal returns the jobs that are not finished. The API reconciles these into its /jobs
// on start, and a standby serves /jobs from them.
func (s *Store) NonTerminal() ([]Job, error) {
	all, err := s.List()
	if err != nil {
		return nil, err
	}
	var out []Job
	for _, j := range all {
		if !j.State.Status.Terminal() {
			out = append(out, j)
		}
	}
	return out, nil
}

// PutAction writes an action file for the job.
func (s *Store) PutAction(id string, a *Action) error {
	b, err := json.Marshal(a)
	if err != nil {
		return err
	}
	return s.FS.WriteFileAtomic(s.p(id, actSuffix), b, 0o640)
}

// action reads an action file; (nil, nil) when there is none.
func (s *Store) action(id string) (*Action, error) {
	b, err := s.FS.ReadFile(s.p(id, actSuffix))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	return DecodeAction(b)
}

func (s *Store) removeAction(id string) { _ = s.FS.Remove(s.p(id, actSuffix)) }

func (s *Store) removeJob(id string) {
	for _, suf := range []string{reqSuffix, stateSuffix, actSuffix} {
		_ = s.FS.Remove(s.p(id, suf))
	}
}
