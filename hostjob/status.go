package hostjob

import "fmt"

// Status is the state of a job.
type Status string

// The job states.
const (
	Queued          Status = "queued"
	Running         Status = "running"
	AwaitingConfirm Status = "awaiting_confirm"
	Succeeded       Status = "succeeded"
	Failed          Status = "failed"
	Reverted        Status = "reverted"
	Canceled        Status = "canceled"
)

var transitions = map[Status][]Status{
	Queued:          {Running, Canceled, Failed},
	Running:         {AwaitingConfirm, Succeeded, Failed, Reverted},
	AwaitingConfirm: {Succeeded, Reverted, Failed},
}

// Terminal reports whether no further transition is possible.
func (s Status) Terminal() bool { return s != "" && len(transitions[s]) == 0 && s.Valid() }

// Valid reports whether s is one of the known states.
func (s Status) Valid() bool {
	switch s {
	case Queued, Running, AwaitingConfirm, Succeeded, Failed, Reverted, Canceled:
		return true
	}
	return false
}

// CanTransition reports whether the state machine allows from -> to.
func CanTransition(from, to Status) bool {
	for _, t := range transitions[from] {
		if t == to {
			return true
		}
	}
	return false
}

// checkTransition returns an error for a move the machine does not allow.
func checkTransition(from, to Status) error {
	if !CanTransition(from, to) {
		return fmt.Errorf("%w: %s -> %s", ErrState, from, to)
	}
	return nil
}
