package hostjob

import "errors"

// Errors returned by the package. Use errors.Is.
var (
	ErrUnknownKind   = errors.New("hostjob: unknown job kind")
	ErrInvalid       = errors.New("hostjob: invalid request")
	ErrNotFound      = errors.New("hostjob: no such job")
	ErrState         = errors.New("hostjob: the job is not in a state that allows this")
	ErrConflict      = errors.New("hostjob: another job holds the lock class")
	ErrBusy          = errors.New("hostjob: lock class is busy")
	ErrExpired       = errors.New("hostjob: the confirm window has passed")
	ErrIdempotency   = errors.New("hostjob: idempotency key reused with a different request")
	ErrNotCancelable = errors.New("hostjob: the job can no longer be canceled")
)

// ErrLocked is what an [FS] returns from Lock when another holder has the lock.
var ErrLocked = errors.New("hostjob: locked")
