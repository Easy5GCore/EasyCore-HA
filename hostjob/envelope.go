package hostjob

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// Size limits. They apply to files read from the job directory, which are
// written by a less privileged user.
const (
	MaxRequestBytes = 128 << 10
	MaxArgsBytes    = 64 << 10
	MaxStateBytes   = 256 << 10
	MaxLogLines     = 50
	MaxLogLineBytes = 512
	maxFieldLen     = 128
)

var (
	idRe   = regexp.MustCompile(`^[0-9A-HJKMNP-TV-Z]{26}$`)
	kindRe = regexp.MustCompile(`^[a-z][a-z0-9]*(\.[a-z0-9-]+)+$`)
	keyRe  = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	prodRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
)

// ValidID reports whether s is a well-formed job id (a ULID).
func ValidID(s string) bool { return idRe.MatchString(s) }

// Actor says who asked for the job.
type Actor struct {
	Type string `json:"type"`          // user, manager, system
	ID   string `json:"id"`            // user name or node id
	Via  string `json:"via,omitempty"` // transport or API route
}

// Request is the job envelope, written by the API user.
type Request struct {
	ID             string          `json:"id"`
	Kind           string          `json:"kind"`
	Args           json.RawMessage `json:"args"`
	Actor          Actor           `json:"actor"`
	IdempotencyKey string          `json:"idempotency_key,omitempty"`
	Created        time.Time       `json:"created"`
	NotAfter       time.Time       `json:"not_after"`
}

// State is the job state, written only by root.
type State struct {
	ID              string          `json:"id"`
	Kind            string          `json:"kind"`
	Status          Status          `json:"state"`
	Step            string          `json:"step,omitempty"`
	Progress        int             `json:"progress"`
	LogTail         []string        `json:"log_tail,omitempty"`
	Result          json.RawMessage `json:"result,omitempty"`
	Error           string          `json:"error,omitempty"`
	ConfirmDeadline *time.Time      `json:"confirm_deadline,omitempty"`
	Unit            string          `json:"unit,omitempty"`
	Started         *time.Time      `json:"started,omitempty"`
	Finished        *time.Time      `json:"finished,omitempty"`
	Updated         time.Time       `json:"updated"`
}

// Job is a request with its state. Its JSON form is the body the products' /jobs
// endpoints mirror.
type Job struct {
	Request Request `json:"request"`
	State   State   `json:"state"`
}

// Action is a request that the API user writes for an existing job.
type Action struct {
	Action string `json:"action"` // confirm, revert, cancel
	Actor  Actor  `json:"actor"`
}

// Action names.
const (
	ActConfirm = "confirm"
	ActRevert  = "revert"
	ActCancel  = "cancel"
)

func strictDecode(b []byte, limit int, v any) error {
	if len(b) > limit {
		return fmt.Errorf("%w: %d bytes exceeds the %d byte limit", ErrInvalid, len(b), limit)
	}
	if !utf8.Valid(b) {
		return fmt.Errorf("%w: not valid UTF-8", ErrInvalid)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("%w: trailing data after the object", ErrInvalid)
	}
	return nil
}

func okText(s string, max int) bool {
	if len(s) > max || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// DecodeRequest parses and checks an envelope from untrusted bytes. It is
// strict: unknown fields, trailing data, oversize input and malformed fields
// are errors. It does not look the kind up; the registry does that.
func DecodeRequest(b []byte) (*Request, error) {
	var r Request
	if err := strictDecode(b, MaxRequestBytes, &r); err != nil {
		return nil, err
	}
	if err := r.check(); err != nil {
		return nil, err
	}
	return &r, nil
}

func (r *Request) check() error {
	if !idRe.MatchString(r.ID) {
		return fmt.Errorf("%w: bad id", ErrInvalid)
	}
	if !kindRe.MatchString(r.Kind) || len(r.Kind) > maxFieldLen {
		return fmt.Errorf("%w: bad kind", ErrInvalid)
	}
	if len(r.Args) == 0 || string(bytes.TrimSpace(r.Args)) == "null" {
		r.Args = json.RawMessage("{}")
	}
	if len(r.Args) > MaxArgsBytes {
		return fmt.Errorf("%w: args too large", ErrInvalid)
	}
	if t := bytes.TrimSpace(r.Args); len(t) == 0 || t[0] != '{' {
		return fmt.Errorf("%w: args must be a JSON object", ErrInvalid)
	}
	if r.IdempotencyKey != "" && !keyRe.MatchString(r.IdempotencyKey) {
		return fmt.Errorf("%w: bad idempotency key", ErrInvalid)
	}
	for _, f := range []string{r.Actor.Type, r.Actor.ID, r.Actor.Via} {
		if !okText(f, maxFieldLen) {
			return fmt.Errorf("%w: bad actor", ErrInvalid)
		}
	}
	if r.Actor.Type == "" {
		return fmt.Errorf("%w: actor type is required", ErrInvalid)
	}
	if r.Created.IsZero() || r.NotAfter.IsZero() || !r.NotAfter.After(r.Created) {
		return fmt.Errorf("%w: created and not_after must be set, not_after after created", ErrInvalid)
	}
	return nil
}

// Encode returns the canonical bytes of the request.
func (r *Request) Encode() ([]byte, error) { return json.Marshal(r) }

// DecodeState parses a state file.
func DecodeState(b []byte) (*State, error) {
	var s State
	if err := strictDecode(b, MaxStateBytes, &s); err != nil {
		return nil, err
	}
	if !idRe.MatchString(s.ID) || !s.Status.Valid() {
		return nil, fmt.Errorf("%w: bad state file", ErrInvalid)
	}
	return &s, nil
}

// DecodeAction parses an action file.
func DecodeAction(b []byte) (*Action, error) {
	var a Action
	if err := strictDecode(b, 4<<10, &a); err != nil {
		return nil, err
	}
	switch a.Action {
	case ActConfirm, ActRevert, ActCancel:
	default:
		return nil, fmt.Errorf("%w: unknown action", ErrInvalid)
	}
	if !okText(a.Actor.Type, maxFieldLen) || !okText(a.Actor.ID, maxFieldLen) || !okText(a.Actor.Via, maxFieldLen) {
		return nil, fmt.Errorf("%w: bad actor", ErrInvalid)
	}
	return &a, nil
}

const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// NewID makes a ULID from the time and 80 random bits from r (crypto/rand if nil).
func NewID(t time.Time, r io.Reader) (string, error) {
	if r == nil {
		r = rand.Reader
	}
	var rnd [10]byte
	if _, err := io.ReadFull(r, rnd[:]); err != nil {
		return "", err
	}
	ms := uint64(t.UnixMilli())
	var out [26]byte
	for i := 9; i >= 0; i-- {
		out[i] = crockford[ms&31]
		ms >>= 5
	}
	var acc uint64
	var bits uint
	j := 10
	for _, b := range rnd {
		acc = acc<<8 | uint64(b)
		bits += 8
		for bits >= 5 {
			bits -= 5
			out[j] = crockford[(acc>>bits)&31]
			j++
		}
	}
	return string(out[:]), nil
}

// redactor masks values after secret-looking names.
var secretRe = regexp.MustCompile(`(?i)((?:pass(?:word|wd)?|secret|token|psk|api[-_]?key|private[-_]?key|\bkey|authorization|bearer)["']?\s*[:=]?\s*["']?(?:(?:bearer|basic)\s+)?)[^\s"',;]+`)

// DefaultRedact masks the value after password, secret, token, psk, key and
// authorization style names, and drops control characters.
func DefaultRedact(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 && r != '\t' || r == 0x7f {
			return -1
		}
		return r
	}, s)
	return secretRe.ReplaceAllString(s, "${1}***")
}
