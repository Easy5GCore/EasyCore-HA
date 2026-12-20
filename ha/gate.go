package ha

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
)

// The gate (plan 3.5, critic V7). Every side effect of a controller job
// (guard, addresses and drop-ins, the target and units, frr.conf and its
// cost, database role changes) is made by code that calls Permit(ctx) just
// before it. The controller gives each job a token in its context; when it
// abandons a job (a promotion or release past its deadline, a reconcile a
// demotion overtakes) it revokes the token and cancels the context before
// anything else. Go cannot stop the job's goroutine, but from then on the
// goroutine can change nothing: a stuck step that returns later (a
// MASTER_GTID_WAIT, a MongoDB reconfig, a systemctl start) finds the gate
// shut. The kill that follows has its own token. A step that passed the
// gate just before the revocation is undone by the kill and the reconcile
// after it; a job that has not returned by the kill deadline makes the
// controller exit, and systemd restarts it fail-closed (marker rules).

// ErrAbandoned is Permit's refusal: the job was abandoned.
var ErrAbandoned = errors.New("the controller abandoned this action: no further changes")

type tokenKey struct{}

// token is one job's permission to change the host.
type token struct {
	name    string
	revoked atomic.Bool
}

func withToken(ctx context.Context, t *token) context.Context {
	return context.WithValue(ctx, tokenKey{}, t)
}

// Permit is the gate: nil when the job ctx belongs to may still change the
// host. Code outside a controller job (the pairing commands, tests) has no
// token and is only bound by ctx.
func Permit(ctx context.Context) error {
	if t, ok := ctx.Value(tokenKey{}).(*token); ok && t.revoked.Load() {
		return fmt.Errorf("%s: %w", t.name, ErrAbandoned)
	}
	return ctx.Err()
}

// NewToken returns ctx with a fresh action token and the function that
// revokes it, as the controller does when it abandons an action (for the
// tests of the parts that call Permit).
func NewToken(ctx context.Context) (context.Context, func()) {
	t := &token{name: "external"}
	return withToken(ctx, t), func() { t.revoked.Store(true) }
}
