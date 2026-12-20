package hactl

import (
	"context"
	"net/http"
)

// Reseed asks the controller for the operator's re-seed of the standby: on
// the standby it archives its data and asks the active node for a re-seed;
// on the active node the ask travels to the standby in the heartbeats.
func (c Control) Reseed(ctx context.Context) (SwitchoverResult, error) {
	var out SwitchoverResult
	err := c.call(ctx, http.MethodPost, "/reseed", nil, &out)
	return out, err
}
