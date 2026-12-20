package ha

import "errors"

// NewActions puts together what the controller drives: the network and
// services (package hanet), the databases (package hadb) and the fencer
// (Proxmox, or nil when fencing is not configured: then a lost peer is never
// taken over, the node goes FAULT instead).
func NewActions(network Network, data Data, fencer Fencer) (Actions, error) {
	if network == nil {
		return Actions{}, errors.New("ha: no network actions")
	}
	if data == nil {
		return Actions{}, errors.New("ha: no data actions")
	}
	a := Actions{Network: network, Data: data}
	if fencer != nil {
		a.Fencer = fencer
	}
	return a, nil
}
