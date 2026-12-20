package ha

import "errors"

// NewActions puts together what the controller drives: the network and
// services (package hanet) and the databases (package hadb). Nothing in it
// reaches a hypervisor: a node only ever acts on itself.
func NewActions(network Network, data Data) (Actions, error) {
	if network == nil {
		return Actions{}, errors.New("ha: no network actions")
	}
	if data == nil {
		return Actions{}, errors.New("ha: no data actions")
	}
	return Actions{Network: network, Data: data}, nil
}
