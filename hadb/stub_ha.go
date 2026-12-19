//go:build hastub

// Package hadb is a PLACEHOLDER (build tag hastub, never shipped) so that
// the controller's command builds before the real package is merged from
// feat/ha-data. Delete this file when merging the real hadb.
package hadb

import (
	"errors"

	"github.com/Easy5GCore/EasyOpen5GS/internal/ha"
	"github.com/Easy5GCore/EasyOpen5GS/internal/hanode"
)

// New is the placeholder of the real constructor: it always fails.
func New(node hanode.Node) (ha.Data, error) {
	return nil, errors.New("hadb: placeholder build (hastub): the data part is not built in")
}
