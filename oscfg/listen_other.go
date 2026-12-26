//go:build !linux

package oscfg

import (
	"context"
	"net"
)

// ListenFreebind is a plain listener where IP_FREEBIND does not exist; the
// nodes run Linux.
func ListenFreebind(ctx context.Context, addr string) (net.Listener, error) {
	var lc net.ListenConfig
	return lc.Listen(ctx, "tcp", addr)
}
