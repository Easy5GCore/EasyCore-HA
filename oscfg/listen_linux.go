package oscfg

import (
	"context"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

// ListenFreebind opens a TCP listener on addr with IP_FREEBIND (IPV6_FREEBIND
// for an IPv6 address), so the API can bind the new management address before
// networkd has configured it, and the old one while it is being removed.
func ListenFreebind(ctx context.Context, addr string) (net.Listener, error) {
	lc := net.ListenConfig{Control: func(network, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			if network == "tcp6" {
				serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_FREEBIND, 1)
				return
			}
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_FREEBIND, 1)
		}); err != nil {
			return err
		}
		return serr
	}}
	network := "tcp4"
	if h, _, err := net.SplitHostPort(addr); err == nil && net.ParseIP(h) != nil && net.ParseIP(h).To4() == nil {
		network = "tcp6"
	}
	return lc.Listen(ctx, network, addr)
}
