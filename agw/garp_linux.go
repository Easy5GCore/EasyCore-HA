//go:build linux

package agw

import (
	"context"
	"net"
	"net/netip"
	"time"

	"golang.org/x/sys/unix"
)

// SendGratuitousARP sends the announcement through an AF_PACKET socket bound
// to the access interface (the controller runs as root).
func SendGratuitousARP(ctx context.Context, iface string, gateway netip.Addr, count int, interval time.Duration) error {
	return announce(ctx, iface, gateway, count, interval, func(ifi *net.Interface, frame []byte) error {
		fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(htons(etherTypeARP)))
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		sa := &unix.SockaddrLinklayer{Protocol: htons(etherTypeARP), Ifindex: ifi.Index, Halen: 6}
		copy(sa.Addr[:], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
		return unix.Sendto(fd, frame, 0, sa)
	})
}

func htons(v uint16) uint16 { return v<<8 | v>>8 }
