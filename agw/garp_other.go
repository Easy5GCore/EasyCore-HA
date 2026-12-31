//go:build !linux

package agw

import (
	"context"
	"errors"
	"net/netip"
	"time"
)

// SendGratuitousARP needs AF_PACKET (Linux).
func SendGratuitousARP(context.Context, string, netip.Addr, int, time.Duration) error {
	return errors.New("gratuitous ARP needs Linux")
}
