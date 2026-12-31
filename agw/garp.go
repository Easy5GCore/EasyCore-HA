package agw

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
)

// Announcer sends count gratuitous ARPs for gateway on iface, interval apart.
type Announcer func(ctx context.Context, iface string, gateway netip.Addr, count int, interval time.Duration) error

const (
	etherTypeARP  = 0x0806
	etherTypeIPv4 = 0x0800
)

// GratuitousARP is the frame that announces gateway at mac: a broadcast ARP
// request whose sender and target protocol addresses are both the gateway
// and whose target hardware address is zero (RFC 5227's ARP announcement).
// The same frame the daemon sends when it turns active.
func GratuitousARP(mac net.HardwareAddr, gateway netip.Addr) ([]byte, error) {
	if len(mac) != 6 {
		return nil, fmt.Errorf("hardware address %q: want 6 bytes", mac)
	}
	if !gateway.Is4() {
		return nil, fmt.Errorf("gateway %s: want IPv4", gateway)
	}
	g := gateway.As4()
	frame := make([]byte, 42)
	copy(frame[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	copy(frame[6:12], mac)
	binary.BigEndian.PutUint16(frame[12:14], etherTypeARP)
	arp := frame[14:]
	binary.BigEndian.PutUint16(arp[0:2], 1) // Ethernet
	binary.BigEndian.PutUint16(arp[2:4], etherTypeIPv4)
	arp[4], arp[5] = 6, 4
	binary.BigEndian.PutUint16(arp[6:8], 1) // request
	copy(arp[8:14], mac)
	copy(arp[14:18], g[:])
	// target hardware address: zero
	copy(arp[24:28], g[:])
	return frame, nil
}

// errNoLink: the access interface does not exist (yet): nothing to announce.
var errNoLink = errors.New("the access interface does not exist")

// announce sends count frames on iface through send, interval apart.
func announce(ctx context.Context, iface string, gateway netip.Addr, count int, interval time.Duration,
	send func(ifi *net.Interface, frame []byte) error) error {
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return fmt.Errorf("%s: %w", iface, errNoLink)
	}
	frame, err := GratuitousARP(ifi.HardwareAddr, gateway)
	if err != nil {
		return fmt.Errorf("%s: %w", iface, err)
	}
	for i := 0; i < count; i++ {
		if err := send(ifi, frame); err != nil {
			return fmt.Errorf("gratuitous ARP on %s: %w", iface, err)
		}
		if i+1 < count {
			t := time.NewTimer(interval)
			select {
			case <-ctx.Done():
				t.Stop()
				return ctx.Err()
			case <-t.C:
			}
		}
	}
	return nil
}
