package oscfg

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"time"
)

// DefaultConfirmWindow is how long a management change waits for its confirm.
const DefaultConfirmWindow = 120 * time.Second

// Window errors.
var (
	ErrWrongAddress = errors.New("the confirm must arrive on the new management address")
	ErrExpired      = errors.New("the confirm window has ended; the change is being reverted")
	ErrNotOpen      = errors.New("no management change is waiting for a confirm")
	ErrDynamic      = errors.New("changing to DHCP needs a static address first: the confirm cannot be tied to an address that is not known")
)

// Change is a management NIC change between two settings.
type Change struct {
	Old, New Management
	// Added and Removed are the node addresses that appear and go.
	Added, Removed []netip.Addr
}

// PlanChange compares the settings. Both must validate.
func PlanChange(oldM, newM Management) (Change, error) {
	if err := newM.Validate(); err != nil {
		return Change{}, err
	}
	if err := oldM.Validate(); err != nil {
		return Change{}, fmt.Errorf("current settings: %w", err)
	}
	if newM.DHCP && !oldM.DHCP {
		return Change{}, ErrDynamic
	}
	c := Change{Old: oldM, New: newM}
	oldSet, newSet := set(oldM.IPs()), set(newM.IPs())
	for _, a := range newM.IPs() {
		if !oldSet[a] {
			c.Added = append(c.Added, a)
		}
	}
	for _, a := range oldM.IPs() {
		if !newSet[a] {
			c.Removed = append(c.Removed, a)
		}
	}
	return c, nil
}

func set(l []netip.Addr) map[netip.Addr]bool {
	m := map[netip.Addr]bool{}
	for _, a := range l {
		m[a] = true
	}
	return m
}

// Readdressed reports whether the node's reachable address changes. When it
// does not (a gateway or MTU change), the confirm may come on any of the
// node's addresses.
func (c Change) Readdressed() bool { return len(c.Added) > 0 }

// State of a window.
type State string

// States.
const (
	Open      State = "open"      // waiting for the confirm
	Confirmed State = "confirmed" // the new settings stay
	Reverted  State = "reverted"  // the window ended unconfirmed
)

// Window is the confirm window of one management change: the API listens on the
// old and the new address, a confirm that arrives on the NEW address makes the
// change permanent and drops the old listener, and the end of the window without
// a confirm (or a cancel) puts the old settings back. The caller does the I/O
// (binding, networkd, the revert unit); Window holds the decisions so they are
// testable without a host. It is not safe for concurrent use; the caller
// serialises calls.
type Window struct {
	Change   Change
	Deadline time.Time
	state    State
}

// OpenWindow starts the window at now. A zero d is DefaultConfirmWindow.
func OpenWindow(c Change, now time.Time, d time.Duration) *Window {
	if d <= 0 {
		d = DefaultConfirmWindow
	}
	return &Window{Change: c, Deadline: now.Add(d), state: Open}
}

// State returns the state at now: an open window past its deadline is Reverted.
func (w *Window) State(now time.Time) State {
	if w.state == Open && !now.Before(w.Deadline) {
		w.state = Reverted
	}
	return w.state
}

// Cancel reverts an open window at once (the operator gave up).
func (w *Window) Cancel(now time.Time) {
	if w.State(now) == Open {
		w.state = Reverted
	}
}

// Listen returns the addresses the API must be bound to at now: old and new
// together while the window is open, the new ones after the confirm, the old
// ones after a revert. A DHCP side contributes nothing: the caller then binds
// the wildcard.
func (w *Window) Listen(now time.Time) []netip.Addr {
	switch w.State(now) {
	case Confirmed:
		return w.Change.New.IPs()
	case Reverted:
		return w.Change.Old.IPs()
	}
	seen := map[netip.Addr]bool{}
	var out []netip.Addr
	for _, a := range append(w.Change.Old.IPs(), w.Change.New.IPs()...) {
		if !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	return out
}

// Confirm accepts a confirm that arrived at now on the local address local (the
// address of the connection's server side, not the client). If the node's
// address changed, local must be one of the added addresses: a confirm over the
// old address proves nothing about the new path. If it did not change, any of
// the node's addresses will do.
func (w *Window) Confirm(local netip.Addr, now time.Time) error {
	switch w.State(now) {
	case Reverted:
		return ErrExpired
	case Confirmed:
		return ErrNotOpen
	}
	local = local.Unmap()
	ok := false
	switch {
	case w.Change.Readdressed():
		ok = set(w.Change.Added)[local]
	case len(w.Change.New.IPs()) == 0: // DHCP: nothing to tie it to
		ok = true
	default:
		ok = set(w.Change.New.IPs())[local]
	}
	if !ok {
		return ErrWrongAddress
	}
	w.state = Confirmed
	return nil
}

// LocalAddr extracts the server-side address of a connection for Confirm.
func LocalAddr(conn net.Conn) (netip.Addr, error) {
	ap, err := netip.ParseAddrPort(conn.LocalAddr().String())
	if err != nil {
		return netip.Addr{}, err
	}
	return ap.Addr().Unmap(), nil
}

// ListenAddrs formats addresses as host:port for a listener list; an empty list
// gives the wildcard.
func ListenAddrs(addrs []netip.Addr, port int) []string {
	if len(addrs) == 0 {
		return []string{net.JoinHostPort("", strconv.Itoa(port))}
	}
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, net.JoinHostPort(a.String(), strconv.Itoa(port)))
	}
	return out
}
