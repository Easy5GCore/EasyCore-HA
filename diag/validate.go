package diag

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

var (
	hostLabelRe = regexp.MustCompile(`^[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$`)
	ifaceRe     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@:-]{0,14}$`)
	unitRe      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:_.@-]{0,100}\.(service|socket|timer|target|path|mount)$`)
	// filterRe is the BPF filter alphabet: primitives, numbers, operators, parentheses, hex masks and
	// addresses. Quotes, backslashes, backticks, ';', '$' and control characters are not in it. The
	// filter is one argv element and never reaches a shell; the alphabet is a second wall.
	filterRe = regexp.MustCompile(`^[A-Za-z0-9 .:/_\-()\[\]!&|<>=+*%,]{0,256}$`)
	grepRe   = regexp.MustCompile(`^[A-Za-z0-9 .:/_@=,-]{1,128}$`)
)

// ValidHost accepts an IP address or a DNS name (with underscores, as SRV names use them). It never
// accepts a name that starts with '-' or contains anything an option parser or a shell could read.
func ValidHost(s string) error {
	if s == "" {
		return errors.New("a host is required")
	}
	if len(s) > 253 {
		return errors.New("host name too long")
	}
	if a, err := netip.ParseAddr(s); err == nil {
		if a.Zone() != "" {
			return errors.New("a zone is not accepted: use the interface option")
		}
		return nil
	}
	name := strings.TrimSuffix(s, ".")
	if name == "" {
		return errors.New("host name is empty")
	}
	for _, l := range strings.Split(name, ".") {
		if !hostLabelRe.MatchString(l) {
			return fmt.Errorf("%q is not a valid host name", s)
		}
	}
	return nil
}

// ValidIP accepts an IP address without a zone.
func ValidIP(s string) error {
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return fmt.Errorf("%q is not an IP address", s)
	}
	return nil
}

// ValidIface accepts a Linux interface name (or "any" where the tool allows it, checked by the caller).
func ValidIface(s string) error {
	if !ifaceRe.MatchString(s) {
		return fmt.Errorf("%q is not an interface name", s)
	}
	return nil
}

// ValidFilter checks a capture (BPF) filter against the alphabet.
func ValidFilter(s string) error {
	if !filterRe.MatchString(s) {
		return errors.New("the filter has characters that a capture filter does not use; allowed: letters, digits, space and . : / _ - ( ) [ ] ! & | < > = + * % ,")
	}
	if strings.HasPrefix(strings.TrimSpace(s), "-") {
		return errors.New("a filter cannot start with '-'")
	}
	return nil
}

// ValidUnit checks a systemd unit name.
func ValidUnit(s string) error {
	if !unitRe.MatchString(s) {
		return fmt.Errorf("%q is not a unit name", s)
	}
	return nil
}

func inRange(name string, v, lo, hi int) error {
	if v < lo || v > hi {
		return fmt.Errorf("%s must be %d to %d", name, lo, hi)
	}
	return nil
}
