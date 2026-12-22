package epdg

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// socket is one IPv4 socket of /proc/net/{tcp,udp}.
type socket struct {
	proto string
	addr  netip.AddrPort
	// listen: a TCP socket in LISTEN state, or any UDP socket (UDP has no
	// listening state: a bound socket is in state 07).
	listen bool
}

// readSockets lists the bound IPv4 sockets under procNet (/proc/net).
func readSockets(procNet string) ([]socket, error) {
	var out []socket
	for _, proto := range []string{"tcp", "udp"} {
		f, err := os.Open(filepath.Join(procNet, proto))
		if err != nil {
			return nil, err
		}
		sc := bufio.NewScanner(f)
		sc.Scan() // the header
		for sc.Scan() {
			fl := strings.Fields(sc.Text())
			if len(fl) < 4 {
				continue
			}
			ap, err := parseProcAddr(fl[1])
			if err != nil {
				continue
			}
			state := fl[3]
			out = append(out, socket{proto: proto, addr: ap, listen: (proto == "tcp" && state == "0A") || (proto == "udp" && state == "07")})
		}
		f.Close()
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// parseProcAddr parses "1E6433C6:01F4": the address as a little-endian hex
// word, the port in hex.
func parseProcAddr(s string) (netip.AddrPort, error) {
	h, p, ok := strings.Cut(s, ":")
	if !ok || len(h) != 8 {
		return netip.AddrPort{}, fmt.Errorf("socket address %q", s)
	}
	b, err := hex.DecodeString(h)
	if err != nil {
		return netip.AddrPort{}, err
	}
	port, err := strconv.ParseUint(p, 16, 16)
	if err != nil {
		return netip.AddrPort{}, err
	}
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte{b[3], b[2], b[1], b[0]}), uint16(port)), nil
}

// bound reports whether l is bound: a socket on exactly its address and
// port, or on the wildcard address with its port (which serves it too).
func bound(socks []socket, l Listener) bool {
	for _, s := range socks {
		if s.proto != l.Proto || !s.listen || s.addr.Port() != l.Addr.Port() {
			continue
		}
		if s.addr.Addr() == l.Addr.Addr() || s.addr.Addr().IsUnspecified() {
			return true
		}
	}
	return false
}

// boundTo lists the sockets bound to exactly one of the addresses (a
// wildcard socket is not counted: other services listen on 0.0.0.0).
func boundTo(socks []socket, set map[netip.Addr]bool) []socket {
	var out []socket
	for _, s := range socks {
		if s.listen && set[s.addr.Addr()] {
			out = append(out, s)
		}
	}
	return out
}

// bpfNet is what `bpftool net -j` says is attached.
type bpfNet struct {
	xdp map[string]bool // interface -> an XDP program
	tcx map[string]bool // interface -> a tcx program
}

// parseBpftoolNet parses `bpftool net -j` (an array of one object, or the
// object itself): the "xdp" entries by devname, and the "tc" entries whose
// kind is tcx (the ePDG attaches tcx links, not classic tc filters).
func parseBpftoolNet(s string) (bpfNet, error) {
	out := bpfNet{xdp: map[string]bool{}, tcx: map[string]bool{}}
	s = strings.TrimSpace(s)
	if s == "" {
		return out, nil
	}
	type attach struct {
		Devname string `json:"devname"`
		Kind    string `json:"kind"`
	}
	type doc struct {
		XDP []attach `json:"xdp"`
		TC  []attach `json:"tc"`
	}
	var docs []doc
	if strings.HasPrefix(s, "[") {
		if err := json.Unmarshal([]byte(s), &docs); err != nil {
			return out, fmt.Errorf("bpftool net: unreadable JSON: %w", err)
		}
	} else {
		var d doc
		if err := json.Unmarshal([]byte(s), &d); err != nil {
			return out, fmt.Errorf("bpftool net: unreadable JSON: %w", err)
		}
		docs = []doc{d}
	}
	for _, d := range docs {
		for _, a := range d.XDP {
			if a.Devname != "" {
				out.xdp[a.Devname] = true
			}
		}
		for _, a := range d.TC {
			if a.Devname != "" && strings.Contains(a.Kind, "tcx") {
				out.tcx[a.Devname] = true
			}
		}
	}
	return out, nil
}

// errNoCgroup means the slice's cgroup does not exist (nothing runs in it).
var errNoCgroup = errors.New("cgroup does not exist")

// slicePopulated reads <cgroup>/<slice>/cgroup.events: true while any
// process lives in the slice or below. A slice without a cgroup is empty.
func slicePopulated(cgroupRoot, slice string) (bool, error) {
	b, err := os.ReadFile(filepath.Join(cgroupRoot, slice, "cgroup.events"))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for _, l := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), " "); ok && k == "populated" {
			return strings.TrimSpace(v) != "0", nil
		}
	}
	return false, fmt.Errorf("%s/%s/cgroup.events: no populated line", cgroupRoot, slice)
}
