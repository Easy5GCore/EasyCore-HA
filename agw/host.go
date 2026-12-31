package agw

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"net/netip"

	"github.com/Easy5GCore/EasyCore-HA/epdg"
)

// Runner runs host commands. Everything the package does to the host that is
// not a file write goes through it, so tests run without root.
type Runner interface {
	// Run returns the command's combined output.
	Run(ctx context.Context, name string, args ...string) (string, error)
}

// ExecRunner runs real commands with a fixed environment.
type ExecRunner struct{}

// Run implements Runner.
func (ExecRunner) Run(ctx context.Context, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// ---------------------------------------------------------------- sockets

// socket is one IPv4 socket of /proc/net/{tcp,udp}.
type socket struct {
	proto string
	addr  netip.AddrPort
	// listen: a TCP socket in LISTEN state, or a bound UDP socket (state 07).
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

// parseProcAddr parses "1E6433C6:0714": the address as a little-endian hex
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

// ---------------------------------------------------------------- cgroup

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

// ---------------------------------------------------------------- frr.conf

// frrMu makes the process the one writer of frr.conf and of the OSPF cost
// it applies with vtysh.
var frrMu sync.Mutex

// persistOSPFCost writes `ip ospf cost <cost>` into the block of iface in the
// FRR configuration file (epdg.SetOSPFCost: the one line of that interface,
// nothing else changes), atomically and with the file's owner and mode. FRR
// is not told: the same cost was already applied with vtysh.
func persistOSPFCost(path, iface string, cost int) (changed bool, err error) {
	st, err := os.Stat(path)
	if err != nil {
		return false, err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	out, changed := epdg.SetOSPFCost(string(b), iface, cost)
	if !changed {
		return false, nil
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".ha-*")
	if err != nil {
		return false, err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // a no-op after the rename
	if _, err := f.WriteString(out); err != nil {
		f.Close()
		return false, err
	}
	if err := f.Chmod(st.Mode().Perm()); err != nil {
		f.Close()
		return false, err
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok && os.Geteuid() == 0 {
		if err := f.Chown(int(sys.Uid), int(sys.Gid)); err != nil {
			f.Close()
			return false, err
		}
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return false, err
	}
	if err := f.Close(); err != nil {
		return false, err
	}
	return true, os.Rename(tmp, path)
}

// ---------------------------------------------------------------- role file

// writeRoleFile writes the daemon's role file atomically (the daemon polls
// it every second and must never read half a file). changed is false when it
// already says role.
func writeRoleFile(path, role string) (changed bool, err error) {
	want := role + "\n"
	if b, err := os.ReadFile(path); err == nil && strings.TrimSpace(strings.ToLower(string(b))) == role {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return false, err
	}
	tmp := path + ".ha-tmp"
	if err := os.WriteFile(tmp, []byte(want), 0o644); err != nil {
		return false, err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return false, err
	}
	return true, nil
}

// readRoleFile is the role the file says ("" when missing or not a role).
func readRoleFile(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	r := strings.ToLower(strings.TrimSpace(string(b)))
	if r == "active" || r == "standby" {
		return r
	}
	return ""
}
