package ha

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// ReadBootID returns this boot's id (the kernel's random boot_id).
func ReadBootID() (string, error) {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return "", fmt.Errorf("boot id: %w", err)
	}
	id := strings.TrimSpace(string(b))
	if id == "" {
		return "", errors.New("boot id: empty")
	}
	return id, nil
}

// BootTimeSeq is the heartbeat sequence: nanoseconds of CLOCK_BOOTTIME. It
// only grows within a boot, also across restarts of the controller, so the
// peer's replay check (per boot id) accepts a restarted controller at once.
func BootTimeSeq() uint64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return uint64(time.Now().UnixNano())
	}
	return uint64(ts.Nano())
}

// ChronySynced reports whether the system clock is synchronised: chronyc's
// tracking leap status, or systemd's NTPSynchronized when chronyc is absent.
func ChronySynced(ctx context.Context) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "chronyc", "-c", "tracking").Output()
	if err == nil {
		return parseChronyTracking(string(out))
	}
	if !errors.Is(err, exec.ErrNotFound) {
		return false, fmt.Errorf("chronyc tracking: %w", err)
	}
	out, err = exec.CommandContext(ctx, "timedatectl", "show", "-p", "NTPSynchronized", "--value").Output()
	if err != nil {
		return false, fmt.Errorf("timedatectl: %w", err)
	}
	return strings.TrimSpace(string(out)) == "yes", nil
}

// parseChronyTracking reads `chronyc -c tracking`: synchronised when there
// is a reference (non-zero ref id, stratum 1-15) and the leap status is not
// "Not synchronised".
func parseChronyTracking(out string) (bool, error) {
	f := strings.Split(strings.TrimSpace(out), ",")
	if len(f) < 14 {
		return false, fmt.Errorf("chronyc tracking: unexpected output %q", strings.TrimSpace(out))
	}
	refID, stratum, leap := f[0], strings.TrimSpace(f[2]), strings.TrimSpace(f[13])
	if refID == "" || strings.Trim(refID, "0") == "" {
		return false, nil
	}
	if stratum == "0" || stratum == "16" {
		return false, nil
	}
	return leap != "" && leap != "Not synchronised", nil
}

// LocalMACs lists the MAC addresses of this VM's NICs: interfaces backed by
// a device (virtio, e1000, ...), so not loopback, bridges, VLANs, dummies or
// WireGuard. Lower case, sorted.
func LocalMACs() ([]string, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []string
	for _, i := range ifs {
		if len(i.HardwareAddr) != 6 {
			continue
		}
		if _, err := os.Stat(filepath.Join("/sys/class/net", i.Name, "device")); err != nil {
			continue
		}
		out = append(out, strings.ToLower(i.HardwareAddr.String()))
	}
	sort.Strings(out)
	return out, nil
}

// LoadPairKey reads the pair key: 64 hex characters (or base64 of 32
// bytes, or the 32 raw bytes). The file must not be readable by group or
// others.
func LoadPairKey(path string) ([]byte, error) {
	b, err := readPrivate(path)
	if err != nil {
		return nil, err
	}
	return parsePairKey(b)
}

func parsePairKey(b []byte) ([]byte, error) {
	if len(b) == KeySize {
		return b, nil
	}
	t := string(bytes.TrimSpace(b))
	if k, err := hex.DecodeString(t); err == nil && len(k) == KeySize {
		return k, nil
	}
	if k, err := base64.StdEncoding.DecodeString(t); err == nil && len(k) == KeySize {
		return k, nil
	}
	return nil, fmt.Errorf("pair key: want %d bytes as 64 hex characters", KeySize)
}

// readPrivate reads a secret file that only its owner may read.
func readPrivate(path string) ([]byte, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("%s: mode %04o, want 0600 (no access for group or others)", path, fi.Mode().Perm())
	}
	return os.ReadFile(path)
}

// writeAtomic writes b to path through a temporary file and a rename.
func writeAtomic(path string, b []byte, mode os.FileMode, gid int) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		os.Remove(tmp)
		return err
	}
	if gid >= 0 {
		if err := os.Chown(tmp, 0, gid); err != nil {
			os.Remove(tmp)
			return err
		}
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}
