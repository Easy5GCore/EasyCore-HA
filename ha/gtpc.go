package ha

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

// GTP-C restart counters (TS 23.007). The MME, SGW-C and SMF of the core
// each keep one in a decimal text file; at every start the NF adds 1 (mod
// 256), writes it back and announces it to its GTP-C peers (an ePDG, ...),
// which detect a restart by the value changing.
//
// Each node of a pair has its own files, so after a failover the new
// active's NFs could announce the very value the peers last saw from the
// old active, and the restart would go unnoticed. The heartbeats therefore
// carry each node's current values, and a promotion, before it starts the
// services, sets every counter to the peer's last value + RestartCounterStep
// (mod 256): well clear of the peer's value whatever the NFs add.
const (
	// RestartCounterDir is where the Open5GS NFs keep their counters.
	RestartCounterDir = "/var/lib/open5gs"
	// RestartCounterStep is how far a promotion moves a counter.
	RestartCounterStep = 32
)

// DefaultRestartCounterFiles are the counter files by NF, in
// RestartCounterDir.
func DefaultRestartCounterFiles() map[string]string {
	return map[string]string{
		"mme":  "mme-gtpc-restart-counter",
		"sgwc": "sgwc-gtpc-restart-counter",
		"smf":  "smf-gtpc-restart-counter",
	}
}

// nextRestartCounter is the value a promotion writes (plan 5.7, D18):
// max(own, the peer's last reported value, persisted across restarts) +
// step, modulo 256; ok=false (leave the file alone) when neither is known.
func nextRestartCounter(peer, own *uint8) (uint8, bool) {
	switch {
	case peer != nil && own != nil:
		return uint8((int(max(*peer, *own)) + RestartCounterStep) % 256), true
	case peer != nil:
		return uint8((int(*peer) + RestartCounterStep) % 256), true
	case own != nil:
		return uint8((int(*own) + RestartCounterStep) % 256), true
	}
	return 0, false
}

// restartCounterPath is the file of one NF.
func (c *Controller) restartCounterPath(nf string) string {
	f := c.cfg.RestartCounterFiles[nf]
	if filepath.IsAbs(f) {
		return f
	}
	return filepath.Join(c.cfg.RestartCounterDir, f)
}

func (c *Controller) restartCounterNFs() []string {
	nfs := make([]string, 0, len(c.cfg.RestartCounterFiles))
	for nf := range c.cfg.RestartCounterFiles {
		nfs = append(nfs, nf)
	}
	sort.Strings(nfs)
	return nfs
}

// readRestartCounter reads one counter file; a missing or unparsable file
// (or a value outside 0-255) is absent (nil), never 0.
func readRestartCounter(path string) *uint8 {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	n, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 8)
	if err != nil {
		return nil
	}
	v := uint8(n)
	return &v
}

// readRestartCounters reads every NF's counter; absent ones are left out.
func (c *Controller) readRestartCounters() map[string]uint8 {
	out := map[string]uint8{}
	for _, nf := range c.restartCounterNFs() {
		if v := readRestartCounter(c.restartCounterPath(nf)); v != nil {
			out[nf] = *v
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// bumpRestartCounters runs during a promotion, before the services start:
// each NF's counter is set from the peer's last reported value (or this
// node's own), so the peers of the new active see a restart. It returns a
// summary for the transition's reason ("" when nothing was written). A
// write failure is logged and reported, never a reason to stop promoting.
func (c *Controller) bumpRestartCounters(ctx context.Context) string {
	c.mu.Lock()
	peer := cloneCounters(c.st.PeerRestart)
	c.mu.Unlock()
	var done []string
	for _, nf := range c.restartCounterNFs() {
		path := c.restartCounterPath(nf)
		var pv *uint8
		if v, ok := peer[nf]; ok {
			pv = &v
		}
		own := readRestartCounter(path)
		v, ok := nextRestartCounter(pv, own)
		if !ok {
			continue
		}
		from := "own"
		if pv != nil {
			from = "peer"
		}
		if err := Permit(ctx); err != nil {
			return "GTP-C restart counters not set: " + err.Error()
		}
		if err := writeRestartCounter(path, v); err != nil {
			c.log.Error("setting the GTP-C restart counter", "nf", nf, "file", path, "err", err)
			done = append(done, fmt.Sprintf("%s failed (%v)", nf, err))
			continue
		}
		c.log.Info("GTP-C restart counter set for the promotion", "nf", nf, "value", v, "from", from, "file", path)
		done = append(done, fmt.Sprintf("%s=%d", nf, v))
	}
	if len(done) == 0 {
		return ""
	}
	return "GTP-C restart counters " + strings.Join(done, " ")
}

// writeRestartCounter replaces the file atomically (temporary file, fsync,
// rename, directory fsync), keeping the existing file's owner and mode;
// a new file is root's, 0644.
func writeRestartCounter(path string, v uint8) error {
	mode := os.FileMode(0o644)
	uid, gid := 0, 0
	if fi, err := os.Stat(path); err == nil {
		mode = fi.Mode().Perm()
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			uid, gid = int(st.Uid), int(st.Gid)
		}
	}
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	fail := func(err error) error {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if _, err := f.WriteString(strconv.Itoa(int(v)) + "\n"); err != nil {
		return fail(err)
	}
	if err := f.Chmod(mode); err != nil {
		return fail(err)
	}
	if os.Geteuid() == 0 {
		if err := f.Chown(uid, gid); err != nil {
			return fail(err)
		}
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
