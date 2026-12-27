package diag

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// Capture limits.
const (
	MaxCaptureSeconds = 120
	MaxCapturePackets = 200000
	MaxCaptureBytes   = 64 << 20
	MinCaptureBytes   = 64 << 10
	// KeepCaptures and KeepCaptureBytes bound what stays on the node: older captures go first.
	KeepCaptures     = 5
	KeepCaptureBytes = 256 << 20
)

// CaptureArgs are the arguments of diag.capture.
type CaptureArgs struct {
	// Iface is an interface name or "any".
	Iface string `json:"iface"`
	// Filter is a capture (BPF) filter expression, for example "udp port 5060 or sctp".
	Filter      string `json:"filter,omitempty"`
	DurationSec int    `json:"duration_sec,omitempty"` // 1 to 120, default 30
	MaxPackets  int    `json:"max_packets,omitempty"`  // 1 to 200000, default 10000
	MaxBytes    int    `json:"max_bytes,omitempty"`    // 64 KiB to 64 MiB, default 16 MiB
	SnapLen     int    `json:"snap_len,omitempty"`     // bytes kept of each packet, 64 to 65535, default 1600
	Note        string `json:"note,omitempty"`
}

func (a *CaptureArgs) Validate() error {
	if a.Iface != "any" {
		if err := ValidIface(a.Iface); err != nil {
			return err
		}
	}
	if err := ValidFilter(a.Filter); err != nil {
		return err
	}
	if a.DurationSec == 0 {
		a.DurationSec = 30
	}
	if a.MaxPackets == 0 {
		a.MaxPackets = 10000
	}
	if a.MaxBytes == 0 {
		a.MaxBytes = 16 << 20
	}
	if a.SnapLen == 0 {
		a.SnapLen = 1600
	}
	if err := inRange("duration_sec", a.DurationSec, 1, MaxCaptureSeconds); err != nil {
		return err
	}
	if err := inRange("max_packets", a.MaxPackets, 1, MaxCapturePackets); err != nil {
		return err
	}
	if err := inRange("max_bytes", a.MaxBytes, MinCaptureBytes, MaxCaptureBytes); err != nil {
		return err
	}
	if err := inRange("snap_len", a.SnapLen, 64, 65535); err != nil {
		return err
	}
	if !okNote(a.Note) {
		return errors.New("the note is at most 200 printable characters")
	}
	return nil
}

func okNote(s string) bool {
	if len(s) > 200 {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// CaptureResult is the job result of a capture. The file itself is read through the Manager.
type CaptureResult struct {
	File     string `json:"file"`
	Bytes    int64  `json:"bytes"`
	SHA256   string `json:"sha256"`
	Iface    string `json:"iface"`
	Filter   string `json:"filter,omitempty"`
	StopWhy  string `json:"stopped_by"` // packets, bytes, time or the program ended
	Seconds  int    `json:"seconds"`
	Note     string `json:"note,omitempty"`
	Output   string `json:"tcpdump,omitempty"`
	Packets  int    `json:"packets,omitempty"`
	Started  string `json:"started"`
	Truncate bool   `json:"truncated,omitempty"`
}

// Capture runs tcpdump into dir/<id>.pcap. It stops at the first of the packet count, the byte cap
// (watched while the file grows, so a busy link cannot fill the disk) and the duration.
func (r *Runner) Capture(ctx context.Context, dir, id string, a CaptureArgs) (*CaptureResult, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	pruneFiles(dir, ".pcap", KeepCaptures-1, KeepCaptureBytes-int64(a.MaxBytes))
	file := filepath.Join(dir, id+".pcap")
	argv := []string{"tcpdump", "-n", "-p", "-Z", "root", "-U", "-s", strconv.Itoa(a.SnapLen), "-c", strconv.Itoa(a.MaxPackets),
		"-i", a.Iface, "-w", file}
	if a.Filter != "" {
		argv = append(argv, a.Filter)
	}
	cctx, cancel := context.WithTimeout(ctx, time.Duration(a.DurationSec)*time.Second)
	defer cancel()
	why := "program"
	stopBytes := make(chan struct{})
	done := make(chan struct{})
	go func() { // the size watch
		defer close(stopBytes)
		t := time.NewTicker(150 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-cctx.Done():
				return
			case <-t.C:
				if st, err := os.Stat(file); err == nil && st.Size() >= int64(a.MaxBytes) {
					why = "bytes"
					cancel()
					return
				}
			}
		}
	}()
	started := time.Now()
	res := r.exec().Run(cctx, argv, ExecOpts{MaxOut: 8 << 10})
	close(done)
	<-stopBytes
	if why == "program" && errors.Is(cctx.Err(), context.DeadlineExceeded) {
		why = "time"
	}
	if ctx.Err() != nil {
		_ = os.Remove(file)
		return nil, ctx.Err()
	}
	st, err := os.Stat(file)
	if err != nil {
		msg := string(res.Out)
		if res.Err != nil {
			msg = res.Err.Error() + " " + msg
		}
		return nil, fmt.Errorf("the capture produced no file: %s", trim(msg, 400))
	}
	if why == "program" && res.ExitCode == 0 {
		why = "packets"
	}
	if why == "program" && res.ExitCode != 0 && st.Size() <= 24 {
		_ = os.Remove(file)
		return nil, fmt.Errorf("tcpdump failed: %s", trim(string(res.Out), 400))
	}
	// A kill can cut the last packet; the size cap is on the file, so cut it back to the cap.
	if st.Size() > int64(a.MaxBytes) {
		_ = os.Truncate(file, int64(a.MaxBytes))
		st, _ = os.Stat(file)
	}
	_ = os.Chmod(file, 0o640)
	sum, err := fileSum(file)
	if err != nil {
		return nil, err
	}
	return &CaptureResult{File: filepath.Base(file), Bytes: st.Size(), SHA256: sum, Iface: a.Iface, Filter: a.Filter, StopWhy: why,
		Seconds: int(time.Since(started).Seconds()), Note: a.Note, Output: trim(string(res.Out), 1500), Started: started.UTC().Format(time.RFC3339)}, nil
}

func trim(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

func fileSum(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// pruneFiles removes the oldest files with the suffix until at most keep remain and their total is
// at most maxBytes. A file's name starts with its job id (a ULID), so name order is time order.
func pruneFiles(dir, suffix string, keep int, maxBytes int64) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	type f struct {
		name string
		size int64
	}
	var fs []f
	var total int64
	for _, e := range ents {
		if e.Type().IsRegular() && filepath.Ext(e.Name()) == suffix {
			if st, err := e.Info(); err == nil {
				fs = append(fs, f{e.Name(), st.Size()})
				total += st.Size()
			}
		}
	}
	if keep < 0 {
		keep = 0
	}
	for len(fs) > 0 && (len(fs) > keep || total > maxBytes) {
		_ = os.Remove(filepath.Join(dir, fs[0].name))
		total -= fs[0].size
		fs = fs[1:]
	}
}
