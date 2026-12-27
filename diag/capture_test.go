package diag

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestCaptureArgvAndResult(t *testing.T) {
	f := newFake()
	dir := t.TempDir()
	f.out["tcpdump"] = "tcpdump: listening on eth0\n3 packets captured\n"
	f.onRun["tcpdump"] = func(argv []string) { writeSized(argv[len(argv)-2], 1000) }
	a := CaptureArgs{Iface: "eth0", Filter: "udp port 5060"}
	_ = a.Validate()
	res, err := (&Runner{Exec: f}).Capture(context.Background(), dir, "01J00000000000000000000001", a)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"tcpdump", "-n", "-p", "-Z", "root", "-U", "-s", "1600", "-c", "10000", "-i", "eth0", "-w", filepath.Join(dir, "01J00000000000000000000001.pcap"), "udp port 5060"}
	if got := f.last("tcpdump"); !reflect.DeepEqual(got, want) {
		t.Errorf("argv %q", got)
	}
	if res.Bytes != 1000 || res.StopWhy != "packets" || res.SHA256 == "" || res.File != "01J00000000000000000000001.pcap" {
		t.Errorf("%+v", res)
	}
}

func TestCaptureByteCapStops(t *testing.T) {
	f := newFake()
	dir := t.TempDir()
	f.out["tcpdump"] = ""
	f.block["tcpdump"] = make(chan struct{}) // runs until killed
	f.onRun["tcpdump"] = func(argv []string) { writeSized(argv[len(argv)-1], 3*MinCaptureBytes) }
	a := CaptureArgs{Iface: "any", MaxBytes: MinCaptureBytes, DurationSec: 30}
	_ = a.Validate()
	start := time.Now()
	res, err := (&Runner{Exec: f}).Capture(context.Background(), dir, "01J00000000000000000000001", a)
	if err != nil {
		t.Fatal(err)
	}
	if res.StopWhy != "bytes" || res.Bytes != MinCaptureBytes || time.Since(start) > 5*time.Second {
		t.Errorf("%+v after %s", res, time.Since(start))
	}
	if st, _ := os.Stat(filepath.Join(dir, res.File)); st.Size() != MinCaptureBytes {
		t.Errorf("file not cut to the cap: %d", st.Size())
	}
}

func TestCaptureTimeStops(t *testing.T) {
	f := newFake()
	f.out["tcpdump"] = ""
	f.block["tcpdump"] = make(chan struct{})
	f.onRun["tcpdump"] = func(argv []string) { writeSized(argv[len(argv)-1], 100) }
	a := CaptureArgs{Iface: "any", DurationSec: 1}
	_ = a.Validate()
	res, err := (&Runner{Exec: f}).Capture(context.Background(), t.TempDir(), "01J00000000000000000000001", a)
	if err != nil || res.StopWhy != "time" {
		t.Errorf("%+v %v", res, err)
	}
}

func TestCaptureFailureLeavesNothing(t *testing.T) {
	f := newFake()
	dir := t.TempDir()
	f.out["tcpdump"] = "tcpdump: eth9: No such device exists\n"
	f.exit["tcpdump -n -p -Z root -U -s 1600 -c 10000 -i eth9 -w "+filepath.Join(dir, "01J00000000000000000000001.pcap")] = 1
	a := CaptureArgs{Iface: "eth9"}
	_ = a.Validate()
	_, err := (&Runner{Exec: f}).Capture(context.Background(), dir, "01J00000000000000000000001", a)
	if err == nil || !strings.Contains(err.Error(), "No such device") {
		t.Errorf("%v", err)
	}
}

func TestCapturePrunesOld(t *testing.T) {
	f := newFake()
	dir := t.TempDir()
	f.out["tcpdump"] = ""
	f.onRun["tcpdump"] = func(argv []string) { writeSized(argv[len(argv)-1], 10) }
	a := CaptureArgs{Iface: "any"}
	_ = a.Validate()
	for i := 1; i <= KeepCaptures+3; i++ {
		if _, err := (&Runner{Exec: f}).Capture(context.Background(), dir, "01J0000000000000000000000"+itoa(i), a); err != nil {
			t.Fatal(err)
		}
	}
	if ents, _ := os.ReadDir(dir); len(ents) != KeepCaptures {
		t.Errorf("%d kept", len(ents))
	}
}
