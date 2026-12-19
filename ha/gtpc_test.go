package ha

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func u8(v uint8) *uint8 { return &v }

func TestNextRestartCounter(t *testing.T) {
	for _, tc := range []struct {
		name      string
		peer, own *uint8
		want      uint8
		ok        bool
	}{
		{"peer value", u8(10), u8(200), 42, true},
		{"wraps", u8(250), nil, 26, true},
		{"wraps at 224", u8(224), nil, 0, true},
		{"255", u8(255), nil, 31, true},
		{"no peer value: own", nil, u8(7), 39, true},
		{"no peer value: own wraps", nil, u8(240), 16, true},
		{"neither: leave alone", nil, nil, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := nextRestartCounter(tc.peer, tc.own)
			if got != tc.want || ok != tc.ok {
				t.Fatalf("got %d %t, want %d %t", got, ok, tc.want, tc.ok)
			}
		})
	}
}

func TestReadRestartCounter(t *testing.T) {
	dir := t.TempDir()
	write := func(name, s string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if v := readRestartCounter(write("ok", "17\n")); v == nil || *v != 17 {
		t.Fatalf("17: %v", v)
	}
	if v := readRestartCounter(write("zero", "0\n")); v == nil || *v != 0 {
		t.Fatalf("0: %v", v)
	}
	for _, bad := range []string{"", "x\n", "256\n", "-1\n"} {
		if v := readRestartCounter(write("bad", bad)); v != nil {
			t.Fatalf("%q read as %d, want absent", bad, *v)
		}
	}
	if v := readRestartCounter(filepath.Join(dir, "missing")); v != nil {
		t.Fatal("a missing file must be absent, not 0")
	}
}

// The promotion writes the counters (peer's value + 32, or own + 32, or
// nothing) before the network part starts the services.
func TestPromotionWritesRestartCountersFirst(t *testing.T) {
	r := newRig(t)
	dir := r.cfg.RestartCounterDir
	path := func(nf string) string { return filepath.Join(dir, nf+"-gtpc-restart-counter") }
	// Own files: mme 10 (mode 0640), sgwc 200, smf unparsable.
	if err := os.WriteFile(path("mme"), []byte("10\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path("mme"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path("sgwc"), []byte("200\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path("smf"), []byte("garbage\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// What the files hold when the network part starts the services.
	atStart := map[string]string{}
	r.net.onApply = func(role Role, _ int) {
		if role != RoleActive {
			return
		}
		for _, nf := range []string{"mme", "sgwc", "smf"} {
			b, _ := os.ReadFile(path(nf))
			atStart[nf] = strings.TrimSpace(string(b))
		}
	}
	// The heartbeat carries only the readable values.
	r.tick()
	if hb := r.c.heartbeat(); len(hb.GTPCRestart) != 2 || hb.GTPCRestart["mme"] != 10 || hb.GTPCRestart["sgwc"] != 200 {
		t.Fatalf("heartbeat counters %v: want mme 10, sgwc 200, smf absent", hb.GTPCRestart)
	}
	// The peer reported mme and smf, never sgwc; then it released.
	r.deliver(r.peerHB(func(h *Heartbeat) {
		h.Role, h.Term, h.GTPCRestart = RoleActive, 1, map[string]uint8{"mme": 250, "smf": 7}
	}), nil)
	r.deliver(r.peerHB(func(h *Heartbeat) { h.Term, h.Released, h.GTPCRestart = 1, true, nil }), nil)
	r.tick()
	r.wantRole(RoleActive)
	want := map[string]string{
		"mme":  "26",  // peer 250 + 32, wrapped
		"sgwc": "232", // never reported by the peer: own 200 + 32
		"smf":  "39",  // peer 7 + 32 (own unparsable)
	}
	for nf, v := range want {
		if atStart[nf] != v {
			t.Errorf("%s when the services started: %q, want %q", nf, atStart[nf], v)
		}
		b, _ := os.ReadFile(path(nf))
		if string(b) != v+"\n" {
			t.Errorf("%s file %q, want %q", nf, b, v+"\n")
		}
	}
	if fi, _ := os.Stat(path("mme")); fi.Mode().Perm() != 0o640 {
		t.Errorf("mme mode %v: the existing mode must be kept", fi.Mode().Perm())
	}
	if tr := r.c.Status().LastTransition; !strings.Contains(tr.Reason, "mme=26") || !strings.Contains(tr.Reason, "smf=39") {
		t.Errorf("transition reason %q: want the counters written", tr.Reason)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 3 {
		t.Errorf("directory has %d entries, want the 3 files (no temporary files left)", len(ents))
	}
}

// Neither the peer nor this node has a value: the file is left alone (not
// created).
func TestPromotionLeavesUnknownCountersAlone(t *testing.T) {
	r := newRig(t)
	r.deliver(r.peerHB(func(h *Heartbeat) { h.Term, h.Released, h.GTPCRestart = 1, true, map[string]uint8{"smf": 3} }), nil)
	r.tick()
	r.wantRole(RoleActive)
	for _, nf := range []string{"mme", "sgwc"} {
		if _, err := os.Stat(filepath.Join(r.cfg.RestartCounterDir, nf+"-gtpc-restart-counter")); !os.IsNotExist(err) {
			t.Errorf("%s: created without any known value (%v)", nf, err)
		}
	}
	b, err := os.ReadFile(filepath.Join(r.cfg.RestartCounterDir, "smf-gtpc-restart-counter"))
	if err != nil || string(b) != "35\n" {
		t.Fatalf("smf %q (%v), want a new file with 35", b, err)
	}
	if fi, _ := os.Stat(filepath.Join(r.cfg.RestartCounterDir, "smf-gtpc-restart-counter")); fi.Mode().Perm() != 0o644 {
		t.Fatalf("new file mode %v, want 0644", fi.Mode().Perm())
	}
}

// A counter file that cannot be written never stops the promotion.
func TestRestartCounterWriteFailureDoesNotBlock(t *testing.T) {
	r := newRig(t, func(_ *rig, c *Config) { c.RestartCounterFiles = map[string]string{"mme": "/nonexistent-dir/mme"} })
	r.deliver(r.peerHB(func(h *Heartbeat) { h.Term, h.Released, h.GTPCRestart = 1, true, map[string]uint8{"mme": 1} }), nil)
	r.tick()
	r.wantRole(RoleActive)
	if tr := r.c.Status().LastTransition; !strings.Contains(tr.Reason, "mme failed") {
		t.Fatalf("transition reason %q: want the failure reported", tr.Reason)
	}
}
