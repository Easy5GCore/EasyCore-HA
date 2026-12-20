package ha

import (
	"bytes"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseChronyTracking(t *testing.T) {
	for _, tc := range []struct {
		out  string
		want bool
	}{
		{"C0000201,192.0.2.123,3,1766000000.123,0.000001,0.000002,0.000010,-1.2,0.01,0.05,0.010,0.002,64.0,Normal\n", true},
		{"00000000,,0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,Not synchronised\n", false},
		{"C0000201,192.0.2.123,3,1766000000.123,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,64.0,Not synchronised\n", false},
		{"7F7F0101,,16,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,Normal\n", false},
	} {
		got, err := parseChronyTracking(tc.out)
		if err != nil || got != tc.want {
			t.Errorf("%q: %t %v, want %t", tc.out, got, err, tc.want)
		}
	}
	if _, err := parseChronyTracking("506 Cannot talk to daemon"); err == nil {
		t.Error("garbage accepted")
	}
}

func TestPairKey(t *testing.T) {
	key := bytes.Repeat([]byte{0x5a}, KeySize)
	dir := t.TempDir()
	for name, content := range map[string][]byte{
		"hex": []byte(hex.EncodeToString(key) + "\n"),
		"raw": key,
	} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, content, 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := LoadPairKey(p)
		if err != nil || !bytes.Equal(got, key) {
			t.Errorf("%s: %x %v", name, got, err)
		}
	}
	short := filepath.Join(dir, "short")
	_ = os.WriteFile(short, []byte("abcd\n"), 0o600)
	if _, err := LoadPairKey(short); err == nil {
		t.Error("a short key was accepted")
	}
	open := filepath.Join(dir, "open")
	_ = os.WriteFile(open, []byte(hex.EncodeToString(key)), 0o640)
	if _, err := LoadPairKey(open); err == nil || !strings.Contains(err.Error(), "0600") {
		t.Errorf("a group-readable key was accepted: %v", err)
	}
	if _, err := LoadPairKey(filepath.Join(dir, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("missing key: %v", err)
	}
}

func TestBootIDAndSeq(t *testing.T) {
	if _, err := os.Stat("/proc/sys/kernel/random/boot_id"); err != nil {
		t.Skip("no /proc boot_id")
	}
	id, err := ReadBootID()
	if err != nil || len(id) < 16 {
		t.Fatalf("boot id %q %v", id, err)
	}
	a := BootTimeSeq()
	b := BootTimeSeq()
	if b <= a {
		t.Fatalf("sequence not increasing: %d then %d", a, b)
	}
}

func TestNewActions(t *testing.T) {
	n, d := newFakeNetwork("x", netip.Addr{}, newWorld(), nil, nil), newFakeData(nil)
	if _, err := NewActions(nil, d); err == nil {
		t.Error("no network accepted")
	}
	if _, err := NewActions(n, nil); err == nil {
		t.Error("no data accepted")
	}
	a, err := NewActions(n, d)
	if err != nil || a.Network == nil || a.Data == nil {
		t.Errorf("%+v %v", a, err)
	}
}

func TestNewRejectsBadConfig(t *testing.T) {
	a, _ := testNodes()
	n, d := newFakeNetwork("x", netip.Addr{}, newWorld(), nil, nil), newFakeData(nil)
	if _, err := New(Config{Node: a, Key: []byte("short"), Actions: Actions{Network: n, Data: d}, BootID: "x"}); err == nil {
		t.Error("a short key was accepted")
	}
	if _, err := New(Config{Node: a, Key: testKey, BootID: "x"}); err == nil {
		t.Error("no actions accepted")
	}
	bad := a
	bad.Peer.ID = a.ID
	if _, err := New(Config{Node: bad, Key: testKey, Actions: Actions{Network: n, Data: d}, BootID: "x"}); err == nil {
		t.Error("an invalid node identity was accepted")
	}
}
