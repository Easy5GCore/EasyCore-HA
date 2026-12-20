package ha

import (
	"bytes"
	"errors"
	"testing"
)

func TestHeartbeatSealUnseal(t *testing.T) {
	hb := Heartbeat{Node: "b", Boot: "boot", Seq: 42, Role: RoleActive, Term: 7, Released: true,
		OSPF: OSPF{Full: true}, Health: Health{OK: true}, Chrony: true, Maint: true, MaintVer: 3,
		MACs: []string{"02:00:00:00:00:01"}, GTPCRestart: map[string]uint8{"mme": 250}}
	pkt, err := seal(testKey, hb)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(pkt, []byte("EO5H\x01")) || len(pkt) > 1200 {
		t.Fatalf("datagram %d bytes, header %q", len(pkt), pkt[:5])
	}
	got, err := unseal(testKey, pkt)
	if err != nil || got.Term != 7 || got.Seq != 42 || !got.Released || got.GTPCRestart["mme"] != 250 || got.MaintVer != 3 {
		t.Fatalf("%+v %v", got, err)
	}
	// Another key: bad MAC.
	if _, err := unseal(bytes.Repeat([]byte{1}, 32), pkt); !errors.Is(err, errBadMAC) {
		t.Fatalf("other key: %v", err)
	}
	// A flipped payload bit: bad MAC.
	bad := bytes.Clone(pkt)
	bad[len(bad)-2] ^= 1
	if _, err := unseal(testKey, bad); !errors.Is(err, errBadMAC) {
		t.Fatalf("tampered: %v", err)
	}
	// Not a heartbeat at all: malformed (ignored, not a bad MAC).
	for _, junk := range [][]byte{nil, []byte("hello"), append([]byte("EO5H\x02"), make([]byte, 40)...)} {
		if _, err := unseal(testKey, junk); !errors.Is(err, errMalformed) {
			t.Fatalf("%q: %v", junk, err)
		}
	}
	// A long health detail is cut to keep the datagram small.
	hb.Health.Detail = string(bytes.Repeat([]byte("x"), 5000))
	if pkt, err := seal(testKey, hb); err != nil || len(pkt) > 1400 {
		t.Fatalf("long detail: %d bytes %v", len(pkt), err)
	}
}

func TestReplayGuard(t *testing.T) {
	var g replayGuard
	if !g.accept("x", 5) || g.accept("x", 5) || g.accept("x", 4) || !g.accept("x", 6) {
		t.Fatal("sequence checks")
	}
	if !g.accept("y", 1) {
		t.Fatal("a new boot id starts its own sequence")
	}
	for i := range replayBoots + 2 {
		g.accept(string(rune('A'+i)), 1)
	}
	if len(g.last) > replayBoots {
		t.Fatalf("%d boot ids remembered", len(g.last))
	}
}
