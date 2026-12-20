package ha

import (
	"bytes"
	"errors"
	"testing"
)

func TestHeartbeatSealUnseal(t *testing.T) {
	hb := Heartbeat{Node: "b", Boot: "boot", Seq: 42, Role: RoleActive, Term: 7, DataTerm: 7, ServedTerm: 7, Released: true,
		Attached: true, Health: Health{OK: true}, Maint: true, MaintVer: 3, GTPCRestart: map[string]uint8{"mme": 250}}
	pkt, err := seal(testKey, hb)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(pkt, []byte("EO5H\x02")) || len(pkt) > maxHeartbeat {
		t.Fatalf("datagram %d bytes, header %q", len(pkt), pkt[:5])
	}
	got, err := unseal(testKey, pkt)
	if err != nil || got.Term != 7 || got.Seq != 42 || !got.Released || got.GTPCRestart["mme"] != 250 || got.MaintVer != 3 || !got.Attached {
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
	for _, junk := range [][]byte{nil, []byte("hello")} {
		if _, err := unseal(testKey, junk); !errors.Is(err, errMalformed) {
			t.Fatalf("%q: %v", junk, err)
		}
	}
	// An authenticated heartbeat of protocol version 1: another version.
	payload := []byte(`{"node":"b","boot":"x","seq":1}`)
	v1 := append(append([]byte("EO5H\x01"), wireMACv(testKey, 1, payload)...), payload...)
	if _, err := unseal(testKey, v1); !errors.Is(err, errVersion) {
		t.Fatalf("version 1: %v", err)
	}
}

// TestHeartbeatSize: the largest heartbeat fits the management path.
func TestHeartbeatSize(t *testing.T) {
	long := string(bytes.Repeat([]byte("x"), 5000))
	many := make([]string, 40)
	for i := range many {
		many[i] = long
	}
	hb := Heartbeat{Node: "b", Boot: "0123456789abcdef0123456789abcdef0123", Seq: ^uint64(0), Role: RoleDemoting,
		Term: ^uint64(0), DataTerm: ^uint64(0), ServedTerm: ^uint64(0), Attached: true, Eligible: true, CaughtUp: true,
		Health:   Health{Detail: long, Failing: many, Invariants: many, Guard: "unknown"},
		Position: Position{MariaDB: "0-4294967295-18446744073709551615,1-4294967295-18446744073709551615", MongoInc: ^uint32(0), MongoTerm: 1 << 62},
		Released: true, HealthDemoted: true, Identity: string(bytes.Repeat([]byte("f"), 32)),
		NeedReseed: ^uint64(0), Reseeded: ^uint64(0), Unseeded: true, Maint: true, MaintVer: ^uint64(0),
		GTPCRestart: map[string]uint8{"mme": 255, "sgwc": 255, "smf": 255}}
	pkt, err := seal(testKey, hb)
	if err != nil || len(pkt) > maxHeartbeat {
		t.Fatalf("worst-case heartbeat: %d bytes %v", len(pkt), err)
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
