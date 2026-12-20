package ha

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Easy5GCore/EasyOpen5GS/internal/hanode"
)

// Heartbeat wire format (UDP, port HeartbeatPort, one datagram per heartbeat):
//
//	"EO5H" | version (1 byte, 1) | HMAC-SHA256 (32 bytes) | payload (JSON)
//
// The MAC covers the magic, the version and the payload, keyed with the
// 32-byte pair key. The payload is a Heartbeat. A receiver accepts a
// datagram only from the peer's address of the path it arrived on, with a
// valid MAC, the peer's node id and a sequence number above the last one
// seen from the same boot id on that path (replay check per boot id).
const (
	wireMagic   = "EO5H"
	wireVersion = 1
	wireHeader  = len(wireMagic) + 1 + sha256.Size
	maxDatagram = 8192
)

// Heartbeat is what a node tells its peer, every Timers.Heartbeat on both
// paths.
type Heartbeat struct {
	Node hanode.ID `json:"node"`
	// Boot is the sender's boot id; Seq grows within a boot.
	Boot string `json:"boot"`
	Seq  uint64 `json:"seq"`

	Role Role   `json:"role"`
	Term uint64 `json:"term"`
	// LastActive: this node was the active one most recently (liveness
	// tie-break after the term).
	LastActive bool     `json:"last_active"`
	OSPF       OSPF     `json:"ospf"`
	Health     Health   `json:"health"`
	Position   Position `json:"position"`
	Chrony     bool     `json:"chrony"` // the clock is synchronised
	// Released: this node demoted cleanly and holds nothing (addresses,
	// services, a writable database); the peer may promote.
	Released bool `json:"released"`
	// Unclean: a demotion failed, so this node may still hold the service.
	// The peer treats it as lost: fence, then promote.
	Unclean bool `json:"unclean,omitempty"`
	// NeedReseed: this node was primary (at that term) and, as a standby,
	// needs its databases rebuilt by the active; Reseeded: the peer's
	// NeedReseed this node (as the active) last re-seeded.
	NeedReseed uint64 `json:"need_reseed,omitempty"`
	Reseeded   uint64 `json:"reseeded,omitempty"`
	// Unseeded: this node joined the pair and the active node has not
	// seeded its databases yet (it asks with NeedReseed); it never
	// promotes.
	Unseeded bool `json:"unseeded,omitempty"`
	// Maint is the pair's maintenance mode with its version: a change on
	// either node bumps the version, the higher version wins on both.
	Maint    bool   `json:"maint"`
	MaintVer uint64 `json:"maint_ver"`
	// MACs are the sender's NIC MAC addresses, for the fencing test.
	MACs []string `json:"macs,omitempty"`
	// GTPCRestart are the sender's current GTP-C restart counters by NF
	// (mme, sgwc, smf); an NF whose file is missing or unreadable is left
	// out. A promotion moves its own counters away from these.
	GTPCRestart map[string]uint8 `json:"gtpc_restart,omitempty"`
}

var (
	errBadMAC    = errors.New("heartbeat: bad MAC")
	errMalformed = errors.New("heartbeat: malformed")
)

// seal encodes and authenticates a heartbeat.
func seal(key []byte, hb Heartbeat) ([]byte, error) {
	// Keep the datagram small: a long health detail is cut.
	if len(hb.Health.Detail) > 200 {
		hb.Health.Detail = hb.Health.Detail[:200]
	}
	if len(hb.Health.Failing) > 16 {
		hb.Health.Failing = hb.Health.Failing[:16]
	}
	payload, err := json.Marshal(hb)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, wireHeader+len(payload))
	out = append(out, wireMagic...)
	out = append(out, wireVersion)
	out = append(out, wireMAC(key, payload)...)
	out = append(out, payload...)
	if len(out) > maxDatagram {
		return nil, fmt.Errorf("heartbeat: %d bytes, over %d", len(out), maxDatagram)
	}
	return out, nil
}

// unseal checks and decodes a datagram. errMalformed: not a heartbeat of
// this format (ignored); errBadMAC: a heartbeat that fails authentication
// (a peer with another key).
func unseal(key, pkt []byte) (Heartbeat, error) {
	if len(pkt) < wireHeader || string(pkt[:len(wireMagic)]) != wireMagic || pkt[len(wireMagic)] != wireVersion {
		return Heartbeat{}, errMalformed
	}
	sum := pkt[len(wireMagic)+1 : wireHeader]
	payload := pkt[wireHeader:]
	if !hmac.Equal(sum, wireMAC(key, payload)) {
		return Heartbeat{}, errBadMAC
	}
	var hb Heartbeat
	if err := json.Unmarshal(payload, &hb); err != nil {
		return Heartbeat{}, fmt.Errorf("%w: %v", errMalformed, err)
	}
	if hb.Boot == "" {
		return Heartbeat{}, fmt.Errorf("%w: no boot id", errMalformed)
	}
	return hb, nil
}

func wireMAC(key, payload []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(wireMagic))
	m.Write([]byte{wireVersion})
	m.Write(payload)
	return m.Sum(nil)
}

// replayGuard remembers, per boot id, the highest sequence accepted on one
// path. A datagram at or below it is a replay (or a late duplicate).
type replayGuard struct {
	last  map[string]uint64
	order []string // boot ids, oldest first
}

const replayBoots = 16

func (g *replayGuard) accept(boot string, seq uint64) bool {
	if g.last == nil {
		g.last = map[string]uint64{}
	}
	if last, ok := g.last[boot]; ok {
		if seq <= last {
			return false
		}
		g.last[boot] = seq
		return true
	}
	g.last[boot] = seq
	g.order = append(g.order, boot)
	if len(g.order) > replayBoots {
		delete(g.last, g.order[0])
		g.order = g.order[1:]
	}
	return true
}
