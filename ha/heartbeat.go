package ha

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"

	"github.com/Easy5GCore/EasyCore-HA/hanode"
)

// Heartbeat wire format (UDP, port HeartbeatPort, one datagram per heartbeat):
//
//	"EO5H" | version (1 byte, 2) | HMAC-SHA256 (32 bytes) | payload (JSON)
//
// The MAC covers the magic, the version and the payload, keyed with the
// 32-byte pair key. A receiver accepts a datagram only from the peer's
// address of the path it arrived on, with a valid MAC, the peer's node id
// and a sequence number above the last one seen from the same boot id on
// that path. An authenticated datagram of another version is a peer that
// runs another protocol: alive, but not one to agree with (alerted). A
// heartbeat stays below maxHeartbeat bytes: the management path is a
// 1500-byte path.
const (
	wireMagic    = "EO5H"
	wireVersion  = 2
	wireHeader   = len(wireMagic) + 1 + sha256.Size
	maxDatagram  = 8192
	maxHeartbeat = 1200
)

// Heartbeat is what a node tells its peer, every Timers.Heartbeat on both
// paths.
type Heartbeat struct {
	Node hanode.ID `json:"node"`
	// Boot is the sender's boot id; Seq grows within a boot.
	Boot string `json:"boot"`
	Seq  uint64 `json:"seq"`

	Role       Role   `json:"role"`
	Term       uint64 `json:"term"`
	DataTerm   uint64 `json:"data_term"`
	ServedTerm uint64 `json:"served_term"`
	// Attached: the sender's walk reaches the upstream router (false
	// also when its reading is unknown).
	Attached bool `json:"attached"`
	// Eligible: E holds on the sender (a node that is not active).
	Eligible bool `json:"eligible"`
	// CaughtUp: the sender (a standby) has applied everything up to the
	// active peer's last reported position.
	CaughtUp bool     `json:"caught_up"`
	Health   Health   `json:"health"`
	Position Position `json:"position"`
	// Released: this node gave the service up and holds nothing
	// (addresses, services, a writable database); the peer may promote.
	Released bool `json:"released"`
	// LostHold: this node held the service last and lost it without a
	// release (a reboot or a kill); it holds nothing now. The peer takes
	// over on Gone, and this node ranks second on Idle.
	LostHold bool `json:"lost_hold,omitempty"`
	// HealthDemoted: this node demoted itself for health within FlapHold.
	HealthDemoted bool `json:"health_demoted,omitempty"`
	// Identity is the sender's identity hash (identity.go).
	Identity string `json:"identity"`
	// Mode is the sender's pair mode (Config.Mode): absent for the
	// classic active/standby, so such a heartbeat is byte for byte an
	// older version's.
	Mode string `json:"mode,omitempty"`
	// NeedReseed: an open re-seed request; Reseeded: the peer's request
	// this node (as the active) last fulfilled.
	NeedReseed uint64 `json:"need_reseed,omitempty"`
	Reseeded   uint64 `json:"reseeded,omitempty"`
	Unseeded   bool   `json:"unseeded,omitempty"`
	// AskReseed (active): the operator asked for a re-seed of the peer
	// (operator.go).
	AskReseed uint64 `json:"ask_reseed,omitempty"`
	// Upstream and TransitBFD are the sender's node.yaml settings, shown
	// on the other node's page (both must carry the same upstream router).
	Upstream   string `json:"upstream,omitempty"`
	TransitBFD bool   `json:"transit_bfd,omitempty"`
	// Maint is the pair's maintenance mode with its version: the higher
	// version wins on both nodes.
	Maint    bool   `json:"maint"`
	MaintVer uint64 `json:"maint_ver"`
	// GTPCRestart are the sender's current GTP-C restart counters by NF.
	GTPCRestart map[string]uint8 `json:"gtpc_restart,omitempty"`
	// Watchdog, Stall and Doing are only shown on the other node's page
	// (its Nodes card); no decision reads them. A peer that sends no
	// Watchdog is older and reports none of the three.
	Watchdog *WatchdogStatus `json:"wd,omitempty"`
	Stall    float64         `json:"stall,omitempty"` // MaxStall, in seconds
	Doing    string          `json:"doing,omitempty"` // the action in progress, or the controller's detail
}

var (
	errBadMAC    = errors.New("heartbeat: bad MAC")
	errMalformed = errors.New("heartbeat: malformed")
	errVersion   = errors.New("heartbeat: another protocol version")
)

// seal encodes and authenticates a heartbeat.
func seal(key []byte, hb Heartbeat) ([]byte, error) {
	// Keep the datagram small: long health texts are cut.
	hb.Health.Detail = cut(hb.Health.Detail, 80)
	hb.Health.Failing = cutList(hb.Health.Failing, 4, 32)
	hb.Health.Invariants = cutList(hb.Health.Invariants, 2, 48)
	hb.Health.MissingImages = cutList(hb.Health.MissingImages, 2, 64)
	if hb.Watchdog != nil {
		w := *hb.Watchdog
		w.Starved, w.Softdog = cut(w.Starved, 48), cut(w.Softdog, 16)
		hb.Watchdog = &w
	}
	hb.Stall = math.Round(hb.Stall*100) / 100
	hb.Doing = cut(hb.Doing, 72)
	payload, err := json.Marshal(hb)
	if err != nil {
		return nil, err
	}
	// The display-only fields give way first when the datagram is too big
	// (long health texts): the doing text, then the watchdog and stall.
	for _, drop := range []func(){func() { hb.Doing = "" }, func() { hb.Watchdog, hb.Stall = nil, 0 }} {
		if wireHeader+len(payload) <= maxHeartbeat {
			break
		}
		drop()
		if payload, err = json.Marshal(hb); err != nil {
			return nil, err
		}
	}
	out := make([]byte, 0, wireHeader+len(payload))
	out = append(out, wireMagic...)
	out = append(out, wireVersion)
	out = append(out, wireMAC(key, payload)...)
	out = append(out, payload...)
	if len(out) > maxHeartbeat {
		return nil, fmt.Errorf("heartbeat: %d bytes, over %d", len(out), maxHeartbeat)
	}
	return out, nil
}

func cut(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func cutList(l []string, n, each int) []string {
	if len(l) > n {
		l = l[:n]
	}
	out := make([]string, len(l))
	for i, s := range l {
		out[i] = cut(s, each)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// unseal checks and decodes a datagram. errMalformed: not a heartbeat
// (ignored); errBadMAC: a heartbeat that fails authentication (a peer with
// another key); errVersion: an authenticated heartbeat of another protocol
// version.
func unseal(key, pkt []byte) (Heartbeat, error) {
	if len(pkt) < wireHeader || string(pkt[:len(wireMagic)]) != wireMagic {
		return Heartbeat{}, errMalformed
	}
	ver := pkt[len(wireMagic)]
	sum := pkt[len(wireMagic)+1 : wireHeader]
	payload := pkt[wireHeader:]
	if !hmac.Equal(sum, wireMACv(key, ver, payload)) {
		return Heartbeat{}, errBadMAC
	}
	if ver != wireVersion {
		return Heartbeat{}, fmt.Errorf("%w: %d, this node speaks %d", errVersion, ver, wireVersion)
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

func wireMAC(key, payload []byte) []byte { return wireMACv(key, wireVersion, payload) }

func wireMACv(key []byte, ver byte, payload []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(wireMagic))
	m.Write([]byte{ver})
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
