package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/epdg"
	"github.com/Easy5GCore/EasyCore-HA/ha"
	"github.com/Easy5GCore/EasyCore-HA/hanode"
)

// rolePort is the default TCP port of the public read-only role
// (heartbeats use UDP 7843, the file sync TCP 7844/7845).
const rolePort = 7846

// roleNode is one node of the pair as the role reports it.
type roleNode struct {
	Node       string `json:"node"`
	Hostname   string `json:"hostname"`
	Role       string `json:"role"`
	Management string `json:"management"`
	Transit    string `json:"transit"`
	Loopback   string `json:"loopback"`
	Link       string `json:"link"`
}

// rolePeer is the peer as this node sees it.
type rolePeer struct {
	roleNode
	Lost          bool    `json:"lost"`
	SilentSeconds float64 `json:"silent_seconds"`
}

// roleHealth is the pair's own links as this node hears its peer: each
// heartbeat path up when a valid heartbeat arrived on it within roleHeard
// (the controller declares the peer lost after 3 s on both paths).
type roleHealth struct {
	LinkUp      bool       `json:"link_up"`      // the pair link (WireGuard ha0) carries heartbeats
	HeartbeatUp bool       `json:"heartbeat_up"` // the peer is heard on either path
	LastPulse   *time.Time `json:"last_pulse,omitempty"`
}

// roleHeard is how recent a heartbeat must be for its path to count as up.
const roleHeard = 5 * time.Second

// roleInfo is GET /ha/role: who this node is, its role and the pair's
// floating set, for the cluster view of the other appliances. It carries
// nothing secret (no keys, no MACs) and changes nothing. Switchover, when
// set, says the node serves the signed POST /ha/switchover (switchover.go)
// and names the key it takes (its key ID, never the key).
type roleInfo struct {
	Product     string `json:"product"`
	Version     string `json:"version"`
	Paired      bool   `json:"paired"`
	Term        uint64 `json:"term"`
	Maintenance bool   `json:"maintenance"`
	Healthy     bool   `json:"healthy"`
	Detail      string `json:"detail,omitempty"`
	// Eligible and NotEligible: a node that is not active can take the
	// service over, and if not, why ("Image Missing: <image>", ...).
	Eligible    bool      `json:"eligible"`
	NotEligible string    `json:"not_eligible,omitempty"`
	Alerts      int       `json:"alerts"`
	Floating    []string  `json:"floating"`
	Updated     time.Time `json:"updated"`
	roleNode
	Peer       rolePeer        `json:"peer"`
	Health     roleHealth      `json:"health"`
	Switchover *roleSwitchover `json:"switchover,omitempty"`
	// Mode is active-standby or dual-active; Buckets, in dual-active, who
	// holds each bucket and who prefers it (no counts, no IMSIs).
	Mode    string            `json:"mode"`
	Buckets []epdg.RoleBucket `json:"buckets,omitempty"`
}

// roleBuckets is what the role adds in dual-active (nil: active-standby).
type roleBuckets func() []epdg.RoleBucket

func addr(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return a.String()
}

// roleOf builds the answer from the controller's status.
func roleOf(st ha.Status, node hanode.Node, floating []string, now time.Time) roleInfo {
	silent := 0.0
	heard := func(t time.Time) bool { return !t.IsZero() && now.Sub(t) < roleHeard }
	health := roleHealth{LinkUp: heard(st.Peer.SeenLink), HeartbeatUp: !st.Peer.Lost && heard(latest(st.Peer.SeenLink, st.Peer.SeenMgmt))}
	if seen := latest(st.Peer.SeenLink, st.Peer.SeenMgmt); !seen.IsZero() {
		silent = now.Sub(seen).Round(100 * time.Millisecond).Seconds()
		at := seen.UTC()
		health.LastPulse = &at
	}
	if floating == nil {
		floating = []string{}
	}
	return roleInfo{
		Product: productName, Version: version, Paired: true, Term: st.Term, Maintenance: st.Maintenance,
		Healthy: st.Health.OK, Detail: st.Health.Detail, Eligible: st.Eligible, NotEligible: st.NotEligible, Alerts: len(st.Alerts), Floating: floating, Updated: st.Updated,
		roleNode: roleNode{Node: string(node.ID), Hostname: node.Hostname, Role: string(st.Role),
			Management: addr(node.Management), Transit: addr(node.Transit), Loopback: addr(node.Loopback), Link: addr(node.Link)},
		Peer: rolePeer{roleNode: roleNode{Node: string(node.Peer.ID), Hostname: node.Peer.Hostname, Role: string(st.Peer.Role),
			Management: addr(node.Peer.Management), Transit: addr(node.Peer.Transit), Loopback: addr(node.Peer.Loopback), Link: addr(node.Peer.Link)},
			Lost: st.Peer.Lost, SilentSeconds: silent},
		Health: health,
	}
}

func latest(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// roleHandler answers GET /ha/role (and HEAD) and, when sw is set, the
// signed POST /ha/switchover; anything else is 404/405.
func roleHandler(status func() ha.Status, node hanode.Node, floating []string, sw *remoteSwitch, buckets roleBuckets) http.Handler {
	mux := http.NewServeMux()
	if sw != nil {
		mux.Handle(switchoverPath, sw)
	}
	mux.HandleFunc("/ha/role", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		ri := roleOf(status(), node, floating, time.Now())
		ri.Switchover = sw.role()
		ri.Mode = epdg.ModeActiveStandby
		if buckets != nil {
			ri.Mode, ri.Buckets = epdg.ModeDualActive, buckets()
		}
		_ = json.NewEncoder(w).Encode(ri)
	})
	return mux
}

// roleListen is where the role answers: the configured address, or the
// node's management address on rolePort; "" when turned off.
func roleListen(cfg *epdg.Config, node hanode.Node) string {
	return roleListenAt(cfg.RoleListen, node)
}

// roleListenAt is roleListen for a configured value (both products).
func roleListenAt(configured string, node hanode.Node) string {
	switch configured {
	case "off":
		return ""
	case "":
		if !node.Management.IsValid() {
			return ""
		}
		return net.JoinHostPort(node.Management.String(), strconv.Itoa(rolePort))
	}
	return configured
}

// serveRole runs the role server until ctx ends. A failure to listen is
// logged, never fatal: the pair works without it.
func serveRole(ctx context.Context, listen string, h http.Handler, log *slog.Logger) {
	if listen == "" {
		return
	}
	srv := &http.Server{Addr: listen, Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	log.Info("serving the public role", "listen", listen, "path", "/ha/role", "signed", switchoverPath)
	for ctx.Err() == nil {
		err := srv.ListenAndServe()
		if errors.Is(err, http.ErrServerClosed) || ctx.Err() != nil {
			return
		}
		// The management address may not be up yet at boot: retry.
		log.Warn("the public role cannot listen; retrying", "listen", listen, "err", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(10 * time.Second):
		}
	}
}
