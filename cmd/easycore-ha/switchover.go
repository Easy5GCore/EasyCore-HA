package main

// The signed remote switchover: POST /ha/switchover on the public role port,
// for the packet core (EasyOpen5GS), which drives every pair of the EasyCore
// cluster from any product's HA page. GET /ha/role stays public and
// read-only; this one call needs a signature.
//
// The key is the switchover key: HMAC-SHA256(pair key, switchoverKeyContext).
// Both nodes derive the same one from the pair key they already share, so a
// pair needs nothing new on its side; the core is given the switchover key
// once (easycore-ha switchover-key prints it), never the pair key, which it
// cannot recover from it. The key opens this one call and nothing else: the
// heartbeat and the file sync use keys of their own.
//
// A request carries, besides its JSON body:
//
//	X-EasyCore-Time:      the sender's clock, Unix seconds
//	X-EasyCore-Nonce:     16 to 32 random bytes, hex
//	X-EasyCore-Signature: v1=<hex HMAC-SHA256(key, requestMAC)>
//
// requestMAC is "easycore-ha switchover request v1\n" + method + "\n" + path +
// "\n" + time + "\n" + nonce + "\n" + hex(SHA-256(body)). The node refuses a
// time more than switchoverWindow from its own and a nonce it has seen in the
// last 2 x switchoverWindow. Every answer is signed the same way (header
// X-EasyCore-Signature, over "easycore-ha switchover reply v1\n" + nonce +
// "\n" + status + "\n" + hex(SHA-256(body))), so the caller knows the answer
// is the pair's.
//
// The node to make active is named, never "the other one": the active node
// checks that it is its peer (the standby), heard, eligible and caught up,
// and otherwise refuses with the reason. A node that is not active answers
// 409 not_active, and the caller asks the other node.

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/ha"
	"github.com/Easy5GCore/EasyCore-HA/hanode"
	"github.com/Easy5GCore/EasyCore-HA/signedreq"
)

const (
	// switchoverPath is the call's path on the role port.
	switchoverPath = "/ha/switchover"
	// switchoverBodyMax bounds the request body.
	switchoverBodyMax = 4 << 10
)

// The signing itself (key, MACs, nonces, clock window) is package signedreq,
// shared with the callers of this call.

// switchoverRequest is the body of POST /ha/switchover.
type switchoverRequest struct {
	// Node is the node to make active: a or b.
	Node string `json:"node"`
	// User, Origin and Via are for the audit file: who asked, on which
	// product and host, and the path the request took.
	User   string `json:"user"`
	Origin string `json:"origin"`
	Via    string `json:"via"`
}

// switchoverReply is the answer.
type switchoverReply struct {
	Accepted bool   `json:"accepted"`
	Reason   string `json:"reason"`
	// Code: started, already_active, not_active (ask the other node),
	// refused, unauthorized, invalid or busy.
	Code string `json:"code"`
	// Node and Role are the answering node's.
	Node string `json:"node"`
	Role string `json:"role"`
}

// roleSwitchover is the role's switchover object: the call is served, and
// the key it takes.
type roleSwitchover struct {
	Signed int    `json:"signed"`
	KeyID  string `json:"key_id"`
}

// remoteSwitch serves the signed switchover.
type remoteSwitch struct {
	ver        *signedreq.Verifier
	keyID      string
	status     func() ha.Status
	node       hanode.Node
	switchover func(ctx context.Context) (ha.SwitchoverResult, error)
	audit      func(fields map[string]any)
	now        func() time.Time
	log        *slog.Logger
}

func newRemoteSwitch(pairKey []byte, node hanode.Node, status func() ha.Status, switchover func(ctx context.Context) (ha.SwitchoverResult, error),
	audit func(map[string]any), log *slog.Logger) *remoteSwitch {
	k := signedreq.DeriveKey(pairKey)
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	if audit == nil {
		audit = func(map[string]any) {}
	}
	rs := &remoteSwitch{ver: &signedreq.Verifier{Key: k}, keyID: signedreq.KeyID(k), status: status, node: node, switchover: switchover, audit: audit, now: time.Now, log: log}
	rs.ver.Now = func() time.Time { return rs.now() }
	return rs
}

// role is the role's switchover object.
func (r *remoteSwitch) role() *roleSwitchover {
	if r == nil {
		return nil
	}
	return &roleSwitchover{Signed: 1, KeyID: r.keyID}
}

// ServeHTTP answers POST /ha/switchover.
func (r *remoteSwitch) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	nonce := req.Header.Get(signedreq.HeaderNonce)
	reply := func(status int, rep switchoverReply) {
		st := r.status()
		rep.Node, rep.Role = string(r.node.ID), string(st.Role)
		b, _ := json.Marshal(rep)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set(signedreq.HeaderSignature, r.ver.Reply(nonce, status, b))
		w.WriteHeader(status)
		_, _ = w.Write(b)
	}
	remote, _, _ := net.SplitHostPort(req.RemoteAddr)
	if req.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		reply(http.StatusMethodNotAllowed, switchoverReply{Code: "invalid", Reason: "POST only"})
		return
	}
	body, err := io.ReadAll(io.LimitReader(req.Body, switchoverBodyMax+1))
	if err != nil || len(body) > switchoverBodyMax {
		reply(http.StatusBadRequest, switchoverReply{Code: "invalid", Reason: "the body is unreadable or too large"})
		return
	}
	// The signature first: nothing of an unsigned request is believed.
	if err := r.ver.Verify(req.Method, req.URL.Path, req.Header, body); err != nil {
		var ref *signedreq.Refusal
		why := err.Error()
		if errors.As(err, &ref) {
			why = ref.Reason
		}
		r.refuse(reply, remote, why)
		return
	}
	var in switchoverRequest
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil || (in.Node != "a" && in.Node != "b") {
		reply(http.StatusBadRequest, switchoverReply{Code: "invalid", Reason: `want {"node": "a"|"b", "user", "origin", "via"}`})
		return
	}
	status, rep := r.decide(req.Context(), in)
	r.audit(map[string]any{"command": "remote-switchover", "target": in.Node, "user": clip(in.User), "origin": clip(in.Origin), "via": clip(in.Via),
		"remote": remote, "accepted": rep.Accepted, "code": rep.Code, "detail": rep.Reason})
	r.log.Info("remote switchover", "target", in.Node, "user", clip(in.User), "origin", clip(in.Origin), "remote", remote, "code", rep.Code, "accepted", rep.Accepted, "reason", rep.Reason)
	reply(status, rep)
}

// refuse answers 401 to a request that is not authentic (logged, never
// audited: the audit file records only what the key holder asked).
func (r *remoteSwitch) refuse(reply func(int, switchoverReply), remote, why string) {
	r.log.Warn("remote switchover refused", "remote", remote, "why", why)
	reply(http.StatusUnauthorized, switchoverReply{Code: "unauthorized", Reason: why})
}

// decide checks the target and starts the switchover.
func (r *remoteSwitch) decide(ctx context.Context, in switchoverRequest) (int, switchoverReply) {
	st := r.status()
	self, peer := string(r.node.ID), string(r.node.Peer.ID)
	name := func(id string) string { return "Node " + strings.ToUpper(id) }
	if st.Role != ha.RoleActive {
		if in.Node == self && st.Role == ha.RolePromoting {
			return http.StatusOK, switchoverReply{Code: "already_active", Reason: name(self) + " is already becoming active"}
		}
		return http.StatusConflict, switchoverReply{Code: "not_active", Reason: "this node (" + name(self) + ") is " + string(st.Role) + ", not active: ask the other node"}
	}
	if in.Node == self {
		return http.StatusOK, switchoverReply{Code: "already_active", Reason: "already active"}
	}
	if in.Node != peer {
		return http.StatusBadRequest, switchoverReply{Code: "invalid", Reason: name(in.Node) + " is not in this pair"}
	}
	p := st.Peer
	switch {
	case st.Action != nil:
		return http.StatusConflict, switchoverReply{Code: "refused", Reason: "an action is in progress on " + name(self) + " (" + st.Action.Kind + "); try again"}
	case p.Lost:
		return http.StatusConflict, switchoverReply{Code: "refused", Reason: name(peer) + " is not heard: it cannot take over"}
	case p.Role != ha.RoleStandby:
		return http.StatusConflict, switchoverReply{Code: "refused", Reason: name(peer) + " is " + orWord(string(p.Role), "unknown") + ", not standby"}
	case !p.Eligible:
		return http.StatusConflict, switchoverReply{Code: "refused", Reason: name(peer) + " is not eligible to take over (health, routing or data)"}
	case !p.CaughtUp:
		return http.StatusConflict, switchoverReply{Code: "refused", Reason: name(peer) + " has not caught up with " + name(self) + "'s files"}
	}
	res, err := r.switchover(ctx)
	if err != nil {
		return http.StatusServiceUnavailable, switchoverReply{Code: "busy", Reason: err.Error()}
	}
	if !res.Accepted {
		return http.StatusConflict, switchoverReply{Code: "refused", Reason: res.Reason}
	}
	return http.StatusOK, switchoverReply{Accepted: true, Code: "started", Reason: res.Reason}
}

func orWord(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// clip bounds a caller's words in the audit file.
func clip(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	if len(s) > 128 {
		return s[:128]
	}
	return s
}

// cmdSwitchoverKey is `easycore-ha switchover-key`: it prints the switchover
// key derived from this node's pair key (root only: the pair key is 0600),
// for the packet core's ePDG (or EasyAGW) settings.
func cmdSwitchoverKey(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("switchover-key", stderr)
	keyPath := fs.String("key", ha.PairKeyFile, "pair key file")
	if err := parse(fs, args); err != nil {
		return err
	}
	pk, err := ha.LoadPairKey(*keyPath)
	if err != nil {
		return fmt.Errorf("pair key: %w", err)
	}
	k := signedreq.DeriveKey(pk)
	fmt.Fprintf(stdout, "Switchover Key: %s\nKey ID: %s\n\n", hex.EncodeToString(k), signedreq.KeyID(k))
	fmt.Fprintln(stdout, "Both nodes derive the same key from the pair key. Give it to the packet core once (EasyOpen5GS:")
	fmt.Fprintf(stdout, "PUT /api/v1/ha/cluster/%s/switchover-key); it opens the signed switchover on the public role\n", productName)
	fmt.Fprintln(stdout, "port and nothing else. A new pair key makes a new switchover key.")
	return nil
}
