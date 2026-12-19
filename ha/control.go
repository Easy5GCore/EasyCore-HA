package ha

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// The control socket (ControlSocket, HTTP over a Unix socket) is how
// easyopen5gs-api drives the controller:
//
//	GET  /status       -> Status
//	POST /switchover   -> {"accepted": bool, "reason": string} (active node only)
//	POST /maintenance  {"on": bool} -> Status
//	POST /fence-test   -> {"ok": bool, "detail": string}

// FenceChecker is a Fencer that can also read the peer VM's configuration,
// for the fencing test ("Test fencing" in the UI).
type FenceChecker interface {
	// PeerVMID is the hypervisor's id of the peer VM.
	PeerVMID() int
	// PeerMACs are the MAC addresses of the peer VM's NICs, from the
	// hypervisor's VM configuration (lower case).
	PeerMACs(ctx context.Context) ([]string, error)
}

// FenceTest is the result of POST /fence-test.
type FenceTest struct {
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
}

// SwitchoverResult is the result of POST /switchover.
type SwitchoverResult struct {
	Accepted bool   `json:"accepted"`
	Reason   string `json:"reason"`
}

func (c *Controller) listenControl() (net.Listener, error) {
	path := c.cfg.ControlSocket
	_ = os.Remove(path)
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o660); err != nil {
		l.Close()
		return nil, err
	}
	if c.cfg.SocketGID >= 0 {
		if err := os.Chown(path, 0, c.cfg.SocketGID); err != nil {
			l.Close()
			return nil, err
		}
	}
	return l, nil
}

type peerCredKey struct{}

func (c *Controller) serveControl(ctx context.Context, l net.Listener) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, c.Status())
	})
	mux.HandleFunc("POST /switchover", func(w http.ResponseWriter, r *http.Request) {
		resp, err := c.request(r.Context(), request{kind: "switchover"})
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, SwitchoverResult{Reason: err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, SwitchoverResult{Accepted: resp.Accepted, Reason: resp.Reason})
	})
	mux.HandleFunc("POST /maintenance", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			On *bool `json:"on"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil || body.On == nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": `want {"on": true|false}`})
			return
		}
		resp, err := c.request(r.Context(), request{kind: "maintenance", on: *body.On})
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, resp.status)
	})
	mux.HandleFunc("POST /fence-test", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		writeJSON(w, http.StatusOK, c.FenceTest(ctx))
	})
	srv := &http.Server{
		Handler:           c.authorize(mux),
		ReadHeaderTimeout: 10 * time.Second,
		ConnContext: func(ctx context.Context, conn net.Conn) context.Context {
			if uid, ok := peerUID(conn); ok {
				return context.WithValue(ctx, peerCredKey{}, uid)
			}
			return ctx
		},
	}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	if err := srv.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
		c.log.Error("control socket", "err", err)
	}
	_ = os.Remove(c.cfg.ControlSocket)
}

// authorize lets root and the configured users (the API's) in.
func (c *Controller) authorize(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uid, ok := r.Context().Value(peerCredKey{}).(uint32)
		if !ok || (uid != 0 && !slices.Contains(c.cfg.AllowedUIDs, uid)) {
			c.log.Warn("control socket: rejected peer", "uid", uid, "path", r.URL.Path)
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "forbidden"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func peerUID(conn net.Conn) (uint32, bool) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return 0, false
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, false
	}
	var cred *unix.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil || credErr != nil || cred == nil {
		return 0, false
	}
	return cred.Uid, true
}

// request hands a control request to the decision loop and waits for it.
func (c *Controller) request(ctx context.Context, r request) (response, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	r.reply = make(chan response, 1)
	select {
	case c.reqs <- r:
	case <-ctx.Done():
		return response{}, errors.New("the controller is busy (a role change in progress); try again")
	}
	select {
	case resp := <-r.reply:
		return resp, nil
	case <-ctx.Done():
		return response{}, errors.New("no answer from the controller")
	}
}

// FenceTest checks the fencing settings without fencing: the hypervisor
// answers for the peer's VM, that VM is not this node's own (none of this
// node's NIC MACs), and its NICs are the ones the peer reports in its
// heartbeats (the VMID is the peer's).
func (c *Controller) FenceTest(ctx context.Context) FenceTest {
	f := c.act.Fencer
	if f == nil {
		return FenceTest{Detail: "fencing is not configured (" + FenceFile + ")"}
	}
	state, lock, err := f.PeerState(ctx)
	c.setVMState(state, lock, err)
	if err != nil {
		return FenceTest{Detail: "the hypervisor does not answer for the peer's VM: " + err.Error()}
	}
	fc, ok := f.(FenceChecker)
	if !ok {
		return FenceTest{Detail: fmt.Sprintf("the peer's VM is %s; its NICs cannot be checked with this fencer", vmState(state, lock))}
	}
	vmMACs, err := fc.PeerMACs(ctx)
	if err != nil {
		return FenceTest{Detail: fmt.Sprintf("reading VM %d's configuration: %v", fc.PeerVMID(), err)}
	}
	own, err := c.cfg.LocalMACs()
	if err != nil {
		return FenceTest{Detail: "reading this node's NIC MACs: " + err.Error()}
	}
	if shared := intersect(vmMACs, own); len(shared) > 0 {
		return FenceTest{Detail: fmt.Sprintf("VM %d is this node's own VM (NIC %s): fencing would stop this node", fc.PeerVMID(), strings.Join(shared, ", "))}
	}
	c.mu.Lock()
	heard, reported := c.peer.heard, slices.Clone(c.peer.hb.MACs)
	c.mu.Unlock()
	if !heard || len(reported) == 0 {
		return FenceTest{Detail: fmt.Sprintf("VM %d is %s, but the peer has not reported its NIC MACs (no heartbeat yet): cannot confirm it is the peer", fc.PeerVMID(), vmState(state, lock))}
	}
	var missing []string
	for _, m := range reported {
		if !slices.Contains(vmMACs, strings.ToLower(m)) {
			missing = append(missing, m)
		}
	}
	if len(missing) > 0 {
		return FenceTest{Detail: fmt.Sprintf("VM %d does not have the peer's NIC %s: wrong VMID or PVE node?", fc.PeerVMID(), strings.Join(missing, ", "))}
	}
	return FenceTest{OK: true, Detail: fmt.Sprintf("VM %d is the peer (its NICs match the peer's heartbeats) and is %s", fc.PeerVMID(), vmState(state, lock))}
}

func intersect(a, b []string) []string {
	var out []string
	for _, x := range a {
		if slices.Contains(b, strings.ToLower(x)) {
			out = append(out, x)
		}
	}
	return out
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func marshalStatus(st Status) ([]byte, error) {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}
