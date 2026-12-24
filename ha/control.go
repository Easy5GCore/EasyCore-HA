package ha

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"slices"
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
//	POST /reseed       -> {"accepted": bool, "reason": string} (operator.go)
//	POST /promote      {"force": true, "override_routing": bool, "confirm": string} (root only)
//	POST /release      {"force": true} (root only)
//
// The forced commands are the CLI's (easyopen5gs-agent ha promote --force,
// ha release --force), never the API's: only root may send them, and each
// is recorded in the audit file.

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
	mux.HandleFunc("POST /reseed", func(w http.ResponseWriter, r *http.Request) {
		resp, err := c.request(r.Context(), request{kind: "reseed"})
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, SwitchoverResult{Reason: err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, SwitchoverResult{Accepted: resp.Accepted, Reason: resp.Reason})
	})
	mux.HandleFunc("POST /promote", func(w http.ResponseWriter, r *http.Request) {
		var body ForceRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil || !body.Force {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": `want {"force": true}`})
			return
		}
		c.forced(w, r, "promote", body)
	})
	mux.HandleFunc("POST /release", func(w http.ResponseWriter, r *http.Request) {
		var body ForceRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil || !body.Force {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": `want {"force": true}`})
			return
		}
		c.forced(w, r, "release", body)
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

// forced runs a forced command for root only.
func (c *Controller) forced(w http.ResponseWriter, r *http.Request, kind string, body ForceRequest) {
	uid, ok := r.Context().Value(peerCredKey{}).(uint32)
	if !ok || uid != 0 {
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "forced commands are root's (the CLI), not the API's"})
		return
	}
	resp, err := c.request(r.Context(), request{kind: kind, force: &forceRequest{ForceRequest: body, kind: kind, uid: uid}})
	if err != nil {
		writeJSON(w, http.StatusServiceUnavailable, SwitchoverResult{Reason: err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, SwitchoverResult{Accepted: resp.Accepted, Reason: resp.Reason})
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

// Switchover asks the decision loop for a planned switchover, as POST
// /switchover on the control socket does: only an active node whose peer can
// take over releases; the answer says why not otherwise.
func (c *Controller) Switchover(ctx context.Context) (SwitchoverResult, error) {
	resp, err := c.request(ctx, request{kind: "switchover"})
	if err != nil {
		return SwitchoverResult{}, err
	}
	return SwitchoverResult{Accepted: resp.Accepted, Reason: resp.Reason}, nil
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
