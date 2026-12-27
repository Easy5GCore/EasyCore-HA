// Package imagesync keeps the standby able to start what the active node
// runs: it lists the container images the managed compose services need,
// reports the ones missing on this node, and copies a missing one from the
// active node over the pair link (docker save on the active, docker load on
// the standby). It never pulls from a registry.
//
// The stream is authenticated with a token derived from the pair key (a
// domain of its own, so it opens this endpoint only), served only while the
// node is active, limited to the images the compose files name, and bounded
// in size and time.
package imagesync

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// DefaultEnvFile is the file the compose services read (EPDG_PROJECT,
// EPDG_COMPOSE, EPDG_COMPOSE_HA).
const DefaultEnvFile = "/etc/default/easycore-epdg"

// DefaultPort is the TCP port of the image endpoint on the pair link.
const DefaultPort = 7847

// DefaultMaxSize bounds one image stream (bytes).
const DefaultMaxSize int64 = 4 << 30

// DefaultTimeout bounds one image transfer.
const DefaultTimeout = 15 * time.Minute

// CheckEvery is how long a reading of the missing images is kept.
const CheckEvery = 30 * time.Second

// Runner runs a command and returns its stdout (the real one runs docker).
type Runner interface {
	Run(ctx context.Context, name string, args ...string) (string, error)
	// Save streams "docker save ref" into w; Load streams r into "docker load".
	Save(ctx context.Context, ref string, w io.Writer) error
	Load(ctx context.Context, r io.Reader) error
}

// Token is the bearer token of the image endpoint, derived from the pair key
// (the key itself never goes on the wire, and the file sync's token cannot
// open this endpoint).
func Token(pairKey []byte) string {
	m := hmac.New(sha256.New, pairKey)
	m.Write([]byte("easycore-ha image sync v1"))
	return hex.EncodeToString(m.Sum(nil))
}

// ParseEnv reads KEY=VALUE lines (comments, blanks, optional quotes).
func ParseEnv(b []byte) map[string]string {
	out := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		out[strings.TrimSpace(k)] = v
	}
	return out
}

// ParseImages reads the output of `docker compose config --images`: one
// image reference per line, de-duplicated, in order.
func ParseImages(out string) []string {
	var imgs []string
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if l == "" || strings.ContainsAny(l, " \t") || strings.HasPrefix(l, "#") || slices.Contains(imgs, l) {
			continue
		}
		imgs = append(imgs, l)
	}
	return imgs
}

// Checker lists the required images and the ones missing here.
type Checker struct {
	// EnvFile is DefaultEnvFile when empty.
	EnvFile string
	Run     Runner
	Log     *slog.Logger
	Now     func() time.Time

	mu       sync.Mutex
	at       time.Time
	missing  []string
	required []string
	err      error
	haveErr  bool
}

func (c *Checker) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Checker) envFile() string {
	if c.EnvFile != "" {
		return c.EnvFile
	}
	return DefaultEnvFile
}

// Required resolves the images the compose files need now.
func (c *Checker) Required(ctx context.Context) ([]string, error) {
	b, err := os.ReadFile(c.envFile())
	if err != nil {
		return nil, err
	}
	env := ParseEnv(b)
	project, base, ha := env["EPDG_PROJECT"], env["EPDG_COMPOSE"], env["EPDG_COMPOSE_HA"]
	if project == "" || base == "" {
		return nil, errors.New("EPDG_PROJECT and EPDG_COMPOSE are not set in " + c.envFile())
	}
	args := []string{"compose"}
	// The services sit behind the profiles the env file names, as for the
	// systemd units (EnvironmentFile): without them compose lists nothing.
	for _, p := range strings.Split(env["COMPOSE_PROFILES"], ",") {
		if p = strings.TrimSpace(p); p != "" {
			args = append(args, "--profile", p)
		}
	}
	args = append(args, "-p", project, "-f", base)
	if ha != "" {
		args = append(args, "-f", ha)
	}
	out, err := c.Run.Run(ctx, "docker", append(args, "config", "--images")...)
	if err != nil {
		return nil, fmt.Errorf("docker compose config --images: %w", err)
	}
	imgs := ParseImages(out)
	if len(imgs) == 0 {
		// Services always need an image: an empty list means the reading
		// is wrong (a profile or file not passed), never "nothing missing".
		return nil, errors.New("docker compose config --images listed no image (check COMPOSE_PROFILES and the compose files in " + c.envFile() + ")")
	}
	return imgs, nil
}

// Present reports whether the image is in the local image store.
func (c *Checker) Present(ctx context.Context, ref string) bool {
	_, err := c.Run.Run(ctx, "docker", "image", "inspect", "--format", "{{.Id}}", ref)
	return err == nil
}

// ID is the local image ID of ref.
func (c *Checker) ID(ctx context.Context, ref string) (string, error) {
	out, err := c.Run.Run(ctx, "docker", "image", "inspect", "--format", "{{.Id}}", ref)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(out), nil
}

// Missing returns the required images that are not present, from a reading
// kept for CheckEvery. An error means the images could not be listed (the
// compose files are unreadable, docker is down): the caller treats that as
// unknown, not as missing.
func (c *Checker) Missing(ctx context.Context) ([]string, error) {
	c.mu.Lock()
	if !c.at.IsZero() && c.now().Sub(c.at) < CheckEvery {
		m, err := slices.Clone(c.missing), c.err
		c.mu.Unlock()
		return m, err
	}
	c.mu.Unlock()
	req, err := c.Required(ctx)
	var miss []string
	if err == nil {
		for _, r := range req {
			if !c.Present(ctx, r) {
				miss = append(miss, r)
			}
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.at, c.missing, c.required, c.err = c.now(), miss, req, err
	if err != nil && !c.haveErr && c.Log != nil {
		c.Log.Warn("image check: the required images cannot be listed (not blocking)", "err", err)
	}
	c.haveErr = err != nil
	return slices.Clone(miss), err
}

// Forget drops the kept reading (after a sync).
func (c *Checker) Forget() {
	c.mu.Lock()
	c.at = time.Time{}
	c.mu.Unlock()
}

// Reason is the not-eligible text for missing images ("" when none).
func Reason(missing []string) string {
	if len(missing) == 0 {
		return ""
	}
	return "Image Missing: " + strings.Join(missing, ", ")
}

// ---- the active side ----

// IDHeader carries the image ID of the stream.
const IDHeader = "X-Image-ID"

// Server serves "GET /image?ref=<ref>" to the standby while this node is
// active.
type Server struct {
	Token   string
	Check   *Checker
	Active  func() bool // the active marker exists
	MaxSize int64
	Timeout time.Duration
	Log     *slog.Logger
	// Audit records a line (optional).
	Audit func(map[string]any)
}

func (s *Server) authorized(r *http.Request) bool {
	if s.Token == "" {
		return false // never unauthenticated
	}
	got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	return ok && subtle.ConstantTimeCompare([]byte(got), []byte(s.Token)) == 1
}

func (s *Server) audit(f map[string]any) {
	if s.Audit != nil {
		s.Audit(f)
	}
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet || r.URL.Path != "/image" {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if !s.authorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if s.Active == nil || !s.Active() {
		http.Error(w, "this node is not active", http.StatusServiceUnavailable)
		return
	}
	ref := r.URL.Query().Get("ref")
	req, err := s.Check.Required(r.Context())
	if err != nil || !slices.Contains(req, ref) {
		http.Error(w, "not a required image", http.StatusForbidden)
		return
	}
	id, err := s.Check.ID(r.Context(), ref)
	if err != nil {
		http.Error(w, "image not present", http.StatusNotFound)
		return
	}
	to := s.Timeout
	if to <= 0 {
		to = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(r.Context(), to)
	defer cancel()
	max := s.MaxSize
	if max <= 0 {
		max = DefaultMaxSize
	}
	w.Header().Set(IDHeader, id)
	w.Header().Set("Content-Type", "application/x-tar")
	lw := &limitWriter{w: w, left: max}
	err = s.Check.Run.Save(ctx, ref, lw)
	f := map[string]any{"command": "image-sync-serve", "image": ref, "image_id": id, "bytes": max - lw.left, "accepted": err == nil, "from": r.RemoteAddr}
	if err != nil {
		f["detail"] = err.Error()
		if s.Log != nil {
			s.Log.Warn("image sync: serving failed", "image", ref, "err", err)
		}
	}
	s.audit(f)
}

var errTooBig = errors.New("image stream over the size limit")

type limitWriter struct {
	w    io.Writer
	left int64
}

func (l *limitWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > l.left {
		return 0, errTooBig
	}
	l.left -= int64(len(p))
	return l.w.Write(p)
}

// ---- the standby side ----

// Client fetches a missing image from the active peer.
type Client struct {
	Base    string // http://<peer link>:<port>
	Token   string
	Check   *Checker
	HTTP    *http.Client
	MaxSize int64
	Timeout time.Duration
	Log     *slog.Logger
	Audit   func(map[string]any)
}

// ErrPeerUnavailable marks a fetch the peer could not serve now: it is not the
// active node (503) or does not accept the connection. It says nothing about
// the image, so the loop retries it on the next tick instead of backing off.
var ErrPeerUnavailable = errors.New("the peer cannot serve images now")

// peerUnavailable reports whether err means the peer is not (yet) serving.
func peerUnavailable(err error) bool {
	return errors.Is(err, ErrPeerUnavailable) || errors.Is(err, syscall.ECONNREFUSED)
}

// Fetch copies ref from the peer and verifies the loaded image ID.
func (c *Client) Fetch(ctx context.Context, ref string) (err error) {
	to := c.Timeout
	if to <= 0 {
		to = DefaultTimeout
	}
	max := c.MaxSize
	if max <= 0 {
		max = DefaultMaxSize
	}
	ctx, cancel := context.WithTimeout(ctx, to)
	defer cancel()
	var id string
	defer func() {
		f := map[string]any{"command": "image-sync-fetch", "image": ref, "image_id": id, "accepted": err == nil}
		if err != nil {
			f["detail"] = err.Error()
		}
		if c.Audit != nil {
			c.Audit(f)
		}
	}()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Base+"/image?ref="+urlEscape(ref), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
		msg := fmt.Errorf("the active node answered %d: %s", resp.StatusCode, strings.TrimSpace(string(b)))
		if resp.StatusCode == http.StatusServiceUnavailable {
			// The peer answers, but is not the active node (yet): not a
			// failure of this image.
			return fmt.Errorf("%w: %v", ErrPeerUnavailable, msg)
		}
		return msg
	}
	id = resp.Header.Get(IDHeader)
	if !strings.HasPrefix(id, "sha256:") || len(id) < 16 {
		return errors.New("the active node sent no image ID")
	}
	if resp.ContentLength > max {
		return errTooBig
	}
	// One byte past the limit makes the load fail on a truncated tar.
	lr := &io.LimitedReader{R: resp.Body, N: max + 1}
	if err := c.Check.Run.Load(ctx, lr); err != nil {
		return fmt.Errorf("docker load: %w", err)
	}
	if lr.N <= 0 {
		c.dropBad(ref)
		return errTooBig
	}
	got, err := c.Check.ID(ctx, ref)
	if err != nil {
		return fmt.Errorf("the stream did not provide %s: %w", ref, err)
	}
	if got != id {
		c.dropBad(ref)
		return fmt.Errorf("loaded image ID %s differs from the active node's %s", got, id)
	}
	c.Check.Forget()
	return nil
}

func (c *Client) dropBad(ref string) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, _ = c.Check.Run.Run(ctx, "docker", "rmi", ref)
}

func urlEscape(s string) string {
	var b strings.Builder
	for _, r := range []byte(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.', r == '/':
			b.WriteByte(r)
		default:
			fmt.Fprintf(&b, "%%%02X", r)
		}
	}
	return b.String()
}

// Loop copies the missing images on a standby (marker absent), retrying a
// failed image at most every retry. It is LoopKick without a kick.
func Loop(ctx context.Context, c *Client, active func() bool, every, retry time.Duration, log *slog.Logger) {
	LoopKick(ctx, c, active, every, retry, nil, log)
}

// LoopKick is Loop that also runs a pass at once when kick is signalled (the
// managed files changed, so the images they name may have changed): the kept
// reading of the missing images is dropped first. A fetch that fails because
// the peer is not active yet, or does not accept the connection, does not earn
// the retry back-off: it is tried again on the next tick.
func LoopKick(ctx context.Context, c *Client, active func() bool, every, retry time.Duration, kick <-chan struct{}, log *slog.Logger) {
	failed := map[string]time.Time{}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if !active() {
			miss, err := c.Check.Missing(ctx)
			for _, ref := range miss {
				if err != nil || (!failed[ref].IsZero() && time.Since(failed[ref]) < retry) || active() {
					continue
				}
				log.Info("image sync: copying a missing image from the active node", "image", ref)
				if ferr := c.Fetch(ctx, ref); ferr != nil {
					if peerUnavailable(ferr) {
						log.Info("image sync: the peer is not serving yet, trying again at the next pass", "image", ref, "err", ferr)
					} else {
						failed[ref] = time.Now()
						log.Warn("image sync failed", "image", ref, "err", ferr)
					}
				} else {
					delete(failed, ref)
					log.Info("image sync: image loaded and verified", "image", ref)
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-kick:
			c.Check.Forget()
		}
	}
}

// Serve listens on addr until ctx ends, retrying while the link is down.
func Serve(ctx context.Context, addr string, h http.Handler, log *slog.Logger) {
	hs := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = hs.Shutdown(sctx)
	}()
	for ctx.Err() == nil {
		l, err := net.Listen("tcp", addr)
		if err != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Second):
			}
			continue
		}
		if err := hs.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Warn("image sync server stopped", "err", err)
		}
	}
}

// Addr joins a link address and port.
func Addr(host string, port int) string { return net.JoinHostPort(host, strconv.Itoa(port)) }
