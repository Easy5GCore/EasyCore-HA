package ha

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/goccy/go-yaml"

	"github.com/Easy5GCore/EasyOpen5GS/internal/logging"
)

// FenceConfig is the Proxmox VE fencing setup of a node (FenceFile, 0600):
//
//	api_url: https://pve.example.net:8006
//	node: pve1                       # the PVE node the peer VM runs on
//	token_id: easyopen5gs-ha@pve!fence
//	secret: 00000000-0000-0000-0000-000000000000
//	fingerprint: AB:CD:...           # SHA-256 of the PVE server certificate
//	peer_vmid: 101
//
// The token needs VM.Audit and VM.PowerMgmt on the two VMs of the pair only.
type FenceConfig struct {
	APIURL      string `yaml:"api_url"`
	Node        string `yaml:"node"`
	TokenID     string `yaml:"token_id"`
	Secret      string `yaml:"secret"`
	Fingerprint string `yaml:"fingerprint"`
	PeerVMID    int    `yaml:"peer_vmid"`
}

// LoadFenceConfig reads and checks the fencing settings. The file must not
// be readable by group or others.
func LoadFenceConfig(path string) (FenceConfig, error) {
	b, err := readPrivate(path)
	if err != nil {
		return FenceConfig{}, err
	}
	var fc FenceConfig
	if err := yaml.Unmarshal(b, &fc); err != nil {
		return FenceConfig{}, fmt.Errorf("%s: %w", path, err)
	}
	if err := fc.Validate(); err != nil {
		return FenceConfig{}, fmt.Errorf("%s: %w", path, err)
	}
	return fc, nil
}

var (
	pveNodeRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$`)
	pveTokenRe = regexp.MustCompile(`^[^@!\s]+@[^@!\s]+![A-Za-z][A-Za-z0-9._-]*$`)
)

// Validate checks the settings' shape.
func (f FenceConfig) Validate() error {
	u, err := url.Parse(f.APIURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("api_url %q: want https://host:8006", f.APIURL)
	}
	if !pveNodeRe.MatchString(f.Node) {
		return fmt.Errorf("node %q: not a PVE node name", f.Node)
	}
	if !pveTokenRe.MatchString(f.TokenID) {
		return fmt.Errorf("token_id %q: want USER@REALM!TOKENID", f.TokenID)
	}
	if strings.TrimSpace(f.Secret) == "" {
		return errors.New("secret is required")
	}
	if _, err := parseFingerprint(f.Fingerprint); err != nil {
		return err
	}
	if f.PeerVMID < 100 {
		return fmt.Errorf("peer_vmid %d: a PVE VMID is 100 or more", f.PeerVMID)
	}
	return nil
}

func parseFingerprint(s string) ([]byte, error) {
	h := strings.ToLower(strings.NewReplacer(":", "", " ", "").Replace(strings.TrimSpace(s)))
	b, err := hex.DecodeString(h)
	if err != nil || len(b) != sha256.Size {
		return nil, errors.New("fingerprint: want the SHA-256 of the PVE certificate (64 hex digits, colons allowed)")
	}
	return b, nil
}

// Proxmox fences the peer VM through the Proxmox VE API with an API token,
// trusting only the pinned server certificate.
type Proxmox struct {
	cfg    FenceConfig
	secret logging.Secret
	base   string
	client *http.Client
	// Poll is the interval of the status reads while a stop completes.
	Poll time.Duration
}

// NewProxmox returns the fencer for the settings.
func NewProxmox(cfg FenceConfig) (*Proxmox, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	pin, _ := parseFingerprint(cfg.Fingerprint)
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		// PVE serves a self-signed certificate: the chain is not verified,
		// the certificate itself is pinned (VerifyConnection).
		InsecureSkipVerify: true, //nolint:gosec // pinned below
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("pve: no server certificate")
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if subtle.ConstantTimeCompare(sum[:], pin) != 1 {
				return fmt.Errorf("pve: the server certificate (SHA-256 %s) is not the pinned one", fingerprintString(sum[:]))
			}
			return nil
		},
	}
	tr := &http.Transport{
		TLSClientConfig:     tlsCfg,
		DialContext:         (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		TLSHandshakeTimeout: 5 * time.Second,
		MaxIdleConns:        2,
		IdleConnTimeout:     30 * time.Second,
		Proxy:               nil,
	}
	return &Proxmox{
		cfg:    cfg,
		secret: logging.Secret(strings.TrimSpace(cfg.Secret)),
		base:   strings.TrimRight(cfg.APIURL, "/") + "/api2/json/nodes/" + url.PathEscape(cfg.Node) + "/qemu/" + fmt.Sprint(cfg.PeerVMID),
		client: &http.Client{Transport: tr, Timeout: 10 * time.Second},
		Poll:   500 * time.Millisecond,
	}, nil
}

func fingerprintString(b []byte) string {
	h := strings.ToUpper(hex.EncodeToString(b))
	var parts []string
	for i := 0; i < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}

// PeerVMID implements FenceChecker.
func (p *Proxmox) PeerVMID() int { return p.cfg.PeerVMID }

type pveStatus struct {
	Status    string `json:"status"`
	QMPStatus string `json:"qmpstatus"`
	Lock      string `json:"lock"`
}

// PeerState implements Fencer: "running", "stopped" or "paused" (QEMU
// paused, suspended, migrating, waiting on I/O), and the VM's lock.
func (p *Proxmox) PeerState(ctx context.Context) (state, lock string, err error) {
	var s pveStatus
	if err := p.call(ctx, http.MethodGet, "/status/current", &s); err != nil {
		return "", "", err
	}
	return mapPVEState(s), s.Lock, nil
}

func mapPVEState(s pveStatus) string {
	if s.Status != "running" {
		return s.Status
	}
	switch s.QMPStatus {
	case "paused", "suspended", "prelaunch", "inmigrate", "postmigrate", "finish-migrate", "save-vm", "restore-vm", "io-error", "colo":
		return "paused"
	}
	// running, or a dead guest still "running" (guest-panicked,
	// internal-error, shutdown): fenceable.
	return "running"
}

// StopPeer implements Fencer: a hard stop, then status reads until the VM
// is stopped or timeout passes.
func (p *Proxmox) StopPeer(ctx context.Context, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := p.call(ctx, http.MethodPost, "/status/stop", nil); err != nil {
		return err
	}
	for {
		state, _, err := p.PeerState(ctx)
		if err == nil && state == "stopped" {
			return nil
		}
		select {
		case <-ctx.Done():
			if err != nil {
				return fmt.Errorf("the VM did not stop within %s: %w", timeout, err)
			}
			return fmt.Errorf("the VM did not stop within %s (still %s)", timeout, state)
		case <-time.After(p.Poll):
		}
	}
}

// PeerMACs implements FenceChecker: the MACs of the VM's netN devices.
func (p *Proxmox) PeerMACs(ctx context.Context) ([]string, error) {
	var conf map[string]any
	if err := p.call(ctx, http.MethodGet, "/config", &conf); err != nil {
		return nil, err
	}
	return pveMACs(conf), nil
}

var pveNetKey = regexp.MustCompile(`^net[0-9]+$`)

// pveMACs reads "virtio=02:00:00:00:00:01,bridge=vmbr0,..." (or macaddr=).
func pveMACs(conf map[string]any) []string {
	var out []string
	for k, v := range conf {
		s, ok := v.(string)
		if !ok || !pveNetKey.MatchString(k) {
			continue
		}
		for _, opt := range strings.Split(s, ",") {
			_, val, ok := strings.Cut(opt, "=")
			if !ok {
				continue
			}
			if hw, err := net.ParseMAC(val); err == nil && len(hw) == 6 {
				out = append(out, strings.ToLower(hw.String()))
				break
			}
		}
	}
	sort.Strings(out)
	return out
}

// call makes one API request; out receives the response's "data".
func (p *Proxmox) call(ctx context.Context, method, path string, out any) error {
	var body io.Reader
	if method == http.MethodPost {
		body = bytes.NewReader(nil)
	}
	req, err := http.NewRequestWithContext(ctx, method, p.base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "PVEAPIToken="+p.cfg.TokenID+"="+p.secret.Reveal())
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("pve %s %s: %w", method, path, scrubURLError(err))
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("pve %s %s: %w", method, path, err)
	}
	if resp.StatusCode/100 != 2 {
		msg := strings.TrimSpace(resp.Status)
		var e struct {
			Message string            `json:"message"`
			Errors  map[string]string `json:"errors"`
		}
		if json.Unmarshal(b, &e) == nil {
			if e.Message != "" {
				msg += ": " + strings.TrimSpace(e.Message)
			}
			for k, v := range e.Errors {
				msg += fmt.Sprintf(" (%s: %s)", k, strings.TrimSpace(v))
			}
		}
		return fmt.Errorf("pve %s %s: %s", method, path, msg)
	}
	if out == nil {
		return nil
	}
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(b, &env); err != nil {
		return fmt.Errorf("pve %s %s: %w", method, path, err)
	}
	if len(env.Data) == 0 || string(env.Data) == "null" {
		return fmt.Errorf("pve %s %s: no data", method, path)
	}
	if err := json.Unmarshal(env.Data, out); err != nil {
		return fmt.Errorf("pve %s %s: %w", method, path, err)
	}
	return nil
}

// scrubURLError drops the URL wrapper (the error already names the path).
func scrubURLError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

// UnusableFencer is the fencer of a node whose fencing settings are broken:
// every call fails with err, so a failover attempt goes FAULT and the
// fencing test shows why.
func UnusableFencer(err error) Fencer { return unusableFencer{err} }

type unusableFencer struct{ err error }

func (u unusableFencer) PeerState(context.Context) (string, string, error) { return "", "", u.err }

func (u unusableFencer) StopPeer(context.Context, time.Duration) error { return u.err }
