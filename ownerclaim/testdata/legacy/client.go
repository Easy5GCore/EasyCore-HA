package legacy

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// ErrFingerprint means the server presented another certificate than the
// one the owner code names.
var ErrFingerprint = errors.New("the EasyDNS node's certificate does not have the fingerprint in the owner code: stop, and check that the code is from this node (a renewed certificate needs a new code)")

// PinnedClient is an HTTPS client that accepts exactly one certificate:
// the leaf with fingerprint (any CA, any name).
func PinnedClient(fingerprint string, timeout time.Duration) (*http.Client, error) {
	fp, err := NormFingerprint(fingerprint)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, //nolint:gosec // replaced by the pin below
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 || Fingerprint(raw[0]) != fp {
				return ErrFingerprint
			}
			return nil
		},
	}
	return &http.Client{Timeout: timeout, Transport: &http.Transport{TLSClientConfig: cfg, Proxy: nil}}, nil
}

// PeerError is an error answer of the node (a problem document).
type PeerError struct {
	Status int
	// Code is the problem's code (owner.bad_proof, owner.rate_limited...).
	Code   string
	Detail string
	// RetryAfter is the Retry-After of a 429, in seconds.
	RetryAfter int
}

func (e *PeerError) Error() string {
	if e.Detail != "" {
		return fmt.Sprintf("the EasyDNS node answered %d %s: %s", e.Status, e.Code, e.Detail)
	}
	return fmt.Sprintf("the EasyDNS node answered %d %s", e.Status, e.Code)
}

// Is matches the protocol error of the same code (errors.Is(err,
// ErrBurnt)).
func (e *PeerError) Is(target error) bool {
	var pe *Error
	return errors.As(target, &pe) && pe.Code == e.Code
}

// Client is the core's side of a claim over HTTPS.
type Client struct {
	// Base is the node's API base URL (the code's address and port).
	Base    string
	HTTP    *http.Client
	Claimer *Claimer
	Now     func() time.Time
}

// NewClient parses the code and makes a client pinned to its fingerprint.
func NewClient(code string, timeout time.Duration) (*Client, error) {
	c, err := NewClaimer(code)
	if err != nil {
		return nil, err
	}
	hc, err := PinnedClient(c.Code().Fingerprint, timeout)
	if err != nil {
		return nil, err
	}
	return &Client{Base: c.Code().Base(), HTTP: hc, Claimer: c}, nil
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Client) post(ctx context.Context, path string, in, out any) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.Base, "/")+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		if errors.Is(err, ErrFingerprint) || strings.Contains(err.Error(), ErrFingerprint.Error()) {
			return ErrFingerprint
		}
		return err
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		var p struct {
			Code       string `json:"code"`
			Detail     string `json:"detail"`
			RetryAfter int    `json:"retry_after"`
		}
		_ = json.Unmarshal(rb, &p)
		return &PeerError{Status: resp.StatusCode, Code: p.Code, Detail: p.Detail, RetryAfter: p.RetryAfter}
	}
	return json.Unmarshal(rb, out)
}

// Result is a successful claim.
type Result struct {
	// Token is the owner token (edns_...): send it as Authorization:
	// Bearer. Keep it secret.
	Token       string
	TokenPrefix string
	Account     string
	Node        NodeInfo
}

// Claim runs the hello and the claim.
func (c *Client) Claim(ctx context.Context, core CoreInfo, owner Owner) (*Result, error) {
	h := c.Claimer.Hello(core, c.now())
	var hr HelloReply
	if err := c.post(ctx, PathHello, h, &hr); err != nil {
		return nil, err
	}
	if err := c.Claimer.CheckHelloReply(h, hr); err != nil {
		return nil, fmt.Errorf("the EasyDNS node's answer to the hello: %w", err)
	}
	cl, err := c.Claimer.Claim(h, hr, owner, c.now())
	if err != nil {
		return nil, err
	}
	var cr ClaimReply
	if err := c.post(ctx, PathClaim, cl, &cr); err != nil {
		return nil, err
	}
	tok, err := c.Claimer.OpenClaimReply(cl, cr)
	if err != nil {
		return nil, fmt.Errorf("the EasyDNS node's answer to the claim: %w", err)
	}
	return &Result{Token: tok, TokenPrefix: cr.TokenPrefix, Account: cr.Account, Node: cr.Node}, nil
}
