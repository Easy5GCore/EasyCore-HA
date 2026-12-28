package epdg

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// The ePDG's per-address API (EasyCore-ePDG, on its admin port, local to the
// node): the bucket manager's view of the tunnels and calls on each bucket,
// and its two levers of a move.

// DaemonAddress is one SWu address as the ePDG sees it.
type DaemonAddress struct {
	Address string `json:"address"`
	// Local: the address is on a host interface now.
	Local bool `json:"local"`
	// Accepting: IKE_SA_INIT on it is answered.
	Accepting bool `json:"accepting"`
	IKESAs    int  `json:"ike_sas"`
	Sessions  int  `json:"sessions"`
	// Calls and ActiveMedia count SAs (not phones): a QCI 1 or 2 bearer,
	// and ESP above rtp_bps over the quiet window.
	Calls       int `json:"calls"`
	ActiveMedia int `json:"active_media"`
	// Linked are the other addresses with an SA of the same IMSI.
	Linked []string `json:"linked_addresses"`
	// InitDropped counts the IKE_SA_INIT dropped while not accepting.
	InitDropped int64 `json:"init_dropped"`
}

// ReleaseRequest is the body of a release.
type ReleaseRequest struct {
	Cause string `json:"cause"`
	// SkipCalls is always sent (the ePDG reads a missing one as true).
	SkipCalls  *bool `json:"skip_calls"`
	QuietSec   int   `json:"quiet_sec"`
	RTPBps     int   `json:"rtp_bps"`
	Parallel   int   `json:"parallel"`
	DeadlineMs int   `json:"deadline_ms"`
	// Reason is the cause the ePDG records in its history for the tunnels
	// released: move (the address goes to the peer), restart (a drained
	// restart), failover or release (its default).
	Reason string `json:"reason,omitempty"`
}

// ReleaseResult is the ePDG's answer: SkippedCalls names the SAs left
// alone (an IMSI, or spi:<hex>), Failed "<imsi>: <reason>" (at the
// deadline, releases still running: their S2b and SWm work finishes in the
// background on the node address).
type ReleaseResult struct {
	Released     int      `json:"released"`
	SkippedCalls []string `json:"skipped_calls"`
	Failed       []string `json:"failed"`
	DurationMs   int      `json:"duration_ms"`
}

// Daemon is the ePDG's per-address API.
type Daemon interface {
	Addresses(ctx context.Context, cf CallFree) ([]DaemonAddress, error)
	Accept(ctx context.Context, addr netip.Addr, on bool) error
	Release(ctx context.Context, addr netip.Addr, r ReleaseRequest) (ReleaseResult, error)
}

// HTTPDaemon calls the ePDG's API at Base (http://127.0.0.1:8080).
type HTTPDaemon struct {
	Base   string
	Client *http.Client
}

func (d *HTTPDaemon) client() *http.Client {
	if d.Client != nil {
		return d.Client
	}
	return http.DefaultClient
}

func quietSec(cf CallFree) int {
	return min(max(int(cf.Quiet/time.Second), 1), 120)
}

// Addresses implements Daemon.
func (d *HTTPDaemon) Addresses(ctx context.Context, cf CallFree) ([]DaemonAddress, error) {
	var out struct {
		Addresses []DaemonAddress `json:"addresses"`
	}
	url := fmt.Sprintf("%s/api/v1/swu-addresses?quiet_sec=%d&rtp_bps=%d", d.Base, quietSec(cf), cf.RTPBps)
	err := d.do(ctx, http.MethodGet, url, nil, &out, 2*time.Second)
	return out.Addresses, err
}

// Accept implements Daemon.
func (d *HTTPDaemon) Accept(ctx context.Context, addr netip.Addr, on bool) error {
	return d.do(ctx, http.MethodPost, d.Base+"/api/v1/swu-addresses/"+addr.String()+"/accept", map[string]bool{"accept": on}, nil, 2*time.Second)
}

// Release implements Daemon.
func (d *HTTPDaemon) Release(ctx context.Context, addr netip.Addr, r ReleaseRequest) (ReleaseResult, error) {
	var out ReleaseResult
	wait := time.Duration(r.DeadlineMs)*time.Millisecond + 2*time.Second
	err := d.do(ctx, http.MethodPost, d.Base+"/api/v1/swu-addresses/"+addr.String()+"/release", r, &out, wait)
	return out, err
}

func (d *HTTPDaemon) do(ctx context.Context, method, url string, in, out any, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := d.client().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("%s %s: %d %s", method, url, resp.StatusCode, strings.TrimSpace(string(b)))
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("%s %s: %w", method, url, err)
	}
	return nil
}
