package epdg

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/imagesync"
)

// The peer channel's wire: sealed with the derived key, opened only with
// it, from the peer's link address and id, within the clock window, and
// never twice (replay guard per boot).
func TestBucketWire(t *testing.T) {
	key := BucketKey([]byte("pair key"))
	if slices.Equal(key, BucketKey([]byte("other"))) || string(key) == imagesync.Token([]byte("pair key")) {
		t.Fatal("the bucket key is not its own")
	}
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	u := &UDPPeer{Key: key, Self: "b", Peer: "a", Remote: netip.MustParseAddrPort("10.10.9.1:7847"), Now: func() time.Time { return now }, Log: newDiscardLogger()}
	from := netip.MustParseAddrPort("10.10.9.1:7847")
	msg := func(seq uint64, at time.Time) []byte {
		p, err := sealBucket(key, PeerMsg{Node: "a", Boot: "boot1", Seq: seq, Time: at.UnixMilli(), State: &PeerState{Digest: "x", Held: []int{1}}})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	if m, ok := u.check(msg(1, now), from); !ok || m.State == nil || !slices.Equal(m.State.Held, []int{1}) {
		t.Fatalf("a good message: %+v %v", m, ok)
	}
	if _, ok := u.check(msg(1, now), from); ok {
		t.Error("a replay was accepted")
	}
	if _, ok := u.check(msg(2, now), netip.MustParseAddrPort("10.10.9.7:7847")); ok {
		t.Error("a message from another address was accepted")
	}
	if _, ok := u.check(msg(3, now.Add(-2*bucketWindow)), from); ok {
		t.Error("a message outside the clock window was accepted")
	}
	bad := msg(4, now)
	bad[len(bad)-2] ^= 1
	if _, ok := u.check(bad, from); ok || u.BadMAC().IsZero() {
		t.Error("a tampered message was accepted")
	}
	other, _ := sealBucket(BucketKey([]byte("other")), PeerMsg{Node: "a", Boot: "boot1", Seq: 9, Time: now.UnixMilli()})
	if _, ok := u.check(other, from); ok {
		t.Error("a message under another key was accepted")
	}
	self, _ := sealBucket(key, PeerMsg{Node: "b", Boot: "boot1", Seq: 10, Time: now.UnixMilli()})
	if _, ok := u.check(self, from); ok {
		t.Error("a message naming another node was accepted")
	}
	if _, ok := u.check(msg(5, now), from); !ok {
		t.Error("the next sequence was refused")
	}
	// A new boot starts its own sequence.
	nb, _ := sealBucket(key, PeerMsg{Node: "a", Boot: "boot2", Seq: 1, Time: now.UnixMilli()})
	if _, ok := u.check(nb, from); !ok {
		t.Error("a new boot was refused")
	}
}

// A real UDP round trip on the loopback.
func TestBucketUDP(t *testing.T) {
	key := BucketKey([]byte("k"))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	seq := uint64(0)
	mk := func(self, peer string, local, remote string) *UDPPeer {
		return &UDPPeer{Key: key, Self: self, Peer: peer, Local: netip.MustParseAddrPort(local), Remote: netip.MustParseAddrPort(remote),
			Boot: "boot-" + self, Seq: func() uint64 { seq++; return seq }, Now: time.Now, Log: newDiscardLogger()}
	}
	a := mk("a", "b", "127.0.0.1:47847", "127.0.0.1:47848")
	b := mk("b", "a", "127.0.0.1:47848", "127.0.0.1:47847")
	got := make(chan PeerMsg, 4)
	go a.Serve(ctx, func(PeerMsg) {})
	go b.Serve(ctx, func(m PeerMsg) { got <- m })
	deadline := time.After(5 * time.Second)
	for {
		_ = a.Send(PeerMsg{Node: "a", Req: &PeerRequest{ID: "x", Kind: "handback"}})
		select {
		case m := <-got:
			if m.Req == nil || m.Req.Kind != "handback" || m.Node != "a" {
				t.Fatalf("got %+v", m)
			}
			return
		case <-deadline:
			t.Fatal("nothing arrived")
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// The ePDG client sends what docs/API.md of EasyCore-ePDG asks for and
// reads its answers (skip_calls always explicit; failed and skipped_calls
// are strings).
func TestHTTPDaemon(t *testing.T) {
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies = append(bodies, r.Method+" "+r.URL.String()+" "+string(b))
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/swu-addresses":
			io.WriteString(w, `{"addresses":[{"address":"198.51.100.30","local":true,"accepting":false,"ike_sas":12,"sessions":12,"calls":1,"active_media":2,"linked_addresses":["198.51.100.40"],"init_dropped":7}]}`)
		case strings.HasSuffix(r.URL.Path, "/accept") && strings.Contains(r.URL.Path, "198.51.100.30"):
			io.WriteString(w, `{"address":"198.51.100.30","accepting":false}`)
		case strings.HasSuffix(r.URL.Path, "/release"):
			io.WriteString(w, `{"released":11,"skipped_calls":["001010000000001","spi:0a0b"],"failed":["001010000000002: deadline exceeded, still releasing"],"duration_ms":412}`)
		default:
			http.Error(w, `{"title":"Not Found"}`, http.StatusNotFound)
		}
	}))
	defer srv.Close()
	d := &HTTPDaemon{Base: srv.URL}
	ctx := context.Background()
	das, err := d.Addresses(ctx, CallFree{Quiet: 30 * time.Second, RTPBps: 8000})
	if err != nil || len(das) != 1 {
		t.Fatal(das, err)
	}
	if a := das[0]; !a.Local || a.Accepting || a.Calls != 1 || a.ActiveMedia != 2 || a.InitDropped != 7 || !slices.Equal(a.Linked, []string{"198.51.100.40"}) {
		t.Fatalf("%+v", a)
	}
	if err := d.Accept(ctx, netip.MustParseAddr("198.51.100.30"), false); err != nil {
		t.Fatal(err)
	}
	for _, skip := range []bool{true, false} {
		res, err := d.Release(ctx, netip.MustParseAddr("198.51.100.30"), ReleaseRequest{Cause: "reactivation", SkipCalls: &skip, QuietSec: 30, RTPBps: 8000, Parallel: 32, DeadlineMs: 2500, Reason: "move"})
		if err != nil || res.Released != 11 || len(res.SkippedCalls) != 2 || len(res.Failed) != 1 {
			t.Fatal(res, err)
		}
	}
	want := []string{
		"GET /api/v1/swu-addresses?quiet_sec=30&rtp_bps=8000 ",
		`POST /api/v1/swu-addresses/198.51.100.30/accept {"accept":false}`,
		`POST /api/v1/swu-addresses/198.51.100.30/release {"cause":"reactivation","skip_calls":true,"quiet_sec":30,"rtp_bps":8000,"parallel":32,"deadline_ms":2500,"reason":"move"}`,
		`POST /api/v1/swu-addresses/198.51.100.30/release {"cause":"reactivation","skip_calls":false,"quiet_sec":30,"rtp_bps":8000,"parallel":32,"deadline_ms":2500,"reason":"move"}`,
	}
	if !slices.Equal(bodies, want) {
		t.Fatalf("requests:\n%s", strings.Join(bodies, "\n"))
	}
	// An address the ePDG does not listen on: 404, an error.
	if err := d.Accept(ctx, netip.MustParseAddr("198.51.100.99"), true); err == nil {
		t.Error("a 404 was not an error")
	}
}

func TestBucketGuardScript(t *testing.T) {
	s := BucketGuardScript("easycore_epdg_buckets", []string{"198.51.100.40", "198.51.100.42"})
	for _, want := range []string{
		"add table inet easycore_epdg_buckets\ndelete table inet easycore_epdg_buckets\n",
		"elements = { 198.51.100.40, 198.51.100.42 }",
		"type filter hook postrouting priority 300; policy accept;",
		`oifname != "lo" ip saddr @notheld counter drop`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("guard script lacks %q:\n%s", want, s)
		}
	}
	if strings.Contains(BucketGuardScript("t", nil), "elements") {
		t.Error("an empty set has elements")
	}
}

func TestEventRing(t *testing.T) {
	r := newEventRing()
	for i := range eventRingSize + 5 {
		r.add(Event{Type: EventAdopt, Cost: i})
	}
	p := r.after(0, 3)
	if len(p.Events) != 3 || p.Events[0].Seq != 6 || p.Next != 8 || p.BootID == "" {
		t.Fatalf("%+v", p)
	}
	p = r.after(eventRingSize+3, 0)
	if len(p.Events) != 2 || p.Next != eventRingSize+5 {
		t.Fatalf("%+v", p)
	}
	if p := r.after(eventRingSize+99, 0); len(p.Events) != 0 || p.Next != eventRingSize+5 {
		t.Fatalf("after the end: %+v", p)
	}
	b, _ := json.Marshal(Event{Seq: 1, Type: EventMove, Node: "a", Address: "198.51.100.30", From: "a", To: "b", Reason: "handback", Released: intPtr(3), SkippedCalls: intPtr(0)})
	if !strings.Contains(string(b), `"released":3,"skipped_calls":0`) || strings.Contains(string(b), "term") {
		t.Fatal(string(b))
	}
}

// Files the serving unit reads changing ask for a drained restart; others
// do not.
func TestOnFilesChanged(t *testing.T) {
	m := NewManager(testNode(), aaConfig(t), WithBucketLogger(newDiscardLogger()))
	m.OnFilesChanged([]string{"/opt/epdg/aaa/x.conf", "/opt/epdg/epdgx/y"})
	if m.in.restartGen != 0 {
		t.Fatal("a change outside serving.reads asked for a restart")
	}
	m.OnFilesChanged([]string{"/opt/epdg/epdg/epdg.yaml"})
	m.OnFilesChanged([]string{"/etc/default/easycore-epdg"})
	if m.in.restartGen != 2 {
		t.Fatalf("restartGen %d", m.in.restartGen)
	}
}

func TestReloadDiff(t *testing.T) {
	a := aaConfig(t)
	b := aaConfig(t)
	b.Buckets.Addresses[1].Preferred = "a"
	b.Buckets.HoldDown = time.Hour
	w := Weights{A: 10, B: 90}
	b.Buckets.Weights = &w
	if d := structuralDiff(*a.Buckets, *b.Buckets); len(d) != 0 {
		t.Fatalf("knobs counted as structural: %v", d)
	}
	b.Buckets.Addresses[1].Address = "198.51.100.49/32"
	b.Buckets.GuardTable = "other"
	if d := structuralDiff(*a.Buckets, *b.Buckets); !slices.Equal(d, []string{"addresses", "guard_table"}) {
		t.Fatalf("diff %v", d)
	}
	c := aaConfig(t)
	c.Wait = time.Minute
	if d := controlDiff(a, c); !slices.Equal(d, []string{"wait"}) {
		t.Fatalf("control diff %v", d)
	}
}

// The knobs a reload may change are validated like the rest.
func TestBucketKnobs(t *testing.T) {
	for _, c := range []struct{ edit, want string }{
		{"weights: {a: 0, b: 0}", "at least one node"},
		{"weights: {a: 101, b: 0}", "0-100"},
		{"max_moves_per_10m: 0\n  hold_down: 30s", "hold_down 30s"},
		{"max_moves_per_10m: -1", "max_moves_per_10m -1"},
	} {
		y := strings.Replace(aaYAML, "  hold_down: 10m\n", "", 1)
		y = strings.Replace(y, "call_free:", c.edit+"\n  call_free:", 1)
		if _, err := ParseConfig([]byte(y), "t"); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.edit, err)
		}
	}
	cfg := aaConfig(t)
	if b := cfg.Buckets; !b.AutoHandbackOn() || b.MaxMoves != DefaultMaxMoves || b.Weight() != (Weights{A: 50, B: 50}) || b.PrefString() != "abab" {
		t.Fatalf("defaults %+v", b)
	}
}

// The socket answers root with the status, the feed and commands.
func TestBucketSocket(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("the socket serves root only")
	}
	m := NewManager(testNode(), aaConfig(t), WithBucketLogger(newDiscardLogger()))
	m.emit(Event{Type: EventAdopt, Address: "198.51.100.30"})
	path := filepath.Join(t.TempDir(), "b.sock")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go m.ServeSocket(ctx, path, newDiscardLogger())
	c := BucketClient{Socket: path}
	var err error
	for range 50 {
		if _, err = c.Status(ctx); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	p, err := c.Events(ctx, 0, 10)
	if err != nil || len(p.Events) != 1 || p.Mode != ModeDualActive {
		t.Fatal(p, err)
	}
	// A command waits for the tick: answer one by hand.
	go func() {
		for {
			m.inMu.Lock()
			cmds := m.in.cmds
			m.in.cmds = nil
			m.inMu.Unlock()
			for _, pc := range cmds {
				pc.reply <- Result{Accepted: true, Reason: pc.c.Kind + " by " + pc.c.By}
			}
			if len(cmds) > 0 {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	r, err := c.Do(ctx, Command{Kind: "handback"})
	if err != nil || !r.Accepted || r.Reason != "handback by uid 0 on b" {
		t.Fatal(r, err)
	}
}
