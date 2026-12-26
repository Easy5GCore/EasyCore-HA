package hostjob_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/hostjob"
)

func validReq(id, kind, args string, now time.Time) *hostjob.Request {
	return &hostjob.Request{ID: id, Kind: kind, Args: json.RawMessage(args), Actor: actor,
		Created: now, NotAfter: now.Add(time.Minute)}
}

var seeds = []string{
	`{"id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","kind":"os.host","args":{"hostname":"a"},"actor":{"type":"user","id":"x","via":"api"},"idempotency_key":"k-1","created":"2026-12-26T10:00:00Z","not_after":"2026-12-26T10:15:00Z"}`,
	`{"id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","kind":"os.reboot","actor":{"type":"system","id":""},"created":"2026-12-26T10:00:00Z","not_after":"2026-12-26T10:15:00Z"}`,
	`{}`, `null`, `[]`, ``, `{"id":1}`,
	`{"id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","kind":"os.host","args":[1],"actor":{"type":"u","id":"x"},"created":"2026-12-26T10:00:00Z","not_after":"2026-12-26T10:15:00Z"}`,
	`{"id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","kind":"os.host","actor":{"type":"u","id":"x"},"created":"2026-12-26T10:00:00Z","not_after":"2026-12-26T09:00:00Z"}`,
	`{"id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","kind":"os.host","actor":{"type":"u","id":"x"},"created":"2026-12-26T10:00:00Z","not_after":"2026-12-26T10:15:00Z"} {}`,
	"{\"id\":\"01ARZ3NDEKTSV4RRFFQ69G5FAV\",\"kind\":\"os.host\",\"actor\":{\"type\":\"u\\u0000\",\"id\":\"x\"}}",
}

func TestDecodeRequest(t *testing.T) {
	ok := []int{0, 1}
	for _, i := range ok {
		if _, err := hostjob.DecodeRequest([]byte(seeds[i])); err != nil {
			t.Errorf("seed %d: %v", i, err)
		}
	}
	for i := 2; i < len(seeds); i++ {
		_, err := hostjob.DecodeRequest([]byte(seeds[i]))
		if !errors.Is(err, hostjob.ErrInvalid) {
			t.Errorf("seed %d: want ErrInvalid, got %v", i, err)
		}
	}
	big := `{"id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","args":{"a":"` + strings.Repeat("x", hostjob.MaxRequestBytes) + `"}}`
	if _, err := hostjob.DecodeRequest([]byte(big)); !errors.Is(err, hostjob.ErrInvalid) {
		t.Error("oversize accepted")
	}
	r, _ := hostjob.DecodeRequest([]byte(seeds[1]))
	if string(r.Args) != "{}" {
		t.Errorf("missing args not normalised: %s", r.Args)
	}
}

// FuzzDecodeRequest: the decoder never panics, and whatever it accepts is stable under
// encode and decode. Run it with: go test -fuzz=FuzzDecodeRequest ./hostjob
func FuzzDecodeRequest(f *testing.F) {
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := hostjob.DecodeRequest(b)
		if err != nil {
			if !errors.Is(err, hostjob.ErrInvalid) {
				t.Fatalf("error without ErrInvalid: %v", err)
			}
			return
		}
		if !hostjob.ValidID(r.ID) || len(r.Args) > hostjob.MaxArgsBytes || r.Args[0] != '{' {
			t.Fatalf("accepted a bad envelope: %+v", r)
		}
		enc, err := r.Encode()
		if err != nil {
			t.Fatal(err)
		}
		r2, err := hostjob.DecodeRequest(enc)
		if err != nil {
			t.Fatalf("own encoding rejected: %v\n%s", err, enc)
		}
		enc2, _ := r2.Encode()
		if !bytes.Equal(enc, enc2) {
			t.Fatalf("not stable:\n%s\n%s", enc, enc2)
		}
	})
}

func FuzzDecodeStateAndAction(f *testing.F) {
	f.Add([]byte(`{"id":"01ARZ3NDEKTSV4RRFFQ69G5FAV","kind":"a.b","state":"queued","progress":0,"updated":"2026-12-26T10:00:00Z"}`))
	f.Add([]byte(`{"action":"confirm","actor":{"type":"user","id":"a"}}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = hostjob.DecodeState(b)
		_, _ = hostjob.DecodeAction(b)
	})
}

func TestNewID(t *testing.T) {
	now := time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)
	a, err := hostjob.NewID(now, bytes.NewReader(make([]byte, 10)))
	if err != nil || !hostjob.ValidID(a) {
		t.Fatalf("%q %v", a, err)
	}
	b, _ := hostjob.NewID(now.Add(time.Second), bytes.NewReader(make([]byte, 10)))
	if !(a < b) {
		t.Fatalf("ids do not sort by time: %s %s", a, b)
	}
	if _, err := hostjob.NewID(now, bytes.NewReader(nil)); err == nil {
		t.Fatal("short random source accepted")
	}
	c, _ := hostjob.NewID(now, nil)
	d, _ := hostjob.NewID(now, nil)
	if c == d {
		t.Fatal("random part repeats")
	}
}

func TestDefaultRedact(t *testing.T) {
	for in, want := range map[string]string{
		"password=hunter2 done":     "password=*** done",
		`{"token": "abc"}`:          `{"token": "***"}`,
		"Authorization: Bearer xyz": "Authorization: Bearer ***",
		"psk abc and key=def":       "psk *** and key=***",
		"plain text":                "plain text",
		"ctrl\x01char\x1b[31m":      "ctrlchar[31m",
	} {
		if got := hostjob.DefaultRedact(in); got != want {
			t.Errorf("%q -> %q, want %q", in, got, want)
		}
	}
}
