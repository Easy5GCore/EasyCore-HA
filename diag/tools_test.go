package diag

import (
	"context"
	"encoding/json"
	"net"
	"reflect"
	"strings"
	"testing"

	"github.com/Easy5GCore/EasyCore-HA/hostjob"
)

func TestValidHost(t *testing.T) {
	good := []string{"example.com", "10.0.0.1", "::1", "2001:db8::1", "a_b.example.org.", "_sip._udp.ims.example.org", "h"}
	bad := []string{"", "-h", "a b", "a;b", "$(x)", "`x`", "a|b", "fe80::1%eth0", "x/y", "a..b", "-o ProxyCommand=x", strings.Repeat("a", 64) + ".com", "a\nb", "@srv", "+short"}
	for _, s := range good {
		if err := ValidHost(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	for _, s := range bad {
		if err := ValidHost(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestValidFilterAndIface(t *testing.T) {
	for _, s := range []string{"", "udp port 5060", "host 10.0.0.1 and (tcp or sctp)", "ip[2:2] > 100", "ether proto 0x0800", "not port 22"} {
		if err := ValidFilter(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	for _, s := range []string{"port 80; reboot", "$(id)", "`id`", "port 80\nport 81", "'x'", "\"x\"", "-w /etc/passwd", "a\\b", strings.Repeat("a", 257)} {
		if err := ValidFilter(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
	for _, s := range []string{"eth0", "ens18", "br-lan.10", "wg0", "veth1@if2"} {
		if err := ValidIface(s); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	for _, s := range []string{"", "-i", "a b", "eth0;ls", "averyveryverylongname", "../x"} {
		if err := ValidIface(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestArgValidation(t *testing.T) {
	bad := map[string]func() error{
		"ping count":    func() error { a := PingArgs{Host: "h", Count: 99}; return a.Validate() },
		"ping size":     func() error { a := PingArgs{Host: "h", Size: 9999}; return a.Validate() },
		"ping host":     func() error { a := PingArgs{Host: "-f"}; return a.Validate() },
		"ping family":   func() error { a := PingArgs{Host: "h", Family: 5}; return a.Validate() },
		"trace mode":    func() error { a := TracerouteArgs{Host: "h", Mode: "x"}; return a.Validate() },
		"trace hops":    func() error { a := TracerouteArgs{Host: "h", MaxHops: 99}; return a.Validate() },
		"dig type":      func() error { a := DigArgs{Name: "x.org", Type: "AXFR"}; return a.Validate() },
		"dig ptr":       func() error { a := DigArgs{Name: "x.org", Type: "PTR"}; return a.Validate() },
		"dig server":    func() error { a := DigArgs{Name: "x.org", Server: "ns.example"}; return a.Validate() },
		"port range":    func() error { a := PortArgs{Host: "h", Port: 70000}; return a.Validate() },
		"port payload":  func() error { a := PortArgs{Host: "h", Port: 5, Proto: "udp", PayloadHex: "zz"}; return a.Validate() },
		"port tcp load": func() error { a := PortArgs{Host: "h", Port: 5, PayloadHex: "00"}; return a.Validate() },
		"dump what":     func() error { a := DumpArgs{What: "all"}; return a.Validate() },
		"dump rule dev": func() error { a := DumpArgs{What: "rule", Iface: "eth0"}; return a.Validate() },
		"sockets proto": func() error { a := SocketsArgs{Proto: "icmp"}; return a.Validate() },
		"sockets unix":  func() error { a := SocketsArgs{Proto: "unix", Port: 5}; return a.Validate() },
		"journal unit":  func() error { a := JournalArgs{Unit: "x;y.service"}; return a.Validate() },
		"journal grep":  func() error { a := JournalArgs{Unit: "a.service", Grep: "a;b"}; return a.Validate() },
		"journal prio":  func() error { a := JournalArgs{Unit: "a.service", Priority: "loud"}; return a.Validate() },
		"capture iface": func() error { a := CaptureArgs{Iface: "-w"}; return a.Validate() },
		"capture dur":   func() error { a := CaptureArgs{Iface: "any", DurationSec: 999}; return a.Validate() },
		"capture bytes": func() error { a := CaptureArgs{Iface: "any", MaxBytes: 1 << 30}; return a.Validate() },
		"capture snap":  func() error { a := CaptureArgs{Iface: "any", SnapLen: 10}; return a.Validate() },
		"capture flt":   func() error { a := CaptureArgs{Iface: "any", Filter: "a;b"}; return a.Validate() },
		"bundle mb":     func() error { a := BundleArgs{MaxMB: 999}; return a.Validate() },
		"bundle lines":  func() error { a := BundleArgs{JournalLines: 5}; return a.Validate() },
		"purge kind":    func() error { a := PurgeArgs{Kind: "x", ID: "01J00000000000000000000000"}; return a.Validate() },
		"purge id":      func() error { a := PurgeArgs{Kind: "bundle", ID: "../../etc"}; return a.Validate() },
	}
	for n, f := range bad {
		if f() == nil {
			t.Errorf("%s accepted", n)
		}
	}
	ok := []interface{ Validate() error }{&PingArgs{Host: "h"}, &TracerouteArgs{Host: "h"}, &DigArgs{Name: "x.org"}, &DigArgs{Name: "10.0.0.1", Type: "ptr"},
		&PortArgs{Host: "h", Port: 80}, &DumpArgs{What: "addr", Iface: "eth0"}, &SocketsArgs{}, &JournalArgs{Unit: "kernel"}, &CaptureArgs{Iface: "any"}, &BundleArgs{}}
	for _, a := range ok {
		if err := a.Validate(); err != nil {
			t.Errorf("%T: %v", a, err)
		}
	}
	// unknown fields are refused by the typed decoder
	if _, err := hostjob.DecodeArgs[PingArgs]([]byte(`{"host":"h","argv":["x"]}`)); err == nil {
		t.Error("unknown field accepted")
	}
}

// Golden argv for each tool: the exact command lines that reach the program.
func TestArgvGolden(t *testing.T) {
	f := newFake()
	f.out["ping"], f.out["traceroute"], f.out["mtr"], f.out["dig"], f.out["ip"], f.out["ss"] = "ok", "ok", "ok", "ok", "ok", "ok"
	r := &Runner{Exec: f}
	ctx := context.Background()
	cases := []struct {
		name string
		run  func()
		prog string
		want []string
	}{
		{"ping", func() { a := PingArgs{Host: "10.0.0.1", Iface: "eth0", Family: 4}; _ = a.Validate(); r.Ping(ctx, a) }, "ping",
			[]string{"ping", "-n", "-c", "4", "-W", "2", "-s", "56", "-I", "eth0", "-4", "10.0.0.1"}},
		{"traceroute", func() {
			a := TracerouteArgs{Host: "example.org", Method: "tcp", MaxHops: 10}
			_ = a.Validate()
			r.Traceroute(ctx, a)
		}, "traceroute",
			[]string{"traceroute", "-n", "-q", "1", "-w", "2", "-m", "10", "-T", "example.org"}},
		{"mtr", func() { a := TracerouteArgs{Host: "example.org", Mode: "mtr"}; _ = a.Validate(); r.Traceroute(ctx, a) }, "mtr",
			[]string{"mtr", "-n", "-r", "-w", "-c", "3", "-m", "20", "example.org"}},
		{"dig", func() {
			a := DigArgs{Name: "ims.example.org", Type: "naptr", Server: "10.0.0.53", Port: 5353, TCP: true, Short: true}
			_ = a.Validate()
			r.Dig(ctx, a)
		}, "dig", []string{"dig", "+time=3", "+tries=1", "+tcp", "+short", "@10.0.0.53", "-p", "5353", "ims.example.org", "NAPTR"}},
		{"dig ptr", func() { a := DigArgs{Name: "10.0.0.1", Type: "PTR"}; _ = a.Validate(); r.Dig(ctx, a) }, "dig",
			[]string{"dig", "+time=3", "+tries=1", "-x", "10.0.0.1"}},
		{"dump", func() { a := DumpArgs{What: "route", Iface: "eth1"}; _ = a.Validate(); r.Dump(ctx, a) }, "ip",
			[]string{"ip", "-4", "route", "show", "table", "all", "dev", "eth1"}},
		{"sockets", func() {
			a := SocketsArgs{Proto: "tcp", Listening: true, Process: true, Port: 5060}
			_ = a.Validate()
			r.Sockets(ctx, a)
		}, "ss", []string{"ss", "-n", "-l", "-t", "-p", "(", "sport", "=", ":5060", "or", "dport", "=", ":5060", ")"}},
	}
	for _, c := range cases {
		c.run()
		if got := f.last(c.prog); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
}

func TestToolMissingAndExit(t *testing.T) {
	r := &Runner{Exec: newFake()}
	res := r.Ping(context.Background(), PingArgs{Host: "h", Count: 1, TimeoutSec: 1, Size: 56})
	if res.ExitCode != -1 || !strings.Contains(res.Output, "not installed") {
		t.Errorf("%+v", res)
	}
	f := newFake()
	f.out["ping"], f.exit["ping -n -c 1 -W 1 -s 56 h"] = "100% packet loss", 1
	res = (&Runner{Exec: f}).Ping(context.Background(), PingArgs{Host: "h", Count: 1, TimeoutSec: 1, Size: 56})
	if res.ExitCode != 1 || res.Output != "100% packet loss" {
		t.Errorf("%+v", res)
	}
}

func TestOutputCapTruncates(t *testing.T) {
	f := newFake()
	f.out["ss"] = strings.Repeat("x", DefaultMaxOut*2)
	res := (&Runner{Exec: f}).Sockets(context.Background(), SocketsArgs{Proto: "all"})
	if !res.Truncated || len(res.Output) > DefaultMaxOut {
		t.Errorf("truncated=%v len=%d", res.Truncated, len(res.Output))
	}
}

func TestPortTCPAndUDP(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback:", err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	port := l.Addr().(*net.TCPAddr).Port
	r := &Runner{}
	res := r.Port(context.Background(), PortArgs{Host: "127.0.0.1", Port: port, Proto: "tcp", TimeoutSec: 2})
	if res.Open == nil || !*res.Open || res.ExitCode != 0 {
		t.Errorf("tcp open: %+v", res)
	}
	l.Close()
	res = r.Port(context.Background(), PortArgs{Host: "127.0.0.1", Port: port, Proto: "tcp", TimeoutSec: 2})
	if res.Open == nil || *res.Open || !strings.Contains(res.Output, "closed") {
		t.Errorf("tcp closed: %+v", res)
	}
	// a UDP echo answers
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 64)
		for {
			n, a, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], a)
		}
	}()
	up := pc.LocalAddr().(*net.UDPAddr).Port
	res = r.Port(context.Background(), PortArgs{Host: "127.0.0.1", Port: up, Proto: "udp", TimeoutSec: 2, PayloadHex: "0102"})
	if res.Open == nil || !*res.Open || !strings.Contains(res.Output, "2 byte reply") {
		t.Errorf("udp echo: %+v", res)
	}
	pc.Close()
	res = r.Port(context.Background(), PortArgs{Host: "127.0.0.1", Port: up, Proto: "udp", TimeoutSec: 2})
	if res.Open == nil || *res.Open {
		t.Errorf("udp closed: %+v", res)
	}
}

func TestJournalAllowListAndRedaction(t *testing.T) {
	f := newFake()
	f.out["journalctl"] = "2026-01-01T00:00:00+0000 h svc[1]: db password=hunter2 ok\nmongodb://u:pw@db/x\n"
	r := &Runner{Exec: f, Units: []string{"app.service"}}
	if _, err := r.Journal(context.Background(), JournalArgs{Unit: "other.service", Lines: 5}); err == nil {
		t.Error("unit outside the allow-list accepted")
	}
	a := JournalArgs{Unit: "app.service", SinceMin: 30, Priority: "err", Grep: "fail"}
	_ = a.Validate()
	res, err := r.Journal(context.Background(), a)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"journalctl", "--no-pager", "-o", "short-iso", "-n", "200", "-u", "app.service", "--since=-30min", "-p", "err", "--grep=fail"}
	if got := f.last("journalctl"); !reflect.DeepEqual(got, want) {
		t.Errorf("argv %q", got)
	}
	if strings.Contains(res.Output, "hunter2") || strings.Contains(res.Output, ":pw@") {
		t.Errorf("secret in output: %s", res.Output)
	}
}

func TestResultFitsJobState(t *testing.T) {
	big := Result{Tool: "x", Output: strings.Repeat("a\x01", 300<<10)}
	b, err := marshalResult(big)
	if err != nil || len(b) > maxResult {
		t.Fatalf("%d %v", len(b), err)
	}
	var back Result
	if json.Unmarshal(b, &back) != nil || !back.Truncated {
		t.Error("not marked truncated")
	}
}
