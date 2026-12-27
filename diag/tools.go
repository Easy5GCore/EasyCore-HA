package diag

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Result is what a tool run reports. It is the job result of the diag kinds, so it stays small
// (the job state file is capped); the capture and the bundle report their file instead.
type Result struct {
	Tool       string   `json:"tool"`
	Command    []string `json:"command,omitempty"`
	ExitCode   int      `json:"exit_code"`
	Output     string   `json:"output"`
	Truncated  bool     `json:"truncated,omitempty"`
	DurationMS int64    `json:"duration_ms"`
	// Open and RTTMS are set by the port check.
	Open  *bool   `json:"open,omitempty"`
	RTTMS float64 `json:"rtt_ms,omitempty"`
}

// Runner runs the tools. The zero value uses the real Exec and net.Dialer.
type Runner struct {
	Exec Exec
	// Dial opens the port-check connection; nil uses net.Dialer.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// Redact masks the output of tools that may carry secrets (the journal).
	Redact Redactor
	// Units is the journal allow-list.
	Units []string
}

func (r *Runner) exec() Exec {
	if r.Exec != nil {
		return r.Exec
	}
	return SysExec{}
}

// run executes argv under a time limit and builds the Result.
func (r *Runner) run(ctx context.Context, tool string, argv []string, limit time.Duration, maxOut int) Result {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	start := time.Now()
	res := r.exec().Run(ctx, argv, ExecOpts{MaxOut: maxOut})
	out := Result{Tool: tool, Command: argv, ExitCode: res.ExitCode, Truncated: res.Truncated,
		DurationMS: time.Since(start).Milliseconds(), Output: strings.ToValidUTF8(string(res.Out), "?")}
	if res.Err != nil {
		switch {
		case errors.Is(res.Err, context.DeadlineExceeded):
			out.Output += "\n[stopped: the time limit of " + limit.String() + " was reached]"
		case errors.Is(res.Err, context.Canceled):
			out.Output += "\n[stopped: canceled]"
		default:
			out.Output += res.Err.Error()
		}
	}
	return out
}

// ---------------------------------------------------------------- ping

// PingArgs are the arguments of diag.ping.
type PingArgs struct {
	Host       string `json:"host"`
	Count      int    `json:"count,omitempty"`       // 1 to 20, default 4
	TimeoutSec int    `json:"timeout_sec,omitempty"` // wait per reply, 1 to 5, default 2
	Size       int    `json:"size,omitempty"`        // payload bytes, 0 to 1472, default 56
	Iface      string `json:"iface,omitempty"`
	Family     int    `json:"family,omitempty"` // 0, 4 or 6
}

func (a *PingArgs) Validate() error {
	if err := ValidHost(a.Host); err != nil {
		return err
	}
	if a.Count == 0 {
		a.Count = 4
	}
	if a.TimeoutSec == 0 {
		a.TimeoutSec = 2
	}
	if a.Size == 0 {
		a.Size = 56
	}
	if err := inRange("count", a.Count, 1, 20); err != nil {
		return err
	}
	if err := inRange("timeout_sec", a.TimeoutSec, 1, 5); err != nil {
		return err
	}
	if err := inRange("size", a.Size, 0, 1472); err != nil {
		return err
	}
	if a.Iface != "" {
		if err := ValidIface(a.Iface); err != nil {
			return err
		}
	}
	return checkFamily(a.Family)
}

func checkFamily(f int) error {
	if f != 0 && f != 4 && f != 6 {
		return errors.New("family must be 4 or 6 when given")
	}
	return nil
}

func famFlag(f int) []string {
	if f == 4 || f == 6 {
		return []string{"-" + strconv.Itoa(f)}
	}
	return nil
}

// Ping runs ping.
func (r *Runner) Ping(ctx context.Context, a PingArgs) Result {
	argv := []string{"ping", "-n", "-c", strconv.Itoa(a.Count), "-W", strconv.Itoa(a.TimeoutSec), "-s", strconv.Itoa(a.Size)}
	if a.Iface != "" {
		argv = append(argv, "-I", a.Iface)
	}
	argv = append(argv, famFlag(a.Family)...)
	argv = append(argv, a.Host)
	return r.run(ctx, "ping", argv, time.Duration(a.Count*(a.TimeoutSec+1)+5)*time.Second, 0)
}

// ---------------------------------------------------------------- traceroute and mtr

// TracerouteArgs are the arguments of diag.traceroute.
type TracerouteArgs struct {
	Host    string `json:"host"`
	Mode    string `json:"mode,omitempty"`     // traceroute (default) or mtr
	Method  string `json:"method,omitempty"`   // traceroute only: udp (default), icmp or tcp
	MaxHops int    `json:"max_hops,omitempty"` // 1 to 30, default 20
	Count   int    `json:"count,omitempty"`    // mtr only: cycles, 1 to 10, default 3
	Family  int    `json:"family,omitempty"`
}

func (a *TracerouteArgs) Validate() error {
	if err := ValidHost(a.Host); err != nil {
		return err
	}
	if a.Mode == "" {
		a.Mode = "traceroute"
	}
	if a.Mode != "traceroute" && a.Mode != "mtr" {
		return errors.New("mode must be traceroute or mtr")
	}
	if a.Method == "" {
		a.Method = "udp"
	}
	if a.Method != "udp" && a.Method != "icmp" && a.Method != "tcp" {
		return errors.New("method must be udp, icmp or tcp")
	}
	if a.MaxHops == 0 {
		a.MaxHops = 20
	}
	if a.Count == 0 {
		a.Count = 3
	}
	if err := inRange("max_hops", a.MaxHops, 1, 30); err != nil {
		return err
	}
	if err := inRange("count", a.Count, 1, 10); err != nil {
		return err
	}
	return checkFamily(a.Family)
}

// Traceroute runs traceroute or mtr.
func (r *Runner) Traceroute(ctx context.Context, a TracerouteArgs) Result {
	if a.Mode == "mtr" {
		argv := append([]string{"mtr", "-n", "-r", "-w", "-c", strconv.Itoa(a.Count), "-m", strconv.Itoa(a.MaxHops)}, famFlag(a.Family)...)
		return r.run(ctx, "mtr", append(argv, a.Host), time.Duration(a.Count*a.MaxHops/2+15)*time.Second, 0)
	}
	argv := []string{"traceroute", "-n", "-q", "1", "-w", "2", "-m", strconv.Itoa(a.MaxHops)}
	switch a.Method {
	case "icmp":
		argv = append(argv, "-I")
	case "tcp":
		argv = append(argv, "-T")
	}
	argv = append(argv, famFlag(a.Family)...)
	return r.run(ctx, "traceroute", append(argv, a.Host), time.Duration(a.MaxHops*3+10)*time.Second, 0)
}

// ---------------------------------------------------------------- dig

// DigArgs are the arguments of diag.dig.
type DigArgs struct {
	Name       string `json:"name"`
	Type       string `json:"type,omitempty"`   // default A; PTR takes an address
	Server     string `json:"server,omitempty"` // an IP address; empty uses the node's resolvers
	Port       int    `json:"port,omitempty"`
	TCP        bool   `json:"tcp,omitempty"`
	Short      bool   `json:"short,omitempty"`
	TimeoutSec int    `json:"timeout_sec,omitempty"` // 1 to 10, default 3
}

// DigTypes are the record types dig may ask for.
var DigTypes = []string{"A", "AAAA", "ANY", "CAA", "CNAME", "DNSKEY", "DS", "MX", "NAPTR", "NS", "PTR", "SOA", "SRV", "TXT"}

func (a *DigArgs) Validate() error {
	if a.Type == "" {
		a.Type = "A"
	}
	a.Type = strings.ToUpper(a.Type)
	ok := false
	for _, t := range DigTypes {
		ok = ok || t == a.Type
	}
	if !ok {
		return fmt.Errorf("record type must be one of %s", strings.Join(DigTypes, ", "))
	}
	if err := ValidHost(a.Name); err != nil {
		return err
	}
	if a.Type == "PTR" {
		if err := ValidIP(a.Name); err != nil {
			return errors.New("a PTR lookup takes an IP address")
		}
	}
	if a.Server != "" {
		if err := ValidIP(a.Server); err != nil {
			return err
		}
	}
	if a.Port != 0 {
		if err := inRange("port", a.Port, 1, 65535); err != nil {
			return err
		}
	}
	if a.TimeoutSec == 0 {
		a.TimeoutSec = 3
	}
	return inRange("timeout_sec", a.TimeoutSec, 1, 10)
}

// Dig runs dig.
func (r *Runner) Dig(ctx context.Context, a DigArgs) Result {
	argv := []string{"dig", "+time=" + strconv.Itoa(a.TimeoutSec), "+tries=1"}
	if a.TCP {
		argv = append(argv, "+tcp")
	}
	if a.Short {
		argv = append(argv, "+short")
	}
	if a.Server != "" {
		argv = append(argv, "@"+a.Server)
	}
	if a.Port != 0 {
		argv = append(argv, "-p", strconv.Itoa(a.Port))
	}
	if a.Type == "PTR" {
		argv = append(argv, "-x", a.Name)
	} else {
		argv = append(argv, a.Name, a.Type)
	}
	return r.run(ctx, "dig", argv, time.Duration(a.TimeoutSec+5)*time.Second, 0)
}

// ---------------------------------------------------------------- port check

// PortArgs are the arguments of diag.port.
type PortArgs struct {
	Host       string `json:"host"`
	Port       int    `json:"port"`
	Proto      string `json:"proto,omitempty"`       // tcp (default) or udp
	TimeoutSec int    `json:"timeout_sec,omitempty"` // 1 to 10, default 3
	// PayloadHex is the datagram a UDP check sends (up to 64 bytes); empty sends one zero byte.
	PayloadHex string `json:"payload_hex,omitempty"`
}

func (a *PortArgs) Validate() error {
	if err := ValidHost(a.Host); err != nil {
		return err
	}
	if err := inRange("port", a.Port, 1, 65535); err != nil {
		return err
	}
	if a.Proto == "" {
		a.Proto = "tcp"
	}
	if a.Proto != "tcp" && a.Proto != "udp" {
		return errors.New("proto must be tcp or udp")
	}
	if a.TimeoutSec == 0 {
		a.TimeoutSec = 3
	}
	if err := inRange("timeout_sec", a.TimeoutSec, 1, 10); err != nil {
		return err
	}
	if a.PayloadHex != "" {
		if a.Proto != "udp" {
			return errors.New("a payload is for a UDP check")
		}
		if _, err := hexBytes(a.PayloadHex, 64); err != nil {
			return err
		}
	}
	return nil
}

func hexBytes(s string, max int) ([]byte, error) {
	if len(s)%2 != 0 || len(s) > 2*max {
		return nil, fmt.Errorf("the payload is hex, an even number of digits, at most %d bytes", max)
	}
	out := make([]byte, len(s)/2)
	for i := range out {
		v, err := strconv.ParseUint(s[2*i:2*i+2], 16, 8)
		if err != nil {
			return nil, errors.New("the payload is not hex")
		}
		out[i] = byte(v)
	}
	return out, nil
}

// Port checks that a TCP port accepts a connection, or that a UDP port answers (or at least is not
// refused). A UDP port that stays silent is "open|filtered": UDP cannot tell the two apart.
func (r *Runner) Port(ctx context.Context, a PortArgs) Result {
	limit := time.Duration(a.TimeoutSec) * time.Second
	ctx, cancel := context.WithTimeout(ctx, limit+2*time.Second)
	defer cancel()
	dial := r.Dial
	if dial == nil {
		d := net.Dialer{Timeout: limit}
		dial = d.DialContext
	}
	target := net.JoinHostPort(a.Host, strconv.Itoa(a.Port))
	res := Result{Tool: "port", Command: []string{a.Proto, target}}
	start := time.Now()
	conn, err := dial(ctx, a.Proto, target)
	open := false
	switch {
	case err != nil:
		res.ExitCode, res.Output = 1, fmt.Sprintf("%s %s: %s", a.Proto, target, portErr(err))
	case a.Proto == "tcp":
		_ = conn.Close()
		open = true
		res.Output = fmt.Sprintf("tcp %s: open", target)
	default:
		open, res.Output = udpProbe(conn, a, limit)
		if open {
			res.Output = "udp " + target + ": " + res.Output
		} else {
			res.ExitCode, res.Output = 1, "udp "+target+": "+res.Output
		}
	}
	rtt := time.Since(start)
	res.DurationMS, res.RTTMS = rtt.Milliseconds(), float64(rtt.Microseconds())/1000
	res.Open = &open
	return res
}

func udpProbe(conn net.Conn, a PortArgs, limit time.Duration) (bool, string) {
	defer conn.Close()
	payload := []byte{0}
	if a.PayloadHex != "" {
		payload, _ = hexBytes(a.PayloadHex, 64)
	}
	_ = conn.SetDeadline(time.Now().Add(limit))
	if _, err := conn.Write(payload); err != nil {
		return false, portErr(err)
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	switch {
	case err == nil:
		return true, fmt.Sprintf("open, %d byte reply", n)
	case errors.Is(err, syscall.ECONNREFUSED):
		return false, "closed (port unreachable)"
	default:
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return true, "open|filtered (no answer within " + limit.String() + "; UDP cannot tell the two apart)"
		}
		return false, portErr(err)
	}
}

func portErr(err error) string {
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return "closed (connection refused)"
	case errors.Is(err, context.DeadlineExceeded):
		return "no answer (timed out)"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "no answer (timed out)"
	}
	return "failed: " + err.Error()
}

// ---------------------------------------------------------------- dumps

// DumpWhat names a network dump.
var DumpWhat = []string{"addr", "link", "route", "route6", "rule", "neigh", "sockets-summary"}

// DumpArgs are the arguments of diag.dump.
type DumpArgs struct {
	What  string `json:"what"`
	Iface string `json:"iface,omitempty"` // addr, link, route and neigh only
}

func (a *DumpArgs) Validate() error {
	ok := false
	for _, w := range DumpWhat {
		ok = ok || w == a.What
	}
	if !ok {
		return fmt.Errorf("what must be one of %s", strings.Join(DumpWhat, ", "))
	}
	if a.Iface != "" {
		if err := ValidIface(a.Iface); err != nil {
			return err
		}
		if a.What == "rule" || a.What == "sockets-summary" {
			return errors.New("an interface does not apply to " + a.What)
		}
	}
	return nil
}

// Dump runs the matching ip or ss command (the rule dump runs it for both families).
func (r *Runner) Dump(ctx context.Context, a DumpArgs) Result {
	dev := func(argv []string) []string {
		if a.Iface != "" {
			return append(argv, "dev", a.Iface)
		}
		return argv
	}
	var cmds [][]string
	switch a.What {
	case "addr":
		cmds = [][]string{dev([]string{"ip", "-d", "addr", "show"})}
	case "link":
		cmds = [][]string{dev([]string{"ip", "-s", "-d", "link", "show"})}
	case "route":
		cmds = [][]string{dev([]string{"ip", "-4", "route", "show", "table", "all"})}
	case "route6":
		cmds = [][]string{dev([]string{"ip", "-6", "route", "show", "table", "all"})}
	case "rule":
		cmds = [][]string{{"ip", "-4", "rule", "show"}, {"ip", "-6", "rule", "show"}}
	case "neigh":
		cmds = [][]string{dev([]string{"ip", "neigh", "show"})}
	default:
		cmds = [][]string{{"ss", "-s"}}
	}
	res := Result{Tool: "dump:" + a.What}
	for i, c := range cmds {
		one := r.run(ctx, res.Tool, c, 20*time.Second, DefaultMaxOut)
		res.Command = append(res.Command, strings.Join(c, " "))
		if i > 0 {
			res.Output += "\n"
		}
		res.Output += one.Output
		res.Truncated = res.Truncated || one.Truncated
		res.DurationMS += one.DurationMS
		if one.ExitCode != 0 {
			res.ExitCode = one.ExitCode
		}
	}
	return res
}

// ---------------------------------------------------------------- sockets

// SocketsArgs are the arguments of diag.sockets.
type SocketsArgs struct {
	Proto     string `json:"proto,omitempty"` // all (default), tcp, udp, sctp, unix or raw
	Listening bool   `json:"listening,omitempty"`
	Process   bool   `json:"process,omitempty"`
	Port      int    `json:"port,omitempty"` // only sockets with this local or remote port
}

func (a *SocketsArgs) Validate() error {
	switch a.Proto {
	case "":
		a.Proto = "all"
	case "all", "tcp", "udp", "sctp", "unix", "raw":
	default:
		return errors.New("proto must be all, tcp, udp, sctp, unix or raw")
	}
	if a.Port != 0 {
		if a.Proto == "unix" {
			return errors.New("a port does not apply to unix sockets")
		}
		return inRange("port", a.Port, 1, 65535)
	}
	return nil
}

// Sockets runs ss.
func (r *Runner) Sockets(ctx context.Context, a SocketsArgs) Result {
	argv := []string{"ss", "-n", "-a"}
	if a.Listening {
		argv[2] = "-l"
	}
	switch a.Proto {
	case "tcp":
		argv = append(argv, "-t")
	case "udp":
		argv = append(argv, "-u")
	case "sctp":
		argv = append(argv, "--sctp")
	case "unix":
		argv = append(argv, "-x")
	case "raw":
		argv = append(argv, "-w")
	}
	if a.Process {
		argv = append(argv, "-p")
	}
	if a.Port != 0 {
		p := ":" + strconv.Itoa(a.Port)
		argv = append(argv, "(", "sport", "=", p, "or", "dport", "=", p, ")")
	}
	return r.run(ctx, "sockets", argv, 20*time.Second, DefaultMaxOut)
}
