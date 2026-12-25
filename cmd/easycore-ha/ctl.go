package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/ha"
	"github.com/Easy5GCore/EasyCore-HA/hactl"
	"github.com/Easy5GCore/EasyCore-HA/hanode"
)

// controlTimeout bounds one call to the controller.
const controlTimeout = 45 * time.Second

// controller is the part of hactl.Control the commands use (tests fake it).
type controller interface {
	Status(ctx context.Context) (ha.Status, bool, error)
	Switchover(ctx context.Context) (hactl.SwitchoverResult, error)
	Force(ctx context.Context, kind string, overrideRouting bool, confirm string) (hactl.SwitchoverResult, error)
	Maintenance(ctx context.Context, on bool) (ha.Status, error)
}

// newController is replaced by tests.
var newController = func() controller { return hactl.Control{} }

// cmdControl is status, switchover, maintenance, release and promote: thin
// wrappers over the controller's control socket.
func cmdControl(ctx context.Context, cmd string, args []string, stdout, stderr io.Writer) error {
	ctx, cancel := context.WithTimeout(ctx, controlTimeout)
	defer cancel()
	c := newController()
	fs := newFlags(cmd, stderr)
	switch cmd {
	case "status":
		asJSON := fs.Bool("json", false, "print the controller's status as JSON")
		if err := parse(fs, args); err != nil {
			return err
		}
		st, stale, err := c.Status(ctx)
		if err != nil {
			return err
		}
		if *asJSON {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			return enc.Encode(st)
		}
		printStatus(stdout, st, stale)
		return nil
	case "switchover":
		if err := parse(fs, args); err != nil {
			return err
		}
		r, err := c.Switchover(ctx)
		if err != nil {
			return err
		}
		return printResult(stdout, "Switchover", r)
	case "maintenance":
		reason := fs.String("reason", "", "why (shown here only; the controller does not record it)")
		// "on"/"off" may come before or after the flags.
		var word string
		var rest []string
		for _, a := range args {
			if word == "" && (a == "on" || a == "off") {
				word = a
				continue
			}
			rest = append(rest, a)
		}
		if err := parse(fs, rest); err != nil {
			return err
		}
		if word == "" {
			fmt.Fprintln(stderr, "easycore-ha maintenance: say on or off")
			return errUsage
		}
		st, err := c.Maintenance(ctx, word == "on")
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "Maintenance: %s\n", onOff(st.Maintenance))
		if *reason != "" {
			fmt.Fprintf(stdout, "Reason: %s\n", *reason)
		}
		return nil
	case "release":
		if err := parse(fs, args); err != nil {
			return err
		}
		r, err := c.Force(ctx, "release", false, "")
		if err != nil {
			return err
		}
		return printResult(stdout, "Release", r)
	case "promote":
		force := fs.Bool("force", false, "take the service over now, whatever the peer does (required)")
		override := fs.Bool("override-routing", false, "also override the routing check (needs -confirm)")
		confirm := fs.String("confirm", "", "the typed confirmation of -override-routing: \""+ha.OverrideConfirm+"\"")
		if err := parse(fs, args); err != nil {
			return err
		}
		if !*force {
			return errors.New("promote needs -force: it takes the service over without asking the peer")
		}
		if *override && *confirm != ha.OverrideConfirm {
			return fmt.Errorf("-override-routing needs -confirm %q", ha.OverrideConfirm)
		}
		r, err := c.Force(ctx, "promote", *override, *confirm)
		if err != nil {
			return err
		}
		return printResult(stdout, "Promotion", r)
	}
	return fmt.Errorf("unknown command %q", cmd)
}

func printResult(w io.Writer, what string, r hactl.SwitchoverResult) error {
	if !r.Accepted {
		fmt.Fprintf(w, "%s: Refused\nReason: %s\n", what, r.Reason)
		return fmt.Errorf("%s refused: %s", strings.ToLower(what), r.Reason)
	}
	fmt.Fprintf(w, "%s: Accepted\n", what)
	if r.Reason != "" {
		fmt.Fprintf(w, "Reason: %s\n", r.Reason)
	}
	return nil
}

// Title renders a lower-case word as Title Case ("not_reported" and
// "not reported" give "Not Reported").
func Title(s string) string {
	if s == "" {
		return "Not Reported"
	}
	words := strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == '_' || r == '-' })
	for i, w := range words {
		words[i] = strings.ToUpper(w[:1]) + strings.ToLower(w[1:])
	}
	return strings.Join(words, " ")
}

func yesNo(b bool) string {
	if b {
		return "Yes"
	}
	return "No"
}

func onOff(b bool) string {
	if b {
		return "On"
	}
	return "Off"
}

func healthWord(h ha.Health) string {
	if h.OK {
		return "Healthy"
	}
	return "Unhealthy"
}

func guardWord(g string) string {
	switch g {
	case "on", "off":
		return Title(g)
	case "partial":
		return "Partial"
	}
	return "Not Reported"
}

func ago(t time.Time, now time.Time) string {
	if t.IsZero() {
		return "Never"
	}
	d := now.Sub(t).Round(time.Second)
	if d < 0 {
		d = 0
	}
	return d.String() + " Ago"
}

// printStatus writes the human status: "Label: Value", Title Case values.
func printStatus(w io.Writer, st ha.Status, stale bool) {
	now := time.Now()
	p := func(label, value string) { fmt.Fprintf(w, "%s: %s\n", label, value) }
	p("Node", strings.ToUpper(st.Node))
	p("Role", Title(string(st.Role)))
	p("Status", map[bool]string{true: "Stale", false: "Current"}[stale])
	p("Updated", ago(st.Updated, now))
	p("Term", fmt.Sprint(st.Term))
	p("Floating Cost", fmt.Sprint(st.Cost))
	p("Maintenance", onOff(st.Maintenance))
	p("Isolated", yesNo(st.Isolated))
	p("Eligible To Take Over", yesNo(st.Eligible))
	if st.NotEligible != "" {
		p("Not Eligible Because", st.NotEligible)
	}
	p("Health", healthWord(st.Health))
	if len(st.Health.Failing) > 0 {
		p("Failing Checks", strings.Join(st.Health.Failing, ", "))
	}
	if st.Health.Detail != "" {
		p("Health Detail", st.Health.Detail)
	}
	p("Egress Guard", guardWord(st.Health.Guard))
	for _, img := range st.Health.MissingImages {
		p("Image Missing", img)
	}
	for _, inv := range st.Health.Invariants {
		p("Invariant Broken", inv)
	}
	p("Data Term", fmt.Sprint(st.DataTerm))
	p("Served Term", fmt.Sprint(st.ServedTerm))
	r := st.Routing
	p("Routing Known", yesNo(r.Known))
	p("Attached To Upstream", yesNo(r.Attached))
	p("Exclusive Holder", yesNo(r.Exclusive))
	if len(r.Local) > 0 {
		p("Floating Addresses Here", strings.Join(r.Local, ", "))
	}
	if len(r.Foreign) > 0 {
		p("Other Routers Announcing Them", strings.Join(r.Foreign, ", "))
	}
	pv := st.Peer
	p("Peer Node", strings.ToUpper(pv.Node))
	p("Peer Role", Title(string(pv.Role)))
	p("Peer Lost", yesNo(pv.Lost))
	p("Peer Seen On Pair Link", ago(pv.SeenLink, now))
	p("Peer Seen On Management", ago(pv.SeenMgmt, now))
	p("Peer Health", healthWord(pv.Health))
	p("Peer Identity Matches", yesNo(pv.IdentityOK))
	p("Peer Files Caught Up", yesNo(pv.CaughtUp))
	if st.Unseeded {
		p("Seeded", "No")
	}
	if st.Action != nil {
		p("Action In Progress", Title(st.Action.Kind))
		p("Action Reason", st.Action.Reason)
	}
	if t := st.LastTransition; !t.At.IsZero() {
		p("Last Transition", fmt.Sprintf("%s To %s, %s", Title(string(t.From)), Title(string(t.To)), ago(t.At, now)))
		p("Transition Reason", t.Reason)
	}
	if st.Detail != "" {
		p("Detail", st.Detail)
	}
	p("Watchdog", map[bool]string{true: "Feeding", false: "Not Feeding"}[st.Watchdog.Feeding])
	for _, a := range st.Alerts {
		p("Alert ("+Title(a.Level)+")", a.Text)
	}
}

// nodeFor is used by check: the node identity if there is one.
func nodeFor(path string) (hanode.Node, bool, error) {
	n, err := hanode.Load(path)
	if errors.Is(err, hanode.ErrNotPaired) {
		return hanode.Node{}, false, nil
	}
	return n, err == nil, err
}
