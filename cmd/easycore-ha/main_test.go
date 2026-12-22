package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/ha"
	"github.com/Easy5GCore/EasyCore-HA/hactl"
	"github.com/Easy5GCore/EasyCore-HA/hanode"
)

func TestMain(m *testing.M) {
	if err := hanode.Configure(product); err != nil {
		panic(err)
	}
	os.Exit(m.Run())
}

const goodKey = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n"

func initArgs(dir string, extra ...string) []string {
	return append([]string{"init", "-node", "b", "-hostname", "epdg-b", "-management", "192.0.2.12", "-transit", "198.51.100.12",
		"-loopback", "203.0.113.12", "-link", "203.0.113.2", "-upstream-rid", "198.51.100.1",
		"-peer-hostname", "epdg-a", "-peer-management", "192.0.2.11", "-peer-transit", "198.51.100.11", "-peer-loopback", "203.0.113.11", "-peer-link", "203.0.113.1",
		"-node-file", filepath.Join(dir, "etc/epdg/node.yaml"), "-key-file", filepath.Join(dir, "etc/epdg/ha/pair.key")}, extra...)
}

func run(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := execute(t.Context(), args, strings.NewReader(stdin), &out, &errb)
	return code, out.String(), errb.String()
}

func TestInitWritesIdentityAndKey(t *testing.T) {
	dir := t.TempDir()
	code, out, errs := run(t, goodKey, initArgs(dir)...)
	if code != 0 {
		t.Fatalf("%d %s", code, errs)
	}
	if !strings.Contains(out, "Node: B") || !strings.Contains(out, "Peer: A") {
		t.Errorf("%s", out)
	}
	nf, kf := filepath.Join(dir, "etc/epdg/node.yaml"), filepath.Join(dir, "etc/epdg/ha/pair.key")
	if st, _ := os.Stat(nf); st.Mode().Perm() != 0o640 {
		t.Errorf("node file mode %v", st.Mode())
	}
	if st, _ := os.Stat(kf); st.Mode().Perm() != 0o600 {
		t.Errorf("key file mode %v", st.Mode())
	}
	n, err := hanode.Load(nf)
	if err != nil || n.ID != hanode.B || n.Peer.ID != hanode.A || n.Hostname != "epdg-b" || n.Link.String() != "203.0.113.2" || n.Peer.Link.String() != "203.0.113.1" || n.UpstreamRID.String() != "198.51.100.1" {
		t.Fatalf("%+v %v", n, err)
	}
	key, err := ha.LoadPairKey(kf)
	if err != nil || len(key) != 32 || key[0] != 0 || key[31] != 0xff {
		t.Fatalf("%x %v", key, err)
	}
	// Refuses to overwrite either, until -force.
	if code, _, errs := run(t, goodKey, initArgs(dir)...); code == 0 || !strings.Contains(errs, "not overwriting") {
		t.Errorf("overwrote: %d %s", code, errs)
	}
	if code, _, errs := run(t, goodKey, initArgs(dir, "-force")...); code != 0 {
		t.Errorf("-force: %d %s", code, errs)
	}
	// Only the node identity existing is also refused.
	os.Remove(kf)
	if code, _, _ := run(t, goodKey, initArgs(dir)...); code == 0 {
		t.Error("overwrote the node identity")
	}
}

func TestInitRejectsBadInput(t *testing.T) {
	dir := t.TempDir()
	for name, stdin := range map[string]string{"short key": "abcd\n", "not hex": strings.Repeat("zz", 32) + "\n", "empty": ""} {
		if code, _, _ := run(t, stdin, initArgs(dir)...); code == 0 {
			t.Errorf("%s accepted", name)
		}
	}
	bad := initArgs(dir)
	for i, a := range bad {
		if a == "b" {
			bad[i] = "c"
		}
	}
	if code, _, errs := run(t, goodKey, bad...); code == 0 || !strings.Contains(errs, "want a or b") {
		t.Errorf("%d %s", code, errs)
	}
	if code, _, _ := run(t, goodKey, append(initArgs(dir), "-link", "not-an-ip")...); code == 0 {
		t.Error("bad address accepted")
	}
	same := initArgs(dir, "-peer-transit", "198.51.100.12")
	if code, _, _ := run(t, goodKey, same...); code == 0 {
		t.Error("shared address accepted")
	}
	if _, err := os.Stat(filepath.Join(dir, "etc/epdg/node.yaml")); err == nil {
		t.Error("a failed init wrote the node identity")
	}
}

const checkYAML = `
floating: {link: svc0, addresses: [198.51.100.30/32]}
routes: [{to: 203.0.113.0/24, via: 192.0.2.1, dev: ens19, src: 198.51.100.30}]
units: [{name: epdg-main.service, listen: ["udp 198.51.100.30:500"], xdp: [ens19]}]
slice: epdgha.slice
status_url: http://198.51.100.30:8080/api/v1/status
sync: {paths: [/etc/default/easycore-epdg]}
`

func TestCheck(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "epdg.yaml")
	os.WriteFile(cfg, []byte(checkYAML), 0o644)
	code, out, errs := run(t, "", "check", "-config", cfg, "-node", filepath.Join(dir, "missing.yaml"))
	if code != 0 {
		t.Fatalf("%d %s", code, errs)
	}
	for _, w := range []string{"Configuration: " + cfg + " Is Valid", "Not Found (A Single Node", "Floating Addresses: 198.51.100.30/32 On svc0", "epdg-ha-active.target", "/sys/fs/cgroup/epdgha.slice/cgroup.kill"} {
		if !strings.Contains(out, w) {
			t.Errorf("output lacks %q:\n%s", w, out)
		}
	}
	if strings.Contains(out, " · ") {
		t.Error("separator in output")
	}
	os.WriteFile(cfg, []byte(strings.Replace(checkYAML, "epdgha.slice", "bad", 1)), 0o644)
	if code, _, _ := run(t, "", "check", "-config", cfg); code == 0 {
		t.Error("an invalid configuration passed")
	}
	// With a node identity.
	run(t, goodKey, initArgs(dir)...)
	os.WriteFile(cfg, []byte(checkYAML), 0o644)
	_, out, _ = run(t, "", "check", "-config", cfg, "-node", filepath.Join(dir, "etc/epdg/node.yaml"))
	if !strings.Contains(out, "Is Valid (Node B, Peer A)") {
		t.Errorf("%s", out)
	}
}

func TestRunSingleNodeExitsZero(t *testing.T) {
	dir := t.TempDir()
	code, _, errs := run(t, "", "run", "-node", filepath.Join(dir, "none.yaml"), "-config", filepath.Join(dir, "none-either.yaml"))
	if code != 0 || !strings.Contains(errs, "single node") {
		t.Errorf("%d %s", code, errs)
	}
}

func TestRunRefusesAMissingKey(t *testing.T) {
	dir := t.TempDir()
	run(t, goodKey, initArgs(dir)...)
	code, _, errs := run(t, "", "run", "-node", filepath.Join(dir, "etc/epdg/node.yaml"), "-key", filepath.Join(dir, "nokey"), "-config", filepath.Join(dir, "x"))
	if code != 1 || !strings.Contains(errs, "pair key") {
		t.Errorf("%d %s", code, errs)
	}
}

type fakeCtl struct {
	status    ha.Status
	stale     bool
	result    hactl.SwitchoverResult
	err       error
	forced    []string
	override  bool
	confirm   string
	maintOn   *bool
	maintBack ha.Status
}

func (f *fakeCtl) Status(context.Context) (ha.Status, bool, error) { return f.status, f.stale, f.err }
func (f *fakeCtl) Switchover(context.Context) (hactl.SwitchoverResult, error) {
	return f.result, f.err
}
func (f *fakeCtl) Force(_ context.Context, kind string, o bool, c string) (hactl.SwitchoverResult, error) {
	f.forced, f.override, f.confirm = append(f.forced, kind), o, c
	return f.result, f.err
}
func (f *fakeCtl) Maintenance(_ context.Context, on bool) (ha.Status, error) {
	f.maintOn = &on
	return ha.Status{Maintenance: on}, f.err
}

func withCtl(t *testing.T, f *fakeCtl) {
	t.Helper()
	old := newController
	newController = func() controller { return f }
	t.Cleanup(func() { newController = old })
}

func TestStatusWordsAreTitleCase(t *testing.T) {
	now := time.Now()
	f := &fakeCtl{status: ha.Status{Node: "a", Role: ha.RoleActive, Term: 7, Cost: 59993, Updated: now, Maintenance: false,
		Health:         ha.Health{OK: false, Failing: []string{"epdg-main.service", "xdp ens19"}},
		Peer:           ha.PeerView{Node: "b", Role: ha.RoleStandby, CaughtUp: true, IdentityOK: true, Health: ha.Health{OK: true}},
		Routing:        ha.RoutingStatus{Known: true, Attached: true, Exclusive: true, Local: []string{"198.51.100.30"}},
		LastTransition: ha.Transition{From: ha.RolePromoting, To: ha.RoleActive, At: now.Add(-time.Minute), Reason: "no peer"}}}
	withCtl(t, f)
	code, out, errs := run(t, "", "status")
	if code != 0 {
		t.Fatalf("%d %s", code, errs)
	}
	for _, w := range []string{"Node: A", "Role: Active", "Status: Current", "Floating Cost: 59993", "Maintenance: Off", "Health: Unhealthy",
		"Failing Checks: epdg-main.service, xdp ens19", "Egress Guard: Not Reported", "Peer Role: Standby", "Peer Files Caught Up: Yes",
		"Last Transition: Promoting To Active, 1m0s Ago", "Floating Addresses Here: 198.51.100.30"} {
		if !strings.Contains(out, w) {
			t.Errorf("status lacks %q:\n%s", w, out)
		}
	}
	if strings.Contains(out, " · ") || strings.Contains(out, "true") || strings.Contains(out, "false") {
		t.Errorf("raw values in the output:\n%s", out)
	}
	code, out, _ = run(t, "", "status", "-json")
	if code != 0 || !strings.Contains(out, `"role": "active"`) {
		t.Errorf("%d %s", code, out)
	}
	f.err = hactl.ErrNoController
	if code, _, errs := run(t, "", "status"); code != 1 || !strings.Contains(errs, "not running") {
		t.Errorf("%d %s", code, errs)
	}
}

func TestControlCommands(t *testing.T) {
	f := &fakeCtl{result: hactl.SwitchoverResult{Accepted: true, Reason: "the peer is eligible"}}
	withCtl(t, f)
	if code, out, _ := run(t, "", "switchover"); code != 0 || !strings.Contains(out, "Switchover: Accepted") {
		t.Errorf("%d %s", code, out)
	}
	if code, out, _ := run(t, "", "release"); code != 0 || !strings.Contains(out, "Release: Accepted") || f.forced[0] != "release" {
		t.Errorf("%d %s %v", code, out, f.forced)
	}
	// promote needs -force.
	if code, _, errs := run(t, "", "promote"); code != 1 || !strings.Contains(errs, "needs -force") || len(f.forced) != 1 {
		t.Errorf("%d %s", code, errs)
	}
	if code, out, _ := run(t, "", "promote", "--force"); code != 0 || !strings.Contains(out, "Promotion: Accepted") || f.forced[1] != "promote" || f.override {
		t.Errorf("%d %s", code, out)
	}
	if code, _, errs := run(t, "", "promote", "-force", "-override-routing"); code != 1 || !strings.Contains(errs, "-confirm") {
		t.Errorf("%d %s", code, errs)
	}
	if code, _, _ := run(t, "", "promote", "-force", "-override-routing", "-confirm", ha.OverrideConfirm); code != 0 || !f.override || f.confirm != ha.OverrideConfirm {
		t.Error("override not passed")
	}
	// maintenance
	if code, out, _ := run(t, "", "maintenance", "on", "-reason", "window"); code != 0 || !strings.Contains(out, "Maintenance: On") || !strings.Contains(out, "Reason: window") || !*f.maintOn {
		t.Errorf("%d %s", code, out)
	}
	if code, out, _ := run(t, "", "maintenance", "-reason", "done", "off"); code != 0 || !strings.Contains(out, "Maintenance: Off") || *f.maintOn {
		t.Errorf("%d %s", code, out)
	}
	if code, _, _ := run(t, "", "maintenance"); code != 2 {
		t.Errorf("exit %d", code)
	}
	// A refusal exits non-zero.
	f.result = hactl.SwitchoverResult{Reason: "the peer is not eligible"}
	if code, out, _ := run(t, "", "switchover"); code != 1 || !strings.Contains(out, "Switchover: Refused") {
		t.Errorf("%d %s", code, out)
	}
	f.err = errors.New("boom")
	if code, _, _ := run(t, "", "release"); code != 1 {
		t.Error("an error exited 0")
	}
}

func TestUsage(t *testing.T) {
	if code, _, _ := run(t, ""); code != 2 {
		t.Error("no command")
	}
	if code, _, errs := run(t, "", "bogus"); code != 2 || !strings.Contains(errs, "unknown command") {
		t.Errorf("%d %s", code, errs)
	}
	if code, out, _ := run(t, "", "version"); code != 0 || !strings.Contains(out, "easycore-ha") {
		t.Error("version")
	}
	if code, _, _ := run(t, "", "status", "extra"); code != 2 {
		t.Error("a stray argument was accepted")
	}
	if Title("not_reported") != "Not Reported" || Title("") != "Not Reported" || Title("fault") != "Fault" {
		t.Error("Title")
	}
}
