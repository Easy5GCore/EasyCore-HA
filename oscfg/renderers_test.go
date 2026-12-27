package oscfg

import (
	"strings"
	"testing"
)

var base = []BaseRule{
	{Rule: Rule{Name: "web", Proto: "tcp", Ports: []string{"8443"}}, Management: true},
	{Rule: Rule{Name: "ssh", Proto: "tcp", Ports: []string{"22"}}, Management: true},
	{Rule: Rule{Name: "ospf", Proto: "ospf"}},
}

func render(t *testing.T, f Firewall) string {
	t.Helper()
	files, err := f.Render(base)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, x := range files {
		b.WriteString("=== " + x.Path + "\n" + x.Content)
	}
	return b.String()
}

func TestFirewallGolden(t *testing.T) {
	golden(t, "firewall_off", render(t, Firewall{Mode: FirewallOff}))
	golden(t, "firewall_appliance", render(t, Firewall{Mode: FirewallAppliance, Open: []Rule{{Name: "ntp", Proto: "udp", Ports: []string{"123"}, From: []string{"192.0.2.0/24"}}}}))
	golden(t, "firewall_scoped", render(t, Firewall{Mode: FirewallScoped, ManagementFrom: []string{"192.0.2.0/24", "2001:db8::/32"}, Open: []Rule{{Proto: "icmp"}}}))
}

func TestFirewallRefusals(t *testing.T) {
	for name, f := range map[string]Firewall{
		"scoped without networks": {Mode: FirewallScoped},
		"bad mode":                {Mode: "x"},
		"bad port":                {Mode: FirewallAppliance, Open: []Rule{{Proto: "tcp", Ports: []string{"70000"}}}},
		"ports on esp":            {Mode: FirewallAppliance, Open: []Rule{{Proto: "esp", Ports: []string{"1"}}}},
		"bad net":                 {Mode: FirewallAppliance, Open: []Rule{{Proto: "udp", Ports: []string{"1"}, From: []string{"1.2.3.4"}}}},
		"injection":               {Mode: FirewallAppliance, Open: []Rule{{Name: "a\"; drop", Proto: "icmp"}}},
	} {
		if f.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSysctlGolden(t *testing.T) {
	f, err := Sysctl{Values: map[string]string{"net.core.rmem_max": "26214400", "vm.swappiness": "10", "net.ipv4.ip_forward": "1"}}.Render()
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "sysctl", f.Content)
	for _, k := range []string{"kernel.core_pattern", "kernel.usermodehelper.x", "foo.bar", "net.x\nkernel.y"} {
		if (Sysctl{Values: map[string]string{k: "1"}}).Validate() == nil {
			t.Errorf("%q accepted", k)
		}
	}
	if (Sysctl{Values: map[string]string{"vm.swappiness": "1\nkernel.x=1"}}).Validate() == nil {
		t.Error("a value with a line break accepted")
	}
}

func TestSwapAndGrow(t *testing.T) {
	var b strings.Builder
	for _, c := range []struct {
		s   Swap
		cur int
	}{{Swap{Enabled: true, SizeMB: 2048}, 0}, {Swap{Enabled: true, SizeMB: 4096}, 2048}, {Swap{}, 2048}, {Swap{Enabled: true, SizeMB: 2048}, 2048}} {
		cmds, err := c.s.Plan(c.cur)
		if err != nil {
			t.Fatal(err)
		}
		b.WriteString("--\n")
		for _, x := range cmds {
			b.WriteString(strings.Join(x.Argv, " ") + "\n")
		}
	}
	for _, g := range []Grow{{Disk: "/dev/sda", Part: 1, Device: "/dev/sda1", FSType: "ext4"}, {Disk: "/dev/vda", Part: 2, Device: "/dev/vda2", FSType: "xfs", Mount: "/"}} {
		cmds, err := g.Plan()
		if err != nil {
			t.Fatal(err)
		}
		b.WriteString("--\n")
		for _, x := range cmds {
			b.WriteString(strings.Join(x.Argv, " ") + "\n")
		}
	}
	b.WriteString("--\n" + EditFstab("UUID=x / ext4 defaults 0 1\n/swapfile none swap sw 0 0\n", false) + EditFstab("UUID=x / ext4 defaults 0 1\n", true))
	golden(t, "swap_grow", b.String())
	if (Swap{Enabled: true, SizeMB: 1}).Validate() == nil || (Grow{Disk: "/dev/sda; rm", Part: 1, Device: "/dev/sda1", FSType: "ext4"}).Validate() == nil {
		t.Error("bad swap or grow accepted")
	}
}

const k1 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLEEX op@example"

func TestAccessGolden(t *testing.T) {
	a := Access{SSH: SSH{RootLogin: "no", Port: 22}, Users: []User{{Name: "ops", Sudo: true, Keys: []string{k1}}, {Name: "audit", Keys: []string{k1}, Locked: true}}}
	f, keys, err := a.Render()
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "access_sshd", f.Content)
	golden(t, "access_keys_ops", keys["ops"])
	golden(t, "access_keys_audit_locked", keys["audit"])
	for name, bad := range map[string]Access{
		"no key, no password": {SSH: SSH{RootLogin: "no"}, Users: []User{{Name: "ops"}}},
		"option in key":       {SSH: SSH{RootLogin: "no", PasswordAuth: true}, Users: []User{{Name: "ops", Keys: []string{`command="rm -rf /" ` + k1}}}},
		"bad name":            {SSH: SSH{RootLogin: "no", PasswordAuth: true}, Users: []User{{Name: "Op$"}}},
		"system account":      {SSH: SSH{RootLogin: "no", PasswordAuth: true}, Users: []User{{Name: "easymanager"}}},
		"root login yes":      {SSH: SSH{RootLogin: "yes", PasswordAuth: true}},
	} {
		if bad.Validate() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if len(UserCmds(User{Name: "ops", Sudo: true}, false)) != 2 {
		t.Error("user commands")
	}
}

func TestLogShipGolden(t *testing.T) {
	f, err := LogShip{Destinations: []LogDestination{{Name: "siem", Host: "198.51.100.9", Port: 514, Proto: "udp"}, {Name: "central", Host: "log.example.net", Port: 6514, Proto: "tcp"}, {Name: "v6", Host: "2001:db8::9", Port: 514, Proto: "udp"}}}.Render()
	if err != nil {
		t.Fatal(err)
	}
	golden(t, "logship", f.Content)
	if (LogShip{Destinations: []LogDestination{{Name: "a", Host: "x y", Port: 1, Proto: "udp"}}}).Validate() == nil {
		t.Error("bad host accepted")
	}
}
