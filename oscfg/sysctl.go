package oscfg

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// PathSysctl is the operator's sysctl file. The product's own sysctl file keeps its name; this one sorts after it
// (99), so an operator value wins.
const PathSysctl = "/etc/sysctl.d/99-easycore-operator.conf"

var (
	sysctlKeyRe = regexp.MustCompile(`^(net|vm|fs|kernel)\.[a-z0-9_]+([./-][A-Za-z0-9_]+)*$`)
	sysctlValRe = regexp.MustCompile(`^[A-Za-z0-9 _.,:/=+\-\t]{1,200}$`)
	// sysctlDeny are keys that run a program or change the kernel's trust, never set from an API.
	sysctlDeny = []string{"kernel.core_pattern", "kernel.modprobe", "kernel.hotplug", "kernel.poweroff_cmd", "kernel.usermodehelper.", "kernel.kexec", "kernel.modules_disabled", "kernel.sysrq"}
)

// Sysctl is the operator's kernel parameters.
type Sysctl struct {
	Values map[string]string `json:"values"`
}

// Validate checks every key and value.
func (s Sysctl) Validate() error {
	if len(s.Values) > 200 {
		return fmt.Errorf("at most 200 parameters")
	}
	for k, v := range s.Values {
		if !sysctlKeyRe.MatchString(k) {
			return fmt.Errorf("%q is not a sysctl key (net., vm., fs. or kernel. names)", k)
		}
		for _, d := range sysctlDeny {
			if k == d || strings.HasPrefix(k, d) && strings.HasSuffix(d, ".") {
				return fmt.Errorf("%s cannot be set from the API", k)
			}
		}
		if !sysctlValRe.MatchString(v) {
			return fmt.Errorf("the value of %s has characters that are not allowed", k)
		}
	}
	return nil
}

// Render returns the operator file (sorted, so the output is stable).
func (s Sysctl) Render() (File, error) {
	if err := s.Validate(); err != nil {
		return File{}, err
	}
	keys := make([]string, 0, len(s.Values))
	for k := range s.Values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString(Header)
	for _, k := range keys {
		fmt.Fprintf(&b, "%s = %s\n", k, strings.TrimSpace(s.Values[k]))
	}
	return File{Path: PathSysctl, Mode: 0o644, Content: b.String()}, nil
}
