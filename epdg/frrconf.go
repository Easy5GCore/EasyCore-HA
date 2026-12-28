package epdg

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
)

var costLine = regexp.MustCompile(`^(\s*)ip ospf cost \d+\s*$`)

// SetOSPFCost returns conf with `ip ospf cost <cost>` in the block of the
// interface iface: the existing line is replaced (its indentation kept),
// a missing line is added at the end of the block, and a missing block is
// added at the end of the file (before a final "end"). Every other line is
// untouched. changed is false when conf already says so.
func SetOSPFCost(conf, iface string, cost int) (out string, changed bool) {
	line := fmt.Sprintf("ip ospf cost %d", cost)
	lines := strings.SplitAfter(conf, "\n")
	if n := len(lines); n > 0 && lines[n-1] == "" {
		lines = lines[:n-1]
	}
	// Find the block: from "interface <iface>" to the line that closes it.
	start := -1
	for i, l := range lines {
		f := strings.Fields(l)
		if len(f) >= 2 && f[0] == "interface" && f[1] == iface && len(l) > 0 && l[0] != ' ' && l[0] != '\t' {
			start = i
			break
		}
	}
	if start >= 0 {
		end := len(lines) // index of the closing line (exclusive end of the body)
		for i := start + 1; i < len(lines); i++ {
			l := strings.TrimRight(lines[i], "\r\n")
			if l == "" {
				continue
			}
			if l[0] != ' ' && l[0] != '\t' {
				end = i
				break
			}
		}
		// A block ends at "exit" or "!" at column 0 (or the next block).
		for i := start + 1; i < end; i++ {
			m := costLine.FindStringSubmatch(strings.TrimRight(lines[i], "\r\n"))
			if m == nil {
				continue
			}
			repl := m[1] + line + "\n"
			if lines[i] == repl {
				return conf, false
			}
			lines[i] = repl
			return strings.Join(lines, ""), true
		}
		// No cost line: add it after the last body line.
		at := end
		for at > start+1 && strings.TrimSpace(lines[at-1]) == "" {
			at--
		}
		if at > 0 && !strings.HasSuffix(lines[at-1], "\n") {
			lines[at-1] += "\n"
		}
		lines = append(lines[:at], append([]string{" " + line + "\n"}, lines[at:]...)...)
		return strings.Join(lines, ""), true
	}
	// No block: add one before a final "end", else at the end.
	block := []string{"interface " + iface + "\n", " " + line + "\n", "exit\n", "!\n"}
	at := len(lines)
	for at > 0 && strings.TrimSpace(lines[at-1]) == "" {
		at--
	}
	if at > 0 && strings.TrimSpace(lines[at-1]) == "end" {
		at--
	}
	if at > 0 && !strings.HasSuffix(lines[at-1], "\n") {
		lines[at-1] += "\n"
	}
	lines = append(lines[:at], append(block, lines[at:]...)...)
	return strings.Join(lines, ""), true
}

// frrMu makes the process the one writer of frr.conf and of the OSPF costs
// it applies with vtysh: the control role's floating cost (Net.setCost) and
// the bucket manager's bucket costs both take it around the vtysh call and
// the file write, so neither ever writes a file the other just read.
var frrMu sync.Mutex

// persistOSPFCost writes the cost into the FRR configuration file, atomically
// and with the file's owner and mode. FRR is not told: the same cost was
// already applied with vtysh.
func persistOSPFCost(path, iface string, cost int) (changed bool, err error) {
	return persistOSPFCosts(path, map[string]int{iface: cost})
}

// persistOSPFCosts is persistOSPFCost for several interfaces at once: one
// read, every line set (in interface order), one atomic write.
func persistOSPFCosts(path string, costs map[string]int) (changed bool, err error) {
	st, err := os.Stat(path)
	if err != nil {
		return false, err
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	out := string(b)
	for _, iface := range sortedKeys(costs) {
		var ch bool
		out, ch = SetOSPFCost(out, iface, costs[iface])
		changed = changed || ch
	}
	if !changed {
		return false, nil
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".ha-*")
	if err != nil {
		return false, err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // a no-op after the rename
	if _, err := f.WriteString(out); err != nil {
		f.Close()
		return false, err
	}
	if err := f.Chmod(st.Mode().Perm()); err != nil {
		f.Close()
		return false, err
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok && os.Geteuid() == 0 {
		if err := f.Chown(int(sys.Uid), int(sys.Gid)); err != nil {
			f.Close()
			return false, err
		}
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return false, err
	}
	if err := f.Close(); err != nil {
		return false, err
	}
	return true, os.Rename(tmp, path)
}
