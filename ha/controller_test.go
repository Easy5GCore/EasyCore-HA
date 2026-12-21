package ha

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// The agent's start chowns /run/easyopen5gs recursively to root:root
// (systemd RuntimeDirectory=): the controller gives its run directory and
// control socket back to the API's group at its next publish. Seen live:
// after an agent restart the active node's API could not reach the
// controller and served the standby page.
func TestRunDirAccessComesBack(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to chown")
	}
	const gid = 4242
	var sock string
	r := newRig(t, func(r *rig, c *Config) {
		c.SocketGID = gid
		sock = filepath.Join(r.dir, "run", "control.sock")
		c.ControlSocket = sock
		c.StatusFile = filepath.Join(r.dir, "run", "status.json")
	})
	gidOf := func(p string) int {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		return int(fi.Sys().(*syscall.Stat_t).Gid)
	}
	run := filepath.Dir(sock)
	if err := os.MkdirAll(run, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sock, nil, 0o660); err != nil {
		t.Fatal(err)
	}
	// What systemd does when the agent starts.
	for _, p := range []string{run, sock} {
		if err := os.Chown(p, 0, 0); err != nil {
			t.Fatal(err)
		}
	}
	r.c.publish()
	if gidOf(run) != gid || gidOf(sock) != gid {
		t.Fatalf("run dir gid %d, socket gid %d, want %d", gidOf(run), gidOf(sock), gid)
	}
}
