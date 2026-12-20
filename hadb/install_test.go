package hadb

import (
	"os"
	"regexp"
	"testing"
)

// install.sh runs packaging/sql/bootstrap.sql on every install and upgrade.
// On the standby of a pair a binlogged write is an errant GTID (this node's
// server_id): the next event from the active stops the SQL thread in strict
// GTID mode and the node archives its data and asks for a re-seed (throwaway
// pair, the first upgrade of node b). The bootstrap must not be binlogged,
// like every other node-local write (setup.go, the seed's load).
func TestInstallBootstrapIsNotBinlogged(t *testing.T) {
	b, err := os.ReadFile("../../packaging/install.sh")
	if err != nil {
		t.Fatal(err)
	}
	lines := regexp.MustCompile(`(?m)^[^#\n]*\bmariadb\b[^\n]*bootstrap\.sql[^\n]*$`).FindAll(b, -1)
	if len(lines) == 0 {
		t.Fatal("install.sh: no mariadb ... bootstrap.sql line")
	}
	for _, l := range lines {
		if !regexp.MustCompile(`--init-command='SET SESSION sql_log_bin=0'`).Match(l) {
			t.Errorf("install.sh binlogs the bootstrap: %s", l)
		}
	}
}
