package hadb

import (
	"context"
	"errors"
	"strings"
	"testing"

	"go.mongodb.org/mongo-driver/v2/bson"

	"github.com/Easy5GCore/EasyOpen5GS/internal/ha"
	"github.com/Easy5GCore/EasyOpen5GS/internal/hanode"
)

var ctx = context.Background()

func replicaRow(io, sql, host, gtid string) Row {
	return Row{"Slave_IO_Running": io, "Slave_SQL_Running": sql, "Master_Host": host, "Gtid_IO_Pos": gtid}
}

func TestMariaPromote(t *testing.T) {
	r := newRig(t, hanode.B)
	r.local.answers["SHOW REPLICA STATUS"] = []Row{replicaRow("Yes", "Yes", "192.0.2.1", "0-1-42")}
	r.local.answers["SELECT MASTER_GTID_WAIT"] = []Row{{"r": "0"}}
	if err := r.db.mariaPromote(ctx, false); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"SHOW REPLICA STATUS",
		"SELECT MASTER_GTID_WAIT('0-1-42', 30) AS r",
		"STOP REPLICA", "RESET REPLICA ALL", "SET GLOBAL read_only=OFF",
	}
	if strings.Join(r.local.log, "|") != strings.Join(want, "|") {
		t.Errorf("sequence %q", r.local.log)
	}
	// Idempotent: no replica configuration any more.
	r.local.log, r.local.answers["SHOW REPLICA STATUS"] = nil, nil
	if err := r.db.mariaPromote(ctx, false); err != nil {
		t.Fatal(err)
	}
	if strings.Join(r.local.log, "|") != "SHOW REPLICA STATUS|SET GLOBAL read_only=OFF" {
		t.Errorf("second call %q", r.local.log)
	}
}

func TestMariaPromoteWaitTimeout(t *testing.T) {
	for _, forced := range []bool{false, true} {
		r := newRig(t, hanode.B)
		r.local.answers["SHOW REPLICA STATUS"] = []Row{replicaRow("No", "Yes", "192.0.2.1", "0-1-42")}
		r.local.answers["SELECT MASTER_GTID_WAIT"] = []Row{{"r": "-1"}}
		err := r.db.mariaPromote(ctx, forced)
		if forced && err != nil {
			t.Errorf("forced: %v", err)
		}
		if !forced && err == nil {
			t.Error("graceful promotion went on with an unapplied relay log")
		}
		if got := has(r.local.log, "SET GLOBAL read_only=OFF"); got != forced {
			t.Errorf("forced=%t: read_only turned off = %t", forced, got)
		}
	}
}

func TestMariaDemote(t *testing.T) {
	r := newRig(t, hanode.A)
	if err := r.db.mariaDemote(ctx); err != nil || strings.Join(r.local.log, "|") != "SET GLOBAL read_only=ON" {
		t.Fatalf("%v %q", err, r.local.log)
	}
}

func TestMariaFollow(t *testing.T) {
	cases := []struct {
		name   string
		rows   []Row
		after  []Row
		reseed bool
		err    bool
		start  bool
	}{
		{name: "healthy", rows: []Row{replicaRow("Yes", "Yes", "192.0.2.1", "")}},
		{name: "not configured, errant", rows: []Row{}, reseed: true, err: true},
		{name: "other master", rows: []Row{replicaRow("Yes", "Yes", "198.51.100.9", "")}, reseed: true, err: true},
		{name: "sql thread failed", rows: []Row{{"Slave_IO_Running": "Yes", "Slave_SQL_Running": "No", "Master_Host": "192.0.2.1", "Last_SQL_Error": "dup key"}}, reseed: true, err: true},
		{name: "io stopped then starts", rows: []Row{replicaRow("No", "Yes", "192.0.2.1", "")}, after: []Row{replicaRow("Yes", "Yes", "192.0.2.1", "")}, start: true},
		{name: "io down, peer away", rows: []Row{replicaRow("No", "Yes", "192.0.2.1", "")}, after: []Row{replicaRow("No", "Yes", "192.0.2.1", "")}, err: true, start: true},
		{name: "diverged", rows: []Row{replicaRow("No", "Yes", "192.0.2.1", "")}, after: []Row{{"Slave_IO_Running": "No", "Slave_SQL_Running": "Yes", "Master_Host": "192.0.2.1", "Last_IO_Errno": "1236"}}, reseed: true, err: true, start: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, hanode.B)
			if c.rows != nil {
				r.local.answers["SHOW REPLICA STATUS"] = append(c.rows, c.after...)
			}
			r.local.answers["SELECT @@global.gtid_binlog_state"] = []Row{{"st": "0-1-100,0-2-160"}}
			r.peer.answers["SELECT @@global.gtid_binlog_state"] = []Row{{"st": "0-1-100,0-2-150"}}
			err := r.db.mariaFollow(ctx)
			if (err != nil) != c.err {
				t.Fatalf("err=%v", err)
			}
			if errors.Is(err, ErrNeedsReseed) != c.reseed {
				t.Errorf("needs reseed = %t: %v", !c.reseed, err)
			}
			if has(r.local.log, "START REPLICA") != c.start {
				t.Errorf("START REPLICA: %q", r.local.log)
			}
			if r.local.log[0] != "SET GLOBAL read_only=ON" {
				t.Errorf("a standby is read-only first: %q", r.local.log)
			}
		})
	}
}

// A node without replication (it released, or was the active before a
// failover) rejoins from its own position when that is a prefix of the
// active node's history; errant transactions or a position the peer cannot
// serve mean a re-seed.
func TestMariaRejoin(t *testing.T) {
	for _, c := range []struct {
		name, mine string
		after      Row
		reseed     bool
		err        bool
		change     bool
	}{
		{name: "released cleanly", mine: "0-1-100,0-2-140", after: replicaRow("Yes", "Yes", "192.0.2.1", ""), change: true},
		{name: "lost transactions after a failover", mine: "0-1-104", reseed: true, err: true},
		{name: "position not served", mine: "0-1-100", after: Row{"Slave_IO_Running": "No", "Slave_SQL_Running": "Yes", "Master_Host": "192.0.2.1", "Last_IO_Errno": "1236"},
			reseed: true, err: true, change: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, hanode.B)
			if c.after != nil {
				r.local.answers["SHOW REPLICA STATUS"] = []Row{c.after}
			}
			r.local.answers["SELECT @@global.gtid_binlog_state"] = []Row{{"st": c.mine}}
			r.peer.answers["SELECT @@global.gtid_binlog_state"] = []Row{{"st": "0-1-100,0-2-150"}}
			err := r.db.mariaRejoin(ctx)
			if (err != nil) != c.err || errors.Is(err, ErrNeedsReseed) != c.reseed {
				t.Fatalf("err = %v", err)
			}
			joined := strings.Join(r.local.log, "|")
			changed := strings.Contains(joined, "MASTER_USE_GTID=current_pos")
			if changed != c.change {
				t.Fatalf("CHANGE MASTER %t: %q", changed, r.local.log)
			}
			if changed && !strings.Contains(joined, "SET GLOBAL slave_net_timeout=10|CHANGE MASTER") {
				t.Fatalf("no replica net timeout before CHANGE MASTER: %q", r.local.log)
			}
			if !r.peer.closed {
				t.Error("the peer connection was left open")
			}
		})
	}
}

func TestErrantGTIDs(t *testing.T) {
	for _, c := range []struct {
		mine, peer string
		want       string
	}{
		{"0-1-100", "0-1-100,0-2-150", ""},
		{"0-1-104", "0-1-100,0-2-150", "0-1-104"},
		{"0-1-100,1-1-7", "0-1-100", "1-1-7"},
		{"", "0-1-1", ""},
	} {
		got, err := ErrantGTIDs(c.mine, c.peer)
		if err != nil || strings.Join(got, ",") != c.want {
			t.Errorf("%q vs %q: %v %v, want %q", c.mine, c.peer, got, err, c.want)
		}
	}
	if _, err := ErrantGTIDs("x", ""); err == nil {
		t.Error("garbage accepted")
	}
}

func TestMariaReseed(t *testing.T) {
	r := newRig(t, hanode.A)
	// The peer is no replica and replication never starts.
	if err := r.db.mariaReseed(ctx); err == nil {
		t.Fatal("replication that never starts must be an error")
	}
	wantPeer := []string{
		"SHOW REPLICA STATUS",
		"STOP REPLICA", "RESET REPLICA ALL", "RESET MASTER", "SET GLOBAL gtid_slave_pos=''",
	}
	if got := r.peer.log[:5]; strings.Join(got, "|") != strings.Join(wantPeer, "|") {
		t.Errorf("peer prelude %q", got)
	}
	change := "CHANGE MASTER TO MASTER_HOST='192.0.2.1', MASTER_PORT=3306, MASTER_USER='ha_repl', MASTER_PASSWORD='replpw', MASTER_USE_GTID=slave_pos, MASTER_CONNECT_RETRY=5"
	// T10 on the throwaway pair: a promotion's STOP REPLICA waited 44 s for
	// a connect to the dead active (MariaDB's 60-s default): the replica's
	// net timeout is set before every CHANGE MASTER.
	if r.peer.log[5] != "SET GLOBAL slave_net_timeout=10" || r.peer.log[6] != change || r.peer.log[7] != "START REPLICA" || r.peer.log[8] != "SET GLOBAL read_only=ON" {
		t.Errorf("peer change %q", r.peer.log[5:])
	}
	// The dump goes local to peer; the password is in the environment only.
	if len(r.host.pipe) != 2 {
		t.Fatalf("pipe: %v", r.host.pipe)
	}
	from, to := r.host.pipe[0], r.host.pipe[1]
	if from.Name != "mariadb-dump" || to.Name != "mariadb" {
		t.Errorf("%s | %s", from.Name, to.Name)
	}
	for _, want := range []string{"--single-transaction", "--gtid", "--master-data=1", "--add-drop-database", "--databases", "easyopen5gs"} {
		if !contains(from.Args, want) {
			t.Errorf("dump lacks %s: %v", want, from.Args)
		}
	}
	if !contains(to.Args, "--host=192.0.2.2") || !contains(to.Args, "--user=ha_admin") || !contains(to.Args, "--init-command=SET SESSION sql_log_bin=0") {
		t.Errorf("load args %v", to.Args)
	}
	if strings.Contains(strings.Join(to.Args, " "), "adminpw") || !contains(to.Env, "MYSQL_PWD=adminpw") {
		t.Errorf("the password belongs in the environment: %v %v", to.Args, to.Env)
	}
	if !r.peer.closed {
		t.Error("peer connection left open")
	}
}

func TestMariaReseedIdempotent(t *testing.T) {
	r := newRig(t, hanode.A)
	r.peer.answers["SHOW REPLICA STATUS"] = []Row{replicaRow("Yes", "Yes", "192.0.2.1", "")}
	if err := r.db.mariaReseed(ctx); err != nil {
		t.Fatal(err)
	}
	if len(r.host.pipe) != 0 || len(r.peer.log) != 1 {
		t.Errorf("a healthy peer is left alone: %q %v", r.peer.log, r.host.pipe)
	}
}

func TestMariaReseedSucceeds(t *testing.T) {
	r := newRig(t, hanode.A)
	// The first status (the "already replicating" check) says no; the poll sees it running.
	rows := []Row{{"Slave_IO_Running": "No"}, replicaRow("Yes", "Yes", "192.0.2.1", "")}
	r.peer.answers["SHOW REPLICA STATUS"] = rows
	if err := r.db.mariaReseed(ctx); err != nil {
		t.Fatal(err)
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func TestGTIDCoversAll(t *testing.T) {
	cases := []struct {
		mine, want string
		ok, err    bool
	}{
		{"0-1-100", "0-1-100", true, false},
		{"0-2-150", "0-1-100", true, false}, // another server id, higher sequence
		{"0-1-99", "0-1-100", false, false},
		{"", "", true, false},
		{"", "0-1-1", false, false},
		{"0-1-5,1-1-9", "1-1-9", true, false},
		{"0-1-5", "0-1-5,1-1-9", false, false},
		{"junk", "0-1-5", false, true},
		{"0-1-5", "0-1", false, true},
	}
	for _, c := range cases {
		ok, err := GTIDCoversAll(c.mine, c.want)
		if ok != c.ok || (err != nil) != c.err {
			t.Errorf("%q covers %q = %t, %v", c.mine, c.want, ok, err)
		}
	}
}

func TestCaughtUpAndPosition(t *testing.T) {
	r := newRig(t, hanode.B)
	r.local.answers["SELECT @@global.gtid_current_pos"] = []Row{{"pos": "0-1-100"}}
	r.mongo.handle = func(addr, name string, _ bson.D) (bson.M, error) {
		return statusReply(2, 1000, nil), nil
	}
	p, err := r.db.Position(ctx)
	if err != nil || p.MariaDB != "0-1-100" || p.Mongo.Unix() != 1000 || p.MongoInc != 1 || p.MongoTerm != 3 {
		t.Fatalf("%+v %v", p, err)
	}
	for _, c := range []struct {
		peer ha.Position
		want bool
	}{
		{ha.Position{MariaDB: "0-1-100", Mongo: p.Mongo}, true},
		{ha.Position{MariaDB: "0-1-101", Mongo: p.Mongo}, false},
		{ha.Position{MariaDB: "0-1-100", Mongo: p.Mongo.Add(1e9)}, false},
		{ha.Position{MariaDB: "0-1-100", Mongo: p.Mongo, MongoInc: 2, MongoTerm: 3}, false},
		{ha.Position{MariaDB: "0-1-100", Mongo: p.Mongo.Add(5e9), MongoTerm: 2}, true}, // an older term
		{ha.Position{MariaDB: "0-1-100", Mongo: p.Mongo.Add(-5e9), MongoTerm: 4}, false},
		{ha.Position{}, true},
	} {
		got, err := r.db.CaughtUp(ctx, c.peer)
		if err != nil || got != c.want {
			t.Errorf("%+v: %t %v", c.peer, got, err)
		}
	}
}

// The re-seeded peer's binlog state starts as this node's (the pair's GTID
// history), so the transactions the peer wrote itself earlier do not make
// the other node's copy look errant at the next switchover.
func TestMariaReseedKeepsTheGTIDHistory(t *testing.T) {
	r := newRig(t, hanode.A)
	r.local.answers["SELECT @@global.gtid_binlog_state AS st"] = []Row{{"st": "0-2-18031,0-1-21239"}}
	_ = r.db.mariaReseed(ctx) // replication never starts in this rig
	want := []string{"STOP REPLICA", "RESET REPLICA ALL", "RESET MASTER", "SET GLOBAL gtid_slave_pos=''", "SET GLOBAL gtid_binlog_state='0-2-18031,0-1-21239'"}
	if len(r.peer.log) < 6 || strings.Join(r.peer.log[1:6], "|") != strings.Join(want, "|") {
		t.Fatalf("peer prelude %q", r.peer.log)
	}
	// And then the old active's copy is no longer errant against it.
	if bad, err := ErrantGTIDs("0-2-18031,0-1-21239", "0-2-18031,0-1-21240"); err != nil || len(bad) != 0 {
		t.Errorf("errant %v %v", bad, err)
	}
}
