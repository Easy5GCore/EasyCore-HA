package hadb

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Easy5GCore/EasyCore-HA/hanode"
)

// imsProduct sets the package's product values to a MariaDB-only product with
// several databases and account copying, and restores them after the test.
func imsProduct(t *testing.T) {
	t.Helper()
	saved := struct {
		dbs            []string
		app            string
		mongo, accts   bool
		disp, archive  string
		dropin, secret string
	}{Databases, AppDatabase, useMongo, copyAccounts, display, ArchiveDir, MariaDBDropInPath, SecretDir}
	t.Cleanup(func() {
		Databases, AppDatabase, useMongo, copyAccounts = saved.dbs, saved.app, saved.mongo, saved.accts
		display, ArchiveDir, MariaDBDropInPath, SecretDir = saved.disp, saved.archive, saved.dropin, saved.secret
	})
	Databases = []string{"easyims", "pcscf", "scscf", "ims_hss_db", "mms"}
	AppDatabase = "easyims"
	useMongo, copyAccounts = false, true
	display = "EasyIMS"
}

func newIMSRig(t *testing.T) *rig {
	imsProduct(t)
	r := newRig(t, hanode.A)
	if r.db.mongo || !r.db.accounts {
		t.Fatalf("product flags not taken: mongo %t accounts %t", r.db.mongo, r.db.accounts)
	}
	// mms is not installed: the dump leaves it out.
	r.local.multi = map[string][]Row{
		"SHOW DATABASES": {{"Database": "easyims"}, {"Database": "ims_hss_db"}, {"Database": "information_schema"},
			{"Database": "mysql"}, {"Database": "pcscf"}, {"Database": "scscf"}},
		"SELECT DISTINCT User AS u": {{"u": "pcscf", "h": "localhost"}, {"u": "ha_admin", "h": "192.0.2.2"},
			{"u": "pyhss", "h": "localhost"}, {"u": "root", "h": "localhost"}, {"u": "pcscf", "h": "localhost"}},
		"SHOW CREATE USER 'pcscf'":  {{"CREATE USER for pcscf@localhost": "CREATE USER `pcscf`@`localhost` IDENTIFIED BY PASSWORD '*AAA'"}},
		"SHOW CREATE USER 'pyhss'":  {{"CREATE USER for pyhss@localhost": "CREATE USER `pyhss`@`localhost` IDENTIFIED BY PASSWORD '*BBB'"}},
		"SHOW GRANTS FOR 'pcscf'":   {{"g": "GRANT USAGE ON *.* TO `pcscf`@`localhost`"}, {"g": "GRANT ALL PRIVILEGES ON `pcscf`.* TO `pcscf`@`localhost`"}},
		"SHOW GRANTS FOR 'pyhss'":   {{"g": "GRANT ALL PRIVILEGES ON `ims_hss_db`.* TO `pyhss`@`localhost`"}},
	}
	return r
}

func TestDumpDatabasesOnlyExisting(t *testing.T) {
	r := newIMSRig(t)
	got, err := r.db.dumpDatabases(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"easyims", "pcscf", "scscf", "ims_hss_db"}; !slices.Equal(got, want) {
		t.Fatalf("dump %v, want %v", got, want)
	}
	r.local.multi["SHOW DATABASES"] = []Row{{"Database": "pcscf"}}
	if _, err := r.db.dumpDatabases(context.Background()); err == nil {
		t.Fatal("a missing app database must be an error")
	}
}

func TestDumpDatabasesSingleProductNoQuery(t *testing.T) {
	r := newRig(t, hanode.A)
	got, err := r.db.dumpDatabases(context.Background())
	if err != nil || !slices.Equal(got, []string{AppDatabase}) {
		t.Fatalf("%v %v", got, err)
	}
	if slices.Contains(r.local.log, "SHOW DATABASES") {
		t.Fatal("a one-database product must not list the databases")
	}
}

func TestMariaOnlyReseedCopiesAccounts(t *testing.T) {
	r := newIMSRig(t)
	r.peer.answers["SHOW REPLICA STATUS"] = []Row{{}, {"Slave_IO_Running": "Yes", "Slave_SQL_Running": "Yes"}}
	if err := r.db.Reseed(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(r.mongo.calls) != 0 {
		t.Fatalf("a product without MongoDB ran mongo commands: %v", r.mongo.calls)
	}
	from := r.host.pipe[0]
	if !strings.HasSuffix(strings.Join(from.Args, " "), "--databases easyims pcscf scscf ims_hss_db") {
		t.Fatalf("dump args %v", from.Args)
	}
	log := strings.Join(r.peer.log, "\n")
	i := strings.Index(log, "SET SESSION sql_log_bin=0")
	if i < 0 {
		t.Fatalf("the account copy must not be binary-logged on the peer:\n%s", log)
	}
	for _, want := range []string{
		"DROP USER IF EXISTS 'pcscf'@'localhost'",
		"CREATE USER `pcscf`@`localhost` IDENTIFIED BY PASSWORD '*AAA'",
		"GRANT ALL PRIVILEGES ON `pcscf`.* TO `pcscf`@`localhost`",
		"CREATE USER `pyhss`@`localhost` IDENTIFIED BY PASSWORD '*BBB'",
	} {
		if j := strings.Index(log, want); j < i {
			t.Errorf("missing (or before sql_log_bin=0): %s", want)
		}
	}
	for _, never := range []string{"'ha_admin'", "'root'"} {
		if strings.Contains(log, "DROP USER IF EXISTS "+never) {
			t.Errorf("copied %s", never)
		}
	}
	if strings.Count(log, "DROP USER IF EXISTS 'pcscf'@'localhost'") != 1 {
		t.Error("an account listed twice was copied twice")
	}
	// The copy comes before replication starts.
	if strings.Index(log, "CREATE USER `pyhss`") > strings.Index(log, "START REPLICA") {
		t.Error("accounts copied after replication started")
	}
}

func TestMariaOnlyPositionAndProbe(t *testing.T) {
	r := newIMSRig(t)
	r.local.answers["SELECT @@global.gtid_current_pos"] = []Row{{"pos": "0-1-7"}}
	p, err := r.db.Position(context.Background())
	if err != nil || p.MariaDB != "0-1-7" || !p.Mongo.IsZero() {
		t.Fatalf("%+v %v", p, err)
	}
	if err := r.db.Probe(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !has(r.local.log, "CREATE TABLE IF NOT EXISTS easyims.ha_probe (id TINYINT PRIMARY KEY, at DATETIME(3) NOT NULL)") {
		t.Fatalf("probe on the app database: %v", r.local.log)
	}
	if len(r.mongo.calls) != 0 {
		t.Fatal("mongo used")
	}
}

func TestMariaOnlyInstallWritesNoMongo(t *testing.T) {
	r := newIMSRig(t)
	if _, err := r.db.Install(context.Background()); err != nil {
		t.Fatal(err)
	}
	for p := range r.host.files {
		if strings.Contains(p, "mongod") {
			t.Errorf("wrote %s", p)
		}
	}
	if !strings.HasPrefix(string(r.host.files[MariaDBDropInPath]), "# Managed by EasyIMS high availability") {
		t.Errorf("header: %q", r.host.files[MariaDBDropInPath])
	}
}

func TestMariaOnlyArchiveChecksPeerWritable(t *testing.T) {
	r := newIMSRig(t)
	r.peer.answers["SELECT @@global.read_only"] = []Row{{"ro": "1"}}
	if _, err := r.db.Archive(context.Background(), "test"); err == nil || !strings.Contains(err.Error(), "read-only") {
		t.Fatalf("archive against a read-only peer: %v", err)
	}
	r.peer.answers["SELECT @@global.read_only"] = []Row{{"ro": "0"}}
	dir, err := r.db.Archive(context.Background(), "test")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(dir, ArchiveDir) || len(r.mongo.calls) != 0 {
		t.Fatalf("dir %s mongo %v", dir, r.mongo.calls)
	}
	if !has(r.host.log, "tofile mariadb-dump > "+dir+"/mariadb.sql") {
		t.Fatalf("host log %v", r.host.log)
	}
}

func TestAdminGrantOptionOnlyWithAccountCopy(t *testing.T) {
	r := newRig(t, hanode.A)
	if err := r.db.ProvisionUsers(context.Background()); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(r.local.log, "\n"), "WITH GRANT OPTION") {
		t.Fatal("EasyOpen5GS's admin account changed")
	}
	r = newIMSRig(t)
	if err := r.db.ProvisionUsers(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(r.local.log, "\n"), "GRANT ALL PRIVILEGES ON *.* TO 'ha_admin'@'192.0.2.2' WITH GRANT OPTION") {
		t.Fatalf("admin grant: %v", r.local.log)
	}
}

var _ = time.Second

func TestNoDatabaseProductRefused(t *testing.T) {
	saved := Databases
	t.Cleanup(func() { Databases = saved })
	Databases = nil
	if _, err := NewChecked(hanode.Node{}, Deps{}); !errors.Is(err, ErrNoDatabase) {
		t.Fatalf("NewChecked: %v", err)
	}
	defer func() {
		if r := recover(); !errors.Is(r.(error), ErrNoDatabase) {
			t.Fatalf("New panicked with %v", r)
		}
	}()
	New(hanode.Node{}, Deps{})
	t.Fatal("New did not refuse")
}
