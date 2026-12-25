package hadb

import (
	"slices"

	"github.com/Easy5GCore/EasyCore-HA/hanode"
)

// Product-named values (hanode.Product), set when the product is configured.
var (
	// SecretDir holds the node-local copies of the HA database passwords
	// (0600), so replication works while the app database is down
	// (/etc/<product>/ha).
	SecretDir string
	// AppDatabase is the product's app database (the first of
	// Databases): it holds the write probe.
	AppDatabase string
	// Databases are what a re-seed and an archive dump, app database first.
	Databases []string
	// ArchiveDir keeps what a re-seed replaced: one directory per archive
	// (UTC time), with mariadb.sql (a consistent dump of Databases),
	// mongodb/ (mongod's data directory, moved aside, a product with
	// MongoDB only) and REASON (/var/lib/<product>/ha/archive).
	ArchiveDir string
	// ProbeCollection is the MongoDB write probe's collection (admin
	// database): <product>_ha_probe.
	ProbeCollection string
	// MariaDBDropInPath, MariaDBUnitDropIn and MongodUnitDropIn are the
	// files an HA node renders for its databases.
	MariaDBDropInPath string
	MariaDBUnitDropIn string
	MongodUnitDropIn  string

	// display names the product in the files' headers.
	display string
	// appName is the MongoDB client's application name.
	appName string
	// useMongo and copyAccounts follow the product.
	useMongo, copyAccounts bool
)

func init() {
	hanode.OnConfigure(func(p hanode.Product) {
		SecretDir = "/etc/" + p.Name + "/ha"
		Databases = slices.Clone(p.Databases)
		AppDatabase = ""
		if len(p.Databases) > 0 {
			AppDatabase = p.Databases[0]
		}
		ArchiveDir = "/var/lib/" + p.Name + "/ha/archive"
		ProbeCollection = p.Name + "_ha_probe"
		MariaDBDropInPath = "/etc/mysql/mariadb.conf.d/70-" + p.Name + "-ha.cnf"
		MariaDBUnitDropIn = "/etc/systemd/system/mariadb.service.d/10-" + p.Name + "-ha.conf"
		MongodUnitDropIn = "/etc/systemd/system/mongod.service.d/10-" + p.Name + "-ha.conf"
		display = p.Display
		appName = p.Name + "-ha"
		useMongo = p.Mongo
		copyAccounts = p.CopyAccounts
	})
}
