package hanode

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sync"
)

// Product names the appliance that links the module: its directories, unit
// names, database names and the texts the module writes into files. Every
// path and unit name of the packages (Path, RunDir, ActiveTarget, ...) is
// derived from it.
//
// The default is EasyOpen5GS, the product the module was extracted from, so a
// consumer built against v0.1.0 keeps every path. A product sets its own once,
// at start, before anything reads a path: call Configure from an init function
// of a package that every package using the module imports.
type Product struct {
	// Name is the lower-case product name: the prefix of its directories
	// (/etc/<name>, /var/lib/<name>, /run/<name>), its units
	// (<name>-ha-active.target) and its files.
	Name string
	// Display is the name in texts written into files ("EasyOpen5GS").
	Display string
	// Databases are the MariaDB databases a re-seed and an archive dump,
	// the app database first (it holds the write probe). A product with
	// no database at all (the ePDG host: files only) leaves Databases
	// empty and Mongo false; package hadb is then not usable for it.
	Databases []string
	// Mongo: the product keeps data in MongoDB (replica set rs0). Without
	// it hadb manages MariaDB alone.
	Mongo bool
	// CopyAccounts: a re-seed also copies, from the active node to the
	// peer, every account that holds privileges on one of Databases
	// (accounts the product created before the pair's binary log existed).
	CopyAccounts bool
	// RestartCounters: the product runs Open5GS NFs with GTP-C restart
	// counters that a promotion moves (ha.Config.RestartCounterFiles).
	RestartCounters bool
}

// EasyOpen5GS is the default product.
func EasyOpen5GS() Product {
	return Product{Name: "easyopen5gs", Display: "EasyOpen5GS", Databases: []string{"easyopen5gs"}, Mongo: true,
		RestartCounters: true}
}

var nameRe = regexp.MustCompile(`^[a-z][a-z0-9]{1,30}$`)

// Validate checks a product.
func (p Product) Validate() error {
	if !nameRe.MatchString(p.Name) {
		return fmt.Errorf("product name %q: want 2-31 lower-case letters and digits", p.Name)
	}
	if p.Display == "" {
		return errors.New("product display name is empty")
	}
	if len(p.Databases) == 0 && p.Mongo {
		return errors.New("product keeps data in MongoDB but names no MariaDB database (the app database comes first)")
	}
	for _, d := range p.Databases {
		if !dbRe.MatchString(d) {
			return fmt.Errorf("database name %q: want letters, digits and _", d)
		}
	}
	return nil
}

var dbRe = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)

var (
	productMu sync.Mutex
	current   = EasyOpen5GS()
	hooks     []func(Product)
)

// Current is the product in force.
func Current() Product {
	productMu.Lock()
	defer productMu.Unlock()
	p := current
	p.Databases = slices.Clone(p.Databases)
	return p
}

// Configure makes p the product in force: it sets this package's paths and
// runs the hooks the other packages registered (OnConfigure), which set
// theirs. Call it once, at start.
func Configure(p Product) error {
	if err := p.Validate(); err != nil {
		return err
	}
	p.Databases = slices.Clone(p.Databases)
	productMu.Lock()
	current = p
	fs := slices.Clone(hooks)
	productMu.Unlock()
	setPaths(p)
	for _, f := range fs {
		f(p)
	}
	return nil
}

// OnConfigure registers f, which sets a package's product-derived values. It
// runs at once with the product in force, and again on every Configure, so
// the order in which packages initialise does not matter.
func OnConfigure(f func(Product)) {
	productMu.Lock()
	hooks = append(hooks, f)
	p := current
	productMu.Unlock()
	f(p)
}

// setPaths derives this package's paths from p.
func setPaths(p Product) {
	Path = "/etc/" + p.Name + "/node.yaml"
	RunDir = "/run/" + p.Name + "/ha"
	ActiveMarker = RunDir + "/active"
	ActiveTarget = p.Name + "-ha-active.target"
	RenderUnit = p.Name + "-ha-render.service"
	ConfigDir = "/etc/" + p.Name + "/ha"
	WireGuardKeyFile = "/etc/systemd/network/" + p.Name + "-ha0.key"
	ActiveTargetWants = "/etc/systemd/system/" + ActiveTarget + ".wants"
	AppliedFile = RunDir + "/applied.json"
}

func init() { setPaths(current) }
