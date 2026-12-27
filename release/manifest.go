package release

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// File names inside a release tarball.
const (
	ManifestName  = "release.json"
	SignatureName = "release.sig"
)

// Pair upgrade orders.
const (
	StandbyFirst = "standby-first"
	ActiveFirst  = "active-first"
)

// MaxManifestSize bounds release.json; a manifest is a few KiB.
const MaxManifestSize = 4 << 20

// Manifest is release.json.
type Manifest struct {
	Product        string    `json:"product"`
	Version        string    `json:"version"`
	Commit         string    `json:"commit,omitempty"`
	BuiltAt        time.Time `json:"built_at"`
	Files          []File    `json:"files"`
	MinUpgradeFrom string    `json:"min_upgrade_from,omitempty"`
	Schema         Schema    `json:"schema"`
	// StandbyCompatible is the range of database schema versions a node on
	// this release can run next to a peer on another release.
	StandbyCompatible Range `json:"standby_compatible"`
	// PairOrder is standby-first (default) or active-first.
	PairOrder string `json:"pair_order,omitempty"`
	// Requires names what the host must provide, for example ubuntu,
	// kamailio (IMS), open5gs_fork (core).
	Requires map[string]string `json:"requires,omitempty"`
	// Offline says the bundle needs no GitHub or Docker Hub.
	Offline bool `json:"offline"`
}

// Schema is the database schema the release brings.
type Schema struct {
	MaxMigration int `json:"max_migration"`
}

// Range is an inclusive schema range.
type Range struct {
	MinSchema int `json:"min_schema"`
	MaxSchema int `json:"max_schema"`
}

// File is one payload file: a path relative to the release root and its sha256.
type File struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size,omitempty"`
}

var (
	productRe  = regexp.MustCompile(`^[a-z][a-z0-9-]{0,40}$`)
	describeRe = regexp.MustCompile(`^([0-9]+)-g[0-9a-f]{4,40}(-dirty)?$`)
	versionRe  = regexp.MustCompile(`^v?[0-9]+(\.[0-9]+){0,3}(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)
	shaRe      = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ParseManifest decodes and validates release.json. Unknown fields are
// refused, so a typo in a signed manifest does not pass silently.
func ParseManifest(b []byte) (*Manifest, error) {
	if len(b) > MaxManifestSize {
		return nil, errors.New("release.json is too large")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var m Manifest
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("release.json: %w", err)
	}
	if dec.More() {
		return nil, errors.New("release.json: trailing data")
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return &m, nil
}

// Validate checks the manifest is well formed. It does not touch the disk.
func (m *Manifest) Validate() error {
	if !productRe.MatchString(m.Product) {
		return fmt.Errorf("manifest: bad product %q", m.Product)
	}
	if err := ValidVersion(m.Version); err != nil {
		return err
	}
	if m.MinUpgradeFrom != "" {
		if err := ValidVersion(m.MinUpgradeFrom); err != nil {
			return fmt.Errorf("min_upgrade_from: %w", err)
		}
	}
	switch m.PairOrder {
	case "", StandbyFirst, ActiveFirst:
	default:
		return fmt.Errorf("manifest: pair_order %q is not %s or %s", m.PairOrder, StandbyFirst, ActiveFirst)
	}
	if m.StandbyCompatible.MinSchema > m.StandbyCompatible.MaxSchema {
		return errors.New("manifest: standby_compatible min_schema is above max_schema")
	}
	if m.Schema.MaxMigration < 0 {
		return errors.New("manifest: negative max_migration")
	}
	if len(m.Files) == 0 {
		return errors.New("manifest: no files")
	}
	seen := map[string]bool{}
	for _, f := range m.Files {
		p, err := CleanPath(f.Path)
		if err != nil {
			return fmt.Errorf("manifest: %w", err)
		}
		if p == ManifestName || p == SignatureName {
			return fmt.Errorf("manifest: %s cannot list %s", ManifestName, p)
		}
		if seen[p] {
			return fmt.Errorf("manifest: %s is listed twice", p)
		}
		seen[p] = true
		if !shaRe.MatchString(f.SHA256) {
			return fmt.Errorf("manifest: %s has no valid sha256", p)
		}
		if f.Size < 0 {
			return fmt.Errorf("manifest: %s has a negative size", p)
		}
	}
	return nil
}

// Order is the pair order with its default.
func (m *Manifest) Order() string {
	if m.PairOrder == "" {
		return StandbyFirst
	}
	return m.PairOrder
}

// ValidVersion accepts a version that is safe as a directory name and that
// Compare can order: 1.2.3, v1.2.3, 1.2.3-rc.1.
func ValidVersion(v string) error {
	if len(v) > 64 || !versionRe.MatchString(v) {
		return fmt.Errorf("bad version %q", v)
	}
	return nil
}

// CleanPath checks a payload path: relative, no "..", no empty or dot parts,
// no backslash or control characters. It returns the path in slash form.
func CleanPath(p string) (string, error) {
	if p == "" || len(p) > 1024 {
		return "", fmt.Errorf("bad path %q", p)
	}
	if strings.HasPrefix(p, "/") || strings.ContainsAny(p, "\\\x00") {
		return "", fmt.Errorf("path %q is absolute or has a bad character", p)
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return "", fmt.Errorf("path %q has a control character", p)
		}
	}
	for _, part := range strings.Split(p, "/") {
		if part == "" || part == "." || part == ".." {
			return "", fmt.Errorf("path %q is not a clean relative path", p)
		}
	}
	return p, nil
}

// Compare orders two versions: -1, 0, 1. Numeric parts are compared as
// numbers; a pre-release (-rc.1) sorts before the same version without one;
// build metadata is ignored. Both must pass ValidVersion.
func Compare(a, b string) int {
	an, ap := splitVersion(a)
	bn, bp := splitVersion(b)
	for i := 0; i < len(an) || i < len(bn); i++ {
		var x, y int
		if i < len(an) {
			x = an[i]
		}
		if i < len(bn) {
			y = bn[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	switch {
	case ap == bp:
		return 0
	case ap == "":
		return 1
	case bp == "":
		return -1
	}
	return comparePre(ap, bp)
}

func splitVersion(v string) (nums []int, pre string) {
	v = strings.TrimPrefix(v, "v")
	if i := strings.IndexByte(v, '+'); i >= 0 {
		v = v[:i]
	}
	if i := strings.IndexByte(v, '-'); i >= 0 {
		v, pre = v[:i], v[i+1:]
	}
	for _, s := range strings.Split(v, ".") {
		n, _ := strconv.Atoi(s)
		nums = append(nums, n)
	}
	// A git describe build (v1.2.3-7-gabc1234, maybe -dirty) is 7 commits AFTER v1.2.3, not a
	// pre-release of it: order it as 1.2.3.7, so every build of main sorts after the last.
	if m := describeRe.FindStringSubmatch(pre); m != nil {
		for len(nums) < 3 {
			nums = append(nums, 0)
		}
		n, _ := strconv.Atoi(m[1])
		nums, pre = append(nums, n), ""
	}
	return nums, pre
}

func comparePre(a, b string) int {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(as) && i < len(bs); i++ {
		x, xerr := strconv.Atoi(as[i])
		y, yerr := strconv.Atoi(bs[i])
		switch {
		case xerr == nil && yerr == nil && x != y:
			if x < y {
				return -1
			}
			return 1
		case xerr == nil && yerr != nil:
			return -1
		case xerr != nil && yerr == nil:
			return 1
		case xerr != nil && yerr != nil && as[i] != bs[i]:
			if as[i] < bs[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(as) < len(bs):
		return -1
	case len(as) > len(bs):
		return 1
	}
	return 0
}

// CheckInstallable is the manifest part of the upgrade preflight: the product
// matches, the release is not older than or equal to the running one unless
// allowDowngrade is set, and min_upgrade_from is met. current may be empty
// (first install is refused by the installer, not here).
func (m *Manifest) CheckInstallable(product, current string, allowDowngrade bool) error {
	if m.Product != product {
		return fmt.Errorf("this release is for %s, not %s", m.Product, product)
	}
	if current == "" || current == "dev" {
		return nil
	}
	if ValidVersion(current) != nil {
		return fmt.Errorf("the running version %q cannot be compared", current)
	}
	if !allowDowngrade && Compare(m.Version, current) <= 0 {
		return fmt.Errorf("release %s is not newer than the running %s", m.Version, current)
	}
	if m.MinUpgradeFrom != "" && Compare(current, m.MinUpgradeFrom) < 0 {
		return fmt.Errorf("upgrade from %s is not supported; go to %s first", current, m.MinUpgradeFrom)
	}
	return nil
}

// SumHex is the lower-case hex form checks compare with.
func SumHex(sum []byte) string { return hex.EncodeToString(sum) }
