package release

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// Errors a caller can map to HTTP statuses.
var (
	ErrUnsigned    = errors.New("the release is unsigned and no sha256 was pinned")
	ErrSHAMismatch = errors.New("the release sha256 does not match the pinned value")
	ErrExists      = errors.New("this version is already staged")
	ErrBadArchive  = errors.New("bad release archive")
)

// Limits bounds what Stage unpacks (a gzip bomb or a runaway tarball).
type Limits struct {
	MaxFiles int   // entries, default 50000
	MaxBytes int64 // total uncompressed payload, default 16 GiB
}

func (l Limits) files() int {
	if l.MaxFiles > 0 {
		return l.MaxFiles
	}
	return 50000
}

func (l Limits) bytes() int64 {
	if l.MaxBytes > 0 {
		return l.MaxBytes
	}
	return 16 << 30
}

// Policy says whom to trust.
type Policy struct {
	// Keys are the trusted release keys.
	Keys *Keyring
	// PinnedSHA256 is the sha256 the owner gave for the tarball
	// (X-Release-SHA256). When set it must match. With no signature it is the
	// whole trust (the "sha256-pinned" path for builds EasyManager made itself).
	PinnedSHA256 string
	// Signature overrides the release.sig inside the tarball
	// (X-Release-Signature).
	Signature []byte
}

// Staged is a verified release on disk.
type Staged struct {
	Manifest *Manifest
	Dir      string // <root>/<version>
	SHA256   string // of the tarball
	SignedBy string // key name, empty on the pinned path
	Pinned   bool
}

// Stage verifies a received tarball and unpacks it to <root>/<version>.
//
// Order: the tarball sha256 against the pin; release.json and its signature
// (or the pin) are checked before any payload file is written; the payload is
// unpacked into a hidden temporary directory under root with every path
// checked; every file's sha256 and size must match the manifest and no file may
// be missing or extra; only then is the directory renamed to its final name and
// made read-only. On any failure the temporary directory is removed.
func Stage(rcv *Received, root string, pol Policy, lim Limits) (*Staged, error) {
	if pol.PinnedSHA256 != "" && !strings.EqualFold(pol.PinnedSHA256, rcv.SHA256) {
		return nil, ErrSHAMismatch
	}
	prefix, mb, sigIn, err := scanArchive(rcv.Path, lim)
	if err != nil {
		return nil, err
	}
	m, err := ParseManifest(mb)
	if err != nil {
		return nil, err
	}
	sig := pol.Signature
	if len(sig) == 0 {
		sig = sigIn
	}
	st := &Staged{Manifest: m, SHA256: rcv.SHA256}
	switch {
	case len(sig) > 0:
		sig, err := ParseSignature(sig)
		if err != nil {
			return nil, err
		}
		name, err := pol.Keys.Verify(mb, sig)
		if err != nil {
			return nil, err
		}
		st.SignedBy = name
	case pol.PinnedSHA256 != "":
		st.Pinned = true
	default:
		return nil, ErrUnsigned
	}
	if err := os.MkdirAll(root, 0o755); err != nil {
		return nil, err
	}
	final := filepath.Join(root, m.Version)
	if _, err := os.Lstat(final); err == nil {
		return nil, ErrExists
	}
	tmp, err := os.MkdirTemp(root, ".stage-")
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			removeAll(tmp)
		}
	}()
	sums, err := extract(rcv.Path, tmp, prefix, lim)
	if err != nil {
		return nil, err
	}
	if err := checkFiles(m, sums); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(tmp, ManifestName), mb, 0o444); err != nil {
		return nil, err
	}
	if len(sigIn) > 0 || len(pol.Signature) > 0 {
		b := sigIn
		if len(pol.Signature) > 0 {
			b = pol.Signature
		}
		if err := os.WriteFile(filepath.Join(tmp, SignatureName), b, 0o444); err != nil {
			return nil, err
		}
	}
	if err := lockTree(tmp); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, final); err != nil {
		return nil, err
	}
	ok = true
	st.Dir = final
	return st, nil
}

type sum struct {
	sha  string
	size int64
}

// entryName normalises a tar entry name and strips the archive prefix.
// skip is true for the prefix directory itself.
func entryName(name, prefix string) (rel string, skip bool, err error) {
	n := strings.TrimPrefix(name, "./")
	n = strings.TrimSuffix(n, "/")
	if n == "" || n == "." {
		return "", true, nil
	}
	if _, err := CleanPath(n); err != nil {
		return "", false, fmt.Errorf("%w: %v", ErrBadArchive, err)
	}
	if prefix == "" {
		return n, false, nil
	}
	if n == strings.TrimSuffix(prefix, "/") {
		return "", true, nil
	}
	if !strings.HasPrefix(n, prefix) {
		return "", false, fmt.Errorf("%w: %s is outside %s", ErrBadArchive, n, prefix)
	}
	return strings.TrimPrefix(n, prefix), false, nil
}

func openTar(p string) (*tar.Reader, func(), error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, nil, err
	}
	zr, err := gzip.NewReader(f)
	if err != nil {
		f.Close()
		return nil, nil, fmt.Errorf("%w: %v", ErrBadArchive, err)
	}
	return tar.NewReader(zr), func() { zr.Close(); f.Close() }, nil
}

// scanArchive makes the first pass: it checks every header, finds the archive
// prefix and reads release.json and release.sig (both small) without writing
// anything.
func scanArchive(p string, lim Limits) (prefix string, manifest, sig []byte, err error) {
	tr, closeFn, err := openTar(p)
	if err != nil {
		return "", nil, nil, err
	}
	defer closeFn()
	type small struct{ m, s []byte }
	found := map[string]*small{}
	count := 0
	var total int64
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", nil, nil, fmt.Errorf("%w: %v", ErrBadArchive, err)
		}
		if count++; count > lim.files() {
			return "", nil, nil, fmt.Errorf("%w: too many entries", ErrBadArchive)
		}
		if err := checkHeader(h); err != nil {
			return "", nil, nil, err
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		if total += h.Size; total > lim.bytes() {
			return "", nil, nil, fmt.Errorf("%w: unpacked size is over the limit", ErrBadArchive)
		}
		n := strings.TrimPrefix(h.Name, "./")
		base := path.Base(n)
		dir := path.Dir(n)
		if base != ManifestName && base != SignatureName {
			continue
		}
		if dir != "." && strings.Contains(dir, "/") {
			continue // only the root or one top directory
		}
		if h.Size > MaxManifestSize {
			return "", nil, nil, fmt.Errorf("%w: %s is too large", ErrBadArchive, base)
		}
		b, err := io.ReadAll(io.LimitReader(tr, MaxManifestSize))
		if err != nil {
			return "", nil, nil, fmt.Errorf("%w: %v", ErrBadArchive, err)
		}
		pre := ""
		if dir != "." {
			pre = dir + "/"
		}
		s := found[pre]
		if s == nil {
			s = &small{}
			found[pre] = s
		}
		if base == ManifestName {
			s.m = b
		} else {
			s.s = b
		}
	}
	if len(found) != 1 {
		if len(found) == 0 {
			return "", nil, nil, fmt.Errorf("%w: no %s", ErrBadArchive, ManifestName)
		}
		return "", nil, nil, fmt.Errorf("%w: more than one %s", ErrBadArchive, ManifestName)
	}
	for pre, s := range found {
		if s.m == nil {
			return "", nil, nil, fmt.Errorf("%w: no %s", ErrBadArchive, ManifestName)
		}
		return pre, s.m, s.s, nil
	}
	return
}

func checkHeader(h *tar.Header) error {
	switch h.Typeflag {
	case tar.TypeReg, tar.TypeDir:
	case tar.TypeXGlobalHeader:
		return nil
	default:
		return fmt.Errorf("%w: %s is a link or special file (type %q)", ErrBadArchive, h.Name, h.Typeflag)
	}
	n := strings.TrimSuffix(strings.TrimPrefix(h.Name, "./"), "/")
	if n == "" || n == "." {
		return nil
	}
	if _, err := CleanPath(n); err != nil {
		return fmt.Errorf("%w: %v", ErrBadArchive, err)
	}
	if h.Size < 0 {
		return fmt.Errorf("%w: negative size", ErrBadArchive)
	}
	return nil
}

// extract unpacks the payload under dir, returning the sha256 and size of each
// regular file (keyed by relative path). release.json and release.sig are not
// written here.
func extract(p, dir, prefix string, lim Limits) (map[string]sum, error) {
	tr, closeFn, err := openTar(p)
	if err != nil {
		return nil, err
	}
	defer closeFn()
	sums := map[string]sum{}
	var total int64
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return sums, nil
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrBadArchive, err)
		}
		if h.Typeflag == tar.TypeXGlobalHeader {
			continue
		}
		rel, skip, err := entryName(h.Name, prefix)
		if err != nil {
			return nil, err
		}
		if skip {
			continue
		}
		if err := checkHeader(h); err != nil {
			return nil, err
		}
		dst := filepath.Join(dir, filepath.FromSlash(rel))
		if !within(dir, dst) {
			return nil, fmt.Errorf("%w: %s escapes the release directory", ErrBadArchive, rel)
		}
		if h.Typeflag == tar.TypeDir {
			if err := os.MkdirAll(dst, 0o755); err != nil {
				return nil, err
			}
			continue
		}
		if rel == ManifestName || rel == SignatureName {
			continue
		}
		if _, dup := sums[rel]; dup {
			return nil, fmt.Errorf("%w: %s appears twice", ErrBadArchive, rel)
		}
		if total += h.Size; total > lim.bytes() {
			return nil, fmt.Errorf("%w: unpacked size is over the limit", ErrBadArchive)
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return nil, err
		}
		mode := os.FileMode(0o644)
		if h.FileInfo().Mode()&0o111 != 0 {
			mode = 0o755
		}
		f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if err != nil {
			return nil, err
		}
		hh := sha256.New()
		n, err := io.Copy(io.MultiWriter(f, hh), io.LimitReader(tr, h.Size+1))
		cerr := f.Close()
		if err != nil {
			return nil, err
		}
		if cerr != nil {
			return nil, cerr
		}
		if n != h.Size {
			return nil, fmt.Errorf("%w: %s is shorter or longer than its header", ErrBadArchive, rel)
		}
		sums[rel] = sum{SumHex(hh.Sum(nil)), n}
	}
}

// within reports whether p is inside dir (both already joined).
func within(dir, p string) bool {
	r, err := filepath.Rel(dir, p)
	return err == nil && r != ".." && !strings.HasPrefix(r, ".."+string(filepath.Separator))
}

// checkFiles requires the unpacked set to be exactly the manifest's set.
func checkFiles(m *Manifest, got map[string]sum) error {
	want := map[string]File{}
	for _, f := range m.Files {
		want[f.Path] = f
	}
	for p, s := range got {
		f, ok := want[p]
		if !ok {
			return fmt.Errorf("%w: %s is in the archive but not in release.json", ErrBadArchive, p)
		}
		if s.sha != f.SHA256 {
			return fmt.Errorf("%w: %s does not match its sha256 in release.json", ErrBadArchive, p)
		}
		if f.Size > 0 && f.Size != s.size {
			return fmt.Errorf("%w: %s has the wrong size", ErrBadArchive, p)
		}
	}
	for p := range want {
		if _, ok := got[p]; !ok {
			return fmt.Errorf("%w: %s is in release.json but not in the archive", ErrBadArchive, p)
		}
	}
	return nil
}

// lockTree makes every file and directory read-only (the install runs as root
// and does not edit the staged tree).
func lockTree(dir string) error {
	var dirs []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			dirs = append(dirs, p)
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		return os.Chmod(p, info.Mode().Perm()&^0o222)
	})
	if err != nil {
		return err
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		if err := os.Chmod(dirs[i], 0o555); err != nil {
			return err
		}
	}
	return nil
}

// removeAll deletes a tree that lockTree may have made read-only.
func removeAll(dir string) error {
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() {
			_ = os.Chmod(p, 0o755)
		}
		return nil
	})
	return os.RemoveAll(dir)
}

// ReadManifest returns the manifest of a staged directory without trusting
// anything but the file (it was verified when staged).
func ReadManifest(dir string) (*Manifest, error) {
	b, err := os.ReadFile(filepath.Join(dir, ManifestName))
	if err != nil {
		return nil, err
	}
	return ParseManifest(bytes.TrimSpace(b))
}
