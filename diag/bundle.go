package diag

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Bundle limits.
const (
	DefaultBundleMB = 32
	MaxBundleMB     = 256
	manifestReserve = 128 << 10
	// KeepBundles and KeepBundleBytes bound what stays on the node.
	KeepBundles     = 3
	KeepBundleBytes = 512 << 20
	// ManifestName is the last member of the archive.
	ManifestName = "manifest.json"
	// BundleSchema is the manifest version.
	BundleSchema = 1
)

// minBundleBytes is the smallest cap; memberMax caps one member (uncompressed) and the cap check reserves
// room for one more member and the manifest. Variables so a test can use small ones.
var (
	minBundleBytes int64 = 4 << 20
	memberMax            = 1 << 20
)

// BundleArgs are the arguments of support.bundle.
type BundleArgs struct {
	// JournalLines is how many lines of each unit's journal go in (0: 1000; 50 to 5000).
	JournalLines int `json:"journal_lines,omitempty"`
	// NoJournal leaves the journals out (a small bundle).
	NoJournal bool `json:"no_journal,omitempty"`
	// MaxMB caps the archive (4 to 256, default 32).
	MaxMB int    `json:"max_mb,omitempty"`
	Note  string `json:"note,omitempty"`
}

func (a *BundleArgs) Validate() error {
	if a.JournalLines == 0 {
		a.JournalLines = 1000
	}
	if a.MaxMB == 0 {
		a.MaxMB = DefaultBundleMB
	}
	if err := inRange("journal_lines", a.JournalLines, 50, 5000); err != nil {
		return err
	}
	if err := inRange("max_mb", a.MaxMB, 4, MaxBundleMB); err != nil {
		return err
	}
	if !okNote(a.Note) {
		return errors.New("the note is at most 200 printable characters")
	}
	return nil
}

// FileSpec names a configuration file (or a glob) the bundle carries, redacted.
type FileSpec struct {
	Path string
	// Max truncates a larger file (the end is kept, a log-like file; default 256 KiB).
	Max int64
}

// Collector adds product state (the HA state, plan summaries) as one member.
type Collector struct {
	// Name is the member name under product/, for example "ha-state.json".
	Name    string
	Collect func(ctx context.Context) ([]byte, error)
}

// Entry is one member of the archive, or one that could not be added.
type Entry struct {
	Name      string `json:"name"`
	Source    string `json:"source"`
	Size      int64  `json:"size"`
	SHA256    string `json:"sha256,omitempty"`
	Redacted  bool   `json:"redacted,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
	Error     string `json:"error,omitempty"`
}

// Manifest is the last member of the archive and the job result.
type Manifest struct {
	Schema   int            `json:"schema"`
	Product  string         `json:"product"`
	Host     string         `json:"host"`
	Created  time.Time      `json:"created"`
	Note     string         `json:"note,omitempty"`
	Redactor string         `json:"redactor"`
	CapBytes int64          `json:"cap_bytes"`
	Bytes    int64          `json:"bytes"`
	Complete bool           `json:"complete"`
	Entries  []Entry        `json:"entries"`
	Skipped  []string       `json:"skipped,omitempty"`
	Args     BundleArgs     `json:"args"`
	Versions map[string]any `json:"versions,omitempty"`
}

type countWriter struct {
	w io.Writer
	n int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

type bundler struct {
	r    *Runner
	cfg  *Config
	a    BundleArgs
	tw   *tar.Writer
	gz   *gzip.Writer
	cw   *countWriter
	cap  int64
	now  time.Time
	man  Manifest
	full bool
}

func (b *bundler) red() Redactor {
	if b.cfg.Redactor != nil {
		return b.cfg.Redactor
	}
	return Default
}

// add writes one member. data is cut to memberMax; the archive stops growing at the cap.
func (b *bundler) add(name, source string, data []byte, redacted, truncated bool) {
	if b.full {
		b.man.Skipped = append(b.man.Skipped, name)
		return
	}
	if b.cw.n+manifestReserve+int64(memberMax) > b.cap {
		b.full = true
		b.man.Skipped = append(b.man.Skipped, name)
		return
	}
	if len(data) > memberMax {
		data, truncated = data[len(data)-memberMax:], true
	}
	name = path.Clean(strings.TrimPrefix(name, "/"))
	if name == "." || strings.HasPrefix(name, "..") {
		b.man.Entries = append(b.man.Entries, Entry{Name: name, Source: source, Error: "bad member name"})
		return
	}
	sum := sha256.Sum256(data)
	hdr := &tar.Header{Name: name, Mode: 0o640, Size: int64(len(data)), ModTime: b.now, Format: tar.FormatPAX}
	if err := b.tw.WriteHeader(hdr); err == nil {
		_, err = b.tw.Write(data)
		if err == nil {
			_ = b.tw.Flush()
			_ = b.gz.Flush()
		}
	}
	b.man.Entries = append(b.man.Entries, Entry{Name: name, Source: source, Size: int64(len(data)), SHA256: hex.EncodeToString(sum[:]),
		Redacted: redacted, Truncated: truncated})
}

func (b *bundler) fail(name, source string, err error) {
	b.man.Entries = append(b.man.Entries, Entry{Name: name, Source: source, Error: trim(err.Error(), 300)})
}

// cmd runs argv and adds its output as a member.
func (b *bundler) cmd(ctx context.Context, name string, redact bool, argvs ...[]string) {
	var out bytes.Buffer
	var src []string
	trunc := false
	for _, argv := range argvs {
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		res := b.r.exec().Run(cctx, argv, ExecOpts{MaxOut: memberMax})
		cancel()
		src = append(src, strings.Join(argv, " "))
		if len(argvs) > 1 {
			fmt.Fprintf(&out, "$ %s\n", strings.Join(argv, " "))
		}
		if res.Err != nil && len(res.Out) == 0 {
			b.fail(name, "cmd:"+strings.Join(src, "; "), res.Err)
			return
		}
		out.Write(res.Out)
		if len(argvs) > 1 {
			out.WriteByte('\n')
		}
		trunc = trunc || res.Truncated
	}
	data := out.Bytes()
	if redact {
		data = b.red().Redact(name, data)
	}
	b.add(name, "cmd:"+strings.Join(src, "; "), data, redact, trunc)
}

func (b *bundler) file(spec FileSpec) {
	matches, err := filepath.Glob(spec.Path)
	if err != nil || len(matches) == 0 {
		b.fail("config"+spec.Path, "file:"+spec.Path, errors.New("not present"))
		return
	}
	sort.Strings(matches)
	for _, p := range matches {
		name := "config/" + strings.TrimPrefix(p, "/")
		if neverFile(p) {
			b.man.Entries = append(b.man.Entries, Entry{Name: name, Source: "file:" + p, Error: "never included (a private key or sealed credential file)"})
			continue
		}
		st, err := os.Stat(p)
		if err != nil || !st.Mode().IsRegular() {
			b.fail(name, "file:"+p, errors.New("not a regular file"))
			continue
		}
		max := spec.Max
		if max <= 0 || max > int64(memberMax) {
			max = 256 << 10
		}
		data, trunc, err := readTail(p, max)
		if err != nil {
			b.fail(name, "file:"+p, err)
			continue
		}
		b.add(name, "file:"+p, b.red().Redact(p, data), true, trunc)
	}
}

// readTail reads a file, keeping the last max bytes of a larger one.
func readTail(p string, max int64) ([]byte, bool, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	trunc := st.Size() > max
	if trunc {
		if _, err := f.Seek(st.Size()-max, io.SeekStart); err != nil {
			return nil, false, err
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, max))
	return data, trunc, err
}

// BuildBundle writes the support bundle to dir/<id>.tar.gz and returns its manifest.
func (r *Runner) BuildBundle(ctx context.Context, cfg *Config, dir, id string, a BundleArgs) (*Manifest, string, error) {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, "", err
	}
	pruneFiles(dir, ".gz", KeepBundles-1, KeepBundleBytes)
	final := filepath.Join(dir, id+".tar.gz")
	tmp, err := os.OpenFile(final+".part", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o640)
	if err != nil {
		return nil, "", err
	}
	defer os.Remove(final + ".part")
	cw := &countWriter{w: tmp}
	gz := gzip.NewWriter(cw)
	b := &bundler{r: r, cfg: cfg, a: a, gz: gz, cw: cw, tw: tar.NewWriter(gz), cap: int64(a.MaxMB) << 20, now: time.Now().UTC()}
	if b.cap < minBundleBytes {
		b.cap = minBundleBytes
	}
	host, _ := os.Hostname()
	b.man = Manifest{Schema: BundleSchema, Product: cfg.Product, Host: host, Created: b.now, Note: a.Note, Redactor: b.red().Name(),
		CapBytes: b.cap, Args: a, Entries: []Entry{}}
	b.collect(ctx)
	b.man.Complete = len(b.man.Skipped) == 0
	_ = gz.Flush()
	b.man.Bytes = cw.n
	mj, _ := json.MarshalIndent(&b.man, "", "  ")
	hdr := &tar.Header{Name: ManifestName, Mode: 0o640, Size: int64(len(mj)), ModTime: b.now, Format: tar.FormatPAX}
	if err := b.tw.WriteHeader(hdr); err != nil {
		return nil, "", err
	}
	if _, err := b.tw.Write(mj); err != nil {
		return nil, "", err
	}
	if err := b.tw.Close(); err != nil {
		return nil, "", err
	}
	if err := gz.Close(); err != nil {
		return nil, "", err
	}
	if err := tmp.Sync(); err != nil {
		return nil, "", err
	}
	if err := tmp.Close(); err != nil {
		return nil, "", err
	}
	if err := os.Rename(final+".part", final); err != nil {
		return nil, "", err
	}
	st, err := os.Stat(final)
	if err != nil {
		return nil, "", err
	}
	b.man.Bytes = st.Size()
	return &b.man, final, nil
}

func (b *bundler) collect(ctx context.Context) {
	c := b.cfg
	// versions
	ver := map[string]any{"product": c.Product}
	if c.Versions != nil {
		for k, v := range c.Versions(ctx) {
			ver[k] = v
		}
	}
	if len(c.Packages) > 0 {
		argv := append([]string{"dpkg-query", "-W", "-f", "${Package}\t${Version}\n"}, c.Packages...)
		res := b.r.exec().Run(ctx, argv, ExecOpts{MaxOut: 64 << 10})
		pk := map[string]string{}
		for _, l := range strings.Split(string(res.Out), "\n") {
			if f := strings.SplitN(l, "\t", 2); len(f) == 2 {
				pk[f[0]] = f[1]
			}
		}
		ver["packages"] = pk
	}
	b.man.Versions = ver
	vj, _ := json.MarshalIndent(ver, "", "  ")
	b.add("system/versions.json", "versions", vj, false, false)
	b.cmd(ctx, "system/uname.txt", false, []string{"uname", "-a"}, []string{"uptime"}, []string{"hostnamectl"}, []string{"timedatectl", "status"})
	if !c.NoSystemFiles {
		b.file(FileSpec{Path: "/etc/os-release"})
	}

	// unit status
	var units bytes.Buffer
	for _, u := range c.Units {
		res := b.r.exec().Run(ctx, []string{"systemctl", "show", u, "--no-pager", "-p",
			"Id,Description,LoadState,ActiveState,SubState,UnitFileState,MainPID,ExecMainStatus,ExecMainStartTimestamp,NRestarts,Result"}, ExecOpts{MaxOut: 8 << 10})
		units.Write(res.Out)
		units.WriteByte('\n')
	}
	b.add("units/status.txt", "cmd:systemctl show", units.Bytes(), false, false)
	b.cmd(ctx, "units/failed.txt", false, []string{"systemctl", "--failed", "--no-legend", "--plain", "--no-pager"})

	// network
	b.cmd(ctx, "network/addr.txt", false, []string{"ip", "-d", "addr", "show"})
	b.cmd(ctx, "network/link.txt", false, []string{"ip", "-s", "link", "show"})
	b.cmd(ctx, "network/route.txt", false, []string{"ip", "-4", "route", "show", "table", "all"}, []string{"ip", "-6", "route", "show", "table", "all"})
	b.cmd(ctx, "network/rule.txt", false, []string{"ip", "-4", "rule", "show"}, []string{"ip", "-6", "rule", "show"})
	b.cmd(ctx, "network/neigh.txt", false, []string{"ip", "neigh", "show"})
	b.cmd(ctx, "network/sockets.txt", false, []string{"ss", "-s"}, []string{"ss", "-tulnp"})
	b.cmd(ctx, "network/sysctl.txt", false, []string{"sysctl", "net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding", "net.ipv4.conf.all.rp_filter", "net.core.rmem_max", "net.core.wmem_max"})
	b.cmd(ctx, "network/nft.txt", true, []string{"nft", "list", "ruleset"})
	if !c.NoSystemFiles {
		b.file(FileSpec{Path: "/etc/resolv.conf"})
		b.file(FileSpec{Path: "/etc/hosts"})
	}

	// disk
	b.cmd(ctx, "disk/df.txt", false, []string{"df", "-hT"}, []string{"df", "-i"})
	b.cmd(ctx, "disk/free.txt", false, []string{"free", "-m"})
	b.cmd(ctx, "disk/lsblk.txt", false, []string{"lsblk", "-o", "NAME,SIZE,TYPE,FSTYPE,MOUNTPOINT"})
	for _, d := range c.DiskPaths {
		b.cmd(ctx, "disk/du-"+safeName(d)+".txt", false, []string{"du", "-xsk", d})
	}

	// product state
	for _, col := range c.Collectors {
		data, err := col.Collect(ctx)
		if err != nil {
			b.fail("product/"+col.Name, "collector:"+col.Name, err)
			continue
		}
		b.add("product/"+col.Name, "collector:"+col.Name, b.red().Redact(col.Name, data), true, false)
	}

	// configuration
	for _, f := range c.Files {
		b.file(f)
	}

	// journals: last, they are the bulk
	if !b.a.NoJournal {
		for _, u := range c.Units {
			b.journal(ctx, u, []string{"journalctl", "--no-pager", "-o", "short-iso", "-n", strconv.Itoa(b.a.JournalLines), "-u", u})
		}
		b.journal(ctx, "kernel", []string{"journalctl", "--no-pager", "-o", "short-iso", "-n", "500", "-k"})
	}
}

func (b *bundler) journal(ctx context.Context, name string, argv []string) {
	res := b.r.exec().Run(ctx, argv, ExecOpts{MaxOut: memberMax})
	if res.Err != nil && len(res.Out) == 0 {
		b.fail("journal/"+name+".log", "cmd:"+strings.Join(argv, " "), res.Err)
		return
	}
	b.add("journal/"+name+".log", "cmd:"+strings.Join(argv, " "), b.red().Redact(name, res.Out), true, res.Truncated)
}

func safeName(p string) string {
	return strings.Trim(strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' {
			return r
		}
		return '_'
	}, p), "_")
}
