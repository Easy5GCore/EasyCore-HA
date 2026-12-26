package release

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// DefaultMaxUpload is the upload cap, about 2 GiB.
const DefaultMaxUpload int64 = 2 << 30

// ErrTooLarge means the upload went past its cap.
var ErrTooLarge = errors.New("the release upload is larger than the allowed size")

// Received is an upload on disk.
type Received struct {
	Path   string // the file in the staging area
	SHA256 string // lower-case hex
	Size   int64
}

// Receive streams r into a new file in dir (created, 0700) and returns its
// sha256. It never holds more than max bytes: it reads max+1 and fails with
// ErrTooLarge when the body is longer. On any failure the partial file is
// removed. contentLength is the request's declared length (-1 if unknown); a
// declared length above max is refused before reading.
func Receive(r io.Reader, dir string, max, contentLength int64) (*Received, error) {
	if max <= 0 {
		max = DefaultMaxUpload
	}
	if contentLength > max {
		return nil, ErrTooLarge
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	f, err := os.CreateTemp(dir, "upload-*.tar.gz.partial")
	if err != nil {
		return nil, err
	}
	name := f.Name()
	ok := false
	defer func() {
		if !ok {
			f.Close()
			os.Remove(name)
		}
	}()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(r, max+1))
	if err != nil {
		return nil, fmt.Errorf("receiving the release: %w", err)
	}
	if n > max {
		return nil, ErrTooLarge
	}
	if n == 0 {
		return nil, errors.New("the release upload is empty")
	}
	if err := f.Sync(); err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	final := filepath.Join(dir, "upload-"+SumHex(h.Sum(nil))[:16]+".tar.gz")
	if err := os.Rename(name, final); err != nil {
		return nil, err
	}
	ok = true
	return &Received{Path: final, SHA256: SumHex(h.Sum(nil)), Size: n}, nil
}
