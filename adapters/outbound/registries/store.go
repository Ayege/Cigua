package registries

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// Limits bound one Fetch. A zero field takes its default. Hitting a limit is
// an error (ErrLimit); nothing is truncated.
type Limits struct {
	MaxTotalBytes  int64         // all files of one artifact (default 20 GiB)
	MaxFileBytes   int64         // one file (default 20 GiB)
	MaxFiles       int           // files in one artifact (default 2000)
	MaxAPIBytes    int64         // one JSON reply or OCI manifest (default 8 MiB)
	MaxRedirects   int           // per request (default 5)
	RequestTimeout time.Duration // connect, TLS, response headers, one API call (default 30s)
	TotalTimeout   time.Duration // one whole Fetch (default 30m)
}

// Default limits.
const (
	DefaultMaxTotalBytes  = 20 << 30
	DefaultMaxFileBytes   = 20 << 30
	DefaultMaxFiles       = 2000
	DefaultMaxAPIBytes    = 8 << 20
	DefaultMaxRedirects   = 5
	DefaultRequestTimeout = 30 * time.Second
	DefaultTotalTimeout   = 30 * time.Minute
)

func (l Limits) withDefaults() Limits {
	if l.MaxTotalBytes <= 0 {
		l.MaxTotalBytes = DefaultMaxTotalBytes
	}
	if l.MaxFileBytes <= 0 {
		l.MaxFileBytes = DefaultMaxFileBytes
	}
	if l.MaxFiles <= 0 {
		l.MaxFiles = DefaultMaxFiles
	}
	if l.MaxAPIBytes <= 0 {
		l.MaxAPIBytes = DefaultMaxAPIBytes
	}
	if l.MaxRedirects <= 0 {
		l.MaxRedirects = DefaultMaxRedirects
	}
	if l.RequestTimeout <= 0 {
		l.RequestTimeout = DefaultRequestTimeout
	}
	if l.TotalTimeout <= 0 {
		l.TotalTimeout = DefaultTotalTimeout
	}
	return l
}

const (
	maxPathLen    = 1024
	maxSegmentLen = 255
	maxPathDepth  = 32
)

// safeRelPath validates a file name that came from a registry and returns it
// unchanged. It accepts only a relative, slash-separated path whose segments
// are plain names: no "..", no ".", no empty segment (so no leading or
// trailing slash), no backslash, no NUL or other control character, no
// Windows drive or stream syntax, valid UTF-8.
func safeRelPath(name string) (string, error) {
	bad := func(why string) (string, error) {
		return "", fmt.Errorf("%w: %s", ErrUnsafePath, why)
	}
	if name == "" {
		return bad("empty name")
	}
	if len(name) > maxPathLen {
		return bad("name too long")
	}
	if !utf8.ValidString(name) {
		return bad("name is not UTF-8")
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f || r == '\\' || r == ':' {
			return bad("name has a control character, backslash or colon")
		}
	}
	segs := strings.Split(name, "/")
	if len(segs) > maxPathDepth {
		return bad("path too deep")
	}
	for _, s := range segs {
		if s == "" || s == "." || s == ".." {
			return bad("absolute path, empty segment or dot segment")
		}
		if len(s) > maxSegmentLen {
			return bad("segment too long")
		}
	}
	return name, nil
}

// dest is the fresh temporary directory one Fetch writes into. All writes go
// through an os.Root, so a name cannot leave the directory even through a
// symbolic link.
type dest struct {
	dir     string
	root    *os.Root
	lim     Limits
	total   int64
	entries int               // archive entries read (ocilayer.go), bounded by MaxFiles
	sums    map[string]string // file name -> sha256 hex
}

func newDest(lim Limits, tmpDir string) (*dest, error) {
	dir, err := os.MkdirTemp(tmpDir, "cigua-fetch-") // mode 0700
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	return &dest{dir: dir, root: root, lim: lim, sums: map[string]string{}}, nil
}

// discard removes everything written (used on any error).
func (d *dest) discard() {
	_ = d.root.Close()
	_ = os.RemoveAll(d.dir)
}

// reserve checks the file count before a download starts.
func (d *dest) reserve(name string, declared int64) (string, error) {
	name, err := safeRelPath(name)
	if err != nil {
		return "", err
	}
	if _, dup := d.sums[name]; dup {
		return "", fmt.Errorf("%w: duplicate file name", ErrUnsafePath)
	}
	if len(d.sums) >= d.lim.MaxFiles {
		return "", fmt.Errorf("%w: more than %d files", ErrLimit, d.lim.MaxFiles)
	}
	if declared > d.lim.MaxFileBytes {
		return "", fmt.Errorf("%w: file %q is %d bytes, limit %d", ErrLimit, name, declared, d.lim.MaxFileBytes)
	}
	if declared > d.lim.MaxTotalBytes-d.total {
		return "", fmt.Errorf("%w: artifact is larger than %d bytes", ErrLimit, d.lim.MaxTotalBytes)
	}
	return name, nil
}

// write stores r as name. declared is the size the registry announced (-1 when
// unknown) and wantSHA256 the hex digest it announced ("" when none). The
// file is removed again when a check fails.
func (d *dest) write(name string, r io.Reader, declared int64, wantSHA256 string) (err error) {
	name, err = d.reserve(name, declared)
	if err != nil {
		return err
	}
	if dir := path.Dir(name); dir != "." {
		if err := d.root.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("%w: cannot create directory for %q", ErrUnsafePath, name)
		}
	}
	// O_EXCL: never write through an existing entry (a name that differs only
	// by case on a case-insensitive file system is refused here).
	f, err := d.root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%w: file %q already exists", ErrUnsafePath, name)
		}
		return fmt.Errorf("create %q: %w", name, err)
	}
	defer func() {
		if cerr := f.Close(); err == nil && cerr != nil {
			err = cerr
		}
		if err != nil {
			_ = d.root.Remove(name)
		}
	}()
	allowed := min(d.lim.MaxFileBytes, d.lim.MaxTotalBytes-d.total)
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(r, allowed+1))
	if err != nil {
		return fmt.Errorf("download %q: %w", name, redactErr(err))
	}
	if n > allowed {
		return fmt.Errorf("%w: file %q exceeds the %d bytes still allowed", ErrLimit, name, allowed)
	}
	if declared >= 0 && n != declared {
		return fmt.Errorf("%w: file %q is %d bytes, registry announced %d", ErrDigestMismatch, name, n, declared)
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if wantSHA256 != "" && !strings.EqualFold(sum, wantSHA256) {
		return fmt.Errorf("%w: file %q has sha256 %s, registry announced %s", ErrDigestMismatch, name, sum, strings.ToLower(wantSHA256))
	}
	d.total += n
	d.sums[name] = sum
	return nil
}

// mkdir creates a directory (mode 0700) for an already validated name.
func (d *dest) mkdir(name string) error {
	if err := d.root.MkdirAll(name, 0o700); err != nil {
		return fmt.Errorf("%w: cannot create directory %q", ErrUnsafePath, name)
	}
	return nil
}

// drop removes a file written earlier, so that a later layer's file of the
// same name replaces it. The bytes it took still count toward MaxTotalBytes.
func (d *dest) drop(name string) error {
	if _, ok := d.sums[name]; !ok {
		return nil
	}
	if err := d.root.Remove(name); err != nil {
		return fmt.Errorf("%w: cannot replace %q", ErrUnsafePath, name)
	}
	delete(d.sums, name)
	return nil
}

// whiteout removes what an OCI whiteout hides (B544): the file or directory
// target, or with opaque the children of directory target ("" for the
// root). Files in keep, which the whiteout's own layer wrote, stay. Only
// counted files are removed, by the exact name they were written under, and
// then the directories left empty in target (pruneDirs), so a later layer
// can write a file of its name. It returns the files removed; the bytes they
// took still count toward MaxTotalBytes.
func (d *dest) whiteout(target string, opaque bool, keep map[string]bool) ([]string, error) {
	var removed []string
	for name := range d.sums {
		if !keep[name] && (target == "" || strings.HasPrefix(name, target+"/") || !opaque && name == target) {
			removed = append(removed, name)
		}
	}
	for _, name := range removed {
		if err := d.drop(name); err != nil {
			return nil, err
		}
	}
	if !opaque {
		d.pruneDirs(target)
	}
	return removed, nil
}

// pruneDirs removes the directory name and the directories in it that hold
// no file, deepest first. It never removes a file: on a file system that
// ignores case or Unicode normalization (macOS, Windows) name can reach a
// directory that also holds a file written under another spelling, which the
// image keeps, so it must stay counted and scanned.
func (d *dest) pruneDirs(name string) {
	if fi, err := d.root.Lstat(name); err != nil || !fi.IsDir() {
		return
	}
	if f, err := d.root.Open(name); err == nil {
		entries, _ := f.ReadDir(-1)
		_ = f.Close()
		for _, e := range entries {
			if e.IsDir() {
				d.pruneDirs(path.Join(name, e.Name()))
			}
		}
	}
	_ = d.root.Remove(name) // refused while a file is left in it
}

// digest is the artifact digest. One file: the SHA-256 of the file. Several
// files: the SHA-256 over "name NUL sha256hex LF" for each file in name
// order, which is the subject digest `cigua sign` computes for a directory.
func (d *dest) digest() string {
	names := make([]string, 0, len(d.sums))
	for n := range d.sums {
		names = append(names, n)
	}
	if len(names) == 1 {
		return digestPrefix + d.sums[names[0]]
	}
	sort.Strings(names)
	h := sha256.New()
	for _, n := range names {
		fmt.Fprintf(h, "%s\x00%s\n", n, d.sums[n])
	}
	return digestPrefix + hex.EncodeToString(h.Sum(nil))
}

// finish closes the root and returns the directory.
func (d *dest) finish() (string, error) {
	if len(d.sums) == 0 {
		return "", fmt.Errorf("%w: the artifact has no files", ErrBadResponse)
	}
	if err := d.root.Close(); err != nil {
		return "", err
	}
	return d.dir, nil
}

const digestPrefix = "sha256:"

// isHex reports whether s is n lower- or upper-case hex digits.
func isHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}
