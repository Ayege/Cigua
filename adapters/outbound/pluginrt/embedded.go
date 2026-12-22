package pluginrt

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// CacheDirEnv overrides where the embedded scanner is written.
const CacheDirEnv = "CIGUA_CACHE_DIR"

// SelfAgentConfig, when a binary sets it, is the command line that runs the
// agent-config scanner from that binary itself (cmd/cigua does: a
// `go install`ed cigua has no cigua-agent-config-scanner beside it). It is
// used only when the scanner is found neither next to the binary nor on PATH.
var SelfAgentConfig func() []string

// EmbeddedPickle is the source of the pickle scanner built into the binary,
// and its SHA-256, set by a binary that carries it. A pickle scanner found
// next to the binary or on PATH is preferred.
var EmbeddedPickle struct {
	Source []byte
	SHA256 string
}

// cacheDir is the directory the embedded scanner is kept in.
func cacheDir() (string, error) {
	if d := os.Getenv(CacheDirEnv); d != "" {
		return d, nil
	}
	d, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("no cache directory (set %s): %w", CacheDirEnv, err)
	}
	return filepath.Join(d, "cigua"), nil
}

// ExtractEmbeddedPickle writes the embedded pickle scanner under the cache
// directory, in a folder named by its SHA-256, and returns its path. A file
// already there is used only when its bytes hash to the embedded SHA-256 and
// only the owner can write it; any other is replaced. The directory must be
// the user's own and closed to others, so a file cannot be swapped between
// this check and the run by anyone but the user.
func ExtractEmbeddedPickle() (string, error) {
	if len(EmbeddedPickle.Source) == 0 {
		return "", errors.New("this build carries no pickle scanner")
	}
	sum := sha256.Sum256(EmbeddedPickle.Source)
	if hex.EncodeToString(sum[:]) != EmbeddedPickle.SHA256 {
		return "", errors.New("the embedded pickle scanner does not match its SHA-256")
	}
	base, err := cacheDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(base, "pickle-scanner", EmbeddedPickle.SHA256)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	for _, d := range []string{base, filepath.Dir(dir), dir} {
		if err := checkPrivateDir(d); err != nil {
			return "", err
		}
	}
	path := filepath.Join(dir, PickleScannerBin)
	if ok, _ := sameFile(path, sum[:]); ok {
		return path, nil
	}
	// Replace through a temporary name in the same private directory: the
	// scanner is never half written, and a link planted at path is replaced,
	// not followed.
	tmp, err := os.CreateTemp(dir, ".extract-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name()) //nolint:errcheck // gone after the rename
	if _, err := tmp.Write(EmbeddedPickle.Source); err != nil {
		tmp.Close() //nolint:errcheck // the write error is the one to report
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Chmod(tmp.Name(), 0o500); err != nil { // #nosec G302 -- a script the owner runs
		return "", err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return "", err
	}
	if ok, err := sameFile(path, sum[:]); !ok {
		return "", fmt.Errorf("the pickle scanner written to %s does not read back as written: %v", path, err)
	}
	return path, nil
}

// sameFile says whether path is a regular file (not a link) that only its
// owner can write, whose bytes hash to want.
func sameFile(path string, want []byte) (bool, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return false, err
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o022 != 0 {
		return false, errors.New("not a regular file closed to others")
	}
	b, err := os.ReadFile(path) // #nosec G304 -- the cache file this package writes
	if err != nil {
		return false, err
	}
	got := sha256.Sum256(b)
	if !bytes.Equal(got[:], want) {
		return false, errors.New("content differs")
	}
	return true, nil
}

// checkPrivateDir refuses a cache directory that another user owns or can
// write. Windows has no such bits; the user's cache directory is private there.
func checkPrivateDir(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if runtime.GOOS == "windows" {
		return nil
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s can be written by others; remove it or set %s", dir, CacheDirEnv)
	}
	if ownedByOther(fi) {
		return fmt.Errorf("%s belongs to another user; set %s", dir, CacheDirEnv)
	}
	return nil
}
