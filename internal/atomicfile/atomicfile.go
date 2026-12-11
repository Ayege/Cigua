// Package atomicfile replaces files so that a reader, or a restart after a
// crash, sees the old file or the new one and never a partial one (B479).
// Every adapter that rewrites a file of its own goes through it, so the
// steps cannot drift apart between copies.
package atomicfile

import (
	"os"
	"path/filepath"
)

// Pending is a temporary file beside the file it will replace: write to it,
// then call Replace. Cleanup removes it if it was not renamed, so defer it
// right after Create.
type Pending struct {
	*os.File
	path     string
	replaced bool
}

// Create creates path's directory (0750) when missing and a temporary file
// beside path (mode 0600) named after it with a leading dot, so a glob on
// path's extension does not match it.
func Create(path string) (*Pending, error) {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*")
	if err != nil {
		return nil, err
	}
	return &Pending{File: f, path: path}, nil
}

// Replace syncs and closes the temporary file and renames it over path.
func (p *Pending) Replace() error {
	if err := p.Sync(); err != nil {
		return err
	}
	if err := p.Close(); err != nil {
		return err
	}
	if err := os.Rename(p.Name(), p.path); err != nil {
		return err
	}
	p.replaced = true
	return nil
}

// Cleanup closes and removes the temporary file unless Replace renamed it.
func (p *Pending) Cleanup() {
	if p.replaced {
		return
	}
	_ = p.Close()
	_ = os.Remove(p.Name())
}

// Write replaces path with b through a Pending file.
func Write(path string, b []byte) error {
	p, err := Create(path)
	if err != nil {
		return err
	}
	defer p.Cleanup()
	if _, err := p.Write(b); err != nil {
		return err
	}
	return p.Replace()
}
