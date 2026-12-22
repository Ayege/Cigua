// Package unreadfiles finds the files of a scanned folder that are of a known
// model format and that no scanner read (ports.UnreadFiles, B673).
package unreadfiles

import (
	"context"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// skipDirs are the folders the scanners do not enter (the pickle scanner's
// SKIP_DIRS): what is in them was not meant to be read, and is not listed.
var skipDirs = map[string]bool{".git": true, "node_modules": true, ".venv": true, "venv": true, "__pycache__": true}

// Finder implements ports.UnreadFiles on the local file system.
type Finder struct{}

var _ ports.UnreadFiles = Finder{}

// Unread implements ports.UnreadFiles. It walks root as the scanners do: it
// does not follow a link inside the tree and skips skipDirs, and a link given
// as root is followed when it names a folder. A link to a file of a known
// format is listed whatever claims there are, as the scanners read only
// regular files. A file with no content is not listed, since it has nothing
// to read. Another kind of file (a socket, a device) is left alone.
func (Finder) Unread(ctx context.Context, root string, formats []domain.ModelFormat, claims []domain.ReadClaim, limit int) ([]domain.UnreadFile, int, error) {
	var out []domain.UnreadFile
	total := 0
	add := func(rel, format string, kinds []string, link bool) {
		total++
		if len(out) < limit {
			out = append(out, domain.UnreadFile{Rel: rel, Format: format, Kinds: kinds, Link: link})
		}
	}
	info, err := os.Lstat(root)
	if err != nil {
		return nil, 0, err
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		target, err := os.Stat(root)
		if err != nil {
			return nil, 0, err
		}
		if !target.IsDir() {
			if f := linkFormat(filepath.Base(root), formats); f != "" {
				add("", f, nil, true)
			}
			return out, total, nil
		}
		if root, err = filepath.EvalSymlinks(root); err != nil {
			return nil, 0, err
		}
	} else if !info.IsDir() {
		if info.Mode().IsRegular() && info.Size() > 0 {
			if f, kinds, unread := domain.UnreadFormat(filepath.Base(root), false, headOf(root), formats, claims); unread {
				add("", f, kinds, false)
			}
		}
		return out, total, nil
	}
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		if p == root {
			return nil
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return rerr
		}
		rel = filepath.ToSlash(rel)
		switch {
		case d.Type()&fs.ModeSymlink != 0:
			if f := linkFormat(d.Name(), formats); f != "" {
				add(rel, f, nil, true)
			}
		case d.IsDir():
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			// A folder format is one unit, read or not, so what is in it is
			// not listed one by one.
			if f, _, unread := domain.UnreadFormat(d.Name(), true, nil, formats, claims); f != "" {
				if unread {
					add(rel, f, nil, false)
				}
				return filepath.SkipDir
			}
		case d.Type().IsRegular():
			if fi, ierr := d.Info(); ierr != nil || fi.Size() == 0 {
				return ierr
			}
			if f, kinds, unread := domain.UnreadFormat(d.Name(), false, headOf(p), formats, claims); unread {
				add(rel, f, kinds, false)
			}
		}
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	return out, total, nil
}

// linkFormat is the format a link's name is of, as a file or as a folder.
func linkFormat(name string, formats []domain.ModelFormat) string {
	for _, dir := range []bool{false, true} {
		if f, _, _ := domain.UnreadFormat(name, dir, nil, formats, nil); f != "" {
			return f
		}
	}
	return ""
}

// headOf reads the start of the file at p when it is asked for. A file that
// cannot be read gives nothing, which no claim of content accepts.
func headOf(p string) func() []byte {
	return func() []byte {
		f, err := os.Open(p) // #nosec G304 -- a file of the folder being scanned
		if err != nil {
			return nil
		}
		defer f.Close()
		b := make([]byte, domain.HeadBytes)
		n, _ := io.ReadFull(f, b)
		return b[:n]
	}
}
