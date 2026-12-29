// Package unreadfiles finds the files of a scanned folder that are of a known
// model format and that no scanner read (ports.UnreadFiles).
package unreadfiles

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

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
// as root is followed when it names a folder. The scanners read only regular
// files, so a link is listed (whatever claims there are) when it names a
// model, by its own name or its target's, or when it leads to a folder that
// the walk does not reach. A link whose target is inside the tree, where it
// is judged under its own path, is not listed. A file with no content is not
// listed, since it has nothing to read. Another kind of file (a socket, a
// device) is left alone.
func (Finder) Unread(ctx context.Context, root string, formats []domain.ModelFormat, claims []domain.ReadClaim, limit int) ([]domain.UnreadFile, int, error) {
	var out []domain.UnreadFile
	total := 0
	add := func(u domain.UnreadFile) {
		total++
		if len(out) < limit {
			out = append(out, u)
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
			if u, ok := linkOf(root, "", formats); ok {
				add(u)
			}
			return out, total, nil
		}
		if root, err = filepath.EvalSymlinks(root); err != nil {
			return nil, 0, err
		}
	} else if !info.IsDir() {
		if info.Mode().IsRegular() && info.Size() > 0 {
			if f, kinds, packed, unread := domain.UnreadFormat(filepath.Base(root), false, openFile(root), formats, claims); unread {
				add(domain.UnreadFile{Format: f, Kinds: kinds, Packed: packed})
			}
		}
		return out, total, nil
	}
	real, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, 0, err
	}
	beside := &neighbours{}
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
			if skipDirs[d.Name()] {
				return nil
			}
			if u, ok := linkOf(p, real, formats); ok {
				u.Rel = rel
				add(u)
			}
		case d.IsDir():
			if skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			// A folder format is one unit, read or not, so what is in it is
			// not listed one by one.
			if f, _, _, unread := domain.UnreadFormat(d.Name(), true, nil, formats, claims); f != "" {
				if unread {
					add(domain.UnreadFile{Rel: rel, Format: f})
				}
				return filepath.SkipDir
			}
		case d.Type().IsRegular():
			if fi, ierr := d.Info(); ierr != nil || fi.Size() == 0 {
				return ierr
			}
			if f, kinds, packed, unread := domain.UnreadFormat(d.Name(), false, openFile(p), formats, claims); unread && !other(p, f, packed, formats, beside) {
				add(domain.UnreadFile{Rel: rel, Format: f, Kinds: kinds, Packed: packed})
			}
		}
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	return out, total, nil
}

// neighbours remembers the directory of the last file asked about, since the
// walk goes through one directory after the other.
type neighbours struct {
	dir    string
	beside domain.Neighbours
}

func (n *neighbours) of(p string) domain.Neighbours {
	if dir := filepath.Dir(p); dir != n.dir {
		es, _ := os.ReadDir(dir) // one that cannot be read has no neighbours to go by
		names := make([]string, len(es))
		for i, e := range es {
			names[i] = e.Name()
		}
		n.dir, n.beside = dir, domain.NeighboursOf(names)
	}
	return n.beside
}

// other reports a file that has the extension of a model format and is the file
// of another program: a .bin that nothing says is a model, or a .pth that lists
// paths for Python. A compressed one is listed whatever its name.
func other(p, format, packed string, formats []domain.ModelFormat, beside *neighbours) bool {
	if packed != "" {
		return false
	}
	name := filepath.Base(p)
	if strings.EqualFold(filepath.Ext(name), ".pth") {
		return domain.PythonPathFile(name, headOf(p))
	}
	i := slices.IndexFunc(formats, func(f domain.ModelFormat) bool { return f.Name == format })
	return i >= 0 && formats[i].Shared && !domain.ModelNamed(name, filepath.Dir(p), beside.of(p))
}

func headOf(p string) []byte {
	f := openFile(p)()
	if f == nil {
		return nil
	}
	defer f.Close() // #nosec G307 -- read only
	b := make([]byte, domain.HeadBytes)
	n, _ := f.ReadAt(b, 0)
	return b[:n]
}

// linkOf judges the link at p, once, by where it leads: its own name or the
// name of what it resolves to is of a known format, as a file or a folder
// according to the target; or it leads to a folder that the walk of real (the
// folder scanned, with its links resolved) does not reach, whose content no
// scanner reads, and then the format is empty. A link whose target is in the
// tree is not listed, since it is judged there. A link that leads nowhere
// (dangling, or in a loop) is judged by its own name as a file or a folder.
// A walk of real is empty for a link given as the target of the scan.
func linkOf(p, real string, formats []domain.ModelFormat) (domain.UnreadFile, bool) {
	name := filepath.Base(p)
	var isDir bool
	resolved, err := filepath.EvalSymlinks(p)
	var fi fs.FileInfo
	if err == nil {
		fi, err = os.Stat(resolved)
	}
	if err != nil {
		for _, dir := range []bool{false, true} {
			if f, _, _, _ := domain.UnreadFormat(name, dir, nil, formats, nil); f != "" {
				return domain.UnreadFile{Format: f, Link: true}, true
			}
		}
		return domain.UnreadFile{}, false
	}
	if isDir = fi.IsDir(); !isDir && !fi.Mode().IsRegular() {
		return domain.UnreadFile{}, false
	}
	if real != "" && reached(real, resolved) {
		return domain.UnreadFile{}, false
	}
	for _, n := range []string{name, filepath.Base(resolved)} {
		if f, _, _, _ := domain.UnreadFormat(n, isDir, nil, formats, nil); f != "" {
			return domain.UnreadFile{Format: f, Link: true}, true
		}
	}
	return domain.UnreadFile{Link: true}, isDir && real != ""
}

// reached says whether the walk of real enters the path target (resolved):
// it is under real and in none of skipDirs.
func reached(real, target string) bool {
	rel, err := filepath.Rel(real, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		if skipDirs[part] {
			return false
		}
	}
	return true
}

// file is an open file with its size, as domain.File.
type file struct {
	*os.File
	size int64
}

func (f file) Size() int64 { return f.size }

// openFile gives the file at p when it is asked for. A file that cannot be
// read gives nothing, which no claim of content accepts.
func openFile(p string) func() domain.File {
	return func() domain.File {
		f, err := os.Open(p) // #nosec G304 -- a file of the folder being scanned
		if err != nil {
			return nil
		}
		st, err := f.Stat()
		if err != nil {
			f.Close() // #nosec G104 -- read only
			return nil
		}
		return file{f, st.Size()}
	}
}
