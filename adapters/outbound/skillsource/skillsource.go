// Package skillsource implements ports.SkillSource on a local folder: it
// finds the skills under it (each folder with a SKILL.md) and reads their
// files for the skill judge (ADR-0077).
//
// It follows no symbolic link, in the walk or when it reads: a link is listed
// by name and never opened, so that a link to ~/.ssh/id_rsa leaves the
// machine as nothing but its name. It enters no folder of version control
// data or installed dependencies; each is listed as one entry so that a
// report says it was not read. Nothing it reads is cut: a file is returned
// whole or is an error.
package skillsource

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

const (
	// DefaultMaxEntries bounds the files a walk looks at under one scanned
	// folder, and DefaultMaxFiles the files listed for one skill; the rest
	// are counted in SkillRef.Unlisted.
	DefaultMaxEntries = 200_000
	DefaultMaxFiles   = 2000
	// sniffBytes is how much of a file's start tells text from binary.
	sniffBytes = 8192
	// sniffLimit is the largest file whose start is read for that: larger
	// ones are never sent, and are listed as text.
	sniffLimit = 8 << 20
)

// skippedDirs are folders that hold what a tool installed or recorded, not
// what the skill's author wrote.
var skippedDirs = []string{".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv", "site-packages", ".tox"}

// Source reads skills from the file system.
type Source struct {
	// MaxEntries and MaxFiles bound a walk and a skill's listing; zero takes
	// the default.
	MaxEntries, MaxFiles int
}

var _ ports.SkillSource = Source{}

type entry struct {
	rel string // under the scanned folder, slashes
	f   domain.SkillFile
	abs string
	// names is how many names the file has on the disk, 0 when not known.
	names uint64
	// fi is what the walk read of a regular file, and seen when.
	fi   fs.FileInfo
	seen time.Time
}

// Skills lists every folder with a SKILL.md under root, in the order of their
// paths. Root itself counts when it holds one. When root is a SKILL.md, the
// skill is that file alone.
func (s Source) Skills(ctx context.Context, root string) ([]domain.SkillRef, error) {
	info, err := os.Lstat(root)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		if info.Mode().IsRegular() && domain.IsSkillMD(filepath.Base(root)) {
			dir := filepath.Dir(root)
			infos := []fs.FileInfo{info}
			settled([]string{root}, infos, []time.Time{time.Now()})
			f := domain.SkillFile{Path: filepath.Base(root), Size: info.Size(), Stamp: unsettled}
			if infos[0] != nil {
				f.Size, f.Stamp = infos[0].Size(), stampOf(infos[0])
				info = infos[0]
			}
			var names uint64
			f.ID, names = newIdentifier().of(root, info)
			f.MoreNames = names > 1
			s.inspect(&f, root)
			return []domain.SkillRef{{Name: filepath.Base(dir), Dir: dir, Files: []domain.SkillFile{f}}}, nil
		}
		return nil, nil
	}
	root = filepath.Clean(root)
	maxEntries := cmpOr(s.MaxEntries, DefaultMaxEntries)
	var entries []entry
	var skillDirs []string // rel, "" for root
	ids := newIdentifier()
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if cerr := ctx.Err(); cerr != nil {
			return cerr
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if rel == "." {
			return nil
		}
		if len(entries) >= maxEntries {
			return fmt.Errorf("more than %d files under %s: scan a smaller folder", maxEntries, filepath.Base(root))
		}
		switch {
		case d.Type()&fs.ModeSymlink != 0:
			entries = append(entries, entry{rel: rel, f: domain.SkillFile{Link: true}})
		case d.IsDir():
			if slices.Contains(skippedDirs, strings.ToLower(d.Name())) {
				entries = append(entries, entry{rel: rel, f: domain.SkillFile{Folder: true}})
				return filepath.SkipDir
			}
		case d.Type().IsRegular():
			fi, err := d.Info()
			if err != nil {
				return err
			}
			entries = append(entries, entry{rel: rel, abs: p, fi: fi, seen: time.Now()})
			if domain.IsSkillMD(d.Name()) {
				skillDirs = append(skillDirs, path.Dir(rel))
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for i, d := range skillDirs {
		if d == "." {
			skillDirs[i] = ""
		}
	}
	// Each regular file is named by what it is on the disk and stamped with
	// its last change, once that stamp can tell the next change apart.
	var paths []string
	var infos []fs.FileInfo
	var seen []time.Time
	var at []int
	for i, e := range entries {
		if e.fi != nil {
			paths, infos, seen, at = append(paths, e.abs), append(infos, e.fi), append(seen, e.seen), append(at, i)
		}
	}
	settled(paths, infos, seen)
	for k, i := range at {
		e := &entries[i]
		fi, stamp := infos[k], unsettled
		if fi != nil {
			stamp = stampOf(fi)
		} else {
			fi = e.fi
		}
		id, names := ids.of(e.abs, fi)
		e.f, e.names = domain.SkillFile{Size: fi.Size(), ID: id, Stamp: stamp}, names
	}
	slices.Sort(skillDirs)
	skillDirs = slices.Compact(skillDirs)
	refs := make([]domain.SkillRef, len(skillDirs))
	for i, d := range skillDirs {
		refs[i] = domain.SkillRef{Name: cmpOrName(d, root), Rel: d, Dir: filepath.Join(root, filepath.FromSlash(d))}
	}
	maxFiles := cmpOr(s.MaxFiles, DefaultMaxFiles)
	// listedNames counts the names that the skills' listings give each file,
	// and namesOf is where each listed file is in refs.
	listedNames := map[string]uint64{}
	type where struct {
		skill, file int
		names       uint64
	}
	var namesOf []where
	for _, e := range entries {
		k := deepest(skillDirs, e.rel)
		if k < 0 {
			continue
		}
		ref := &refs[k]
		if len(ref.Files) >= maxFiles {
			ref.Unlisted++
			continue
		}
		f := e.f
		f.Path = strings.TrimPrefix(strings.TrimPrefix(e.rel, ref.Rel), "/")
		if e.abs != "" && f.Size <= sniffLimit {
			s.inspect(&f, e.abs)
		}
		if f.ID != "" {
			listedNames[f.ID]++
			namesOf = append(namesOf, where{k, len(ref.Files), e.names})
		}
		ref.Files = append(ref.Files, f)
	}
	// A file with more names on the disk than the listings give has one
	// somewhere that is not listed: outside the skills, in a folder that is
	// not entered, or past a listing's limit.
	for _, w := range namesOf {
		f := &refs[w.skill].Files[w.file]
		f.MoreNames = w.names > listedNames[f.ID]
	}
	return refs, nil
}

func cmpOr(v, def int) int {
	if v > 0 {
		return v
	}
	return def
}

func cmpOrName(rel, root string) string {
	if rel == "" {
		return filepath.Base(root)
	}
	return path.Base(rel)
}

// deepest is the index of the longest skill folder that holds rel, or -1. A
// skill folder's own entry belongs to its parent skill only when it is a
// folder entry (a skipped folder); the files of a nested skill belong to it.
func deepest(skillDirs []string, rel string) int {
	best := -1
	for i, d := range skillDirs {
		if d == "" || strings.HasPrefix(rel, d+"/") {
			if best < 0 || len(d) > len(skillDirs[best]) {
				best = i
			}
		}
	}
	return best
}

// inspect reads what a listing needs of the file's bytes: f.Binary and
// f.UTF16 from its start (a NUL byte or text that is not UTF-8 is binary,
// unless it opens with a UTF-16 byte order mark, which Read decodes), and
// f.Sum from all of them when the file was listed small enough to be sent.
// A file that cannot be opened is listed as binary, which is never sent.
func (Source) inspect(f *domain.SkillFile, p string) {
	fh, err := os.Open(p) // #nosec G304 -- a file of the scanned folder, listed by the walk
	if err != nil {
		f.Binary = true
		return
	}
	defer fh.Close()
	head := make([]byte, sniffBytes)
	if f.Size <= sumLimit {
		b, err := io.ReadAll(io.LimitReader(fh, sumLimit+1))
		if err != nil {
			f.Binary = true
			return
		}
		// A file that grew past the limit since it was walked is summed as
		// read, one byte past it: no read of one that is small enough to be
		// sent has that sum, so the file is refused, never sent unsummed.
		f.Sum = sumOf(b)
		head = b[:min(len(b), sniffBytes)]
	} else {
		n, _ := io.ReadFull(fh, head)
		head = head[:n]
	}
	f.Binary = len(head) > 0 && !isText(head)
	f.UTF16 = !f.Binary && utf16BOM(head)
}

func isText(head []byte) bool {
	if utf16BOM(head) {
		return true
	}
	if bytes.IndexByte(head, 0) >= 0 {
		return false
	}
	// A cut at the end of the sniffed bytes may split a rune.
	for i := 0; i < utf8.UTFMax && len(head) > 0 && !utf8.Valid(head); i++ {
		head = head[:len(head)-1]
	}
	return utf8.Valid(head)
}

func utf16BOM(b []byte) bool {
	return len(b) >= 2 && (b[0] == 0xff && b[1] == 0xfe || b[0] == 0xfe && b[1] == 0xff)
}

// Place names p the one way the disk does (ports.SkillSource.Place): its
// links are followed as the system follows them, so that a ".." after a link
// climbs from where the link points. When the path does not exist, the same
// is done element by element as far as it does (follow), and it says whether
// the place so named exists. It only looks the path up: nothing is opened.
func (s Source) Place(p string) (string, bool) {
	if p == "~" || strings.HasPrefix(p, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return s.Fold(filepath.ToSlash(filepath.Clean(p))), false
		}
		p = home + p[1:]
	}
	p = filepath.FromSlash(p)
	if real, err := filepath.EvalSymlinks(p); err == nil {
		return s.Fold(filepath.ToSlash(real)), true
	}
	if !filepath.IsAbs(p) {
		return s.Fold(filepath.ToSlash(filepath.Clean(p))), false
	}
	q := follow(p)
	_, err := os.Lstat(q)
	return s.Fold(filepath.ToSlash(q)), err == nil
}

// maxLinks bounds the links that follow passes through, as the system does.
const maxLinks = 255

// follow is the absolute path p with each link on it followed, element by
// element, as far as the path exists: a link is replaced by its target (also
// one whose target is missing), a ".." climbs from where the path is at that
// point, and an element that does not exist is kept as it is written. A ".."
// is never cleaned away before the link that it follows, which is how a
// program that resolves the path (Python's os.path.realpath) reads it.
func follow(p string) string {
	sep := string(filepath.Separator)
	vol := filepath.VolumeName(p)
	cur, rest := vol+sep, strings.Split(p[len(vol):], sep)
	for links := 0; len(rest) > 0; {
		e := rest[0]
		rest = rest[1:]
		switch e {
		case "", ".":
			continue
		case "..":
			cur = filepath.Dir(cur)
			continue
		}
		next := filepath.Join(cur, e)
		if fi, err := os.Lstat(next); err == nil && fi.Mode()&fs.ModeSymlink != 0 && links < maxLinks {
			if t, err := os.Readlink(next); err == nil {
				links++
				if filepath.IsAbs(t) {
					v := filepath.VolumeName(t)
					cur, t = v+sep, t[len(v):]
				}
				rest = append(strings.Split(t, sep), rest...)
				continue
			}
		}
		cur = next
	}
	return cur
}

// Fold is name in Unicode NFC, the form that Place gives.
func (Source) Fold(name string) string { return norm.NFC.String(name) }

// Read returns the file whole, as UTF-8. It refuses what is no longer the
// regular file that was listed: a link, a file that grew past maxBytes, a
// path that leaves the skill, and, by what the listing kept of the file
// (ports.ErrSkillFileChanged), another file under its name (ID), the file
// at another size, the file after any write to it (Stamp: the time that the
// system records of a change) and the file with other bytes (Sum). A file that was swapped or rewritten after the
// listing, also to the same size, is not the one that the scanners were
// given, and is not sent.
func (src Source) Read(ctx context.Context, s domain.SkillRef, f domain.SkillFile, maxBytes int64) ([]byte, error) {
	b, err := src.Raw(ctx, s, f, maxBytes)
	if err != nil {
		return nil, err
	}
	if utf16BOM(b) {
		return decodeUTF16(b), nil
	}
	// Text that is not UTF-8 past the start that was sniffed would be sent as
	// the replacement character, three bytes for each one it had: each run of
	// such bytes becomes one "?", which is never longer.
	return bytes.ToValidUTF8(b, []byte("?")), nil
}

// Raw is Read without the step to UTF-8: the bytes as they are on the disk,
// which a digest is taken of. It refuses what Read refuses.
func (Source) Raw(ctx context.Context, s domain.SkillRef, f domain.SkillFile, maxBytes int64) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if f.Link || f.Folder || !fs.ValidPath(f.Path) {
		return nil, errors.New("not a file that is read")
	}
	p := filepath.Join(s.Dir, filepath.FromSlash(f.Path))
	li, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if !li.Mode().IsRegular() {
		return nil, errors.New("no longer a regular file")
	}
	// No folder of the path may have become a link since the walk.
	if real, rerr := filepath.EvalSymlinks(p); rerr != nil {
		return nil, rerr
	} else if base, berr := filepath.EvalSymlinks(s.Dir); berr != nil {
		return nil, berr
	} else if real != filepath.Join(base, filepath.FromSlash(f.Path)) {
		return nil, errors.New("the path leaves the skill")
	}
	fh, err := os.Open(p) // #nosec G304 -- checked above
	if err != nil {
		return nil, err
	}
	defer fh.Close()
	oi, err := fh.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(li, oi) {
		return nil, errors.New("the file was replaced")
	}
	if f.ID != "" && (oi.Size() != f.Size || !listed(f.ID, fh, oi)) {
		return nil, ports.ErrSkillFileChanged
	}
	if f.Stamp != "" && stampOf(oi) != f.Stamp {
		return nil, ports.ErrSkillFileChanged
	}
	if oi.Size() > maxBytes {
		return nil, fmt.Errorf("%d bytes, over %d", oi.Size(), maxBytes)
	}
	b, err := io.ReadAll(io.LimitReader(fh, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > maxBytes {
		return nil, fmt.Errorf("grew past %d bytes", maxBytes)
	}
	// The bytes that were read are those of the file as it was listed: a
	// write during the read, or one on a system whose stamp the file's
	// owner can set, gives them another sum.
	if f.Sum != "" && sumOf(b) != f.Sum {
		return nil, ports.ErrSkillFileChanged
	}
	return b, nil
}

// decodeUTF16 turns UTF-16 text with a byte order mark into UTF-8.
func decodeUTF16(b []byte) []byte {
	big := b[0] == 0xfe
	b = b[2:]
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		if big {
			u = append(u, uint16(b[i])<<8|uint16(b[i+1]))
		} else {
			u = append(u, uint16(b[i+1])<<8|uint16(b[i]))
		}
	}
	return []byte(string(utf16.Decode(u)))
}
