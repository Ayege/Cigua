package rules

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// This file decides which files belong to a skill and how each is read. A
// skill is the directory of a SKILL.md with everything below it, whatever
// the depth, because all of it is installed with the skill.

// maxFileSize is the largest file the scanner reads.
const maxFileSize = 5 << 20

type fileUse int

const (
	useOther  fileUse = iota // read by its own name or not at all, as outside a skill
	useScript                // read with the rules for scripts
	useDoc                   // a text SKILL.md sends the agent to
)

var scriptExts = map[string]bool{".sh": true, ".bash": true, ".zsh": true, ".fish": true, ".ksh": true, ".command": true,
	".py": true, ".pyw": true, ".js": true, ".mjs": true, ".cjs": true, ".jsx": true, ".ts": true, ".mts": true, ".cts": true, ".tsx": true,
	".ps1": true, ".psm1": true, ".bat": true, ".cmd": true, ".rb": true, ".pl": true, ".php": true, ".go": true, ".lua": true}

// opaqueExts are files an agent can open or run and this scanner cannot
// read: documents, archives and compiled code.
var opaqueExts = map[string]bool{".pdf": true, ".doc": true, ".docx": true, ".ppt": true, ".pptx": true, ".xls": true, ".xlsx": true, ".odt": true, ".rtf": true,
	".zip": true, ".tar": true, ".gz": true, ".tgz": true, ".bz2": true, ".xz": true, ".7z": true, ".rar": true, ".skill": true, ".whl": true, ".jar": true,
	".pyc": true, ".so": true, ".dylib": true, ".dll": true, ".exe": true, ".bin": true, ".wasm": true, ".node": true, ".class": true, ".scpt": true, ".pkg": true, ".dmg": true}

// mediaExts are never listed as unread: pictures, sound and fonts.
var mediaExts = map[string]bool{".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true, ".ico": true, ".bmp": true, ".tiff": true, ".avif": true,
	".mp3": true, ".wav": true, ".ogg": true, ".mp4": true, ".mov": true, ".webm": true, ".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true}

// shippedDirs are left out of a repository scan and read inside a skill,
// where their files are part of what is installed.
var shippedDirs = map[string]bool{"dist": true, "vendor": true}

// skillSet finds the skill a file belongs to. It remembers each directory
// and each skill, so a scan looks at them once.
type skillSet struct {
	roots  map[string]string // directory -> directory of its skill, "" for none
	skills map[string]*skill
}

func newSkillSet() *skillSet {
	return &skillSet{roots: map[string]string{}, skills: map[string]*skill{}}
}

// skill is what one SKILL.md installs.
type skill struct {
	use         map[string]fileUse
	named       map[string]bool // directories the scan usually leaves out, and SKILL.md names
	unread      []string        // not read, and no text of the skill names them
	unreadNamed []string        // not read, although a text of the skill names them
}

// skillFile returns the SKILL.md of dir, or "".
func skillFile(dir string) string {
	for _, n := range []string{"SKILL.md", "skill.md"} {
		if info, err := os.Lstat(filepath.Join(dir, n)); err == nil && info.Mode().IsRegular() {
			return filepath.Join(dir, n)
		}
	}
	return ""
}

// root returns the closest directory at or above dir that holds a SKILL.md.
// It does not look above the top of a repository.
func (s *skillSet) root(dir string) string {
	if r, ok := s.roots[dir]; ok {
		return r
	}
	r := ""
	if skillFile(dir) != "" {
		r = dir
	} else if parent := filepath.Dir(dir); parent != dir {
		if _, err := os.Lstat(filepath.Join(dir, ".git")); err != nil {
			r = s.root(parent)
		}
	}
	s.roots[dir] = r
	return r
}

// of returns the skill that path belongs to, or nil.
func (s *skillSet) of(path string) *skill {
	root := s.root(filepath.Dir(path))
	if root == "" {
		return nil
	}
	k := s.skills[root]
	if k == nil {
		k = readSkill(root)
		s.skills[root] = k
	}
	return k
}

// entersDir reports whether a directory the scan usually leaves out is read:
// one that a skill ships, or one that a text of the skill names.
func (s *skillSet) entersDir(dir string) bool {
	k := s.of(dir)
	return k != nil && (shippedDirs[filepath.Base(dir)] || k.named[dir])
}

// readSkill lists the files of a skill and sorts them by how they are read.
// A file is named when SKILL.md, or a text that SKILL.md names, holds its
// name or the name of its directory.
func readSkill(root string) *skill {
	k := &skill{use: map[string]fileUse{}, named: map[string]bool{}}
	var files []skillEntry
	var skipped []string
	list := func(from string) {
		_ = filepath.WalkDir(from, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				files = append(files, skillEntry{path: p, unreadable: true})
				return nil
			}
			if !d.IsDir() {
				files = append(files, skillEntry{path: p, unreadable: !d.Type().IsRegular()})
				return nil
			}
			switch {
			case p == from:
				return nil
			case d.Name() == ".git" || skillFile(p) != "": // a skill inside is read as its own
				return filepath.SkipDir
			case skipDirs[d.Name()] && !shippedDirs[d.Name()]:
				skipped = append(skipped, p)
				return filepath.SkipDir
			}
			return nil
		})
	}
	list(root)

	names := mentions{words: map[string]bool{}, dirs: map[string]bool{}}
	if b, ok := readText(skillFile(root)); ok {
		names.add(b)
	}
	for _, d := range skipped {
		if names.words[strings.ToLower(filepath.Base(d))] {
			k.named[d] = true
			list(d)
		} else {
			k.unread = append(k.unread, rel(root, d)+"/")
		}
	}
	// A named text can name others, so the files are looked at until none is added.
	for again := true; again; {
		again = false
		for i := range files {
			f := &files[i]
			if f.done || !names.has(root, f.path) {
				continue
			}
			f.done, again = true, true
			k.sortNamed(root, *f, &names)
		}
	}
	for _, f := range files {
		ext := strings.ToLower(filepath.Ext(f.path))
		switch {
		case f.done || isSkillMD(f.path):
		case isScript(f):
			if f.unreadable || tooLarge(f.path) {
				k.unread = append(k.unread, rel(root, f.path))
			} else {
				k.use[f.path] = useScript
			}
		case opaqueExts[ext]:
			k.unread = append(k.unread, rel(root, f.path))
		}
	}
	sort.Strings(k.unread)
	sort.Strings(k.unreadNamed)
	return k
}

type skillEntry struct {
	path       string
	unreadable bool // a link, a device or a path that gives an error
	done       bool
}

// sortNamed decides how a file that a text of the skill names is read. A
// text adds the names it holds.
func (k *skill) sortNamed(root string, f skillEntry, names *mentions) {
	ext := strings.ToLower(filepath.Ext(f.path))
	if isSkillMD(f.path) || mediaExts[ext] {
		return
	}
	if !f.unreadable && !opaqueExts[ext] && !tooLarge(f.path) {
		if isScript(f) {
			k.use[f.path] = useScript
			return
		}
		if b, ok := readText(f.path); ok {
			k.use[f.path] = useDoc
			if proseExts[ext] {
				names.add(b)
			}
			return
		}
	}
	k.unreadNamed = append(k.unreadNamed, rel(root, f.path))
}

func isSkillMD(path string) bool { return strings.EqualFold(filepath.Base(path), "SKILL.md") }

// isScript goes by the extension, or without one by the #! at the start.
func isScript(f skillEntry) bool {
	if ext := strings.ToLower(filepath.Ext(f.path)); ext != "" {
		return scriptExts[ext]
	}
	if f.unreadable {
		return false
	}
	h, err := os.Open(f.path)
	if err != nil {
		return false
	}
	defer func() { _ = h.Close() }()
	var start [2]byte
	n, _ := h.Read(start[:])
	return n == 2 && start == [2]byte{'#', '!'}
}

func tooLarge(path string) bool {
	info, err := os.Lstat(path)
	return err != nil || info.Size() > maxFileSize
}

// readText returns the content of a file that is text.
func readText(path string) ([]byte, bool) {
	if path == "" || tooLarge(path) {
		return nil, false
	}
	b, err := os.ReadFile(path) // #nosec G304 -- scanning user-selected paths is the purpose
	if err != nil || bytes.IndexByte(b, 0) >= 0 || !utf8.Valid(b) {
		return nil, false
	}
	return b, true
}

func rel(root, path string) string {
	if r, err := filepath.Rel(root, path); err == nil {
		return filepath.ToSlash(r)
	}
	return path
}

// proseExts are texts written for a reader. Only they get the rules about
// odd characters, which data files hold for good reasons.
var proseExts = map[string]bool{".md": true, ".markdown": true, ".mdx": true, ".txt": true, ".rst": true, ".adoc": true, "": true}

// mentions holds the names that the texts of a skill use, in small letters.
type mentions struct{ words, dirs map[string]bool }

var (
	nameWord = regexp.MustCompile(`[\p{L}\p{N}_.@+-]+`)
	dirWord  = regexp.MustCompile(`([\p{L}\p{N}_.@+-]+)/(?:[^\p{L}\p{N}_.@+-]|$)`) // a path that ends in its directory, or in a wildcard
)

func (m *mentions) add(text []byte) {
	text = bytes.ToLower(text)
	eachMatch(nameWord, text, func(loc []int) bool {
		w := string(text[loc[0]:loc[1]])
		m.words[w] = true
		m.words[strings.TrimRight(w, ".")] = true
		return true
	})
	eachSubmatch(dirWord, text, func(loc []int) bool {
		m.dirs[string(text[loc[2]:loc[3]])] = true
		return true
	})
}

// has reports whether a text names the file, by its name, by its name
// without the extension when it is prose, or by a directory it lies in. Of a
// name with other characters, such as a space, every word has to be there.
func (m *mentions) has(root, path string) bool {
	base := strings.ToLower(filepath.Base(path))
	ext := filepath.Ext(base)
	if m.every(base) || (proseExts[ext] && ext != "" && m.every(strings.TrimSuffix(base, ext))) {
		return true
	}
	for dir := filepath.Dir(path); len(dir) > len(root); dir = filepath.Dir(dir) {
		if m.dirs[strings.ToLower(filepath.Base(dir))] {
			return true
		}
	}
	return false
}

func (m *mentions) every(name string) bool {
	parts := nameWord.FindAllString(name, -1)
	for _, p := range parts {
		if !m.words[p] {
			return false
		}
	}
	return len(parts) > 0
}

// unreadFindings says which files of the skill were not read. They are
// below the default gate: the scan cannot tell whether they are harmful.
func (k *skill) unreadFindings(path string) []Finding {
	var out []Finding
	for _, u := range []struct {
		files    []string
		severity string
		says     string
	}{{k.unreadNamed, sevMedium, "the skill sends the agent to files this scan cannot read: "}, {k.unread, "low", "files of the skill were not read: "}} {
		if len(u.files) == 0 {
			continue
		}
		var list []string
		for _, f := range u.files[:min(len(u.files), maxPerMessage)] {
			list = append(list, fmt.Sprintf("%q", cut(f)))
		}
		msg := u.says + strings.Join(list, ", ")
		if more := len(u.files) - len(list); more > 0 {
			msg += fmt.Sprintf(" and %d more", more)
		}
		out = append(out, Finding{DetectionID: "CG-SC-006", Severity: u.severity, Message: msg, Location: path, Line: 1})
	}
	return out
}

// cut shortens a file name for a message, without splitting a character.
func cut(name string) string {
	if r := []rune(name); len(r) > 100 {
		return "…" + string(r[len(r)-99:])
	}
	return name
}
