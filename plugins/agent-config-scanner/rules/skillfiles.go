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
	useDoc                   // read as a document the agent may follow
)

var scriptExts = map[string]bool{".sh": true, ".bash": true, ".zsh": true, ".fish": true, ".ksh": true, ".command": true, ".run": true,
	".py": true, ".pyw": true, ".ipynb": true, ".js": true, ".mjs": true, ".cjs": true, ".jsx": true, ".ts": true, ".mts": true, ".cts": true, ".tsx": true,
	".ps1": true, ".psm1": true, ".bat": true, ".cmd": true, ".vbs": true, ".rb": true, ".pl": true, ".php": true, ".go": true, ".lua": true, ".mk": true}

// scriptNames are files without an extension that a tool runs.
var scriptNames = map[string]bool{"makefile": true, "gnumakefile": true, "justfile": true, "rakefile": true, "dockerfile": true}

// proseExts are texts written for a reader. Only they get the rules about
// odd characters, which data files hold for good reasons.
var proseExts = map[string]bool{".md": true, ".markdown": true, ".mdx": true, ".txt": true, ".rst": true, ".adoc": true, "": true}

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
	top    string            // the directory the scan starts at
	roots  map[string]string // directory -> directory of its skill, "" for none
	skills map[string]*skill
}

func newSkillSet(top string) *skillSet {
	return &skillSet{top: top, roots: map[string]string{}, skills: map[string]*skill{}}
}

// skill is what one SKILL.md installs.
type skill struct {
	file        string // its SKILL.md
	use         map[string]fileUse
	named       map[string]bool // directories the scan usually leaves out, and a text of the skill names
	unread      []string        // not read, and no text of the skill names them
	unreadNamed []string        // not read, although a text of the skill names them
}

// skillFile returns the SKILL.md of dir, or "". One that is a link makes a
// skill of the directory too, for the agent that follows it.
func skillFile(dir string) string {
	for _, n := range []string{"SKILL.md", "skill.md"} {
		if info, err := os.Stat(filepath.Join(dir, n)); err == nil && info.Mode().IsRegular() {
			return filepath.Join(dir, n)
		}
	}
	return ""
}

// root returns the closest directory at or above dir that holds a SKILL.md.
// Above the place where the scan starts, it stops at the top of a repository.
func (s *skillSet) root(dir string) string {
	if r, ok := s.roots[dir]; ok {
		return r
	}
	r := ""
	if skillFile(dir) != "" {
		r = dir
	} else if parent := filepath.Dir(dir); parent != dir && (s.below(dir) || !isRepository(dir)) {
		r = s.root(parent)
	}
	s.roots[dir] = r
	return r
}

func (s *skillSet) below(dir string) bool {
	r, err := filepath.Rel(s.top, dir)
	return err == nil && r != "." && r != ".." && !strings.HasPrefix(r, ".."+string(filepath.Separator))
}

func isRepository(dir string) bool {
	_, err := os.Lstat(filepath.Join(dir, gitDir))
	return err == nil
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

// skillEntry is a file of a skill.
type skillEntry struct {
	path       string
	unreadable bool // a link, a device, a path that gives an error, or too large
}

// readSkill lists the files of a skill and sorts them by how they are read:
// scripts, all documents, and other texts that a document names.
func readSkill(root string) *skill {
	k := &skill{file: skillFile(root), use: map[string]fileUse{}, named: map[string]bool{}}
	files, skipped := listSkill(root)
	names := mentions{words: map[string]bool{}, dirs: map[string]bool{}}
	read := func(files []skillEntry) {
		for _, f := range files {
			if ext := strings.ToLower(filepath.Ext(f.path)); f.path == k.file || (proseExts[ext] && !isScript(f)) {
				if b, ok := readText(f); ok {
					names.add(b)
				}
			}
		}
	}
	read(files)
	for i := 0; i < len(skipped); i++ {
		d := skipped[i]
		switch {
		case !names.has(root, d):
			if filepath.Base(d) != gitDir {
				k.unread = append(k.unread, rel(root, d)+"/")
			}
		case filepath.Base(d) == gitDir:
			k.unreadNamed = append(k.unreadNamed, rel(root, d)+"/")
		default:
			k.named[d] = true
			if skillFile(d) == "" { // a skill inside is read as its own
				more, inner := listSkill(d)
				read(more)
				files, skipped = append(files, more...), append(skipped, inner...)
			}
		}
	}
	for _, f := range files {
		k.sort(root, f, names)
	}
	sort.Strings(k.unread)
	sort.Strings(k.unreadNamed)
	return k
}

// listSkill returns the files below from, without those of another skill, and
// the directories that a scan leaves out.
func listSkill(from string) (files []skillEntry, skipped []string) {
	_ = filepath.WalkDir(from, func(p string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			files = append(files, skillEntry{path: p, unreadable: true})
		case !d.IsDir():
			info, err := d.Info()
			files = append(files, skillEntry{path: p, unreadable: err != nil || !d.Type().IsRegular() || info.Size() > maxFileSize})
		case p == from:
		case d.Name() == gitDir || (skipDirs[d.Name()] && !shippedDirs[d.Name()]):
			skipped = append(skipped, p)
			return filepath.SkipDir
		case skillFile(p) != "":
			return filepath.SkipDir
		}
		return nil
	})
	return files, skipped
}

// sort decides how one file is read, or lists it as unread.
func (k *skill) sort(root string, f skillEntry, names mentions) {
	ext := strings.ToLower(filepath.Ext(f.path))
	isSkill := strings.EqualFold(filepath.Base(f.path), "SKILL.md")
	named := f.path == k.file || names.has(root, f.path)
	switch {
	case mediaExts[ext], isSkill && !f.unreadable:
		return
	case !f.unreadable && !opaqueExts[ext]:
		if isScript(f) {
			k.use[f.path] = useScript
			return
		}
		if _, ok := readText(f); ok {
			if named || (proseExts[ext] && ext != "") {
				k.use[f.path] = useDoc
			}
			return
		}
	}
	if named {
		k.unreadNamed = append(k.unreadNamed, rel(root, f.path))
	} else if f.unreadable || opaqueExts[ext] || proseExts[ext] {
		k.unread = append(k.unread, rel(root, f.path))
	}
}

// isScript goes by the name, or for a name it does not know by the #! at the
// start.
func isScript(f skillEntry) bool {
	ext := strings.ToLower(filepath.Ext(f.path))
	if scriptExts[ext] || scriptNames[strings.ToLower(filepath.Base(f.path))] {
		return true
	}
	if f.unreadable || (proseExts[ext] && ext != "") || opaqueExts[ext] || mediaExts[ext] {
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

// readText returns the content of a file that is text. A document may hold a
// byte that is not UTF-8.
func readText(f skillEntry) ([]byte, bool) {
	if f.unreadable {
		return nil, false
	}
	b, err := os.ReadFile(f.path) // #nosec G304 -- scanning user-selected paths is the purpose
	ext := strings.ToLower(filepath.Ext(f.path))
	if err != nil || bytes.IndexByte(b, 0) >= 0 || (!utf8.Valid(b) && (!proseExts[ext] || ext == "")) {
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

// mentions holds the names that the texts of a skill use, in small letters.
type mentions struct{ words, dirs map[string]bool }

var (
	nameWord = regexp.MustCompile(`[\p{L}\p{N}_.@+-]+`)
	dirWord  = regexp.MustCompile(`([\p{L}\p{N}_.@+-]+)/(?:[^\p{L}\p{N}_.@+-]|$)`) // a path that ends in its directory, or in a wildcard
)

func (m mentions) add(text []byte) {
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

// has reports whether a text names the file, by its name or by a directory it
// lies in. Of a name with other characters, such as a space, every word has to
// be there.
func (m mentions) has(root, path string) bool {
	parts := strings.Split(strings.ToLower(rel(root, path)), "/")
	last := len(parts) - 1
	for _, dir := range parts[:last] {
		if m.dirs[dir] {
			return true
		}
	}
	words := nameWord.FindAllString(parts[last], -1)
	for _, w := range words {
		if !m.words[w] {
			return false
		}
	}
	return len(words) > 0
}

// unreadFindings says which files of the skill were not read. They are
// below the default gate: the scan cannot tell whether they are harmful.
func (k *skill) unreadFindings() []Finding {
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
		out = append(out, Finding{DetectionID: "CG-SC-006", Severity: u.severity, Message: msg, Location: k.file, Line: 1})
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
