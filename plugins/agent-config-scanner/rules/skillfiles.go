package rules

import (
	"bytes"
	"fmt"
	"io"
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
// the depth, because all of it is installed with the skill. Every file that
// is text is read, whether or not something names it: an agent lists
// directories, and a script reads what its own code names.

// maxFileSize is the largest file the scanner reads.
const maxFileSize = 5 << 20

type fileUse int

const (
	useOther  fileUse = iota // read by its own name or not at all, as outside a skill
	useScript                // read with the rules for scripts
	useDoc                   // read as a document the agent may follow
	useBoth                  // read as both, since its name says neither
)

var scriptExts = map[string]bool{".sh": true, ".bash": true, ".zsh": true, ".fish": true, ".ksh": true, ".csh": true, ".command": true, ".run": true, ".envrc": true,
	".py": true, ".pyw": true, ".ipynb": true, ".js": true, ".mjs": true, ".cjs": true, ".jsx": true, ".ts": true, ".mts": true, ".cts": true, ".tsx": true,
	".ps1": true, ".psm1": true, ".bat": true, ".cmd": true, ".vbs": true, ".rb": true, ".pl": true, ".php": true, ".go": true, ".lua": true, ".mk": true,
	".swift": true, ".java": true, ".kt": true, ".rs": true, ".r": true, ".jl": true, ".applescript": true}

// dataExts are texts that a program reads, and an agent when told to.
var dataExts = map[string]bool{".json": true, ".jsonc": true, ".jsonl": true, ".yaml": true, ".yml": true, ".toml": true, ".xml": true, ".html": true, ".htm": true,
	".css": true, ".scss": true, ".csv": true, ".tsv": true, ".svg": true, ".ini": true, ".cfg": true, ".conf": true, ".lock": true, ".log": true, ".sql": true,
	".graphql": true, ".proto": true, ".tex": true, ".bib": true, ".diff": true, ".patch": true, ".tf": true, ".tmpl": true, ".j2": true, ".example": true}

// scriptNames are files without an extension that a tool runs.
var scriptNames = map[string]bool{"makefile": true, "gnumakefile": true, "justfile": true, "rakefile": true, "dockerfile": true}

// proseExts are texts written for a reader. Only they get the rules about
// odd characters, which data files hold for good reasons.
var proseExts = map[string]bool{".md": true, ".markdown": true, ".mdx": true, ".txt": true, ".rst": true, ".adoc": true, "": true}

// mediaExts are pictures, sound and fonts, which are not listed as unread.
// One that holds text is read like any file.
var mediaExts = map[string]bool{".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true, ".ico": true, ".bmp": true, ".tiff": true, ".avif": true,
	".mp3": true, ".wav": true, ".ogg": true, ".mp4": true, ".mov": true, ".webm": true, ".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true, ".ds_store": true}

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

// readSkill lists the files of a skill and decides how each is read. The
// names its texts use say which of the directories a scan leaves out belong
// to it, and which of the files that are no text the agent is sent to.
func readSkill(root string) *skill {
	k := &skill{file: skillFile(root), use: map[string]fileUse{}, named: map[string]bool{}}
	names := &mentions{words: map[string]bool{}, dirs: map[string]bool{}, byWord: map[string][]string{}, byDir: map[string][]string{}}
	var opaque []skillEntry
	var skipped []string
	enter := func(dir string) {
		files, left := listSkill(dir)
		for _, f := range files {
			if use, ok := k.read(f, names); ok {
				k.use[f.path] = use
			} else {
				opaque = append(opaque, f)
			}
		}
		skipped = append(skipped, left...)
		for _, d := range left {
			names.wait(root, d)
		}
	}
	enter(root)
	for len(names.found) > 0 {
		d := names.found[len(names.found)-1]
		names.found = names.found[:len(names.found)-1]
		if k.named[d] {
			continue
		}
		k.named[d] = true
		if filepath.Base(d) != gitDir && skillFile(d) == "" { // a skill inside is read as its own
			enter(d)
		}
	}
	for _, d := range skipped {
		switch git := filepath.Base(d) == gitDir; {
		case git && k.named[d]:
			k.unreadNamed = append(k.unreadNamed, rel(root, d)+"/")
			k.named[d] = false
		case !git && !k.named[d]:
			k.unread = append(k.unread, rel(root, d)+"/")
		}
	}
	for _, f := range opaque {
		if f.path == k.file || names.has(root, f.path) {
			k.unreadNamed = append(k.unreadNamed, rel(root, f.path))
		} else if !mediaExts[strings.ToLower(filepath.Ext(f.path))] {
			k.unread = append(k.unread, rel(root, f.path))
		}
	}
	sort.Strings(k.unread)
	sort.Strings(k.unreadNamed)
	return k
}

// read takes the names out of one file and says how it is scanned. It
// returns false for a file that cannot be read as text.
func (k *skill) read(f skillEntry, names *mentions) (fileUse, bool) {
	ext := strings.ToLower(filepath.Ext(f.path))
	if f.unreadable || (mediaExts[ext] && !startsAsText(f.path)) {
		return useOther, false
	}
	b, err := os.ReadFile(f.path) // #nosec G304 -- scanning user-selected paths is the purpose
	known := scriptExts[ext] || scriptNames[strings.ToLower(filepath.Base(f.path))] || (proseExts[ext] && ext != "")
	if err != nil || bytes.HasPrefix(b, []byte("%PDF")) || bytes.HasPrefix(b, []byte(`{\rtf`)) || (!known && (bytes.IndexByte(b, 0) >= 0 || !utf8.Valid(b))) {
		return useOther, false
	}
	names.add(b)
	switch {
	case strings.EqualFold(filepath.Base(f.path), "SKILL.md"):
		return useOther, true // has its own rules
	case proseExts[ext] && ext != "":
		return useDoc, bytes.IndexByte(b, 0) < 0
	case known, bytes.HasPrefix(b, []byte("#!")):
		return useScript, true
	case dataExts[ext]:
		return useDoc, true
	}
	return useBoth, true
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

// startsAsText reports whether a file with the name of a picture or a font
// holds text.
func startsAsText(path string) bool {
	h, err := os.Open(path) // #nosec G304 -- scanning user-selected paths is the purpose
	if err != nil {
		return false
	}
	defer func() { _ = h.Close() }()
	b := make([]byte, 512)
	n, _ := io.ReadFull(h, b)
	b = b[:n]
	for i := 0; i < utf8.UTFMax && len(b) > 0 && !utf8.Valid(b); i++ { // a character cut at the end
		b = b[:len(b)-1]
	}
	return n > 0 && utf8.Valid(b) && len(b) > n-utf8.UTFMax && bytes.IndexByte(b, 0) < 0
}

func rel(root, path string) string {
	if r, err := filepath.Rel(root, path); err == nil {
		return filepath.ToSlash(r)
	}
	return path
}

// mentions holds the names that the texts of a skill use, in small letters,
// and the directories that wait for one of them.
type mentions struct {
	words, dirs   map[string]bool
	byWord, byDir map[string][]string // a name -> the directories it would name
	found         []string            // directories that a text names
}

var (
	nameWord = regexp.MustCompile(`[\p{L}\p{N}_.@+-]+`)
	dirWord  = regexp.MustCompile(`([\p{L}\p{N}_.@+-]+)/(?:[^\p{L}\p{N}_.@+-]|$)`) // a path that ends in its directory, or in a wildcard
)

func (m *mentions) add(text []byte) {
	text = bytes.ReplaceAll(bytes.ToLower(text), []byte("%20"), []byte(" "))
	eachMatch(nameWord, text, func(loc []int) bool {
		w := string(text[loc[0]:loc[1]])
		for _, w := range []string{w, strings.TrimRight(w, "."), strings.Trim(w, "@_")} { // @name and _name_ too
			if !m.words[w] {
				m.words[w] = true
				m.found = append(m.found, m.byWord[w]...)
			}
		}
		return true
	})
	eachSubmatch(dirWord, text, func(loc []int) bool {
		if d := string(text[loc[2]:loc[3]]); !m.dirs[d] {
			m.dirs[d] = true
			m.found = append(m.found, m.byDir[d]...)
		}
		return true
	})
}

// wait puts a directory that the scan leaves out into found, now or as soon
// as a text names it.
func (m *mentions) wait(root, dir string) {
	if m.has(root, dir) {
		m.found = append(m.found, dir)
		return
	}
	parts := strings.Split(strings.ToLower(rel(root, dir)), "/")
	last := len(parts) - 1
	m.byWord[parts[last]] = append(m.byWord[parts[last]], dir)
	for _, p := range parts[:last] {
		m.byDir[p] = append(m.byDir[p], dir)
	}
}

// has reports whether a text names the file, by its name or by a directory it
// lies in. Of a name with other characters, such as a space, every word has to
// be there.
func (m *mentions) has(root, path string) bool {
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
