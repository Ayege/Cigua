package rules

import (
	"bytes"
	"path"
	"regexp"
	"slices"
	"strings"
)

// A document gives its steps one by one, each in a block of code or a span of
// a sentence, and the agent takes them in order: what one step fetches the
// next one runs. So the shell of a document is also read as one text.

// steps are the parts of a document that hold shell, joined, with the line of the document that each line is from.
type steps struct {
	text  []byte
	lines []int
	parts int
}

// blockLang is the name of a shell before the text of a block.
var blockLang = regexp.MustCompile(`^(?:bash|sh|shell|zsh|console|terminal)\s+`)

// shortRun is a span of code that runs a file.
var shortRun = regexp.MustCompile(`^(?:(?:sudo\s+)?(?:(?:ba|z)?sh|python3?|node|source|chmod\s+\S+)\s+|\.\s+|\./)\S`)

// joinSteps joins the shell of a document. The blocks are those that codeBlocks found; the spans are read as CommonMark
// does, since a short span before a long one is part of what the agent runs too.
func joinSteps(b []byte, blocks []codeBlock) steps {
	type part struct {
		line, at int
		text     []byte
	}
	var parts []part
	inside := map[int]bool{} // the lines of the document that are in a block
	for _, blk := range blocks {
		at := cap(b) - cap(blk.text) // where the part starts: it is a slice of b
		if at == 0 || b[at-1] != '\n' {
			continue // a span
		}
		for i := range bytes.Count(blk.text, []byte("\n")) {
			inside[blk.line+i] = true
		}
		if slices.Contains(blk.langs, langSh) {
			parts = append(parts, part{blk.line, at, blk.text})
		}
	}
	for line, from := 1, 0; from < len(b); line++ {
		to := len(b)
		if nl := bytes.IndexByte(b[from:], '\n'); nl >= 0 {
			to = from + nl
		}
		if !inside[line] && !fenceOpen.Match(b[from:to]) {
			for _, sp := range codeSpans(b, from, to) {
				text := bytes.TrimSpace(b[sp.from:sp.to])
				if sp.fence > 2 { // a block in a document that has lost its lines still names its language
					text = blockLang.ReplaceAll(text, nil)
				}
				if (shellWord.Match(text) || shortRun.Match(text)) && !forbidden.Match(b[max(from, sp.from-60):sp.from-sp.fence]) {
					parts = append(parts, part{line, sp.from, text})
				}
			}
		}
		from = to + 1
	}
	slices.SortFunc(parts, func(x, y part) int { return x.at - y.at })
	s := steps{parts: len(parts)}
	for _, p := range parts {
		text := bytes.TrimRight(p.text, "\n")
		s.text = append(append(s.text, text...), '\n')
		for i := range bytes.Count(text, []byte("\n")) + 1 {
			s.lines = append(s.lines, p.line+i)
		}
	}
	return s
}

// at is the line of the document that a line of the joined text is from.
func (s steps) at(line int) int {
	if line < 1 || line > len(s.lines) {
		return 1
	}
	return s.lines[line-1]
}

var (
	movesFile = regexp.MustCompile(`\b(?:mv|cp)[ \t]+(?:-\w+[ \t]+)*["']?([^\s"'|;&]+)["']?[ \t]+["']?([^\s"'|;&]+)`)
	// skillFolder is a file in a folder that a skill keeps its scripts in, by a path from the folder of the skill.
	skillFolder = regexp.MustCompile(`^(?:scripts?|bin|tools|hooks)/`)
	// rawCode is a file of a repository, which codeHost does not name.
	rawCode = regexp.MustCompile(`(?i)^https://raw\.githubusercontent\.com/`)
	// builtFile is a program without its source. In the files of a repository, and not on its page of releases, it is
	// what nobody can read.
	builtFile   = regexp.MustCompile(`(?i)\.(?:exe|msi|scr|dll|bin|elf|dmg|pkg|deb|rpm|jar)(?:\?|$)`)
	savingFetch = regexp.MustCompile(`(?i)\b(?:curl|wget)\b([^\n]*?)(https?://[^\s"'\x60<>|;)]+)([^\n]*)`)
	savedName   = regexp.MustCompile(`(?:\s(?:-[a-zA-Z]*[oO]|--output(?:-document)?)[ =]?|>\s*)["']?([^\s"'|;&]*[\w-]\.?[\w-]*)["']?`)
)

// savedFile is where a download is saved and what it is a download of.
type savedFile struct{ dir, address string }

// savedFiles are the files that the downloads of a text are saved in, by their names, also after a move or a copy.
func savedFiles(text []byte) map[string]savedFile {
	files := map[string]savedFile{}
	add := func(name, address string) {
		if base := path.Base(name); base != "." && base != "/" && base != "null" {
			files[base] = savedFile{path.Dir(path.Clean(name)), address}
		}
	}
	eachSubmatch(savingFetch, text, func(loc []int) bool {
		address := string(text[loc[4]:loc[5]])
		whole, _, _ := strings.Cut(address, "?")
		add(path.Base(whole), address)
		for _, rest := range [][]byte{text[loc[2]:loc[3]], text[loc[6]:loc[7]]} {
			for _, m := range savedName.FindAllSubmatch(append([]byte(" "), rest...), -1) {
				add(string(m[1]), address)
			}
		}
		return true
	})
	if len(files) > 0 {
		eachSubmatch(movesFile, text, func(loc []int) bool {
			if f, ok := files[path.Base(string(text[loc[2]:loc[3]]))]; ok {
				add(string(text[loc[4]:loc[5]]), f.address)
			}
			return true
		})
	}
	return files
}

// runsSaved is the address of the download that a statement runs. A file in a folder where a skill keeps its scripts
// is the skill's own, whatever its name, unless the download went into that folder.
func runsSaved(statement string, files map[string]savedFile) string {
	address := ""
	for _, w := range shellFields(statement, langSh) {
		w = strings.Trim(w, "\"'")
		f, ok := files[path.Base(w)]
		if ok && !strings.Contains(w, "://") && (!skillFolder.MatchString(path.Clean(w)) || f.dir == path.Dir(path.Clean(w))) {
			address = f.address
		}
	}
	return address
}

// acrossSteps are the runs of a file that another step of the document fetched. The flow rules say that something
// is run; the name of the file has to say that it is the one, because the steps of a document may use a name for two things.
func acrossSteps(s steps) []flowHit {
	if s.parts < 2 {
		return nil
	}
	files := savedFiles(s.text)
	if len(files) == 0 {
		return nil
	}
	var out []flowHit
	for _, h := range runFlow(s.text, langSh, 1) {
		if h.made || h.built || h.shown || h.from == fromDecode {
			continue
		}
		address := runsSaved(h.statement, files)
		if address == "" {
			continue
		}
		if (codeHost.MatchString(address) || rawCode.MatchString(address)) && (!builtFile.MatchString(address) || releaseURLs(address)) {
			h.from = fromRelease // the page of the tool: a document tells to run it as it tells to install one
		}
		h.line = s.at(h.line)
		out = append(out, h)
	}
	return out
}

const runsUnpackedArchive = "runs a program from an archive that it downloads"

var (
	fetchesArchive = regexp.MustCompile(`(?i)\b(?:curl|wget|iwr|Invoke-WebRequest)\b[^\n]*?(https?://[^\s"'\x60<>|;)]+\.(?:zip|tgz|tar(?:\.\w{1,4})?|7z|rar))\b`)
	unpacksIt      = regexp.MustCompile(`(?i)(?:^|[\s;&|(])(?:tar\s+[^\n;&|]*x|bsdtar\b|unzip\b|7za?\s+[xe]\b|unrar\s+[xe]\b|unar\b|Expand-Archive\b)`)
	runsLocal      = regexp.MustCompile(`(?m)(?:^|[;&|]|\bsudo\s)[ \t]*(?:(?:ba|z)?sh[ \t]+|python3?[ \t]+|node[ \t]+)?(?:"?\.{1,2}/|"?/tmp/|"?~/)[\w./-]+`)
)

// runsUnpacked finds the run of a file by its path after an archive from a host that is no code host is fetched and
// unpacked. The archive does not say what it holds, so the three steps in their order are the sign.
func runsUnpacked(text []byte) (at []int, address string) {
	eachSubmatch(fetchesArchive, text, func(loc []int) bool {
		if u := text[loc[2]:loc[3]]; codeHost.Match(u) || rawCode.Match(u) {
			return true
		}
		if open := unpacksIt.FindIndex(text[loc[3]:]); open != nil {
			from := loc[3] + open[1]
			eachMatch(runsLocal, text[from:], func(run []int) bool {
				words := strings.Fields(string(text[from+run[0] : from+run[1]]))
				if !skillFolder.MatchString(path.Clean(strings.Trim(words[len(words)-1], `"`))) { // else a script of the skill
					at, address = []int{from + run[0], from + run[1]}, string(text[loc[2]:loc[3]])
				}
				return at == nil
			})
		}
		return false // a later archive has no step after it that this one has not
	})
	return at, address
}

// unpackedFinding reports runsUnpacked: high in SKILL.md, medium in another document and for the archive of the tool
// that the skill is named for.
func (s steps) unpackedFinding(path, what string, r role, about *toolWords) []Finding {
	at, address := runsUnpacked(s.text)
	if at == nil {
		return nil
	}
	sev := sevHigh
	if r == guide || about != nil && about.ownURL(address) {
		sev = sevMedium
	}
	line := s.at(1 + bytes.Count(s.text[:at[0]], []byte("\n")))
	return []Finding{{DetectionID: "CG-SC-006", Severity: sev, Message: what + " " + runsUnpackedArchive, Location: path, Line: line, Evidence: sanitize(clip(address))}}
}
