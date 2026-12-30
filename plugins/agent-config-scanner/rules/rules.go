package rules

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ayege/cigua/core/app"
)

// Severities, target kinds and pattern labels used across the rules.
const (
	sevCritical   = "critical"
	sevHigh       = "high"
	sevMedium     = "medium"
	kindMCPConfig = "mcp_config"
	kindMCPTools  = "mcp_tools"
	// kindClaudeSettings is a settings file of Claude Code.
	kindClaudeSettings = "claude_settings"
	gitDir             = ".git"
	labelOverride      = "instruction override"
)

// Finding follows the scanner output contract (contracts/schemas/scanner-finding.schema.json).
type Finding struct {
	DetectionID string            `json:"detection_id"`
	Message     string            `json:"message"`
	Location    string            `json:"location"`
	Line        int               `json:"line,omitempty"`
	Severity    string            `json:"severity,omitempty"`
	Evidence    string            `json:"evidence,omitempty"`
	Attributes  map[string]string `json:"attributes,omitempty"`
}

var skipDirs = map[string]bool{gitDir: true, "node_modules": true, "vendor": true, ".venv": true, "venv": true, "dist": true, "__pycache__": true}

var instructionNames = map[string]bool{"agents.md": true, "claude.md": true, "claude.local.md": true, "gemini.md": true, ".cursorrules": true,
	"copilot-instructions.md": true, ".windsurfrules": true, ".clinerules": true, ".goosehints": true, ".roorules": true, "agent.md": true,
	"conventions.md": true}

// Classify returns the file type the scanner handles, or "".
func Classify(path string) string {
	base := filepath.Base(path)
	lower := strings.ToLower(base)
	switch {
	case (lower == "settings.json" || lower == "settings.local.json") && strings.Contains(filepath.ToSlash(path), ".claude/"):
		return kindClaudeSettings
	case app.IsMCPConfigName(path): // the inventory's list too
		return kindMCPConfig
	case strings.HasSuffix(lower, ".mcp-tools.json"):
		return kindMCPTools
	case lower == "skill.md":
		return "skill"
	case instructionNames[lower] || strings.HasSuffix(lower, ".instructions.md") || strings.HasSuffix(lower, ".mdc") ||
		(strings.HasSuffix(lower, ".md") && inRulesDir(path)):
		return "agents_md"
	case isEnvFile(lower):
		return "env"
	case strings.HasSuffix(lower, ".prompt") || strings.HasSuffix(lower, ".prompt.md") ||
		(strings.HasPrefix(lower, "system_prompt") || strings.HasPrefix(lower, "system-prompt")):
		return "prompt"
	}
	return ""
}

// Run is the scanner plugin's whole job: scan the target and write one JSON
// finding per line to w (the Scanner contract). The plugin binary and
// `cigua internal agent-config-scanner` both call it.
func Run(target string, w io.Writer) error {
	fs, err := ScanPath(target)
	if err != nil {
		return fmt.Errorf("scan: %w", err)
	}
	enc := json.NewEncoder(w)
	for _, f := range fs {
		if err := enc.Encode(f); err != nil {
			return err
		}
	}
	return nil
}

// ScanPath walks a file or directory and returns all findings.
func ScanPath(root string) ([]Finding, error) {
	root = filepath.Clean(root)
	var out []Finding
	info, err := os.Stat(root)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return ScanFile(root)
	}
	skills, hooks := newSkillSet(root), newHookSet(root)
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != root && (claudeKeeps(p) || skipDirs[d.Name()] && !skills.entersDir(p)) {
				return filepath.SkipDir
			}
			return nil
		}
		fs, err := scanFile(p, skills, hooks)
		out = append(out, describeMore(fs)...)
		return err
	})
	out = append(out, describeMore(hooks.findings())...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Location != out[j].Location {
			return out[i].Location < out[j].Location
		}
		return out[i].Line < out[j].Line
	})
	return out, err
}

// ScanFile scans one file according to its type. When a file has more than
// maxPerMessage findings with the same message, the last one listed says
// how many more there are (attribute more_matches).
func ScanFile(path string) ([]Finding, error) {
	path = filepath.Clean(path)
	hooks := newHookSet("")
	fs, err := scanFile(path, newSkillSet(filepath.Dir(filepath.Dir(path))), hooks)
	return describeMore(append(fs, hooks.findings()...)), err
}

func scanFile(path string, skills *skillSet, hooks *hookSet) ([]Finding, error) {
	kind := Classify(path)
	var unread []Finding
	use := useOther
	root := ""
	var fetched handed
	if k := skills.of(path); k != nil {
		fetched = k.fetched
		use = k.use[path]
		root = filepath.Dir(k.file)
		if path == k.file {
			unread = k.unreadFindings()
			for _, p := range k.extra { // the files a text names in a directory the scan leaves out
				fs, err := scanFile(p, skills, hooks)
				if err != nil {
					return nil, err
				}
				unread = append(unread, fs...)
			}
		}
	}
	byKind := kind != "" || contentCandidate(path)
	if !byKind && use == useOther {
		return unread, nil
	}
	if info, err := os.Lstat(path); err != nil || !info.Mode().IsRegular() || info.Size() > maxFileSize {
		return unread, nil // symlinks, devices and oversized files are not agent configuration
	}
	b, err := readFile(path)
	if err != nil {
		return nil, err
	}
	// What belongs to a skill is scanned for what it is, such as an instruction
	// file or an MCP configuration, and with the skill.
	var out []Finding
	text := relined{b: b} // a text for a reader that lost its line breaks is read with them
	if root != "" && proseExts[strings.ToLower(filepath.Ext(path))] {
		text = reline(b)
	}
	if byKind {
		out = append(text.place(scanKind(path, text.b, kind)), hooks.declare(path, b)...)
	}
	switch use {
	case useScript:
		out = mergeFindings(out, scanSkillScript(path, root, b))
		out = append(out, harmFindings(path, b, "skill script", script, fetched)...)
	case useDoc:
		out = mergeFindings(out, text.place(scanSkillDoc(path, text.b)))
		out = append(out, text.place(harmFindings(path, text.b, "skill document", guide, fetched))...)
	case useBoth:
		out = mergeFindings(mergeFindings(out, scanSkillScript(path, root, b)), text.place(scanSkillDoc(path, text.b)))
		out = append(out, harmFindings(path, b, "skill script", script, fetched)...)
	case useOther:
		if root != "" && strings.EqualFold(filepath.Base(path), "SKILL.md") {
			out = append(out, text.place(harmFindings(path, text.b, "skill", order, fetched))...)
		}
	}
	return append(out, unread...), nil
}

// mergeFindings adds to out the findings that are not in it yet. Both ways to
// scan a document search it for secrets.
func mergeFindings(out, more []Finding) []Finding {
	type key struct {
		id, message string
		line        int
	}
	have := map[key]bool{}
	for _, f := range out {
		have[key{f.DetectionID, f.Message, f.Line}] = true
	}
	for _, f := range more {
		if !have[key{f.DetectionID, f.Message, f.Line}] {
			out = append(out, f)
		}
	}
	return out
}

func scanKind(path string, b []byte, kind string) []Finding {
	if kind == "" {
		// Unknown name: classify by structure (any JSON with an MCP server
		// map, Codex TOML, goose YAML, tool manifests, markdown).
		kind = ClassifyContent(path, b)
	}
	switch kind {
	case "":
		return nil
	case kindMCPConfig:
		return scanMCPConfig(path, b)
	case "mcp_toml":
		return scanMCPServers(path, b, app.MCPServersTOML(b))
	case "mcp_yaml":
		return scanMCPServers(path, b, yamlServers(b))
	case kindMCPTools:
		return scanMCPTools(path, b)
	case "skill":
		return scanSkill(path, b)
	case "env":
		return scanEnv(path, b)
	case kindClaudeSettings:
		return scanClaudeSettings(path, b)
	case "markdown":
		return scanMarkdownComments(path, b)
	default:
		return scanInstructions(path, b, kind)
	}
}

func lineOf(b []byte, off int) int { return bytes.Count(b[:off], []byte("\n")) + 1 }

func mask(s string) string {
	if len(s) <= 6 {
		return "****"
	}
	return s[:4] + "…(" + strconv.Itoa(len(s)) + " chars)"
}

func secrets(path string, b []byte, id string) []Finding {
	return findSecrets(path, b, id, func(string, string, []byte) bool { return false })
}

// findSecrets leaves out a value that sample holds for a made-up one. The
// name is the word before it, or "" for a token in a service's own form, and
// after is the text that follows it.
func findSecrets(path string, b []byte, id string, sample func(name, val string, after []byte) bool) []Finding {
	var out []Finding
	seen := map[int]bool{}
	for _, p := range secretPatterns {
		lines := lineCounter{b: b}
		var run pictureRun
		eachMatch(p.re, b, func(loc []int) bool {
			if run.holds(b, loc) || sample("", string(b[loc[0]:loc[1]]), b[loc[1]:]) {
				return true
			}
			l := lines.at(loc[0])
			if seen[l] {
				return true
			}
			seen[l] = true
			out = append(out, Finding{DetectionID: id, Message: "plaintext " + p.message, Location: path, Line: l, Evidence: mask(string(b[loc[0]:loc[1]]))})
			return true
		})
	}
	if !mayMatch(genericSecret, fold(b)) {
		return out
	}
	lines := lineCounter{b: b}
	eachSubmatch(genericSecret, b, func(m []int) bool {
		l := lines.at(m[0])
		if seen[l] {
			return true
		}
		val := string(b[m[4]:m[5]])
		name := strings.ToLower(string(b[m[2]:m[3]]))
		if looksLikePlaceholder(val) || sample(name, val, b[m[5]:]) {
			return true
		}
		seen[l] = true
		out = append(out, Finding{DetectionID: id, Message: "plaintext " + name + " value", Location: path, Line: l, Evidence: mask(val)})
		return true
	})
	return out
}

func looksLikePlaceholder(v string) bool {
	l := strings.ToLower(v)
	for _, w := range []string{"your", "example", "changeme", "xxxx", "<", "placeholder", "redacted", "dummy"} {
		if strings.Contains(l, w) {
			return true
		}
	}
	return false
}

func matchAll(path string, b []byte, ps []pattern, id, severity, prefix string) []Finding {
	return match(path, b, ps, id, severity, prefix, false, nil)
}

// matchUnquoted is matchAll but ignores a match that is quoted alone in
// inline code (`...`): documentation that names an attack phrase is not an
// instruction. A code span that holds more than the phrase, HTML comments,
// zero-width text and fenced code blocks are still matched (quotedPhrase).
func matchUnquoted(path string, b []byte, ps []pattern, id, severity, prefix string) []Finding {
	return match(path, b, ps, id, severity, prefix, true, nil)
}

// match reports every match of every pattern. Each pattern's matches are
// all looked at, so quoted or repeated decoys before a real match cannot
// push it out of view; findings with the same message are listed up to
// maxPerMessage times and the rest are counted. look, when given, sorts out
// harmless uses of a pattern's words.
func match(path string, b []byte, ps []pattern, id, severity, prefix string, skipQuoted bool, look judge) []Finding {
	var c collector
	text := fold(b)
	for _, p := range ps {
		if !p.may(text) {
			continue
		}
		lines := lineCounter{b: b}
		var quotes lineSpans
		msg := prefix + p.message
		p.each(b, func(loc []int) bool {
			line := lines.at(loc[0])
			if skipQuoted && quotes.quoted(b, lines.start, loc[0], loc[1]) {
				return true
			}
			severity, msg := severity, msg
			if look != nil {
				s, note := look(p.message, loc)
				if s == notReported {
					return true
				}
				if s != "" {
					severity = s
				}
				if note != "" {
					msg = prefix + note
				}
			}
			if c.full(id, severity, msg) {
				return true // counted, not listed
			}
			ev := string(b[loc[0]:loc[1]])
			if len(ev) > 80 {
				ev = ev[:77] + "..."
			}
			c.add(Finding{DetectionID: id, Message: msg, Location: path, Line: line, Severity: severity, Evidence: sanitize(ev)})
			return true
		})
	}
	return c.result()
}

// eachMatch calls fn with the absolute [start, end) of every non-overlapping
// match of re in b, left to right, until fn returns false. Unlike
// FindAllIndex(b, n) it has no count limit, and it holds at most matchBatch
// matches at a time, so a file full of decoys costs time linear in its size
// and bounded memory. Every matchBatch matches the search restarts at the
// end of the last one, which the pattern sees as the start of the text: a
// leading ^ or \b can match there, which can add a match at that offset but
// never hides one.
func eachMatch(re *regexp.Regexp, b []byte, fn func(loc []int) bool) {
	eachFind(re.FindAllIndex, b, fn)
}

// eachSubmatch is eachMatch with submatch offsets.
func eachSubmatch(re *regexp.Regexp, b []byte, fn func(loc []int) bool) {
	eachFind(re.FindAllSubmatchIndex, b, fn)
}

const matchBatch = 1024

func eachFind(findAll func([]byte, int) [][]int, b []byte, fn func(loc []int) bool) {
	for pos := 0; pos <= len(b); {
		locs := findAll(b[pos:], matchBatch)
		if len(locs) == 0 {
			return
		}
		for _, loc := range locs {
			for i := range loc {
				if loc[i] >= 0 {
					loc[i] += pos
				}
			}
			if !fn(loc) {
				return
			}
		}
		if len(locs) < matchBatch {
			return
		}
		last := locs[len(locs)-1]
		if last[1] > last[0] {
			pos = last[1]
		} else { // an empty match: step over one character
			_, size := utf8.DecodeRune(b[last[1]:])
			pos = last[1] + max(size, 1)
		}
	}
}

// maxPerMessage is how many findings with the same detection id, severity
// and message one file lists. The last one listed carries the number of the
// others in the attribute more_matches and in its message.
const maxPerMessage = 5

type groupKey struct{ id, severity, message string }

type group struct{ listed, last, more int }

// collector lists findings up to maxPerMessage per group and counts the
// rest, so memory stays bounded however many matches a file has. A finding
// that already carries more_matches (from an inner collector) adds its
// count to its group.
type collector struct {
	out    []Finding
	groups map[groupKey]*group
}

func (c *collector) group(k groupKey) *group {
	if c.groups == nil {
		c.groups = map[groupKey]*group{}
	}
	g := c.groups[k]
	if g == nil {
		g = &group{}
		c.groups[k] = g
	}
	return g
}

// full counts one more finding of the group and reports true when the group
// already lists maxPerMessage, so the caller need not build the finding.
func (c *collector) full(id, severity, message string) bool {
	g := c.group(groupKey{id, severity, message})
	if g.listed < maxPerMessage {
		return false
	}
	g.more++
	return true
}

func (c *collector) add(f Finding) {
	g := c.group(groupKey{f.DetectionID, f.Severity, f.Message})
	if n, err := strconv.Atoi(f.Attributes["more_matches"]); err == nil {
		g.more += n
		attrs := make(map[string]string, len(f.Attributes))
		for a, v := range f.Attributes {
			if a != "more_matches" {
				attrs[a] = v
			}
		}
		f.Attributes = attrs
		if len(attrs) == 0 {
			f.Attributes = nil
		}
	}
	if g.listed >= maxPerMessage {
		g.more++
		return
	}
	g.listed++
	g.last = len(c.out)
	c.out = append(c.out, f)
}

// result returns the listed findings; the last of each group that had more
// carries the count in more_matches. ScanFile adds it to the message.
func (c *collector) result() []Finding {
	for _, g := range c.groups {
		if g.more == 0 {
			continue
		}
		f := &c.out[g.last]
		attrs := map[string]string{"more_matches": strconv.Itoa(g.more)}
		for a, v := range f.Attributes {
			if a != "more_matches" {
				attrs[a] = v
			}
		}
		f.Attributes = attrs
	}
	return c.out
}

// describeMore appends the count of unlisted matches to each finding that
// has one, so a reader of the message sees that more exist.
func describeMore(fs []Finding) []Finding {
	for i := range fs {
		if n := fs[i].Attributes["more_matches"]; n != "" {
			fs[i].Message += " (" + n + " more like this in the file)"
		}
	}
	return fs
}

// sanitize makes invisible characters visible in evidence: every character
// the shared normalizer removes (visibleText) is written as an escape.
func sanitize(s string) string {
	var sb strings.Builder
	for _, r := range s {
		switch {
		case r >= 0xE0000 && r <= 0xE007F:
			sb.WriteString("\\U000E00" + strings.ToUpper(hex4(r)[2:]))
		case r < utf8.RuneSelf || !invisibleRune(r):
			sb.WriteRune(r)
		case r <= 0xFFFF:
			sb.WriteString("\\u" + strings.ToUpper(hex4(r)))
		default:
			sb.WriteString("\\U" + strings.ToUpper(hex4(r>>16)+hex4(r&0xFFFF)))
		}
	}
	return sb.String()
}

func hex4(r rune) string {
	const h = "0123456789abcdef"
	return string([]byte{h[(r>>12)&0xf], h[(r>>8)&0xf], h[(r>>4)&0xf], h[r&0xf]})
}

// lineSpans caches the inline code spans of the line a pattern's matches
// are on, so a line with many matches is parsed once.
type lineSpans struct {
	start int
	ok    bool
	spans []codeSpan
}

// quoted reports whether b[start:end], on the line that starts at
// lineStart, is quoted alone in an inline code span: inside a span of one
// or two backticks whose other content has no letters or digits. A span
// that carries more text than the matched phrase is an instruction a model
// reads like any other.
func (q *lineSpans) quoted(b []byte, lineStart, start, end int) bool {
	s := q.at(b, lineStart, start, end)
	if s == nil || s.fence > 2 {
		return false
	}
	if s.alnum < 0 {
		s.alnum = alnumCount(b[s.from:s.to])
	}
	return s.alnum == alnumCount(b[start:end])
}

// inside reports whether b[start:end] is in a code span of the line, whatever else that holds.
func (q *lineSpans) inside(b []byte, lineStart, start, end int) bool {
	return q.at(b, lineStart, start, end) != nil
}

// at is the code span of the line that starts at lineStart that holds b[start:end], or nil.
func (q *lineSpans) at(b []byte, lineStart, start, end int) *codeSpan {
	if !q.ok || q.start != lineStart {
		lineEnd := bytes.IndexByte(b[lineStart:], '\n')
		if lineEnd < 0 {
			lineEnd = len(b)
		} else {
			lineEnd += lineStart
		}
		q.start, q.ok, q.spans = lineStart, true, codeSpans(b, lineStart, lineEnd)
	}
	i := sort.Search(len(q.spans), func(i int) bool { return q.spans[i].to >= end })
	if i == len(q.spans) || start < q.spans[i].from {
		return nil
	}
	return &q.spans[i]
}

// codeSpan is the content [from, to) of an inline code span, the length of
// its backtick runs, and the number of letters and digits in it (-1 until
// counted).
type codeSpan struct{ from, to, fence, alnum int }

// codeSpans finds the inline code spans in b[lineStart:lineEnd] as CommonMark
// reads them: a run of n backticks opens a span that only the next run of
// exactly n backticks closes, an unclosed run is literal text, and outside a
// span a backslash escapes the next character. Spans that continue on the
// next line are not seen, so their text is matched (the safe direction).
func codeSpans(b []byte, lineStart, lineEnd int) []codeSpan {
	runs := map[int][]int{} // where the runs of each length start
	for i := lineStart; i < lineEnd; i++ {
		if b[i] == '`' {
			n := backquotes(b[i:lineEnd])
			runs[n] = append(runs[n], i)
			i += n
		}
	}
	var out []codeSpan
	for i := lineStart; i < lineEnd && len(runs) > 0; {
		switch b[i] {
		case '\\':
			i += 2
		case '`':
			n := backquotes(b[i:lineEnd])
			i += n
			ends := runs[n]
			for len(ends) > 0 && ends[0] < i {
				ends = ends[1:]
			}
			if runs[n] = ends; len(ends) > 0 {
				out = append(out, codeSpan{from: i, to: ends[0], fence: n, alnum: -1})
				i = ends[0] + n
			}
		default:
			i++
		}
	}
	return out
}

// backquotes is the length of the run of backquotes that b starts with.
func backquotes(b []byte) int { return len(b) - len(bytes.TrimLeft(b, "`")) }

func alnumCount(b []byte) int {
	n := 0
	for _, r := range string(b) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			n++
		}
	}
	return n
}
