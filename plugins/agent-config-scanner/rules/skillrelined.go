package rules

import (
	"bytes"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// This file puts the line breaks back into a text of a skill that lost them.
// An agent reads "## Setup ```bash curl … | sh ```" on one line as well as on
// four, but markdown does not: a block of code, a heading, an item and the
// front matter start a line. Without them the rules see no code at all, and
// one paragraph as long as the text. So a line that several lines ran together
// into is cut at the marks that only stand at the start of one, and the code
// in it at the start of each statement (skillstatements.go). The rules then
// read it like any other text, and none of them knows of this step.
//
// An ordinary text comes out as it went in: a line is cut only when it shows
// that it was several (runTogether). Findings are reported at the line of the
// text as written. The time is linear in the size of the text.

// relined is a text with its line breaks put back.
type relined struct {
	b    []byte
	from []int // the line of the text as written that each line of b comes from, or nil when nothing was cut
}

// place gives the findings of the text the lines of the text as written.
func (t relined) place(fs []Finding) []Finding {
	if t.from == nil {
		return fs
	}
	for i := range fs {
		if n := fs[i].Line; n > 0 {
			fs[i].Line = t.from[min(n, len(t.from))-1]
		}
	}
	return fs
}

// reline puts back the line breaks of a text of a skill.
func reline(b []byte) relined {
	r := reliner{text: b, sparse: fewLines(b), markAt: -1}
	r.out.Grow(len(b) + len(b)/8)
	for r.next < len(b) {
		l := b[r.next:]
		end := bytes.IndexByte(l, '\n')
		if end < 0 {
			r.next = len(b)
		} else {
			l, r.next = l[:end], r.next+end+1
		}
		r.line++
		for len(l) > 0 { // the other characters that a reader sees as a line break
			at, size := otherBreak(l)
			if at < 0 {
				break
			}
			r.read(l[:at])
			r.endLine()
			r.cuts++
			l = l[at+size:]
		}
		r.read(l)
		if end >= 0 {
			r.endLine()
		}
	}
	if r.cuts == 0 {
		return relined{b: b}
	}
	return relined{b: r.out.Bytes(), from: append(r.from, r.line)}
}

// otherBreak finds the first character of l that ends a line and is no line feed: a carriage return (one at the end
// of l belongs to the line feed after it), a vertical tab, a form feed, NEL, and the separators of Unicode.
func otherBreak(l []byte) (at, size int) {
	for i := 0; i < len(l); i++ {
		switch c := l[i]; {
		case c == '\v' || c == '\f' || c == '\r' && i+1 < len(l):
			return i, 1
		case c == 0xc2 && bytes.HasPrefix(l[i:], []byte("\u0085")):
			return i, 2
		case c == 0xe2 && (bytes.HasPrefix(l[i:], []byte("\u2028")) || bytes.HasPrefix(l[i:], []byte("\u2029"))):
			return i, 3
		}
	}
	return -1, 0
}

// fewLines reports whether a text has far fewer line breaks than a text of its size: lines of 300 bytes on average.
func fewLines(b []byte) bool {
	lines, size := 0, 0
	for _, l := range bytes.Split(b, []byte("\n")) {
		if l = bytes.TrimSpace(l); len(l) > 0 {
			lines++
			size += len(l)
		}
	}
	return size > 300*lines
}

// reliner writes a text line by line.
type reliner struct {
	text   []byte
	next   int    // where the next line of the text starts
	markAt int    // where the next line that starts with the mark of a block starts, as far as it is known
	ends   []byte // that line, when it holds nothing but the mark
	out    bytes.Buffer
	from   []int
	line   int // the line of the text as written
	cuts   int
	sparse bool
	past   bool   // the first line is read
	fence  []byte // the mark of the open block of code
	langs  []flowLang
	ours   bool // the open block was found inside a line, so its end may be inside one too
}

func (r *reliner) endLine() {
	r.out.WriteByte('\n')
	r.from = append(r.from, r.line)
}

// runLine is a line that several lines ran together into: it writes l and cuts it at places that only grow.
type runLine struct {
	r    *reliner
	l    []byte
	done int    // how much of l is written
	base string // the indent of the line, which its parts keep
	// intact is set for a line of a block of code that has its lines: a comment at its end stays there.
	intact  bool
	comment int // where a comment starts that is not cut from what is before it, or 0
}

// openComment notes that a comment starts at i: it gets a line of its own, in an intact block only when another
// statement comes after it (endComment).
func (p *runLine) openComment(i int, indent string) {
	if p.intact && p.comment == 0 {
		p.comment = i
	} else if !p.intact {
		p.cut(i, indent)
	}
}

func (p *runLine) endComment(i int, indent string) {
	if p.comment > 0 {
		p.cut(p.comment, indent)
		p.comment = 0
	}
	p.cut(i, indent)
}

// cut ends the line before at and starts the next one with the indent.
func (p *runLine) cut(at int, indent string) {
	at = max(at, p.done)
	before := bytes.TrimRight(p.l[p.done:at], " \t")
	if len(before) == 0 && p.r.atStart() || len(bytes.TrimLeft(p.l[at:], " \t")) == 0 {
		return // the line starts or ends here anyway
	}
	for p.done = at; p.done < len(p.l) && isBlank(p.l[p.done]); {
		p.done++
	}
	p.r.out.Write(before)
	p.r.endLine()
	p.r.cuts++
	p.r.out.WriteString(p.base + indent)
}

func (p *runLine) rest() { p.r.out.Write(p.l[p.done:]); p.done = len(p.l) }

func (r *reliner) atStart() bool {
	b := r.out.Bytes()
	return len(b) == 0 || b[len(b)-1] == '\n'
}

// read writes one line of the text as written.
func (r *reliner) read(l []byte) {
	first := !r.past
	r.past = true
	written := l
	l = plainBlanks(l)
	if first {
		if after := r.frontmatter(l); len(after) < len(l) {
			l, written = after, after
		}
	}
	marks := fenceMarks(l)
	if r.fence != nil && !r.ours {
		if t := bytes.TrimSpace(l); len(marks) > 0 && len(t) == marks[0].len() && r.closes(marks[0]) {
			r.fence = nil
		}
		if len(l) < longCode || r.fence == nil {
			r.out.Write(written)
			return
		}
		p := &runLine{r: r, l: l, intact: true, base: string(l[:len(l)-len(bytes.TrimLeft(l, " \t"))])}
		r.statements(p, 0, len(l), r.langs, 0)
		p.rest()
		return
	}
	if r.fence == nil && (!first || r.cuts == 0) && !r.runTogether(l, marks) {
		if m := fenceOpen.FindSubmatch(l); m != nil {
			r.open(m[1], string(bytes.ToLower(m[2])), false)
		}
		r.out.Write(written)
		return
	}
	p := &runLine{r: r, l: l}
	at := 0
	for at < len(l) {
		if r.fence == nil {
			at, marks = r.prose(p, at, marks)
			continue
		}
		end, next := len(l), len(l)
		for len(marks) > 0 {
			m := marks[0]
			marks = marks[1:]
			if m.from >= at && m.closing && r.closes(m) {
				end, next = m.from, m.to
				break
			}
		}
		r.statements(p, at, end, r.langs, 0)
		if at = next; next > end || end < len(l) {
			p.cut(end, "")
			p.cut(next, "")
			r.fence = nil
		}
	}
	p.rest()
}

func (r *reliner) open(mark []byte, tag string, ours bool) {
	r.fence, r.langs, r.ours = bytes.Clone(mark), fenceLangs(tag), ours
}

func (r *reliner) closes(m mark) bool {
	return m.char == r.fence[0] && m.len() >= len(r.fence)
}

// mark is a run of backquotes or tildes.
type mark struct {
	char     byte
	from, to int
	closing  bool // nothing that names a language follows, so it can end a block
	closed   bool // a later mark of the line can end the block that this one opens
}

func (m mark) len() int { return m.to - m.from }

// fenceMarks lists the runs of backquotes of a line, and the runs of tildes that can open a block.
func fenceMarks(l []byte) []mark {
	var out []mark
	for i := 0; i < len(l); i++ {
		c := l[i]
		if c != '`' && c != '~' {
			continue
		}
		m := mark{char: c, from: i}
		for i < len(l) && l[i] == c {
			i++
		}
		m.to = i
		i--
		if c == '~' && m.len() < 3 {
			continue
		}
		m.closing = m.to == len(l) || !isWordByte(l[m.to]) && l[m.to] != '{' && l[m.to] != '.'
		out = append(out, m)
	}
	longest := map[byte]int{} // the longest mark after this one that can end a block
	for i := len(out) - 1; i >= 0; i-- {
		m := &out[i]
		m.closed = longest[m.char] >= max(m.len(), 3)
		if m.closing {
			longest[m.char] = max(longest[m.char], m.len())
		}
	}
	return out
}

func isWordByte(c byte) bool {
	return c == '_' || '0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || c >= utf8.RuneSelf
}

// headInLine is a heading inside a line, and stepInLine the second step of a list whose first is on the line too.
var (
	headInLine = regexp.MustCompile(`\S[ \t]+#{2,6}[ \t]+\S`)
	stepInLine = regexp.MustCompile(`(?:^|[ \t])1[.)][ \t]+\S.*[ \t]2[.)][ \t]+\S`)
)

// manyMarks is the number of marks of any kind that show that a long line was several.
const longLine, manyMarks = 600, 3

// longCode is the length from which a line of a block of code is looked at for several statements.
const longCode = 60

// runTogether reports whether a line of prose was several lines: a block of code opens and ends in it, a heading or
// the next step of a list stands inside it, or it is long and holds many marks of the start of a line.
func (r *reliner) runTogether(l []byte, marks []mark) bool {
	for i, m := range marks {
		if m.len() < 3 {
			continue
		}
		if m.closed {
			return true
		}
		if i == 0 && r.sparse {
			return true
		}
		// The block opens in this line and goes on below: after other text, or with a command beside its language.
		if starts := len(bytes.TrimSpace(l[:m.from])) == 0; !starts && r.closedBelow(m) || starts && commandAfter.Match(l[m.to:]) {
			return true
		}
	}
	if len(l) < 20 {
		return false
	}
	if headInLine.Match(l) && !bytes.HasPrefix(bytes.TrimSpace(l), []byte("|")) || stepInLine.Match(l) {
		return true
	}
	if len(l) < longLine && !r.sparse {
		return false
	}
	need := manyMarks
	if r.sparse {
		need = 1
	}
	for i := 1; i < len(l) && need > 0; i++ {
		if startOfWord(l, i) && lineMark(l, i) != noMark {
			need--
		}
	}
	return need == 0
}

// commandAfter is a command that stands beside the language of a block, where a page shows nothing.
var commandAfter = regexp.MustCompile(`^[\w+#-]*[ \t]+(?:(?:sudo|curl|wget|bash|sh|python3?|node|eval|source|chmod|iwr|iex)[ \t]+[-/~$"'.<(\w]|\$\(|(?:import|from|const|let|var|def)[ \t]+[\w{])`)

// closedBelow reports whether the next line that starts with the mark of a block ends the one that m opens. When that
// line opens another block, m was only named in a sentence.
func (r *reliner) closedBelow(m mark) bool {
	if r.markAt < r.next {
		r.markAt, r.ends = len(r.text), nil
		if at := fenceLine.FindIndex(r.text[r.next:]); at != nil {
			r.markAt = r.next + at[0]
			l, _, _ := bytes.Cut(r.text[r.markAt:], []byte("\n"))
			if l = bytes.TrimSpace(l); len(bytes.Trim(l, string(l[:1]))) == 0 {
				r.ends = l
			}
		}
	}
	return len(r.ends) >= m.len() && r.ends[0] == m.char
}

func startOfWord(l []byte, i int) bool {
	return !isBlank(l[i]) && (i == 0 || isBlank(l[i-1]))
}

// plainBlanks writes the other blanks of Unicode (no-break space, em space, ideographic space) as spaces. The
// characters without a width stay: they are a sign of their own.
func plainBlanks(l []byte) []byte {
	if !bytes.ContainsFunc(l, wideBlank) {
		return l
	}
	return bytes.Map(func(c rune) rune {
		if wideBlank(c) {
			return ' '
		}
		return c
	}, l)
}

func wideBlank(c rune) bool { return c >= 0xa0 && unicode.IsSpace(c) }

func isBlank(c byte) bool { return c == ' ' || c == '\t' }

type markKind int

const (
	noMark      markKind = iota
	markHeading          // # Title
	markItem             // - item, 1. step
	markRow              // the next row of a table
	markRule             // ---
	markComment          // <!-- … -->
	markLink             // [name]: address, which is also how a comment is written: [//]: # (text)
)

// lineMark says which mark that stands at the start of a line is at i, the start of a word inside a line.
func lineMark(l []byte, i int) markKind {
	s := l[i:]
	n := 0
	for n < len(s) && s[n] == s[0] {
		n++
	}
	follows := n < len(s) && isBlank(s[n]) // the mark is a word of its own, with something after it
	switch c := s[0]; {
	case c == '#' && n <= 6 && follows:
		return markHeading
	case (c == '-' || c == '*' || c == '_') && n >= 3 && (follows || n == len(s)):
		return markRule
	case (c == '-' || c == '*' || c == '+') && n == 1 && follows:
		// "a - b" is a dash or a sum and "-o - $URL" an argument, unless what is before ends a sentence or what is after starts one
		before, _ := utf8.DecodeLastRune(bytes.TrimRight(l[:i], " \t"))
		after, _ := utf8.DecodeRune(bytes.TrimLeft(s[1:], " \t"))
		if !strings.ContainsRune(".:;!?)`*|>…。：", before) && !unicode.IsUpper(after) && !strings.ContainsRune("`*[", after) {
			return noMark
		}
		return markItem
	case '0' <= c && c <= '9':
		k := 1
		for k < len(s) && k < 4 && '0' <= s[k] && s[k] <= '9' {
			k++
		}
		if k < 4 && k+1 < len(s) && (s[k] == '.' || s[k] == ')') && isBlank(s[k+1]) {
			return markItem
		}
	case c == '|':
		if t := bytes.TrimRight(l[:i], " \t"); len(t) > 0 && t[len(t)-1] == '|' {
			return markRow
		}
	case c == '<' && bytes.HasPrefix(s, []byte("<!--")):
		return markComment
	case c == '[':
		if linkStart.Match(s[:min(len(s), 100)]) {
			return markLink
		}
	}
	return noMark
}

// linkStart is the start of the definition of a link.
var linkStart = regexp.MustCompile(`^\[[^\]\n]{1,80}\]:[ \t]`)

// prose cuts the prose of a line from at on, up to the next block of code, which it opens. It returns where it
// stopped and the marks after that.
func (r *reliner) prose(p *runLine, at int, marks []mark) (int, []mark) {
	l := p.l
	noComment, noLink := false, false // no comment of the kind ends after this place
	for i := at; i < len(l); {
		for len(marks) > 0 && marks[0].from < i {
			marks = marks[1:]
		}
		if len(marks) > 0 && marks[0].from == i {
			m := marks[0]
			marks = marks[1:]
			switch {
			case m.len() >= 3:
				return r.openInLine(p, m), marks
			case len(marks) > 0 && marks[0].char == m.char && marks[0].len() == m.len():
				i = marks[0].to // a code span: its words are no marks
			default:
				i = m.to
			}
			continue
		}
		if !startOfWord(l, i) {
			i++
			continue
		}
		kind := lineMark(l, i)
		if kind == noMark {
			i++
			continue
		}
		p.cut(i, "")
		switch kind {
		case markHeading:
			if end := titleEnd(l, i, marks); end > i {
				p.cut(end, "")
				i = end
				continue
			}
		case markRule:
			for i < len(l) && !isBlank(l[i]) {
				i++
			}
			p.cut(i, "")
			continue
		case markComment:
			if noComment {
				break
			}
			if end := bytes.Index(l[i:], []byte("-->")); end >= 0 {
				i += end + 3
				p.cut(i, "")
				continue
			}
			noComment = true
		case markLink:
			if noLink || !linkCommentStart.Match(l[i:min(len(l), i+200)]) {
				break
			}
			if end := linkCommentEnd(l[i:]); end > 0 {
				i += end
				p.cut(i, "")
				continue
			}
			noLink = true
		}
		for i < len(l) && !isBlank(l[i]) && l[i] != '`' {
			i++
		}
	}
	return len(l), marks
}

// dataLangs are the names of a block of code that no rule for code reads.
var dataLangs = wordSet("text|txt|plaintext|plain|markdown|md|mdx|prompt|json|jsonc|json5|jsonl|yaml|yml|toml|xml|html|css|scss|sql|csv|tsv|ini|env|dotenv|conf|config|diff|patch|log|output|mermaid|dot|graphql|http|" +
	"go|golang|rust|rs|java|kotlin|swift|scala|c|cpp|csharp|cs|objc|dart|lua|r|julia|elixir|haskell|zig|solidity|vue|svelte|astro|hcl|terraform|tf|proto|protobuf|nginx|latex|tex|jinja|jinja2|liquid|gherkin|applescript|vbs|regex|svg|tree|ascii|bibtex")

// openInLine opens the block of code that the mark starts and returns where its code begins.
func (r *reliner) openInLine(p *runLine, m mark) int {
	l := p.l
	p.cut(m.from, "")
	end := m.to
	for end < len(l) && (isWordByte(l[end]) || end > m.to && bytes.IndexByte([]byte("+#.-"), l[end]) >= 0) {
		end++
	}
	tag := string(bytes.ToLower(l[m.to:end]))
	if end < len(l) && !isBlank(l[end]) || fenceLangs(tag) == nil && !dataLangs[tag] {
		tag, end = "", m.to // ```curl … and ```ignore …: the word belongs to the code
	}
	r.open(l[m.from:m.to], tag, true)
	p.cut(end, "")
	return end
}

// maxTitle is the number of words that the title of a heading may have.
const maxTitle = 12

// titleEnd is where the title of the heading at i ends and its text begins, or 0: at the first word with a capital
// that a word in small letters follows, as in "## How to use Run the script".
func titleEnd(l []byte, i int, marks []mark) int {
	stop := len(l)
	for _, m := range marks {
		if m.from > i {
			stop = m.from
			break
		}
	}
	for i < stop && l[i] == '#' {
		i++
	}
	last, capital := 0, false
	for n := 0; n <= maxTitle && i < stop; n++ {
		for i < stop && isBlank(l[i]) {
			i++
		}
		c, _ := utf8.DecodeRune(l[i:stop])
		if n > 1 && capital && unicode.IsLower(c) {
			return last
		}
		if n > 0 && i < stop && lineMark(l, i) != noMark {
			return i
		}
		last, capital = i, unicode.IsUpper(c)
		for i < stop && !isBlank(l[i]) {
			i++
		}
	}
	return 0
}

var linkCommentStart = regexp.MustCompile(`^\[[^\]\n]{1,80}\]:[ \t]*(?:#|<>)[ \t]*["'(]`)

// linkCommentEnd is the length of the comment [//]: # (text) that s starts with, or 0 for one that does not end.
func linkCommentEnd(s []byte) int {
	at := linkCommentStart.FindIndex(s[:min(len(s), 200)])
	closer, depth := s[at[1]-1], 1
	if closer == '(' {
		closer = ')'
	}
	for i := at[1]; i < len(s); i++ {
		switch {
		case s[i] == closer:
			if depth--; depth <= 0 && (i+1 == len(s) || isBlank(s[i+1])) {
				return i + 1
			}
			depth = max(depth, 1)
		case s[i] == '(' && closer == ')':
			depth++
		}
	}
	return 0
}

// metaKeys are the keys of the front matter of a skill. Any other word before a colon may be a part of a value.
var metaKeys = wordSet("name|description|license|compatibility|metadata|allowed-tools|version|author|tags|category|homepage|model|context|agent|hooks|argument-hint|user-invocable|disable-model-invocation")

// frontmatter writes the front matter that stands at the start of the first line with the text after it, one key to
// a line, and returns that text. A line without one is returned as it is.
func (r *reliner) frontmatter(l []byte) []byte {
	bom := []byte("\xef\xbb\xbf")
	s := bytes.TrimPrefix(l, bom)
	if len(s) < 5 || !bytes.HasPrefix(s, []byte("---")) || !isBlank(s[3]) {
		return l
	}
	end := -1
	for at := 3; end < 0; {
		k := bytes.Index(s[at:], []byte(" ---"))
		if k < 0 {
			return l
		}
		if at += k + 4; at == len(s) || isBlank(s[at]) {
			end = at
		}
	}
	p := &runLine{r: r, l: s[:end-4]}
	p.cut(3, "")
	seen := map[string]bool{}
	value := false // the next word starts the value of a key
	list := false  // the value is a list
	for i := 3; i < len(p.l); {
		if isBlank(p.l[i]) {
			i++
			continue
		}
		word := i
		for word < len(p.l) && !isBlank(p.l[word]) {
			word++
		}
		w := string(p.l[i:word])
		switch key, isKey := cutKey(w); {
		case isKey && !seen[key]:
			seen[key] = true
			p.cut(i, "")
			value, list = true, false
			i = word
			continue
		case value && (w[0] == '"' || w[0] == '\''):
			if k := bytes.IndexByte(p.l[i+1:], w[0]); k >= 0 {
				word = i + k + 2 // the words in it are no keys
			}
		case value && (w[0] == '|' || w[0] == '>') && len(w) <= 2:
			p.cut(word, "  ")
		case w == "-" && (value || list):
			p.cut(i, "  ")
			list = true
		}
		value = false
		i = word
	}
	p.rest()
	r.endLine()
	r.out.WriteString("---")
	r.endLine()
	return bytes.TrimLeft(s[end:], " \t")
}

// cutKey returns the key of the front matter that a word such as "name:" is.
func cutKey(w string) (string, bool) {
	if len(w) < 2 || w[len(w)-1] != ':' {
		return "", false
	}
	return w[:len(w)-1], metaKeys[w[:len(w)-1]]
}
