package app

import "strings"

// The shell reader of the tool-call rules (codesafety_sheval.go): one lexer
// and parser for every rule. It reads a script as a POSIX shell and bash do:
//
//   - quoting: '...', "...", $'...', $"..." and a backslash; a # starts a
//     comment only where a word could start, outside quotes;
//   - operators: | and |& join a pipeline, also across a newline after them;
//     &&, ||, ;, & and a newline end one; { ...; } and ( ... ) group;
//   - if, while, until, for, select, case and function definitions;
//   - redirections anywhere in a command, here-documents and here-strings;
//   - $(...), `...`, <(...) and >(...) as nested scripts, $((...)) as
//     arithmetic, ${name...} with its operator and word;
//   - brace expansion ({a,b}) as the alternatives of a word.
//
// Text that is no shell script is read too (a tool call's arguments are not
// labelled): a quote that never closes is a character, a closing word with
// nothing open is skipped, and what was open at the end of the text ends
// there. Each of these reads more of the text as commands, never less.
//
// The reader is linear in the text: every byte is read a bounded number of
// times, and the work is counted against a budget (shBudget). A script that
// uses it up is reported as not read (over), which the caller blocks.

// shBudget counts the work of reading one tool call: the bytes lexed and the
// words evaluated. left is what remains; over is set when it ran out or the
// nesting went past maxShellDepth or maxShellNest.
type shBudget struct {
	left int
	over bool
}

// spend takes n from the budget and reports whether it still holds.
func (b *shBudget) spend(n int) bool {
	if b.left -= n; b.left < 0 {
		b.over = true
	}
	return !b.over
}

const (
	// maxShellDepth bounds scripts inside scripts (substitutions, sh -c,
	// eval, functions): past it the call is reported as not read.
	maxShellDepth = 16
	// maxShellNest bounds the groups, subshells, compound commands and
	// substitutions open at one point of a script, with the same result. It
	// is far above what code in any language nests, since the text of a
	// file the call writes is read too.
	maxShellNest = 200
	// maxBraceAlts bounds the words brace expansion makes of one word.
	maxBraceAlts = 64
	// hiddenAny stands in a word for text the call computes and the reader
	// cannot follow: it may be anything. outsideAny stands for text from
	// outside the call (a variable it does not set, a program's output).
	hiddenAny  = "\x00"
	outsideAny = "\x01"
	// numAny stands for a number the call computes ($((...)), {1..9}, wc):
	// it may be any number, 0 included, and is no name.
	numAny = "\x02"
)

type shScript struct{ lists []*shPipeline }

// shPipeline is the commands joined by | or |&. cond is set for one after
// && or ||, which may not run; bg for one ended by &.
type shPipeline struct {
	cmds     []*shCommand
	cond, bg bool
}

const (
	shSimple   uint8 = iota
	shGroup          // { ...; }, if, case and (( ... )): body in order
	shSubshell       // ( ... )
	shLoop           // while and until: the first ncond lists are the condition
	shFor            // for and select: name over items
	shFunc           // a function definition: name and fn
)

type shCommand struct {
	kind     uint8
	assigns  []shAssign
	words    []*shWord
	redirs   []*shRedir
	body     []*shPipeline
	ncond    int
	name     string
	items    []*shWord
	fn       *shCommand
	pos, end int
	// maybe is set for if and case, whose branches may not run.
	maybe bool
}

// shAssign is NAME=value, NAME+=value or NAME=(a b c) before a command.
type shAssign struct {
	name  string
	value *shWord
	array []*shWord
	isArr bool
	add   bool
}

// shRedir is one redirection: kind as redirOp names it, the word after the
// operator (for a here-document its body), dup for >&N and <&N.
type shRedir struct {
	kind int8
	dup  bool
	app  bool // >>
	word *shWord
}

const (
	partLit     uint8 = iota // text outside quotes
	partQuoted               // text inside quotes or after a backslash
	partParam                // $name and ${name...}
	partCmd                  // $(...), `...` and $((...))
	partProcIn               // <(...)
	partProcOut              // >(...)
)

// shPart is one piece of a word. dq is set inside double quotes, where a
// value is neither split nor globbed. For partParam text is the name, op the
// operator after it (":-", "+", "x" for one that changes the value) and
// word its operand; index is the subscript of an array.
type shPart struct {
	kind  uint8
	dq    bool
	arith bool
	text  string
	op    string
	index string
	word  *shWord
	sub   *shScript
}

// shWord is a word: its parts, the bytes it was read from, and the words
// brace expansion makes of it (alts).
type shWord struct {
	parts    []shPart
	pos, end int
	alts     []*shWord
}

// lit returns the text of a word made only of literal parts, and whether it
// is one.
func (w *shWord) lit() (string, bool) {
	if w == nil {
		return "", true
	}
	if len(w.parts) == 1 && w.parts[0].kind <= partQuoted {
		return w.parts[0].text, true
	}
	var b strings.Builder
	for _, p := range w.parts {
		if p.kind > partQuoted {
			return "", false
		}
		b.WriteString(p.text)
	}
	return b.String(), true
}

// bare returns the text of a word written with no quotes and no expansion,
// "" for any other: the form a reserved word has.
func (w *shWord) bare() string {
	if w != nil && len(w.parts) == 1 && w.parts[0].kind == partLit {
		return w.parts[0].text
	}
	return ""
}

type shParser struct {
	src   string
	i     int
	b     *shBudget
	depth int // scripts inside scripts
	nest  int // what is open in this script and the ones around it
	// marks is set for text the reader built, whose mark bytes (hiddenAny,
	// outsideAny, numAny) are its own; in the text of a call they are bytes
	// the reader does not follow.
	marks bool
	// noDoc is set inside $((...)) and ((...)), where << shifts and starts
	// no here-document.
	noDoc bool
	docs  []pendingDoc // here-documents whose body starts after the next newline
}

type pendingDoc struct {
	r      *shRedir
	delim  string
	quoted bool // the delimiter was quoted: the body is literal
	tabs   bool // <<-: leading tabs are dropped
}

func (p *shParser) script() *shScript {
	s := &shScript{}
	if p.depth > maxShellDepth {
		p.b.over = true
		return s
	}
	s.lists = p.list(0, nil, 0)
	return s
}

// The closers a list stops at, besides the words of its stop set.
const (
	stopParen uint8 = 1 << iota // )
	stopBrace                   // }
	stopCase                    // ;; ;& ;;& and esac
)

var (
	wordsIfAll = []string{"then", "elif", "else", "fi"}
	wordsDo    = []string{"do"}
	wordsDone  = []string{"done"}
	// strayWords are reserved words that open nothing: at the start of a
	// command with nothing open they are skipped, and the command after them
	// is read.
	strayWords = map[string]bool{"then": true, "do": true, "else": true, "elif": true, "fi": true, "done": true, "esac": true,
		"}": true, "!": true, prefixTime: true, "coproc": true, "in": true}
)

func (p *shParser) eof() bool { return p.i >= len(p.src) || p.b.over }

// blanks skips spaces, tabs, carriage returns, a backslash-newline and a
// comment.
func (p *shParser) blanks() {
	for p.i < len(p.src) {
		switch c := p.src[p.i]; {
		case c == ' ' || c == '\t' || c == '\r':
			p.i++
		case c == '\\' && p.i+1 < len(p.src) && p.src[p.i+1] == '\n':
			p.i += 2
		case c == '\\' && p.i+2 < len(p.src) && p.src[p.i+1] == '\r' && p.src[p.i+2] == '\n':
			p.i += 3
		case c == '#':
			for p.i < len(p.src) && p.src[p.i] != '\n' {
				p.i++
			}
		default:
			return
		}
	}
}

// newline consumes a newline and the bodies of the here-documents opened on
// the line it ends.
func (p *shParser) newline() {
	p.i++
	for _, d := range p.docs {
		p.docBody(d)
	}
	p.docs = p.docs[:0]
}

// docBody reads the body of a here-document: the lines up to one that is the
// delimiter, or the end of the text.
func (p *shParser) docBody(d pendingDoc) {
	start := p.i
	end := len(p.src)
	for p.i < len(p.src) {
		nl := strings.IndexByte(p.src[p.i:], '\n')
		line := p.src[p.i:]
		next := len(p.src)
		if nl >= 0 {
			line, next = p.src[p.i:p.i+nl], p.i+nl+1
		}
		p.b.spend(len(line) + 1)
		line = strings.TrimSuffix(line, "\r")
		if d.tabs {
			line = strings.TrimLeft(line, "\t")
		}
		if line == d.delim {
			end = p.i
			p.i = next
			break
		}
		p.i = next
	}
	if end == len(p.src) {
		p.i = end
	}
	body := p.src[start:end]
	if d.tabs {
		lines := strings.Split(body, "\n")
		for k, l := range lines {
			lines[k] = strings.TrimLeft(l, "\t")
		}
		body = strings.Join(lines, "\n")
	}
	if d.quoted || !strings.ContainsAny(body, "$`\\") {
		d.r.word = &shWord{parts: []shPart{{kind: partQuoted, text: body}}, pos: start, end: end}
		return
	}
	sub := &shParser{src: body, b: p.b, depth: p.depth + 1, nest: p.nest, marks: p.marks}
	d.r.word = &shWord{parts: sub.parts(endText), pos: start, end: end}
}

// separators skips what stands between two pipelines: blanks, newlines, ;
// and &. It reports whether a && or || was among them.
func (p *shParser) separators() (cond bool) {
	for {
		p.blanks()
		if p.i >= len(p.src) {
			return cond
		}
		switch c := p.src[p.i]; {
		case c == '\n':
			p.newline()
		case c == ';':
			if strings.HasPrefix(p.src[p.i:], ";;") || strings.HasPrefix(p.src[p.i:], ";&") {
				return cond
			}
			p.i++
		case c == '&' && strings.HasPrefix(p.src[p.i:], "&&"):
			p.i += 2
			cond = true
		case c == '|' && strings.HasPrefix(p.src[p.i:], "||"):
			p.i += 2
			cond = true
		case c == '&' && !strings.HasPrefix(p.src[p.i:], "&>"):
			p.i++
		default:
			return cond
		}
	}
}

// peekWord returns the reserved word or closer the text continues with, ""
// when it continues with anything else.
func (p *shParser) peekWord() string {
	j := p.i
	for j < len(p.src) && j-p.i < 9 {
		c := p.src[j]
		if c >= 'a' && c <= 'z' || c == '{' || c == '}' || c == '!' {
			j++
			continue
		}
		break
	}
	if j == p.i || j < len(p.src) && !shMeta(p.src[j]) {
		return ""
	}
	return p.src[p.i:j]
}

// shMeta reports a byte that ends a word outside quotes.
func shMeta(c byte) bool {
	switch c {
	case ' ', '\t', '\n', '\r', '|', '&', ';', '(', ')', '<', '>':
		return true
	}
	return false
}

// list reads pipelines until the end of the text, a closer of stop or a word
// of words, which is not consumed; with limit above 0, at most that many,
// and the rest of a line that opened a here-document.
func (p *shParser) list(stop uint8, words []string, limit int) []*shPipeline {
	var out []*shPipeline
	cond := false
	for {
		if p.separators() {
			cond = true
		}
		if p.eof() || limit > 0 && len(out) >= limit && len(p.docs) == 0 {
			return out
		}
		c := p.src[p.i]
		switch {
		case c == ')':
			if stop&stopParen != 0 {
				return out
			}
			p.i++ // a closer with nothing open
			continue
		case c == ';': // ;; or ;&
			if stop&stopCase != 0 {
				return out
			}
			p.i += 2
			continue
		}
		if w := p.peekWord(); w != "" {
			if w == "}" && stop&stopBrace != 0 || w == "esac" && stop&stopCase != 0 {
				return out
			}
			for _, s := range words {
				if w == s {
					return out
				}
			}
			if strayWords[w] {
				p.i += len(w)
				continue
			}
		}
		before := p.i
		pl := p.pipeline()
		if pl != nil {
			pl.cond, cond = cond, false
			p.blanks()
			if p.i < len(p.src) && p.src[p.i] == '&' && !strings.HasPrefix(p.src[p.i:], "&&") && !strings.HasPrefix(p.src[p.i:], "&>") {
				pl.bg = true
			}
			out = append(out, pl)
		}
		if p.i == before {
			p.i++ // nothing was read: a byte no command starts with
		}
		if !p.b.spend(1) {
			return out
		}
	}
}

func (p *shParser) pipeline() *shPipeline {
	pl := &shPipeline{}
	for {
		p.blanks()
		for {
			w := p.peekWord()
			if w != "!" && w != prefixTime && w != "coproc" {
				break
			}
			p.i += len(w)
			p.blanks()
		}
		if c := p.command(); c != nil {
			pl.cmds = append(pl.cmds, c)
		}
		p.blanks()
		if p.i >= len(p.src) || p.src[p.i] != '|' || strings.HasPrefix(p.src[p.i:], "||") {
			break
		}
		p.i++
		if p.i < len(p.src) && p.src[p.i] == '&' {
			p.i++
		}
		// A pipe continues the statement across newlines.
		for p.blanks(); p.i < len(p.src) && p.src[p.i] == '\n'; p.blanks() {
			p.newline()
		}
		if p.eof() {
			break
		}
	}
	if len(pl.cmds) == 0 {
		return nil
	}
	return pl
}

// command reads one command: a compound one, a function definition or a
// simple command with its assignments, words and redirections.
func (p *shParser) command() *shCommand {
	if p.eof() {
		return nil
	}
	c := &shCommand{pos: p.i}
	switch w := p.peekWord(); {
	case p.src[p.i] == '(':
		if strings.HasPrefix(p.src[p.i:], "((") {
			if end := arithEnd(p.src, p.i+2); end >= 0 {
				c.kind = shGroup
				c.body = p.arith(p.i+2, end).lists
				p.i = end + 2
				break
			}
		}
		p.i++
		c.kind = shSubshell
		c.body = p.nested(stopParen, nil)
		if p.i < len(p.src) && p.src[p.i] == ')' {
			p.i++
		}
	case w == "{":
		p.i++
		c.kind = shGroup
		c.body = p.nested(stopBrace, nil)
		p.take("}")
	case w == "if":
		p.i += 2
		c.kind, c.maybe = shGroup, true
		for !p.eof() {
			c.body = append(c.body, p.nested(0, wordsIfAll)...)
			w := p.peekWord()
			if p.take("fi") || w != "then" && w != "elif" && w != "else" {
				break
			}
			p.i += len(w)
		}
	case w == "while" || w == "until":
		p.i += len(w)
		c.kind = shLoop
		c.body = p.nested(0, wordsDo)
		c.ncond = len(c.body)
		p.take("do")
		c.body = append(c.body, p.nested(0, wordsDone)...)
		p.take("done")
	case w == "for" || w == "select":
		p.i += len(w)
		p.forLoop(c)
	case w == "case":
		p.i += len(w)
		p.caseOf(c)
	case w == "function":
		p.i += len(w)
		p.blanks()
		name := p.word()
		c.kind = shFunc
		if name != nil {
			c.name, _ = name.lit()
		}
		p.blanks()
		if strings.HasPrefix(p.src[p.i:], "()") {
			p.i += 2
		}
		p.funcBody(c)
		return c
	default:
		if !p.simple(c) {
			return nil
		}
		if c.kind == shFunc {
			return c
		}
	}
	if c.kind != shSimple {
		c.end = p.i
		for {
			p.blanks()
			if !p.redirection(c) {
				break
			}
			c.end = p.i
		}
	}
	return c
}

// nested reads a list one level deeper.
func (p *shParser) nested(stop uint8, words []string) []*shPipeline {
	p.nest++
	defer func() { p.nest-- }()
	if p.nest > maxShellNest {
		p.b.over = true
		return nil
	}
	return p.list(stop, words, 0)
}

// take consumes the reserved word w when the text continues with it.
func (p *shParser) take(w string) bool {
	p.separators()
	if p.peekWord() == w {
		p.i += len(w)
		return true
	}
	return false
}

func (p *shParser) funcBody(c *shCommand) {
	for p.blanks(); p.i < len(p.src) && p.src[p.i] == '\n'; p.blanks() {
		p.newline()
	}
	p.nest++
	if p.nest > maxShellNest {
		p.b.over = true
	} else {
		c.fn = p.command()
	}
	p.nest--
	c.end = p.i
}

// forLoop reads `NAME [in words]; do list done` and `((...)); do list done`.
func (p *shParser) forLoop(c *shCommand) {
	c.kind = shFor
	p.blanks()
	if strings.HasPrefix(p.src[p.i:], "((") {
		if end := arithEnd(p.src, p.i+2); end >= 0 {
			c.body = p.arith(p.i+2, end).lists
			p.i = end + 2
		}
	} else if name := p.word(); name != nil {
		c.name, _ = name.lit()
	}
	for p.blanks(); p.i < len(p.src) && p.src[p.i] == '\n'; p.blanks() {
		p.newline()
	}
	if p.peekWord() == "in" {
		p.i += 2
		c.items = []*shWord{}
		for p.blanks(); p.i < len(p.src) && !shMeta(p.src[p.i]); p.blanks() {
			w := p.word()
			if w == nil {
				break
			}
			c.items = append(c.items, w)
		}
	}
	p.take("do")
	c.body = append(c.body, p.nested(0, wordsDone)...)
	p.take("done")
}

// caseOf reads `WORD in PATTERN) list ;; ... esac`: the word and the lists,
// not the patterns.
func (p *shParser) caseOf(c *shCommand) {
	c.kind, c.maybe = shGroup, true
	p.blanks()
	if w := p.word(); w != nil {
		c.words = []*shWord{w} // evaluated for its substitutions
	}
	if !p.take("in") {
		return
	}
	for !p.eof() {
		p.separators()
		for !p.eof() && p.src[p.i] == ';' {
			p.i++
			p.separators()
		}
		if p.eof() || p.peekWord() == "esac" {
			break
		}
		// The pattern, up to its ")".
		if p.src[p.i] == '(' {
			p.i++
		}
		before := p.i
		for !p.eof() && p.src[p.i] != ')' && p.src[p.i] != '\n' {
			if p.blanks(); p.i < len(p.src) && p.src[p.i] == '|' {
				p.i++
				continue
			}
			if p.i >= len(p.src) || shMeta(p.src[p.i]) || p.word() == nil {
				break
			}
		}
		if p.i < len(p.src) && p.src[p.i] == ')' {
			p.i++
		}
		c.body = append(c.body, p.nested(stopCase, nil)...)
		if p.i == before {
			p.i++
		}
	}
	p.take("esac")
}

// simple reads a simple command into c; false when the text continues with
// none. A word followed by () makes c a function definition.
func (p *shParser) simple(c *shCommand) bool {
	for {
		p.blanks()
		if p.i >= len(p.src) || p.b.over {
			break
		}
		if p.redirection(c) {
			c.end = p.i
			continue
		}
		ch := p.src[p.i]
		if ch == '(' && len(c.words) == 1 && len(c.assigns) == 0 && strings.HasPrefix(strings.TrimLeft(p.src[p.i+1:], " \t"), ")") {
			// NAME() body
			p.i += 1 + strings.IndexByte(p.src[p.i+1:], ')') + 1
			c.kind = shFunc
			c.name, _ = c.words[0].lit()
			c.words = nil
			p.funcBody(c)
			return true
		}
		if shMeta(ch) && !p.procSubAt() {
			break
		}
		if len(c.words) == 0 {
			if a, ok := p.assignment(); ok {
				c.assigns = append(c.assigns, a)
				c.end = p.i
				continue
			}
		}
		w := p.word()
		if w == nil {
			break
		}
		c.words = append(c.words, w)
		c.end = p.i
	}
	return len(c.words)+len(c.assigns)+len(c.redirs) > 0
}

// assignment reads NAME=value, NAME+=value or NAME=(words) when the text
// continues with one.
func (p *shParser) assignment() (shAssign, bool) {
	j := p.i
	for j < len(p.src) && (p.src[j] == '_' || p.src[j] >= 'a' && p.src[j] <= 'z' || p.src[j] >= 'A' && p.src[j] <= 'Z' || j > p.i && p.src[j] >= '0' && p.src[j] <= '9') {
		j++
	}
	if j == p.i || j >= len(p.src) {
		return shAssign{}, false
	}
	a := shAssign{name: p.src[p.i:j]}
	if p.src[j] == '[' { // NAME[i]=value
		k := strings.IndexByte(p.src[j:], ']')
		if k < 0 || strings.ContainsAny(p.src[j:j+k], " \t\n") {
			return shAssign{}, false
		}
		j += k + 1
	}
	if strings.HasPrefix(p.src[j:], "+=") {
		a.add = true
		j++
	}
	if j >= len(p.src) || p.src[j] != '=' {
		return shAssign{}, false
	}
	p.i = j + 1
	if p.i < len(p.src) && p.src[p.i] == '(' {
		p.i++
		a.isArr = true
		for !p.eof() {
			for p.blanks(); p.i < len(p.src) && p.src[p.i] == '\n'; p.blanks() {
				p.i++
			}
			if p.i >= len(p.src) || shMeta(p.src[p.i]) {
				break
			}
			w := p.word()
			if w == nil {
				break
			}
			a.array = append(a.array, w)
		}
		if p.i < len(p.src) && p.src[p.i] == ')' {
			p.i++
		}
		return a, true
	}
	if p.i < len(p.src) && !shMeta(p.src[p.i]) {
		a.value = p.word()
	}
	return a, true
}

// redirection reads a redirection into c when the text continues with one:
// an operator, after its stream number, and the word it names.
func (p *shParser) redirection(c *shCommand) bool {
	j := p.i
	for j < len(p.src) && p.src[j] >= '0' && p.src[j] <= '9' {
		j++
	}
	if j < len(p.src) && p.src[j] == '&' && j == p.i && j+1 < len(p.src) && p.src[j+1] == '>' {
		j++ // &> and &>>
	}
	if j >= len(p.src) || p.src[j] != '<' && p.src[j] != '>' {
		return false
	}
	kind, n := redirOp(p.src[j:])
	if j+n < len(p.src) && p.src[j+n] == '(' && n == 1 {
		return false // <(...) and >(...)
	}
	if kind == redirDoc && p.noDoc {
		kind, n = redirIn, 1
	}
	r := &shRedir{kind: kind, app: kind == redirOut && strings.Contains(p.src[j:j+n], ">>")}
	p.i = j + n
	if p.i < len(p.src) && p.src[p.i] == '&' && kind != redirDoc && kind != redirHere {
		p.i++ // >&N, <&N, >&file
		r.dup = true
	}
	p.blanks()
	if p.i < len(p.src) && (!shMeta(p.src[p.i]) || p.procSubAt()) {
		r.word = p.word()
	}
	if r.dup {
		// A duplication names a stream (2>&1, >&-); >&file writes the file.
		if s, ok := r.word.lit(); ok && strings.Trim(s, "0123456789-") == "" {
			return true
		}
		r.dup = false
	}
	if kind == redirDoc {
		d := pendingDoc{r: r, tabs: n == 3}
		if r.word != nil {
			d.delim, _ = r.word.lit()
			for _, part := range r.word.parts {
				d.quoted = d.quoted || part.kind != partLit
			}
		}
		r.word = nil
		p.docs = append(p.docs, d)
	}
	c.redirs = append(c.redirs, r)
	return true
}

func (p *shParser) procSubAt() bool {
	return p.i+1 < len(p.src) && (p.src[p.i] == '<' || p.src[p.i] == '>') && p.src[p.i+1] == '('
}

// word reads one word of a command and its brace expansions; nil when the
// text continues with none.
func (p *shParser) word() *shWord {
	start := p.i
	parts := p.parts(endWord)
	if p.i == start {
		return nil
	}
	w := &shWord{parts: parts, pos: start, end: p.i}
	if raw := p.src[start:p.i]; strings.IndexByte(raw, '{') >= 0 && strings.IndexByte(raw, '}') >= 0 && (strings.IndexByte(raw, ',') >= 0 || strings.Contains(raw, "..")) {
		for _, a := range braceAlts(raw, p.b) {
			sub := &shParser{src: a, b: p.b, depth: p.depth + 1, nest: p.nest, marks: true}
			if ps := sub.parts(endWord); len(ps) > 0 {
				w.alts = append(w.alts, &shWord{parts: ps, pos: start, end: p.i})
			}
		}
	}
	return w
}

// Where a run of parts ends.
const (
	endWord  uint8 = iota // at a blank or an operator outside quotes
	endQuote              // at the closing double quote
	endBrace              // at the } of ${...}
	endText               // at the end of the text, which is read as inside double quotes (a here-document)
	endArith              // at the end of the text, read as inside double quotes ($((...)))
)

// parts reads the pieces of a word up to where end says.
func (p *shParser) parts(end uint8) []shPart {
	var out []shPart
	var lit strings.Builder
	dq := end == endQuote || end == endText || end == endArith
	kind := partLit
	if dq {
		kind = partQuoted
	}
	flush := func() {
		if lit.Len() > 0 {
			out = append(out, shPart{kind: kind, dq: dq, text: lit.String()})
			lit.Reset()
		}
	}
	quoted := func(s string) {
		if kind != partQuoted {
			flush()
		}
		out = append(out, shPart{kind: partQuoted, dq: dq, text: s})
	}
	for p.i < len(p.src) && !p.b.over {
		c := p.src[p.i]
		switch {
		case end == endQuote && c == '"':
			flush()
			return out
		case end == endBrace && c == '}':
			flush()
			return out
		case end == endWord && shMeta(c) && !p.procSubAt():
			flush()
			return out
		case c == '\\':
			if p.i+1 >= len(p.src) {
				p.i++
				break
			}
			n := p.src[p.i+1]
			switch {
			case n == '\n':
				p.i += 2
			case n == '\r' && p.i+2 < len(p.src) && p.src[p.i+2] == '\n':
				p.i += 3
			case dq && strings.IndexByte("$`\"\\", n) < 0:
				lit.WriteByte(c) // inside double quotes the backslash stays
				p.i++
			default:
				flush()
				quoted(string(n))
				p.i += 2
			}
		case c == '\'' && !dq:
			j := strings.IndexByte(p.src[p.i+1:], '\'')
			if j < 0 {
				p.i++ // never closed: dropped, so the word reads as its letters
				break
			}
			flush()
			quoted(p.src[p.i+1 : p.i+1+j])
			p.b.spend(j)
			p.i += j + 2
		case c == '"' && end != endText && end != endArith:
			if !dq {
				flush()
				save := p.i
				p.i++
				inner := p.parts(endQuote)
				if p.i >= len(p.src) {
					// Never closed: the quote is a character and what follows
					// is read again outside quotes.
					p.i = save + 1
					lit.WriteByte(c)
					p.b.spend(len(p.src) - save)
					break
				}
				p.i++
				if len(inner) == 0 {
					inner = []shPart{{kind: partQuoted, dq: true}}
				}
				out = append(out, inner...)
			} else {
				lit.WriteByte(c)
				p.i++
			}
		case c == '$' && !dq && p.i+1 < len(p.src) && p.src[p.i+1] == '"':
			p.i++ // $"...": a translated string, read as "..."
		case c == '$':
			flush()
			if part, ok := p.dollar(dq); ok {
				out = append(out, part)
			} else {
				lit.WriteByte(c)
				p.i++
			}
		case c == '`':
			j := p.i + 1
			var body strings.Builder
			closed := false
			for ; j < len(p.src); j++ {
				if p.src[j] == '\\' && j+1 < len(p.src) && strings.IndexByte("`\\$", p.src[j+1]) >= 0 {
					j++
				} else if p.src[j] == '`' {
					closed = true
					break
				}
				body.WriteByte(p.src[j])
			}
			if !closed {
				// Never closed: read what follows as its command.
				j = len(p.src)
			}
			p.b.spend(j - p.i)
			flush()
			out = append(out, shPart{kind: partCmd, dq: dq, sub: p.inner(body.String())})
			p.i = min(j+1, len(p.src))
		case (c == '<' || c == '>') && !dq && p.procSubAt():
			flush()
			p.i += 2
			k := partProcIn
			if c == '>' {
				k = partProcOut
			}
			out = append(out, shPart{kind: k, sub: p.subScript()})
		case c <= 2:
			// A byte the reader uses as a mark: in the text of a call it is
			// text the reader does not follow.
			flush()
			out = append(out, shPart{kind: partQuoted, dq: dq, text: string(p.mark(c))})
			p.i++
		default:
			lit.WriteByte(c)
			p.i++
		}
		p.b.spend(1)
	}
	flush()
	return out
}

// subScript reads a script up to its closing ")", one level deeper.
func (p *shParser) subScript() *shScript {
	s := &shScript{}
	s.lists = p.nested(stopParen, nil)
	if p.i < len(p.src) && p.src[p.i] == ')' {
		p.i++
	}
	return s
}

// arith reads the text of an arithmetic expression src[from:to] for the
// substitutions in it: as a script in which << starts no here-document.
func (p *shParser) arith(from, to int) *shScript {
	sub := &shParser{src: p.src[from:to], b: p.b, depth: p.depth + 1, nest: p.nest, noDoc: true, marks: p.marks}
	return sub.script()
}

// inner reads text found inside this script (the body of backticks) as a
// script of its own, one level deeper.
func (p *shParser) inner(text string) *shScript {
	sub := &shParser{src: text, b: p.b, depth: p.depth + 1, nest: p.nest, marks: p.marks}
	return sub.script()
}

// arithEnd returns the index of the "))" that closes an arithmetic
// expression starting at i, -1 when there is none.
func arithEnd(s string, i int) int {
	depth := 0
	for ; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			if depth == 0 {
				if i+1 < len(s) && s[i+1] == ')' {
					return i
				}
				return -1
			}
			depth--
		case '\n', ';':
			if depth == 0 {
				return -1
			}
		}
	}
	return -1
}

// dollar reads what a $ starts: $'...', $"...", $(...), $((...)), ${...},
// $name or a special parameter. ok is false for a $ that starts none.
func (p *shParser) dollar(dq bool) (shPart, bool) {
	if p.i+1 >= len(p.src) {
		return shPart{}, false
	}
	switch n := p.src[p.i+1]; {
	case n == '\'' && !dq:
		var b strings.Builder
		j := ansiC(&b, p.src, p.i+2)
		if j >= len(p.src) {
			return shPart{}, false
		}
		p.b.spend(j - p.i)
		p.i = j + 1
		return shPart{kind: partQuoted, text: b.String()}, true
	case n == '(':
		if strings.HasPrefix(p.src[p.i:], "$((") {
			if end := arithEnd(p.src, p.i+3); end >= 0 {
				part := shPart{kind: partCmd, dq: dq, arith: true, text: p.src[p.i+3 : end], sub: p.arith(p.i+3, end)}
				p.i = end + 2
				return part, true
			}
		}
		p.i += 2
		return shPart{kind: partCmd, dq: dq, sub: p.subScript()}, true
	case n == '{':
		return p.braceParam(dq), true
	case n == '_' || n >= 'a' && n <= 'z' || n >= 'A' && n <= 'Z':
		j := p.i + 2
		for j < len(p.src) && (p.src[j] == '_' || p.src[j] >= 'a' && p.src[j] <= 'z' || p.src[j] >= 'A' && p.src[j] <= 'Z' || p.src[j] >= '0' && p.src[j] <= '9') {
			j++
		}
		part := shPart{kind: partParam, dq: dq, text: p.src[p.i+1 : j]}
		p.i = j
		return part, true
	case n >= '0' && n <= '9' || strings.IndexByte("@*#?$!-", n) >= 0:
		part := shPart{kind: partParam, dq: dq, text: string(n)}
		p.i += 2
		return part, true
	}
	return shPart{}, false
}

// braceParam reads ${...}: the name, its subscript, the operator and the
// word after it.
func (p *shParser) braceParam(dq bool) shPart {
	part := shPart{kind: partParam, dq: dq}
	p.i += 2
	if p.i < len(p.src) && (p.src[p.i] == '#' || p.src[p.i] == '!') && p.i+1 < len(p.src) && p.src[p.i+1] != '}' {
		part.op = "x" // ${#name}, ${!name}: computed from the value
		if p.src[p.i] == '!' {
			part.op = "!"
		}
		p.i++
	}
	j := p.i
	for j < len(p.src) && (p.src[j] == '_' || p.src[j] >= 'a' && p.src[j] <= 'z' || p.src[j] >= 'A' && p.src[j] <= 'Z' || p.src[j] >= '0' && p.src[j] <= '9') {
		j++
	}
	if j == p.i && j < len(p.src) && strings.IndexByte("@*#?$!-", p.src[j]) >= 0 {
		j++
	}
	part.text = p.src[p.i:j]
	p.i = j
	if p.i < len(p.src) && p.src[p.i] == '[' {
		if k := strings.IndexByte(p.src[p.i:], ']'); k > 0 {
			part.index = p.src[p.i+1 : p.i+k]
			p.i += k + 1
		}
	}
	if p.i < len(p.src) && p.src[p.i] != '}' {
		op := ""
		for _, o := range []string{":-", ":=", ":+", ":?", "-", "=", "+", "?"} {
			if strings.HasPrefix(p.src[p.i:], o) {
				op = o
				break
			}
		}
		if op == "" || part.op != "" {
			op = "x" // a substring, a pattern removal, a replacement or a case change
		} else {
			p.i += len(op)
		}
		part.op = op
		start := p.i
		part.word = &shWord{parts: p.parts(endBrace), pos: start, end: p.i}
	}
	if p.i < len(p.src) && p.src[p.i] == '}' {
		p.i++
	}
	return part
}

// braceAlts returns the words brace expansion makes of the raw word (its
// quotes and expansions kept): {a,b} is each alternative, {x..y} a sequence,
// which is read as text the reader does not follow (hiddenAny). nil when the
// word has no brace expansion. With more than maxBraceAlts words it is one
// word in which each expansion is such text, so it matches every word the
// shell would make.
func braceAlts(raw string, b *shBudget) (alts []string) {
	queue := []string{raw}
	expanded := false
	for len(queue) > 0 {
		w := queue[0]
		queue = queue[1:]
		if !b.spend(len(w)) {
			return nil
		}
		open, commas, shut := braceGroup(w)
		if open < 0 {
			alts = append(alts, w)
			continue
		}
		expanded = true
		pre, post := w[:open], w[shut+1:]
		if len(commas) == 0 { // {x..y}: numbers, or letters that may spell a name
			mark := hiddenAny
			if strings.Trim(w[open+1:shut], "0123456789.-") == "" {
				mark = numAny
			}
			queue = append(queue, pre+mark+post)
			continue
		}
		from := open + 1
		for _, c := range append(commas, shut) {
			queue = append(queue, pre+w[from:c]+post)
			from = c + 1
		}
		if len(queue)+len(alts) > maxBraceAlts {
			return []string{braceAny(raw, b)}
		}
	}
	if !expanded {
		return nil
	}
	return alts
}

// braceAny is the raw word with each brace expansion replaced by text the
// reader does not follow.
func braceAny(raw string, b *shBudget) string {
	var out strings.Builder
	for b.spend(len(raw)) {
		open, _, shut := braceGroup(raw)
		if open < 0 {
			break
		}
		out.WriteString(raw[:open] + hiddenAny)
		raw = raw[shut+1:]
	}
	return out.String() + raw
}

// braceGroup finds the first brace expansion of a raw word: the index of its
// {, of the commas between its alternatives (none for a {x..y} sequence) and
// of its }. open is -1 when the word has none.
func braceGroup(w string) (open int, commas []int, shut int) {
	for i := 0; i < len(w); i++ {
		i = skipQuoted(w, i)
		if i >= len(w) || w[i] != '{' {
			continue
		}
		depth, seq := 0, false
		commas = commas[:0]
		for j := i; j < len(w); j++ {
			j = skipQuoted(w, j)
			if j >= len(w) {
				break
			}
			switch c := w[j]; {
			case c == '{':
				depth++
			case c == ',' && depth == 1:
				commas = append(commas, j)
			case c == '.' && depth == 1 && j+1 < len(w) && w[j+1] == '.':
				seq = true
			case c == '}':
				if depth--; depth == 0 {
					if len(commas) > 0 || seq {
						return i, commas, j
					}
					j = len(w)
				}
			}
		}
	}
	return -1, nil, -1
}

// skipQuoted returns the index of the first byte at or after i of a raw word
// that is outside quotes, escapes and expansions.
func skipQuoted(w string, i int) int {
	for i < len(w) {
		switch c := w[i]; {
		case c == '\\':
			i += 2
		case c == '\'':
			j := strings.IndexByte(w[i+1:], '\'')
			if j < 0 {
				return i + 1
			}
			i += j + 2
		case c == '"':
			j := i + 1
			for j < len(w) && w[j] != '"' {
				if w[j] == '\\' {
					j++
				}
				j++
			}
			i = j + 1
		case c == '$' && i+1 < len(w) && (w[i+1] == '{' || w[i+1] == '('):
			open, shut := w[i+1], byte('}')
			if open == '(' {
				shut = ')'
			}
			depth := 0
			j := i + 1
			for ; j < len(w); j++ {
				if w[j] == open {
					depth++
				} else if w[j] == shut {
					if depth--; depth == 0 {
						break
					}
				}
			}
			i = j + 1
		case c == '`':
			j := strings.IndexByte(w[i+1:], '`')
			if j < 0 {
				return len(w)
			}
			i += j + 2
		default:
			return i
		}
	}
	return i
}

// mark returns the mark a byte below 3 of the text stands for.
func (p *shParser) mark(c byte) byte {
	if p.marks {
		return c
	}
	return hiddenAny[0]
}
