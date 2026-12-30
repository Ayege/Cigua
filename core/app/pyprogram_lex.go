package app

import (
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The tokens of a Python 3 program (pyprogram.go). The lexer refuses what two
// readers of the same bytes could read differently, and the program is then
// not followed: an identifier with a letter that has another form (Python folds
// `ｏｓ` to `os`; pyOneForm), an
// encoding declared in a comment (a file written to disk is decoded by it), a
// control character, tabs and spaces mixed in one indentation. A lone carriage
// return ends a line, as it does for Python: text after one is not part of the
// comment before it.

type pyTok uint8

const (
	pyEnd pyTok = iota
	pyNewline
	pyIndent
	pyDedent
	pyName
	pyNumber
	pyString
	pyOp
)

// pyToken is one token. s is the name, the operator, the digits or the decoded
// text of a string.
type pyToken struct {
	kind  pyTok
	s     string
	pos   int
	bytes bool     // b'...'
	parts []pyPart // the pieces of an f-string, nil for another string
}

// pyPart is a piece of an f-string: text, or an expression with its format.
type pyPart struct {
	text   string
	expr   []pyToken // nil for text
	format []pyPart
	repr   bool // !r or !a
}

// pyRefused is why a text was not read as a Python program.
type pyRefused string

func (e pyRefused) Error() string { return string(e) }

const (
	// maxPyNest bounds the brackets, blocks and expressions inside one
	// another; CPython itself stops at 100 indentations and 200 brackets.
	maxPyNest = 100
	// maxPyTokens bounds the tokens of one program.
	maxPyTokens = 1 << 18
)

type pyLexer struct {
	src     string
	i       int
	toks    []pyToken
	indents []int
	tabs    bool // the indentation of the program is made of tabs
	spaces  bool // or of spaces
	nest    int  // f-strings inside one another
}

// pyLex returns the tokens of src, ending with pyEnd.
func pyLex(src string) ([]pyToken, error) {
	if !utf8.ValidString(src) {
		return nil, pyRefused("not UTF-8")
	}
	src = strings.TrimPrefix(src, "\ufeff")
	src = strings.ReplaceAll(strings.ReplaceAll(src, "\r\n", "\n"), "\r", "\n")
	for n, line := range strings.SplitN(src, "\n", 3) {
		if n < 2 && pyDeclaresEncoding(line, isASCII(src)) {
			return nil, pyRefused("a declared encoding")
		}
	}
	lx := &pyLexer{src: src, indents: []int{0}}
	if err := lx.program(); err != nil {
		return nil, err
	}
	return lx.toks, nil
}

// pyDeclaresEncoding reports a coding comment (PEP 263) that names anything
// but UTF-8 or ASCII, which read this text as it is, or, for a program that is
// plain ASCII, one of the encodings of Europe, which read that as it is too.
func pyDeclaresEncoding(line string, plain bool) bool {
	line = strings.TrimLeft(line, " \t\f")
	if !strings.HasPrefix(line, "#") {
		return false
	}
	_, after, ok := strings.Cut(line, "coding")
	if !ok || after == "" || after[0] != ':' && after[0] != '=' {
		return false
	}
	name := strings.TrimLeft(after[1:], " \t")
	end := 0
	for end < len(name) && (isPyWord(name[end]) || name[end] == '-' || name[end] == '.') {
		end++
	}
	name = strings.ReplaceAll(strings.ToLower(name[:end]), "_", "-")
	switch name {
	case "utf-8", "utf8", "ascii", "us-ascii", "":
		return false
	}
	return !plain || !pyEuropean.MatchString(name)
}

var pyEuropean = regexp.MustCompile(`^(?:latin-?1|l1|iso-?8859-(?:[1-9]|1[03456])|(?:windows-|cp)125[0-8]|koi8-[ru])$`)

func isPyWord(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func isPyDigit(c byte) bool { return c >= '0' && c <= '9' }

func (lx *pyLexer) add(t pyToken) error {
	if len(lx.toks) >= maxPyTokens {
		return pyRefused("too many tokens")
	}
	lx.toks = append(lx.toks, t)
	return nil
}

func (lx *pyLexer) program() error {
	depth := 0
	start := true // at the start of a logical line
	for {
		if start && depth == 0 {
			blank, err := lx.indentation()
			if err != nil {
				return err
			}
			if blank {
				if lx.i >= len(lx.src) {
					break
				}
				continue
			}
			start = false
		}
		if lx.i >= len(lx.src) {
			break
		}
		c := lx.src[lx.i]
		switch c {
		case ' ', '\t', '\f':
			lx.i++
		case '#':
			lx.comment()
		case '\n':
			lx.i++
			if depth == 0 {
				if err := lx.add(pyToken{kind: pyNewline, pos: lx.i - 1}); err != nil {
					return err
				}
				start = true
			}
		case '\\':
			if lx.i+1 >= len(lx.src) || lx.src[lx.i+1] != '\n' {
				return pyRefused("a backslash inside a line")
			}
			lx.i += 2
		default:
			t, err := lx.token()
			if err != nil {
				return err
			}
			if t.kind == pyOp {
				switch t.s {
				case "(", "[", "{":
					if depth++; depth > maxPyNest {
						return pyRefused("too many brackets")
					}
				case ")", "]", "}":
					if depth--; depth < 0 {
						return pyRefused("a bracket nobody opened")
					}
				}
			}
			if err := lx.add(t); err != nil {
				return err
			}
		}
	}
	if depth != 0 {
		return pyRefused("a bracket nobody closed")
	}
	if n := len(lx.toks); n > 0 && lx.toks[n-1].kind != pyNewline && lx.toks[n-1].kind != pyDedent {
		if err := lx.add(pyToken{kind: pyNewline, pos: lx.i}); err != nil {
			return err
		}
	}
	for ; len(lx.indents) > 1; lx.indents = lx.indents[:len(lx.indents)-1] {
		if err := lx.add(pyToken{kind: pyDedent, pos: lx.i}); err != nil {
			return err
		}
	}
	return lx.add(pyToken{kind: pyEnd, pos: lx.i})
}

func (lx *pyLexer) comment() {
	if n := strings.IndexByte(lx.src[lx.i:], '\n'); n >= 0 {
		lx.i += n
	} else {
		lx.i = len(lx.src)
	}
}

// indentation reads the start of a line; blank is true for a line with
// nothing on it but a comment, which it passes over.
func (lx *pyLexer) indentation() (blank bool, err error) {
	col, tab, space := 0, false, false
	from := lx.i
	for lx.i < len(lx.src) {
		switch lx.src[lx.i] {
		case ' ':
			col, space = col+1, true
			lx.i++
			continue
		case '\t':
			col, tab = col+1, true
			lx.i++
			continue
		case '\f':
			col, tab, space = 0, false, false
			lx.i++
			continue
		}
		break
	}
	if lx.i >= len(lx.src) {
		return true, nil
	}
	switch lx.src[lx.i] {
	case '#':
		lx.comment()
		return true, nil
	case '\n':
		lx.i++
		return true, nil
	case '\\':
		return false, pyRefused("a backslash in an indentation")
	}
	// A tab is one column here: that is only right when a program indents
	// with one of the two.
	lx.tabs, lx.spaces = lx.tabs || tab, lx.spaces || space
	if lx.tabs && lx.spaces {
		return false, pyRefused("tabs and spaces mixed")
	}
	top := lx.indents[len(lx.indents)-1]
	switch {
	case col > top:
		if len(lx.indents) > maxPyNest {
			return false, pyRefused("too many blocks")
		}
		lx.indents = append(lx.indents, col)
		return false, lx.add(pyToken{kind: pyIndent, pos: from})
	case col < top:
		for len(lx.indents) > 1 && lx.indents[len(lx.indents)-1] > col {
			lx.indents = lx.indents[:len(lx.indents)-1]
			if err := lx.add(pyToken{kind: pyDedent, pos: from}); err != nil {
				return false, err
			}
		}
		if lx.indents[len(lx.indents)-1] != col {
			return false, pyRefused("an indentation that fits no block")
		}
	}
	return false, nil
}

// pyOps are the operators, longest first.
var pyOps = []string{"**=", "//=", ">>=", "<<=", "...", "!=", "->", ":=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "@=", "==",
	"<=", ">=", "//", "**", "<<", ">>", "+", "-", "*", "/", "%", "@", "&", "|", "^", "~", "<", ">", "(", ")", "[", "]", "{", "}", ",", ":", ".", ";", "="}

// token reads one token that is not white space.
func (lx *pyLexer) token() (pyToken, error) {
	from := lx.i
	c := lx.src[from]
	switch {
	case c == '"' || c == '\'':
		return lx.str("")
	case isPyDigit(c) || c == '.' && from+1 < len(lx.src) && isPyDigit(lx.src[from+1]):
		return lx.number()
	case isPyWord(c), c >= utf8.RuneSelf:
		for lx.i < len(lx.src) {
			c, n := utf8.DecodeRuneInString(lx.src[lx.i:])
			if c < utf8.RuneSelf && !isPyWord(byte(c)) {
				break
			}
			if c >= utf8.RuneSelf && !pyOneForm(c) {
				return pyToken{}, pyRefused("a name outside ASCII")
			}
			lx.i += n
		}
		name := lx.src[from:lx.i]
		if lx.i < len(lx.src) {
			if n := lx.src[lx.i]; (n == '"' || n == '\'') && len(name) <= 2 {
				return lx.str(strings.ToLower(name))
			}
		}
		return pyToken{kind: pyName, s: name, pos: from}, nil
	}
	for _, op := range pyOps {
		if strings.HasPrefix(lx.src[from:], op) {
			lx.i += len(op)
			return pyToken{kind: pyOp, s: op, pos: from}, nil
		}
	}
	return pyToken{}, pyRefused("a character Python does not know")
}

// number reads a number and nothing after it: in `1.0.__class__` an attribute
// follows, in `1if x` a keyword.
func (lx *pyLexer) number() (pyToken, error) {
	from := lx.i
	digits := func(set string) {
		for lx.i < len(lx.src) && (lx.src[lx.i] == '_' || strings.IndexByte(set, lx.src[lx.i]) >= 0) {
			lx.i++
		}
	}
	const decimal = "0123456789"
	base := ""
	if len(lx.src) > from+1 && lx.src[from] == '0' {
		base = map[byte]string{'x': "0123456789abcdefABCDEF", 'o': "01234567", 'b': "01"}[lx.src[from+1]|0x20]
	}
	if base != "" {
		lx.i += 2
		digits(base)
	} else {
		digits(decimal)
		if lx.i < len(lx.src) && lx.src[lx.i] == '.' {
			lx.i++
			digits(decimal)
		}
		if rest := lx.src[lx.i:]; len(rest) > 1 && rest[0]|0x20 == 'e' &&
			(isPyDigit(rest[1]) || len(rest) > 2 && (rest[1] == '+' || rest[1] == '-') && isPyDigit(rest[2])) {
			lx.i += 2
			digits(decimal)
		}
		if lx.i < len(lx.src) && lx.src[lx.i]|0x20 == 'j' {
			lx.i++
		}
	}
	return pyToken{kind: pyNumber, s: strings.ReplaceAll(lx.src[from:lx.i], "_", ""), pos: from}, nil
}

// str reads a string literal, whose prefix was read already.
func (lx *pyLexer) str(prefix string) (pyToken, error) {
	from := lx.i - len(prefix)
	t := pyToken{kind: pyString, pos: from}
	raw, format := false, false
	for _, c := range prefix {
		switch c {
		case 'r':
			raw = true
		case 'b':
			t.bytes = true
		case 'f', 't':
			format = true
		case 'u':
		default:
			return t, pyRefused("a string prefix Python does not know")
		}
	}
	quote := lx.src[lx.i : lx.i+1]
	if strings.HasPrefix(lx.src[lx.i:], strings.Repeat(quote, 3)) {
		quote = strings.Repeat(quote, 3)
	}
	lx.i += len(quote)
	if format {
		parts, err := lx.formatted(quote, raw, false)
		t.parts = parts
		if t.parts == nil {
			t.parts = []pyPart{}
		}
		return t, err
	}
	body := lx.i
	for {
		if lx.i >= len(lx.src) {
			return t, pyRefused("a string nobody closed")
		}
		if strings.HasPrefix(lx.src[lx.i:], quote) {
			break
		}
		switch lx.src[lx.i] {
		case '\\':
			lx.i++
		case '\n':
			if len(quote) == 1 {
				return t, pyRefused("a string nobody closed")
			}
		}
		lx.i++
	}
	text := lx.src[body:lx.i]
	lx.i += len(quote)
	if raw {
		t.s = text
		return t, nil
	}
	var err error
	t.s, err = pyUnescape(text, t.bytes)
	return t, err
}

// formatted reads the inside of an f-string up to quote, or, for a format
// (`{x:>{width}}`), up to the bracket that ends it.
func (lx *pyLexer) formatted(quote string, raw, spec bool) ([]pyPart, error) {
	if lx.nest++; lx.nest > 8 {
		return nil, pyRefused("too many f-strings inside one another")
	}
	defer func() { lx.nest-- }()
	var parts []pyPart
	from := lx.i
	flush := func() error {
		if from == lx.i {
			return nil
		}
		text := lx.src[from:lx.i]
		if !raw {
			var err error
			if text, err = pyUnescape(text, false); err != nil {
				return err
			}
		}
		parts = append(parts, pyPart{text: text})
		return nil
	}
	for {
		if lx.i >= len(lx.src) {
			return nil, pyRefused("a string nobody closed")
		}
		c := lx.src[lx.i]
		switch {
		case strings.HasPrefix(lx.src[lx.i:], quote) && !spec, spec && c == '}':
			if err := flush(); err != nil {
				return nil, err
			}
			if !spec {
				lx.i += len(quote)
			}
			return parts, nil
		case c == '\n' && len(quote) == 1:
			return nil, pyRefused("a string nobody closed")
		case !spec && (strings.HasPrefix(lx.src[lx.i:], "{{") || strings.HasPrefix(lx.src[lx.i:], "}}")):
			lx.i++
			if err := flush(); err != nil {
				return nil, err
			}
			lx.i++
			from = lx.i
		case c == '{':
			if err := flush(); err != nil {
				return nil, err
			}
			p, err := lx.replacement(quote, raw)
			if err != nil {
				return nil, err
			}
			parts = append(parts, p)
			from = lx.i
		case c == '}':
			return nil, pyRefused("a bracket nobody opened")
		case c == '\\' && !raw:
			if strings.HasPrefix(lx.src[lx.i:], `\N{`) {
				if n := strings.IndexAny(lx.src[lx.i:], "}\n"); n > 0 && lx.src[lx.i+n] == '}' {
					lx.i += n + 1
					continue
				}
			}
			if lx.i+1 < len(lx.src) && lx.src[lx.i+1] != '{' && lx.src[lx.i+1] != '}' {
				lx.i++
			}
			lx.i++
		case c == '\\':
			if lx.i+1 < len(lx.src) && lx.src[lx.i+1] != '{' && lx.src[lx.i+1] != '}' {
				lx.i++
			}
			lx.i++
		default:
			lx.i++
		}
	}
}

// replacement reads `{expression!r:format}`.
func (lx *pyLexer) replacement(quote string, raw bool) (pyPart, error) {
	p := pyPart{expr: []pyToken{}}
	lx.i++
	depth := 0
	for {
		if lx.i >= len(lx.src) {
			return p, pyRefused("a string nobody closed")
		}
		c := lx.src[lx.i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\f':
			lx.i++
			continue
		case c == '#':
			lx.comment()
			continue
		case depth == 0 && c == '}':
			lx.i++
			return p, nil
		case depth == 0 && c == '!' && lx.i+2 < len(lx.src) && lx.src[lx.i+1] != '=':
			p.repr = lx.src[lx.i+1] != 's'
			if strings.IndexByte("sra", lx.src[lx.i+1]) < 0 || lx.src[lx.i+2] != '}' && lx.src[lx.i+2] != ':' {
				return p, pyRefused("a conversion Python does not know")
			}
			lx.i += 2
			continue
		case depth == 0 && c == ':':
			lx.i++
			var err error
			if p.format, err = lx.formatted(quote, raw, true); err != nil {
				return p, err
			}
			lx.i++ // the bracket
			return p, nil
		case depth == 0 && c == '=' && lx.i+1 < len(lx.src) && strings.IndexByte("}!:", lx.src[lx.i+1]) >= 0:
			lx.i++ // {x=}
			continue
		}
		t, err := lx.token()
		if err != nil {
			return p, err
		}
		if t.kind == pyOp {
			switch t.s {
			case "(", "[", "{":
				if depth++; depth > maxPyNest {
					return p, pyRefused("too many brackets")
				}
			case ")", "]", "}":
				if depth--; depth < 0 {
					return p, pyRefused("a bracket nobody opened")
				}
			}
		}
		if len(p.expr) > maxPyTokens/8 {
			return p, pyRefused("too many tokens")
		}
		p.expr = append(p.expr, t)
	}
}

// pyUnescape undoes the escapes of a string. A byte of a bytes literal above
// 0x7f is kept as the character of that number.
func pyUnescape(s string, isBytes bool) (string, error) {
	if strings.IndexByte(s, '\\') < 0 {
		return s, nil
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		c := s[i]
		if at := strings.IndexByte("abfnrtv\\'\"\n", c); at >= 0 {
			b.WriteString([]string{"\a", "\b", "\f", "\n", "\r", "\t", "\v", "\\", "'", "\"", ""}[at])
			continue
		}
		size := map[byte]int{'x': 2, 'u': 4, 'U': 8}[c]
		switch {
		case c == 'N' && !isBytes:
			// The table of names is not here: a character the reader does not know.
			end := strings.IndexByte(s[i:], '}')
			if end < 0 {
				return "", pyRefused("an escape cut short")
			}
			b.WriteString(hiddenAny)
			i += end
		case size > 0 && (c == 'x' || !isBytes):
			if i+size >= len(s) {
				return "", pyRefused("an escape cut short")
			}
			n, err := strconv.ParseUint(s[i+1:i+1+size], 16, 32)
			if err != nil {
				return "", pyRefused("an escape cut short")
			}
			b.WriteRune(rune(n)) //nolint:gosec // an invalid rune is written as U+FFFD
			i += size
		case c >= '0' && c <= '7':
			end := i + 1
			for end < len(s) && end < i+3 && s[end] >= '0' && s[end] <= '7' {
				end++
			}
			n, _ := strconv.ParseUint(s[i:end], 8, 32)
			b.WriteRune(rune(n)) //nolint:gosec // at most 0o777
			i = end - 1
		default:
			b.WriteByte('\\')
			b.WriteByte(c)
		}
	}
	return b.String(), nil
}

// pyOneForm reports a letter outside ASCII that Python leaves as it is in a
// name: accented Latin, Greek, Cyrillic, kana and the common Chinese
// characters. The others may fold to an ASCII letter (NFKC).
func pyOneForm(c rune) bool {
	switch {
	case c >= 0xc0 && c <= 0xff:
		return c != 0xd7 && c != 0xf7
	case c >= 0x391 && c <= 0x3a9, c >= 0x3b1 && c <= 0x3c9, c >= 0x410 && c <= 0x44f, c >= 0x3041 && c <= 0x3096, c >= 0x30a1 && c <= 0x30fa, c >= 0x4e00 && c <= 0x9fa5:
		return true
	}
	return false
}
