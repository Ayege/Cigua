package rules

import (
	"bytes"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// This file reads a text of JavaScript or of PHP once, from its first byte to
// its last, and says of every byte whether it is code, the text of a string or
// a comment. The flow rules do not read the text itself but what this reading
// writes of it: the comments are blank, a string or a template of several lines
// stands on the line that opens it, a regular expression holds no quote, and
// the lines keep their numbers. Two rules hold for every text:
//
//   - Nothing hides code. A string, a template or a comment that has no end
//     hides nothing: the text from where it opens is written as code, without
//     its quotes. Where the language itself allows two readings (a "/" that
//     divides or opens a regular expression after "}", "<!--" in a script or in
//     a module, "<?" with short tags on or off), the first place of doubt is
//     kept, and a second reading is written in which all that follows it is
//     code. The rules read both and report what either one finds. A "<name>"
//     that may open an element of JSX, a comparison or a type of TypeScript is
//     read both ways as well: once with the element, whose text between the
//     tags is no code, and once with no elements at all.
//   - A comment is not code, wherever it stands and whatever it holds.
//
// The reading is linear in the text: every loop moves on, the brackets that are
// open are a list and not a recursion, and past a fixed number of them the rest
// of the text is written as code.

const (
	lexMaxFrames  = 4096 // the brackets, templates and tags that can be open at once
	lexMaxStrings = 32   // the templates and strings with code in them that can be open at once
	// lexMaxRegexFails is how many times on one line a "/" is read to the end of
	// the line for the "/" that would close a regular expression.
	lexMaxRegexFails = 16
)

// The kinds of a lexFrame: the brackets of code, a template and the code in it,
// a JSX tag, the children of a JSX element and the code in them, and a PHP
// string with the code in it.
const (
	frParen    = '('
	frBracket  = '['
	frBrace    = '{'
	frTemplate = '`'
	frSubst    = '$'
	frTag      = 't'
	frChildren = 'x'
	frExpr     = 'e'
	frString   = 'q'
	frInterp   = 'i'
)

// lexFrame is something that is open where the reading is.
type lexFrame struct {
	kind   byte
	ctl    bool   // a parenthesis after if, while, for or with: a statement follows it
	nested bool   // a template or a string inside the code of another one
	quote  byte   // the quote of a PHP string
	name   string // the name of a JSX tag
	sure   bool   // a JSX tag that can be nothing but the tag of an element
	// src, out and held are where a template or a string opens, in the text and
	// in what is written, and the lines held back there.
	src, out, held int
}

// What the token before a "/" or a "<" says about it.
const (
	prevStart  = iota // an operator or a keyword: a value starts here
	prevValue         // a name, a number, a string or a closed bracket: an operator follows
	prevUnsure        // "}", "++", a word such as "of": the language allows both
)

// How a part of the text is written.
const (
	asCode    = iota // as it is
	asBlank          // as spaces
	asExposed        // as code that holds no quote: the text of a string that has no end
)

type lexer struct {
	src   []byte
	lang  flowLang
	out   []byte
	held  int // the line ends inside a string, written after the line that the string is on
	stack []lexFrame
	strs  int // the templates and PHP strings that are open
	subs  int // the code parts of templates and PHP strings that are open

	prev      int
	afterDot  bool // the token before is a "." of a member
	ctl       bool // the word before is if, while, for or with
	lineStart bool // nothing but blanks is written on this line

	// doubtSrc is the first place where the language allows another reading,
	// doubtOut what is written there and doubtHeld the lines held back.
	doubtSrc, doubtOut, doubtHeld int
	closes                        cursor          // the next "*/"
	closeTags                     map[string]bool // the names of the closing tags of the text
	scriptEnd                     bool            // the text holds "</script"
	regexFails                    int
	bailed                        bool
	attrDoubt                     bool // the text has an attribute of PHP 8 that an older PHP reads as a comment with other text
	tagDoubt                      bool // the text has an element of JSX that another kind of file reads as a comparison or a type
	lexOpts
}

// lexOpts are the ways a text can be read again.
type lexOpts struct {
	attrComment bool // #[ of PHP starts a comment, as before PHP 8
	noTags      bool // "<name>" of JavaScript opens no element of JSX
	sureTags    bool // "<name>" where a value starts can only be an element: the file holds no type or comparison there
}

// jsxMode says what a "<name>" in a text of JavaScript can be.
type jsxMode uint8

const (
	jsxMaybe jsxMode = iota // a text of no known kind: an element, a comparison or a type
	jsxFile                 // a file that may hold JSX, and no type assertion: .js, .jsx, .tsx
	jsxNone                 // a file of TypeScript that holds no JSX: .ts, .mts, .cts
)

// jsxModeOf is what the name of a script says about its tags. TypeScript reads "<any>x" as a type assertion in a .ts
// file and as an element in a .tsx file, and the tools that run a script go by its name as well.
func jsxModeOf(path string) jsxMode {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".ts", ".mts", ".cts":
		return jsxNone
	case ".js", ".mjs", ".cjs", ".jsx", ".tsx":
		return jsxFile
	}
	return jsxMaybe
}

// flowReadings are the texts that the flow rules read for a text: the text
// itself, or for JavaScript and PHP what the tokenizer writes of it, and the
// other readings that the language allows.
func flowReadings(text []byte, lang flowLang) [][]byte { return flowReadingsOf(text, lang, jsxMaybe) }

// flowReadingsOf is flowReadings for a text whose kind says what its tags can be.
func flowReadingsOf(text []byte, lang flowLang, mode jsxMode) [][]byte {
	if lang != langJS && lang != langPHP {
		return [][]byte{text}
	}
	l, out := lexReadings(text, lang, lexOpts{noTags: mode == jsxNone, sureTags: mode == jsxFile})
	if l.attrDoubt {
		// #[ ... ] is an attribute for PHP 8 and a comment to the end of its line before it: the text is read once more
		// with that line as a comment
		_, older := lexReadings(text, lang, lexOpts{attrComment: true})
		out = append(out, older...)
	}
	if l.tagDoubt {
		// <name> ... </name> is an element whose text is no code for a tool that reads JSX, and a comparison or a type
		// with code after it for one that does not: the text is read once more with no elements
		_, plain := lexReadings(text, lang, lexOpts{noTags: true})
		out = append(out, plain...)
	}
	return out
}

// lexReadings is what the tokenizer writes of a text read in one way, and the reading that exposes the text from its
// first place of doubt on if it has one.
func lexReadings(text []byte, lang flowLang, opts lexOpts) (*lexer, [][]byte) {
	l := &lexer{src: text, lang: lang, doubtSrc: -1, lineStart: true, lexOpts: opts, out: make([]byte, 0, len(text)+len(text)/8+16)}
	if lang == langJS {
		l.js()
	} else {
		l.php()
	}
	if !l.bailed && l.outerString() != nil {
		l.bail(len(text)) // a template or a string with no end
	}
	if l.doubtSrc < 0 {
		return l, [][]byte{l.out}
	}
	alt := &lexer{src: text, lang: lang, held: l.doubtHeld, out: append(make([]byte, 0, len(text)+16), l.out[:l.doubtOut]...)}
	alt.put(l.doubtSrc, len(text), asExposed)
	return l, [][]byte{l.out, alt.out}
}

// breakLen is the length of the line end at i, or 0: a line feed, a carriage
// return that no line feed follows and, in JavaScript, U+2028 and U+2029.
func (l *lexer) breakLen(i int) int {
	s := l.src
	switch s[i] {
	case '\n':
		return 1
	case '\r':
		if i+1 < len(s) && s[i+1] == '\n' {
			return 0
		}
		return 1
	case 0xE2:
		if l.lang == langJS && i+2 < len(s) && s[i+1] == 0x80 && (s[i+2] == 0xA8 || s[i+2] == 0xA9) {
			return 3
		}
	}
	return 0
}

// lineEnd is where the line of i ends.
func (l *lexer) lineEnd(i int) int {
	for ; i < len(l.src); i++ {
		if c := l.src[i]; (c == '\n' || c == '\r' || c == 0xE2) && (c == '\r' || l.breakLen(i) > 0) {
			return i
		}
	}
	return i
}

func (l *lexer) newline() {
	l.out = append(l.out, '\n')
	for ; l.held > 0; l.held-- {
		l.out = append(l.out, '\n')
	}
	l.lineStart, l.regexFails = true, 0
}

// put writes the text from a to b, which is not in a string.
func (l *lexer) put(a, b, mode int) {
	for i := a; i < b; {
		if n := l.breakLen(i); n > 0 {
			l.newline()
			i += n
			continue
		}
		c := l.src[i]
		if mode == asBlank || (mode == asExposed && (c == '\'' || c == '"' || c == '`')) {
			c = ' '
		}
		l.out = append(l.out, c)
		i++
	}
}

// text writes the text of a string from a to b on the line that the string is
// on. Of pairs, each first byte is written as the byte after it. A line end in
// the string is written as the two bytes \n, which is what the string holds
// there, unless pairs starts by making it a blank.
func (l *lexer) text(a, b int, pairs string) {
	for i := a; i < b; i++ {
		c := l.src[i]
		if c == '\n' || (c == '\r' && l.breakLen(i) > 0) {
			l.held++
			if !strings.HasPrefix(pairs, "\n ") {
				l.out = append(l.out, '\\', 'n')
				continue
			}
		} else if c == '\r' {
			c = ' '
		}
		for k := 0; k+1 < len(pairs); k += 2 {
			if c == pairs[k] {
				c = pairs[k+1]
				break
			}
		}
		l.out = append(l.out, c)
	}
}

func (l *lexer) top() byte {
	if n := len(l.stack); n > 0 {
		return l.stack[n-1].kind
	}
	return 0
}

func (l *lexer) push(f lexFrame) {
	switch f.kind {
	case frTemplate, frString:
		l.strs++
	case frSubst, frInterp:
		l.subs++
	}
	l.stack = append(l.stack, f)
}

func (l *lexer) pop() lexFrame {
	f := l.stack[len(l.stack)-1]
	l.stack = l.stack[:len(l.stack)-1]
	switch f.kind {
	case frTemplate, frString:
		l.strs--
	case frSubst, frInterp:
		l.subs--
	}
	return f
}

// outerString is the outermost template or string that is open.
func (l *lexer) outerString() *lexFrame {
	if l.strs == 0 {
		return nil
	}
	for i := range l.stack {
		if k := l.stack[i].kind; k == frTemplate || k == frString {
			return &l.stack[i]
		}
	}
	return nil
}

// doubt notes the first place where the text may be read in another way. In a
// template it is where the template opens, so that the second reading starts
// outside any string.
func (l *lexer) doubt(i int) {
	if l.doubtSrc >= 0 {
		return
	}
	l.doubtSrc, l.doubtOut, l.doubtHeld = i, len(l.out), l.held
	if f := l.outerString(); f != nil {
		l.doubtSrc, l.doubtOut, l.doubtHeld = f.src, f.out, f.held
	}
}

// bail writes the rest of the text as code and ends the reading: from i, or
// from where the outermost string that is open starts.
func (l *lexer) bail(i int) {
	if f := l.outerString(); f != nil {
		i, l.held = f.src, f.held
		l.out = l.out[:f.out]
		if l.doubtSrc >= 0 && l.doubtOut > f.out {
			l.doubtSrc, l.doubtOut, l.doubtHeld = f.src, f.out, f.held
		}
	}
	l.stack, l.strs, l.subs = l.stack[:0], 0, 0
	l.put(i, len(l.src), asExposed)
	l.bailed = true
}

// hidden writes a comment. A comment with "</script" in it is a place of
// doubt: in a page the tag ends the script whatever it stands in.
func (l *lexer) hidden(a, b int) {
	l.scriptDoubt(a, b)
	l.put(a, b, asBlank)
}

func (l *lexer) scriptDoubt(a, b int) {
	if l.scriptEnd && containsFold(l.src[a:b], "</script") {
		l.doubt(a)
	}
}

// containsFold reports whether b holds the lower-case ASCII word in any case.
func containsFold(b []byte, word string) bool {
	for i := 0; i+len(word) <= len(b); i++ {
		if b[i] == word[0] && strings.EqualFold(string(b[i:i+len(word)]), word) {
			return true
		}
	}
	return false
}

func wordByte(c byte) bool {
	return c == '_' || c == '$' || (c >= '0' && c <= '9') || (c|0x20 >= 'a' && c|0x20 <= 'z') || c >= 0x80
}

func wordStart(c byte) bool { return wordByte(c) && (c < '0' || c > '9') }

// blankLen is the length of the space of Unicode at i that is no ASCII, or 0: the no-break spaces, U+1680, the
// spaces of U+2000 to U+200A, U+205F and U+3000. JavaScript and PowerShell part two words at one as at a blank.
func blankLen(s []byte, i int) int {
	if s[i] < 0xC2 || i+1 >= len(s) {
		return 0
	}
	switch {
	case s[i] == 0xC2 && s[i+1] == 0xA0:
		return 2
	case i+2 >= len(s):
	case s[i] == 0xE1 && s[i+1] == 0x9A && s[i+2] == 0x80,
		s[i] == 0xE2 && s[i+1] == 0x80 && (s[i+2] <= 0x8A || s[i+2] == 0xAF),
		s[i] == 0xE2 && s[i+1] == 0x81 && s[i+2] == 0x9F,
		s[i] == 0xE3 && s[i+1] == 0x80 && s[i+2] == 0x80:
		return 3
	}
	return 0
}

// asciiBlanks writes a text with every space of Unicode as one blank. A text with none is returned as it is.
func asciiBlanks(text []byte) []byte {
	at := 0
	for at < len(text) && (text[at] < 0xC2 || blankLen(text, at) == 0) {
		at++
	}
	if at == len(text) {
		return text
	}
	out := append(make([]byte, 0, len(text)), text[:at]...)
	for i := at; i < len(text); {
		if n := blankLen(text, i); n > 0 {
			out = append(out, ' ')
			i += n
			continue
		}
		out = append(out, text[i])
		i++
	}
	return out
}

// spaceLen is the length of the blank of JavaScript at i that is no ASCII, or 0: a space of Unicode or the byte
// order mark.
func (l *lexer) spaceLen(i int) int {
	s := l.src
	if l.lang != langJS || s[i] < 0xC2 {
		return 0
	}
	if i+2 < len(s) && s[i] == 0xEF && s[i+1] == 0xBB && s[i+2] == 0xBF {
		return 3
	}
	return blankLen(s, i)
}

// nameByte reports whether the byte at j is a part of a name of the language: a byte of a word that starts no line
// end and no blank.
func (l *lexer) nameByte(j int) bool {
	return wordByte(l.src[j]) && (l.src[j] < 0x80 || (l.breakLen(j) == 0 && l.spaceLen(j) == 0))
}

// nameEscape reads the escape of a name of JavaScript at i, \u0065 or \u{65}, and returns the letter and the
// length of the escape, or 0: the language reads the name with the letter in it.
func (l *lexer) nameEscape(i int) (rune, int) {
	s := l.src
	if l.lang != langJS || i+5 >= len(s) || s[i] != '\\' || s[i+1] != 'u' {
		return 0, 0
	}
	j, end, n := i+2, i+6, 6
	if s[j] == '{' {
		j++
		end = j
		for end < len(s) && end-j < 16 && s[end] != '}' {
			end++
		}
		if end >= len(s) || s[end] != '}' || end == j {
			return 0, 0
		}
		n = end + 1 - i
	}
	var r rune
	for k := j; k < end; k++ {
		c := s[k] | 0x20
		switch {
		case s[k] >= '0' && s[k] <= '9':
			r = r<<4 | rune(s[k]-'0')
		case c >= 'a' && c <= 'f':
			r = r<<4 | rune(c-'a'+10)
		default:
			return 0, 0
		}
		if r > utf8.MaxRune {
			return 0, 0
		}
	}
	if r != '_' && r != '$' && !unicode.IsLetter(r) && !unicode.IsDigit(r) {
		return 0, 0 // no letter of a name
	}
	return r, n
}

// blockComment writes the comment that opens at i and returns where it ends.
// An opener that nothing closes is two blanks, and what follows it is code.
func (l *lexer) blockComment(i int) int {
	end := l.closes.next(l.src, i+2, []byte("*/"))
	if end < 0 {
		l.put(i, i+2, asBlank)
		return i + 2
	}
	l.hidden(i, end+2)
	return end + 2
}

// js reads a text of JavaScript, TypeScript or JSX.
func (l *lexer) js() {
	s := l.src
	l.scriptEnd = containsFold(s, "</script")
	i := 0
	if bytes.HasPrefix(s, []byte("#!")) {
		i = l.lineEnd(0)
		l.put(0, i, asBlank)
	}
	for i < len(s) && !l.bailed {
		if len(l.stack) > lexMaxFrames || l.strs > lexMaxStrings {
			l.bail(i)
			return
		}
		switch l.top() {
		case frTemplate:
			i = l.jsTemplate(i)
		case frTag:
			i = l.jsxTag(i)
		case frChildren:
			i = l.jsxChildren(i)
		default:
			i = l.jsCode(i)
		}
	}
}

// jsValueWords are the words after which a value starts, so that a "/" after
// them opens a regular expression; jsUnsureWords are names in some texts.
var (
	jsValueWords = map[string]bool{"return": true, "typeof": true, "instanceof": true, "in": true, "new": true, "delete": true, "void": true, "throw": true,
		"case": true, "do": true, "else": true, "extends": true, "default": true}
	jsUnsureWords = map[string]bool{"of": true, "yield": true, "await": true}
	jsHeadWords   = map[string]bool{"if": true, "while": true, "for": true, "with": true}
)

// jsCode reads one token of code at i and returns where the next one starts.
func (l *lexer) jsCode(i int) int {
	s := l.src
	c := s[i]
	if c <= ' ' || l.breakLen(i) > 0 {
		n := max(1, l.breakLen(i))
		l.put(i, i+n, asCode)
		return i + n
	}
	if n := l.spaceLen(i); n > 0 {
		l.out = append(l.out, ' ')
		return i + n
	}
	var next byte
	if i+1 < len(s) {
		next = s[i+1]
	}
	lineStart, ctl, afterDot := l.lineStart, l.ctl, l.afterDot
	l.lineStart, l.ctl, l.afterDot = false, false, false
	switch {
	case c == '/' && next == '/':
		// After a colon the words of the comment are written, as they were before:
		// an address that stands in no string is no comment in a text of shell.
		end, mode := l.lineEnd(i), asBlank
		if i > 0 && s[i-1] == ':' {
			mode = asExposed
		}
		l.put(i, end, mode)
		l.lineStart, l.ctl, l.afterDot = lineStart, ctl, afterDot
		return end
	case c == '/' && next == '*':
		l.lineStart, l.ctl, l.afterDot = lineStart, ctl, afterDot
		return l.blockComment(i)
	case c == '/':
		return l.jsSlash(i)
	case c == '\'' || c == '"':
		return l.jsString(i)
	case c == '`':
		l.push(lexFrame{kind: frTemplate, nested: l.subs > 0, src: i, out: len(l.out), held: l.held})
		if l.subs > 0 {
			l.out = append(l.out, '(', '"')
		} else {
			l.out = append(l.out, '`')
		}
		return i + 1
	case (c == '<' && bytes.HasPrefix(s[i:], []byte("<!--"))) || (c == '-' && lineStart && bytes.HasPrefix(s[i:], []byte("-->"))):
		// A comment to the end of the line in a script, and code in a module.
		if end := l.lineEnd(i); !plainBytes(s[i+1 : end]) {
			l.doubt(i)
			l.put(i, end, asExposed)
			l.prev = prevStart
			return end
		}
	case c == '<' && !l.noTags && l.prev != prevValue && (wordStart(next) || next == '>'):
		j := i + 1
		for j < len(s) && (l.nameByte(j) || s[j] == '.' || s[j] == '-' || s[j] == ':') {
			j++
		}
		l.push(lexFrame{kind: frTag, name: string(s[i+1 : j]), sure: l.sureTags && l.prev == prevStart})
		l.put(i, j, asCode)
		return j
	case wordByte(c) || (c == '\\' && next == 'u'):
		// A name, with the letters that it spells as escapes written as the letters.
		j, from, escaped := i, len(l.out), false
		for j < len(s) {
			if r, n := l.nameEscape(j); n > 0 {
				l.out, j, escaped = utf8.AppendRune(l.out, r), j+n, true
			} else if l.nameByte(j) {
				l.out = append(l.out, s[j])
				j++
			} else {
				break
			}
		}
		if j == i { // a backslash that starts no name
			break
		}
		switch w := string(l.out[from:]); {
		case escaped: // a word of the language is never written with an escape
			l.prev = prevValue
		case afterDot || (c >= '0' && c <= '9'):
			l.prev = prevValue
		case jsValueWords[w]:
			l.prev = prevStart
		case jsUnsureWords[w]:
			l.prev = prevUnsure
			l.ctl = ctl && w == "await" // for await (
		case jsHeadWords[w]:
			l.prev, l.ctl = prevStart, true
		default:
			l.prev = prevValue
		}
		return j
	}
	two := 0
	switch {
	case c == '(' || c == '[' || c == '{':
		l.push(lexFrame{kind: c, ctl: ctl && c == '('})
		l.prev = prevStart
	case c == ')' || c == ']':
		l.prev = prevValue
		if open := byte(frParen + (frBracket-frParen)*b2i(c == ']')); l.top() == open {
			if f := l.pop(); f.ctl {
				l.prev = prevStart
			}
		}
	case c == '}':
		return l.jsCloseBrace(i)
	case c == '.' && next == '.' && i+2 < len(s) && s[i+2] == '.':
		l.prev, two = prevStart, 2 // a spread: a value follows it, and no name of a member
	case c == '.':
		l.afterDot = true
	case c == '?' && next == '.':
		l.afterDot, two = true, 1
	case (c == '+' || c == '-') && next == c:
		l.prev, two = prevUnsure, 1
	case c == '!' && next != '=' && l.prev == prevValue && !lineStart: // x! of TypeScript is still a value, on the line of x
	case c == '=' && next == '>':
		l.prev, two = prevStart, 1
	default:
		l.prev = prevStart
	}
	l.out = append(l.out, s[i:i+1+two]...)
	return i + 1 + two
}

// plainBytes reports whether a text reads the same as code and as a comment:
// it holds no quote, no slash and no bracket.
func plainBytes(b []byte) bool {
	return !bytes.ContainsAny(b, "'\"`/()[]{}<>#@")
}

// jsCloseBrace reads a "}": the end of a block, of the code in a template or of
// the code in a JSX element. A bracket that is still open inside it is dropped.
func (l *lexer) jsCloseBrace(i int) int {
	for k := l.top(); k == frParen || k == frBracket; k = l.top() {
		l.pop()
	}
	switch l.top() {
	case frSubst:
		l.pop()
		if l.stack[len(l.stack)-1].nested {
			l.out = append(l.out, ") + \""...)
		} else {
			l.out = append(l.out, '}')
		}
		return i + 1
	case frExpr:
		l.pop()
		l.prev = prevValue
	case frBrace:
		l.pop()
		l.prev = prevUnsure
	default:
		l.prev = prevUnsure
	}
	l.out = append(l.out, '}')
	return i + 1
}

// jsString reads a string in single or double quotes. One that ends its line
// with no backslash has no end: it is written as code.
func (l *lexer) jsString(i int) int {
	s := l.src
	q := s[i]
	j := i + 1
	for j < len(s) {
		c := s[j]
		if c == '\\' {
			j += 2
			if j < len(s) && s[j-1] == '\r' && s[j] == '\n' {
				j++
			}
			continue
		}
		if c == q {
			l.scriptDoubt(i, j)
			pairs := "\n " // a backslash before a line end goes on with the string
			if l.subs > 0 {
				pairs = "\n ` " // in the code of a template only the template has backticks
			}
			l.text(i, j+1, pairs)
			l.prev = prevValue
			return j + 1
		}
		if c == '\n' || c == '\r' {
			break
		}
		j++
	}
	j = min(j, len(s))
	l.put(i, j, asExposed)
	l.prev = prevUnsure
	return j
}

// jsTemplate reads the text of a template from i to its end or to the next
// "${". A template inside the code of another is written as the strings and
// the code it is made of, "a" + (code) + "b", so that the outer one is the only
// one with backticks.
func (l *lexer) jsTemplate(i int) int {
	s := l.src
	nested := l.stack[len(l.stack)-1].nested
	pairs := "{ " // a brace of the text opens no code
	if nested {
		pairs = "\"'` "
	}
	for j := i; j < len(s); j++ {
		switch c := s[j]; {
		case c == '\\':
			j++
		case c == '`':
			l.scriptDoubt(i, j)
			l.text(i, j, pairs)
			l.pop()
			if nested {
				l.out = append(l.out, '"', ')')
			} else {
				l.out = append(l.out, '`')
			}
			l.prev = prevValue
			return j + 1
		case c == '$' && j+1 < len(s) && s[j+1] == '{':
			l.scriptDoubt(i, j)
			l.text(i, j, pairs)
			if nested {
				l.out = append(l.out, "\" + ("...)
			} else {
				l.out = append(l.out, '$', '{')
			}
			l.push(lexFrame{kind: frSubst})
			l.prev = prevStart
			return j + 2
		}
	}
	return len(s) // no end: flowReadings writes it as code
}

// regexEnd is the "/" that closes the regular expression that opens at i, on
// the same line, or -1.
func (l *lexer) regexEnd(i int) int {
	s := l.src
	class := false
	for j := i + 1; j < len(s); j++ {
		switch c := s[j]; {
		case c == '\n' || c == '\r' || l.breakLen(j) > 0:
			return -1
		case c == '\\':
			j++
			if j < len(s) && (s[j] == '\n' || s[j] == '\r') {
				return -1
			}
		case c == '[':
			class = true
		case c == ']':
			class = false
		case c == '/' && !class:
			return j
		}
	}
	return -1
}

// jsSlash reads a "/" that opens no comment: a division, or a regular
// expression where a value starts. After "}" and a few other tokens the
// language allows both; then a text that reads the same both ways is code, and
// any other is a place of doubt.
func (l *lexer) jsSlash(i int) int {
	s := l.src
	end := -1
	if l.prev != prevValue {
		if l.regexFails >= lexMaxRegexFails {
			l.doubt(i)
		} else if end = l.regexEnd(i); end < 0 {
			l.regexFails++
		}
	}
	if end < 0 {
		l.out = append(l.out, '/')
		l.prev = prevStart
		return i + 1
	}
	if l.prev == prevUnsure {
		if plainBytes(s[i+1:end]) && (end+1 >= len(s) || (s[end+1] != '/' && s[end+1] != '*')) {
			l.put(i, end+1, asCode)
			return end + 1
		}
		l.doubt(i)
	}
	flags := end + 1
	for flags < len(s) && l.nameByte(flags) {
		flags++
	}
	l.scriptDoubt(i, end)
	l.out = append(l.out, '/')
	for range s[i+1 : end] {
		l.out = append(l.out, '.') // no rule reads what a regular expression matches
	}
	l.out = append(l.out, s[end:flags]...)
	l.prev = prevValue
	return flags
}

// closeTag reports whether the text holds a closing tag of this name, wherever
// it stands. A "<T>" with no "</T>" anywhere is a type of TypeScript and no
// element. One with a "</T>" may be an element: the tag may stand in a comment
// or a string of the other reading, which is why that reading is made too.
func (l *lexer) closeTag(name string) bool {
	if l.closeTags == nil {
		l.closeTags = map[string]bool{}
		s := l.src
		for p := 0; ; {
			k := bytes.Index(s[p:], []byte("</"))
			if k < 0 {
				break
			}
			from := p + k + 2
			j := from
			for j < len(s) && (wordByte(s[j]) || s[j] == '.' || s[j] == '-' || s[j] == ':') {
				j++
			}
			p = j
			for j < len(s) && (s[j] == ' ' || s[j] == '\t') {
				j++
			}
			if j < len(s) && s[j] == '>' {
				l.closeTags[string(s[from:p])] = true
			}
		}
	}
	return l.closeTags[name]
}

// jsxTag reads one part of an opening tag: a name, a value, the code in braces
// or the end of the tag. A string of a tag has no escapes. Anything else ends
// the tag: it was a comparison or a type.
func (l *lexer) jsxTag(i int) int {
	s := l.src
	c := s[i]
	switch {
	case c <= ' ' || l.breakLen(i) > 0:
		n := max(1, l.breakLen(i))
		l.put(i, i+n, asCode)
		return i + n
	case c == '/' && i+1 < len(s) && s[i+1] == '>':
		l.put(i, i+2, asCode)
		l.pop()
		l.prev = prevValue
		return i + 2
	case c == '>':
		l.out = append(l.out, c)
		if f := &l.stack[len(l.stack)-1]; l.closeTag(f.name) {
			// The text to the closing tag is hidden, so the tag has to be one for sure. A type argument of
			// TypeScript, "<T>(x: T) => x", is followed by a parenthesis in a file with JSX too.
			if !f.sure || l.parenFollows(i+1) {
				l.tagDoubt = true
			}
			f.kind = frChildren
		} else {
			l.pop()
			l.prev = prevStart
		}
		return i + 1
	case c == '{':
		l.out = append(l.out, c)
		l.push(lexFrame{kind: frExpr})
		l.prev = prevStart
		return i + 1
	case c == '=':
		j := i + 1
		for j < len(s) && (s[j] == ' ' || s[j] == '\t' || s[j] == '\n' || s[j] == '\r') {
			j++
		}
		if j >= len(s) || (s[j] != '"' && s[j] != '\'') {
			l.put(i, j, asCode)
			return j
		}
		end := bytes.IndexByte(s[j+1:], s[j])
		if end < 0 {
			l.put(i, j, asCode)
			l.bail(j)
			return len(s)
		}
		end += j + 1
		if bytes.IndexByte(s[j:end], '\\') >= 0 { // JavaScript reads an escape here, JSX does not
			l.doubt(i)
		}
		if !l.stack[len(l.stack)-1].sure {
			l.tagDoubt = true // a string that only a tag has
		}
		l.scriptDoubt(j, end)
		l.put(i, j, asCode)
		l.out = append(l.out, s[j])
		l.text(j+1, end, "\\/` ")
		l.out = append(l.out, s[j])
		return end + 1
	case wordByte(c) || c == '-' || c == ':' || c == '.':
		j := i + 1
		for j < len(s) && (l.nameByte(j) || s[j] == '-' || s[j] == ':' || s[j] == '.') {
			j++
		}
		l.put(i, j, asCode)
		return j
	}
	// Not a tag as this reading knows one. Where the text closes a tag of this name
	// it may be an element all the same (a component with a type argument), and
	// its children would be read as code: a place of doubt.
	if f := l.pop(); l.closeTag(f.name) {
		l.doubt(i)
	}
	l.prev = prevUnsure
	return i
}

// parenFollows reports whether the next thing at or after i that is no blank is a parenthesis, or a comment that may
// stand before one.
func (l *lexer) parenFollows(i int) bool {
	s := l.src
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r') {
		i++
	}
	return i < len(s) && (s[i] == '(' || (s[i] == '/' && i+1 < len(s) && (s[i+1] == '*' || s[i+1] == '/')))
}

// jsxChildren reads the text between the tags of an element, to the next brace
// or tag. The text is no code: it is written as blanks. Where the element is
// in doubt, the reading with no elements holds the same text as code.
func (l *lexer) jsxChildren(i int) int {
	s := l.src
	j := i
	for j < len(s) && s[j] != '{' && s[j] != '<' {
		j++
	}
	l.put(i, j, asBlank)
	if j >= len(s) {
		return j
	}
	if s[j] == '{' {
		l.out = append(l.out, '{')
		l.push(lexFrame{kind: frExpr})
		l.prev = prevStart
		return j + 1
	}
	var next byte
	if j+1 < len(s) {
		next = s[j+1]
	}
	switch {
	case next == '/':
		end := bytes.IndexByte(s[j:], '>')
		if end < 0 {
			l.put(j, len(s), asExposed)
			return len(s)
		}
		l.put(j, j+end+1, asExposed)
		l.pop()
		l.prev = prevValue
		return j + end + 1
	case wordStart(next) || next == '>':
		k := j + 1
		for k < len(s) && (l.nameByte(k) || s[k] == '.' || s[k] == '-' || s[k] == ':') {
			k++
		}
		l.push(lexFrame{kind: frTag, name: string(s[j+1 : k]), sure: true}) // the element around it decides
		l.put(j, k, asCode)
		return k
	}
	l.out = append(l.out, '<')
	return j + 1
}

// php reads a text of PHP: the markup outside its tags is no code, a string
// may run over lines, a heredoc is one string on the line that opens it, and
// "?>" ends the code also in a comment of one line.
func (l *lexer) php() {
	s := l.src
	start := 0
	if bytes.HasPrefix(s, []byte("\ufeff")) {
		start = 3
	}
	for start < len(s) && (s[start] == ' ' || s[start] == '\t' || s[start] == '\n' || s[start] == '\r') {
		start++
	}
	if bytes.HasPrefix(s[start:], []byte("#!")) {
		start = l.lineEnd(start)
		for start < len(s) && (s[start] == '\n' || s[start] == '\r') {
			start++
		}
	}
	first := bytes.Index(s, []byte("<?"))
	markup := first >= 0 // a text with no tag is a piece of code
	if markup && first != start && start < len(s) && s[start] != '<' {
		l.doubt(0) // words before the first tag: a file prints them, a piece of code in a document runs them
	}
	i := 0
	for i < len(s) && !l.bailed {
		if len(l.stack) > lexMaxFrames || l.strs > lexMaxStrings {
			l.bail(i)
			return
		}
		switch {
		case markup:
			i, markup = l.phpMarkup(i)
		case l.top() == frString:
			i = l.phpString(i)
		default:
			i, markup = l.phpCode(i)
		}
	}
}

// xmlMark is what follows "<?" in an XML declaration or a stylesheet of XML. With short tags on, PHP reads it as code
// and stops at its second word: nothing of the file runs. Any other "<?xml" may be code that runs.
var xmlMark = regexp.MustCompile(`^(?i:xml[ \t\r\n]+version[ \t\r\n]*=|xml-stylesheet[ \t\r\n]+[a-z]+[ \t\r\n]*=)`)

// phpMarkup blanks the markup from i to the next tag that opens code. "<?"
// alone opens code only where short tags are on: a place of doubt.
func (l *lexer) phpMarkup(i int) (int, bool) {
	s := l.src
	k := bytes.Index(s[i:], []byte("<?"))
	if k < 0 {
		l.put(i, len(s), asBlank)
		return len(s), true
	}
	at := i + k
	l.put(i, at, asBlank)
	rest := s[at+2:]
	switch {
	case len(rest) >= 3 && strings.EqualFold(string(rest[:3]), "php") && (len(rest) == 3 || rest[3] <= ' '):
		l.put(at, at+5, asBlank)
		return at + 5, false
	case len(rest) > 0 && rest[0] == '=':
		l.put(at, at+3, asBlank)
		return at + 3, false
	case xmlMark.Match(rest[:min(len(rest), 80)]):
		l.put(at, at+2, asBlank)
		return at + 2, true
	}
	l.doubt(at)
	l.put(at, at+2, asBlank)
	return at + 2, false
}

// phpCode reads one token of code at i, and reports whether markup follows it.
func (l *lexer) phpCode(i int) (int, bool) {
	s := l.src
	c := s[i]
	var next byte
	if i+1 < len(s) {
		next = s[i+1]
	}
	switch {
	case c == '?' && next == '>' && l.subs == 0:
		l.out = append(l.out, ';', ' ') // the tag ends the statement
		return i + 2, true
	case (c == '#' && (next != '[' || l.attrComment)) || (c == '/' && next == '/'):
		end := l.lineEnd(i)
		if k := bytes.Index(s[i:end], []byte("?>")); k >= 0 {
			end = i + k // the tag ends the code in a comment of one line too
		}
		l.put(i, end, asBlank)
		return end, false
	case c == '#':
		// An attribute of PHP 8, and a comment to the end of the line before it. The
		// line is read once: a line that is plain holds no second "#".
		if !l.attrDoubt {
			l.attrDoubt = !plainBytes(s[i+2 : l.lineEnd(i)])
		}
	case c == '/' && next == '*':
		return l.blockComment(i), false
	case c == '\'':
		j := i + 1
		for j < len(s) && s[j] != '\'' {
			if s[j] == '\\' {
				j++
			}
			j++
		}
		if j >= len(s) {
			l.bail(i)
			return len(s), false
		}
		switch {
		case l.strs > 1: // a string in the code of a string in the code of a string keeps no quotes
			l.put(i, j+1, asExposed)
		case l.subs > 0:
			l.text(i, j+1, "` \" ") // in the code of a string only the string has its quotes
		default:
			l.text(i, j+1, "")
		}
		return j + 1, false
	case (c == '"' || c == '`') && l.strs > 1:
		l.bail(i)
		return len(s), false
	case c == '"' || c == '`':
		f := lexFrame{kind: frString, quote: c, nested: l.subs > 0, src: i, out: len(l.out), held: l.held}
		l.push(f)
		l.out = append(l.out, f.shown())
		return i + 1, false
	case c == '<' && bytes.HasPrefix(s[i:], []byte("<<<")):
		return l.phpHeredoc(i), false
	case c == '<' && next == '?' && (bytes.HasPrefix(s[i:], []byte("<?=")) || (len(s) >= i+5 && strings.EqualFold(string(s[i:i+5]), "<?php"))):
		n := 3 + 2*b2i(next == '?' && s[i+2] != '=')
		l.put(i, i+n, asBlank) // a tag in a piece of code that has none to close
		return i + n, false
	case c == '{':
		l.push(lexFrame{kind: frBrace})
	case c == '}':
		switch l.top() {
		case frInterp:
			l.pop()
		case frBrace:
			l.pop()
		}
	}
	l.put(i, i+1, asCode)
	return i + 1, false
}

// shown is the quote that a PHP string is written with: its own, or a single
// quote for a string in the code of another string.
func (f lexFrame) shown() byte {
	if f.nested {
		return '\''
	}
	return f.quote
}

// phpString reads the text of a string in double quotes or backquotes, to its
// end or to the code that "{$" or "${" opens in it.
func (l *lexer) phpString(i int) int {
	s := l.src
	f := l.stack[len(l.stack)-1]
	pairs := "{ " // a brace of the text opens no code
	if f.nested {
		pairs = "{ ' ` \" "
	}
	for j := i; j < len(s); j++ {
		switch c := s[j]; {
		case c == '\\':
			j++
		case c == f.quote:
			l.text(i, j, pairs)
			l.pop()
			l.out = append(l.out, f.shown())
			return j + 1
		case j+1 < len(s) && ((c == '{' && s[j+1] == '$') || (c == '$' && s[j+1] == '{')):
			l.text(i, j, pairs)
			l.out = append(l.out, '{')
			l.push(lexFrame{kind: frInterp})
			return j + 1 + b2i(c == '$')
		}
	}
	return len(s) // no end: flowReadings writes it as code
}

// phpHeredoc writes the heredoc or nowdoc that opens at i as one string on its
// line, as psFlatten writes a here-string, and returns where the code goes on
// after its closing name. Since PHP 7.3 the name may be indented and code may
// follow it on its line; before, such a line was text: a place of doubt.
func (l *lexer) phpHeredoc(i int) int {
	s := l.src
	j := i + 3
	for j < len(s) && (s[j] == ' ' || s[j] == '\t') {
		j++
	}
	var quote byte
	if j < len(s) && (s[j] == '"' || s[j] == '\'') {
		quote = s[j]
		j++
	}
	from := j
	for j < len(s) && wordByte(s[j]) && s[j] != '$' {
		j++
	}
	name := s[from:j]
	if quote != 0 && j < len(s) && s[j] == quote {
		j++
	} else if quote != 0 {
		name = nil
	}
	if j < len(s) && s[j] == '\r' {
		j++
	}
	if len(name) == 0 || !wordStart(name[0]) || j >= len(s) || s[j] != '\n' {
		l.put(i, i+3, asCode)
		return i + 3
	}
	body := j + 1
	for p := body; p < len(s); {
		k := p
		for k < len(s) && (s[k] == ' ' || s[k] == '\t') {
			k++
		}
		if bytes.HasPrefix(s[k:], name) && (k+len(name) == len(s) || !wordByte(s[k+len(name)]) || s[k+len(name)] == '$') {
			end := k + len(name)
			if after := bytes.TrimPrefix(s[end:], []byte(";")); k != p || (len(after) > 0 && after[0] != '\n' && after[0] != '\r') {
				l.doubt(i)
			}
			pairs := "\" ' ` \\/"
			if quote == '\'' {
				pairs += "$ " // a nowdoc expands no names
			}
			l.out = append(l.out, '"')
			l.held++ // the line end after the opening name
			l.text(body, max(body, p-1), pairs)
			if p > body {
				l.held++
			}
			l.out = append(l.out, '"')
			return end
		}
		nl := bytes.IndexByte(s[p:], '\n')
		if nl < 0 {
			break
		}
		p += nl + 1
	}
	l.bail(i)
	return len(s)
}
