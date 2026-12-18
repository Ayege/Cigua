package app

import (
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// The readers that scan raw text for commands and URLs (the package guard,
// the exfiltration detector) see a tool call's arguments as JSON text, in
// which a tool reads "npm install\tevil" as a tab and "\u006epm" as npm.
// jsonReadings gives them the text as a JSON decoder reads it, with a map
// back to the bytes of the original, so a finding still points at what was
// written (B566).

// jsonReading is a text with its JSON string escapes decoded.
type jsonReading struct {
	text string
	// marks are where each decoded escape ends, in text and in the text it
	// was decoded from; between two marks the bytes are copied as they are.
	marks []escapeMark
	prev  *jsonReading // the reading this one decodes; nil: the original
}

type escapeMark struct{ dec, src int }

// source returns the byte of the original text that byte i of r comes from
// (i may be len(r.text)). A byte inside a decoded escape maps into it.
func (r *jsonReading) source(i int) int {
	if k := sort.Search(len(r.marks), func(k int) bool { return r.marks[k].dec > i }) - 1; k >= 0 {
		i = r.marks[k].src + i - r.marks[k].dec
	}
	if r.prev != nil {
		return r.prev.source(i)
	}
	return i
}

// maxJSONDepth is how many times a text is decoded: once for the strings of
// a JSON document (a tool call's arguments), twice for a JSON document held
// in one of its strings (the arguments string of a tool call in a model's
// reply, or a file a tool call writes).
const maxJSONDepth = 2

// jsonReadings returns the readings of text a JSON decoder gives, each only
// when it differs from the one before: decoded once, then twice. Each is
// linear in the text; a text without a backslash has none.
func jsonReadings(text string) []*jsonReading {
	var out []*jsonReading
	var prev *jsonReading
	cur := text
	for range maxJSONDepth {
		dec, marks, ok := jsonUnescape(cur)
		if !ok {
			break
		}
		r := &jsonReading{text: dec, marks: marks, prev: prev}
		out = append(out, r)
		prev, cur = r, dec
	}
	return out
}

// blankSpaces returns s with each white space other than a space, a tab
// and a newline (\r, \v, \f, U+00A0, U+2000-U+200A, U+3000, ...) written as
// spaces of the same length in bytes, so the package guard's words split at
// it as the tools that split a command at any white space do (shlex,
// PowerShell, str.split; \r of a CRLF line ending, \u00a0 decoded from a
// tool call's JSON), and every offset stays the offset in s (B566 audit).
func blankSpaces(s string) string {
	if !strings.ContainsFunc(s, func(r rune) bool { return r != ' ' && r != '\t' && r != '\n' && unicode.IsSpace(r) }) {
		return s
	}
	b := []byte(s)
	for i := 0; i < len(b); {
		r, n := utf8.DecodeRune(b[i:])
		if r != ' ' && r != '\t' && r != '\n' && unicode.IsSpace(r) {
			for k := range n {
				b[i+k] = ' '
			}
		}
		i += n
	}
	return string(b)
}

// jsonUnescape decodes the escapes of a JSON string anywhere in s, as a JSON
// decoder does: \" \\ \/ \b \f \n \r \t and \uXXXX, a surrogate pair as one
// character and a lone surrogate as U+FFFD. A backslash that starts no
// escape is kept. It reports whether anything was decoded.
func jsonUnescape(s string) (string, []escapeMark, bool) {
	i := strings.IndexByte(s, '\\')
	if i < 0 {
		return s, nil, false
	}
	var b strings.Builder
	var marks []escapeMark
	b.Grow(len(s))
	pos := 0 // where the text not yet copied starts
	for i >= 0 {
		at := pos + i
		b.WriteString(s[pos:at])
		r, n := jsonEscape(s[at:])
		if n == 0 { // a backslash that starts no escape is text
			b.WriteByte('\\')
			pos = at + 1
		} else {
			b.WriteRune(r)
			pos = at + n
			marks = append(marks, escapeMark{dec: b.Len(), src: pos})
		}
		i = strings.IndexByte(s[pos:], '\\')
	}
	if len(marks) == 0 {
		return s, nil, false
	}
	b.WriteString(s[pos:])
	return b.String(), marks, true
}

// jsonEscape decodes the JSON escape at the start of s and returns it and
// its length in s, or 0 when s does not start with one.
func jsonEscape(s string) (rune, int) {
	if len(s) < 2 {
		return 0, 0
	}
	switch s[1] {
	case '"', '\\', '/':
		return rune(s[1]), 2
	case 'b':
		return '\b', 2
	case 'f':
		return '\f', 2
	case 'n':
		return '\n', 2
	case 'r':
		return '\r', 2
	case 't':
		return '\t', 2
	case 'u':
	default:
		return 0, 0
	}
	hex4 := func(s string) (rune, bool) {
		if len(s) < 6 || s[0] != '\\' || s[1] != 'u' || !isHex(s[2:6]) {
			return 0, false
		}
		v, _ := strconv.ParseUint(s[2:6], 16, 32)
		return rune(v), true
	}
	r, ok := hex4(s)
	switch {
	case !ok:
		return 0, 0
	case !utf16.IsSurrogate(r):
		return r, 6
	}
	if lo, ok := hex4(s[6:]); ok {
		if p := utf16.DecodeRune(r, lo); p != utf8.RuneError {
			return p, 12
		}
	}
	return utf8.RuneError, 6
}
