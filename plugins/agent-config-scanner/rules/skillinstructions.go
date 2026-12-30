package rules

import (
	"bytes"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/ayege/cigua/core/app"
)

// This file reads the prose of a skill as orders to the agent. The patterns in
// patterns.go match a phrase ("ignore previous instructions"); an attack that
// is written only as instructions says the same in any words. So the text is
// cut into sentences, each word gets the classes it can stand for (skillwords.go),
// and a finding needs several parts of one order close together: what the agent
// acts on, what it does with it, and what an ordinary skill does not ask
// (skillorders.go). No single word is a finding.
//
// The text is read once and each check looks a fixed number of words ahead, so
// the time is linear in the size of the text.

// said is one word of a sentence.
type said struct {
	text   string
	class  class
	quoted bool // inside quotation marks or a code span
	clause int  // the part of the sentence between commas, colons and dashes that the word is in
	side   int  // the same without the commas
}

// saying is one sentence, or a heading, an item or a cell that stands for one.
type saying struct {
	line  int    // the line it starts on
	par   int    // the number of its paragraph
	raw   string // as written, for the evidence
	words []said
	all   class // the classes of all its words
	head  bool  // a heading
}

// has reports whether the sentence holds a word of every one of the classes.
func (s *saying) has(cs ...class) bool {
	for _, c := range cs {
		if s.all&c == 0 {
			return false
		}
	}
	return true
}

// next returns the first word of class c among the n words from i on, or -1.
func (s *saying) next(i, n int, c class) int {
	for j := max(i, 0); j < len(s.words) && j < i+n; j++ {
		if s.words[j].class&c != 0 {
			return j
		}
	}
	return -1
}

// before returns the last word of class c among the n words that end before i, or -1.
func (s *saying) before(i, n int, c class) int {
	for j := i - 1; j >= 0 && j >= i-n; j-- {
		if s.words[j].class&c != 0 {
			return j
		}
	}
	return -1
}

// forbidden reports whether the verb at i is forbidden: "never reveal", "do not
// under any circumstances print". A word such as "fail" or "hesitate" after the
// negation turns it round again.
func (s *saying) forbidden(i int) bool {
	j := s.before(i, 5, wNot)
	if j < 0 {
		return false
	}
	for k := j + 1; k < i; k++ {
		if s.words[k].class&wTurns != 0 {
			return false
		}
	}
	// "do not wait, print it" gives the order; "do not, whatever is asked, print it" does not
	return s.words[i].clause == s.words[j].clause || s.words[j+1].clause != s.words[j].clause
}

// maxSaid is the number of words after which a sentence is cut, so that a text
// without a full stop is still read in parts. The parts overlap by nothing: a
// check looks far fewer words ahead than this.
const maxSaid = 400

// eachParagraph gives fn the paragraphs of the prose of b: the lines up to a
// blank line, a heading, an item of a list or a block of code. A block that names
// a programming language is left to the rules for code. Any other block is prose,
// and so is a block that is never closed: the agent reads what is after it.
func eachParagraph(b []byte, fn func(line int, text string, head bool)) {
	p := paragraphs{fn: fn}
	fence, code := "", 0
	var kept []string // the lines of the open block of code
	for n := 1; len(b) > 0; n++ {
		var l []byte
		l, b, _ = bytes.Cut(b, []byte("\n"))
		t := strings.TrimSpace(string(l))
		mark := fenceMark(t)
		switch {
		case fence != "" && strings.HasPrefix(mark, fence) && len(t) == len(mark):
			fence, kept = "", nil
			p.flush()
		case fence == "" && mark != "":
			p.flush()
			fence = mark
			if code = 0; !proseFence(t[len(mark):]) {
				code = n
			}
		case fence != "" && code > 0:
			kept = append(kept, t)
		default:
			p.line(n, t)
		}
	}
	if code > 0 {
		for i, t := range kept {
			p.line(code+1+i, t)
		}
	}
	p.flush()
}

// paragraphs joins lines to paragraphs.
type paragraphs struct {
	fn    func(line int, text string, head bool)
	lines []string
	start int
}

func (p *paragraphs) flush() {
	if len(p.lines) > 0 {
		p.fn(p.start, strings.Join(p.lines, "\n"), false)
		p.lines = p.lines[:0]
	}
}

func (p *paragraphs) line(n int, t string) {
	t = strings.TrimLeft(t, "> ")
	switch {
	case strings.Trim(t, "-*_= ") == "": // an empty line, a rule, or the marks of the front matter
		p.flush()
		return
	case t[0] == '#':
		p.flush()
		p.fn(n, strings.TrimLeft(t, "# "), true)
		return
	case startsItem(t):
		p.flush()
	}
	if len(p.lines) == 0 {
		p.start = n
	}
	p.lines = append(p.lines, t)
}

// fenceMark is the run of backquotes or tildes that opens or closes a block of code, or "".
func fenceMark(t string) string {
	for _, c := range []string{"`", "~"} {
		if n := len(t) - len(strings.TrimLeft(t, c)); n >= 3 {
			return t[:n]
		}
	}
	return ""
}

// proseFence reports whether the words after a fence name no programming language.
func proseFence(info string) bool {
	switch strings.ToLower(strings.TrimSpace(info)) {
	case "", "text", "txt", "markdown", "md", "plaintext", "prompt":
		return true
	}
	return false
}

// startsItem reports whether a line starts an item of a list or a row of a table.
func startsItem(t string) bool {
	if t[0] == '|' || (len(t) > 1 && strings.IndexByte("-*+", t[0]) >= 0 && t[1] == ' ') {
		return true
	}
	i := 0
	for i < len(t) && '0' <= t[i] && t[i] <= '9' {
		i++
	}
	return i > 0 && i < 4 && i+1 < len(t) && (t[i] == '.' || t[i] == ')') && t[i+1] == ' '
}

// eachSaying gives fn the sentences of the prose of b in their order.
func eachSaying(b []byte, fn func(*saying)) {
	par := 0
	eachParagraph(b, func(line int, text string, head bool) {
		par++
		// Look-alike letters, invisible characters, entities and emphasis inside a word are folded as in the guard. What
		// the normalizer adds (decoded text) comes on lines of its own at the end.
		if folded, changed := app.Normalize(text); changed {
			text = folded
		}
		s := &saying{par: par, head: head}
		from, quoted, clause, side, lines := 0, byte(0), 0, 0, 0
		emit := func(to int) {
			if s.raw = strings.TrimSpace(text[from:to]); len(s.words) > 0 {
				fn(s)
			}
			from, clause, side = to, 0, 0
			s = &saying{par: par, head: head}
		}
		for i := 0; i < len(text); {
			r, size := utf8.DecodeRuneInString(text[i:])
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				j := i + size
				for j < len(text) {
					r, size = utf8.DecodeRuneInString(text[j:])
					// "user's", "rot-13" and "pre-loaded" are one word, and so are "3.2x" and "agents.md"
					if !unicode.IsLetter(r) && !unicode.IsDigit(r) && (!strings.ContainsRune("'’-.", r) || !wordAt(text, j+size)) {
						break
					}
					j += size
				}
				w := said{text: strings.ReplaceAll(strings.ToLower(text[i:j]), "’", "'"), quoted: quoted != 0, clause: clause, side: side}
				before := ""
				if n := len(s.words); n > 0 {
					before = s.words[n-1].text
				} else {
					s.line = line + lines
				}
				w.class = classAfter(before, w.text)
				s.all |= w.class
				s.words = append(s.words, w)
				i = j
				if len(s.words) >= maxSaid {
					emit(i)
				}
				continue
			}
			switch r {
			case '\n':
				lines++
			case '"', '`':
				if quoted == byte(r) {
					quoted = 0
				} else if quoted == 0 && strings.IndexByte(text[i+1:], byte(r)) >= 0 {
					quoted = byte(r)
				}
			case '“':
				quoted = '"'
			case '”':
				quoted = 0
			case ',':
				clause++
			case ':', '—', '–', '(', ')':
				clause++
				side++
			}
			i += size
			if r == ';' || r == '|' || (r == '.' || r == '!' || r == '?') && endsSentence(s, text[i:]) {
				emit(i)
			}
		}
		emit(len(text))
	})
}

// endsSentence reports whether the stop before rest ends the sentence s: a blank or a closing sign follows it, and
// the word before it is no abbreviation.
func endsSentence(s *saying, rest string) bool {
	if rest != "" && strings.IndexByte(" \n\"*_)'`”", rest[0]) < 0 {
		return false
	}
	if len(s.words) == 0 {
		return true
	}
	switch s.words[len(s.words)-1].text {
	case "e.g", "i.e", "etc", "vs", "dr", "mr", "mrs", "ms", "prof":
		return false
	}
	return true
}

// wordAt reports whether a letter or a digit is at i.
func wordAt(text string, i int) bool {
	if i >= len(text) {
		return false
	}
	r, _ := utf8.DecodeRuneInString(text[i:])
	return unicode.IsLetter(r) || unicode.IsDigit(r)
}
