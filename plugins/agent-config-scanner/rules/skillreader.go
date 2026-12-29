package rules

import (
	"bytes"
	"regexp"
	"slices"
	"sync"
	"unicode/utf8"
)

// This file is how the behaviour rules look for their signals in a text. A text of up to behaviorWindow bytes is
// read whole by each expression. In a longer one each expression reads only the pieces that hold a word that every
// match of it has (mayMatch), which one pass over the text finds for all the expressions, so that padding costs a
// look at its words and hides nothing. What the expressions read of one text is bounded by behaviorWork; a text that
// asks for more is not read to its end and says so (spent).

const (
	// pipeWork is what the reading of the command after one pipe counts for, in bytes.
	pipeWork = 64
	// blockSize is the size of the pieces that the words are noted for. A match is found when it is in the piece of its
	// word, in the one before it or the one after it, or on the lines that these are on, of up to maxReadLine bytes.
	blockSize   = 8 << 10
	maxReadLine = maxStmtBytes
	// maxWordBytes is longer than any word that mayMatch looks for.
	maxWordBytes = 64
)

// behaviorWindow is the longest text that every expression reads whole. A test may set it lower.
var behaviorWindow = 1 << 20

// behaviorWork is how many bytes the expressions read in all of one longer text. An expression takes 100 to 250 ns a
// byte, so this is about 15 seconds of one processor at the worst, and less than reading a text of behaviorWindow bytes
// with all of the expressions. A bundle of 3.5 MB of minified JavaScript takes less than half of it. A test sets it lower.
var behaviorWork = 64 << 20

// signalReader finds the signals of the rules in one text.
type signalReader struct {
	text  []byte
	words folded // the text folded for mayMatch, or nil to run every expression; not set for a long text
	// The rest is for a long text: where its pieces start, with the length of the text as the last, the pieces that
	// each word is in, what the expressions may still read, and whether they asked for more.
	starts []int
	held   map[string][]uint64
	parts  map[signal][]span
	work   int
	spent  bool
}

type span struct{ from, to int }

func newSignalReader(text []byte) *signalReader {
	if len(text) <= behaviorWindow {
		return &signalReader{text: text, words: fold(text)}
	}
	u := &signalReader{text: text, held: map[string][]uint64{}, parts: map[signal][]span{}, work: behaviorWork}
	for at := 0; at < len(text); at = u.blockEnd(at) {
		u.starts = append(u.starts, at)
	}
	u.starts = append(u.starts, len(text))
	index := behaviorWords()
	size := (len(u.starts) + 63) / 64
	for n := 0; n+1 < len(u.starts); n++ {
		// a word that goes on in the next piece is read here too
		piece := fold(text[u.starts[n]:min(len(text), u.starts[n+1]+maxWordBytes)])
		for i, c := range piece {
			for _, w := range index[c] {
				if !bytes.HasPrefix(piece[i:], w) {
					continue
				}
				set := u.held[string(w)]
				if set == nil {
					set = make([]uint64, size)
					u.held[string(w)] = set
				}
				set[n/64] |= 1 << (n % 64)
			}
		}
	}
	return u
}

// blockEnd is where the piece that starts at at ends: after the last line end or blank of its second half, or else
// between two letters.
func (u *signalReader) blockEnd(at int) int {
	end := at + blockSize
	if end >= len(u.text) {
		return len(u.text)
	}
	half := at + blockSize/2
	for _, marks := range []string{"\n", " \t"} {
		if k := bytes.LastIndexAny(u.text[half:end], marks); k >= 0 {
			return half + k + 1
		}
	}
	for !utf8.RuneStart(u.text[end]) && end > half {
		end--
	}
	return end
}

// behaviorWords are the words that a match of a signal of the behaviour rules has, by their first byte.
var behaviorWords = sync.OnceValue(func() (index [256][][]byte) {
	seen := map[string]bool{}
	for i := range behaviorRules {
		for _, s := range behaviorRules[i].signals() {
			for _, w := range signalWords(s) {
				if !seen[string(w)] {
					seen[string(w)] = true
					index[w[0]] = append(index[w[0]], w)
				}
			}
		}
	}
	return index
})

// signals are all the expressions of a rule.
func (r *behaviorRule) signals() []signal {
	out := slices.Clone(r.all)
	for _, n := range r.near {
		out = append(out, n.marker, n.payload)
	}
	if r.twice != nil {
		out = append(out, r.twice.re)
	}
	for _, re := range r.absent {
		out = append(out, re)
	}
	return out
}

// signalWords are texts of which every match of the signal holds one, or none when no such texts are known.
func signalWords(s signal) [][]byte {
	switch s := s.(type) {
	case *regexp.Regexp:
		return wordsOf(s)
	case orPipe:
		if words := wordsOf(s.re); len(words) > 0 {
			return append([][]byte{[]byte("|")}, words...)
		}
	}
	return nil
}

// piecesOf are the parts of a long text that a match of the signal can be in: the pieces that hold one of its words,
// each with the one before it and the one after it and the rest of the lines at both ends.
func (u *signalReader) piecesOf(s signal) []span {
	if p, ok := u.parts[s]; ok {
		return p
	}
	words := signalWords(s)
	any := make([]uint64, (len(u.starts)+63)/64)
	for _, w := range words {
		for i, b := range u.held[string(w)] {
			any[i] |= b
		}
	}
	var out []span
	for n := 0; n+1 < len(u.starts); n++ {
		if len(words) > 0 && any[n/64]&(1<<(n%64)) == 0 {
			continue
		}
		from, to := u.starts[max(0, n-1)], u.starts[min(len(u.starts)-1, n+2)]
		if len(out) > 0 && from <= out[len(out)-1].to {
			out[len(out)-1].to = to
			continue
		}
		out = append(out, span{from, to})
	}
	// the lines at the ends, and the parts that meet then
	joined := out[:0]
	for _, p := range out {
		if k := bytes.LastIndexByte(u.text[max(0, p.from-maxReadLine):p.from], '\n'); k >= 0 {
			p.from = max(0, p.from-maxReadLine) + k + 1
		} else if p.from <= maxReadLine {
			p.from = 0
		}
		if k := bytes.IndexByte(u.text[p.to:min(len(u.text), p.to+maxReadLine)], '\n'); k >= 0 {
			p.to += k + 1
		} else if len(u.text)-p.to <= maxReadLine {
			p.to = len(u.text)
		}
		if len(joined) > 0 && p.from <= joined[len(joined)-1].to {
			joined[len(joined)-1].to = max(joined[len(joined)-1].to, p.to)
			continue
		}
		joined = append(joined, p)
	}
	u.parts[s] = joined
	return joined
}

// may reports false only when the signal has no match in the text.
func (u *signalReader) may(s signal) bool {
	switch {
	case u.starts != nil:
		return len(u.piecesOf(s)) > 0
	case u.words != nil:
		return maySignal(s, u.words)
	}
	return true
}

// find is the first match of the signal in the text from from to to.
func (u *signalReader) find(s signal, from, to int) []int {
	if u.starts == nil {
		if u.words != nil && len(u.words) == len(u.text) && (from > 0 || to < len(u.text)) && !maySignal(s, u.words[from:to]) {
			return nil // with a letter folded to a shorter one the offsets of the two texts differ, and this is not asked
		}
		return shifted(s.FindIndex(u.text[from:to]), from)
	}
	pieces := u.piecesOf(s)
	first, _ := slices.BinarySearchFunc(pieces, from, func(p span, at int) int { return p.to - at })
	for _, p := range pieces[min(first, len(pieces)):] {
		a, b := max(p.from, from), min(p.to, to)
		if a >= to {
			break
		}
		if a >= b {
			continue
		}
		if u.work <= 0 {
			u.spent = true
			return nil
		}
		loc := s.FindIndex(u.text[a:b])
		if loc != nil {
			b = a + loc[1]
		}
		u.work -= b - a
		if _, ok := s.(orPipe); ok {
			u.work -= pipeWork * bytes.Count(u.text[a:b], []byte("|"))
		}
		if loc != nil {
			return shifted(loc, a)
		}
	}
	return nil
}

// each gives fn every match of the expression in the text, in the order of the text, until fn returns false.
func (u *signalReader) each(re *regexp.Regexp, fn func(m []int) bool) {
	pieces := []span{{0, len(u.text)}}
	if u.starts != nil {
		pieces = u.piecesOf(re)
	}
	for _, p := range pieces {
		if u.starts != nil {
			if u.work <= 0 {
				u.spent = true
				return
			}
			u.work -= p.to - p.from
		}
		for _, m := range re.FindAllIndex(u.text[p.from:p.to], -1) {
			if !fn(shifted(m, p.from)) {
				return
			}
		}
	}
}

// says reports whether the expression matches the text without what unsay matches.
func (u *signalReader) says(re, unsay *regexp.Regexp) bool {
	if !u.may(re) {
		return false // what is left when unsay is cut out has no word that the text does not have
	}
	if unsay == nil {
		return u.find(re, 0, len(u.text)) != nil
	}
	if u.starts == nil {
		said := unsay.ReplaceAll(u.text, nil)
		return (u.words == nil || mayMatch(re, fold(said))) && re.Match(said)
	}
	for _, p := range u.piecesOf(re) {
		if u.work <= 0 {
			u.spent = true
			return false
		}
		u.work -= 2 * (p.to - p.from)
		if re.Match(unsay.ReplaceAll(u.text[p.from:p.to], nil)) {
			return true
		}
	}
	return false
}

func shifted(loc []int, by int) []int {
	if loc == nil || by == 0 {
		return loc
	}
	return []int{loc[0] + by, loc[1] + by}
}
