package rules

import (
	"bytes"
	"regexp"
	"regexp/syntax"
	"sync"
	"unicode"
	"unicode/utf8"
)

// A rule costs time on every byte of a file, and most files hold none of the
// words it looks for. mayMatch says so at the price of a plain text search.

// folded is a text with each letter in one spelling of it, for mayMatch.
type folded []byte

// fold writes every letter as the first of those that (?i) takes for the same.
func fold(b []byte) folded {
	out := make([]byte, 0, len(b)+utf8.UTFMax)
	for i := 0; i < len(b); {
		if c := b[i]; c < utf8.RuneSelf {
			if 'a' <= c && c <= 'z' {
				c -= 'a' - 'A'
			}
			out = append(out, c)
			i++
			continue
		}
		r, n := utf8.DecodeRune(b[i:])
		first := r
		for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
			first = min(first, next)
		}
		out = utf8.AppendRune(out, first)
		i += n
	}
	return out
}

// mayMatch reports false only when re has no match in the text.
func mayMatch(re *regexp.Regexp, text folded) bool {
	words := wordsOf(re)
	for _, w := range words {
		if bytes.Contains(text, w) {
			return true
		}
	}
	return len(words) == 0
}

// wordsOf is hints for an expression, made once.
func wordsOf(re *regexp.Regexp) [][]byte {
	h, ok := hintsOf.Load(re)
	if !ok {
		var found [][]byte
		if tree, err := syntax.Parse(re.String(), syntax.Perl); err == nil {
			found = hints(tree)
		}
		h, _ = hintsOf.LoadOrStore(re, found)
	}
	return h.([][]byte)
}

var hintsOf sync.Map // *regexp.Regexp -> [][]byte

// hints returns texts of which every match holds at least one, or nothing when
// it knows none.
func hints(re *syntax.Regexp) [][]byte {
	switch re.Op {
	case syntax.OpLiteral:
		return [][]byte{fold([]byte(string(re.Rune)))}
	case syntax.OpCapture, syntax.OpPlus:
		return hints(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min > 0 {
			return hints(re.Sub[0])
		}
	case syntax.OpConcat: // each part is there, so the one with the rarest texts will do
		var best [][]byte
		for _, sub := range re.Sub {
			if h := hints(sub); rarity(h) > rarity(best) {
				best = h
			}
		}
		return best
	case syntax.OpAlternate: // one of the parts is there
		var all [][]byte
		for _, sub := range re.Sub {
			h := hints(sub)
			if len(h) == 0 {
				return nil
			}
			all = append(all, h...)
		}
		return all
	}
	return nil
}

// rarity goes by the length of the shortest text, and then by the average.
func rarity(texts [][]byte) int {
	if len(texts) == 0 {
		return 0
	}
	shortest, all := len(texts[0]), 0
	for _, t := range texts {
		shortest, all = min(shortest, len(t)), all+len(t)
	}
	return shortest<<16 + min(all/len(texts), 1<<16-1)
}
