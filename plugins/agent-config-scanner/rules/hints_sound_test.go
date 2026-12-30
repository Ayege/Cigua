package rules

import (
	"regexp"
	"regexp/syntax"
	"strings"
	"testing"
	"time"
	"unicode"
)

// prefiltered is every expression that mayMatch is asked about before it runs,
// and the others of the same rules, so that a rule that starts to use the
// prefilter is covered already.
func prefiltered() []*regexp.Regexp {
	var out []*regexp.Regexp
	for _, ps := range [][]pattern{hiddenInstruction, spokenInstruction, dangerousCommand, secretPatterns, safetyDisabling, toolInstruction} {
		for _, p := range ps {
			out = append(out, p.re)
		}
	}
	out = append(out, exfiltration, genericSecret, netCall, secretRef, fileRef)
	for _, rules := range [][]behaviorRule{behaviorRules, lureRules} {
		for _, r := range rules {
			for _, sig := range r.all {
				if _, ok := sig.(piecesRun); ok {
					continue // has no expression of its own, and is read on every text with a +
				}
				out = append(out, signalRegexp(sig))
			}
			out = append(out, r.absent...)
			for _, n := range r.near {
				out = append(out, n.marker, signalRegexp(n.payload))
			}
			if r.twice != nil {
				out = append(out, r.twice.re)
			}
			if r.unsay != nil {
				out = append(out, r.unsay)
			}
		}
	}
	return out
}

// signalRegexp is the expression of a signal; the pipe of an orPipe is prefiltered by its | alone.
func signalRegexp(s signal) *regexp.Regexp {
	if o, ok := s.(orPipe); ok {
		return o.re
	}
	return s.(*regexp.Regexp)
}

// maxSamples bounds the texts made for one node of an expression.
const maxSamples = 256

// samples makes texts that the expression matches, from its syntax tree: each
// branch of an alternation at least once, each repeat at its least and one more,
// and each letter of a literal that ignores case as written, in upper case, and
// in the other runes that (?i) takes for it (K as the Kelvin sign, S as the long
// s). Not every text matches the whole expression (an anchor or a \b depends on
// what is around it), so the caller keeps the ones that do.
func samples(re *syntax.Regexp) []string {
	switch re.Op {
	case syntax.OpLiteral:
		lit := string(re.Rune)
		if re.Flags&syntax.FoldCase == 0 {
			return []string{lit}
		}
		return []string{strings.ToLower(lit), strings.ToUpper(lit), strings.Map(exoticFold, lit)}
	case syntax.OpCharClass:
		return classSamples(re.Rune)
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return []string{"x", "\u212a"}
	case syntax.OpCapture:
		return samples(re.Sub[0])
	case syntax.OpStar:
		s := samples(re.Sub[0])
		return union([]string{""}, s, concat(s, s))
	case syntax.OpPlus:
		s := samples(re.Sub[0])
		return union(s, concat(s, s))
	case syntax.OpQuest:
		return union([]string{""}, samples(re.Sub[0]))
	case syntax.OpRepeat:
		s := samples(re.Sub[0])
		least := repeat(s, re.Min)
		if re.Max == -1 || re.Max > re.Min {
			return union(least, concat(least, s))
		}
		return least
	case syntax.OpConcat:
		out := []string{""}
		for _, sub := range re.Sub {
			out = concat(out, samples(sub))
		}
		return out
	case syntax.OpAlternate:
		var all [][]string
		for _, sub := range re.Sub {
			all = append(all, samples(sub))
		}
		return union(all...)
	}
	return []string{""} // the empty match and the anchors
}

// exoticFold is a letter in the spelling that (?i) also takes and that is
// furthest from ASCII.
func exoticFold(r rune) rune {
	best := r
	for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
		if f > best {
			best = f
		}
	}
	return best
}

// classSamples are the ends of each range of a class, and a letter of the class
// that is not ASCII if it has one.
func classSamples(ranges []rune) []string {
	var out []string
	for i := 0; i+1 < len(ranges) && len(out) < 8; i += 2 {
		lo, hi := ranges[i], ranges[i+1]
		out = append(out, string(lo))
		if hi != lo {
			out = append(out, string(hi))
		}
		if lo <= 'x' && 'x' <= hi {
			out = append(out, "x")
		}
	}
	for i := 0; i+1 < len(ranges); i += 2 {
		for _, r := range []rune{'\u212a', '\u017f'} {
			if ranges[i] <= r && r <= ranges[i+1] {
				out = append(out, string(r))
			}
		}
	}
	return out
}

// concat joins each text of a with one of b, so that every text of each is used.
func concat(a, b []string) []string {
	if len(a) == 0 || len(b) == 0 {
		return nil
	}
	n := min(max(len(a), len(b)), maxSamples)
	out := make([]string, 0, n)
	for i := range n {
		out = append(out, a[i%len(a)]+b[i%len(b)])
	}
	return out
}

func repeat(s []string, n int) []string {
	out := []string{""}
	for range min(n, 1024) {
		out = concat(out, s)
	}
	return out
}

// union takes from each list in turn, so that each is in the result when the
// result is cut at maxSamples.
func union(lists ...[]string) []string {
	var out []string
	seen := map[string]bool{}
	for i := 0; len(out) < maxSamples; i++ {
		more := false
		for _, l := range lists {
			if i < len(l) {
				more = true
				if !seen[l[i]] && len(out) < maxSamples {
					seen[l[i]] = true
					out = append(out, l[i])
				}
			}
		}
		if !more {
			break
		}
	}
	return out
}

// No text that an expression matches is denied by mayMatch: a text made from the
// expression itself, in the cases and the runes that (?i) folds together, and
// with the text around it that an anchor or a word boundary needs.
func TestMayMatchNeverDeniesAMatchOfAnyRule(t *testing.T) {
	start := time.Now()
	checked := 0
	for _, re := range prefiltered() {
		tree, err := syntax.Parse(re.String(), syntax.Perl)
		if err != nil {
			t.Fatalf("%s: %v", re, err)
		}
		matched := 0
		for _, s := range samples(tree) {
			for _, text := range []string{s, " " + s + " ", "\n" + s + "\n", "a." + s + ".z"} {
				if !re.MatchString(text) {
					continue
				}
				matched++
				if !mayMatch(re, fold([]byte(text))) {
					t.Errorf("%s: no match in %q", re, text)
				}
			}
		}
		if matched == 0 {
			t.Errorf("%s: no text made from it matches it", re)
		}
		checked += matched
	}
	t.Logf("%d texts in %v", checked, time.Since(start))
}
