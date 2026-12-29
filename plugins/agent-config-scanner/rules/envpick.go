package rules

import (
	"bytes"
	"iter"
	"maps"
	"regexp"
	"strings"
)

// This file reads the loops of Python that take one key out of a .env file. A comparison with the name of a key says
// nothing of a file that the script reads elsewhere, so such a loop is ordinary only when each line of the file that it
// reads is dropped, cut into its name and its value, or used under a test for a key that the script names. What is not
// known to do so counts as taking the file. Other languages have no such reading: there the file counts as taken.

const (
	pickKey  = `[A-Z][A-Z0-9]*_[A-Z0-9_]*[A-Z0-9]`
	pickName = `([A-Za-z_]\w*)`
	pickText = `(?:"[^"\\\n]*"|'[^'\\\n]*')`
	// pickOpts are the arguments of a call that opens a file as text. An encoding or a newline of another kind could
	// make the whole file one line.
	pickOpts = `(?:\s*(?:(?:encoding|errors|mode)\s*=\s*)?["'](?:(?i:utf-?8(?:-sig)?)|ascii|rt?|ignore|replace)["']\s*,?)*\s*`
	pickCut  = `(?:splitlines\(\s*\)|split\(\s*["']\\n["']\s*\))`
	pickEnd  = `\s*:\s*(?:#.*)?$`
	// pickSkip is a test that only looks at a line.
	pickSkip = `(?:(?:not\s+)?[A-Za-z_]\w*(?:\.strip\(\))?(?:\.startswith\(\s*` + pickText + `\s*\))?|` + pickText + `\s+(?:not\s+)?in\s+[A-Za-z_]\w*)`
	// pickTest is a test of a line, or of the name in it, for a key: the name that is tested is one of its groups.
	pickTest = `(?:` + pickName + `(?:\.strip\(\))?\s*==\s*["']` + pickKey + `["']|` +
		pickName + `(?:\.l?strip\(\))?\.startswith\(\s*["']` + pickKey + `\s*=?["']\s*\)|` + pickMatch + `)`
	pickMatch = `re\.match\(\s*r?["']\^?\(?` + pickKey + `(?:\|` + pickKey + `)*\)?(?:\\s\*)?=[^|"'\n]*["']\s*,\s*` + pickName + `(?:\.strip\(\))?\s*\)`
)

// envUse is what a name of a script holds of a .env file.
type envUse int

const (
	holdsPath  envUse = iota + 1 // its path
	holdsPaths                   // a list with its path in it
	holdsFile                    // the open file
)

var (
	// linesOfPath and linesOfFile are a loop over the lines of a file. The first group is the name of the line.
	linesOfPath = regexp.MustCompile(`^\s*for\s+` + pickName + `\s+in\s+(?:(?:Path\(\s*` + pickName + `\s*\)|` + pickName + `)\.read_text\(` + pickOpts + `\)\.` + pickCut +
		`|(?:open\(\s*` + pickName + `\s*(?:,` + pickOpts + `)?\)|` + pickName + `\.open\(` + pickOpts + `\))(?:\.readlines\(\s*\)|\.read\(\s*\)\.` + pickCut + `)?)` + pickEnd)
	linesOfFile = regexp.MustCompile(`^\s*for\s+` + pickName + `\s+in\s+` + pickName + `(?:\.readlines\(\s*\)|\.read\(\s*\)\.` + pickCut + `)?` + pickEnd)
	// opensPath gives an open file a name, and eachPath the paths of a list one.
	opensPath = regexp.MustCompile(`^\s*with\s+(?:open\(\s*` + pickName + `\s*(?:,` + pickOpts + `)?\)|` + pickName + `\.open\(` + pickOpts + `\))\s+as\s+` + pickName + pickEnd)
	eachPath  = regexp.MustCompile(`^\s*for\s+` + pickName + `\s+in\s+` + pickName + pickEnd)
	// listBefore and listAfter are what stands around a path in a list that is given a name or gone through.
	listBefore = regexp.MustCompile(`^\s*(?:` + pickName + `\s*(?::[^=()]*)?=|for\s+` + pickName + `\s+in)\s*[\[(](?:[^()\[\]]*,)?\s*$`)
	listAfter  = regexp.MustCompile(`^["']\)?\s*(?:,[^()\[\]]*)?[\])]\s*:?\s*(?:#.*)?$`)
	// setsName ends the text before a name that a loop or a with statement sets.
	setsName = regexp.MustCompile(`^\s*(?:for|with\s.*\bas)\s+$`)

	// The rest are the statements of such a loop that are no test: a line that is trimmed, one that is cut at its
	// sign, and a match for the keys that a pattern names. The name that is read is the last group.
	pickTrims   = regexp.MustCompile(`^` + pickName + `\s*=\s*` + pickName + `(?:\.[lr]?strip\((?:` + pickText + `)?\))*$`)
	pickCuts    = regexp.MustCompile(`^(\w+(?:\s*,\s*\w+)*)\s*=\s*` + pickName + `(?:\.strip\(\))?\.(?:partition\(\s*["']=["']\s*\)|split\(\s*["']=["']\s*,\s*(?:maxsplit\s*=\s*)?1\s*\))$`)
	pickMatches = regexp.MustCompile(`^` + pickName + `\s*=\s*` + pickMatch + `$`)
	pickSkips   = regexp.MustCompile(`^(?:el)?if\s+` + pickSkip + `(?:\s+(?:and|or)\s+` + pickSkip + `)*\s*:\s*(?:continue)?$`)
	// pickUnder is a test for a key with what stands under it, and pickElse the same test that drops all the other lines.
	pickUnder = regexp.MustCompile(`^(?:el)?if\s+\(?` + pickTest + `\)?(?:\s+and\s+([^:()\[\]{}"']*))?\s*:`)
	pickElse  = regexp.MustCompile(`^if\s+not\s+` + pickTest + `\s*:\s*(continue)?$`)
	// pickFound is a test of what such a match gave, and pickNone the same that drops all the other lines.
	pickFound = regexp.MustCompile(`^if\s+` + pickName + `(?:\s+is\s+not\s+None)?\s*:`)
	pickNone  = regexp.MustCompile(`^if\s+(?:not\s+` + pickName + `|` + pickName + `\s+is\s+None)\s*:\s*(continue)?$`)
	pickOr    = regexp.MustCompile(`\b(?:or|if|else|lambda)\b`)
	// pickShadow gives a name that the loop relies on another meaning.
	pickShadow = regexp.MustCompile(`\b(?:def|class|as)\s+(?:open|re|Path)\b|\b(?:open|re|Path|re\.match)\s*=[^=]|\bimport\s[^\n]*\bopen\b|\bbuiltins\b|\bsetattr\(`)
)

// envNamesHeld are the names that a script gives to its .env files. A script that passes the path on without taking a
// key of its own has given no reason to be ordinary: passed and picked say whether it did the one and the other.
type envNamesHeld struct {
	uses           map[string]envUse
	passed, picked bool
}

// add notes a name. It is false when the name holds something else already.
func (h *envNamesHeld) add(name string, use envUse) bool {
	if h.uses[name] == 0 {
		h.uses[name] = use
	}
	return h.uses[name] == use
}

// listed gives the list, or the loop over one, that holds a path a name. trimmed is the text before the path, without
// what it is joined to.
func (h *envNamesHeld) listed(trimmed, after []byte) bool {
	m := listBefore.FindSubmatch(trimmed)
	if m == nil || !listAfter.Match(after) {
		return false
	}
	h.passed = true
	if len(m[1]) > 0 {
		return h.add(string(m[1]), holdsPaths)
	}
	return h.add(string(m[2]), holdsPath)
}

// picks reports whether the line of b from start on uses a name only to go on to the lines of the file that a loop
// takes its own keys from. A name that the line gives the path or the open file is added.
func (h *envNamesHeld) picks(b []byte, start int, name string) bool {
	line, use := lineAfter(b, start), h.uses[name]
	h.passed = true
	var m [][]byte
	switch use {
	case holdsPaths:
		m = eachPath.FindSubmatch(line)
		return m != nil && string(m[2]) == name && h.add(string(m[1]), holdsPath)
	case holdsPath:
		if m = opensPath.FindSubmatch(line); m != nil {
			return string(m[1])+string(m[2]) == name && h.add(string(m[3]), holdsFile)
		}
		m = linesOfPath.FindSubmatch(line)
	case holdsFile:
		m = linesOfFile.FindSubmatch(line)
	}
	if m == nil || string(bytes.Join(m[2:], nil)) != name || !takesOwnKeys(b[start:], string(m[1])) {
		return false
	}
	h.picked = true
	return true
}

// pickLine is a line of the body of a loop.
type pickLine struct {
	text   string // without its comment
	indent int
}

// loopBody lists the lines of the loop of Python whose first line is the first of lines, without those that hold no
// code. ok is false when one of them is not a statement of its own: the end of the loop is then not where the indent
// says it is.
func loopBody(lines iter.Seq[[]byte]) (body []pickLine, ok bool) {
	indent := func(l []byte) int { return len(l) - len(bytes.TrimLeft(l, " \t")) }
	head := -1
	for l := range lines {
		if head < 0 {
			head = indent(l)
			continue
		}
		l = bytes.TrimSuffix(l, []byte("\r"))
		if nestsQuotes(l) || bytes.ContainsAny(l, "\r\f") || bytes.Contains(l, []byte(`"""`)) || bytes.Contains(l, []byte(`'''`)) {
			return nil, false
		}
		text, delta, goesOn := scanLine(string(l), langPy)
		if text = strings.TrimSpace(text); text == "" && !goesOn {
			continue
		}
		if indent(l) <= head {
			break
		}
		if delta != 0 || goesOn {
			return nil, false
		}
		body = append(body, pickLine{text, indent(l)})
	}
	return body, len(body) > 0
}

// nestsQuotes reports whether a formatted string of a line may have its own quote inside braces, as Python has allowed
// since 3.12: where such a string ends is not known here.
func nestsQuotes(l []byte) bool {
	is := func(i int, set string) bool { return i >= 0 && strings.IndexByte(set, l[i]) >= 0 }
	for i := range l {
		if !is(i, `"'`) || !is(i-1, "fFtT") && (!is(i-1, "rR") || !is(i-2, "fFtT")) {
			continue
		}
		text := l[i+1:]
		if end := bytes.IndexByte(text, l[i]); end >= 0 {
			text = text[:end]
		}
		if bytes.Count(text, []byte("{")) != bytes.Count(text, []byte("}")) || bytes.Contains(text, []byte("{{")) || bytes.Contains(text, []byte("}}")) {
			return true
		}
	}
	return false
}

// takesOwnKeys reports whether the loop that b starts with uses its line only for the keys that it names.
func takesOwnKeys(b []byte, line string) bool {
	body, ok := loopBody(bytes.SplitSeq(b, []byte("\n")))
	return ok && picksIn(body, map[string]pickUse{line: ofLine}, 0)
}

// maxPickDepth is how many blocks inside each other are read.
const maxPickDepth = 8

// pickUse is what a name of the loop holds.
type pickUse int

const (
	ofLine  pickUse = iota + 1 // the line, or a part of it
	ofMatch                    // what a pattern with the names of keys found in it
)

// picksIn reports whether the statements of a block use the names of from only to find the keys that they name.
func picksIn(block []pickLine, from map[string]pickUse, depth int) bool {
	if depth > maxPickDepth {
		return false
	}
	for i := 0; i < len(block); {
		s := block[i]
		end := i + 1
		for end < len(block) && block[end].indent > s.indent {
			end++
		}
		under := block[i+1 : end]
		i = end
		if m := pickUnder.FindStringSubmatch(s.text); m != nil {
			if from[m[1]+m[2]+m[3]] != ofLine || pickOr.MatchString(m[4]) {
				return false
			}
			continue // what is under it has the value of that key alone
		}
		if m := pickFound.FindStringSubmatch(s.text); m != nil && from[m[1]] == ofMatch {
			continue
		}
		drops, cont := false, ""
		if m := pickElse.FindStringSubmatch(s.text); m != nil {
			drops, cont = from[m[1]+m[2]+m[3]] == ofLine, m[4]
		} else if m := pickNone.FindStringSubmatch(s.text); m != nil {
			drops, cont = from[m[1]+m[2]] == ofMatch, m[3]
		}
		if drops && (cont != "" && len(under) == 0 || cont == "" && len(under) == 1 && under[0].text == "continue") {
			return true // the rest of the block has the lines of those keys alone
		}
		if s.text == "else:" || pickSkips.MatchString(s.text) {
			if !picksIn(under, maps.Clone(from), depth+1) { // a name that is set in there may not be set after it
				return false
			}
			continue
		}
		if len(under) > 0 {
			return false
		}
		if s.text == "continue" || s.text == "pass" {
			continue
		}
		if m := pickMatches.FindStringSubmatch(s.text); m != nil && from[m[2]] == ofLine {
			from[m[1]] = ofMatch
			continue
		}
		m := pickTrims.FindStringSubmatch(s.text)
		if m == nil {
			m = pickCuts.FindStringSubmatch(s.text)
		}
		if m == nil {
			return false
		}
		use := from[m[2]]
		for _, n := range strings.Split(m[1], ",") {
			if n = strings.TrimSpace(n); use == ofLine {
				from[n] = ofLine
			} else {
				delete(from, n)
			}
		}
	}
	return true
}
