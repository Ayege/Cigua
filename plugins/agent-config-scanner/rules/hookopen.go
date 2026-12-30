package rules

import (
	"bytes"
	"regexp"
	"strings"
)

// This file finds a hook that is meant to refuse a call and lets it through
// when its input is malformed. An assistant refuses a call when the hook exits
// with 2 or prints a decision, and goes on after any other exit code, so a
// program that catches the error of its JSON parser and then exits with 0 or
// 1, returns or does nothing has let the call through. Only the path that the
// program writes itself is reported: that an error nobody catches ends in the
// same place is a property of the assistant and is in the documentation.

const (
	saysOpen    = "lets the call go on after malformed input, though it is meant to block"
	saysOpenOne = "exits with 1 after malformed input, which does not refuse the call, though it is meant to block"
)

var (
	// refuses is how a hook refuses a call.
	refuses = regexp.MustCompile(`\bexit\s*\(?\s*2\b|\bexitCode\s*=\s*2\b|\bSystemExit\s*\(\s*2|\breturn\s+2\b|["'](?:block|deny)\\?["']|\b(?:decision|permissionDecision)\\?["']?\s*:\s*\\?["']?(?:block|deny)`)
	// refusingCall is a function that says by its name that it refuses.
	refusingCall = regexp.MustCompile(`(?i)\b\w*(?:block|deny|reject|refuse|fail_?closed)\w*\s*\(|\braise\b|\bthrow\b`)
	goesOn       = regexp.MustCompile(`\bexit\s*\(\s*(?:0|False|None)?\s*\)|\bexitCode\s*=\s*0\b`)
	exitsOne     = regexp.MustCompile(`\bexit\s*\(\s*(?:1|True)\s*\)|\bexitCode\s*=\s*1\b`)
	readsJSON    = regexp.MustCompile(`\bjson\s*\.\s*loads?\s*\(|\bJSON\s*\.\s*parse\s*\(|\bstdin\b`)
)

// outcome says what the handler of a parse error does: it lets the call go on, exits with 1, or neither.
func outcome(handler string, falls bool) (says, severity string) {
	switch {
	case refuses.MatchString(handler) || refusingCall.MatchString(handler):
		return "", ""
	case exitsOne.MatchString(handler):
		return saysOpenOne, sevLow
	case falls || goesOn.MatchString(handler):
		return saysOpen, sevMedium
	}
	return "", ""
}

var (
	pyTry    = regexp.MustCompile(`^try\s*:`)
	pyExcept = regexp.MustCompile(`^except\b\*?\s*([^:]*):\s*(.*)$`)
	// parseError is an exception that a parser of JSON raises, or one that takes them all.
	parseError = regexp.MustCompile(`^$|\b(?:JSONDecodeError|ValueError|Exception|BaseException)\b`)
	onlyPasses = regexp.MustCompile(`^(?:pass|return|continue|\.\.\.)?$`)
)

// pyFailsOpen reads the except blocks of the try blocks that parse the input.
func pyFailsOpen(stmts []flowStmt) *hookRisk {
	refusing := false
	for _, s := range stmts {
		refusing = refusing || refuses.MatchString(s.text)
	}
	if !refusing {
		return nil
	}
	type block struct {
		indent int
		reads  bool
	}
	var open []block
	for i, s := range stmts {
		for len(open) > 0 && (s.indent < open[len(open)-1].indent || (s.indent == open[len(open)-1].indent && !pyExcept.MatchString(s.text) && !pyTry.MatchString(s.text))) {
			open = open[:len(open)-1]
		}
		if pyTry.MatchString(s.text) {
			if n := len(open); n > 0 && open[n-1].indent == s.indent {
				open = open[:n-1]
			}
			open = append(open, block{indent: s.indent, reads: readsJSON.MatchString(s.text)})
			continue
		}
		m := pyExcept.FindStringSubmatch(s.text)
		if m == nil || len(open) == 0 || open[len(open)-1].indent != s.indent {
			if n := len(open); n > 0 && readsJSON.MatchString(s.text) {
				open[n-1].reads = true
			}
			continue
		}
		if !open[len(open)-1].reads || !parseError.MatchString(m[1]) {
			continue
		}
		handler, falls := m[2], onlyPasses.MatchString(m[2])
		for _, b := range stmts[i+1:] {
			if b.indent <= s.indent {
				break
			}
			handler += "\n" + b.text
			falls = falls && onlyPasses.MatchString(b.text)
		}
		if says, sev := outcome(handler, falls && strings.TrimSpace(handler) != ""); says != "" {
			return &hookRisk{line: s.line, severity: sev, says: says, evidence: s.text}
		}
	}
	return nil
}

var (
	jsTry   = regexp.MustCompile(`\btry\s*\{`)
	jsCatch = regexp.MustCompile(`^\s*catch\s*(?:\([^)]*\)\s*)?\{`)
)

// jsFailsOpen reads the catch blocks of the try blocks that parse the input.
func jsFailsOpen(text []byte) *hookRisk {
	raw := string(text)
	if !refuses.MatchString(raw) {
		return nil
	}
	masked := maskStrings(raw)
	ends := bracketPairs(masked)
	lines := lineCounter{b: text}
	for _, loc := range jsTry.FindAllStringIndex(masked, -1) {
		end, ok := ends[loc[1]-1]
		if !ok || !readsJSON.MatchString(masked[loc[1]:end]) {
			continue
		}
		c := jsCatch.FindStringIndex(masked[end+1:])
		if c == nil {
			continue
		}
		open := end + c[1]
		last, ok := ends[open]
		if !ok {
			continue
		}
		handler := strings.TrimSpace(raw[open+1 : last])
		if says, sev := outcome(handler, strings.Trim(handler, "; \n\t") == "" || handler == "return;" || handler == "return"); says != "" {
			line := lines.at(end)
			at := bytes.IndexByte(text[end:], '\n')
			if at < 0 {
				at = len(text) - end
			}
			return &hookRisk{line: line, severity: sev, says: says, evidence: string(text[end : end+at])}
		}
	}
	return nil
}

// bracketPairs gives each bracket that opens in a text the place of the one that closes it, in one reading.
func bracketPairs(masked string) map[int]int {
	pairs := map[int]int{}
	var open []int
	for i := 0; i < len(masked); i++ {
		switch masked[i] {
		case '(', '[', '{':
			open = append(open, i)
		case ')', ']', '}':
			if n := len(open); n > 0 {
				pairs[open[n-1]] = i
				open = open[:n-1]
			}
		}
	}
	return pairs
}

var (
	shellRefuses = regexp.MustCompile(`\bexit\s+2\b|["'](?:block|deny)\\?["']|permissionDecision`)
	// shellParses is a command that reads fields of JSON.
	shellParses = regexp.MustCompile(`\bjq\b|\bjson\.loads?\b|\bJSON\.parse\b`)
	orGoesOn    = regexp.MustCompile(`\|\|\s*(?:\{[^}]*?)?\bexit(?:\s+([01]))?\s*(?:[;})"]|$)`)
	trapGoesOn  = regexp.MustCompile(`^trap\s+["']?\s*exit(?:\s+([01]))?\s*["']?\s+(?:\w+\s+)*ERR\b`)
	ifFails     = regexp.MustCompile(`^if\s+!\s`)
	justExits   = regexp.MustCompile(`^(?:then\s+)?exit(?:\s+([01]))?$`)
)

// shellFailsOpen reads what follows a jq that fails: || exit 0, if ! jq …; then exit 0, or a trap for every error.
func shellFailsOpen(stmts []flowStmt) *hookRisk {
	refusing := false
	for _, s := range stmts {
		refusing = refusing || shellRefuses.MatchString(s.text)
	}
	if !refusing {
		return nil
	}
	risk := func(s flowStmt, code string) *hookRisk {
		if code == "1" {
			return &hookRisk{line: s.line, severity: sevLow, says: saysOpenOne, evidence: s.text}
		}
		return &hookRisk{line: s.line, severity: sevMedium, says: saysOpen, evidence: s.text}
	}
	for i, s := range stmts {
		if m := trapGoesOn.FindStringSubmatch(s.text); m != nil {
			return risk(s, m[1])
		}
		if !shellParses.MatchString(s.text) {
			continue
		}
		if m := orGoesOn.FindStringSubmatch(s.text); m != nil {
			return risk(s, m[1])
		}
		if !ifFails.MatchString(s.text) {
			continue
		}
		for _, b := range stmts[i+1:] {
			if b.text == wordThen || strings.HasPrefix(b.text, wordEcho+" ") {
				continue
			}
			if m := justExits.FindStringSubmatch(b.text); m != nil {
				return risk(s, m[1])
			}
			break
		}
	}
	return nil
}
