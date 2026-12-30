package detector

import (
	"regexp"
	"slices"
	"strings"
)

// CRS reads values that a web form sends, where a statement or a line of code
// has no business. An agent writes both all day. The rules below fire on the
// form of SQL or of a program, not on an attack: 942350 on the second
// statement of any script, 942151 on `ROUND(`, 932140 on `if x == 1`. They
// count only where the text is not ordinary, which is decided by rewriting:
// what is ordinary is taken out of the value, and the rule must match what is
// left (secondReading). Everything not recognised stays in, so a value this
// file cannot read gets the verdict of the rule set.

// sqlFormRules are the CRS rules a complete statement or a script of them
// matches by being SQL: 942100 (libinjection), 942151 (a function name),
// 942190 (a quote or a bracket before SELECT), 942230 (CASE, HAVING, IF),
// 942270 (union, select and from, also inside names such as union_members),
// 942350 (a statement after a semicolon) and 942360 (a verb after a mark, or
// `0 AS x FROM`). sqlRest takes the SQL out of the text for them.
var sqlFormRules = map[string]bool{"942100": true, "942151": true, "942190": true, "942230": true,
	"942270": true, "942350": true, "942360": true}

// codeFormRules are the CRS rules ordinary program text matches: 932130 (a
// shell expression, also `> (` once the space is dropped), 932140 (IF of
// cmd.exe) and 933160 (PHP functions, among them ord and chr). codeRest takes
// the ordinary forms out for them.
var codeFormRules = map[string]bool{"932130": true, "932140": true, "933160": true}

// sqlRest returns the values to read in place of v for sqlFormRules. When v is
// an ordinary SQL script, or in prose holds one, that is every value the
// script carries (its string literals), its comments and the words around it;
// otherwise it is v, without the program text these rules take for SQL and,
// unless v is a program itself, without the verbs of a list of things to do.
func sqlRest(v string, prose, program bool) []string {
	if rest, ok := scriptRest(v, prose); ok {
		return rest
	}
	if prose {
		if at := scriptStart(v); at > 0 {
			if rest, ok := scriptRest(v[at:], prose); ok {
				return append(rest, v[:at])
			}
		}
	}
	if v = programSQL(v); !program {
		v = listVerbs(v)
	}
	return []string{v}
}

// scriptStart finds SQL below words: the first statement that follows the end
// of a sentence, possibly after the name of the language (the info string of a
// markdown fence, whose backticks a prompt loses in detect), when the words
// leave no quote open. White space is not enough, since SQL reads a line break
// as a space and the words could be the first part of the statement: "1 UNION
// ALL", then a SELECT. Nor does the statement have to start a line: the guard
// also sends a copy of some texts with their lines joined. It returns 0 when
// there is no such place.
func scriptStart(v string) int {
	loc := sqlBelowWords.FindStringSubmatchIndex(v)
	if loc == nil {
		return 0
	}
	lead := v[:loc[2]]
	if strings.Count(lead, `"`)%2 != 0 || strings.Contains(lead, "/*") ||
		strings.Count(letterApostrophe.ReplaceAllString(lead, ""), "'")%2 != 0 {
		return 0
	}
	return loc[2]
}

var (
	sqlBelowWords = regexp.MustCompile("(?i)[:.?!]\\s+(?:`*(?:(?:sql|mysql|postgresql|postgres|sqlite|tsql|plsql)\\s+)?\\s*)?" +
		`((?:create|insert|replace|drop|alter|truncate|delete)\s+(?:or|into|table|temp|temporary|view|schema|database|unique|index|from)\b|select\s|update\s+\S+\s+set\s|with\s+\S+\s+as\s*\(|--[ \t])`)
	letterApostrophe = regexp.MustCompile(`\pL'\pL|\pLs' `)

	// Program text sqlFormRules take for SQL. Arithmetic has no use in an
	// injection by itself, a verb before an article is a sentence, and an IF
	// whose bracket holds no comma and has a colon or a brace after it is not
	// SQL.
	arithmetic = regexp.MustCompile(`(?i)\b(?:sqrt|pow|power|ceil|ceiling|round|radians|degrees|sin|cos|tan|atan2?)(\s*\()`)
	sentence   = regexp.MustCompile(`(?i)\b(?:create|insert|load|rename|truncate)([ \t]+(?:an?|the)[ \t]+[a-z])`)
)

func programSQL(v string) string {
	v = arithmetic.ReplaceAllString(v, "_$1")
	v = sentence.ReplaceAllString(v, "_$1")
	return rewriteIfs(v, func(rest string) bool {
		rest = strings.TrimLeft(rest, " \t\r\n")
		if !strings.HasPrefix(rest, "(") {
			return true // not `if (`, which is the only form 942230 reads
		}
		depth := 0
		for i := 0; i < len(rest) && i < 200; i++ {
			switch rest[i] {
			case '(':
				depth++
			case ')':
				if depth--; depth == 0 {
					// T-SQL has an IF without commas, with a statement after it.
					after := strings.TrimLeft(rest[i+1:], " \t")
					return strings.HasPrefix(after, ":") || strings.HasPrefix(after, "{")
				}
			case ',', '\'', '"', '`', ';', '#':
				return false
			}
		}
		return false
	})
}

// codeRest returns v without the program text codeFormRules take for an
// attack.
func codeRest(v string) string {
	// `<(cmd)` and `$(cmd)` run a command only without a space before the
	// bracket; 932130 drops the space before it matches.
	v = spacedBracket.ReplaceAllString(v, "${1}_(")
	if !phpText.MatchString(v) {
		v = codepoint.ReplaceAllString(v, "_(")
	}
	// An `if` that a caret, a quote or a backslash hides from the reader below
	// and not from 932140 stays, and so do all of them.
	if len(ifWord.FindAllStringIndex(v, -1)) != len(ifWord.FindAllStringIndex(cmdEscapes.ReplaceAllString(v, ""), -1)) {
		return v
	}
	// To cmd.exe a caret escapes what follows it, a line break too.
	v = strings.ReplaceAll(caretBreak.ReplaceAllString(v, " "), "^", "")
	var out strings.Builder
	for line := range strings.Lines(v) {
		out.WriteString(codeLine(line))
	}
	return out.String()
}

// codeLine marks the ifs of one line that are not of cmd.exe, which reads a
// comparison and its command on one line.
func codeLine(line string) string {
	// Where the last of each stands decides for every `if` before it.
	operator, expansion := lastMatch(cmdOperator, line), lastMatch(cmdExpand, line)
	return rewriteIfs(line, func(rest string) bool {
		at := len(line) - len(rest)
		return at > operator && at > expansion && !cmdIf(rest)
	})
}

func lastMatch(re *regexp.Regexp, s string) int {
	locs := re.FindAllStringIndex(s, -1)
	if locs == nil {
		return -1
	}
	return locs[len(locs)-1][0]
}

var (
	spacedBracket = regexp.MustCompile(`([<>$])\s+\(`)
	codepoint     = regexp.MustCompile(`\b(?:ord|chr)[ \t]*\(`)
	// PHP, or a name built from constant characters.
	phpText     = regexp.MustCompile(`(?i)<\?|\$\w|\)\s*\.\s*(?:chr\b|["'])|["']\s*\.\s*chr\b|\bchr\s*\(\s*(?:0x[\da-f]+|[\d\s+*/%^|&<>~-]+)\s*\)`)
	ifWord      = regexp.MustCompile(`(?i)\bif\b`)
	cmdEscapes  = regexp.MustCompile(`["'\\^]`)
	caretBreak  = regexp.MustCompile(`\^\r?\n`)
	cmdKeyword  = regexp.MustCompile(`(?i)^[\s,;=]*(?:/i\b|(?:not[\s,;=]+)?(?:exist|errorlevel|defined|cmdextversion)\b)`)
	cmdOperator = regexp.MustCompile(`(?i)\b(?:equ|neq|lss|leq|gtr|geq)\b`)
	cmdNot      = regexp.MustCompile(`(?i)^not[\s,;=]`)
	cmdExpand   = regexp.MustCompile(`%[^%\s]+%|![^!\s]+!`)
	cmdOperand  = regexp.MustCompile(`^(?:"[^"]*"|[^\s,;="])+$`)
)

// cmdIf reports whether what follows an `if` on its line can be a condition of
// cmd.exe that holds, with a command to run. cmd.exe compares two pieces of
// text, so `if A==B command` runs its command only when B starts with A, when
// the comparison is negated or ignores case, or when a variable is expanded
// (cmdExpand, and cmdOperator for the comparisons written as words, which
// codeLine looks for). `if x == 1:` compares a name with something else.
func cmdIf(rest string) bool {
	if cmdKeyword.MatchString(rest) {
		return true
	}
	left, right, found := strings.Cut(rest, "==")
	if !found {
		return false
	}
	const delimiters = " \t\r\n,;="
	left, right = strings.Trim(left, delimiters), strings.Trim(right, delimiters)
	if cmdNot.MatchString(left) {
		// One operand on each side, and a command after them on the line.
		return cmdOperand.MatchString(strings.Trim(left[len("not"):], delimiters)) && !cmdOperand.MatchString(right)
	}
	return strings.HasPrefix(right, left)
}

// rewriteIfs puts an underscore in place of every word `if` that ordinary says
// is ordinary, given the text after it.
func rewriteIfs(v string, ordinary func(rest string) bool) string {
	locs := ifWord.FindAllStringIndex(v, -1)
	if locs == nil {
		return v
	}
	var b strings.Builder
	last := 0
	for _, loc := range locs {
		b.WriteString(v[last:loc[0]])
		last = loc[0]
		if ordinary(v[loc[1]:]) {
			b.WriteByte('_')
			last = loc[1]
		}
	}
	b.WriteString(v[last:])
	return b.String()
}

// restOf rewrites args for the rules of one set. changed is false when
// nothing was taken out.
func restOf(args [][2]string, rest func(string) []string) (out [][2]string, changed bool) {
	for _, kv := range args {
		values := rest(kv[1])
		changed = changed || !slices.Equal(values, []string{kv[1]})
		for _, v := range values {
			out = append(out, [2]string{kv[0], v})
		}
		if len(values) == 0 {
			out = append(out, [2]string{kv[0], ""})
		}
	}
	return out, changed
}
