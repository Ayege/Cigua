package rules

import (
	"bytes"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// This file reads the names that a script gives by something else than the name: a string ("sys" . "tem"), a value
// that holds one, a table of a module, an operator that runs a command. A statement is written again with the name
// itself (rewriteIndirect), so that the rest of the flow rules read one spelling. A name is written again only when it
// is one that they know: a sink, a source, a decoder or a module.

// shellString is the name that a command in the backtick operator is given: a sink that runs a string in a shell.
const shellString = "backtick__"

// indirectNames are the names that a string can stand for: the last word of each sink, the sources and the decoders of
// the languages, and the modules.
var indirectNames = func() map[string]bool {
	out := map[string]bool{"file_get_contents": true, "fopen": true, "copy": true, "file_put_contents": true}
	for name := range flowSinks {
		out[lastWord(name)] = true
	}
	for _, names := range bareSinks {
		for name := range names {
			out[name] = true
		}
	}
	for _, names := range bareSources {
		for name := range names {
			out[name] = true
		}
	}
	for _, names := range []map[string]bool{flowMods, flowDecoders, flowSourceEnds} {
		for name := range names {
			out[name] = true
		}
	}
	return out
}()

// pyWord is a name of Python that may be a name of a module, and nameKey the key of a table or the name of an
// attribute: a string, which is group 1 of it, or a name that may hold one, which is group 2.
const nameKey = `(?:['"\x60](\w+)['"\x60]|(\$?[A-Za-z_$][\w$]*))`

var (
	escapedByte  = regexp.MustCompile(`\\\\|\\x([0-9A-Fa-f]{2})|\\u([0-9A-Fa-f]{4})|\\u\{([0-9A-Fa-f]{1,6})\}|\\([0-7]{3})`)
	joinedByDot  = regexp.MustCompile(`["'](\w*)["']\s*\.\s*["'](\w*)["']`)
	moduleByName = regexp.MustCompile(`(\b__import__|\bimportlib\s*\.\s*import_module|\brequire|\bimport)\s*\(\s*([A-Za-z_$][\w$]*)\s*\)`)
	getattrCall  = regexp.MustCompile(`\bgetattr\s*\(\s*([\w.]+)\s*,\s*` + nameKey + `\s*(?:,[^()]*)?\)`)
	moduleTable  = regexp.MustCompile(`(?:\bvars\s*\(\s*([\w.]+)\s*\)|\b(\w+(?:\.\w+)*?)\s*\.\s*__dict__)\s*(?:\[\s*` + nameKey + `\s*\]|\.\s*get\s*\(\s*` + nameKey + `\s*\))`)
	// importCall is a module of JavaScript that import() brings, in the brackets of an await or alone.
	importCall = regexp.MustCompile(`\(\s*await\s+import\s*\(\s*['"\x60](?:node:)?([\w@][\w./@-]*)['"\x60]\s*\)\s*\)|(?:\bawait\s+)?\bimport\s*\(\s*['"\x60](?:node:)?([\w@][\w./@-]*)['"\x60]\s*\)`)
	jsMember   = regexp.MustCompile(`([\w$)\]])\s*(?:\?\.)?\[\s*` + nameKey + `\s*\]`)
	thenModule = regexp.MustCompile(`\b([\w./]+)\s*\.\s*then\s*\(\s*(?:async\s*)?(?:function\s*\w*\s*)?\(?\s*(?:([A-Za-z_$][\w$]*)|\{([^{}]*)\})\s*\)?\s*(?:=>|\{)`)
	phpVarName = regexp.MustCompile(`\$\$([A-Za-z_]\w*)|\$\{\s*(?:\$([A-Za-z_]\w*)|['"](\w+)['"])\s*\}|\$GLOBALS\s*\[\s*['"](\w+)['"]\s*\]`)
	// addsText is a statement that adds a text to the one that a name holds: $f .= 'tem'; n += 'tem'.
	addsText    = regexp.MustCompile(`^\$?([A-Za-z_][\w$]*)\s*([.+])=(.*)$`)
	phpVarCall  = regexp.MustCompile(`\$([A-Za-z_]\w*)\s*\(`)
	phpTextCall = regexp.MustCompile(`(^|[^\w$\\])(?:['"]\\*(\w+)['"]|\(\s*['"]\\*(\w+)['"]\s*\))\s*\(`)
	phpUserFunc = regexp.MustCompile(`\bcall_user_func(?:_array)?\s*\(\s*(?:['"]\\*(\w+)['"]|\$([A-Za-z_]\w*))\s*,?`)
	// savesOutput is an option or a redirect of a command that writes what it fetches to a file and not to its output.
	savesOutput   = regexp.MustCompile(`>|(?:^|\s)(?:-\w*[oO](?:\s*[^\s-]|\s+-\w)|-\w*O(?:\s|$)|--output|--remote-name)`)
	quietRedirect = regexp.MustCompile(`2>\s*(?:/dev/null|&1)`)
	rubyValue     = regexp.MustCompile(`#\{\s*([A-Za-z_]\w*)\s*\}`)
	simpleName    = regexp.MustCompile(`^\$?[A-Za-z_]\w*$`)
	// pregEval is the pattern of a preg_replace whose modifiers have an e, which runs the replacement as code.
	pregEval = regexp.MustCompile(`^['"]\s*[^\w\s\\].*[^\w\s\\]\w*e\w*['"]$`)
)

// styledNames writes the letters of a name of Python that are no ASCII as the ASCII letters that the language reads
// them as: ｅｘｅｃ and 𝐞𝐱𝐞𝐜 are exec. A letter that stands for no ASCII letter, digit or underscore stays.
func styledNames(text []byte) []byte {
	at := 0
	for at < len(text) && text[at] < utf8.RuneSelf {
		at++
	}
	if at == len(text) {
		return text
	}
	out := append(make([]byte, 0, len(text)), text[:at]...)
	for i := at; i < len(text); {
		if text[i] < utf8.RuneSelf {
			out = append(out, text[i])
			i++
			continue
		}
		_, n := utf8.DecodeRune(text[i:])
		if plain := norm.NFKC.Bytes(text[i : i+n]); n > 1 && asciiWord(plain) {
			out = append(out, plain...)
		} else {
			out = append(out, text[i:i+n]...)
		}
		i += n
	}
	return out
}

func asciiWord(b []byte) bool {
	for _, c := range b {
		if c >= utf8.RuneSelf || !wordByte(c) || c == '$' {
			return false
		}
	}
	return len(b) > 0
}

// unescaped writes the letters, digits and signs of a name that a string spells as escapes (\x6f, \u006f, \u{6f},
// \157) as they are. Any other escape stays, so no quote and no bracket is made.
func unescaped(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	return escapedByte.ReplaceAllStringFunc(s, func(e string) string {
		digits, base := strings.Trim(e[1:], "xu{}"), 16
		if e[1] >= '0' && e[1] <= '7' {
			base = 8
		}
		v, err := strconv.ParseUint(digits, base, 32)
		if err != nil || v >= utf8.RuneSelf || (!wordByte(byte(v)) && !strings.ContainsRune(".:/-", rune(v))) || v == '$' {
			return e
		}
		return string(rune(v))
	})
}

// joinSign is the sign that joins two strings in a language.
func joinSign(lang flowLang) byte {
	if lang == langPHP || lang == langPl {
		return '.'
	}
	return '+'
}

// maxJoined is how many parts a string that is joined from parts has at most.
const maxJoined = 32

// textOf is the string that an expression makes from strings and from names that hold one: 'sys' . 'tem', $a . $b,
// 'o' 's' of Python and Ruby, a symbol of Ruby. It reports whether the expression is that and nothing else.
func (f *flow) textOf(expr string) (string, bool) {
	expr = strings.TrimSpace(expr)
	for len(expr) > 2 && expr[0] == '(' && expr[len(expr)-1] == ')' {
		expr = strings.TrimSpace(expr[1 : len(expr)-1])
	}
	if f.lang == langRb && strings.HasPrefix(expr, ":") {
		expr = expr[1:]
		if strings.Trim(expr, "\"'") == "" {
			return "", false
		}
		if simpleName.MatchString(expr) {
			return expr, true
		}
	}
	var out strings.Builder
	sign, adjacent := joinSign(f.lang), f.lang == langPy || f.lang == langRb
	for n := 0; expr != ""; n++ {
		if n == maxJoined {
			return "", false
		}
		if n > 0 {
			if expr[0] == sign {
				expr = strings.TrimSpace(expr[1:])
			} else if !adjacent {
				return "", false
			}
		}
		if expr == "" {
			return "", false
		}
		end := 0
		if c := expr[0]; c == '"' || c == '\'' || c == '`' {
			k := strings.IndexByte(expr[1:], c)
			if k < 0 || strings.IndexByte(expr[1:k+1], '\\') >= 0 {
				return "", false // an escape that unescaped left is no letter of a name
			}
			out.WriteString(expr[1 : k+1])
			end = k + 2
		} else {
			for end < len(expr) && wordByte(expr[end]) {
				end++
			}
			lit, ok := f.literalOf(expr[:end])
			if !ok {
				return "", false
			}
			out.WriteString(lit)
		}
		expr = strings.TrimSpace(expr[end:])
	}
	return out.String(), out.Len() > 0
}

// literalOf is the string that a name holds.
func (f *flow) literalOf(name string) (string, bool) {
	if f.lang != langJS {
		name = strings.TrimPrefix(name, "$")
	}
	for _, sc := range f.scopes() {
		if lit, ok := f.lits[sc+name]; ok && name != "" {
			return lit, true
		}
	}
	return "", false
}

// noteAdded keeps the string that a name holds after a text is added to it, and reports whether the statement does that.
func (f *flow) noteAdded(text string) bool {
	m := addsText.FindStringSubmatch(text)
	if m == nil || m[2][0] != joinSign(f.lang) {
		return false
	}
	was, held := f.lits[f.key(m[1])]
	if more, ok := f.textOf(m[3]); ok && held && len(was)+len(more) <= maxSubstituted {
		f.noteLiteral(m[1], was+more)
	} else {
		delete(f.lits, f.key(m[1])) // what it holds is no string that is known
	}
	return true
}

// noteText keeps the string that a statement sets a name to, or adds to it.
func (f *flow) noteText(text string, targets []string, expr string, is bool) {
	if f.noteAdded(text) || !is || len(targets) != 1 {
		return
	}
	if lit, ok := f.textOf(expr); ok {
		f.noteLiteral(targets[0], lit)
	} else if isLiteral(strings.TrimSpace(expr)) {
		f.noteLiteral(targets[0], unquote(expr))
	}
}

// noteCallback keeps a parameter of a function that a statement that fetches holds.
func (f *flow) noteCallback(name string) {
	if f.callbacks == nil {
		f.callbacks = map[string]bool{}
	}
	f.callbacks[name] = true
}

// noteLiteral keeps the string that a name is set to. A function that stands before the assignment may use the name
// for a call, so a string that names a sink, a source or a module asks for another round.
func (f *flow) noteLiteral(name, lit string) {
	k := f.key(name)
	if f.lits[k] != lit && f.knows(lit) {
		f.changed = true
	}
	f.lits[k] = lit
}

// knows reports whether a string is a name that the rules know. PHP finds a function in any case.
func (f *flow) knows(name string) bool {
	return indirectNames[name] || (f.lang == langPHP && indirectNames[strings.ToLower(name)])
}

// namedBy is the name that a key stands for, when it is one that the rules know: the text of a string, or the string
// that a name holds.
func (f *flow) namedBy(text, name string) (string, bool) {
	if text == "" && name != "" {
		text, _ = f.literalOf(name)
	}
	return text, f.knows(text)
}

// replaceNamed writes each match of the expression again with fn, which is given the groups of the match and says
// whether it knows the name in them.
func replaceNamed(re *regexp.Regexp, s string, fn func(m []string) (string, bool)) string {
	found := re.FindAllStringSubmatchIndex(s, -1)
	if found == nil {
		return s
	}
	var out strings.Builder
	last := 0
	for _, loc := range found {
		m := make([]string, len(loc)/2)
		for i := range m {
			if loc[2*i] >= 0 {
				m[i] = s[loc[2*i]:loc[2*i+1]]
			}
		}
		if text, ok := fn(m); ok {
			out.WriteString(s[last:loc[0]])
			out.WriteString(text)
			last = loc[1]
		}
	}
	out.WriteString(s[last:])
	return out.String()
}

// rewriteIndirect writes the names that a statement gives indirectly as the names themselves. It runs after the
// module and the attribute that a statement names by a string are written out (rewrite).
func (f *flow) rewriteIndirect(s string) string {
	switch f.lang {
	case langPy, langJS:
		if strings.Contains(s, "import") || strings.Contains(s, "require") {
			s = replaceNamed(moduleByName, s, func(m []string) (string, bool) {
				lit, _ := f.literalOf(m[2])
				lit = strings.TrimPrefix(lit, "node:")
				return lit, flowMods[lit]
			})
		}
	}
	switch f.lang {
	case langPy:
		if strings.Contains(s, "getattr") {
			s = replaceNamed(getattrCall, s, func(m []string) (string, bool) {
				name, ok := f.namedBy(m[2], m[3])
				return m[1] + "." + name, ok
			})
		}
		if strings.Contains(s, "vars") || strings.Contains(s, "__dict__") {
			s = replaceNamed(moduleTable, s, func(m []string) (string, bool) {
				name, ok := f.namedBy(m[3]+m[5], m[4]+m[6])
				return m[1] + m[2] + "." + name, ok
			})
		}
	case langJS:
		if strings.Contains(s, "import") {
			s = importCall.ReplaceAllString(s, "$1$2")
		}
		if strings.Contains(s, "[") {
			for i := 0; i < 4 && strings.Contains(s, "+"); i++ {
				s = joinLiterals.ReplaceAllString(s, "'$2$3'")
			}
			s = replaceNamed(jsMember, s, func(m []string) (string, bool) {
				name, ok := f.namedBy(m[2], m[3])
				return m[1] + "." + name, ok
			})
		}
		if strings.Contains(s, "then") {
			f.moduleOfThen(s)
		}
	case langPHP:
		s = f.rewritePHP(s)
	}
	return s
}

// moduleOfThen notes the names that a then gives to a module that import() brings: import('child_process').then(cp =>
// cp.exec(x)), or ({ exec }) => exec(x).
func (f *flow) moduleOfThen(s string) {
	for _, m := range thenModule.FindAllStringSubmatch(s, -1) {
		if !flowMods[m[1]] {
			continue
		}
		if m[2] != "" {
			f.setAlias(m[2], m[1])
			continue
		}
		f.membersOf(m[3], m[1])
	}
}

func (f *flow) setAlias(name, to string) {
	if f.alias[name] != to {
		f.alias[name], f.changed = to, true
	}
}

// membersOf notes the names in the braces of a pattern, { a, b: c }, as the members of a module.
func (f *flow) membersOf(list, module string) {
	for _, item := range strings.Split(list, ",") {
		name, as, ok := strings.Cut(strings.TrimSpace(item), ":")
		if !ok {
			as = name
		}
		if as = strings.TrimSpace(as); bareName.MatchString(as) {
			f.setAlias(as, module+"."+strings.TrimSpace(name))
		}
	}
}

// rewritePHP writes the function that a string or a value names as the function: $f($x), 'system'($x), ('sys' .
// 'tem')($x), $$n($x) and call_user_func('system', $x).
func (f *flow) rewritePHP(s string) string {
	if !strings.Contains(s, "(") {
		return s
	}
	for i := 0; i < 5 && joinedByDot.MatchString(s); i++ {
		s = joinedByDot.ReplaceAllString(s, "'$1$2'")
	}
	s = replaceNamed(phpVarName, s, func(m []string) (string, bool) {
		if set := m[3] + m[4]; set != "" {
			return "$" + set, true
		}
		lit, ok := f.literalOf(m[1] + m[2])
		return "$" + lit, ok && simpleName.MatchString(lit)
	})
	s = replaceNamed(phpVarCall, s, func(m []string) (string, bool) {
		name, ok := f.namedBy("", m[1])
		return name + "(", ok
	})
	s = replaceNamed(phpTextCall, s, func(m []string) (string, bool) {
		return m[1] + m[2] + m[3] + "(", f.knows(m[2] + m[3])
	})
	if strings.Contains(s, "call_user_func") {
		s = replaceNamed(phpUserFunc, s, func(m []string) (string, bool) {
			name, ok := f.namedBy(m[1], m[2])
			return name + "(", ok
		})
	}
	return s
}

// runCommandStrings reads the commands that a statement writes between backquotes or the like, and gives the statement without them.
func (f *flow) runCommandStrings(s flowStmt, text string) string {
	text, commands := f.commandStrings(text)
	for _, c := range commands {
		f.shell(flowStmt{text: c, line: s.line, indent: s.indent}, langSh)
	}
	return text
}

// commandStrings writes the operators that run a string in a shell as calls, for PHP, Perl and Ruby: `cmd`, qx{cmd}
// and %x(cmd). A command that writes a download or a decoded value to its output, and gives it to no program that runs
// it, is a source; any other is a call of shellString, whose text is given back in commands to be read as a shell.
func (f *flow) commandStrings(s string) (text string, commands []string) {
	if f.lang != langPHP && f.lang != langPl && f.lang != langRb {
		return s, nil
	}
	if !strings.Contains(s, "`") && !strings.Contains(s, "qx") && !strings.Contains(s, "%x") && !strings.Contains(s, "shell_exec") {
		return s, nil
	}
	var out strings.Builder
	var q byte
	quotes := quoteEnds{text: s}
	last := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if q != 0 {
			switch c {
			case '\\':
				i++
			case q:
				q = 0
			}
			continue
		}
		open := -1 // where the quote of the command is
		call := false
		switch {
		case c == '"' || c == '\'':
			q = c
		case c == '`':
			open = i
		case (f.lang == langPl && c == 'q' && strings.HasPrefix(s[i:], "qx")) || (f.lang == langRb && c == '%' && strings.HasPrefix(s[i:], "%x")):
			if i > 0 && (wordByte(s[i-1]) || strings.IndexByte("$@%>:", s[i-1]) >= 0) {
				continue
			}
			for open = i + 2; f.lang == langPl && open < len(s) && s[open] == ' '; {
				open++
			}
			if open >= len(s) || wordByte(s[open]) || strings.IndexByte(" \t;,=)", s[open]) >= 0 {
				open = -1
			}
		case c == 's' && f.lang == langPHP && strings.HasPrefix(s[i:], "shell_exec") && (i == 0 || !wordByte(s[i-1])):
			k := i + len("shell_exec")
			for k < len(s) && (s[k] == ' ' || s[k] == '(') {
				k++
			}
			if k < len(s) && (s[k] == '"' || s[k] == '\'') {
				open, call = k, true
			}
		}
		if open < 0 {
			continue
		}
		end := quotes.of(open)
		if end < 0 {
			continue
		}
		body := s[open+1 : end]
		after := end + 1
		source := f.sourceCommand(body)
		if call {
			for after < len(s) && s[after] == ' ' {
				after++
			}
			if source == "" || after >= len(s) || s[after] != ')' {
				i = end
				continue
			}
			after++
		}
		out.WriteString(s[last:i])
		if source != "" {
			out.WriteString(source + "()")
		} else {
			out.WriteString(shellString + "(`" + f.valuesInBraces(strings.ReplaceAll(body, "`", " ")) + "`)")
			commands = append(commands, rubyValue.ReplaceAllString(body, "$$$1"))
		}
		last = after
		i = after - 1
	}
	if last == 0 {
		return s, nil
	}
	out.WriteString(s[last:])
	return out.String(), commands
}

// quoteEnds finds where the quotes of a statement close. The brackets of a kind are matched once, for all of the
// quotes that open with one: a text of openings that nothing closes is not read again for each.
type quoteEnds struct {
	text   string
	closed map[byte]map[int]int // an opening bracket -> where each of its kind is, and where that one closes
}

// of is where the quote that opens at a byte closes, or -1. A bracket closes with its other half, and any other sign with itself.
func (q *quoteEnds) of(at int) int {
	open := q.text[at]
	k := strings.IndexByte("([{<", open)
	if k < 0 {
		for i := at + 1; i < len(q.text); i++ {
			switch q.text[i] {
			case '\\':
				i++
			case open:
				return i
			}
		}
		return -1
	}
	if q.closed[open] == nil {
		if q.closed == nil {
			q.closed = map[byte]map[int]int{}
		}
		q.closed[open] = matching(q.text, open, ")]}>"[k])
	}
	if end, ok := q.closed[open][at]; ok {
		return end
	}
	return -1
}

// matching gives, for each bracket of a kind that closes, where it does.
func matching(s string, open, closes byte) map[int]int {
	ends := map[int]int{}
	var opened []int
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case open:
			opened = append(opened, i)
		case closes:
			if n := len(opened); n > 0 {
				ends[opened[n-1]], opened = i, opened[:n-1]
			}
		}
	}
	return ends
}

// sourceCommand is the name of a source of the language that a command stands for whose output is a download or a
// decoded value, or nothing.
func (f *flow) sourceCommand(command string) string {
	command = quietRedirect.ReplaceAllString(command, " ")
	if savesOutput.MatchString(command) || pipeRun([]byte(command)) != nil {
		return ""
	}
	segs := shellSegments(command, langSh)
	if len(segs) == 0 {
		return ""
	}
	if cmd, _ := shellCommand(segs[0].text, langSh); interpreter(cmd) || strings.HasPrefix(cmd, "$") || strings.HasPrefix(cmd, "#") {
		return ""
	}
	plain := plainShell(command, langSh)
	switch {
	case shellSource.MatchString(plain) || urlFetch.MatchString(command):
		return map[flowLang]string{langPHP: "curl_exec", langPl: "LWP::get", langRb: "URI.open"}[f.lang]
	case shellDecoder.MatchString(plain):
		return "decode_base64"
	}
	return ""
}

// valuesInBraces writes the names of a string that the language puts their value in as {$name}, which is how the
// rules read a value in a template.
func (f *flow) valuesInBraces(s string) string {
	if f.lang == langRb {
		return strings.ReplaceAll(s, "#{", "{")
	}
	var out strings.Builder
	for i := 0; i < len(s); i++ {
		if n := valueName(s, i); n > 0 && (i == 0 || s[i-1] != '{') {
			out.WriteString("{" + s[i:i+n] + "}")
			i += n - 1
			continue
		}
		out.WriteByte(s[i])
	}
	return out.String()
}

// valueName is the length of the $name at s[i], or 0.
func valueName(s string, i int) int {
	if s[i] != '$' || i+1 >= len(s) || !wordStart(s[i+1]) || s[i+1] == '$' {
		return 0
	}
	n := 2
	for i+n < len(s) && wordByte(s[i+n]) && s[i+n] != '$' {
		n++
	}
	return n
}

// mask is maskStrings, which keeps in PHP and Perl the names that a string in double quotes puts the value of.
func (f *flow) mask(s string) string {
	if f.lang == langJS {
		return maskJS(s)
	}
	masked := maskStrings(s)
	if (f.lang != langPHP && f.lang != langPl) || !strings.Contains(s, "$") || len(masked) != len(s) {
		return masked
	}
	b := []byte(masked)
	var q byte
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case q != '\'' && c == '\\':
			i++
		case q == '\'' && c == '\\' && i+1 < len(s):
			i++
		case q != 0 && c == q:
			q = 0
		case q == 0 && (c == '"' || c == '\'' || c == '`'):
			q = c
		case q == '"' || q == '`':
			if n := valueName(s, i); n > 0 {
				copy(b[i:], s[i:i+n])
				i += n - 1
			}
		}
	}
	return string(b)
}

// names is the expression of the names of a language. The dot of PHP and Perl joins two strings and is no part of a
// name: $o.system($x) is a call of system.
func (f *flow) names() *regexp.Regexp {
	switch f.lang {
	case langPHP, langPl:
		return flowNamesColon
	case langPS:
		return flowNamesPS
	}
	return flowNames
}

// namesSink reports whether one of the arguments of a call names a function that runs text.
func (f *flow) namesSink(args []string) bool {
	for _, a := range args {
		name, ok := f.textOf(a)
		if f.lang == langPHP {
			name = strings.ToLower(strings.TrimLeft(name, "\\"))
		}
		if ok && (bareSinks[f.lang][name] == runsText || flowSinks["Kernel."+name] == runsText && f.lang == langRb) {
			return true
		}
	}
	return false
}

// restOfCall is the arguments of a call from at on, which is after its first one, to the bracket that closes it.
func restOfCall(expr, masked string, at int) []string {
	stop := min(len(expr), at+maxCallBytes)
	var args []string
	for {
		end := valueEnd(masked[:stop], at)
		args = append(args, expr[at:end])
		if end >= stop || masked[end] != ',' || len(args) == maxCallArgs {
			return args
		}
		at = end + 1
	}
}

// pipeOpeners are the calls that start a program and give back a name to write to its input.
var pipeOpeners = map[string]bool{"popen": true, "IO.popen": true, "os.popen": true}

var (
	perlOpen   = regexp.MustCompile(`\bopen\s*\(?\s*(?:(?:my|our|local)\s+)?\$?([A-Za-z_]\w*)\s*,\s*`)
	blockParam = regexp.MustCompile(`(?:\bdo|\{)\s*\|\s*([A-Za-z_]\w*)\s*\|`)
	// pipeWrites are the writes to a name that holds an open program: the name is the first group that is set.
	pipeWrites = map[flowLang]*regexp.Regexp{
		langPHP: regexp.MustCompile(`\b(?:fwrite|fputs)\s*\(\s*\$([A-Za-z_]\w*)\s*,`),
		langPl:  regexp.MustCompile(`\b(?:printf?|say)\b\s*\(?\s*(?:\{\s*\$?([A-Za-z_]\w*)\s*\}|\$?([A-Za-z_]\w*)\s+[^\s,;=.)])|\bsyswrite\s*\(?\s*\$?([A-Za-z_]\w*)\s*,|\$([A-Za-z_]\w*)\s*->\s*(?:printf?|say|syswrite|write)\b`),
		langRb:  regexp.MustCompile(`\b([A-Za-z_]\w*)\s*(?:\.\s*(?:write|puts|print|syswrite)\b|<<)`),
		langPy:  regexp.MustCompile(`\b([A-Za-z_]\w*)\s*\.\s*(?:write|writelines)\s*\(`),
	}
)

// feedsPipe reads a shell or another interpreter that a pipe is opened to, and what is written to the pipe:
// open(P, '| sh') and print P $x of Perl, popen('sh', 'w') and fwrite of PHP, IO.popen of Ruby and os.popen of Python.
func (f *flow) feedsPipe(s flowStmt, targets []string, expr, masked string, info exprInfo) {
	feeds := func(name string) {
		if k := f.key(name); name != "" && !f.feeds[k] {
			f.feeds[k], f.changed = true, true
		}
	}
	if f.lang == langPl {
		for _, m := range perlOpen.FindAllStringSubmatchIndex(expr, -1) {
			args := restOfCall(expr, masked, m[1])
			mode := strings.TrimSpace(unquote(flowLiteral.FindString(args[0]))) // "| sh" or die
			if strings.Contains(mode, "|") {
				if t := f.scan(f.mask(strings.Join(args, ",")), "").from; t > fromNothing {
					f.hitAs(s, t, false) // open(P, "$x |") runs the value
				}
			}
			program := strings.TrimPrefix(mode, "|")
			if len(args) > 1 && (mode == "|-" || mode == "|") {
				program = strings.Join(args[1:], " ")
			} else if program == mode {
				continue
			}
			words := strings.Fields(program)
			for i := range words {
				words[i] = strings.Trim(words[i], "\"'")
			}
			if readsOwnInput(words) {
				feeds(expr[m[2]:m[3]])
			}
		}
	}
	for _, k := range info.sinks {
		if !pipeOpeners[k.canon] {
			continue
		}
		args := callArgs(expr, masked, k.end)
		if len(args) == 0 || !readsOwnInput(commandWords(args[:1])) {
			continue
		}
		for _, t := range targets {
			feeds(t)
		}
		if m := blockParam.FindStringSubmatch(expr[k.end:min(len(expr), k.end+maxCallBytes)]); m != nil {
			feeds(m[1])
		}
		if info.from > fromNothing {
			f.hitAs(s, info.from, false) // os.popen('sh', 'w').write(x)
		}
	}
	if len(f.feeds) == 0 || pipeWrites[f.lang] == nil || info.from == fromNothing {
		return
	}
	for _, m := range pipeWrites[f.lang].FindAllStringSubmatch(masked, -1) {
		if f.feedsHeld(strings.Join(m[1:], "")) {
			f.hitAs(s, info.from, false)
		}
	}
}

// runsOwn says what a call runs that names its function by an argument, runs one argument only, or loads a file.
func (f *flow) runsOwn(k flowTok, expr, masked string, info exprInfo) (from taint, param, ok bool) {
	if k.kind == runsCommand || (k.kind == runsText && k.canon != shellString && !pipeOpeners[k.canon]) {
		return fromNothing, false, false
	}
	args, _, cut := callArgsEnd(expr, masked, k.end)
	if cut || len(args) == 0 {
		if f.lang == langJS && len(args) == 0 {
			return fromNothing, false, true // the name of a call that is not made, as in typeof require
		}
		if f.lang == langJS || k.kind == runsText {
			return fromNothing, false, false
		}
		if args = restOfCall(expr, masked, k.end); k.kind != runsNamed { // send :eval, x
			args = args[:1] // include 'a.php'
		}
	}
	given := func(list []string) (taint, bool) {
		text := strings.Join(list, ",")
		if f.cutBudget -= len(text); f.cutBudget < 0 {
			return info.from, info.param // calls inside of calls: each is judged by all that the statement holds
		}
		in := f.scan(f.mask(text), text)
		return in.from, in.param
	}
	switch k.kind {
	case runsText: // a command in the backtick operator, and a program that a pipe is opened to
		from, param = given(args)
		return from, param, true
	case runsNamed:
		if f.namesSink(args) {
			return info.from, info.param, true
		}
		return fromNothing, false, true
	case runsFirst:
		first := strings.TrimSpace(args[0])
		if len(expr) > longStatement || strings.Contains(first, "=>") || strings.HasPrefix(first, "function") || f.callbacks[first] {
			return fromNothing, false, true // a function that is called later
		}
		from, param = given(args[:1])
		return from, param, true
	case runsPattern:
		if len(args) < 2 || !pregEval.MatchString(strings.TrimSpace(args[0])) {
			return fromNothing, false, true
		}
		from, param = given(args[1:2])
		return from, param, true
	case runsFile:
		if f.lang != langPHP && f.lang != langJS {
			return fromNothing, false, false
		}
		from, param = given(args)
		text := strings.Join(args, ",")
		from = max(from, f.pathIn(text, f.mask(text)))
		if first := strings.ToLower(strings.TrimLeft(strings.TrimSpace(args[0]), "\"'`")); f.lang == langPHP && webAddress(args[0]) {
			from = max(from, fromNetwork)
		} else if strings.HasPrefix(first, "data:") && strings.Contains(first, ";base64,") {
			from = max(from, fromDecode)
		}
		return from, param, true
	}
	return fromNothing, false, false
}

// hintedNames reports whether a text spells a letter of a name in a way that the words of mayFlow do not show.
func hintedNames(b []byte) bool {
	return bytes.Contains(b, []byte(`\x`)) || bytes.Contains(b, []byte("\xef\xbd")) || bytes.Contains(b, []byte("\xf0\x9d"))
}
