package detector

import (
	"encoding/base64"
	"html"
	"io/fs"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"
)

// The rule set knows a command after a separator from lists of attack strings
// and program names, and most of its Unix rules are off in a tool call. This
// file reads the form instead. A program that builds a command line from a
// value runs what the value adds when the value ends the word it was put in (a
// separator, a line break, `$(`, a backtick) and goes on with something a
// shell would run. Both have to be there: `;` alone is punctuation, and a
// command alone (`id`, `ls -la`) is a word or a command line, not an
// injection.
//
// The value is read as a shell reads it, once for each place it can land in
// (bare, inside '...', inside "...") and once more for each encoding on it.
// Prose uses the same characters, so what follows the separator must have the
// arguments of a command and not the words of a sentence, and a text of many
// words or lines is left alone unless the argument is one that holds a single
// name, such as a host or a path (scalarArg).

// injection reports whether v adds a command to a command line it is put into.
// arg is the name of the tool argument v is the value of, or "" for a prompt, a
// reply or a tool result.
func injection(v, arg string) bool {
	if arg != "" && !sinkArg(arg) && !documentArgs[lastName(arg)] {
		if inner, ok := decoded64(v); ok && (commandLine(inner) || injection(inner, arg)) {
			return true
		}
	}
	if (hostArg[lastName(arg)] || hostArg[fieldKey(arg)]) && commandLine(v) {
		return true
	}
	if !strings.ContainsAny(v, ";|&$`\n\r%\\><") && !strings.HasPrefix(strings.TrimSpace(v), "-") {
		return false
	}
	call := arg != ""
	if call && (sinkArg(arg) || documentArgs[lastName(arg)]) || !call && (len(v) > maxPromptValue || strings.ContainsAny(strings.TrimSpace(v), "\r\n")) {
		return false
	}
	r := reader{call: call, scalar: call && scalarArg(arg), breaks: call, query: call && queryArg.MatchString(lastName(arg))}
	if call && optionRuns.MatchString(v) {
		return true
	}
	if call && !r.scalar && textLines(v) > maxValueLines {
		return false
	}
	for _, reading := range readings(v) {
		r.v, r.text = reading, layoutOf(reading)
		for _, quote := range []byte{0, '\'', '"'} {
			if (quote == 0 || strings.IndexByte(reading, quote) >= 0) && r.read(quote) {
				return true
			}
		}
		r.breaks, r.encoded = true, true // a line break somebody encoded is not layout
	}
	return false
}

const (
	maxPromptValue = 512 // a longer prompt is a text
	maxValueLines  = 3   // a longer value is a document
	maxProse       = 3   // words before a command that still are a value
	maxWords       = 12  // words of one command that are read
)

var (
	percentCode = regexp.MustCompile(`%[0-9a-fA-F]{2}`)
	reference   = regexp.MustCompile(`(?i)&#(?:\d{2,5}|x[0-9a-f]{2,4});`)
	plusSpaces  = regexp.MustCompile(`^\+|[;|&]\w*\+|\+[;|&]`)
	escapeCode  = regexp.MustCompile(`\\(?:[nrt$` + "`" + `]|x[0-9a-fA-F]{2}|u00[0-9a-fA-F]{2}|0[0-7]{2,3})`)
	queryArg    = regexp.MustCompile(`(?:query|search|filter|expression|expr|spl|kql|logql|jq)$`)
	// optionRuns is an option of a common tool that names a program to run.
	optionRuns = regexp.MustCompile(`(?i)^\s*-{1,2}(?:o\s*proxycommand|upload-pack|receive-pack|checkpoint-action|use-compress-program|to-command|use-askpass|rsh)\s*=?\s*\S`)
	// writesFile is a redirection to a place on the host, at the end.
	writesFile = regexp.MustCompile(`^[^<>]*?>{1,2}\s*/(?:etc|var|root|home|usr|tmp|opt|srv|www|dev)/[\w./*-]+\s*;?\s*$`)
)

// base64Text is a value that is nothing but base64, also behind the word an
// HTTP header has before it.
var base64Text = regexp.MustCompile(`^\s*(?:(?i:basic)\s+)?([A-Za-z0-9+/_-]{6,}={0,2})\s*$`)

// decoded64 returns the text that v is the base64 of. A name or a hash of the
// same letters decodes to bytes that are no text.
func decoded64(v string) (string, bool) {
	m := base64Text.FindStringSubmatch(v)
	if m == nil {
		return "", false
	}
	b, err := base64.RawStdEncoding.DecodeString(strings.NewReplacer("-", "+", "_", "/").Replace(strings.TrimRight(m[1], "=")))
	if err != nil || slices.ContainsFunc(b, func(c byte) bool { return c > 0x7e || c < ' ' && c != '\n' && c != '\r' && c != '\t' }) {
		return "", false
	}
	return string(b), true
}

// commandLine reports whether v is nothing but one command: a known program
// with the arguments of a command. It is no injection by its form, so it counts
// only where a command has no business: in an encoding, or where a tool takes
// the name of a host (hostArg).
func commandLine(v string) bool {
	v = strings.TrimSpace(v)
	ws, _ := words(v, 0)
	if len(ws) < 2 || !isProgram(ws[0].program()) || strings.ContainsAny(v, "\n\r") ||
		englishPrograms[ws[0].program()] && !option.MatchString(ws[1].text) && !address.MatchString(ws[1].text) {
		return false
	}
	return reader{v: v, call: true, scalar: true, text: layoutOf(v)}.runs(command{op: ";", words: ws, to: len(v)})
}

// readings returns v and what it says once each layer of encoding is taken
// off: percent codes, twice, the character references of HTML, and the escapes of a
// string literal.
func readings(v string) []string {
	out := []string{v}
	last := v
	for range 2 {
		if !percentCode.MatchString(last) && !(!strings.Contains(last, " ") && plusSpaces.MatchString(last)) {
			break
		}
		last = percentCode.ReplaceAllStringFunc(strings.ReplaceAll(last, "+", " "), func(c string) string {
			s, err := url.PathUnescape(c)
			if err != nil {
				return c
			}
			return s
		})
		out = append(out, last)
	}
	if reference.MatchString(last) {
		last = html.UnescapeString(last)
		out = append(out, last)
	}
	if escapeCode.MatchString(last) {
		out = append(out, unescape(last))
	}
	return out
}

func unescape(v string) string {
	return escapeCode.ReplaceAllStringFunc(v, func(c string) string {
		switch c[1] {
		case 'n', 'r':
			return "\n"
		case 't':
			return "\t"
		case '$', '`':
			return c[1:]
		}
		digits, base := strings.TrimLeft(c[1:], "xu"), 16
		if c[1] == '0' {
			base = 8
		}
		n, err := strconv.ParseUint(digits, base, 32)
		if err != nil || n == 0 || n > 0x7f {
			return c
		}
		return string(rune(n))
	})
}

// textLines counts the lines of v that are not blank, up to a few.
func textLines(v string) int {
	n := 0
	for l := range strings.Lines(v) {
		if strings.TrimSpace(l) != "" {
			if n++; n > maxValueLines {
				break
			}
		}
	}
	return n
}

// reader reads one value in one encoding.
type reader struct {
	v            string
	call, scalar bool
	breaks       bool // a line break ends a command
	encoded      bool // v was decoded
	query        bool // the argument is a query, whose language can have pipes
	text         layout
}

// layout is where the prose of a value stands, found once: a value can have
// many separators.
type layout struct {
	starts, ends []int // of the words of a sentence, the first maxProse+1 and the last two
	first        int   // the first byte that is not white space
	bracket      int   // the first opening bracket
	query        int   // the first ? or =
}

func layoutOf(v string) layout {
	l := layout{first: len(v), bracket: len(v), query: len(v)}
	if i := strings.IndexFunc(v, func(c rune) bool { return !unicode.IsSpace(c) }); i >= 0 {
		l.first = i
	}
	if i := strings.IndexByte(v, '('); i >= 0 {
		l.bracket = i
	}
	if i := strings.IndexAny(v, "?="); i >= 0 {
		l.query = i
	}
	at := 0
	for w := range strings.FieldsSeq(v) {
		at += strings.Index(v[at:], w)
		if plainWord.MatchString(strings.Trim(w, ".,:!?()\"'`")) {
			if len(l.ends) <= maxProse {
				l.ends = append(l.ends, at+len(w))
			}
			if l.starts = append(l.starts, at); len(l.starts) > 2 {
				l.starts = l.starts[1:]
			}
		}
		at += len(w)
	}
	return l
}

// before and after count the words of a sentence on each side of a place, up
// to a few.
func (l layout) before(i int) int {
	n := 0
	for _, end := range l.ends {
		if end <= i {
			n++
		}
	}
	return n
}

func (l layout) after(i int) int {
	n := 0
	for _, start := range l.starts {
		if start >= i {
			n++
		}
	}
	return n
}

// read reads the value as the rest of a command line whose quote was open
// where the value begins. Every byte is looked at once here and at most twice
// in words, whose pieces end where the next command can begin.
func (r reader) read(quote byte) bool {
	v := r.v
	assigned := false
	if r.call && quote == 0 && writesFile.MatchString(standard.ReplaceAllString(v, "_")) && r.isValue(strings.IndexByte(v, '>')) {
		return true
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		op := ""
		switch {
		case c == '\\' && i+1 < len(v) && quote != '\'':
			i++ // what follows is not syntax
			continue
		case c == quote:
			quote = 0
			continue
		case quote == 0 && (c == '\'' || c == '"'):
			quote = c
			continue
		case quote == '\'':
			continue
		case c == '`', c == '$' && strings.HasPrefix(v[i:], "$("):
			op = v[i : i+1]
		case quote == 0 && strings.IndexByte(";|&", c) >= 0, quote == 0 && r.breaks && (c == '\n' || c == '\r'),
			quote == 0 && (c == '<' || c == '>') && strings.HasPrefix(v[i+1:], "("):
			op = v[i : i+1]
			if strings.HasPrefix(v[i+1:], op) && (c == '&' || c == '|') {
				op = v[i : i+2]
			}
		default:
			continue
		}
		next := i + len(op)
		for next < len(v) && (strings.IndexByte("({!@ \t", v[next]) >= 0 || strings.IndexByte(";|&\n\r", v[next]) >= 0 && r.breaksAt(next)) {
			if v[next] == '{' && !strings.HasPrefix(v[next+1:], " ") {
				break // a list in braces: {cat,/etc/passwd}
			}
			next++
		}
		ws, end := words(v, next)
		c2 := command{op: op, words: ws, from: i, to: end, spaced: next > i+len(op), assigned: assigned}
		if end < len(v) {
			c2.end = v[end]
		}
		assigned = assigned || len(ws) > 0 && assignment.MatchString(ws[0].text)
		if r.runs(c2) {
			return true
		}
		// A closing backtick opens nothing.
		if op == "`" && c2.end == '`' {
			i = end
			continue
		}
		i = next - 1 // the quotes of the command's words are read here too
	}
	return false
}

func (r reader) breaksAt(i int) bool { return r.v[i] != '\n' && r.v[i] != '\r' || r.breaks }

// isValue reports whether the first n bytes can be the value a program asked
// for, and not a sentence.
func (r reader) isValue(n int) bool {
	if r.scalar {
		return true
	}
	if !r.call {
		// A prompt: at most one word, and not a command line itself.
		before := strings.TrimLeft(r.v[:n], "'\") \t")
		ws, end := words(before, 0)
		return len(ws) == 0 || len(ws) == 1 && end >= len(before) && !infoPrograms[ws[0].program()]
	}
	return r.text.before(n) <= maxProse
}

// word is one word of a command as the shell sees it.
type word struct {
	raw, text string
	quoted    bool // a quote opens it
}

// words reads the command that starts at i: its words, without quotes and
// escapes, and where it ends.
func words(v string, i int) ([]word, int) {
	var out []word
	var text strings.Builder
	start, quote := -1, byte(0)
	flush := func(end int) {
		if start >= 0 {
			out = append(out, word{raw: v[start:end], text: text.String(), quoted: v[start] == '\'' || v[start] == '"'})
			start = -1
			text.Reset()
		}
	}
	for ; i < len(v) && len(out) < maxWords; i++ {
		c := v[i]
		if quote != 0 {
			switch {
			case c == quote:
				quote = 0
			case c == '`' || c == '$' && strings.HasPrefix(v[i:], "$("):
				if quote == '"' {
					text.WriteByte('$')
					flush(i)
					return split(out), i
				}
				text.WriteByte(c)
			default:
				text.WriteByte(c)
			}
			continue
		}
		if n := fieldSeparator(v[i:]); n > 0 {
			flush(i)
			i += n - 1
			continue
		}
		switch c {
		case ' ', '\t':
			flush(i)
			continue
		case ';', '|', '&', '\n', '\r', '`', ')':
			flush(i)
			return split(out), i
		case '(':
			if start >= 0 {
				text.WriteByte('(') // a call: print(
			}
			flush(i)
			return split(out), i
		case '#':
			if start < 0 {
				return split(out), i
			}
		case '<', '>':
			flush(i)
			for i+1 < len(v) && strings.IndexByte("<>& ", v[i+1]) >= 0 {
				i++
			}
			start = i
			text.WriteByte('>')
			continue
		case '$':
			if strings.HasPrefix(v[i:], "$(") {
				if start < 0 {
					start = i
				}
				text.WriteByte('$')
				flush(i)
				return split(out), i
			}
			if i+1 < len(v) && strings.IndexByte("'\"@*123456789", v[i+1]) >= 0 {
				if start < 0 {
					start = i
				}
				if v[i+1] != '\'' && v[i+1] != '"' {
					i++ // expands to nothing
				} else if v[i+1] == '\'' {
					// $'...' writes its characters as escapes.
					if n := strings.IndexByte(v[i+2:], '\''); n >= 0 {
						text.WriteString(unescape(v[i+2 : i+2+n]))
						i += n + 2
					}
				}
				continue
			}
		}
		if start < 0 {
			start = i
		}
		switch c {
		case '\'', '"':
			quote = c
		case '^':
			// cmd.exe's escape
		case '\\':
			// An escape hides a letter from a filter; in a Windows path it
			// stands between two names.
			if i+1 < len(v) && !strings.ContainsAny(v[start:i], `:\%`) && i > start && isLetter(v[i+1]) {
				continue
			}
			text.WriteByte(c)
		default:
			text.WriteByte(c)
		}
	}
	flush(min(i, len(v)))
	return split(out), i
}

// fieldSeparator is the length of a variable that stands for a space.
func fieldSeparator(v string) int {
	if v[0] != '$' || !strings.HasPrefix(v, "$IFS") && !strings.HasPrefix(v, "${IFS") {
		return 0
	}
	n := len("$IFS")
	if v[1] == '{' {
		end := strings.IndexByte(v[:min(len(v), 32)], '}')
		if end < 0 {
			return 0
		}
		n = end + 1
	}
	if n+1 < len(v) && v[n] == '$' && v[n+1] >= '0' && v[n+1] <= '9' {
		n += 2
	}
	return n
}

// split opens a list in braces, which the shell reads as words:
// {cat,/etc/passwd}.
func split(ws []word) []word {
	if len(ws) == 0 {
		return ws
	}
	inner, ok := strings.CutPrefix(ws[0].text, "{")
	if !ok || !strings.Contains(inner, ",") {
		return ws
	}
	var out []word
	for part := range strings.SplitSeq(strings.TrimRight(inner, "}"), ",") {
		if part != "" {
			out = append(out, word{raw: part, text: part})
		}
	}
	return append(out, ws[1:]...)
}

func isLetter(c byte) bool { return c|0x20 >= 'a' && c|0x20 <= 'z' }

// program is the name of the program a word runs, without its folder.
func (w word) program() string {
	name := strings.ToLower(w.text)
	name = path.Base(strings.ReplaceAll(name, `\`, "/"))
	for _, ext := range []string{".exe", ".com", ".bat", ".cmd"} {
		name = strings.TrimSuffix(name, ext)
	}
	return name
}

// command is what stands after a separator, and what is around it.
type command struct {
	op       string // the separator
	spaced   bool   // white space follows it
	words    []word
	from, to int  // where the separator and the end of the command are
	end      byte // what ends the command, 0 at the end of the value
	assigned bool // the value set a variable before
}

var (
	assignment = regexp.MustCompile(`^[A-Za-z_]\w*=`)
	variable   = regexp.MustCompile(`^(?:\$\{?[A-Za-z_]\w*\}?|%[A-Za-z_]\w*%)$`)
	// slicedVariable takes letters out of a variable to build a name.
	slicedVariable = regexp.MustCompile(`^(?:\$\{\w+[:#%/^,@]|%\w+:~|\$(?:SHELL|BASH|0)\b|\$\{(?:SHELL|BASH|0)\}|%COMSPEC%)`)
	// wildcardPath is a program's path with letters left out: /???/c?t.
	wildcardPath = regexp.MustCompile(`^/(?:[\w./?*\[\]-]*[?\[]|(?:usr/|s?bin/)[\w./-]*\*)[\w./?*\[\]-]*$`)
	programPath  = regexp.MustCompile(`(?i)^(?:/(?:[\w.-]+/)*s?bin/[\w.+-]+|(?:\.{1,2}|/tmp|/var/tmp|/dev/shm)/[\w./+-]+|"?[a-z]:\\.*\.(?:exe|bat|cmd|com|ps1)|(?:[\w./-]+)\.(?:sh|ps1))$`)
	cmdlet       = regexp.MustCompile(`^(?:add|clear|copy|export|get|import|invoke|move|new|out|read|remove|rename|resolve|restart|select|set|start|stop|test|write)-[a-z]{3,}$`)
	identifier   = regexp.MustCompile(`^[a-z][a-z0-9_.+-]+$`)
	plainWord    = regexp.MustCompile(`^[\pL][\pL'’-]*$`)
	option       = regexp.MustCompile(`^-{1,2}[A-Za-z][\w-]*(?:=.*)?$|^-[A-Za-z0-9]`)
	longPath     = regexp.MustCompile(`^~?/(?:[\w.*?$@+-]+/|(?:etc|tmp|bin|usr|var|home|root|dev|proc|opt|mnt|srv|sys)\b)|^[A-Za-z]:(?:[\\/]|$)|^/(?:[A-Za-z?]|add|all|delete)$|^\.{1,2}/|^\\\\|^%\w+%`)
	shortPath    = regexp.MustCompile(`^/[\w.*?-]*$`)
	address      = regexp.MustCompile(`(?:^|[:@=])\d{1,3}(?:\.\d{1,3}){3}|://|^localhost\b|^[\w.-]+@[\w-]+\.\w`)
	dotted       = regexp.MustCompile(`^[\w*?-]+(?:\.[\w*?-]+)+(?:[:/].*)?$`)
	glob         = regexp.MustCompile(`^[\w./-]*\*[\w.*/-]*$`)
	number       = regexp.MustCompile(`^\d+(?:\.\d+)*[smhd]?$`)
)

// runs reports whether c is a command that a shell would run because of the
// value.
func (r reader) runs(c command) bool {
	ws := c.words
	for len(ws) > 1 && (wrappers[strings.ToLower(ws[0].text)] || assignment.MatchString(ws[0].text)) {
		c.assigned = c.assigned || assignment.MatchString(ws[0].text)
		for ws = ws[1:]; len(ws) > 1 && strings.HasPrefix(ws[0].text, "-"); {
			ws = ws[1:]
		}
	}
	if len(ws) == 0 || assignment.MatchString(ws[0].text) || !r.isValue(c.from) {
		return false
	}
	if (c.op == "`" || c.op == "$") && !r.scalar && r.text.before(c.from)+r.text.after(c.to) > 1 {
		return false // code inside a sentence
	}
	w, args := ws[0], ws[1:]
	if c.op == "$" && strings.HasPrefix(w.text, ">/") {
		return true // $(</etc/passwd)
	}
	if strings.HasSuffix(w.text, "(") {
		name := strings.TrimSuffix(strings.ToLower(w.text), "(")
		return name == "iex" || name == "invoke-expression"
	}
	switch {
	case slicedVariable.MatchString(w.text), variable.MatchString(w.text) && c.assigned,
		wildcardPath.MatchString(w.text) && strings.Count(w.text, "/") > 1:
		return true
	case programPath.MatchString(w.text) && !strings.Contains(w.text, "://"):
		return true
	case cmdlet.MatchString(strings.ToLower(w.text)):
		return true
	}
	name := w.program()
	known := isProgram(name)
	if known && strings.ContainsAny(w.raw, `'"\^$`) && !w.quoted && name != strings.ToLower(w.raw) && !strings.ContainsAny(w.text, `/\`) {
		return true // a name with quotes or escapes inside it
	}
	// `salt & pepper`, `name|id`: two names with a mark between them.
	list := false
	if c.from < 64 && !r.scalar && len(ws) == len(c.words) {
		before := strings.TrimSpace(r.v[:c.from])
		list = len(before) > 1 && plainWord.MatchString(before[strings.LastIndexAny(before, " \t")+1:])
	}
	if len(args) == 0 {
		alone := infoPrograms[name] || known && !englishPrograms[name] && c.from <= r.text.first
		return alone && !r.names(c, list && !unmistakable[name])
	}
	if len(args) >= maxWords-1 {
		args = args[:maxWords-2]
	}
	strong, plain := 0, 0
	first := -1 // the first argument that only a command has
	for i, a := range args {
		switch {
		case a.isArgument(i == len(args)-1), a.text == "/" && i+1 < len(args) && option.MatchString(args[i+1].text):
			if strong++; first < 0 {
				first = i
			}
		case strings.IndexFunc(a.text, unicode.IsLetter) >= 0:
			plain++
		}
	}
	switch {
	case !known:
		// A program nobody listed: its options say what it is.
		return identifier.MatchString(name) && len(args) > 0 && option.MatchString(args[0].text) && !args[0].quoted && plain <= strong
	case r.query && c.op == "|" && englishPrograms[name]:
		return false // `index=web | head 10`
	case first == 0:
		return plain <= strong+1
	case numberPrograms[name] && number.MatchString(args[0].text):
		return plain == 0
	case strings.HasPrefix(name, "net") && netVerb.MatchString(args[0].text):
		return true
	case englishPrograms[name]:
		return false
	case first == 1 || first == 2 && strong > 1:
		return plain <= strong+1
	}
	return plainPrograms[name] && !(list && namedThings[name]) && len(args) <= 2 && plain+strong > 0
}

// names reports whether a bare program name after a separator is one of a list
// of names: a cell of a table, the fields of a query, two words.
func (r reader) names(c command, list bool) bool {
	switch {
	case c.op == "`" || c.op == "$" || c.op == "&&" || c.op == "||":
		return false
	case list:
		return true
	case c.op == "|":
		return c.end == ')' || c.end == '|' && (c.from <= r.text.first || c.from > r.text.bracket)
	case c.op == "&":
		return !c.spaced && c.from > r.text.query
	}
	// A line of names needs more than a line break before it.
	return (c.op == "\n" || c.op == "\r") && c.end == 0 && !r.encoded
}

// isArgument reports whether a word is one that a command has and a sentence
// has not.
func (w word) isArgument(last bool) bool {
	t := w.text
	if w.quoted || strings.HasPrefix(t, ">") || strings.HasPrefix(t, "$") {
		return true
	}
	t = strings.TrimRight(t, ".,!?:;'\"")
	return option.MatchString(t) || glob.MatchString(t) || longPath.MatchString(t) || last && shortPath.MatchString(w.text) || address.MatchString(t) || dotted.MatchString(t) && !number.MatchString(t)
}

// sinkArg reports whether a tool declares the argument as a command line or a
// program: there a separator is syntax, and the guard reads what it does.
func sinkArg(name string) bool {
	last := lastName(name)
	if commandArgs[last] || strings.HasSuffix(name, "]") && last == "args" {
		return true
	}
	for _, s := range []string{"command", "commands", "cmd", "script", "scripts", "code", "source", "snippet", "run", "exec", "entrypoint"} {
		if strings.HasSuffix(last, s) {
			return true
		}
	}
	return false
}

// documentArgs hold the text of a file or a part of it, where a line of a
// script or of a build file is ordinary.
var documentArgs = set("content contents filecontent filecontents filetext newstring oldstring newstr oldstr newtext oldtext edits patch diff")

// scalarArg reports whether the argument holds one name: no sentence and no
// text of several lines belongs there, so neither excuses a separator.
func scalarArg(name string) bool {
	last := lastName(name)
	for _, s := range []string{"host", "hostname", "ip", "addr", "address", "url", "uri", "domain", "port", "path", "file", "filename",
		"dir", "directory", "folder", "cwd", "user", "username", "branch", "ref", "tag", "repo", "repository", "remote", "server", "interface"} {
		if last == s || len(s) > 3 && strings.HasSuffix(last, s) {
			return true
		}
	}
	return false
}

// hostArg are the arguments that hold a host, an address or a port, and never a
// file, whose name can be "cat photo.jpg". A server is left out: a
// configuration writes the command that starts it there.
var hostArg = set("host hostname ip ipaddr ipaddress addr address domain domainname port remotehost targethost interface")

// fieldKey is the key of a form field that a form writes in brackets, such as
// ip in "data[ip]", or "".
func fieldKey(name string) string {
	name = strings.ReplaceAll(name, `\`, "") // flattenJSON escapes the brackets of a key
	i := strings.LastIndexByte(name, '[')
	if i < 0 || !strings.HasSuffix(name, "]") {
		return ""
	}
	return strings.ToLower(name[i+1 : len(name)-1])
}

func set(names string) map[string]bool {
	out := map[string]bool{}
	for n := range strings.FieldsSeq(names) {
		out[n] = true
	}
	return out
}

var (
	// wrappers run the words after them.
	wrappers = set("sudo doas nohup env exec time command builtin then do else if while until call start eval setsid busybox")
	// infoPrograms do something when they run without arguments.
	infoPrograms = set("id whoami pwd uname hostname ls dir ifconfig ipconfig netstat sysinfo systeminfo tasklist ver env printenv ps lsof arp route reboot poweroff halt sh bash zsh ksh dash cmd powershell pwsh")
	// unmistakable are infoPrograms whose names name nothing else.
	unmistakable = set("whoami uname ifconfig ipconfig netstat sysinfo systeminfo tasklist printenv lsof")
	// numberPrograms take a number first.
	numberPrograms = set("sleep timeout kill ping seq head tail usleep expr")
	// plainPrograms are not words of a sentence, and take a name.
	plainPrograms = set("echo printf nslookup dig wget curl rm rmdir mkdir chmod chown useradd userdel adduser killall pkill systemctl iptables sc cmd bash sh powershell iex cat ps")
	// namedThings are plainPrograms a list of names can hold.
	namedThings = set("echo dig curl cat bash sh powershell")
	// englishPrograms are words of a sentence too.
	englishPrograms = set(". alias cd export source start as at batch cancel column command compress copy crash cut date del dialog diff dir ed erase es expand expect fetch file find finger fish fold go hash head help highlight host id install join kill last less links local locate look mail make man more mount move net nice node paste patch perf pic ping print red rename replace route run screen script service set shutdown sleep sort split start stop strings tail tee test time timeout top touch tree truncate type users view wait watch who which write yes")
	netVerb         = regexp.MustCompile(`(?i)^(?:user|users|localgroup|group|view|use|share|accounts|start|stop|firewall|advfirewall|interface|wlan)$`)
	otherPrograms   = set(". alias cd crontab export set source ssh socat tcpdump md5sum sha256sum attrib bitsadmin cacls certutil cmd copy cscript del dir erase findstr fsutil icacls ipconfig more mshta msiexec net net1 netsh nltest powershell pwsh reg regsvr32 rundll32 sc schtasks shutdown start sysinfo systeminfo takeown taskkill tasklist timeout tracert type ver where whoami wmic wscript xcopy iex iwr irm uname useradd userdel hostname ls id printenv usleep seq poweroff halt wget which who w dig host nslookup traceroute base64 busybox xxd tee")
)

// isProgram knows the programs of the rule set's own list, so an update of the
// rules is an update here, and those of Windows.
func isProgram(name string) bool { return otherPrograms[name] || listed()[name] }

var listed = sync.OnceValue(func() map[string]bool {
	out := map[string]bool{}
	data, err := fs.ReadFile(rulesFS, "@owasp_crs/unix-shell.data")
	if err != nil {
		return out // TestProgramList fails on it
	}
	for l := range strings.Lines(string(data)) {
		if name, ok := strings.CutPrefix(strings.TrimSpace(l), "bin/"); ok {
			out[name] = true
		}
	}
	return out
})
