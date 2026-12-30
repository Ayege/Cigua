package rules

import (
	"bytes"
	"regexp"
	"strings"
)

// This file is what the reader of .env files knows of Python: how a script parts into statements, and the calls that
// open, read and parse a file.

const (
	pyText = `'\w?=?#?'`
	// pyPart is a name with what cuts a part out of its text.
	pyPart = `([A-Za-z_]\w*)(?:\.(?:strip|lstrip|rstrip|replace|removeprefix|removesuffix|partition|split|rsplit|group|groups)\((?:` + pyText + `|\d+|maxsplit\s*=\s*\d+|[,\s])*\)|\[[\w:+\- ]*\])*`
	pyLine = `([A-Za-z_]\w*)(?:\[\d\])?(?:\.l?strip\(\))?`
	// pyOwn is a test of a line, or of the name in it, for a key.
	pyOwn  = `(?:` + pyLine + `\s*==\s*'K'|` + pyLine + `\.startswith\(\s*'K'\s*\)|` + pyFinds + `)`
	pyFind = `(?:re\.(?:match|search|fullmatch)\(\s*'[RW]'|re\.match\(\s*'M')`
	// pyFinds is a match of a line with a pattern for keys.
	pyFinds = pyFind + `\s*,\s*([A-Za-z_]\w*)(?:\.strip\(\))?\s*\)`
	pySkip  = `(?:(?:not\s+)?` + pyLine + `(?:\.startswith\(\s*` + pyText + `\s*\))?|` + pyText + `\s+(?:not\s+)?in\s+[A-Za-z_]\w*|` +
		pyLine + `\s+(?:not\s+)?in\s+os\.environ|not\s+os\.(?:environ\.get|getenv)\(\s*` + pyLine + `\s*\))`
)

// pickShadow gives a name that the reader relies on another meaning, or takes all the names of the script at once.
var pickShadow = regexp.MustCompile(`\b(?:def|class|as)\s+(?:open|re|os|Path|dotenv|load_dotenv|dotenv_values)\b|\b(?:open|re|os|Path|(?:re|os|os\.path)\.\w+)\s*=[^=]|\bimport\s[^\n]*\bopen\b|` +
	`\b(?:builtins|globals|locals|vars|eval|exec|inspect|setattr|__dict__|_getframe)\b`)

var pickPy = pickLang{
	pieces: pyPieces,
	call:   pyCall,
	def:    regexp.MustCompile(`^(?:async\s+)?def\s+(\w+)\s*\((.*)\)\s*(?:->[^:]*)?:$`),
	anon:   regexp.MustCompile(`^(?:async\s+)?def\b`),
	sets:   regexp.MustCompile(`^(((?:self\.)?[A-Za-z_]\w*)(?:\s*:\s*[\w\[\], .|]+)?)\s*=([^=].*)$`),
	each:   regexp.MustCompile(`^(?:async\s+)?for\s+([A-Za-z_]\w*)\s+in\s+(.*):$`),
	with:   regexp.MustCompile(`^with\s+(.*)\s+as\s+([A-Za-z_]\w*)\s*:$`),
	head:   regexp.MustCompile(`^(?:if|elif|while)\b(.*):$`),
	// The copies are those of envCopy.
	environ:   regexp.MustCompile(`\benvironb?\b`),
	asksChild: regexp.MustCompile(`\b(?:check_output|getoutput|getstatusoutput|capture_output|popen|communicate|PIPE|create_subprocess_\w+|pexpect|pty)\b|\bstdout\s*=`),
	environs:  regexp.MustCompile(`\bfor\s+[\w\s,()]+\s+in\s+os\.environ\b`),
	named:     regexp.MustCompile(`\bos\.environ(?:\.(?:get|setdefault|pop)\(|\[|\.copy\(\s*\))|\bin\s+os\.environ(?:\s*(?::$|\)|\band\b|\bor\b|$))|\bdict\(\s*os\.environ\s*[,)]|\{\s*\*\*os\.environ\b`),
	binds:     regexp.MustCompile(`^(?:([A-Za-z_]\w*)\s*=[^=]|(?:async\s+)?with\s.*\sas\s+([A-Za-z_]\w*)\s*:$)`),
	told:      regexp.MustCompile(`^(?:'\w?=?#?'|[\x01-\x10])$`),
	empty:     regexp.MustCompile(`^\s*(?:\{\s*\}|dict\(\s*\))$`),
	body: pickForms{
		skips:  regexp.MustCompile(`^(?:el)?if\s+` + pySkip + `(?:\s+(?:and|or)\s+` + pySkip + `)*\s*:$`),
		own:    regexp.MustCompile(`^(?:el)?if\s+\(?` + pyOwn + `\)?(?:\s+and\s+[^:()\[\]{}"']*)?\s*:$`),
		loose:  regexp.MustCompile(`\b(?:or|else|lambda)\b`),
		others: regexp.MustCompile(`^if\s+(?:not\s+` + pyOwn + `|` + pyLine + `\s*!=\s*'K')\s*:$`),
		found:  regexp.MustCompile(`^if\s+([A-Za-z_]\w*)(?:\s+is\s+not\s+None)?\s*:$`),
		none:   regexp.MustCompile(`^if\s+(?:not\s+([A-Za-z_]\w*)|([A-Za-z_]\w*)\s+is\s+None)\s*:$`),
		match:  regexp.MustCompile(`^([A-Za-z_]\w*)\s*=\s*` + pyFinds + `$`),
		cuts:   regexp.MustCompile(`^(\w+(?:\s*,\s*\*?\w+)*)\s*=\s*` + pyPart + `$`),
		puts: []*regexp.Regexp{
			regexp.MustCompile(`^(os\.environ|[A-Za-z_]\w*)\s*\[\s*` + pyPart + `\s*\]\s*=\s*` + pyPart + `$`),
			regexp.MustCompile(`^(os\.environ)\.setdefault\(\s*` + pyPart + `\s*,\s*` + pyPart + `\s*\)$`),
		},
	},
}

var (
	pyOption = regexp.MustCompile(`^(?:(?:encoding|errors|mode)\s*=\s*)?'e'$`)
	pyFlags  = regexp.MustCompile(`^(?:flags\s*=\s*)?re\.(?:M|MULTILINE|I|IGNORECASE)(?:\s*\|\s*re\.(?:M|MULTILINE|I|IGNORECASE))*$`)
	pyErrors = regexp.MustCompile(`^(?:print|sys\.exit|exit|SystemExit|\w*(?:Error|Exception)|(?:logging|logger|log)\.\w+)$`)
)

// allOf reports whether every one of a list of arguments fits a pattern.
func allOf(re *regexp.Regexp, args []string) bool {
	for _, a := range args {
		if !re.MatchString(a) {
			return false
		}
	}
	return true
}

// holdsOnly reports whether an argument has nothing of a .env file but its path.
func holdsOnly(args []string) bool {
	return !strings.ContainsAny(strings.ReplaceAll(strings.Join(args, ","), envIsPath, ""), envMarks)
}

// pyCall is pickLang.call for Python.
func pyCall(r *envReader, callee string, args []string) (string, bool) {
	first, rest := "", []string(nil)
	if len(args) > 0 {
		first, rest = args[0], args[1:]
	}
	clean := func(a []string) bool { return !strings.ContainsAny(strings.Join(a, ","), envMarks) }
	switch callee {
	case "os.path.join", "path.join", "join":
		if n := len(args) - 1; n >= 0 && args[n] == envIsPath && clean(args[:n]) {
			return envIsPath, true
		}
	case "os.path.expanduser", "os.path.expandvars", "os.path.abspath", "os.path.normpath", "os.path.realpath", "Path", "pathlib.Path", "str", "os.fspath":
		if first == envIsPath && len(args) == 1 {
			return envIsPath, true
		}
	case "load_dotenv", "dotenv.load_dotenv":
		if holdsOnly(args) {
			r.picked, r.loads = true, true
			return "0", true
		}
	case "os.path.exists", "os.path.isfile":
		if holdsOnly(args) {
			return "0", true
		}
	case wordOpen, "io.open":
		if first == envIsPath && allOf(pyOption, rest) {
			return envIsFile, true
		}
	case "dotenv_values", "dotenv.dotenv_values":
		if first == envIsPath && len(args) == 1 {
			return envIsKeys, true
		}
	case "re.search", "re.match":
		if len(args) >= 2 && first == "'W'" && args[1] == envIsText && allOf(pyFlags, args[2:]) {
			return envIsMatch, true
		}
	}
	if pyErrors.MatchString(callee) && holdsOnly(args) {
		return "0", true
	}
	if callee == "" || strings.IndexByte(envMarks, callee[0]) < 0 {
		return "", false
	}
	switch callee[:1] + strings.TrimPrefix(callee[1:], ".") {
	case envIsPath + "exists", envIsPath + "is_file", envIsPath + "touch", envIsPath + "write_text", envIsPath + "unlink", envIsPath + "chmod":
		return "0", clean(args)
	case envIsPath + "resolve", envIsPath + "expanduser", envIsPath + "absolute":
		return envIsPath, len(args) == 0
	case envIsPath + wordOpen:
		return envIsFile, allOf(pyOption, args)
	case envIsPath + "read_text":
		return envIsText, allOf(pyOption, args)
	case envIsFile + "read", envIsText + "strip":
		return envIsText, len(args) == 0
	case envIsFile + "readlines", envIsText + "splitlines":
		return envIsLines, len(args) == 0
	case envIsFile + "close":
		return "0", len(args) == 0
	case envIsText + "split":
		return envIsLines, len(args) == 1 && first == "'n'"
	case envIsMatch + "group", envIsMatch + "groups":
		r.picked = true
		return "0", clean(args)
	case envIsKeys + "get":
		if first == "'K'" && clean(args) {
			r.picked = true
			return "0", true
		}
	}
	return "", false
}

// pyCompound are the statements that have others under them, on their line or below it.
var pyCompound = regexp.MustCompile(`^(?:async\s+)?(?:if|elif|else|for|while|with|try|except|finally|def|class)\b`)

// pyPieces parts a script of Python into its statements. ok is false when the text is not known to be read as Python
// reads it. A depth is twice the indent, so that what stands on the line of its head is still under it.
func pyPieces(b []byte) ([]piece, bool) {
	return pyPiecesAs(b, func(text string, holds bool) (string, bool) {
		if !holds {
			return stringPiece(text), true
		}
		names, ok := namesInside(text)
		return stringPiece(bracesOut(text)) + names, ok
	})
}

// pyPiecesAs is pyPieces with another way to write a string: its text, and whether it holds values in braces.
func pyPiecesAs(b []byte, write func(text string, holds bool) (string, bool)) ([]piece, bool) {
	var out []piece
	var cur []byte
	depth, open, extra := 0, 0, 0
	fresh := true // nothing is read on this line, and it starts a statement
	flush := func() {
		if t := strings.TrimSpace(string(cur)); t != "" {
			out = append(out, piece{text: t, depth: 2*depth + extra, opens: strings.HasSuffix(t, ":")})
		}
		cur = cur[:0]
	}
	for i := 0; i < len(b); {
		c := b[i]
		if fresh {
			depth, extra, fresh = 0, 0, false
			for ; i < len(b) && (b[i] == ' ' || b[i] == '\t'); i++ {
				if depth++; b[i] == '\t' {
					depth += 7
				}
			}
			continue
		}
		switch c {
		case '\f', '\v', 0:
			return nil, false
		case '\n', '\r':
			if open == 0 {
				flush()
				fresh = true
			} else {
				cur = append(cur, ' ')
			}
			i++
		case '#':
			for i < len(b) && b[i] != '\n' && b[i] != '\r' {
				i++
			}
		case '\\':
			if i++; i < len(b) && b[i] == '\r' {
				i++
			}
			if i >= len(b) || b[i] != '\n' {
				return nil, false
			}
			i++
			cur = append(cur, ' ')
		case '"', '\'':
			at := len(cur)
			for at > 0 && isWord(cur[at-1]) {
				at--
			}
			prefix := strings.ToLower(string(cur[at:]))
			text, end, ok := pyString(b, i)
			if !ok || len(prefix) > 2 || strings.Trim(prefix, "rbuft") != "" {
				return nil, false
			}
			written, ok := write(text, strings.ContainsAny(prefix, "ft"))
			if !ok {
				return nil, false
			}
			cur = append(cur[:at], written...)
			i = end
		case ';', ':':
			head := c == ':' && open == 0 && pyCompound.Match(bytes.TrimSpace(cur)) && !bytes.Contains(cur, []byte("lambda"))
			if head || c == ':' || open > 0 {
				cur = append(cur, c)
			}
			if head || c == ';' && open == 0 {
				flush()
				extra += b2i(head)
			}
			i++
		default:
			switch c {
			case '(', '[', '{':
				open++
			case ')', ']', '}':
				if open--; open < 0 {
					return nil, false
				}
			}
			cur = append(cur, c)
			i++
		}
	}
	flush()
	return out, open == 0
}

// pyString reads the string of Python that opens at i: its text, and where it ends.
func pyString(b []byte, i int) (text string, end int, ok bool) {
	q := string(b[i])
	if i+2 < len(b) && b[i+1] == b[i] && b[i+2] == b[i] {
		q = q + q + q
	}
	from := i + len(q)
	for at := from; at < len(b); at++ {
		switch {
		case b[at] == '\\':
			at++
		case (b[at] == '\n' || b[at] == '\r') && len(q) == 1:
			return "", 0, false
		case strings.HasPrefix(string(b[at:min(len(b), at+len(q))]), q):
			return string(b[from:at]), at + len(q), true
		}
	}
	return "", 0, false
}

// namesInside gives the names in the braces of a text that holds values, as a sum that the reader follows. ok is false
// when a string in the braces may have the quote of the text itself. In a text with braces that stand for themselves every
// word between the first and the last counts as a name.
func namesInside(text string) (string, bool) {
	from, to := strings.IndexByte(text, '{'), strings.LastIndexByte(text, '}')
	if strings.Count(text, "{") != strings.Count(text, "}") || from > to {
		return "", false
	}
	if from >= 0 {
		text = pyWrittenAs.ReplaceAllString(text[from:to+1], "}")
	}
	return sumOf(text, strings.IndexByte(text, '{'), strings.LastIndexByte(text, '}')), true
}

// pyWrittenAs is how a value in braces is written: {price:+.1f}.
var pyWrittenAs = regexp.MustCompile(`:[<>=^]?[-+ ]?#?[0-9]*,?(?:\.[0-9]+)?[a-zA-Z%]?\}`)

// sumOf is the names of a text between two places of it. When there is a call among them they are what a call that is
// not known is given.
func sumOf(text string, from, to int) string {
	if from < 0 {
		return ""
	}
	list := pickMember.FindAllString(text[from:to], -1)
	for _, s := range quotedIn.FindAllString(text[from:to], -1) { // open('.env') in the braces
		if s = stringPiece(s[1 : len(s)-1]); strings.ContainsAny(s, envMarks) {
			list = append(list, s)
		}
	}
	names := strings.Join(list, ",")
	if strings.IndexByte(text[from:to], '(') >= 0 {
		return "+_(" + names + ")"
	}
	return "+" + strings.ReplaceAll(names, ",", "+")
}

var quotedIn = regexp.MustCompile("'[^']*'|\"[^\"]*\"|`[^`]*`")

var pickMember = regexp.MustCompile(`[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*`)

var inBracesOut = regexp.MustCompile(`\$?\{[^{}]*\}`)

// bracesOut is a text without what is in its braces, so that a path that ends in the name of a file is still one.
func bracesOut(text string) string { return inBracesOut.ReplaceAllString(text, "~") }
