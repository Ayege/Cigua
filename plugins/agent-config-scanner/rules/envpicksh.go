package rules

import (
	"bytes"
	"regexp"
	"strings"
)

// This file is the reader of .env files for a shell. It knows three ways to take one key: grep, sed or awk with a
// pattern that starts at a key of the script, and a loop of read that tests the name of each line. A file that is
// loaded, printed or handed to another command is taken whole.

const (
	shName = `([A-Za-z_]\w*)`
	shText = `(?:'\w?=?#?'|=)`
	shTest = `\[\[?\s+`
	shEnd  = `\s+\]\]?`
	shErrs = `(?:\s*2?>\s*/dev/null|\s*2>&1)*`
)

var (
	// shLoop is the head of a loop over lines: the names that it sets. An option of read could make a line of the file.
	shLoop = regexp.MustCompile(`^while\s+(?:IFS=` + shText + `?\s+)?read\s+(?:-r\s+)?((?:[A-Za-z_]\w*\s*)+)(?:\|\|\s*` + shTest + `-n\s+\$\w+` + shEnd + `)?$`)
	shDone = regexp.MustCompile(`^done\s*<\s*\x01$`)

	// shGrep, shSed and shAwk print the lines of a key of the script, and nothing else of the file.
	shGrep = regexp.MustCompile(`^e?grep(?:\s+-[EFPohiqswx]+|\s+-m\s*\d+)*\s+'[RW]'\s+\x01` + shErrs + `(?:\s*>>?\s*[^\s\x01]+)?$`)
	shSed  = regexp.MustCompile(`^sed(?:\s+-(?:n|nE|En|nr|rn|E|r))+\s+'S'\s+\x01` + shErrs + `$`)
	shAwk  = regexp.MustCompile(`^awk(?:\s+-F\s*` + shText + `)?\s+'A'\s+\x01` + shErrs + `$`)
	shQuit = regexp.MustCompile(`\s-n?[Er]?n`)

	shSedText = regexp.MustCompile(`^(?:/\^` + pickKeys + `/)?s(?:/\^(?:` + pickKeys + `|\[\^=\]\*=)(?:\\?\(?\.\*\\?\)?\$?)?/(?:\\1)?/|\|\^` + pickKeys + `(?:\\?\(?\.\*\\?\)?\$?)?\|(?:\\1)?\|)p$|^/\^` + pickKeys + `/p$`)
	shSedAny  = regexp.MustCompile(`^s/\^\[`) // which has no key of its own
	shAwkText = regexp.MustCompile(`^\s*(?:/\^` + pickKeys + `/|\$1\s*==\s*"` + pickKey + `")\s*\{\s*(?:gsub\(/[^/()]*/,\s*"[^"()]*"(?:,\s*\$\d)?\);\s*)?print\s*(?:\$\d|substr\(\$0,\s*(?:\d+|index\(\$0,\s*"="\)\s*\+\s*1)\))?\s*;?\s*(?:exit\s*;?)?\s*\}\s*$`)

	// shLooks are the commands that look for the file, make it or tell about it, and shHolds gives its path a name.
	shLooks = regexp.MustCompile(`^(?:!\s+)?(?:` + shTest + `(?:!\s+)?-[a-z]\s+\x01` + shEnd + `|test\s+(?:!\s+)?-[a-z]\s+\x01|(?:touch|rm(?:\s+-f)?|chmod\s+\d+)\s+\x01|(?:echo|printf)\s[^\x01-\x10|()<]*(?:>>?\s*)?\x01[^\x01-\x10|()<]*)$`)
	// shShadow gives a command that the reader relies on another meaning.
	shShadow = regexp.MustCompile(`(?m)\b(?:alias|eval|\w*sh\s+-\w*c)\b|(?:^|[;&|{]|\bfunction)\s*(?:echo|printf|e?grep|sed|awk|test|read|touch|rm|chmod|tr|cut|xargs|\[)\s*(?:\(\s*\)|\{)`)
	shHolds  = regexp.MustCompile(`^(?:(?:local|export|readonly|declare)\s+)?` + shName + `=\x01$`)
	shVar    = regexp.MustCompile(`\$([A-Za-z_]\w*|\d)`)
	shParts  = regexp.MustCompile(`&&|\|\|`)
	shOpens  = regexp.MustCompile(`^(?:if|while|until|for|case|select)\s`)
	shWord   = regexp.MustCompile(`^(then|do|else|elif|fi|done|esac|\{|\}|!)(?:\s+(.*))?$`)
	shFunc   = regexp.MustCompile(`^(?:function\s+)?[\w-]+\s*(?:\(\s*\))?\s*\{(.*)$`)
	shArm    = regexp.MustCompile(`^\(?([^()\s$]+(?:\s*\|\s*[^()\s$]+)*)\)(.*)$`)
)

// shSkip is a test that only looks at a line.
const (
	shAsks = `(?:-[zn]\s+\$` + shName + `|\$` + shName + `\s*(?:==?|=~|!=)\s*[^\s$]+)`
	shSkip = shTest + shAsks + `(?:\s*(?:&&|\|\|)\s*` + shAsks + `)*` + shEnd
)

var shBody = pickForms{
	skips:  regexp.MustCompile(`^(?:if\s+)?` + shSkip + `(?:\s*(?:&&|\|\|)\s*(?:` + shSkip + `|continue))*$`),
	own:    regexp.MustCompile(`^(?:(?:if|elif)\s+)?` + shTest + `\$` + shName + `\s*==?\s*'K'` + shEnd + `(?:\s*&&[^|&]*)*$`),
	others: regexp.MustCompile(`^(?:` + shTest + `\$` + shName + `\s*!=\s*'K'` + shEnd + `\s*&&|` + shTest + `\$` + shName + `\s*==?\s*'K'` + shEnd + `\s*\|\|)\s*continue$`),
	found:  regexp.MustCompile(`^\x00$`),
	none:   regexp.MustCompile(`^\x00$`),
	match:  regexp.MustCompile(`^\x00$`),
	cuts:   regexp.MustCompile(`^(?:local\s+)?` + shName + `=(?:\$` + shName + `|\$\((?:echo|printf\s+'x')\s+\$` + shName + `(?:\s*\|\s*(?:tr|cut|xargs)\b[^$|()<>]*)*\))$`),
}

// shLang is what envReader needs to read such a loop.
var shLang = pickLang{body: shBody}

// picksInShell is picksOwnKeys for a shell.
func picksInShell(b []byte) bool {
	ps, ok := shPieces(b)
	if !ok || shShadow.Match(b) || bytes.ContainsAny(b, envMarks) {
		return false
	}
	held, picked := map[string]bool{}, false
	for range maxPickRounds {
		known := len(held)
		for i, p := range ps {
			text := shVar.ReplaceAllStringFunc(p.text, func(v string) string {
				if held[v[1:]] {
					return envIsPath
				}
				return v
			})
			if !strings.ContainsAny(text, envMarks) {
				continue
			}
			if shDone.MatchString(text) {
				if !loopPicks(ps, i) {
					return false
				}
				picked = true
				continue
			}
			for _, w := range []string{"if ", "elif ", "while ", "until "} {
				text = strings.TrimPrefix(text, w)
			}
			for _, part := range shParts.Split(shInner(text, &picked), -1) {
				if part = strings.TrimSpace(part); !strings.ContainsAny(part, envMarks) {
					continue
				}
				if m := shHolds.FindStringSubmatch(part); m != nil {
					held[m[1]] = true
				} else if shPicks(part) {
					picked = true
				} else if !shLooks.MatchString(part) {
					return false
				}
			}
		}
		if len(held) == known {
			return picked
		}
	}
	return false
}

// shPicks reports whether a pipe starts with a command that prints only the lines of a key of the script.
func shPicks(text string) bool {
	first, rest, _ := strings.Cut(text, "|")
	first = strings.TrimPrefix(strings.TrimSpace(first), "! ")
	return !strings.ContainsAny(rest, envMarks) &&
		(shGrep.MatchString(first) || shSed.MatchString(first) && shQuit.MatchString(first) || shAwk.MatchString(first))
}

// shInner writes what $( ) gives: 0 when the command in it only takes a key of the script.
func shInner(text string, picked *bool) string {
	var open []int
	var out []byte
	for i := 0; i < len(text); i++ {
		out = append(out, text[i])
		switch text[i] {
		case '(':
			open = append(open, len(out)-1)
		case ')':
			if len(open) == 0 {
				continue
			}
			at := open[len(open)-1]
			open = open[:len(open)-1]
			inner := string(out[at+1 : len(out)-1])
			if at == 0 || out[at-1] != '$' {
				continue
			}
			if !strings.ContainsAny(inner, envMarks) {
				out = append(out[:at-1], '0')
			} else if !strings.ContainsAny(inner, ";&\n") && !strings.Contains(inner, "||") && shPicks(strings.TrimSpace(inner)) {
				out, *picked = append(out[:at-1], '0'), true
			}
		}
	}
	return string(out)
}

// loopPicks reports whether the loop that ends at ps[end] uses its lines only for the keys that it names.
func loopPicks(ps []piece, end int) bool {
	for i := end - 1; i >= 0; i-- {
		if ps[i].depth > ps[end].depth {
			continue
		}
		m := shLoop.FindStringSubmatch(ps[i].text)
		if m == nil || ps[i].depth != ps[end].depth {
			return false
		}
		from := map[string]pickUse{}
		for _, n := range strings.Fields(m[1]) {
			from[n] = ofLine
		}
		r := &envReader{lang: &shLang}
		return r.picksInCase(under(ps, i), from)
	}
	return false
}

// picksInCase is picksIn for a block of shell, in which a case is a test for each of its arms.
func (r *envReader) picksInCase(block []piece, from map[string]pickUse) bool {
	var rest []piece
	for i := 0; i < len(block); i++ {
		m := shCase.FindStringSubmatch(block[i].text)
		if m == nil {
			rest = append(rest, block[i])
			continue
		}
		if from[m[1]] != ofLine {
			return false
		}
		arms := under(block, i)
		i += len(arms)
		for k := 0; k < len(arms); k++ {
			inner := under(arms, k)
			if !shKeys.MatchString(arms[k].text) && !r.picksIn(inner, from, 1) {
				return false
			}
			k += len(inner)
		}
	}
	return r.picksIn(rest, from, 0)
}

var (
	shCase = regexp.MustCompile(`^case\s+\$` + shName + `\s+in$`)
	shKeys = regexp.MustCompile(`^'K'(?:\s*\|\s*'K')*\)$`)
)

// shPieces parts a script of shell into its statements. ok is false when it has something in it, such as a text of
// several lines, whose end is not known here.
func shPieces(b []byte) ([]piece, bool) {
	flat, ok := shStatements(bytes.ReplaceAll(b, []byte("\\\n"), []byte(" ")), 0)
	if !ok {
		return nil, false
	}
	var out []piece
	var stack []bool // the blocks that are open, and whether each is a case
	add := func(text string, up int) {
		out = append(out, piece{text: text, depth: 2*len(stack) + up})
	}
	arm := 0 // whether the arm of a case is open
	for _, text := range flat {
		for text = strings.TrimSpace(text); text != ""; {
			if text == ";;" {
				arm, text = 0, ""
				continue
			}
			if n := len(stack); n > 0 && stack[n-1] && arm == 0 && !strings.HasPrefix(text, "esac") {
				m := shArm.FindStringSubmatch(text)
				if m == nil {
					return nil, false
				}
				add(m[1]+")", 0)
				arm, text = 1, strings.TrimSpace(m[2])
				continue
			}
			if m := shWord.FindStringSubmatch(text); m != nil {
				switch m[1] {
				case wordThen, "do", "!":
				case "{":
					add("", arm)
					stack, arm = append(stack, false), 0
				case wordElse, "elif":
					if len(stack) == 0 {
						return nil, false
					}
					top := stack[len(stack)-1]
					stack = stack[:len(stack)-1]
					if m[1] == wordElse {
						add(wordElse, 0)
					} else {
						add(text, 0)
						m[2] = ""
					}
					stack = append(stack, top)
				default:
					if len(stack) == 0 {
						return nil, false
					}
					stack, arm = stack[:len(stack)-1], 0
					if n := len(stack); n > 0 && stack[n-1] {
						arm = 1
					}
					if m[2] != "" {
						add(text, arm)
					}
					m[2] = ""
				}
				text = m[2]
				continue
			}
			if m := shFunc.FindStringSubmatch(text); m != nil {
				add("", arm)
				stack, arm = append(stack, false), 0
				text = strings.TrimSpace(m[1])
				continue
			}
			add(text, arm)
			if shOpens.MatchString(text) {
				isCase := strings.HasPrefix(text, "case")
				stack, arm = append(stack, isCase), 0
				if at := strings.Index(text, " in "); isCase && at >= 0 { // case $k in KEY) ...
					out[len(out)-1].text = text[:at+3]
					text = strings.TrimSpace(text[at+4:])
					continue
				}
			}
			text = ""
		}
	}
	return out, len(stack) == 0
}

// shStatements cuts a script at the ends of its commands, without its comments, and writes each word as what it says.
func shStatements(b []byte, depth int) ([]string, bool) {
	if depth > maxPickDepth {
		return nil, false
	}
	var out []string
	var cur []byte
	flush := func() {
		out = append(out, string(cur))
		cur = cur[:0]
	}
	inner := 0 // the brackets that are open
	for i := 0; i < len(b); {
		c := b[i]
		blank := i == 0 || strings.IndexByte(" \t\n;&|(){}", b[i-1]) >= 0
		switch {
		case c == '`' || c == '\\' && i+1 < len(b) && b[i+1] == '\n' || c == '<' && i+1 < len(b) && b[i+1] == '<' || c == '\r' && (i+1 >= len(b) || b[i+1] != '\n'):
			return nil, false
		case c == '#' && blank:
			for i < len(b) && b[i] != '\n' {
				i++
			}
			continue
		case c == '\n' || c == ';' || c == '&' && (i+1 >= len(b) || b[i+1] != '&' && b[i+1] != '>') && (i == 0 || b[i-1] != '>' && b[i-1] != '&'):
			if inner > 0 {
				cur = append(cur, ';')
				i++
				continue
			}
			flush()
			if c == ';' && i+1 < len(b) && b[i+1] == ';' {
				out = append(out, ";;")
				i++
			}
			i++
			continue
		case c == '(':
			inner++
		case c == ')':
			if inner > 0 {
				inner--
			}
		case strings.IndexByte(" \t\r&|<>", c) >= 0:
		default:
			word, end, ok := shWordAt(b, i, depth)
			if !ok {
				return nil, false
			}
			cur = append(cur, word...)
			i = end
			continue
		}
		cur = append(cur, c)
		i++
	}
	flush()
	return out, inner == 0
}

// shWordAt reads a word of a shell, with the strings and the values in it: what it says, and where it ends.
func shWordAt(b []byte, i, depth int) (string, int, bool) {
	var lit, names strings.Builder
	quoted, only := false, "" // the one value that the word is, if it is no more
	parts := 0
	value := func(name string) {
		parts++
		only = name
		names.WriteString("+" + name)
		lit.WriteByte('~')
	}
	var q byte
	set := "" // NAME= before a value
	for i < len(b) {
		c := b[i]
		switch {
		case q == '\'':
			if c == '\'' {
				q = 0
			} else {
				lit.WriteByte(c)
			}
		case c == '\\' && i+1 < len(b):
			if q == '"' && strings.IndexByte("$`\"\\", b[i+1]) < 0 {
				lit.WriteByte(c)
			}
			i++
			lit.WriteByte(b[i])
		case c == '`':
			return "", 0, false
		case c == '$' && i+1 < len(b) && b[i+1] == '(':
			end, ok := shClose(b, i+1)
			if !ok {
				return "", 0, false
			}
			code, ok := shStatements(b[i+2:end-1], depth+1)
			if !ok {
				return "", 0, false
			}
			value("$(" + strings.Join(code, ";") + ")")
			i = end
			continue
		case c == '$' && i+1 < len(b) && b[i+1] == '{':
			end := i + 2 + bytes.IndexByte(b[i+2:], '}')
			m := shExpands.FindSubmatch(b[i+2 : max(i+2, end)])
			if m == nil {
				return "", 0, false
			}
			if len(m[2]) > 0 && envMention.Match(m[2]) {
				lit.Write(m[2]) // ${FILE:-.env}
				parts++
				only = ""
			} else {
				value("$" + string(m[1]))
			}
			i = end + 1
			continue
		case c == '$' && i+1 < len(b) && (isWord(b[i+1]) || strings.IndexByte("@*#?!$-", b[i+1]) >= 0):
			end := i + 2
			for isWord(b[i+1]) && (b[i+1] < '0' || b[i+1] > '9') && end < len(b) && isWord(b[end]) {
				end++
			}
			value(string(b[i:end]))
			i = end
			continue
		case c == '"' && q == '"':
			q = 0
		case q == 0 && (c == '"' || c == '\''):
			q, quoted = c, true
		case q == 0 && strings.IndexByte(" \t\r\n;&|<>()", c) >= 0:
			goto done
		case c == '\n':
			return "", 0, false // a string of several lines
		case q == 0 && c == '=' && set == "" && !quoted && parts == 0 && identOnly.MatchString(lit.String()):
			set = lit.String() + "="
			lit.Reset()
		default:
			lit.WriteByte(c)
		}
		i++
	}
done:
	if q != 0 {
		return "", 0, false
	}
	text := lit.String()
	switch {
	case parts == 1 && text == "~":
		return set + only, i, true
	case envLiteral.MatchString(text):
		if p := stringPiece(text); p == envIsPath || !quoted {
			return set + p, i, true
		}
	case shSedText.MatchString(text) && (!shSedAny.MatchString(text)) && parts == 0:
		return set + "'S'", i, true
	case shAwkText.MatchString(text) && parts == 0:
		return set + "'A'", i, true
	case !quoted && parts == 0 && !isKeyName.MatchString(text) && !isPick.MatchString(text) && !envMention.MatchString(text):
		return set + text, i, true
	}
	if parts > 0 && !envMention.MatchString(text) {
		return set + "'x'" + names.String(), i, true
	}
	return set + stringPiece(text) + names.String(), i, true
}

// shExpands is what stands in ${ }: a name and how its value is cut, which runs nothing, or a value in its place.
var shExpands = regexp.MustCompile("^([A-Za-z_]\\w*|\\d+|[@*#?])(?:\\[[@*]\\])?(?::?[-=]((?:[^$`()]|\\$\\w)*)|[%#/^,:+?][^$`()]*)?$")

// shClose is where the bracket that opens at i closes, past the strings in it.
func shClose(b []byte, i int) (int, bool) {
	depth := 0
	for ; i < len(b); i++ {
		switch b[i] {
		case '\\':
			i++
		case '\'':
			end := bytes.IndexByte(b[i+1:], '\'')
			if end < 0 {
				return 0, false
			}
			i += end + 1
		case '"':
			for i++; i < len(b) && b[i] != '"'; i++ {
				if b[i] == '\\' {
					i++
				} else if b[i] == '$' && i+1 < len(b) && b[i+1] == '(' {
					end, ok := shClose(b, i+1)
					if !ok {
						return 0, false
					}
					i = end - 1
				}
			}
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				return i + 1, true
			}
		}
	}
	return 0, false
}
