package rules

import (
	"bytes"
	"regexp"
	"strings"
)

// This file is what the reader of .env files knows of JavaScript. The text is the one that the tokenizer writes, in
// which comments are blank; the patterns that it blanks as well are written back as what they look for.

const (
	jsName = `([A-Za-z_$][\w$]*)`
	jsText = `'\w?=?#?'`
	jsRe   = `\$\w\$[a-z]*`
	jsLine = jsName + `(?:\[\d\])?(?:\.trim\(\))?`
	// jsPart is a name with what cuts a part out of its text.
	jsPart = jsName + `(?:\??\.(?:trim|trimStart|trimEnd|split|match|replace|replaceAll|join|indexOf)\((?:` + jsText + `|` + jsRe + `|\d+|[,\s])*\)|\??\.(?:slice|substring|substr)\([\w$+\-, ]*\)|(?:\?\.)?\[\d\])*`
	// jsOwn is a test of a line, or of the name in it, for a key, and jsFinds a match of a line with a pattern for keys.
	jsOwn   = `(?:` + jsLine + `\s*===?\s*'K'|` + jsLine + `\.startsWith\(\s*'K'\s*\)|\$[RW]\$[imu]*\.test\(\s*` + jsName + `\s*\)|` + jsLine + `\.match\(\s*\$[RW]\$[imu]*\s*\))`
	jsFinds = `(?:` + jsLine + `\.match\(\s*\$[RW]\$[imu]*\s*\)|\$[RW]\$[imu]*\.exec\(\s*` + jsName + `\s*\))`
	jsSkip  = `(?:!?` + jsLine + `(?:\.(?:startsWith|includes)\(\s*` + jsText + `\s*\)|\.length)?|` +
		jsLine + `(?:\.indexOf\(\s*` + jsText + `\s*\)|\.length)?\s*(?:[=!]==?|[<>]=?)\s*(?:-?\d+|''|'#'|null|undefined)|!?` + jsRe + `\.test\(\s*` + jsName + `\s*\)|` +
		`!?\(?` + jsName + `\s+in\s+process\.env\)?|!process\.env\[\s*` + jsLine + `\s*\])`
	jsArgs = `(?:\(\s*` + jsName + `\s*(?:,\s*[\w$]+\s*)?\)|` + jsName + `)`
)

// pickShadowJS gives a member that the reader relies on another meaning, or takes all the names of a function at once.
var pickShadowJS = regexp.MustCompile(`(?:^|\b|[^$\w])(?:prototype|__proto__|__defineGetter__|definePropert\w+|[$][NWRx][$]\w*|[$](?:fs|path|dotenv)|Reflect|Proxy|RegExp|eval|arguments|globalThis)\b`)

var pickJS = pickLang{
	pieces: jsPieces,
	call:   jsCall,
	def: regexp.MustCompile(`^(?:export\s+)?(?:default\s+)?(?:(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\((.*)\)(?:\s*:[^=]*)?|` +
		`(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:function\s*)?\(([^()]*)\)(?:\s*:[^=]*)?\s*(?:=>)?|(?:(?:static|async|private|public)\s+)*([A-Za-z_$][\w$]*)\s*\(([^()]*)\)(?:\s*:[^=]*)?)$`),
	anon: regexp.MustCompile(`(?:=>|\bfunction\s*\*?\s*[\w$]*\s*\([^()]*\))$`),
	sets: regexp.MustCompile(`^(?:(const|let|var)\s+)?((?:this\.)?[A-Za-z_$][\w$]*)(?:\s*:\s*[\w<>\[\]| ]+)?\s*=([^=>].*)$`),
	each: regexp.MustCompile(`^for\s*\(\s*(?:const|let|var)\s+` + jsName + `\s+of\s+(.*)\)$`),
	walk: regexp.MustCompile(`^(.*)\.forEach\(\s*(?:` + jsArgs + `\s*=>|function\s*\(\s*` + jsName + `\s*\))$`),
	head: regexp.MustCompile(`^(?:if|while)\s*\((.*)\)$`),
	// environ has every use of process that is not a member by its name.
	environ: regexp.MustCompile(`\benviron\b|\bprocess(?:\.env\b|\s*(?:[^.\s\w]|\?\.|$))|\benv\b\s*\}\s*=\s*process\b`),
	// A child that only shows what it prints has the exec of a pattern beside it at most.
	asksChild: regexp.MustCompile(`(?s)\b(?:child_process|execa|shelljs|zx)\b.*(?:\bexec\w*|\bfork|\.stdout|\.output|\bpipe)\b|\bBun\.(?:spawn|\$)|\bDeno\.Command\b`),
	environs:  regexp.MustCompile(`\bfor\s*\([^)]*\bin\s+process\.env\b`),
	named:     regexp.MustCompile(`\bprocess\.env(?:\.[A-Za-z_$][\w$]*|\[\s*(?:'[^']*'|[A-Za-z_$][\w$]*(?:\.trim\(\))?)\s*\])|\bin\s+process\.env\s*\)`),
	empty:     regexp.MustCompile(`^\s*(?:\{\s*\}|Object\.create\(\s*null\s*\))$`),
	body: pickForms{
		skips:  regexp.MustCompile(`^if\s*\(\s*` + jsSkip + `(?:\s*(?:&&|\|\|)\s*` + jsSkip + `)*\s*\)$`),
		own:    regexp.MustCompile(`^if\s*\(\s*` + jsOwn + `\s*(?:&&[^()|?,=]*)?\)$`),
		others: regexp.MustCompile(`^if\s*\(\s*(?:!\s*` + jsOwn + `|` + jsLine + `\s*!==?\s*'K')\s*\)$`),
		found:  regexp.MustCompile(`^if\s*\(\s*` + jsName + `\s*(?:!==?\s*null\s*)?(?:&&[^()|?,=]*)?\)$`),
		none:   regexp.MustCompile(`^if\s*\(\s*(?:!\s*` + jsName + `|` + jsName + `\s*===?\s*null)\s*\)$`),
		match:  regexp.MustCompile(`^(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*` + jsFinds + `$`),
		cuts:   regexp.MustCompile(`^((?:(?:const|let|var)\s+)?(?:[\w$]+|\[[\w$.,\s]*\]))\s*=\s*` + jsPart + `$`),
		puts:   []*regexp.Regexp{regexp.MustCompile(`^(process\.env|[A-Za-z_$][\w$]*)\s*\[\s*` + jsPart + `\s*\]\s*=\s*` + jsPart + `$`)},
	},
}

var (
	jsFsRead   = regexp.MustCompile(`^(?:\$?fs|fsp|fsPromises)?(?:\.promises)?\.?readFile(?:Sync)?$`)
	jsFsLook   = regexp.MustCompile(`^(?:\$?fs|fsp|fsPromises)?(?:\.promises)?\.?(?:exists|access|stat|lstat|unlink|chmod|writeFile|appendFile)(?:Sync)?$`)
	jsJoin     = regexp.MustCompile(`^(?:\$?path\.)?(?:join|resolve|normalize)$`)
	jsParse    = regexp.MustCompile(`^(?:\$?dotenv\.)?parse$`)
	jsConfig   = regexp.MustCompile(`^(?:\$?dotenv\.)?config$`)
	jsTells    = regexp.MustCompile(`^(?:console\.\w+|\w*Error)$`)
	jsOption   = regexp.MustCompile(`^(?:'e'|\{\s*encoding\s*:\s*'e'\s*\})$`)
	jsSettings = regexp.MustCompile(`^\{\s*(?:\w+\s*:\s*[\w']+\s*,\s*)*path\s*:\s*\x01\s*(?:,\s*\w+\s*:\s*[\w']+\s*)*,?\s*\}$`)
	jsCallback = regexp.MustCompile(`^(?:\(\s*[\w$]+\s*\)|[\w$]+)\s*=>\s*(.*)$`)
	jsLooks    = regexp.MustCompile(`^[!0&|\s\x0e]*$`)
	jsPicked   = regexp.MustCompile(`^\x0f\s*(?:&&[!0&\s\x0e]*)?$`)
	jsPlain    = regexp.MustCompile(`^(?:` + jsText + `|` + jsRe + `|\d+)$`)
)

// jsCall is pickLang.call for JavaScript.
func jsCall(r *envReader, callee string, args []string) (string, bool) {
	first, rest := "", []string(nil)
	if len(args) > 0 {
		first, rest = args[0], args[1:]
	}
	clean := func(a []string) bool { return !strings.ContainsAny(strings.Join(a, ","), envMarks) }
	switch {
	case callee == "require":
		return "$" + strings.Trim(first, "'"), isModule.MatchString(strings.Trim(first, "'")) && len(args) == 1
	case callee == "String" && first == envIsText && len(args) == 1:
		return envIsText, true
	case callee == "Boolean" && len(args) == 1 && len(first) == 1:
		return "0", true
	case jsTells.MatchString(callee) && holdsOnly(args):
		return "0", true
	case clean(args) && strings.TrimPrefix(callee, "$") == "dotenv.config":
		return envIsConf, true
	case jsJoin.MatchString(callee):
		if n := len(args) - 1; n >= 0 && args[n] == envIsPath && clean(args[:n]) && r.trusted(callee, "path") {
			return envIsPath, true
		}
	case jsFsRead.MatchString(callee) && first == envIsPath:
		return envIsText, len(args) == 2 && allOf(jsOption, rest) && r.trusted(callee, "fs") || len(args) == 1 && r.trusted(callee, "fs")
	case jsFsLook.MatchString(callee) && first == envIsPath:
		return "0", clean(rest) && r.trusted(callee, "fs")
	case jsParse.MatchString(callee) && first == envIsText:
		return envIsKeys, len(args) == 1 && r.trusted(callee, "dotenv")
	case jsConfig.MatchString(callee) && jsSettings.MatchString(strings.Join(args, ",")):
		return envIsConf, r.trusted(callee, "dotenv")
	case jsAsks.MatchString(callee) && first == envIsText && len(args) == 1:
		if strings.HasSuffix(callee, "exec") {
			return envIsMatch, true
		}
		r.picked = true
		return "0", true
	}
	if callee == "" || strings.IndexByte(envMarks, callee[0]) < 0 {
		return "", false
	}
	body := ""
	if m := jsCallback.FindStringSubmatch(strings.Join(args, ",")); m != nil {
		body = m[1]
	}
	switch callee[:1] + strings.Trim(callee[1:], "?.") {
	case envIsText + "toString":
		return envIsText, allOf(jsOption, args)
	case envIsText + "trim":
		return envIsText, len(args) == 0
	case envIsText + "replace", envIsText + "replaceAll":
		return envIsText, len(args) == 2 && allOf(jsPlain, args)
	case envIsText + "split":
		return envIsLines, len(args) == 1 && (first == "'n'" || first == "$N$")
	case envIsText + "match":
		return envIsMatch, len(args) == 1 && jsWhole.MatchString(first)
	case envIsText + "includes", envIsText + "startsWith":
		return "0", len(args) == 1 && allOf(jsPlain, args)
	case envIsLines + "map":
		return envIsLines, body == envIsLine
	case envIsLines + "filter", envIsLines + "find":
		if jsPicked.MatchString(body) {
			r.picked = true
			return "0", true
		}
		return envIsLines, strings.HasSuffix(callee, "filter") && (first == "Boolean" && len(args) == 1 || body != "" && jsLooks.MatchString(body))
	case envIsLine + "trim":
		return envIsLine, len(args) == 0
	case envIsLine + "startsWith":
		if first == "'K'" && len(args) == 1 {
			return envIsOwn, true
		}
		return "0", len(args) == 1 && allOf(jsPlain, args)
	case envIsLine + "includes":
		return "0", len(args) == 1 && allOf(jsPlain, args)
	}
	return "", false
}

// jsAsks is a pattern for a key of the script that is held against a text.
var jsAsks = regexp.MustCompile(`^\$W\$[gimu]*\.(?:exec|test)$`)

var jsWhole = regexp.MustCompile(`^\$W\$[gimu]*$`)

// trusted reports whether the name that a call starts with is that of a module, or of a function of it, wherever the
// script sets it.
func (r *envReader) trusted(callee, module string) bool {
	root, _, _ := strings.Cut(callee, ".")
	if root == "$"+module {
		return true // the module as require gives it
	}
	key := root + " " + module
	is, seen := r.trusts[key]
	if seen {
		return is
	}
	from := regexp.MustCompile(`^(?:import\b.*\bfrom\s*'` + module + `'|(?:const|let|var)\b[^=]*=\s*(?:await\s+)?(?:require|import)\(\s*'` + module + `'\s*\)(?:\.promises)?);?$`)
	word := regexp.MustCompile(`(?:^|[^\w$.'])` + regexp.QuoteMeta(root) + `(?:\s*(?:[^\w$\s.(']|$)|\s+[^\s.(])`)
	member := regexp.MustCompile(`(?:^|[^\w$.])` + regexp.QuoteMeta(root) + `(?:\.\w+)+\s*=[^=]`)
	for _, p := range r.ps {
		if member.MatchString(p.text) {
			is = false
			break
		}
		if !word.MatchString(noMembers(p.text)) {
			continue
		}
		if is = from.MatchString(p.text); !is {
			break
		}
	}
	r.trusts[key] = is
	return is
}

// noMembers is a text without the names of the members of its objects, which are no names of the script: {path: x}.
func noMembers(text string) string {
	var open, out []byte
	last := byte('{') // a line of an object may stand alone
	for i := 0; i < len(text); {
		if m := memberHead.FindString(text[i:]); m != "" && (last == '{' || last == ',') && (len(open) == 0 || open[len(open)-1] == '{') {
			i += len(m)
			last = ':'
			continue
		}
		end := i + 1
		switch c := text[i]; {
		case c == '\'':
			end = i + 1 + strings.IndexByte(text[i+1:], '\'') + 1
		case isWord(c) || c == '$':
			for end < len(text) && (isWord(text[end]) || text[end] == '$') {
				end++
			}
		case c == '(' || c == '[' || c == '{':
			open = append(open, c)
		case (c == ')' || c == ']' || c == '}') && len(open) > 0:
			open = open[:len(open)-1]
		}
		out = append(out, text[i:end]...)
		if c := text[end-1]; c != ' ' {
			last = c
		}
		i = end
	}
	return string(out)
}

var memberHead = regexp.MustCompile(`^[A-Za-z_$][\w$]*\s*:`)

// jsSep and the other patterns are what a regular expression of the script looks for.
var (
	jsSep     = regexp.MustCompile(`^(?:\\r\?)?\\n\+?$|^\(?\\r\?\\n\|\\[rn]\)?$|^\[\\r\\n\]\+?$`)
	jsPattern = regexp.MustCompile(`/\.+/`)
)

// patternPieces writes the regular expressions of a script back into what the tokenizer makes of it, each as what it
// looks for. The two have the same lines, and the same places on a line that no longer string is joined to.
func patternPieces(b []byte, readings [][]byte) [][]byte {
	src := bytes.Split(b, []byte("\n"))
	out := make([][]byte, 0, len(readings))
	for _, text := range readings {
		lines := bytes.Split(text, []byte("\n"))
		for i, l := range lines {
			same := i < len(src) && len(bytes.TrimSuffix(src[i], []byte("\r"))) == len(bytes.TrimSuffix(l, []byte("\r")))
			var cur []byte
			from := 0
			for _, m := range jsPattern.FindAllIndex(l, -1) {
				kind := "$x$"
				if same {
					switch re := string(src[i][m[0]+1 : m[1]-1]); {
					case jsSep.MatchString(re):
						kind = "$N$"
					case isPickText.MatchString(re):
						kind = "$W$"
					case isPick.MatchString(re):
						kind = "$R$"
					}
				}
				cur = append(append(cur, l[from:m[0]]...), kind...)
				from = m[1]
			}
			if from > 0 {
				lines[i] = append(cur, l[from:]...)
			}
		}
		out = append(out, bytes.Join(lines, []byte("\n")))
	}
	return out
}

// jsFrame is a bracket that is open. A block has the depth of the statement that it belongs to.
type jsFrame struct {
	sign  byte
	block bool
	depth int
}

var (
	// jsObject ends the text before a brace that opens an object, and jsHead is an if or a loop without a block.
	jsObject  = regexp.MustCompile(`(?:[=(,\[:?&|!+]|\b(?:return|default|typeof|in|of|new|await|yield|void|case|import|export|const|let|var))$`)
	jsHeadAt  = regexp.MustCompile(`^(?:if|for(?:\s+await)?|while)\s*\(`)
	jsElse    = regexp.MustCompile(`^else\b`)
	jsGoesOn  = regexp.MustCompile("^(?:[.?:&|*/%,<>=(\\[`]|\\+(?:[^+]|$)|-(?:[^-]|$)|!=|(?:in|instanceof|of|as)\\b)")
	jsLeadsOn = regexp.MustCompile(`(?:[.?:&|*%,<=(\[]|=>|[^+]\+|[^-]-)$`)
)

// jsPieces parts what the tokenizer writes of a script into its statements. ok is false when the brackets do not fit.
func jsPieces(b []byte) ([]piece, bool) {
	var out []piece
	var cur strings.Builder
	var stack []jsFrame
	depth := 0
	flush := func(opens bool) int {
		d := depth
		defer func() {
			if n := len(out); opens && n > 0 {
				out[n-1].opens = true
			}
		}()
		t := strings.TrimSpace(cur.String())
		cur.Reset()
		for t != "" { // an if with a statement on its line has it under it
			if jsElse.MatchString(t) {
				out = append(out, piece{text: wordElse, depth: d})
				t = strings.TrimSpace(t[len("else"):])
				if d++; t == "" && opens {
					return d - 1
				}
				continue
			}
			if jsHeadAt.MatchString(t) {
				if end := bracketEnd(t, strings.IndexByte(t, '(')); end < len(t) {
					out = append(out, piece{text: t[:end], depth: d})
					t = strings.TrimSpace(t[end:])
					d++
					continue
				}
			}
			out = append(out, piece{text: t, depth: d})
			return d
		}
		if opens {
			out = append(out, piece{depth: d})
		}
		return d
	}
	top := func() jsFrame {
		if len(stack) == 0 {
			return jsFrame{block: true}
		}
		return stack[len(stack)-1]
	}
	for i := 0; i < len(b); {
		c := b[i]
		switch c {
		case '"', '\'', '`':
			end, ok := jsString(b, i, 0)
			if !ok {
				return nil, false
			}
			text := string(b[i+1 : end-1])
			names := ""
			if c == '`' && strings.Contains(text, "${") {
				names, text = sumOf(text, strings.Index(text, "${"), strings.LastIndexByte(text, '}')), bracesOut(text)
			}
			cur.WriteString(stringPiece(text) + names)
			i = end
			continue
		case '\n':
			if top().block && strings.TrimSpace(cur.String()) != "" {
				next := bytes.TrimLeft(b[i:min(len(b), i+maxAddress)], " \t\r\n")
				if jsAwaits(strings.TrimSpace(cur.String())) || len(next) > 0 && jsGoesOn.Match(next) || jsLeadsOn.MatchString(lastOf(cur.String())) {
					cur.WriteByte(' ')
				} else {
					flush(false)
				}
			} else {
				cur.WriteByte(' ')
			}
		case ';':
			if top().block {
				flush(false)
			} else {
				cur.WriteByte(c)
			}
		case '(', '[':
			stack = append(stack, jsFrame{sign: c, depth: depth})
			cur.WriteByte(c)
		case '{':
			before := lastOf(cur.String())
			if before != "" && !jsAwaits(strings.TrimSpace(cur.String())) && !strings.HasSuffix(before, "=>") && jsObject.MatchString(before) {
				stack = append(stack, jsFrame{sign: c, depth: depth})
				cur.WriteByte(c)
				break
			}
			stack = append(stack, jsFrame{sign: c, block: true, depth: depth})
			depth = flush(true) + 1
		case ')', ']', '}':
			if len(stack) == 0 || stack[len(stack)-1].sign != map[byte]byte{')': '(', ']': '[', '}': '{'}[c] {
				return nil, false
			}
			f := top()
			stack = stack[:len(stack)-1]
			if f.block {
				flush(false)
				depth = f.depth
			} else {
				cur.WriteByte(c)
			}
		default:
			cur.WriteByte(c)
		}
		i++
	}
	flush(false)
	return out, len(stack) == 0
}

// jsAwaits reports whether a statement is the head of another one, which may stand on the next line.
func jsAwaits(t string) bool {
	for t != "" {
		if jsElse.MatchString(t) {
			t = strings.TrimSpace(t[len("else"):])
			continue
		}
		if !jsHeadAt.MatchString(t) {
			return false
		}
		t = strings.TrimSpace(t[bracketEnd(t, strings.IndexByte(t, '(')):])
	}
	return true
}

// lastOf is the end of a text, without the blanks after it.
func lastOf(s string) string {
	s = strings.TrimRight(s, " \t\n")
	return s[max(0, len(s)-16):]
}

// jsString finds the end of the string or the template that opens at i.
func jsString(b []byte, i, inside int) (int, bool) {
	if inside > maxPickDepth {
		return 0, false
	}
	q := b[i]
	for at := i + 1; at < len(b); at++ {
		switch {
		case b[at] == '\\':
			at++
		case b[at] == q:
			return at + 1, true
		case b[at] == '\n':
			return 0, false // the tokenizer joins the lines of a string
		case q == '`' && b[at] == '$' && at+1 < len(b) && b[at+1] == '{':
			open := 0
			for at++; at < len(b); at++ {
				if c := b[at]; c == '{' {
					open++
				} else if c == '}' {
					if open--; open == 0 {
						break
					}
				} else if c == '"' || c == '\'' || c == '`' {
					end, ok := jsString(b, at, inside+1)
					if !ok {
						return 0, false
					}
					at = end - 1
				}
			}
		}
	}
	return 0, false
}
