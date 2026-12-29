package rules

import (
	"bytes"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// This file tells a script that loads its settings from a .env file from one
// that takes the file. Both name it and call the network. Ordinary are only
// the uses known to be so: in a comment or a message, loaded, looked for,
// written, or read for one key that the script names.

var (
	// envPath is a .env file as a string of code: one word, or a path with
	// a directory in it. envWord is one as a word of a shell command.
	envPath = regexp.MustCompile("[\"'`]([^\"'`\\s]*\\.env(?:\\.[\\w.-]+)?|[$/.~][^\"'`\\n]*(?:/|\\$\\{)[^\"'`\\n]*\\.env(?:\\.[\\w.-]+)?)[\"'`]") // a path with a space starts as one
	envWord = regexp.MustCompile(`(?:^|[\s=<(])([\w./~${}@-]*\.env(?:\.[\w.-]+)?)(?:$|[\s;)|&<>])`)

	// joinedTo ends the text before the last part of a path.
	joinedTo = regexp.MustCompile(`(?:(?:\bpath|\bos\.path|\bfilepath|\bFile)?\.?\b(?:join|resolve|Join)\((?:[^()\n]|\([^()\n]*\))*,\s*|[\w.()\]\[]+\s*/\s*)$`)
	// loadsBefore is what may stand before the path, or before a variable that
	// holds it, and loadsAfter what may follow.
	loadsBefore = regexp.MustCompile(`(?:\b(?:load_dotenv|find_dotenv|loadEnvFile|existsSync|isfile|exists|config)\(\s*(?:\{\s*path:\s*|dotenv_path\s*=\s*)?(?:Path\(\s*)?|\bdotenv_path\s*=\s*|(?:^|[;&|({]|\bthen|\bdo)\s*(?:source|\.)\s+|--env-file[= ]\s*|\[\[?\s+(?:!\s+)?-[a-zA-Z]\s+|\btest\s+(?:!\s+)?-[a-zA-Z]\s+|>>?\s*|\btee\s+(?:-a\s+)?|\b(?:touch|rm|rm -f|chmod\s+[0-7]+)\s+)["']?$`)
	loadsAfter  = regexp.MustCompile("^[\"'`]?\\)*\\.(?:exists|is_file|write_text|touch)\\(")
	// heldBy is an assignment that ends right before the path.
	heldBy = regexp.MustCompile(`(?:^|[\s;(])([A-Za-z_]\w*)\s*(?::\s*\w+\s*)?=\s*(?:Path\(\s*)?$`)
	// takesAll is the whole environment, which then holds the file, as one
	// value that code can send.
	takesAll = regexp.MustCompile(`(?i)\bin\s+os\.environ\.items\(\)\s*\}|\b(?:json|data|body|content|dumps|stringify|post|send|encode|urlencode)\b[^\n]{0,30}(?:os\.environ|process\.env)\s*(?:[,)}]|$)` +
		`|\{\s*\.\.\.process\.env\s*\}|\bObject\.(?:entries|assign|keys|values)\([^)\n]*process\.env\s*[,)]|\bDeno\.env\.toObject\(|\$\((?:env|printenv)\)|(?:^|[^.\w])(?:env|printenv)\s*\|`)
	// givesConfig keeps what dotenv.config gives, which has all the keys of the
	// file in it, and ofClass ends the text before a name that a class holds.
	givesConfig = regexp.MustCompile(`=\s*(?:await\s+)?(?:\w+|require\([^()\n]*\))\.config\(|\bconfig\([^\n]*\)\??\.parsed\b`)
	ofClass     = regexp.MustCompile(`\b(?:self|cls|this|[A-Z]\w*)\.$`)
	// envCopy is a copy of the whole environment, as a script makes to give
	// a child process its settings, and childEnv the setting it goes to.
	envCopy  = regexp.MustCompile(`\bdict\(\s*os\.environ\s*[,)]|\{\s*\*\*os\.environ\b|\bos\.environ\.copy\(\s*\)`)
	childEnv = regexp.MustCompile(`[(,]\s*env\s*=\s*$`)
	// sendsBefore and sendsAfter are what stand around a value that is
	// sent, shown, turned into text or walked through, and sendsCall the
	// functions that do so, as the innermost call that a value is passed to.
	sendsBefore = regexp.MustCompile(`\b(?:json|data|body|content|params|files|payload|headers|auth|cookies|input)\s*=[^\n]*$|\b(?:` + sendCalls + `)\s*\([^\n]*$|\{[^}\n]*$|\[[^\]\n]*$|%\s*(?:\([^)\n]*)?$|\bin\s+$|\byield\b`)
	sendsAfter  = regexp.MustCompile(`^\s*\.\s*(?:items|values|keys|copy|__iter__|__repr__|__str__)\b|^\s*[%+]`)
	sendsCall   = wordSet(sendCalls)
	// returns is a return statement up to a value it gives back as it is;
	// callee is the function a call names and keyword the parameter a value
	// is given to by name.
	inBraces  = regexp.MustCompile(`\{[^}"'\n]*$`)
	setsIt    = regexp.MustCompile(`^\s*=(?:[^=]|$)`)
	returns   = regexp.MustCompile(`^\s*return\s+(?:[^()\[\]{}\n]*,\s*)?$`)
	callee    = regexp.MustCompile(`\.?[A-Za-z_]\w*\s*$`)
	keyword   = regexp.MustCompile(`[(,]\s*([A-Za-z_]\w*)\s*=\s*$`)
	identOnly = regexp.MustCompile(`^[A-Za-z_]\w*$`)
	pyDef     = regexp.MustCompile(`(?m)^([ \t]*)(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(([^)]*)\)`)
	// inMessage is a command that only prints its words, up to the path.
	inMessage = regexp.MustCompile("(?:^|[;&|{(])\\s*(?:echo|printf|log|info|warn|error|fail|die|ok)\\s[^;&|$`()]*$")
	shebang   = regexp.MustCompile(`^#![^\n]*sh\b`)
	// assigned is the rest of a line that gives a variable a new value.
	assigned = regexp.MustCompile(`^\s*(?::\s*\w+\s*)?=[^=]`)
	ident    = regexp.MustCompile(`\$?\{?\b[A-Za-z_]\w*\b`)
)

const sendCalls = "dumps|dump|stringify|post|put|patch|send|sendall|sendto|write|writelines|urlopen|Request|request|urlencode|b64encode|encode|print|pprint|log|info|warning|debug|error|str|repr|bytes|format|join|list|tuple|sorted|zip|map|filter|vars"

func wordSet(words string) map[string]bool {
	set := map[string]bool{}
	for _, w := range strings.Split(words, "|") {
		set[w] = true
	}
	return set
}

var shellExts = map[string]bool{".sh": true, ".bash": true, ".zsh": true, ".ksh": true, ".command": true, ".envrc": true, ".mk": true, "": true}

// loadsEnvOnly reports whether every .env file that the script names is named
// in an ordinary way, or opened for keys that the script names. reads says that
// the script opens one itself, and depth how many directories it is below that of
// its skill.
func loadsEnvOnly(path string, b []byte, reads bool, depth int) bool {
	if takesAll.Match(b) || !copiesForChild(b) {
		return false
	}
	return !reads && namesEnvOnly(path, b) || picksOwnKeys(path, b, depth)
}

// namesEnvOnly reports whether a script only loads its .env files, looks for
// them, writes them or tells about them.
func namesEnvOnly(path string, b []byte) bool {
	if givesConfig.Match(b) {
		return false
	}
	ext := strings.ToLower(filepath.Ext(path))
	shell := shebang.Match(b) || shellExts[ext] || scriptNames[strings.ToLower(filepath.Base(path))]
	type place struct{ start, end int }
	var paths []place
	eachSubmatch(envPath, b, func(loc []int) bool {
		if (b[loc[0]] != '`' || (ext != ".py" && (loc[0] == 0 || b[loc[0]-1] != '`'))) && !inMessage.Match(lineBefore(b, loc[0])) { // in Python a backtick is no quote
			paths = append(paths, place{loc[2], loc[3]})
		}
		return true
	})
	if shell {
		eachSubmatch(envWord, b, func(loc []int) bool {
			if !inMessage.Match(lineBefore(b, loc[2])) {
				paths = append(paths, place{loc[2], loc[3]})
			}
			return true
		})
	}
	// Each path is ordinary by where it stands, or through a name that holds
	// it, which is looked at in a pass over the script.
	held := map[string]bool{}
	for _, p := range paths {
		name := b[p.start:p.end]
		before, after := lineBefore(b, p.start), lineAfter(b, p.end)
		switch {
		case comment.Match(before), sampleSuffix.Match(bytes.TrimPrefix(name, []byte(".env"))), noSecret.Match(name), envObjectEnd.Match(name):
		case loadsAt(before, after):
		default:
			trimmed := bytes.TrimRight(before, "\"'`")
			if loc := joinedTo.FindIndex(trimmed); loc != nil {
				trimmed = trimmed[:loc[0]]
			}
			m := heldBy.FindSubmatchIndex(trimmed)
			if m == nil || setsMore(trimmed[:m[2]]) {
				return false
			}
			held[string(trimmed[m[2]:m[3]])] = true
		}
	}
	if len(held) == 0 {
		return true
	}
	ordinary := true
	eachMatch(ident, b, func(loc []int) bool {
		name := strings.TrimLeft(string(b[loc[0]:loc[1]]), "${")
		before, rest := lineBefore(b, loc[0]), lineAfter(b, loc[1])
		if !held[name] || bytes.HasSuffix(before, []byte(".")) && !ofClass.Match(before) {
			return true
		}
		ordinary = comment.Match(before) || inMessage.Match(before) || assigned.Match(rest) || loadsAt(before, bytes.TrimPrefix(rest, []byte("}")))
		return ordinary
	})
	return ordinary
}

// setsMore reports whether the text before a name that is set to a path gives
// the path to another name too: P = Q = path, or P, Q = path, x.
func setsMore(before []byte) bool {
	before = bytes.TrimSpace(before)
	return bytes.HasSuffix(before, []byte("=")) || bytes.HasSuffix(before, []byte(",")) && !bytes.ContainsAny(before, "=(")
}

// loadsAt reports whether the text around a path, or a variable that holds
// one, loads the file, looks for it or writes it.
func loadsAt(before, after []byte) bool {
	before = bytes.TrimRight(before, "\"'`")
	if loc := joinedTo.FindIndex(before); loc != nil {
		before = before[:loc[0]]
	}
	return loadsBefore.Match(before) || loadsAfter.Match(after)
}

func lineBefore(b []byte, at int) []byte { return b[bytes.LastIndexByte(b[:at], '\n')+1 : at] }

func lineAfter(b []byte, at int) []byte {
	line, _, _ := bytes.Cut(b[at:], []byte("\n"))
	return line
}

// copiesForChild reports whether each copy of the whole environment that a
// script makes is one it may give a child process: one of the names that
// the copy flows to is a child's env= setting, and none of them is sent,
// shown, turned into text or walked through. A name flows on to a name that
// is set to it, to the function that returns it and to the parameter of a
// function of the script that it is passed to; other flows are not followed.
func copiesForChild(b []byte) bool {
	const most, longest, copies = 32, 400, 16
	var funcs pyFuncs
	var defs [][]int
	ok, seen := true, 0
	eachMatch(envCopy, b, func(loc []int) bool {
		if seen++; seen > copies { // each copy is a pass over the script
			ok = false
			return false
		}
		before := lineBefore(b, loc[0])
		if childEnv.Match(before) {
			return true
		}
		names := map[string]bool{}
		var todo []string
		add := func(n string) {
			if n != "" && n != "self" && !names[n] {
				names[n] = true
				todo = append(todo, n)
			}
		}
		if funcs == nil {
			funcs, defs = readFuncs(b), pyDef.FindAllSubmatchIndex(b, -1)
		}
		set := setNames(before)
		if set == nil {
			fn, params := passedTo(b[max(0, loc[0]-longest):loc[0]], funcs)
			if !funcs.has(fn) {
				ok = false
				return false
			}
			set = params
		}
		for _, n := range set {
			add(n)
		}
		given := false
		for len(todo) > 0 && ok {
			if len(names) > most {
				ok = false
				break
			}
			name := todo[0]
			todo = todo[1:]
			for at := 0; ok; {
				i := bytes.Index(b[at:], []byte(name))
				if i < 0 {
					break
				}
				start, end := at+i, at+i+len(name)
				at = end
				if (start > 0 && isWord(b[start-1])) || (end < len(b) && isWord(b[end])) {
					continue
				}
				before, after := lineBefore(b, start), lineAfter(b, end)
				switch {
				case len(before) > longest:
					ok = false
				case inString(before):
					ok = !inBraces.Match(before) // a template may hold the value
				case comment.Match(before), setsIt.Match(after): // a name that is set, or a parameter's
				case childEnv.Match(before):
					given = true
				case sendsBefore.Match(before) || sendsAfter.Match(after):
					ok = false
				case returns.Match(before):
					add(enclosing(b, defs, start, before))
				default:
					fn, params := passedTo(b[max(0, start-longest):start], funcs)
					switch {
					case sendsCall[fn]:
						ok = false
					case funcs.has(fn):
						for _, p := range params {
							add(p)
						}
					case !bytes.ContainsAny(before, "([{"):
						for _, n := range setNames(before) {
							add(n)
						}
					}
				}
			}
		}
		ok = ok && given
		return ok
	})
	return ok
}

// setNames is the names that the text before a value sets to it: x = , or
// a, b = , or x = y = ; an item or a field gives the name it belongs to.
// It is nil when the text sets nothing.
func setNames(before []byte) []string {
	parts := strings.Split(string(before), "=")
	if len(parts) < 2 || strings.TrimSpace(parts[len(parts)-1]) != "" {
		return nil
	}
	var names []string
	for _, lhs := range parts[:len(parts)-1] {
		if lhs == "" || strings.ContainsAny(lhs[len(lhs)-1:], "!<>") {
			return nil
		}
		lhs, _, _ = strings.Cut(lhs, ":")
		for _, part := range strings.Split(lhs, ",") {
			part, _, _ = strings.Cut(part, "[")
			part = strings.Trim(strings.TrimSpace(part), "()*")
			if j := strings.LastIndexByte(part, '.'); j >= 0 {
				part = part[j+1:]
			}
			if part == "" || !identOnly.MatchString(part) {
				return nil
			}
			names = append(names, part)
		}
	}
	return names
}

// pyFuncs is the parameters of each function that a script defines.
type pyFuncs map[string][]string

func (f pyFuncs) has(fn string) bool { _, ok := f[fn]; return ok }

func readFuncs(b []byte) pyFuncs {
	funcs := pyFuncs{}
	for _, m := range pyDef.FindAllSubmatch(b, -1) {
		var params []string
		for _, p := range strings.Split(string(m[3]), ",") {
			p, _, _ = strings.Cut(p, "=")
			p, _, _ = strings.Cut(p, ":")
			params = append(params, strings.Trim(strings.TrimSpace(p), "*"))
		}
		funcs[string(m[2])] = append(funcs[string(m[2])], params...)
	}
	return funcs
}

// passedTo is the function that a value is passed to, given the text before
// it, and for a function of the script the parameter it is passed as. When
// the place is not clear it gives every parameter.
func passedTo(before []byte, funcs pyFuncs) (string, []string) {
	depth, commas, open := 0, 0, -1
	for i := len(before) - 1; i >= 0 && open < 0; i-- {
		switch before[i] {
		case ')', ']', '}':
			depth++
		case '(', '[', '{':
			if depth == 0 {
				open = i
			}
			depth--
		case ',':
			if depth == 0 {
				commas++
			}
		}
	}
	if open < 0 || before[open] != '(' {
		return "", nil
	}
	call := callee.Find(before[:open])
	if call == nil {
		return "", nil
	}
	fn := strings.TrimSpace(strings.TrimLeft(string(call), "."))
	params, ok := funcs[fn]
	if !ok {
		return fn, nil
	}
	if m := keyword.FindSubmatch(before); m != nil {
		return fn, []string{string(m[1])}
	}
	if call[0] == '.' && len(params) > 0 && (params[0] == "self" || params[0] == "cls") {
		params = params[1:]
	}
	if commas < len(params) && params[commas] != "" {
		return fn, []string{params[commas]}
	}
	return fn, params
}

// enclosing is the function whose body holds a line of a script, given
// where the script defines each function. It looks back over a few only.
func enclosing(b []byte, defs [][]int, at int, before []byte) string {
	indent := len(before) - len(bytes.TrimLeft(before, " \t"))
	n := sort.Search(len(defs), func(i int) bool { return defs[i][0] >= at })
	for i := n - 1; i >= 0 && i >= n-16; i-- {
		if d := defs[i]; d[3]-d[2] < indent {
			return string(b[d[4]:d[5]])
		}
	}
	return ""
}

// inString reports whether the text before a word on its line leaves a
// string open.
func inString(before []byte) bool {
	var open byte
	for i := 0; i < len(before); i++ {
		switch c := before[i]; {
		case open != 0 && c == '\\':
			i++
		case open == 0 && (c == '"' || c == '\''):
			open = c
		case c == open:
			open = 0
		}
	}
	return open != 0
}

func isWord(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}
