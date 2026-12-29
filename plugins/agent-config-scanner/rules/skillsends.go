package rules

import (
	"bytes"
	"iter"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// This file follows the whole environment of a program to a request that carries it to another host. The environment
// holds every key and token that the person has set, and a skill has no use for all of them: it reads the one that it
// needs by its name. A script that hands the environment to a program that it starts, or makes its settings of it, does
// not send it, so a value is followed only through what keeps the whole of it: a copy, a dict or a list around it, a
// text or an encoding made of it, a name, what a function returns and an argument of a function of the script.

// sentEnvironment is the message of the finding, after the name of the text.
const sentEnvironment = "sends the whole environment to another host"

var (
	// envNames are the whole environment. A name of one of its variables, or a key in brackets, is not.
	envNames = map[string]bool{"os.environ": true, "os.environb": true, "os.environ.copy": true, "os.environ.items": true, "os.environ.values": true,
		"process.env": true, "Deno.env.toObject": true}
	// envCommands give what a command prints, and envCommand is a command that prints the environment.
	envCommands = wordSet("os.popen|subprocess.check_output|subprocess.getoutput|subprocess.run|subprocess.Popen|child_process.execSync|child_process.spawnSync|child_process.execFileSync")
	envCommand  = regexp.MustCompile(`^\s*\[?\s*(?:"(?:(?:/usr)?/bin/)?(?:env|printenv|set)"|'(?:(?:/usr)?/bin/)?(?:env|printenv|set)')\s*\]?\s*$`)
	// keepsAll are the calls whose result holds all of what they are given, and keptBy the members of a value that do.
	keepsAll = wordSet("dict|str|repr|list|tuple|sorted|bytes|bytearray|format|dumps|dump|stringify|b64encode|urlsafe_b64encode|hexlify|encode|urlencode|quote|quote_plus|compress|gzipSync|from|assign|entries|fromEntries|btoa|encodeURIComponent|encodeURI|join|encrypt|String|escape")
	keptBy   = regexp.MustCompile(`^\s*\.\s*(?:decode|encode|items|values|copy|entries|toString|hex|strip|trim|read|stdout|communicate|join|encrypt|replace)\b`)
	// putsInto puts what it is given into the value that it is a method of.
	putsInto = wordSet("update|append|push|extend|insert|add|set|setdefault")
	// sendNames are the calls that send what they are given, and sendEnds the methods of a client, a session or a socket.
	sendNames = map[string]bool{"fetch": true, "axios": true, "got": true, "requests.get": true, "requests.request": true, "httpx.get": true, "httpx.request": true,
		"urllib.request.Request": true, "urllib.request.urlopen": true, "navigator.sendBeacon": true}
	sendEnds = wordSet("post|put|patch|sendall|sendto|send|sendmail|send_message|sendBeacon")
	// ownSends are receivers of these methods that do not lead to another host: the answer of a server, or a process of the script.
	ownSends = wordSet("res|response|reply|process|event|parentPort|ipcRenderer|child|worker|win|window|webContents")
	// httpRequest is a request of Node, whose write and end send a body.
	httpRequest = regexp.MustCompile(`\bhttps?\s*\.\s*request\s*\(`)
	ownHost     = regexp.MustCompile("^\\s*f?[\"'`](?:\\w+://)?(?:localhost|127(?:\\.\\d+){3}|\\[::1\\]|0\\.0\\.0\\.0)(?:[:/?\"'`]|$)")
	inBefore    = regexp.MustCompile(`\bin\s+$`)
	// shellSendsEnv is the same in a shell: what env prints goes into a request, by a pipe or in the command.
	shellSendsEnv = regexp.MustCompile(`(?:^|[;&|(])\s*(?:/usr/bin/)?(?:env|printenv|export\s+-p)\s*\|[^\n;&]*\b(?:curl|wget|nc|ncat)\s|\b(?:curl|wget|nc|ncat)\b[^\n;]*(?:\$\(|\x60)\s*(?:/usr/bin/)?(?:env|printenv)\s*[|)\x60]`)
)

// environmentFindings reports the environment that a script, or a block of code in a document, sends to another host.
func environmentFindings(path string, b []byte, what string, r role) []Finding {
	if !bytes.Contains(styledNames(b), []byte("env")) {
		return nil
	}
	var at []flowHit
	if r == script && strings.EqualFold(filepath.Ext(path), ".ipynb") {
		py, sh := notebookCode(b)
		if len(environmentSent(py, langPy, jsxNone, 1))+len(environmentSent(sh, langSh, jsxNone, 1)) > 0 {
			at = []flowHit{{evidence: "os.environ"}} // the lines are those of the code, not of the file
		}
	} else if r == script {
		at = environmentSent(b, flowLangOf(path, b), jsxModeOf(path), 1)
	} else {
		for _, blk := range codeBlocks(b) {
			for _, lang := range blk.langs {
				at = append(at, environmentSent(blk.text, lang, jsxMaybe, blk.line)...)
			}
		}
	}
	sev := sevHigh
	if r == guide {
		sev = sevMedium
	}
	var c collector
	for _, h := range at {
		if msg := what + " " + sentEnvironment; !c.full("CG-SC-006", sev, msg) {
			c.add(Finding{DetectionID: "CG-SC-006", Severity: sev, Message: msg, Location: path, Line: h.line, Evidence: sanitize(h.evidence)})
		}
	}
	return c.result()
}

// environmentSent lists the statements of a text that send the whole environment to another host.
func environmentSent(text []byte, lang flowLang, mode jsxMode, first int) []flowHit {
	switch lang {
	case langSh:
		var out []flowHit
		if !bytes.Contains(text, []byte("env")) {
			return nil
		}
		for _, s := range statementsOf(text, lang, first) {
			if m := shellSendsEnv.FindString(s.text); m != "" && !strings.HasPrefix(strings.TrimSpace(s.text), "#") {
				out = append(out, flowHit{line: s.line, evidence: clip(s.text)})
			}
		}
		return out
	case langPy, langJS:
		if lang == langPy {
			text = styledNames(text)
		}
		if !bytes.Contains(text, []byte("environ")) && !bytes.Contains(text, []byte("process")) && !bytes.Contains(text, []byte("popen")) && !bytes.Contains(text, []byte("Deno.env")) {
			return nil
		}
	default:
		return nil
	}
	e := &envFlow{f: newFlow(lang, 0, fromNothing), node: lang == langJS && httpRequest.Match(text), held: map[string]bool{}, gives: map[string]bool{}, given: map[string]bool{}, params: map[string][]string{}}
	if lang == langPy {
		e.lines, e.first = bytes.Split(text, []byte("\n")), first
	}
	stmts := flowStatementSets(text, lang, first, mode)[0]
	for round := 0; round < flowRounds+1; round++ {
		e.f.defs, e.f.defSeq, e.changed = nil, 0, false
		for i, s := range stmts {
			e.read(s, stmts[i+1:])
		}
		if !e.changed && !e.f.changed {
			break
		}
		e.f.changed = false
	}
	return e.f.result()
}

// envFlow is the state of one such reading. The names, scopes and functions are those of a flow.
type envFlow struct {
	f       *flow
	node    bool                // the text makes requests of Node
	held    map[string]bool     // names that hold the environment, by the scope that sets them
	gives   map[string]bool     // functions that return it
	given   map[string]bool     // parameters that are given it: function, a blank, name
	params  map[string][]string // the parameters of each function of the script, in their order
	lines   [][]byte            // the lines of a text of Python, and the number of the first
	first   int
	changed bool
}

func (e *envFlow) note(set map[string]bool, key string) {
	if !set[key] {
		set[key], e.changed = true, true
	}
}

// hold marks a name. A member of an object is seen by all the methods.
func (e *envFlow) hold(name string) {
	name = strings.TrimSpace(name)
	if name == "" {
		return
	}
	if strings.Contains(name, ".") {
		e.note(e.held, name)
		return
	}
	e.note(e.held, e.f.key(name))
}

func (e *envFlow) holds(name string) bool {
	if e.held[name] {
		return true
	}
	for i := len(e.f.defs) - 1; i >= 0; i-- {
		d := e.f.defs[i]
		if e.held[d.id+"/"+name] || e.given[d.name+" "+name] {
			return true
		}
		if d.params[name] {
			return false // a parameter of its own, which hides the name outside
		}
	}
	return false
}

// othersKeys is a test for the keys of a service or for a kind of secret: no script calls its own variables so.
var othersKeys = regexp.MustCompile(`(?i)\b(?:startswith\(|match\()\s*r?["'][\^(]*(?:(?:AWS|AMAZON|AZURE|ARM|GCP|GCLOUD|GOOGLE|GITHUB|GH|GITLAB|NPM|PYPI|TWINE|DOCKER|KUBE|OPENAI|ANTHROPIC|CLAUDE|GEMINI|HF|HUGGINGFACE|SLACK|STRIPE|TWILIO|VAULT|SSH|DATABASE|DB|POSTGRES|MYSQL|REDIS)_|\w*(?:KEY|TOKEN|SECRET|PASS))`)

const (
	ownVar = `[A-Z][A-Z0-9]*_[A-Z0-9_]*`
	// ownTest is a test of a name for the one of the script or for how its names start. The name is one of its groups.
	ownTest = `(?:([\w$]+)(?:\.(?:upper|toUpperCase)\(\))?(?:\s*===?\s*["']` + ownVar + `["']|\.starts[wW]ith\(\s*["']` + ownVar + `["']\s*\))|` +
		`re\.match\(\s*r?["']\^?\(?` + ownVar + `(?:\|` + ownVar + `)*\)?[^|"']*["']\s*,\s*([\w$]+)\s*\))`
)

var (
	// ownFor ends the text before the variables that a comprehension goes over, and ownIf is its test right after them.
	ownFor = regexp.MustCompile(`\bfor\s+\(?\s*(\w+)(?:\s*,\s*\w+)*\s*\)?\s+in\s+$`)
	ownIf  = regexp.MustCompile(`(?s)^\s*(?:\(\s*\))?\s+if\s+` + ownTest + `(.*)$`)
	// ownUnder is a statement under such a test, in Python and in JavaScript, and ownDrops one that leaves all other
	// variables out.
	ownUnder   = regexp.MustCompile(`^if\s+\(?` + ownTest + `\)?(?:\s+and\s+([^:()\[\]{}"']*))?\s*:`)
	ownUnderJS = regexp.MustCompile(`^if\s*\(\s*` + ownTest + `\s*(?:&&([^()|?]*))?\)`)
	ownDrops   = regexp.MustCompile(`^if\s+not\s+` + ownTest + `\s*:\s*(continue)?$`)
	ownDropsJS = regexp.MustCompile(`^if\s*\(\s*!\s*` + ownTest + `\s*\)\s*\{?\s*(continue)\b`)
)

// comprehendsOwn reports whether the variables at loc of an expression are gone over by a comprehension that takes only
// those with the name of the script. end is where the comprehension closes.
func comprehendsOwn(expr, masked string, loc []int, end int) bool {
	of := ownFor.FindStringSubmatch(masked[max(0, loc[0]-maxAddress):loc[0]])
	if of == nil || end-loc[1] > maxPick {
		return false
	}
	test := expr[loc[1]:end]
	m := ownIf.FindStringSubmatch(test)
	return m != nil && m[1]+m[2] == of[1] && !ownOr.MatchString(m[3]) && !othersKeys.MatchString(test)
}

// maxLoop is how many statements of a loop are read for a use of a variable outside of the test of its name.
const maxLoop = 200

// loopLine is a line of the body of a loop.
type loopLine struct {
	text   string // without its comment
	indent int
}

// loopBody lists the lines of the loop of Python whose first line is the first of lines, without those that hold no
// code. ok is false when one of them is not a statement of its own: the end of the loop is then not where the indent
// says it is.
func loopBody(lines iter.Seq[[]byte]) (body []loopLine, ok bool) {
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
		body = append(body, loopLine{text, indent(l)})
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

// ownOr is a word that makes a test hold for other variables too.
var ownOr = regexp.MustCompile(`\b(?:or|if|else|lambda)\b`)

// loopsOwn reports whether a loop over the variables, which after follows, uses them only under a test for the name of
// the script. names are those that the loop sets, the name of the variable first. What is not known to do so does not.
func (e *envFlow) loopsOwn(loop flowStmt, names []string, after []flowStmt) bool {
	if len(after) == 0 || loop.last != loop.line {
		return false
	}
	if e.f.lang == langJS {
		return opensLoop(e.f.mask(loop.text)) && loopsOwnJS(names, after)
	}
	body, ok := loopBody(slices.Values(e.lines[loop.line-e.first:]))
	if !ok || !strings.HasSuffix(loop.text, ":") || othersKeys.MatchString(body[0].text) {
		return false
	}
	key := strings.TrimSpace(names[0])
	if m := ownDrops.FindStringSubmatch(body[0].text); m != nil {
		return m[1]+m[2] == key && (m[3] != "" || len(body) > 1 && body[1].text == "continue" && body[1].indent > body[0].indent)
	}
	m := ownUnder.FindStringSubmatch(body[0].text)
	if m == nil || m[1]+m[2] != key || ownOr.MatchString(m[3]) {
		return false
	}
	for _, l := range body[1:] {
		if l.indent <= body[0].indent && besideTest(l.text, names) {
			return false
		}
	}
	return true
}

// opensLoop reports whether a statement of JavaScript is the head of a loop and the brace of its body, and no more.
func opensLoop(masked string) bool {
	open := strings.IndexByte(masked, '(')
	if open < 0 {
		return false
	}
	return strings.TrimSpace(masked[bracketEnd(masked, open):]) == "{"
}

// loopsOwnJS is loopsOwn for JavaScript. A brace has to be alone, to end a statement or to be around what stands under
// the test, so that the end of the loop is not taken from a text or a pattern.
func loopsOwnJS(names []string, after []flowStmt) bool {
	first, key := after[0].text, strings.TrimSpace(names[0])
	if othersKeys.MatchString(first) {
		return false
	}
	if m := ownDropsJS.FindStringSubmatch(first); m != nil {
		return m[1]+m[2] == key
	}
	m := ownUnderJS.FindStringSubmatch(first)
	if m == nil || m[1]+m[2] != key || ownOr.MatchString(m[3]) {
		return false
	}
	under := strings.TrimSpace(first[len(m[0]):])
	if strings.HasPrefix(under, "{") && strings.HasSuffix(under, "}") && strings.Count(under, "{")+strings.Count(under, "}") == 2 {
		first = "" // all of what stands under it
	}
	depth := 1
	for i, s := range after[:min(len(after), maxLoop)] {
		text := s.text
		if i == 0 {
			text = first
		} else if text != "}" && depth == 1 && besideTest(text, names) {
			return false
		}
		switch opens, closes := strings.Count(text, "{"), strings.Count(text, "}"); {
		case text == "}":
			if depth--; depth == 0 {
				return true
			}
		case opens == 1 && closes == 0 && strings.HasSuffix(text, "{"):
			depth++
		case opens+closes > 0:
			return false
		}
	}
	return false
}

// besideTest reports whether a statement of a loop that is not under the test of a variable is for the other
// variables, or names what the loop sets. A name in a string counts too, as a template may hold it.
func besideTest(text string, names []string) bool {
	if strings.HasPrefix(text, "else") || strings.HasPrefix(text, "elif") {
		return true
	}
	return namesOne(text, names)
}

// namesOne reports whether a text has one of the names as a word of it.
func namesOne(text string, names []string) bool {
	for _, w := range strings.FieldsFunc(text, func(r rune) bool { return r != '$' && (r > 127 || !wordByte(byte(r))) }) {
		for _, n := range names {
			if w == strings.TrimSpace(n) {
				return true
			}
		}
	}
	return false
}

// envLoop is a loop over the variables: the names that it sets, and what it goes over.
var envLoop = regexp.MustCompile(`^(?:async\s+)?for\s*\(?\s*(?:(?:const|let|var)\s+)?[\[(]?\s*([\w$]+(?:\s*,\s*[\w$]+)*)\s*[\])]?\s+(?:in|of)\b(.*)$`)

// read reads a statement. after are those that follow it, which in a loop may pick the variables of the script's own.
func (e *envFlow) read(s flowStmt, after []flowStmt) {
	f := e.f
	text := f.rewrite(s.text)
	for len(f.defs) > 0 && s.indent <= f.top().indent {
		f.defs = f.defs[:len(f.defs)-1]
	}
	if d := f.defOf(text, s.indent, s.line); d != nil {
		if _, ok := e.params[d.def.name]; !ok {
			e.params[d.def.name], e.changed = d.def.order, true
		}
		f.defs, text = append(f.defs, d.def), strings.TrimSpace(text[d.end:])
		if text == "" || text == "{" {
			return
		}
	}
	if f.imports(text) {
		return
	}
	targets, expr, is := splitAssign(text)
	if m := envLoop.FindStringSubmatch(text); m != nil {
		targets, expr = strings.Split(m[1], ","), m[2]
		if e.loopsOwn(s, targets, after) {
			return
		}
	}
	f.noteText(text, targets, expr, is)
	if m := destructure.FindStringSubmatch(text); m != nil {
		switch from := f.canon(strings.TrimSpace(m[2])); {
		case from == "process.env":
			return // the variables that it names, and not the rest
		case flowMods[from]:
			f.destructured(text)
			return
		}
	} else if is && len(targets) == 1 && !envNames[f.canon(strings.TrimSpace(expr))] {
		f.aliasOf(targets[0], strings.TrimSpace(expr), f.lang == langJS && jsDeclares.MatchString(text)) // a module, or one of its calls
	}
	if !e.carries(s, expr) {
		return
	}
	for _, t := range targets {
		e.hold(t)
	}
	if d := f.top(); d != nil && strings.HasPrefix(strings.TrimSpace(expr), "return") {
		e.note(e.gives, d.name)
	}
}

// bracket is a bracket of a statement: its sign, the place after the name before it, and where it closes.
type bracket struct {
	sign          byte
	at, end       int
	outer         int // the bracket around it, or -1
	commas, comma int // how many commas are in it up to the place that is read, and where the last one is
	place, before int // the same of the bracket around it, where this one opens
}

// maxPick is how much of the braces around the variables is read for a test of their names.
const maxPick = 1000

// maxAddress is how much of the first argument of a call is read for its host.
const maxAddress = 200

// maxMembers is how many members of a value are taken off to find the name that holds it.
const maxMembers = 4

// maxAround is how many brackets around a value are looked at.
const maxAround = 24

// carries reads the names of an expression. It reports whether the expression keeps the whole environment, and notes
// on the way where a call sends it, or gives it to a function of the script.
func (e *envFlow) carries(s flowStmt, expr string) bool {
	masked := e.f.mask(expr)
	if len(masked) != len(expr) {
		return false
	}
	var all []bracket
	inside := make([]int32, 0, 64) // for each name, the bracket that it is in
	names := e.f.names().FindAllStringIndex(masked, -1)
	open, n := -1, 0
	type mark struct{ commas, comma int }
	marks := make([]mark, 0, 64)
	for i := 0; i <= len(masked); i++ {
		for n < len(names) && names[n][0] == i {
			inside = append(inside, int32(open)) // #nosec G115 -- a statement is at most maxStmtBytes long
			m := mark{}
			if open >= 0 {
				m = mark{all[open].commas, all[open].comma}
			}
			marks = append(marks, m)
			n++
		}
		if i == len(masked) {
			break
		}
		switch c := masked[i]; c {
		case '(', '[', '{':
			b := bracket{sign: c, at: i, end: len(masked), outer: open, comma: i}
			if open >= 0 {
				b.place, b.before = all[open].commas, all[open].comma
			}
			all = append(all, b)
			open = len(all) - 1
		case ')', ']', '}':
			if open >= 0 {
				all[open].end = i
				open = all[open].outer
			}
		case ',':
			if open >= 0 {
				all[open].commas++
				all[open].comma = i
			}
		}
	}
	kept := false
	for k, loc := range names {
		tok := strings.Join(strings.Fields(masked[loc[0]:loc[1]]), "")
		if !e.isWhole(tok, expr, masked, loc) {
			continue
		}
		at := int(inside[k])
		commas, comma := marks[k].commas, marks[k].comma
		if at >= 0 && all[at].sign == '{' && comprehendsOwn(expr, masked, loc, all[at].end) {
			continue // only the variables of its own name
		}
		for steps := 0; ; steps++ {
			if at < 0 {
				kept = true
				break
			}
			b := all[at]
			if steps >= maxAround || !e.passes(s, expr, masked, b, commas, comma) {
				break
			}
			after := masked[min(len(masked), b.end+1):]
			if a := strings.TrimLeft(after, " \t"); strings.HasPrefix(a, "[") || strings.HasPrefix(a, "?.") || (strings.HasPrefix(a, ".") && !strings.HasPrefix(a, "...") && !keptBy.MatchString(after)) {
				break // one thing of it is taken
			}
			at, commas, comma = b.outer, b.place, b.before
		}
	}
	return kept
}

// isWhole reports whether a name of an expression is the whole environment, or a name or a call that holds it.
func (e *envFlow) isWhole(tok, expr, masked string, loc []int) bool {
	f := e.f
	c := f.canon(tok)
	after := strings.TrimLeft(masked[loc[1]:], " \t")
	calls := strings.HasPrefix(after, "(")
	if envCommands[c] && calls {
		a := callArgs(expr, masked, loc[1])
		return len(a) > 0 && envCommand.MatchString(a[0])
	}
	if strings.HasPrefix(after, "[") || strings.HasPrefix(after, "?.") {
		return false
	}
	if envNames[c] {
		return !inBefore.MatchString(masked[max(0, loc[0]-8):loc[0]]) || calls
	}
	if calls && e.gives[lastWord(c)] {
		return true
	}
	if e.holds(tok) {
		return !calls
	}
	for cut := 0; cut < maxMembers; cut++ { // the text of r.stdout.toString() is that of r
		i := strings.LastIndexByte(tok, '.')
		if i <= 0 || !keptBy.MatchString(tok[i:]) {
			return false
		}
		if tok = tok[:i]; e.holds(tok) {
			return true
		}
	}
	return false
}

// passes reports whether the environment inside a bracket is still in the value of the bracket. A call that sends it
// is a finding, and a function of the script has it in its parameter from then on.
func (e *envFlow) passes(s flowStmt, expr, masked string, b bracket, commas, comma int) bool {
	before := strings.TrimRight(masked[:b.at], " \t")
	word := len(before)
	for word > 0 && (wordByte(before[word-1]) || before[word-1] == '.' || before[word-1] == '$') {
		word--
	}
	name := strings.Trim(before[word:], ".")
	switch b.sign {
	case '{':
		return !strings.HasSuffix(before, ")") && !strings.HasSuffix(before, "=>") // the body of a function is no value
	case '[':
		return name == "" && !strings.HasSuffix(before, ")") && !strings.HasSuffix(before, "]") || isKeyword(name)
	}
	if name == "" || isKeyword(name) {
		return !strings.HasSuffix(before, ")") && !strings.HasSuffix(before, "]")
	}
	f := e.f
	c := f.canon(name)
	last := lastWord(c)
	switch {
	case e.sends(c, last):
		if !e.toOwnHost(expr, b.at) {
			f.hitAs(s, fromNetwork, false)
		}
		return false
	case keepsAll[last]:
		return true
	case putsInto[last] && strings.Contains(name, "."):
		e.hold(name[:strings.LastIndexByte(name, '.')])
		return false
	}
	if params, ok := e.params[last]; ok {
		if m := keywordAt.FindStringSubmatch(masked[comma:b.end]); m != nil && f.lang == langPy {
			e.note(e.given, last+" "+m[1])
			return false
		}
		params = afterSelf(params)
		if commas < len(params) {
			e.note(e.given, last+" "+params[commas])
		}
	}
	return false
}

// keywordAt is an argument that is given by its name.
var keywordAt = regexp.MustCompile(`^[(,]\s*([A-Za-z_]\w*)\s*=(?:[^=]|$)`)

// valueKeywords stand before a bracket and are no call.
var valueKeywords = wordSet("return|await|yield|in|not|and|or|if|else|typeof|new|of")

func isKeyword(w string) bool { return valueKeywords[w] }

// afterSelf is the parameters of a method of Python as a call of it gives them.
func afterSelf(params []string) []string {
	if len(params) > 0 && (params[0] == "self" || params[0] == "cls") {
		return params[1:]
	}
	return params
}

func (e *envFlow) sends(c, last string) bool {
	if sendNames[c] {
		return true
	}
	receiver, _, dotted := strings.Cut(c, ".")
	if e.node && dotted && (last == "write" || last == "end") && !ownSends[receiver] && receiver != "process" {
		return true
	}
	return sendEnds[last] && dotted && !ownSends[receiver]
}

// toOwnHost reports whether a call names the machine itself as the place that it sends to.
func (e *envFlow) toOwnHost(expr string, at int) bool {
	to := strings.TrimSpace(expr[min(len(expr), at+1):min(len(expr), at+maxAddress)])
	if end := strings.IndexAny(to, ",)"); end >= 0 {
		to = strings.TrimSpace(to[:end])
	}
	if lit, ok := e.f.literalOf(to); ok {
		to = `"` + lit
	}
	return ownHost.MatchString(to)
}
