package rules

import (
	"bytes"
	"cmp"
	"regexp"
	"slices"
	"strings"
)

// This file follows the JSON that a coding assistant gives a hook on its
// input to a shell or an interpreter that runs a part of it. The model writes
// the fields of that JSON, and what a model reads can steer it, so a file name
// such as "a; id" must stay a file name. The statements, the names and the
// sinks are read with the lexer and the tables of the skill rules
// (skillflow.go, skillcode.go, skillshell.go); what is a source, and what
// makes a value safe, differs: here a value in an argument of its own or
// quoted for the shell is the ordinary case and is not reported.
//
// A finding is high when a value reaches a shell or an interpreter as it came.
// It is medium when something stands in between that may be enough: quotes
// that are written around it, a check against an anchored pattern or a list, a
// function that is not in the file, or a field that the assistant fills in and
// not the model. The program is not run, so every finding is a static risk.

// hookLevel says how much of a value the sender of the hook's input chooses.
type hookLevel uint8

const (
	hookClean   hookLevel = iota // none of it
	hookGuarded                  // some, and something stands in between
	hookRaw                      // it is as it came
)

// hookRisk is one thing that is found in a hook program.
type hookRisk struct {
	line     int
	severity string
	says     string
	evidence string
}

const staticRisk = "static risk, not a confirmed exploit: "

func (r hookRisk) finding(file, what string) Finding {
	return Finding{DetectionID: idHookRisk, Severity: r.severity, Message: staticRisk + what + " " + r.says, Location: file, Line: r.line,
		Evidence: sanitize(clip(strings.ReplaceAll(r.evidence, hookBreak, " "))), Attributes: map[string]string{"basis": "static"}}
}

const (
	saysShell   = "runs a shell command made from its JSON input"
	saysCode    = "runs code made from its JSON input"
	saysProgram = "starts a program that its JSON input names"
)

// hookRisks reads the text of a hook program. blocks says that the hook runs where it can refuse a call.
func hookRisks(text []byte, lang flowLang, mode jsxMode, blocks bool) []hookRisk {
	hits := &hookHits{at: map[int]hookRisk{}}
	switch lang {
	case langSh:
		text, docs := joinShell(text)
		stmts := flowStatements(text, langSh, 1)
		runShellHook(stmts, docs, hits)
		if blocks {
			hits.open(shellFailsOpen(stmts))
		}
	case langPy, langJS:
		for _, reading := range flowReadingsOf(text, lang, mode) {
			stmts := statementsOf(reading, lang, 1)
			runCodeHook(stmts, lang, hits)
			if blocks && lang == langPy {
				hits.open(pyFailsOpen(stmts))
			} else if blocks {
				hits.open(jsFailsOpen(reading))
			}
		}
	}
	out := make([]hookRisk, 0, len(hits.at)+1)
	for _, r := range hits.at {
		out = append(out, r)
	}
	if hits.opened != nil {
		out = append(out, *hits.opened)
	}
	slices.SortFunc(out, func(a, b hookRisk) int { return cmp.Or(cmp.Compare(a.line, b.line), cmp.Compare(a.says, b.says)) })
	return out
}

// hookHits keeps the worst place of each line where the input is run, and the first where a check fails open.
type hookHits struct {
	at     map[int]hookRisk
	opened *hookRisk
}

func (h *hookHits) add(line int, l hookLevel, says, evidence string) {
	if l == hookClean {
		return
	}
	sev := sevMedium
	if l == hookRaw {
		sev = sevHigh
	}
	if old, ok := h.at[line]; !ok || (old.severity != sevHigh && sev == sevHigh) {
		h.at[line] = hookRisk{line: line, severity: sev, says: says, evidence: evidence}
	}
}

func (h *hookHits) open(r *hookRisk) {
	if h.opened == nil {
		h.opened = r
	}
}

// hookEnv are the variables in which an assistant gives a hook its input.
var hookEnv = regexp.MustCompile(`^(?:CLAUDE_)?TOOL_(?:INPUT|OUTPUT|RESPONSE)\w*$|^CLAUDE_FILE_PATHS?$`)

// harnessField is a field that the assistant fills in and not the model.
const harnessField = `(?:session_id|cwd|transcript_path|hook_event_name|permission_mode|tool_name|tool_use_id)\b`

// quoteState follows the quotes that are written in a command which is made
// of pieces: a value that lands inside of them is quoted, though a quote in
// the value ends them.
type quoteState byte

func (q *quoteState) feed(c byte) {
	switch {
	case *q == 0 && (c == '"' || c == '\''):
		*q = quoteState(c)
	case byte(*q) == c:
		*q = 0
	}
}

func (q quoteState) level(l hookLevel) hookLevel {
	if q != 0 {
		return min(l, hookGuarded)
	}
	return l
}

// ---- shell ----

// hookBreak stands for a new line inside of a string of shell, so that the string is one word of one statement.
const hookBreak = "\x01"

// hereDoc is a here-document of a shell.
type hereDoc struct {
	line    int // the line of the command that is given it
	body    string
	literal bool // its word is quoted, so nothing in it is replaced
}

var hereLiteral = regexp.MustCompile(`<<-?\s*["'\\]`)

// joinShell writes a text of shell with each string on one line and without
// the text of its here-documents, which it returns. Every line keeps its number.
func joinShell(text []byte) ([]byte, []hereDoc) {
	var out bytes.Buffer
	var docs []hereDoc
	var q shellQuote
	var body strings.Builder
	owed := 0 // the lines that were joined to the one before them
	lines := strings.Split(string(text), "\n")
	for i, l := range lines {
		l = strings.TrimRight(l, "\r")
		if q.here != "" {
			q.line(l)
			if q.here == "" {
				docs[len(docs)-1].body = body.String()
				body.Reset()
			} else {
				body.WriteString(l + "\n")
				l = ""
			}
			out.WriteString(l + "\n")
			continue
		}
		q.line(l)
		out.WriteString(l)
		if q.here != "" {
			docs = append(docs, hereDoc{line: i + 1 - owed, literal: hereLiteral.MatchString(l)})
		}
		if q.open != 0 {
			out.WriteString(hookBreak)
			owed++
			continue
		}
		out.WriteString(strings.Repeat("\n", owed+1))
		owed = 0
	}
	if len(docs) > 0 && q.here != "" {
		docs[len(docs)-1].body = body.String()
	}
	return out.Bytes(), docs
}

// shellHook is the state of the reading of one shell program.
type shellHook struct {
	vars    map[string]hookLevel
	checked map[string]bool      // names that were compared with an anchored pattern
	fns     map[string]hookLevel // what the functions of the text print
	docs    []hereDoc
	hits    *hookHits
	stmt    flowStmt
	seg     string // the command of the statement that is read
	caseOf  string // the name that the open case statement looks at
	inTest  bool
}

func runShellHook(stmts []flowStmt, docs []hereDoc, hits *hookHits) {
	h := &shellHook{vars: map[string]hookLevel{}, fns: map[string]hookLevel{}}
	for round := 0; round < 2; round++ { // a function is written above the names that it reads
		h.docs, h.checked, h.hits = docs, map[string]bool{}, &hookHits{at: map[int]hookRisk{}}
		for _, s := range stmts {
			if s.quoted {
				continue
			}
			h.stmt = s
			h.run(s.text, hookRaw, 0)
		}
	}
	for _, r := range h.hits.at {
		l := hookGuarded
		if r.severity == sevHigh {
			l = hookRaw
		}
		hits.add(r.line, l, r.says, r.evidence)
	}
}

// hit notes the command that is read, with its own line where the statement
// is a function of many lines.
func (h *shellHook) hit(l hookLevel, says string) {
	if l == hookClean {
		return
	}
	line, text := h.stmt.line, h.stmt.text
	if h.stmt.raw != "" && h.seg != "" {
		if at := strings.Index(h.stmt.raw, h.seg); at >= 0 {
			line, text = line+strings.Count(h.stmt.raw[:at], "\n"), h.seg
		}
	}
	h.hits.add(line, l, says, text)
}

// run reads commands whose input is in, and returns what they print.
func (h *shellHook) run(text string, in hookLevel, depth int) hookLevel {
	if depth > maxHookDepth {
		return in
	}
	if body, ok := subshell(text); ok {
		return h.run(body, in, depth+1)
	}
	name := ""
	if m := shellBlockHead.FindString(text); m != "" && depth == 0 {
		name = strings.Trim(strings.TrimPrefix(strings.TrimSpace(m), "function "), " (){")
		text = text[len(m):]
	}
	var printed, passes hookLevel
	for _, seg := range shellSegments(text, langSh) {
		given := in
		if seg.pipe {
			given = passes
		} else {
			printed = max(printed, passes)
		}
		passes = h.command(seg.text, given, seg.pipe, depth)
	}
	printed = max(printed, passes)
	if name != "" {
		h.fns[name] = printed
	}
	return printed
}

var (
	// anchoredTest compares a name with a pattern for the whole of it.
	anchoredTest = regexp.MustCompile(`"?\$\{?(\w+)\}?"?\s*=~\s*["']?\^.*\$`)
	// oddLetters is the pattern of a case for a value that holds a character outside a list.
	oddLetters = regexp.MustCompile(`^\(?\*\[[!^]`)
	caseHead   = regexp.MustCompile(`^case\s+"?\$\{?(\w+)`)
	// cutsLetters leaves out of a value every character that is not in a list.
	cutsLetters  = regexp.MustCompile(`\bs/\[\^[^]]*\]\+?//g`)
	jqHarness    = regexp.MustCompile(`^['"]?\.` + harnessField)
	startsAsName = regexp.MustCompile(`^["']*\$`)
	numberWord   = regexp.MustCompile(`^\d+$`)
	declaring    = wordSet("export|local|readonly|declare|typeset")
	// filters print what they read, with the number of words after which the next one is a file.
	filters = map[string]int{"cat": 0, "tee": 9, "head": 0, "tail": 0, "tac": 0, "rev": 0, "sort": 0, "uniq": 0, "fold": 0, "fmt": 0, "nl": 0, "paste": 0, "base64": 0, "column": 0,
		"tr": 9, "cut": 0, "sed": 1, "gsed": 1, "awk": 1, "gawk": 1, "grep": 1, "egrep": 1, "rg": 1, "jq": 1, "yq": 1, "gron": 0, "fx": 1, "dasel": 1}
	repeaters = wordSet("echo|printf|basename|dirname|realpath|readlink")
)

// command reads one command whose input is in, and returns what it prints.
func (h *shellHook) command(text string, in hookLevel, piped bool, depth int) hookLevel {
	was := h.inTest
	h.inTest = testOpen(text, h.inTest)
	if braceBalance(text) < 0 { // the last command of a block
		text = strings.TrimRight(strings.TrimSuffix(strings.TrimSpace(text), "}"), " \t")
	}
	if depth == 0 {
		h.seg = text
	}
	if m := anchoredTest.FindStringSubmatch(text); m != nil {
		h.checked[m[1]] = true
	}
	if was || h.inTest || strings.HasPrefix(text, "((") {
		return hookClean // a test runs nothing but the commands in it, which are rare
	}
	if body, ok := subshell(text); ok {
		return h.run(body, in, depth+1)
	}
	if m := caseHead.FindStringSubmatch(text); m != nil {
		h.caseOf = m[1]
	}
	if oddLetters.MatchString(text) && h.caseOf != "" {
		h.checked[h.caseOf] = true
	}
	if m := loopHead.FindStringSubmatch(text); m != nil {
		h.vars[m[1]], _ = h.expand(m[2], in, depth)
		return hookClean
	}
	if at := caseOpen.FindStringIndex(text); at != nil { // case WORD in PATTERN) command
		h.expand(text[:at[1]], in, depth)
		text = text[at[1]:]
	}
	text = caseLabel.ReplaceAllString(text, "")
	if h.assigns(text, in, depth) {
		return hookClean
	}
	cmd, args, end := commandAt(text, langSh)
	if cmd == "" {
		return hookClean
	}
	words := shellFields(text[:end], langSh)
	if len(words) == 0 {
		return hookClean
	}
	if raw := words[len(words)-1]; startsAsName.MatchString(raw) || strings.HasPrefix(raw, "`") {
		first, _, _ := strings.Cut(raw, "/") // $DIR/x is a program of $DIR
		if l, _ := h.expand(first, in, depth); l > hookClean && !strings.HasSuffix(raw, ")\"") {
			h.hit(l, saysProgram)
			return hookClean
		}
	}
	return h.program(cmd, args, in, piped, depth)
}

// assigns reads the names that a command sets, and says whether it does nothing else.
func (h *shellHook) assigns(text string, in hookLevel, depth int) bool {
	words := shellFields(text, langSh)
	i := 0
	for i < len(words) && shellLead[words[i]] {
		i++
	}
	declares := i < len(words) && declaring[words[i]]
	if declares {
		i++
	}
	for ; i < len(words); i++ {
		name, value, ok := strings.Cut(words[i], "=")
		if !ok || !assignWord.MatchString(words[i]) {
			if !declares {
				return false
			}
			continue // an option, or a name without a value
		}
		if strings.HasPrefix(value, "(") { // a list: its words are values and no commands
			value, i = strings.Join(append([]string{value}, words[i+1:]...), " "), len(words)
		}
		l, _ := h.expand(value, in, depth)
		if n, more := strings.CutSuffix(name, "+"); more {
			name, l = n, max(l, h.vars[n])
		}
		h.vars[name] = l
		delete(h.checked, name)
	}
	return true
}

// expand returns what a word of shell holds once the shell has replaced its
// names and commands. script is the same for a word that is a script: there a
// value inside quotes of the script is guarded.
func (h *shellHook) expand(word string, in hookLevel, depth int) (whole, script hookLevel) {
	if !strings.ContainsAny(word, "$`") && !strings.Contains(word, "<(") {
		return hookClean, hookClean
	}
	var outer byte
	var inner quoteState
	note := func(l hookLevel) {
		whole, script = max(whole, l), max(script, inner.level(l))
	}
	for i := 0; i < len(word); i++ {
		c := word[i]
		next := byte(0)
		if i+1 < len(word) {
			next = word[i+1]
		}
		switch {
		case outer == '\'':
			if c == '\'' {
				outer = 0
			} else {
				inner.feed(c)
			}
		case c == '\\':
			i++
			inner.feed(next)
		case c == '`':
			end := strings.IndexByte(word[i+1:], '`')
			if end < 0 {
				return whole, script
			}
			note(h.run(word[i+1:i+1+end], in, depth+1))
			i += end + 1
		case next == '(' && (c == '$' || (c == '<' && outer == 0)):
			end := bracketEnd(word, i+1)
			if body := strings.TrimSuffix(word[i+2:end], ")"); !strings.HasPrefix(body, "(") { // $(( )) is a number
				note(h.substitution(body, in, depth+1))
			}
			i = end - 1
		case c == '$' && next == '{':
			end := bracketEnd(word, i+1)
			note(h.parameter(strings.TrimSuffix(word[i+2:end], "}")))
			i = end - 1
		case c == '$':
			n := i + 1
			for n < len(word) && (word[n] == '_' || word[n] >= '0' && word[n] <= '9' || word[n]|0x20 >= 'a' && word[n]|0x20 <= 'z') {
				n++
			}
			note(h.name(word[i+1 : n]))
			i = max(i, n-1)
		case outer == 0 && (c == '\'' || c == '"'):
			outer = c
		case outer == c:
			outer = 0
		default:
			inner.feed(c)
		}
	}
	return whole, script
}

// substitution is what the commands of $( ) print; $(<file) prints a file.
func (h *shellHook) substitution(body string, in hookLevel, depth int) hookLevel {
	if file, ok := strings.CutPrefix(strings.TrimSpace(body), "<"); ok && !strings.HasPrefix(file, "(") {
		if strings.TrimSpace(file) == devStdin {
			return in
		}
		return hookClean
	}
	return h.run(body, in, depth)
}

func (h *shellHook) name(n string) hookLevel {
	l, set := h.vars[n]
	if !set && hookEnv.MatchString(n) {
		l = hookRaw
	}
	if h.checked[n] {
		l = min(l, hookGuarded)
	}
	return l
}

var parameterName = regexp.MustCompile(`^!?([A-Za-z_]\w*)(.*)$`)

// parameter is what ${body} holds: a length, a quoted copy, a fixed word or a value with odd characters cut out is clean.
func (h *shellHook) parameter(body string) hookLevel {
	m := parameterName.FindStringSubmatch(body)
	if m == nil || strings.HasSuffix(m[2], "@Q") || strings.HasPrefix(m[2], ":+") || strings.HasPrefix(m[2], "+") ||
		strings.HasPrefix(m[2], "//[^") || strings.HasPrefix(m[2], "//[!") {
		return hookClean
	}
	return h.name(m[1])
}

// program reads a command that is no assignment and no word of the shell's grammar.
func (h *shellHook) program(cmd string, args []string, in hookLevel, piped bool, depth int) hookLevel {
	var words []string // the words without the redirects
	var whole, script []hookLevel
	var doc *hereDoc
	for i := 0; i < len(args); i++ {
		m := redirectWord.FindStringSubmatch(args[i])
		if m == nil || strings.HasPrefix(args[i], "<(") {
			w, s := h.expand(args[i], in, depth)
			words, whole, script = append(words, args[i]), append(whole, w), append(script, s)
			continue
		}
		to := m[2]
		if to == "" && i+1 < len(args) {
			i++
			to = args[i]
		}
		switch {
		case m[1] == "<<<":
			in, _ = h.expand(to, in, depth)
			piped = true
		case strings.HasPrefix(m[1], "<<"):
			if doc = h.takeDoc(); doc != nil {
				_, in = h.expandDoc(doc, depth)
				piped = true
			}
		case strings.HasPrefix(m[1], "<") && strings.Trim(to, `"'`) != devStdin:
			in, piped = hookClean, true
		}
	}
	base := strings.ToLower(winBase(cmd))
	most := hookClean
	for _, l := range whole {
		most = max(most, l)
	}
	switch {
	case base == wordEval:
		worst := hookClean
		for _, l := range script {
			worst = max(worst, l)
		}
		h.hit(worst, saysShell)
		return hookClean
	case base == "read" || base == "mapfile" || base == "readarray":
		for _, w := range words {
			if bareName.MatchString(w) {
				h.vars[w] = in
				delete(h.checked, w)
			}
		}
		return hookClean
	case base == wordXargs:
		h.xargs(words, script, in)
		return hookClean
	case base == wordParallel:
		if stdinScript(cmd, words) {
			h.hit(in, saysShell)
		}
		return hookClean
	case interpreter(cmd):
		return h.interpreter(base, words, whole, script, in, depth)
	case repeaters[base]:
		if base == wordPrintf && len(words) > 0 && strings.Contains(words[0], "%q") {
			return hookClean
		}
		return most
	}
	if l, ok := h.fns[cmd]; ok {
		return l
	}
	if files, ok := filters[base]; ok {
		return h.filter(base, words, whole, in, piped, files)
	}
	return hookClean
}

func (h *shellHook) takeDoc() *hereDoc {
	for i := range h.docs {
		if h.docs[i].line >= h.stmt.line {
			d := h.docs[i]
			h.docs = h.docs[i+1:]
			return &d
		}
	}
	return nil
}

// expandDoc is expand for a here-document, whose quotes are text.
func (h *shellHook) expandDoc(d *hereDoc, depth int) (whole, script hookLevel) {
	if d.literal {
		return hookClean, hookClean
	}
	return h.expand(`"`+strings.ReplaceAll(d.body, `"`, `\"`)+`"`, hookClean, depth)
}

// filter is what a program prints that prints a part of what it reads.
func (h *shellHook) filter(base string, words []string, whole []hookLevel, in hookLevel, piped bool, files int) hookLevel {
	operands, stdin := 0, false
	for i := 0; i < len(words); i++ {
		w := strings.Trim(words[i], `"'`)
		switch {
		case base == "jq" && (w == "--arg" || w == "--argjson"):
			if i+2 < len(words) && whole[i+2] > hookClean {
				in, piped = max(in, whole[i+2]), true
			}
			i += 2
		case strings.HasSuffix(base, "grep") && (w == "-q" || w == "-c" || isGrepQuiet(w)):
			return hookClean
		case base == "tr" && (w == "-cd" || w == "-dc"), strings.HasSuffix(base, "sed") && cutsLetters.MatchString(w), base == "jq" && strings.Contains(w, "@sh"):
			return hookClean
		case w == devStdin || w == "-":
			stdin = true
		case strings.HasPrefix(w, "-") || numberWord.MatchString(w):
			if base == "jq" && (w == "-n" || w == "--null-input") && !piped {
				return hookClean
			}
		default:
			if base == "jq" && operands == 0 && jqHarness.MatchString(w) {
				in = min(in, hookGuarded)
			}
			operands++
		}
	}
	if !piped && !stdin && operands > files {
		return hookClean // it prints a file
	}
	return in
}

// isGrepQuiet reports a cluster of options of grep with -q in it: -qE, -Eiq.
func isGrepQuiet(w string) bool {
	return len(w) > 1 && w[0] == '-' && w[1] != '-' && strings.Contains(w, "q")
}

// xargs reads xargs sh -c SCRIPT: a script that the marker of -I stands in is made of what xargs reads.
func (h *shellHook) xargs(words []string, script []hookLevel, in hookLevel) {
	at := min(len(words), wrapperEnd(words, 0, wordXargs))
	mark := ""
	for i, w := range words[:at] {
		if w = plainWord(w, langSh); w == "-I" && i+1 < at {
			mark = plainWord(words[i+1], langSh)
		} else if strings.HasPrefix(w, "-I") {
			mark = w[2:]
		} else if w == "-i" {
			mark = "{}"
		}
	}
	rest := words[at:]
	if len(rest) == 0 {
		return
	}
	first := plainWord(rest[0], langSh)
	if mark != "" && first == mark {
		h.hit(in, saysProgram)
		return
	}
	lang, known := hookLang(first)
	if !known {
		return
	}
	says := saysCode
	if lang == langSh {
		says = saysShell
	}
	for i, w := range rest[1:] {
		if !takesScript(lang, plainWord(w, langSh)) {
			continue
		}
		if i+2 >= len(rest) { // the first thing that xargs reads is the script
			h.hit(in, says)
			return
		}
		h.hit(script[at+i+2], says)
		if code := plainWord(rest[i+2], langSh); mark != "" && strings.Contains(code, mark) {
			var q quoteState
			for j := 0; j < strings.Index(code, mark); j++ {
				q.feed(code[j])
			}
			h.hit(q.level(in), says)
		}
		return
	}
}

// takesScript reports the option after which an interpreter takes its script.
func takesScript(lang flowLang, a string) bool {
	if lang == langSh {
		return shellMinus.MatchString(a)
	}
	return (scriptFlag[strings.ToLower(a)] || isShortScript(a)) && (lang != langJS || a != "-r")
}

// interpreter reads a shell or another interpreter, and returns what it prints.
func (h *shellHook) interpreter(base string, words []string, whole, script []hookLevel, in hookLevel, depth int) hookLevel {
	if base == "source" || base == "." {
		if len(words) > 0 && (strings.HasPrefix(words[0], "<(") || words[0] == devStdin) {
			h.hit(max(whole[0], b2l(words[0] == devStdin, in)), saysShell)
		}
		return hookClean
	}
	lang, known := hookLang(base)
	says := saysCode
	if lang == langSh {
		says = saysShell
	}
	for i, w := range words {
		a := plainWord(w, langSh)
		if i+1 < len(words) && takesScript(lang, a) {
			h.hit(script[i+1], says)
			code := plainWord(words[i+1], langSh)
			if known && whole[i+1] == hookClean {
				return h.inner(lang, code, in, depth)
			}
			return in
		}
		if strings.HasPrefix(a, "<(") {
			h.hit(whole[i], says)
			return hookClean
		}
		if a != "-" && !strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "+") {
			return hookClean // a script of its own: what it prints is not known
		}
	}
	if stdinScript(base, words) {
		h.hit(in, says)
	}
	return hookClean
}

func b2l(is bool, l hookLevel) hookLevel {
	if is {
		return l
	}
	return hookClean
}

// quotesValue is a call that writes a value as one word of a shell.
var quotesValue = regexp.MustCompile(`\b(?:shlex|pipes)\s*\.\s*quote\b`)

// inner reads the code of python3 -c or bash -c that holds no value, and returns what it prints.
func (h *shellHook) inner(lang flowLang, code string, in hookLevel, depth int) hookLevel {
	code = strings.ReplaceAll(code, hookBreak, "\n")
	if lang == langSh {
		return h.run(code, in, depth+1)
	}
	if in > hookClean {
		hits := &hookHits{at: map[int]hookRisk{}}
		runCodeHook(statementsOf(flowReadings([]byte(code), lang)[0], lang, 1), lang, hits)
		for _, r := range hits.at {
			l := hookGuarded
			if r.severity == sevHigh {
				l = min(in, hookRaw)
			}
			h.hit(l, r.says)
		}
	}
	if quotesValue.MatchString(code) {
		return hookClean
	}
	return in
}

// ---- Python and JavaScript ----

// codeHook is the state of the reading of a program in Python or JavaScript.
// flow gives the names of imports and the functions that a statement is in.
type codeHook struct {
	*flow
	vars    map[string]hookLevel
	lists   map[string]string  // names that hold a list, and the list
	given   map[string]string  // arguments of functions that every call gives a list, and the last of the lists
	texts   map[string]bool    // arguments of functions that a call gives a value of the input that is no list
	starts  map[string]started // what the list that such an argument is given runs, read where the call is
	fns     map[string]*hookFunc
	params  map[string]hookLevel // what the calls of a function give its arguments
	checked map[string]bool
	hits    *hookHits
	stmt    flowStmt
}

type started struct {
	level hookLevel
	says  string
}

type hookFunc struct {
	id     string
	order  []string
	result hookLevel
	list   string // the list that it returns
}

func runCodeHook(stmts []flowStmt, lang flowLang, hits *hookHits) {
	h := &codeHook{flow: newFlow(lang, 0, fromNetwork), vars: map[string]hookLevel{}, lists: map[string]string{}, given: map[string]string{}, texts: map[string]bool{}, starts: map[string]started{}, fns: map[string]*hookFunc{}, params: map[string]hookLevel{}}
	for round := 0; round < flowRounds; round++ { // a function is read before the calls that say what it is given
		h.defs, h.defSeq = nil, 0
		h.checked, h.hits = map[string]bool{}, &hookHits{at: map[int]hookRisk{}}
		for _, s := range stmts {
			if s.lang == langNone {
				h.stmt = s
				h.statement(s.text, 0)
			}
		}
	}
	for _, r := range h.hits.at {
		l := hookGuarded
		if r.severity == sevHigh {
			l = hookRaw
		}
		hits.add(r.line, l, r.says, r.evidence)
	}
}

var (
	returnWord  = regexp.MustCompile(`^return\b\s*(.*)$`)
	unpacks     = regexp.MustCompile(`^(?:const|let|var)\s*\{(.*)\}\s*=\s*([^=>].*)$`)
	addsTo      = regexp.MustCompile(`^([A-Za-z_$][\w$]*)\s*(?:\+=|\.\s*(?:push|append|write|extend)\s*\()\s*(.*)$`)
	pyMatched   = regexp.MustCompile(`\bre\s*\.\s*fullmatch\s*\([^,]+,\s*([\w.]+)\s*\)|\bre\s*\.\s*match\s*\(\s*r?["']\^[^"']*\$["']\s*,\s*([\w.]+)\s*\)`)
	jsMatched   = regexp.MustCompile(`/\^[^/]*(?:\\/[^/]*)*\$/\w*\s*\.\s*test\s*\(\s*([\w.$]+)\s*\)`)
	inList      = regexp.MustCompile(`^(?:el)?if\s+([\w.]+)\s+not\s+in\s+[\w.]+\s*:|!\s*[\w.$]+\s*\.\s*(?:includes|has)\s*\(\s*([\w.$]+)\s*\)`)
	harnessItem = regexp.MustCompile(`^\s*(?:(?:\?\.)?\[|\.\s*get\s*\()\s*['"]` + harnessField)
	harnessName = regexp.MustCompile(`\.` + harnessField + `$`)
	envItem     = regexp.MustCompile(`\b(?:environ|getenv|process\s*\.\s*env)\b[^,;]{0,12}?\b(?:CLAUDE_)?(?:TOOL_(?:INPUT|OUTPUT|RESPONSE)|CLAUDE_FILE_PATHS?)`)
	compares    = regexp.MustCompile(`==|!=|<=|>=|\bnot\b|\bin\b|\bis\b|\binstanceof\b`)
	pyChoice    = regexp.MustCompile(`\bif\b.*?\belse\b`)
)

// statement reads one statement: what it sets, and what it runs.
func (h *codeHook) statement(text string, depth int) {
	text = strings.TrimSpace(strings.TrimLeft(h.rewrite(text), "} \t"))
	if depth == 0 {
		for len(h.defs) > 0 && h.stmt.indent <= h.top().indent {
			h.defs = h.defs[:len(h.defs)-1]
		}
		if m := lambdaDef.FindStringSubmatch(text); m != nil && h.lang == langPy {
			text = "def " + m[1] + "(" + m[2] + "): return " + m[3]
		}
		if d := h.defOf(text, h.stmt.indent, h.stmt.line); d != nil {
			h.enter(d.def)
			block := strings.HasSuffix(strings.TrimSpace(text[:d.end]), "{")
			text = strings.TrimSpace(text[d.end:])
			if text == "" || text == "{" {
				return
			}
			if h.lang == langJS && !block { // (x) => value
				text = "return " + text
			}
		}
	}
	if h.imports(text) {
		return
	}
	h.checks(text)
	h.destructured(text)
	masked := maskStrings(text)
	h.sinksIn(text, masked)
	h.calls(text, masked)
	if m := returnWord.FindStringSubmatch(text); m != nil {
		if d := h.top(); d != nil && h.fns[d.name] != nil {
			h.fns[d.name].result = max(h.fns[d.name].result, h.level(m[1]))
			if list, ok := h.listOf(m[1]); ok {
				h.fns[d.name].list = list
			}
		}
	}
	if h.callback(text, masked, depth) {
		return
	}
	if m := unpacks.FindStringSubmatch(text); m != nil {
		l := h.level(m[2])
		for _, n := range flowNames.FindAllString(maskStrings(m[1]), -1) {
			h.set(n, l, "")
		}
		return
	}
	if m := addsTo.FindStringSubmatch(text); m != nil {
		if l := h.level(strings.TrimRight(m[2], ") ")); l > h.held(m[1]) {
			h.vars[h.key(m[1])] = l
		}
		return
	}
	targets, expr, is := splitAssign(text)
	if !is {
		return
	}
	for _, t := range targets {
		h.aliasOf(t, strings.TrimSpace(expr), false)
	}
	l := h.level(expr)
	for _, t := range targets {
		h.set(t, l, expr)
	}
	if strings.HasPrefix(text, "for") {
		if _, body, ok := strings.Cut(masked, ") "); ok && h.lang == langJS && depth < maxHookDepth { // for (…) one statement
			h.statement(text[len(text)-len(body):], depth+1)
		}
	}
}

func (h *codeHook) enter(d *flowDef) {
	h.defs = append(h.defs, d)
	if f := h.fns[d.name]; f == nil || f.id != d.id {
		h.fns[d.name] = &hookFunc{id: d.id, order: d.order}
	}
	for _, p := range d.order {
		k := d.id + "/" + p
		h.vars[h.key(p)] = h.params[k]
		if list, ok := h.given[k]; ok && !h.texts[k] {
			h.lists[h.key(p)] = list
		}
	}
}

func (h *codeHook) set(name string, l hookLevel, expr string) {
	k := h.key(name)
	h.vars[k] = l
	delete(h.lists, k)
	delete(h.checked, name)
	if list, ok := h.listOf(expr); ok {
		h.lists[k] = list
	}
}

// checks notes the names that a statement compares with an anchored pattern or a list of allowed values.
func (h *codeHook) checks(text string) {
	for _, re := range []*regexp.Regexp{pyMatched, jsMatched, inList} {
		for _, m := range re.FindAllStringSubmatch(text, -1) {
			for _, n := range m[1:] {
				if n != "" {
					h.checked[n] = true
				}
			}
		}
	}
}

// callback reads the functions that a call is given: what a stream of the input hands them is the input.
func (h *codeHook) callback(text, masked string, depth int) bool {
	if h.lang != langJS || depth >= maxHookDepth {
		return false
	}
	m := arrowParams.FindStringSubmatchIndex(masked)
	if m == nil || !strings.Contains(masked[:m[0]], "(") {
		return false
	}
	l := h.level(masked[:m[0]])
	for i := 2; i+1 < len(m); i += 2 {
		if m[i] < 0 {
			continue
		}
		for _, p := range strings.Split(masked[m[i]:m[i+1]], ",") {
			if p = strings.TrimSpace(p); bareName.MatchString(p) {
				h.set(p, l, "")
			}
		}
	}
	body := strings.TrimSpace(text[m[1]:])
	if open := strings.IndexByte(masked[m[1]:], '{'); open >= 0 && strings.HasPrefix(body, "{") {
		from := m[1] + open
		body = strings.TrimSuffix(text[from+1:bracketEnd(masked, from)], "}")
	}
	for _, s := range splitStatement(strings.TrimRight(body, "); "), h.lang) {
		h.statement(s, depth+1)
	}
	return true
}

// held is what a name, or a name that it starts with, holds.
func (h *codeHook) held(name string) hookLevel {
	name = strings.Join(strings.Fields(name), "")
	for _, n := range [2]string{name, h.canon(name)} {
		first, _, _ := strings.Cut(n, ".")
		for _, k := range [2]string{n, first} {
			for _, sc := range h.scopes() {
				if l, ok := h.vars[sc+k]; ok {
					if h.checked[k] || h.checked[name] {
						l = min(l, hookGuarded)
					}
					return l
				}
			}
		}
	}
	return hookClean
}

var (
	// cleanCalls return nothing that a shell reads as a command: a quoted word, a number, a truth value, or what is in a file.
	cleanCalls = wordSet("shlex.quote|pipes.quote|shlex.join|quote|shellQuote|shellescape|shellEscape|escapeShellArg|shq|int|float|len|bool|hash|isinstance|Number|parseInt|parseFloat|Boolean|" +
		"open|readFileSync|readFile|read_text|read_bytes|existsSync|exists|isfile|isdir|is_file|is_dir|startswith|endswith|startsWith|endsWith|includes|isdigit|isalnum|test|search|hexdigest|indexOf|find|rfind|lastIndexOf|which|fullmatch")
	// lookups return a value of what they are called on, and not of their argument.
	lookups = wordSet("get|has|includes|index|indexOf|count")
	// plainCalls are functions, called without a module, that return their argument in another form.
	plainCalls = wordSet("str|repr|String|list|tuple|dict|sorted|set|Path|input|bytes|filter|map|next|iter|require|decodeURIComponent")
	jsonText   = wordSet("json.dumps|JSON.stringify")
)

// isInput says whether a name is the input of the hook. A program of JavaScript may call anything input.
func (h *codeHook) isInput(c string, calls bool) bool {
	if h.lang == langJS {
		return strings.HasPrefix(c, "process.stdin")
	}
	return readsInput(c) && (c != "input" || calls)
}

// level says how much of the value of an expression the input chooses.
func (h *codeHook) level(expr string) hookLevel {
	expr = strings.TrimSpace(expr)
	if expr == "" {
		return hookClean
	}
	masked := maskStrings(expr)
	if h.lang == langPy {
		for _, loc := range pyChoice.FindAllStringIndex(masked, -1) { // A if COND else B
			masked = masked[:loc[0]] + strings.Repeat(" ", loc[1]-loc[0]) + masked[loc[1]:]
		}
	} else if at := choiceAt(masked); at >= 0 {
		expr, masked = expr[at+1:], masked[at+1:]
	}
	if comparesWhole(masked) {
		return hookClean
	}
	worst := hookClean
	if envItem.MatchString(expr) {
		worst = hookRaw
	}
	text := pieces{raw: expr, python: h.lang == langPy}
	var pairs map[int]int
	closes := func(at int) int { // the index after the bracket that closes the next one from at
		for at < len(masked) && masked[at] == ' ' {
			at++
		}
		if pairs == nil {
			pairs = bracketPairs(masked)
		}
		if end, ok := pairs[at]; ok {
			return end + 1
		}
		return len(masked)
	}
	skip, guard := 0, 0 // the ends of the text that is not looked at, and of the text whose values are guarded
	for _, loc := range flowNames.FindAllStringIndex(masked, -1) {
		if loc[0] < skip {
			continue
		}
		tok := strings.Join(strings.Fields(masked[loc[0]:loc[1]]), "")
		c := h.canon(tok)
		last := lastWord(c)
		rest := masked[loc[1]:]
		calls := callMark.MatchString(rest)
		quotes := text.at(loc[0])
		var l hookLevel
		recv, _, dotted := strings.Cut(tok, ".")
		switch {
		case calls && (h.isInput(c, calls)):
			l = hookRaw
		case calls && (cleanCalls[c] || (cleanCalls[last] && (dotted || h.fns[c] == nil))):
			skip = closes(loc[1])
			continue
		case calls && lookups[last] && dotted && h.held(recv) == hookClean:
			skip = closes(loc[1])
			continue
		case calls && jsonText[c]:
			guard = max(guard, closes(loc[1]))
			continue
		case calls && !dotted && h.fns[c] != nil:
			l, skip = h.fns[c].result, closes(loc[1])
		case calls && !dotted && !plainCalls[c] && h.held(tok) == hookClean:
			guard = max(guard, closes(loc[1])) // what a function that is not here returns
			continue
		case strings.HasSuffix(c, ".length"):
			continue
		case h.isInput(c, calls):
			l = hookRaw
		default:
			l = h.held(tok)
		}
		if l == hookClean {
			if t := strings.TrimLeft(rest, " "); strings.HasPrefix(t, "[") { // TABLE[value] is a value of the table
				skip = max(skip, closes(loc[1]))
			}
			continue
		}
		if harnessName.MatchString(tok) || harnessItem.MatchString(expr[loc[1]:]) || loc[0] < guard {
			l = min(l, hookGuarded)
		}
		worst = max(worst, quotes.level(l))
	}
	return worst
}

// choiceAt is the ? of a choice at the top of an expression of JavaScript, or -1.
func choiceAt(masked string) int {
	depth := 0
	var q byte
	for i := 0; i < len(masked); i++ {
		switch c := masked[i]; {
		case q != 0:
			if c == q {
				q = 0
			}
		case c == '"' || c == '\'' || c == '`':
			q = c
		case c == '(' || c == '[' || c == '{':
			depth++
		case c == ')' || c == ']' || c == '}':
			depth--
		case c == '?' && depth == 0:
			if i+1 < len(masked) && (masked[i+1] == '.' || masked[i+1] == '?') {
				i++
				continue
			}
			return i
		}
	}
	return -1
}

// comparesWhole reports an expression that is a comparison, whose value is true or false.
func comparesWhole(masked string) bool {
	if !compares.MatchString(masked) {
		return false
	}
	b := []byte(masked)
	depth := 0
	for i, c := range b {
		switch c {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		}
		if depth > 0 {
			b[i] = ' '
		}
	}
	return compares.Match(b)
}

// pieces follows the quotes of a command that an expression is put together
// from: the text of its strings, up to the place that is asked for.
type pieces struct {
	raw    string
	python bool
	pos    int
	open   byte // the string that is open
	triple bool
	holes  bool // the string takes values in braces
	depth  int  // the open braces of a value in a string
	quotes quoteState
	placed quoteState // the quotes at the first %s or {} of the string
	mark   bool
}

// at returns the quotes that are open at a place; the places have to grow.
func (p *pieces) at(to int) quoteState {
	for ; p.pos < to && p.pos < len(p.raw); p.pos++ {
		p.step()
	}
	return p.quotes
}

func (p *pieces) step() {
	c, rest := p.raw[p.pos], p.raw[p.pos:]
	switch {
	case p.depth > 0:
		p.depth += b2i(c == '{') - b2i(c == '}')
	case p.open == 0:
		if c != '"' && c != '\'' && c != '`' {
			return
		}
		p.open, p.mark, p.placed = c, false, 0
		p.triple = p.python && strings.HasPrefix(rest, strings.Repeat(string(c), 3))
		prefix := strings.ToLower(p.raw[max(0, p.pos-2):p.pos])
		p.holes = c == '`' || (p.python && strings.Contains(prefix, "f"))
		p.pos += 2 * b2i(p.triple)
	case c == '\\':
		p.pos++
		if p.pos < len(p.raw) {
			p.quotes.feed(p.raw[p.pos])
		}
	case c == p.open && (!p.triple || strings.HasPrefix(rest, strings.Repeat(string(c), 3))):
		p.pos += 2 * b2i(p.triple)
		p.open = 0
		after := strings.TrimLeft(p.raw[min(len(p.raw), p.pos+1):], " ")
		if p.mark && (strings.HasPrefix(after, "%") || strings.HasPrefix(after, ".format")) {
			p.quotes = p.placed
		}
	case c == '{' && p.holes && (p.python || (p.pos > 0 && p.raw[p.pos-1] == '$')):
		p.depth = 1
	default:
		if !p.mark && (strings.HasPrefix(rest, "%s") || (c == '{' && !p.holes)) {
			p.mark, p.placed = true, p.quotes
		}
		p.quotes.feed(c)
	}
}

// calls gives the arguments of the functions of the text what a statement calls them with.
func (h *codeHook) calls(text, masked string) {
	if len(h.fns) == 0 {
		return
	}
	spent, over, all := 0, false, hookClean
	for _, loc := range flowNames.FindAllStringIndex(masked, -1) {
		f := h.fns[masked[loc[0]:loc[1]]]
		if f == nil || !callMark.MatchString(masked[loc[1]:]) {
			continue
		}
		if spent > maxHookArgs {
			if !over {
				over, all = true, h.level(text)
			}
			for _, p := range f.order {
				h.params[f.id+"/"+p] = max(h.params[f.id+"/"+p], all)
			}
			continue
		}
		spent += maxHookArgs / 64
		for i, a := range callArgs(text, masked, loc[1]) {
			if i >= len(f.order) {
				break
			}
			spent += len(a)
			k, l := f.id+"/"+f.order[i], h.level(a)
			h.params[k] = max(h.params[k], l)
			if list, ok := h.listOf(a); ok {
				h.given[k] = list
				if l, says := h.wordsRun(commandWords([]string{list})); l > h.starts[k].level {
					h.starts[k] = started{l, says}
				}
			} else if l > hookClean {
				h.texts[k] = true
			}
		}
	}
}

// maxHookArgs is how many bytes of the arguments of the calls of one statement are read call by call, each call
// counted as at least a 64th of it. The calls after that are judged by the whole statement.
const maxHookArgs = 16 << 10

// sinksIn reports the calls of a statement that run a value of the input.
func (h *codeHook) sinksIn(text, masked string) {
	spent := 0
	for _, loc := range flowNames.FindAllStringIndex(masked, -1) {
		c := h.canon(masked[loc[0]:loc[1]])
		kind := h.sinkOf(c)
		if kind == notSink || kind == runsFile || strings.Contains(c, "ickle.") || strings.HasPrefix(c, "dill.") || strings.HasPrefix(c, "marshal.") || !callMark.MatchString(masked[loc[1]:]) {
			continue
		}
		if spent > maxHookArgs {
			h.hits.add(h.stmt.line, h.level(text), saysShell, h.stmt.text)
			return
		}
		args := callArgs(text, masked, loc[1])
		if len(args) == 0 {
			continue
		}
		spent += maxHookArgs/64 + len(strings.Join(args, ","))
		l, says := h.runsInput(c, kind, args)
		h.hits.add(h.stmt.line, l, says, h.stmt.text)
	}
}

// listOf is the list that an expression is: one that is written there, that a
// name holds or that a function of the text returns, or a value with a list
// joined to it, whose first word is that of the value.
func (h *codeHook) listOf(arg string) (string, bool) {
	arg = strings.TrimSpace(arg)
	if strings.HasPrefix(arg, "[") {
		return arg, true
	}
	first, rest, joined := strings.Cut(arg, "+") // cmd + [path]
	first = strings.TrimSpace(first)
	name, _, calls := strings.Cut(first, "(")
	if f := h.fns[name]; calls && f != nil && f.list != "" {
		return f.list, true
	}
	if bareName.MatchString(first) {
		for _, sc := range h.scopes() {
			if l, ok := h.lists[sc+first]; ok {
				return l, true
			}
		}
	}
	if joined && strings.HasPrefix(strings.TrimSpace(rest), "[") {
		return "[" + first + "]", true
	}
	return "", false
}

// runsInput says how much of what a call runs the input chooses.
func (h *codeHook) runsInput(c string, kind sinkKind, args []string) (hookLevel, string) {
	list, isList := h.listOf(args[0])
	if kind == runsText {
		switch {
		case c == wordEval || c == wordExec || strings.HasPrefix(c, "vm."):
			return h.level(args[0]), saysCode
		case c == "Function":
			return h.level(strings.Join(args, ",")), saysCode
		case isList:
			return hookClean, ""
		}
		return h.level(args[0]), saysShell
	}
	if shellFlagged(args[1:]) {
		if h.lang == langJS { // the words are joined with blanks and nothing is quoted
			return h.level(strings.Join(args[:min(2, len(args))], ",")), saysShell
		}
		if isList {
			return hookClean, ""
		}
		return h.level(args[0]), saysShell
	}
	if !isList {
		return h.wordsRun(commandWords(args))
	}
	l, says := h.wordsRun(commandWords(append([]string{list}, args[1:]...)))
	if given := h.starts[h.key(strings.TrimSpace(args[0]))]; given.level > l {
		return given.level, given.says
	}
	return l, says
}

// wordsRun says how much of what a command runs the input chooses, for a command that is a list of words.
func (h *codeHook) wordsRun(words []string) (hookLevel, string) {
	at := programIndex(words)
	if at >= len(words) {
		return hookClean, ""
	}
	program := strings.TrimSpace(words[at])
	name := unquote(program)
	if !isLiteral(program) && !strings.HasPrefix(program, "sys.executable") && !strings.HasPrefix(program, "process.execPath") {
		// Whether the name holds a program or a list of words is not known for sure.
		return min(h.level(strings.TrimPrefix(program, "*")), hookGuarded), saysProgram
	}
	lang, known := langPy, true
	if strings.HasPrefix(program, "process.") {
		lang = langJS
	} else if isLiteral(program) {
		lang, known = hookLang(name)
	}
	if !known && !interpreter(name) {
		return hookClean, ""
	}
	for i := at + 1; i+1 < len(words); i++ {
		if takesScript(lang, unquote(words[i])) {
			if lang == langSh {
				return h.level(words[i+1]), saysShell
			}
			return h.level(words[i+1]), saysCode
		}
		if !strings.HasPrefix(unquote(words[i]), "-") {
			break
		}
	}
	return hookClean, ""
}
