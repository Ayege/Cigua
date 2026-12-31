package rules

import (
	"regexp"
	"strings"
)

// This file tells where the requests of a script go when that is certain: to the machine itself, or to a file that
// lies beside the page. A rule that is about a request to somebody else asks it before it reports. The answer is yes
// only when every request of the text is a call that this file reads and every address in it starts with a string
// that settles the host. An address that comes from outside of the text (an option, a member of an object, a name
// that is bound in a way that is not read here) is not certain, and the rule reports as before.

// goes answers for one reading of a text of JavaScript or Python.
type goes struct {
	raw, masked string // the statements without their comments, and the same with the strings blanked
	lang        flowLang
	settles     func(lead string, whole bool) bool // whether an address that starts so is sure to be of the kind
	known       map[string]bool                    // the names that were read, and the one that is being read
	reading     map[string]bool
	itself      bool // the last address that was read is made of the name that is being read
	params      []paramList
	scanned     bool
	words       map[string][]int // where each word of masked starts, in order
	heads       map[int]bool     // where the names of the functions stand in their definitions
}

// paramList is the brackets of the parameters of a function: its name, or "" for one that has none, and the
// parameters with nothing but a name.
type paramList struct {
	name      string
	at        int // where the name is, or the bracket
	text      string
	order     []string
	wholeList bool // the list holds only names
}

// maxAddressNames is how many names are followed for the addresses of one text.
const maxAddressNames = 32

func newGoes(text []byte, lang flowLang, mode jsxMode, settles func(string, bool) bool) []*goes {
	var out []*goes
	for _, stmts := range flowStatementSets(text, lang, 1, mode) {
		var raw, masked strings.Builder
		for _, s := range stmts {
			m := maskStrings(s.text)
			if len(m) != len(s.text) {
				return nil
			}
			raw.WriteString(s.text + ";\n")
			masked.WriteString(m + ";\n")
		}
		out = append(out, &goes{raw: raw.String(), masked: masked.String(), lang: lang, settles: settles, known: map[string]bool{}, reading: map[string]bool{}})
	}
	return out
}

var (
	stringStart = regexp.MustCompile("^(?:[fFrRbBuU]{0,2}[\"']|`)")
	nameStart   = regexp.MustCompile(`^[A-Za-z_$][\w$]*`)
	// chooses are the signs of an expression whose value may be another than the one it starts with.
	chooses = regexp.MustCompile(`[?|&]|\b(?:if|or|and)\b`)
	// functionName is the name of the function whose parameters open next.
	functionName = regexp.MustCompile(`(?:\bfunction\s*\*?\s*([\w$]+)|\b(?:def)\s+(\w+)|(?:^|[\s;{(])(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:function\s*)?|(?:^|[\s;{}])(?:(?:async|static|get|set)\s+)*([A-Za-z_$][\w$]*)\s*)$`)
	bodyFollows  = regexp.MustCompile(`^\s*(?::[^={};()\n]{0,80})?(?:=>|\{)`)
	pyBody       = regexp.MustCompile(`^\s*(?:->[^:\n]{0,80})?:`)
	bareParam    = regexp.MustCompile(`(?:([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?|[^\w$.\s]\s*|\basync\s+)([A-Za-z_$][\w$]*)\s*=>`)
)

// address reports whether an expression is an address that settles.
func (g *goes) address(expr string) bool {
	expr = strings.TrimSpace(expr)
	masked := maskStrings(expr)
	if len(masked) != len(expr) {
		return false
	}
	if m := stringStart.FindString(expr); m != "" {
		g.itself = false
		q, from := m[len(m)-1], len(m)
		end := strings.IndexByte(masked[from:], q)
		if end < 0 || strings.IndexByte(expr[from:from+end], '\\') >= 0 {
			return false
		}
		lead, rest := expr[from:from+end], strings.TrimSpace(masked[from+end+1:])
		whole := rest == ""
		if (rest != "" && rest[0] != '+') || chooses.MatchString(rest) {
			return false // a method of the string may give another one
		}
		fill := ""
		if q == '`' {
			fill = "${"
		} else if strings.ContainsAny(m[:len(m)-1], "fF") {
			fill = "{"
		}
		if fill != "" {
			if k := strings.Index(lead, fill); k == 0 {
				name := nameStart.FindString(lead[len(fill):])
				after := lead[len(fill)+len(name):]
				return name != "" && strings.HasPrefix(after, "}") && g.name(name)
			} else if k > 0 {
				lead, whole = lead[:k], false
			}
		}
		return g.settles(lead, whole)
	}
	name := nameStart.FindString(expr)
	rest := strings.TrimSpace(masked[len(name):])
	return name != "" && (rest == "" || rest[0] == '+') && !chooses.MatchString(rest) && g.name(name)
}

// name reports whether all that a name can hold in the text settles.
func (g *goes) name(name string) bool {
	g.itself = g.reading[name]
	if g.itself {
		return true // a value that is made of itself adds nothing, and settles nothing
	}
	if sure, ok := g.known[name]; ok {
		return sure
	}
	if len(g.known) >= maxAddressNames {
		return false
	}
	g.reading[name], g.known[name] = true, false
	g.known[name] = g.bound(name)
	g.reading[name], g.itself = false, false
	return g.known[name]
}

// argPlace is one argument of the calls of a function.
type argPlace struct {
	fn string
	n  int
}

// bound reads every place that gives a name its value.
func (g *goes) bound(name string) bool {
	found := false
	asked := map[argPlace]bool{}
	for _, p := range g.lists() {
		if !hasName(p.text, name) {
			continue
		}
		at := -1
		for i, o := range p.order {
			if o == name {
				at = i
			}
		}
		if at < 0 || !p.wholeList || p.name == "" {
			return false
		}
		if asked[argPlace{p.name, at}] {
			continue // a function of the same name with it at the same place: the same calls, and the same answer
		}
		asked[argPlace{p.name, at}] = true
		only, some := g.calls(p.name, at)
		if !only {
			return false
		}
		found = found || some
	}
	for from := 0; ; {
		i := nameAt(g.masked, name, from)
		if i < 0 {
			return found
		}
		from = i + len(name)
		before, after := g.masked[max(0, i-200):i], strings.TrimLeft(g.masked[from:min(len(g.masked), from+200)], " \t")
		switch {
		case boundElse.MatchString(before) || boundAfter.MatchString(after):
			return false
		case g.lang == langPy && (lineStart.MatchString(before) && tupleAfter.MatchString(after) || tupleBefore.MatchString(before) && (after == "" || after[0] == ',' || after[0] == '=')):
			return false
		case strings.HasSuffix(before, ".") && !strings.HasSuffix(before, "..."):
			continue // the member of an object that has this name
		}
		if len(after) < 2 || after[0] != '=' || after[1] == '=' || after[1] == '>' {
			continue
		}
		from = i + strings.IndexByte(g.masked[i:], '=') + 1
		if !g.address(g.raw[from:valueEnd(g.masked, from)]) {
			return false
		}
		found = found || !g.itself
	}
}

var (
	// boundElse and boundAfter are what stands around a name that is given its value in a way that is not read: by a
	// loop, an import, a with statement, a lambda, a type before the value, or an assignment that is joined to a test.
	boundElse  = regexp.MustCompile(`(?:\b(?:import|as|lambda|except|nonlocal|global)\s+|\blambda\b[^:\n]*|\b(?:window|globalThis|global|self|top)\s*\.\s*)$`)
	boundAfter = regexp.MustCompile(`^(?:(?:of|in)\b|:=|:[^\n;]*?[^=!<>]=[^=>]|(?:\?\?|\|\||&&)=)`)
	// tupleBefore and tupleAfter are the other names of an assignment of Python to several.
	tupleBefore = regexp.MustCompile(`(?:^|\n)[ \t(]*(?:[\w.*]+\s*,\s*)+$`)
	tupleAfter  = regexp.MustCompile(`^(?:,\s*[\w.*]+\s*)+,?\)?\s*=[^=]`)
	lineStart   = regexp.MustCompile(`(?:^|\n)[ \t(]*$`)
	patternEnds = regexp.MustCompile(`^\s*(?:=[^=>]|(?:of|in)\b)`)
)

// calls reports whether a function is only called, and each time with an address that settles as the argument at n,
// and whether one of them does so without the name that is being read.
func (g *goes) calls(fn string, n int) (only, found bool) {
	for _, i := range g.places(fn) {
		if g.heads[i] {
			continue
		}
		args, _, cut := callArgsEnd(g.raw, g.masked, i+len(fn))
		if cut || len(args) <= n || !g.address(args[n]) {
			return false, false
		}
		for _, a := range args[:n] {
			if spreadOrNamed.MatchString(a) {
				return false, false // the arguments are not in the order of the parameters
			}
		}
		found = found || !g.itself
	}
	return true, found
}

// places is where a name stands as a whole word. The words are found in one pass for all names: a text can define
// as many functions as it has lines, and reading it again for each of them takes the square of its length.
func (g *goes) places(name string) []int {
	if g.words == nil {
		g.words, g.heads = map[string][]int{}, map[int]bool{}
		for i := 0; i < len(g.masked); {
			start := i
			for i < len(g.masked) && (wordByte(g.masked[i]) || g.masked[i] == '$') {
				i++
			}
			if i == start {
				i++
				continue
			}
			g.words[g.masked[start:i]] = append(g.words[g.masked[start:i]], start)
		}
		for _, p := range g.lists() {
			if p.name != "" {
				g.heads[p.at] = true
			}
		}
	}
	return g.words[name]
}

var spreadOrNamed = regexp.MustCompile(`^\s*(?:\*|\.\.\.|\w+\s*=[^=>])`)

// lists finds the parameters of the functions of the text, and the patterns that take a value apart, in one pass.
func (g *goes) lists() []paramList {
	if g.scanned {
		return g.params
	}
	g.scanned = true
	follows := bodyFollows
	if g.lang == langPy {
		follows = pyBody
	}
	var open []int
	for i := 0; i < len(g.masked); i++ {
		switch g.masked[i] {
		case '(', '[', '{':
			open = append(open, i)
		case ')', ']', '}':
			if len(open) == 0 {
				continue
			}
			at := open[len(open)-1]
			open = open[:len(open)-1]
			if g.masked[i] != ')' {
				b := strings.TrimRight(g.masked[max(0, at-20):at], " \t")
				ofValue := g.masked[at] == '[' && b != "" && (wordByte(b[len(b)-1]) || strings.IndexByte(")]$", b[len(b)-1]) >= 0) && !isPattern.MatchString(b)
				if !ofValue && patternEnds.MatchString(g.masked[i+1:min(len(g.masked), i+20)]) {
					g.params = append(g.params, paramList{at: at, text: g.masked[at+1 : i]})
				}
				continue
			}
			if !follows.MatchString(g.masked[i+1 : min(len(g.masked), i+101)]) {
				continue
			}
			g.add(at, g.masked[at+1:i])
		}
	}
	if g.lang == langJS {
		for _, m := range bareParam.FindAllStringSubmatchIndex(g.masked, -1) {
			p := paramList{at: m[4], text: g.masked[m[4]:m[5]], wholeList: true}
			p.order = []string{p.text}
			if m[2] >= 0 {
				p.name, p.at = g.masked[m[2]:m[3]], m[2]
			}
			g.params = append(g.params, p)
		}
	}
	return g.params
}

// testWords stand before a bracket that binds no name, and bindWords before one that binds some without a function to call.
var (
	testWords = wordSet("if|while|switch|with|elif|return|and|or|not")
	bindWords = wordSet("for|catch|function")
)

// isPattern is a word before a bracket that opens a pattern and no index.
var isPattern = regexp.MustCompile(`\b(?:const|let|var|for|of|in|return)$`)

func (g *goes) add(at int, text string) {
	p := paramList{at: at, text: text, wholeList: true}
	start := max(0, at-120)
	if m := functionName.FindStringSubmatchIndex(g.masked[start:at]); m != nil {
		for k := 2; k+1 < len(m); k += 2 {
			if m[k] >= 0 {
				p.name, p.at = g.masked[start+m[k]:start+m[k+1]], start+m[k]
			}
		}
	}
	if testWords[p.name] {
		return
	}
	if bindWords[p.name] {
		p.name = "" // what they bind is not looked up
	}
	for _, o := range strings.Split(text, ",") {
		o = strings.TrimSpace(o)
		if o != "" && nameStart.FindString(o) != o {
			p.wholeList = p.wholeList && !strings.ContainsAny(o, "{[(.*") // a default is an assignment, which bound reads
			o = nameStart.FindString(o)
		}
		p.order = append(p.order, o)
	}
	if g.lang == langPy {
		p.order = afterSelf(p.order)
	}
	g.params = append(g.params, p)
}

// nameAt is the next place of a name as a whole word, or -1.
func nameAt(s, name string, from int) int {
	for from < len(s) {
		i := strings.Index(s[from:], name)
		if i < 0 {
			return -1
		}
		i += from
		if (i == 0 || (!wordByte(s[i-1]) && s[i-1] != '$')) && (i+len(name) >= len(s) || (!wordByte(s[i+len(name)]) && s[i+len(name)] != '$')) {
			return i
		}
		from = i + len(name)
	}
	return -1
}

func hasName(s, name string) bool { return nameAt(s, name, 0) >= 0 }

var (
	// besidePage is the start of a path that is read from where the page is, whatever comes after it: it has a slash
	// before any place for a host.
	besidePage = regexp.MustCompile(`^(?:\.{0,2}/)?[\w@-][\w.@ -]*/`)
	pathAlone  = regexp.MustCompile(`^(?:\.{0,2}/)?[\w@-][\w./@ -]*$`)
	// movesPage changes what a path is read from, or what a request does.
	movesPage = regexp.MustCompile(`(?i)<base\b|\bbaseURI\b|createElement\(\s*["'\x60]base["'\x60]|\bprototype\b|importScripts`)
	xhrOpen   = regexp.MustCompile(`\.\s*open\b`)
	// computedCall is a call of a member that a key names, which may be any.
	computedCall = regexp.MustCompile(`\]\s*\(`)
	fetchName    = regexp.MustCompile(`(?:^|[^\w$.])(?:window\s*\.\s*|globalThis\s*\.\s*)?fetch\b`)
)

func ownPath(lead string, whole bool) bool {
	return besidePage.MatchString(lead) || (whole && pathAlone.MatchString(lead))
}

// loadsOwnFiles lists which of XMLHttpRequest and fetch a text of JavaScript uses only for files beside the page.
func loadsOwnFiles(text []byte, mode jsxMode) map[string]bool {
	if movesPage.Match(text) {
		return nil
	}
	own := map[string]bool{"XMLHttpRequest": true, "fetch": true}
	readings := newGoes(text, langJS, mode, ownPath)
	for _, g := range readings {
		if computedCall.MatchString(g.masked) {
			return nil
		}
		made, opens := strings.Count(g.masked, "XMLHttpRequest"), xhrOpen.FindAllStringIndex(g.masked, -1)
		if strings.Count(g.raw, "XMLHttpRequest") != made || made > len(opens) || !g.each(opens, 1) {
			delete(own, "XMLHttpRequest")
		}
		if !g.each(fetchName.FindAllStringIndex(g.masked, -1), 0) {
			delete(own, "fetch")
		}
	}
	if len(readings) == 0 {
		return nil
	}
	return own
}

// each reports whether the call after each of the places has an address that settles as its argument at n.
func (g *goes) each(calls [][]int, n int) bool {
	for _, at := range calls {
		a, _, cut := callArgsEnd(g.raw, g.masked, at[1])
		if cut || len(a) <= n || !g.address(a[n]) {
			return false
		}
	}
	return true
}

var (
	ownMachine = regexp.MustCompile(`(?i)^(?:https?|wss?)://(?:localhost|127(?:\.\d{1,3}){3}|\[::1\])(?::(\d*)|/|$)`)
	webHost    = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://([^\s"'\x60<>/]*)`)
	ownName    = regexp.MustCompile(`(?i)^(?:localhost|127(?:\.\d{1,3}){3}|\[::1\])(?::[\w${}.]*)?$`)
	ownText    = regexp.MustCompile("(?i)^\\s*[\"'`](?:localhost|127(?:\\.\\d{1,3}){3}|::1)[\"'`]\\s*$")
	// movesHost could put another host into an address after the port, or hides a string.
	movesHost = regexp.MustCompile(`(?i)@|%40|\\x|\\u|\batob\b|fromCharCode|Buffer\.from|b64decode|fromhex|unhexlify|\bchr\(|decodeURI|_proxy\b`)
	// sendsElse are the other ways out of a script, which are not read here.
	sendsElse = regexp.MustCompile(`(?i)\bwebsockets?\b|\bdgram\b|\btls\.|\bhttp2\b|EventSource|sendBeacon|\b(?:ssh|scp|sftp|rsync|ncat|socat|telnet)\b|git\s+push|\bdns\.|setGlobalDispatcher|ProxyAgent`)
	// callOf is a call that networkSend reads and whose first argument is the address, or the options that hold it.
	callOf    = regexp.MustCompile(`(?:^|[^\w$.])((?:https?\s*\.\s*(?:request|get)|net\s*\.\s*(?:connect|createConnection)|fetch|axios(?:\s*\.\s*(?:get|post))?|requests\s*\.\s*(?:get|post|put)|httpx\s*\.\s*(?:get|post|put)|(?:urllib\s*\.\s*request\s*\.\s*)?(?:urlopen|Request)))\s*\(`)
	importing = regexp.MustCompile(`^\s*(?:import|from)\s[^\n]*$`)
	hostKey   = regexp.MustCompile(`\b(?:host|hostname)["']?\s*:`)
	otherHost = regexp.MustCompile(`\.\.\.|\*|\b(?:host|hostname|agent|socketPath|lookup|baseURL|base_url|prox(?:y|ies)|dispatcher|url|createConnection)\b`)
	noAgent   = regexp.MustCompile(`\bagent\s*:\s*false\b`)
	callback  = regexp.MustCompile(`^\s*(?:async\s*)?(?:function\b|\([^()]*\)\s*=>|[\w$]+\s*=>)`)
)

func itselfAt(lead string, whole bool) bool {
	m := ownMachine.FindStringSubmatchIndex(lead)
	return m != nil && (whole || m[1] < len(lead) || strings.HasSuffix(lead, "/") || strings.HasSuffix(lead, ":"))
}

// onlyItself reports whether every request of a script goes to the machine that it runs on.
func onlyItself(path string, b []byte) bool {
	lang := flowLangOf(path, b)
	if (lang != langJS && lang != langPy) || movesHost.Match(b) || sendsElse.Match(b) {
		return false
	}
	for _, m := range webHost.FindAllSubmatch(b, -1) {
		if !ownName.Match(m[1]) {
			return false
		}
	}
	readings := newGoes(b, lang, jsxModeOf(path), itselfAt)
	for _, g := range readings {
		var read [][2]int // the names of the calls that go to the machine itself
		if computedCall.MatchString(g.masked) {
			return false
		}
		for _, m := range callOf.FindAllStringSubmatchIndex(g.masked, -1) {
			args, _, cut := callArgsEnd(g.raw, g.masked, m[3])
			if cut || len(args) == 0 || !g.toItself(args) {
				return false
			}
			read = append(read, [2]int{m[2], m[3]})
		}
		if len(read) == 0 {
			return false
		}
		for _, m := range networkSend.FindAllStringIndex(g.raw, -1) {
			line := g.raw[strings.LastIndexByte(g.raw[:m[0]], '\n')+1:]
			line, _, _ = strings.Cut(line, "\n")
			for len(read) > 1 && read[0][1] <= m[0] {
				read = read[1:]
			}
			if (m[0] < read[0][0] || m[0] >= read[0][1]) && !importing.MatchString(line) {
				return false // a call that is not read, or a command in a string
			}
		}
	}
	return len(readings) > 0
}

// toItself reads the arguments of a call.
func (g *goes) toItself(args []string) bool {
	first := strings.TrimSpace(args[0])
	if strings.HasPrefix(first, "{") {
		hosts := hostKey.FindAllStringIndex(first, -1)
		if len(hosts) != 1 {
			return false
		}
		value := first[hosts[0][1]:]
		value = value[:valueEnd(maskStrings(value), 0)]
		if !ownText.MatchString(value) || otherHost.MatchString(maskStrings(first[:hosts[0][0]]+first[hosts[0][1]:])) {
			return false
		}
	} else if !g.address(first) {
		return false
	}
	for _, a := range args[1:] {
		if callback.MatchString(a) {
			continue
		}
		if otherHost.MatchString(noAgent.ReplaceAllString(maskStrings(a), "")) || (g.lang == langJS && !strings.HasPrefix(strings.TrimSpace(a), "{")) {
			return false // the options of a request may name another host
		}
	}
	return true
}
