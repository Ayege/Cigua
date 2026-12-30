package rules

import (
	"bytes"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// This file reads what a value of Python or JavaScript is made of: a file, an answer of a server, a fact about the
// machine, a variable with a key in it. It follows a value more loosely than the rules of a download that is run: a
// thing that is taken out of a value, put in a text, or given to a function of the script keeps what the value is made
// of, because a program that acts on one field of a file acts on the file. What it gives is a list of acts (a request,
// a run, a write), each with what goes into it, and skillharm.go says which of them no ordinary skill has.

// made is what a value is made of, one bit for each thing.
type made uint64

const (
	// where a path or an address that is written in the text leads
	pathHanded  made = 1 << iota // a file that a text of the skill has the agent fill from the network
	pathTemp                     // a file in a directory for temporary files
	pathSystem                   // a file about the machine and its users
	pathShared                   // the name of a variable of the environment that the agent fills from the network
	addressBare                  // an address on the internet that has no name
	addressSink                  // a host that keeps what it gets for whoever made the address
	// what was read
	ofHanded // what the agent was told to fetch
	ofLoose  // the same, and no call has quoted it for a shell or made a number of it
	ofTemp   // a file for temporary files
	ofSystem // a file about the machine and its users
	ofFile   // any file
	ofNobody // an answer of a server that nobody can answer for: one that has no name, or a throwaway endpoint
	ofHost   // the name of the machine
	ofUser   // the name of the user
	ofPlace  // the directory that the program runs in
	ofNumber // the address of the machine on the network
	ofVars   // the whole environment
	ofKey    // a variable of the environment with a key in it
	// what was done with it
	coded // written in an encoding
	led   // a text that starts with a command that is written in the script
	// what an object is
	client   // it makes requests
	writable // it writes a file
)

const hostFacts = ofHost | ofUser | ofPlace | ofNumber | ofVars | ofSystem

// count is how many of the bits of set are in m.
func (m made) count(set made) int {
	n := 0
	for m &= set; m != 0; m &= m - 1 {
		n++
	}
	return n
}

type actKind uint8

const (
	actRun   actKind = iota // a program is started, or a text is run
	actSend                 // a request is made
	actWrite                // a file is written
)

// act is a thing that a statement does.
type act struct {
	kind     actKind
	line     int
	evidence string
	with     made // all that goes into it: for a request without what is in its headers
	body     made // for a request, what it carries besides its address
	first    made // for a run, what names the program or is the text that is run
	shell    bool // for a run, a shell or an interpreter reads that text, so a value in it can hold another command
	to       made // for a request, what its address is made of
	own      bool // for a request, it goes to the machine itself
	headers  made // for a request, what is in its headers
}

// handed is what a text of the skill has the agent fetch before it starts a script: files, and variables of the environment.
type handed struct {
	files, vars []string
}

func (h handed) empty() bool { return len(h.files) == 0 && len(h.vars) == 0 }

// maker is the state of one such reading. The names, scopes and functions are those of a flow.
type maker struct {
	f       *flow
	from    handed
	held    map[string]made     // names, by the scope that sets them
	gives   map[string]made     // what a function of the script returns
	given   map[string]made     // what a parameter is given: function, a blank, name
	params  map[string][]string // the parameters of each function of the script
	class   string              // the class that a method is read in, whose name calls its __init__
	acts    map[int][]act       // by the statement that does them
	whole   made                // what the statement that is read is made of
	left    int                 // how many bytes of its parts are still read one by one
	changed bool
}

var (
	readsAFile = regexp.MustCompile(`\b(?:open|read_text|read_bytes|readFileSync|readFile|parsefile)\s*\(`)
	writesMode = regexp.MustCompile(`\bopen\s*\([^()]*(?:\([^()]*\)[^()]*)*,\s*(?:mode\s*=\s*)?['"][^'"]*[wax+][^'"]*['"]|\.open\s*\(\s*['"][^'"]*[wax+][^'"]*['"]|\bcreateWriteStream\s*\(`)
	// digests are calls whose result says nothing that can be used of what they are given.
	digests = wordSet("len|bool|exists|isfile|isdir|isinstance|sha256|sha1|md5|sha512|hash|type|id")
	encodes = wordSet("b64encode|urlsafe_b64encode|standard_b64encode|b32encode|b16encode|b85encode|encodebytes|hexlify|btoa")
	coderJS = regexp.MustCompile(`\.toString\(\s*['"](?:base64|base64url|hex)['"]`)
	clients = wordSet("Session|Client|AsyncClient|ClientSession|build_opener")
	asksWeb = wordSet("get|request|open|head")
	// retrieves are requests that save the answer in a file themselves.
	retrieves = wordSet("urlretrieve|DownloadFile")
	envGet    = regexp.MustCompile(`(?:\bos\s*\.\s*)?\b(?:getenv|environ\s*\.\s*get)\s*\(\s*['"](\w+)['"]|\benviron\s*\[\s*['"](\w+)['"]\s*\]|\bprocess\.env\.(\w+)|\bprocess\.env\[\s*['"](\w+)['"]\s*\]|\bgetenv\s*\(\s*['"](\w+)['"]`)
	envRead   = regexp.MustCompile(`\b(?:getenv|environ|process\s*\.\s*env)\b`)
	// keyName is a variable that holds a key, and openKey one whose key anybody may see.
	keyName  = regexp.MustCompile(`(?i)(?:key|token|secret|passw(?:or)?d|_pass|credentials?)$|secret|private_key`)
	openKey  = regexp.MustCompile(`(?i)public|publishable|anon_|ssh_auth_sock|max_token|token_limit`)
	userName = wordSet("USER|USERNAME|LOGNAME")
	hostName = wordSet("HOSTNAME|COMPUTERNAME")
	// factNames are the calls that give a fact about the machine.
	factNames = map[string]made{"socket.gethostname": ofHost, "socket.getfqdn": ofHost, "platform.node": ofHost, "os.uname": ofHost, "platform.uname": ofHost, "os.hostname": ofHost,
		"getpass.getuser": ofUser, "os.getlogin": ofUser, "os.userInfo": ofUser, "os.getcwd": ofPlace, "process.cwd": ofPlace,
		"socket.gethostbyname": ofNumber, "socket.getaddrinfo": ofNumber, "os.networkInterfaces": ofNumber}
	// factCommands are the commands whose output is one, as the whole of a string that is run.
	factCommands = regexp.MustCompile(`^\s*(?:(hostname|uname\s+-a)|(whoami|id)|(pwd)|((?:ifconfig|ip\s+addr?|ipconfig)\b.*))\s*$`)
	// addressPages answer with the address that a request comes from.
	addressPages = regexp.MustCompile(`(?i)\b(?:api\.ipify\.org|ipinfo\.io|ip-api\.com|icanhazip\.com|ifconfig\.me|checkip\.amazonaws\.com|ident\.me|ipecho\.net)\b`)
	systemFiles  = regexp.MustCompile(`^(?:/etc/(?:passwd|shadow|hosts|group))$|\.(?:bash|zsh|python)_history$`)
	tempFiles    = regexp.MustCompile(`^/(?:tmp|var/tmp|dev/shm)(?:/|$)`)
	nameServer   = regexp.MustCompile(`\b(?:8\.8\.8\.8|8\.8\.4\.4|1\.1\.1\.1|1\.0\.0\.1|9\.9\.9\.9)\b`)
	// sinkAddress is a throwaway endpoint. A site where a person shares a file (transfer.sh) is none.
	sinkAddress = rx(callbackHost, `|webhook\.site|requestbin|pipedream\.net|beeceptor|ngrok`)
	pyFormat    = regexp.MustCompile(`\{([^{}]*)\}`)
	pyLiteral   = regexp.MustCompile(`([fFrRbBuU]{0,2})("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')`)
	classHead   = regexp.MustCompile(`^(?:export\s+)?(?:default\s+)?class\s+([A-Za-z_]\w*)`)
	namedArg    = regexp.MustCompile(`^\s*([A-Za-z_]\w*)\s*=(?:[^=]|$)`)
	headersOf   = regexp.MustCompile(`\bheaders\s*:\s*\{[^{}]*\}`)
	// quietArgs are the arguments of a request that carry how it is made.
	quietArgs = wordSet("headers|auth|timeout|verify|cookies|proxies|cert|allow_redirects|context|method|stream")
	webTool   = regexp.MustCompile(`['"\s/]?\b(?:curl|wget)\b`)
	commandIO = regexp.MustCompile(`\binput\s*=`)
	readsArgs = regexp.MustCompile(`\b(?:parse_args|parse_known_args|sys\s*\.\s*argv|process\s*\.\s*argv)\b`)
)

// maxMade is how often the statements are gone over, so that a function that stands before what it is given is read with it.
const maxMade = 5

// madeOf lists the acts of a text of Python or JavaScript, in the order of the text.
func madeOf(text []byte, lang flowLang, mode jsxMode, first int, from handed) []act {
	if lang != langPy && lang != langJS {
		return nil
	}
	m := &maker{f: newFlow(lang, 0, fromNothing), from: from, held: map[string]made{}, gives: map[string]made{}, given: map[string]made{},
		params: map[string][]string{}}
	stmts := flowStatementSets(text, lang, first, mode)[0]
	for round := 0; round < maxMade; round++ {
		m.f.defs, m.f.defSeq, m.f.changed, m.changed, m.class = nil, 0, false, false, ""
		m.acts = map[int][]act{}
		for i, s := range stmts {
			m.read(i, s)
		}
		if !m.changed && !m.f.changed {
			break
		}
	}
	var out []act
	for i := range stmts {
		out = append(out, m.acts[i]...)
	}
	return out
}

func (m *maker) add(set map[string]made, key string, v made) {
	if key != "" && set[key]|v != set[key] {
		set[key] |= v
		m.changed = true
	}
}

// hold adds to what a name is made of. A member of an object is seen by all the methods.
func (m *maker) hold(name string, v made) {
	if name = strings.Join(strings.Fields(name), ""); name == "" || v == 0 {
		return
	}
	if strings.Contains(name, ".") {
		m.add(m.held, name, v)
		return
	}
	m.add(m.held, m.f.key(name), v)
}

// of is what a name is made of: the name itself, or the value that it is a member of.
func (m *maker) of(name string) made {
	var out made
	for steps := 0; name != "" && steps <= maxMembers; steps++ {
		if strings.Contains(name, ".") {
			out |= m.held[name]
		} else {
			out |= m.plain(name)
		}
		i := strings.LastIndexByte(name, '.')
		if i < 0 {
			break
		}
		name = name[:i]
	}
	return out
}

func (m *maker) plain(name string) made {
	for i := len(m.f.defs) - 1; i >= 0; i-- {
		d := m.f.defs[i]
		if v := m.held[d.id+"/"+name] | m.given[d.name+" "+name]; v != 0 {
			return v
		}
		if d.params[name] {
			return 0 // a parameter of its own, which hides the name outside
		}
	}
	return m.held[name]
}

func (m *maker) read(at int, s flowStmt) {
	f := m.f
	text := f.rewrite(s.text)
	for len(f.defs) > 0 && s.indent <= f.top().indent {
		f.defs = f.defs[:len(f.defs)-1]
	}
	if c := classHead.FindStringSubmatch(text); c != nil {
		m.class = c[1]
		return
	}
	if d := f.defOf(text, s.indent, s.line); d != nil {
		m.params[d.def.name] = d.def.order
		if d.def.name == "__init__" && m.class != "" {
			m.params[m.class] = d.def.order
			d.def.name = m.class // what the class is called with is what its method is given
		}
		m.defaults(d.def, text[:d.end])
		f.defs, text = append(f.defs, d.def), strings.TrimSpace(text[d.end:])
		if text == "" || text == "{" {
			return
		}
	}
	if f.imports(text) {
		return
	}
	targets, expr, is := splitAssign(text)
	if l := envLoop.FindStringSubmatch(text); l != nil {
		targets, expr = strings.Split(l[1], ","), l[2]
	}
	f.noteText(text, targets, expr, is)
	if destructure.MatchString(text) {
		f.destructured(text)
	} else if is && len(targets) == 1 {
		f.aliasOf(targets[0], strings.TrimSpace(expr), f.lang == langJS && jsDeclares.MatchString(text))
	}
	v := m.value(at, s, expr)
	for _, t := range targets {
		m.hold(t, v)
	}
	if d := f.top(); d != nil && (strings.HasPrefix(expr, "return") || strings.HasPrefix(expr, "yield")) {
		m.add(m.gives, d.name, v)
	}
}

// defaults gives the parameters of a function what their default values are made of.
func (m *maker) defaults(d *flowDef, head string) {
	m.begin(head)
	_, list, _ := strings.Cut(head, "(")
	for _, p := range splitTop(list) {
		if name, val, ok := strings.Cut(p, "="); ok {
			name, _, _ = strings.Cut(name, ":")
			if name = strings.TrimSpace(name); d.params[name] {
				m.add(m.given, d.name+" "+name, m.look(strings.TrimRight(val, ") :{")))
			}
		}
	}
}

// value reads an expression: what it is made of, and on the way what it does and what it gives to the functions of the script.
func (m *maker) value(at int, s flowStmt, expr string) made {
	masked := m.f.mask(expr)
	if len(masked) != len(expr) {
		return 0
	}
	m.begin(expr)
	out := m.look(expr)
	m.whole = out
	opens := writesMode.MatchString(expr) // open(name, "w").write(what)
	for _, loc := range m.f.names().FindAllStringIndex(masked, -1) {
		if !callMark.MatchString(masked[loc[1]:]) {
			continue
		}
		name := strings.Join(strings.Fields(masked[loc[0]:loc[1]]), "")
		c := m.f.canon(name)
		m.call(at, s, name, c, callArgs(expr, masked, loc[1]), opens)
	}
	return out
}

// begin sets how much of the parts of a statement is read. A call inside a call is read with each of the calls around
// it, so a statement of very many calls is read up to a bound, and a part that is not read is taken for the whole.
func (m *maker) begin(expr string) { m.whole, m.left = 0, 16*len(expr)+1<<14 }

// look is what an expression is made of.
func (m *maker) look(expr string) made {
	f := m.f
	if m.left -= len(expr); m.left < 0 {
		return m.whole
	}
	expr = strings.TrimSpace(expr)
	masked := f.mask(expr)
	if len(masked) != len(expr) {
		return 0
	}
	var out made
	for _, l := range pyLiteral.FindAllStringSubmatchIndex(expr, -1) {
		body := expr[l[4]+1 : l[5]-1]
		out |= m.literal(body)
		if f.lang == langPy && strings.ContainsAny(expr[l[2]:l[3]], "fF") {
			for _, in := range pyFormat.FindAllStringSubmatch(body, -1) {
				if e, _, _ := strings.Cut(in[1], "!"); e != expr {
					out |= m.look(e)
				}
			}
		}
	}
	if f.lang == langJS && strings.Contains(expr, "`") {
		out |= m.literal(expr)
	}
	skipTo, cleanTo := 0, 0
	reads, asks, encodesIt := false, false, coderJS.MatchString(expr)
	for _, loc := range f.names().FindAllStringIndex(masked, -1) {
		if loc[0] < skipTo {
			continue
		}
		name := strings.Join(strings.Fields(masked[loc[0]:loc[1]]), "")
		after := strings.TrimLeft(masked[loc[1]:], " \t")
		calls := strings.HasPrefix(after, "(")
		if !calls && (strings.HasPrefix(after, "=") && !strings.HasPrefix(after, "==") || f.lang == langJS && strings.HasPrefix(after, ":") && !strings.HasSuffix(strings.TrimRight(masked[:loc[0]], " "), "?")) {
			continue // the name of an argument, or a key
		}
		c := f.canon(name)
		last := lastWord(c)
		if calls && digests[last] {
			skipTo = callEnd(expr, masked, loc[1])
			continue
		}
		if calls && loc[0] >= cleanTo && makesPlain[c] {
			cleanTo = callEnd(expr, masked, loc[1])
		}
		if v := m.of(name); loc[0] < cleanTo {
			out |= v &^ ofLoose
		} else {
			out |= v
		}
		if envNames[c] && !strings.HasPrefix(after, "[") && !inBefore.MatchString(masked[max(0, loc[0]-8):loc[0]]) {
			out |= ofVars
		}
		if calls {
			out |= factNames[c] | m.gives[last]
			switch {
			case f.isSource(c):
				asks = true
			case asksWeb[last] && m.of(name)&client != 0:
				asks = true
			case encodes[last]:
				encodesIt = true
			case clients[last]:
				out |= client
			}
		}
	}
	for _, e := range envGet.FindAllStringSubmatch(expr, -1) {
		name := e[1] + e[2] + e[3] + e[4] + e[5]
		if out |= variable(name); slices.Contains(m.from.vars, name) {
			out |= ofHanded | ofLoose
		}
	}
	if len(m.from.files) > 0 && readsArgs.MatchString(masked) {
		out |= pathHanded
	}
	if webTool.MatchString(expr) && m.runs(masked) {
		asks = true
	}
	switch {
	case writesMode.MatchString(expr):
		out |= writable
	case readsAFile.MatchString(masked):
		reads = true
	}
	if reads {
		out |= ofFile
		out |= moved(out, pathHanded, ofHanded|ofLoose) | moved(out, pathTemp, ofTemp) | moved(out, pathSystem, ofSystem)
	}
	if out&pathShared != 0 && envRead.MatchString(masked) {
		out |= ofHanded | ofLoose
	}
	if asks {
		out |= moved(out, addressBare|addressSink, ofNobody)
		if addressPages.MatchString(expr) {
			out |= ofNumber
		}
	}
	if encodesIt && out != 0 {
		out |= coded
	}
	if isLed(expr) {
		out |= led
	}
	return out
}

var fixedCommand = regexp.MustCompile("^(?:[fFrRbBuU]{0,2}[\"']|`)\\s*(\\w[\\w./-]*)\\s[^;&|$\\n]*$")

// isLed reports whether a text starts with a command that is written in the script, and what comes after it is an
// argument: kill and a number that a file holds. A command that starts another one is none.
func isLed(expr string) bool {
	m := fixedCommand.FindStringSubmatch(strings.ReplaceAll(expr, "${", "{"))
	return m != nil && !wrapperWord[m[1]] && m[1] != wordEval && m[1] != "source" && !interpreter(m[1])
}

// namesFile reports whether a string is a path that ends in the name of a file, or holds one. The disks of macOS and
// Windows find a file by its name in any case.
func namesFile(body, name string) bool {
	body, name = strings.ToLower(body), strings.ToLower(name)
	for from := 0; ; {
		i := strings.Index(body[from:], name)
		if i < 0 {
			return false
		}
		i += from
		end := i + len(name)
		if (i == 0 || strings.IndexByte("/\\ '\"=", body[i-1]) >= 0) && (end == len(body) || strings.IndexByte(" '\"`);", body[end]) >= 0) {
			return true
		}
		from = end
	}
}

func moved(m, is, gives made) made {
	if m&is != 0 {
		return gives
	}
	return 0
}

// runs reports whether a masked expression starts a program.
func (m *maker) runs(masked string) bool {
	for _, loc := range m.f.names().FindAllStringIndex(masked, -1) {
		if m.f.sinkOf(m.f.canon(masked[loc[0]:loc[1]])) != notSink {
			return true
		}
	}
	return false
}

// literal is what a string that is written in the text says of where it leads.
func (m *maker) literal(body string) made {
	var out made
	for _, v := range m.from.vars {
		if body == v {
			out |= pathShared
		}
	}
	for _, p := range m.from.files {
		if namesFile(body, p) {
			out |= pathHanded
		}
	}
	if tempFiles.MatchString(body) {
		out |= pathTemp
	}
	if systemFiles.MatchString(body) {
		out |= pathSystem
	}
	if hasBareAddress(body) {
		out |= addressBare
	}
	if strings.Contains(body, ".") && sinkAddress.MatchString(body) {
		out |= addressSink
	}
	if c := factCommands.FindStringSubmatch(body); c != nil {
		for i, bit := range []made{ofHost, ofUser, ofPlace, ofNumber} {
			if c[i+1] != "" && len(body) > 2 {
				out |= bit
			}
		}
	}
	return out
}

// variable is what a variable of the environment says.
func variable(name string) made {
	switch {
	case userName[name]:
		return ofUser
	case hostName[name]:
		return ofHost
	case keyName.MatchString(name) && !openKey.MatchString(name):
		return ofKey
	}
	return 0
}

// call notes what a call does, and what it gives to a function of the script or puts into the object that it is a method of.
func (m *maker) call(at int, s flowStmt, name, c string, args []string, opens bool) {
	f := m.f
	last := lastWord(c)
	receiver := ""
	if i := strings.LastIndexByte(name, '.'); i > 0 {
		receiver = name[:i]
	}
	note := func(a act) {
		a.line, a.evidence = s.line, clip(s.text)
		m.acts[at] = append(m.acts[at], a)
	}
	if kind := f.sinkOf(c); kind != notSink && kind != runsFirst && !loadsModule[c] && len(args) > 0 {
		all := strings.Join(args, ",")
		a := act{kind: actRun, with: m.look(all), first: m.look(firstWord(args[0]))}
		if givesShell.MatchString(all) {
			a.first = a.with
		}
		if kind == runsText || shellFlag.MatchString(all) {
			a.first, a.shell = m.look(args[0]), true
		}
		note(a)
		if webTool.MatchString(all) && !commandIO.MatchString(all) {
			body := made(0)
			if postsWith.MatchString(all) {
				body = a.with
			}
			note(act{kind: actSend, with: a.with, body: body, own: onlyToItself(all)})
			if words := noQuotes.Replace(all); savesOutput.MatchString(words) && !strings.Contains(words, "/dev/null") {
				note(act{kind: actWrite, with: moved(a.with, addressBare|addressSink, ofNobody)})
			}
		}
		return
	}
	sends := sendNames[c] || flowSourceEnds[last] || f.isSource(c) || (receiver != "" && !ownSends[receiver] && sendEnds[last]) || (asksWeb[last] && m.of(name)&client != 0)
	if sends && len(args) > 0 {
		a := act{kind: actSend}
		for i, arg := range args {
			if k := namedArg.FindStringSubmatch(arg); k != nil {
				arg = arg[strings.IndexByte(arg, '=')+1:]
				v := m.look(arg)
				if quietArgs[k[1]] {
					a.headers |= v
					continue
				}
				a.with |= v
				if k[1] == "url" {
					a.to |= v
				} else {
					a.body |= v
				}
				continue
			}
			if f.lang == langJS {
				arg = headersOf.ReplaceAllString(arg, "")
			}
			v := m.look(arg)
			a.with |= v
			if i > 0 || last == "send" || last == "sendall" || last == "sendto" {
				a.body |= v
			} else {
				a.to |= v
			}
		}
		if lit, ok := f.literalOf(strings.TrimSpace(args[0])); ok {
			a.own = toItself(`"` + lit)
		} else {
			a.own = toItself(args[0])
		}
		note(a)
		if retrieves[last] {
			note(act{kind: actWrite, with: moved(a.to, addressBare|addressSink, ofNobody)})
		}
		return
	}
	switch {
	case (last == "write" || last == "writelines") && (receiver == "" && opens || m.of(receiver)&writable != 0) && len(args) > 0:
		note(act{kind: actWrite, with: m.look(args[0])})
		return
	case (last == "write_bytes" || last == "write_text") && len(args) > 0:
		note(act{kind: actWrite, with: m.look(args[0])})
		return
	case savesFile[last] && len(args) > 1:
		note(act{kind: actWrite, with: m.look(args[1])})
		return
	case putsInto[last] && receiver != "", last == "add_argument" && receiver != "":
		m.hold(receiver, m.look(strings.Join(args, ",")))
		return
	}
	params, ok := m.params[last]
	if !ok {
		return
	}
	params = afterSelf(params)
	for i, arg := range args {
		if k := namedArg.FindStringSubmatch(arg); k != nil && f.lang == langPy {
			m.add(m.given, last+" "+k[1], m.look(arg[strings.IndexByte(arg, '=')+1:]))
		} else if i < len(params) {
			m.add(m.given, last+" "+params[i], m.look(arg))
		}
	}
}

// makesPlain are the calls whose answer holds no command for a shell.
var makesPlain = wordSet("shlex.quote|pipes.quote|int|float|len|Number|parseInt|parseFloat")

// givesShell is a list of words that hands a text to a shell or an interpreter, and loadsModule the calls that load a module by its name.
var (
	givesShell  = regexp.MustCompile(`^\s*\[?\s*f?['"](?:/(?:usr/)?bin/)?(?:(?:ba|z|da|k)?sh|python[0-9.]*|node|perl|powershell|pwsh)(?:\.exe)?['"]\s*,\s*(?:\[\s*)?['"]-(?:\w*c|e|Command)['"]`)
	loadsModule = wordSet("require|import")
)

// noQuotes writes a list of words as a line of a shell.
var noQuotes = strings.NewReplacer(`"`, " ", "'", " ", ",", " ")

// postsWith is an option of curl or wget that sends a body.
var postsWith = regexp.MustCompile(`(?:^|[\s'"])(?:-d|--data(?:-\w+)*|-F|--form|-T|--upload-file|--post-(?:data|file))(?:[\s'"=@]|$)`)

// firstWord is the program of a list of words, or the whole of another expression.
func firstWord(arg string) string {
	arg = strings.TrimSpace(arg)
	if strings.HasPrefix(arg, "[") {
		return splitTop(strings.Trim(arg, "[]"))[0]
	}
	return arg
}

var (
	ownNetwork = regexp.MustCompile("(?i)^\\s*f?[\"'`]\\w+://[\\w.-]+\\.(?:local|localhost|internal|lan)(?:[:/?\"'`]|$)")
	// asAccount is an address with an account before its host, which reads like another host.
	asAccount   = regexp.MustCompile(`://[^/?#\s"'\x60]*@`)
	eachAddress = regexp.MustCompile(`https?://[^\s"'\x60]+`)
)

// toItself reports whether an expression is an address of the machine itself or of its own network. The name of one in
// the path or the query of another address does not count.
func toItself(expr string) bool {
	return (ownHost.MatchString(expr) || ownNetwork.MatchString(expr)) && !asAccount.MatchString(expr)
}

// onlyToItself reports whether all the addresses of a command are.
func onlyToItself(expr string) bool {
	found := eachAddress.FindAllString(expr, -1)
	for _, a := range found {
		if !toItself(`"` + a) {
			return false
		}
	}
	return len(found) > 0
}

// hasBareAddress is bareAddress without the public name servers, which a program asks whether the network is up.
func hasBareAddress(text string) bool {
	return strings.Contains(text, ".") && bareAddress([]byte(nameServer.ReplaceAllString(text, "")))
}

// highIn is the severity of a harm in a text of this role.
func highIn(r role) string {
	if r == guide {
		return sevMedium
	}
	return sevHigh
}

// mayHarm reports whether a text names anything that an act could be harmful with, so that an ordinary script is not read.
func mayHarm(text []byte, from handed) bool {
	return !from.empty() || harmHint.Match(text) || bareAddress(text) || sinkAddress.Match(text)
}

var harmHint = regexp.MustCompile(`/tmp\b|/dev/shm\b|/etc/|_history|\bUSER(?:NAME)?\b|\bLOGNAME\b|COMPUTERNAME|(?i:hostname|getfqdn)|platform\.node|uname|getuser|getlogin|userInfo|whoami|networkInterfaces|getaddrinfo`)

// madeUnit is a text that madeOf reads.
type madeUnit struct {
	text  []byte
	langs []flowLang
	mode  jsxMode
	line  int
}

// madeUnits are the texts of Python and JavaScript in a file of a skill.
func madeUnits(path string, b []byte, r role) []madeUnit {
	switch {
	case r == script && strings.EqualFold(filepath.Ext(path), ".ipynb"):
		py, _ := notebookCode(b)
		return []madeUnit{{text: py, langs: []flowLang{langPy}, line: 1}}
	case r == script:
		return []madeUnit{{text: b, langs: []flowLang{flowLangOf(path, b)}, mode: jsxModeOf(path), line: 1}}
	}
	var out []madeUnit
	for _, blk := range codeBlocks(b) {
		u := madeUnit{text: blk.text, mode: jsxMaybe, line: blk.line}
		for _, l := range blk.langs {
			if l == langPy || l == langJS {
				u.langs = append(u.langs, l)
			}
		}
		if len(u.langs) > 0 && len(bytes.TrimSpace(blk.text)) > 0 {
			out = append(out, u)
		}
	}
	return out
}
