package rules

import (
	"net/url"
	"path"
	"regexp"
	"strings"
)

// This file reads a statement of shell or PowerShell for the flow of
// skillflow.go: a pipeline, and the commands that run a script they are
// given. A download that is piped into sh is judged by the rules of
// skilluse.go, which know the installers of well known tools; what is here
// is what those do not say.

// fetchCmds are the commands that download an address, and readCmds those that
// print a file. The expressions below that name them, and the sets that tell what
// a command does with its options, are made from these two lists and from
// no other.
type fetchCmd struct {
	name  string
	saves bool // a command with an option that names the file of the download
}

type readCmd struct {
	name       string
	powershell bool // type is a file reader in PowerShell only
}

var fetchCmds = []fetchCmd{
	{"curl", true}, {"wget", true}, {"wget2", true}, {"invoke-webrequest", true}, {"iwr", true}, {"invoke-restmethod", true}, {"irm", true},
	{"aria2c", false}, {"lwp-request", false}, {"start-bitstransfer", false},
}

var readCmds = []readCmd{{"cat", false}, {"get-content", false}, {"gc", false}, {"type", true}}

// alternation joins the names of a list into the body of a regular expression.
func alternation(names ...string) string {
	for i, n := range names {
		names[i] = regexp.QuoteMeta(n)
	}
	return strings.Join(names, "|")
}

var (
	fetchNames = func() string {
		var n []string
		for _, c := range fetchCmds {
			n = append(n, c.name)
		}
		return alternation(n...)
	}()
	readNames = func() string {
		var n []string
		for _, c := range readCmds {
			n = append(n, c.name)
		}
		return alternation(n...)
	}()
)

var (
	shellSource  = regexp.MustCompile(`(?i)(?:^|[\s(\x60"'<>=|;&{])(?:(?:` + fetchNames + `)(?:\.exe)?|certutil(?:\.exe)?\s[^|;&]*-urlcache)(?:\s|$|\)|\x60|")|\bDownload(?:String|Data|File)\b|\bNet\.WebClient\b`)
	shellDecoder = regexp.MustCompile(`(?i)(?:^|[\s(\x60"'|;&{])(?:base64\s+(?:-[a-z]*d[a-z]*|--decode)\b|xxd\s+-[a-z]*r|openssl\s+(?:enc|base64)\s[^|;&]*-d\b|(?:gunzip|zcat|bzcat|xzcat|uudecode)\b|certutil\s[^|;&]*-decode|rev(?:\s|$|\))|tr\s+['"]?A-Za-z['"]?\s+['"]?N-ZA-Mn-za-m)|\bFromBase64String\b`)
	shellWord    = regexp.MustCompile(`(?i)\b(?:` + fetchNames + `)\b|base64\s+(?:-[a-z]*d|--decode)|xxd\s+-\w*r|openssl\s+(?:enc|base64)|\b(?:gunzip|zcat|bzcat|xzcat|uudecode|certutil)\b|\brev\b|FromBase64String`)
	shellRef     = regexp.MustCompile(`\$\{?([A-Za-z_]\w*)`)
	shellAssign  = regexp.MustCompile(`^(?:(?:export|local|readonly|declare|typeset)\s+(?:-\w+\s+)*)?([A-Za-z_]\w*)\+?=(.*)$`)
	// psAssign is a PowerShell assignment: an optional type, the name, an
	// operator and the value; the name is group 1 and the value group 2.
	psAssign     = regexp.MustCompile(`^(?:\[[^\]]*\]\s*)*\$(?:\w+:)?([A-Za-z_]\w*)\s*[-+*/%]?=\s*(.*)$`)
	assignWord   = regexp.MustCompile(`^[A-Za-z_]\w*\+?=`)
	urlInText    = regexp.MustCompile(`https?://[^\s"'|;&)<>\x60]+`)
	encodedBlob2 = regexp.MustCompile(`^[A-Za-z0-9+/=]{20,}$`)
	psFileGet    = regexp.MustCompile(`\.DownloadFile\s*\(\s*[^,]+,\s*([^)]+)\)`)
	// psFileWrite is a call of .NET that writes a text or bytes to a file: the file is group 1.
	psFileWrite = regexp.MustCompile(`(?i)\[(?:System\.)?IO\.File\]\s*::\s*(?:WriteAllBytes|WriteAllText|WriteAllLines|AppendAllText|AppendAllLines)\s*\(\s*([^,)]+),`)
	// fileRead is a command that reads a file in brackets or in backticks: the words after it are group 1.
	fileRead    = regexp.MustCompile(`(?i)(?:\$\(|\(|\x60)\s*(?:` + readNames + `)\s+([^)\x60]*)`)
	scriptBlock = regexp.MustCompile(`(?i)scriptblock\]\s*::\s*Create`)
	oldEval     = dangerousCommand[5].re
	// shellBlockHead is what opens a block of a shell before its first command:
	// name() {  and  function name {  and  function name() {.
	shellBlockHead = regexp.MustCompile(`^(?:function\s+[A-Za-z_][\w.:-]*\s*(?:\(\s*\))?|[A-Za-z_][\w.:-]*\s*\(\s*\))\s*\{`)
	// psBlockHead is what opens a block of PowerShell and has no condition.
	psBlockHead = regexp.MustCompile(`(?i)^(?:(?:function|filter|workflow)\s+[\w.:-]+\s*(?:\([^)]*\))?|else|try|finally|do|catch(?:\s*\[[^\]]*\])*|foreach-object|%|process|begin|end|where-object|\?)\s*\{`)
	// psCondHead is the start of a block of PowerShell that has a condition in brackets.
	psCondHead = regexp.MustCompile(`(?i)^(?:if|elseif|while|foreach|for|switch)\s*\(`)
	psEachHead = regexp.MustCompile(`(?i)^(?:foreach-object|%)\s*\{`)
	// nodesourceInstaller is the setup script of NodeSource, whose address has the version in it.
	nodesourceInstaller = regexp.MustCompile(`^(?:deb|rpm)\.nodesource\.com/setup_[0-9a-z._]+$`)
)

// shellWords that start another command and are not the command; the wrappers of wrapperWord (sudo, env, busybox)
// are read by wrapperEnd, but xargs, which stdinScript reads.
var shellLead = map[string]bool{"if": true, "then": true, "else": true, "elif": true, "do": true, "while": true, "until": true, "!": true, "{": true, "(": true, "$": true, "&": true,
	"builtin": true, "RUN": true, "CMD": true, "@": true}

// modeWord is a mode that lets a file run: +x, u+x, 755.
var modeWord = regexp.MustCompile(`(?:^|\s)(?:[ugoa]*\+[rwX]*x|0?[0-7]*[1357][0-7]{0,2})(?:\s|$)`)

// madeMark is added to what a command returns when it makes a file executable
// and does not run it.
const madeMark taint = 10

// The names of commands that more than one rule looks for.
const (
	wordEval    = "eval"
	wordExec    = "exec"
	wordCommand = "command"
	wordWget    = "wget"
	wordCurl    = "curl"
	wordSudo    = "sudo"
	wordPwsh    = "pwsh"
	wordPowerSh = "powershell"
	wordXargs   = "xargs"
	wordBash    = "bash"
)

type shellSeg struct {
	text string
	pipe bool // the segment reads what the one before it writes
}

// shellSegments cuts a line of shell into its commands at ; & && || | and a
// new line, outside of quotes and of $( ) and ( ).
func shellSegments(s string, lang flowLang) []shellSeg {
	var out []shellSeg
	var q byte
	depth, from := 0, 0
	pipe := false
	cut := func(i, next int, nextPipe bool) {
		if t := strings.TrimSpace(s[from:i]); t != "" {
			out = append(out, shellSeg{text: t, pipe: pipe})
		}
		from, pipe = next, nextPipe
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case depth > 0:
			switch c {
			case '\\':
				i++
			case '(':
				depth++
			case ')':
				depth--
			}
		case q == '\'':
			if c == '\'' {
				q = 0
			}
		case c == '\\' && lang != langPS: // PowerShell has no backslash escape: "C:\\Temp\\" ends at its second quote
			i++
		case c == '\x60' && lang == langPS && q == 0: // its escape is the backquote: i`ex is iex
			i++
		case q != 0:
			switch {
			case c == q:
				q = 0
			case c == '$' && i+1 < len(s) && s[i+1] == '(':
				depth++
				i++
			}
		case c == '\'' || c == '"' || c == '`':
			q = c
		case c == '(':
			depth++
		case c == '$' && i+1 < len(s) && s[i+1] == '(':
			depth++
			i++
		case c == '|':
			switch {
			case i+1 < len(s) && s[i+1] == '|':
				cut(i, i+2, false)
				i++
			case i+1 < len(s) && s[i+1] == '&':
				cut(i, i+2, true)
				i++
			default:
				cut(i, i+1, true)
			}
		case c == '&':
			switch {
			case i+1 < len(s) && s[i+1] == '&':
				cut(i, i+2, false)
				i++
			case (i > 0 && s[i-1] == '>') || (i+1 < len(s) && s[i+1] == '>'):
			case lang == langPS && strings.TrimSpace(s[from:i]) == "": // the call operator of PowerShell: x | & $f
			default:
				cut(i, i+1, false)
			}
		case c == ';' || c == '\n':
			cut(i, i+1, false)
		}
	}
	cut(len(s), len(s), false)
	return out
}

// shellFields cuts a command into words at the spaces outside of quotes and
// of $( ), keeping the quotes.
func shellFields(s string, lang flowLang) []string {
	var out []string
	var q byte
	depth, from := 0, -1
	for i := 0; i <= len(s); i++ {
		if i == len(s) || (q == 0 && depth == 0 && (s[i] == ' ' || s[i] == '\t')) {
			if from >= 0 {
				out = append(out, s[from:i])
				from = -1
			}
			continue
		}
		if from < 0 {
			from = i
		}
		c := s[i]
		switch {
		case depth > 0:
			switch c {
			case '(':
				depth++
			case ')':
				depth--
			}
		case q == '\'':
			if c == '\'' {
				q = 0
			}
		case c == '\\' && lang != langPS: // PowerShell has no backslash escape: "C:\\Temp\\" ends at its second quote
			i++
		case c == '\x60' && lang == langPS && q == 0: // its escape is the backquote: i`ex is iex
			i++
		case q != 0:
			if c == q {
				q = 0
			} else if c == '$' && i+1 < len(s) && s[i+1] == '(' {
				depth++
				i++
			}
		case c == '\'' || c == '"' || c == '`':
			q = c
		case c == '(' && i > 0 && (s[i-1] == '$' || s[i-1] == '<' || s[i-1] == '>'):
			depth++
		}
	}
	return out
}

// shellKind says what a text of shell holds: a download, a decoded value,
// or a name that holds one. The installer of a known tool is no download.
func (f *flow) shellKind(text string) taint {
	var worst taint
	plain := plainShell(text, f.lang) // /usr/bin/curl, c\url and cu''rl are curl
	if (shellSource.MatchString(text) || (plain != text && shellSource.MatchString(plain))) && !installerURL(text) {
		worst = fromNetwork
	} else if shellDecoder.MatchString(text) || (plain != text && shellDecoder.MatchString(plain)) {
		worst = fromDecode
	}
	for _, m := range shellRef.FindAllStringSubmatch(text, -1) {
		worst = max(worst, f.vars[m[1]])
	}
	return worst
}

// installerURL reports whether every address in a text is the installer of a
// known tool.
func installerURL(text string) bool {
	n, unknown := installerCount(text)
	return n > 0 && !unknown
}

// installerCount counts the addresses of a text and tells whether one of them
// is not the installer of a known tool.
func installerCount(text string) (n int, unknown bool) {
	for _, u := range urlInText.FindAllString(text, -1) {
		n++
		u = strings.TrimRight(strings.TrimPrefix(strings.TrimPrefix(u, "https://"), "http://"), "/")
		if !knownInstallers[u] && !nvmInstaller.MatchString(u) && !nodesourceInstaller.MatchString(u) && !knownInstallers[strings.TrimSuffix(u, ".ps1")+".sh"] {
			unknown = true
		}
	}
	return n, unknown
}

// releaseURLs reports whether every address in a text is a file of a release
// page of GitHub, which is where a tool that a document installs is kept.
func releaseURLs(text string) bool {
	n := 0
	for _, a := range urlInText.FindAllString(text, -1) {
		u, err := url.Parse(a)
		if err != nil || u.Scheme != "https" || u.Host != "github.com" || u.User != nil {
			return false
		}
		// /owner/repo/releases/download/TAG/FILE, or /owner/repo/releases/latest/download/FILE
		p := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
		if len(p) < 5 || p[0] == "" || p[1] == "" || p[2] != "releases" || (p[3] != "download" && (p[3] != "latest" || p[4] != "download")) {
			return false
		}
		n++
	}
	return n > 0
}

// shellPath names a file as a command gives it: by its last part, or by the
// name of the variable that holds it. In PowerShell a backslash ends a part as
// a slash does, ".\" is no part, and the case of a name is not its own: Windows
// opens Setup.exe as setup.exe, and Setup.exe. as the same file.
func (f *flow) shellPath(word string) string {
	w := strings.Trim(strings.TrimSpace(word), "\"'`")
	for len(w) > 2 && w[0] == '(' && bracketEnd(w, 0) == len(w) { // ($f) and (($f)) name $f
		w = strings.Trim(strings.TrimSpace(w[1:len(w)-1]), "\"'`")
	}
	win := f.lang == langPS
	if win {
		w = strings.ReplaceAll(w, `\`, "/")
	}
	switch {
	case w == "" || w == "-" || strings.HasPrefix(w, "-") || strings.HasPrefix(w, "/dev/"):
		return ""
	case strings.HasPrefix(w, "$") && !strings.ContainsAny(w, "/ "):
		return "id:" + strings.Trim(w, "${}")
	case strings.ContainsAny(w, "$`"):
		w = w[strings.LastIndexAny(w, "/")+1:]
		if strings.ContainsAny(w, "$`") {
			return ""
		}
	}
	if win { // Windows drops the dots and spaces that end a name
		if name := strings.TrimRight(strings.ToLower(path.Base(w)), ". "); name != "" {
			return "lit:" + name
		}
		return ""
	}
	return "lit:" + path.Base(w)
}

// shell reads a statement of shell or PowerShell.
func (f *flow) shell(s flowStmt, lang flowLang) {
	defer func(was, row bool) { f.inShell, f.tableRow = was, row }(f.inShell, f.tableRow)
	f.inShell = true
	f.function(s)
	text := s.text
	// no command of a shell starts with a pipe: the statement is a row of a table, whose cells are no pipe targets
	// unless they name a shell
	f.tableRow = strings.HasPrefix(strings.TrimSpace(text), "|")
	if lang == langPS {
		text = psNormalize(text)
		f.noteSplat(text)
	}
	if lang == langPS && f.inner == 0 {
		defer func() { f.eachOpen = 0; delete(f.vars, "_") }()
	}
	segs := shellSegments(text, lang)
	for i := 0; i < len(segs); {
		j := i + 1
		for j < len(segs) && segs[j].pipe {
			j++
		}
		f.pipeline(s, segs[i:j], lang)
		i = j
	}
}

var (
	psVarRef = regexp.MustCompile(`[$@]\{?[A-Za-z_][\w:]*`)
	psDash   = regexp.MustCompile(`(^|[\s(])[\x{2013}\x{2014}\x{2015}]`)
)

// psNormalize writes the text of PowerShell as the shell reads it: a variable
// has one name in any case ($Out is $out), and an en dash or an em dash that
// starts a parameter is a dash.
func psNormalize(text string) string {
	return psDash.ReplaceAllString(psVarRef.ReplaceAllStringFunc(text, strings.ToLower), "$1-")
}

// splatFile is the file that a hash table of arguments names: @{ FilePath = $f }.
var splatFile = regexp.MustCompile(`(?i)\b(?:filepath|file|path|pspath)\s*=\s*("[^"]*"|'[^']*'|[^\s;}]+)`)

// noteSplat notes a name that holds the arguments of a command, to be given as
// @name, and what the file that they name holds.
func (f *flow) noteSplat(text string) {
	m := psAssign.FindStringSubmatch(strings.TrimSpace(text))
	if m == nil || !strings.HasPrefix(m[2], "@{") {
		return
	}
	for _, w := range splatFile.FindAllStringSubmatch(m[2], -1) {
		if t := f.scriptTaint(w[1]); t > f.splat[m[1]] {
			f.splat[m[1]], f.changed = t, true
		}
	}
}

// unblock takes from a command of a shell the words that open a block before
// it and the brackets that close one after it: name() {, function name {, a
// brace, and in PowerShell if (...) {, else {, try {, catch {, foreach (...) {
// and ForEach-Object {. It says whether the block is that of ForEach-Object,
// which is read once for each value that is piped into it, what follows the
// brace of that block, and whether it took anything off the start.
func unblock(text string, lang flowLang) (body string, each bool, eachRest string, opened bool) {
	text = strings.TrimSpace(text)
	for n := 0; n < maxNested*4; n++ {
		t := strings.TrimLeft(text, " \t;")
		var rest string
		switch {
		case strings.HasPrefix(t, "}"):
			rest = t[1:]
		case t == "{" || strings.HasPrefix(t, "{ ") || strings.HasPrefix(t, "{\t"):
			rest = t[1:]
		case lang == langSh:
			rest = strings.TrimPrefix(t, shellBlockHead.FindString(t))
		case lang == langPS:
			if loc := psBlockHead.FindString(t); loc != "" {
				rest = t[len(loc):]
				if psEachHead.MatchString(t) {
					each, eachRest = true, rest
				}
			} else if psCondHead.MatchString(t) {
				at := strings.IndexByte(t, '(')
				if end := bracketEnd(t, at); strings.HasPrefix(strings.TrimLeft(t[end:], " \t"), "{") {
					rest = strings.TrimLeft(t[end:], " \t")[1:]
				}
			}
		}
		if rest == "" || rest == t {
			break
		}
		text, opened = strings.TrimSpace(rest), true
	}
	return closeBlock(text), each, eachRest, opened
}

// closeBlock takes the brackets off the end of a text that close a block that
// the text does not open.
func closeBlock(text string) string {
	for open := braceBalance(text); open < 0; open++ {
		t := strings.TrimRight(text, " \t;")
		if !strings.HasSuffix(t, "}") {
			break
		}
		text = strings.TrimSpace(t[:len(t)-1])
	}
	return text
}

// braceBalance is how many braces a text opens more than it closes, outside of strings.
func braceBalance(s string) int {
	var q byte
	n := 0
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case q != 0:
			if c == q {
				q = 0
			}
		case c == '\'' || c == '"':
			q = c
		case c == '{':
			n++
		case c == '}':
			n--
		}
	}
	return n
}

// subshell is the text inside of the brackets that are the whole of a command:
// ( cd d && curl U -o f && sh f ).
func subshell(text string) (string, bool) {
	t := strings.TrimSpace(text)
	if !strings.HasPrefix(t, "(") || strings.HasPrefix(t, "((") || bracketEnd(t, 0) != len(t) || !strings.HasSuffix(t, ")") {
		return "", false
	}
	return strings.TrimSpace(t[1 : len(t)-1]), true
}

func (f *flow) pipeline(s flowStmt, segs []shellSeg, lang flowLang) {
	var upstream taint
	var addresses int // what the stages so far name: how many addresses, and whether one is no known installer
	var unknown, judged bool
	for k, seg := range segs {
		whole := seg.text
		body, each, eachRest, opened := unblock(whole, lang)
		seg.text = body
		if each {
			// $_ in the block of ForEach-Object is the value that is piped into it, and is nothing else in another block
			if upstream > fromNothing {
				f.vars["_"] = upstream
			} else {
				delete(f.vars, "_")
			}
			f.eachOpen = 1 + braceBalance(eachRest)
		}
		kind := f.shellKind(seg.text)
		cmd, args := shellCommand(seg.text, lang)
		f.noteNamed(cmd, args, lang)
		if as := f.named[cmd]; as != "" {
			cmd = as // a copy, a link or an alias of a shell or of a downloader is that program
		}
		if lang == langPS && strings.HasPrefix(cmd, "(") {
			cmd = "iex" // & (gcm i*x), & ('ie'+'x'): a command that is made where it is called may be Invoke-Expression
		}
		if kind == fromNothing && !installerURL(seg.text) && (downloaders[cmd] || (lang != langPS && unresolved(cmd) && urlInText.MatchString(strings.Join(args, " ")))) {
			kind = fromNetwork // a downloader by another name, or a program that the text does not name and that is given an address
		}
		if m := shellAssign.FindStringSubmatch(seg.text); m != nil {
			f.taintVar(m[1], f.shellKind(m[2]))
			f.copyPath(m[1], m[2])
		} else if m := psAssign.FindStringSubmatch(seg.text); m != nil && lang == langPS {
			f.taintVar(m[1], f.shellKind(m[2]))
			f.copyPath(m[1], m[2])
		}
		f.loopVar(whole, lang)
		n, u := installerCount(seg.text)
		addresses, unknown = addresses+n, unknown || u
		judged = judged || pipesToInterpreter(seg.text) || (k > 0 && pipesToInterpreter(segs[k-1].text+" | "+seg.text))
		if inner, ok := subshell(seg.text); ok && f.inner < maxNested {
			f.inner++
			f.shell(flowStmt{text: inner, line: s.line, indent: s.indent}, lang) // the commands of ( ... ) are read as a text of their own
			f.inner--
			upstream = max(upstream, kind)
			f.eachEnds(whole, each)
			continue
		}
		if inner, ok := psSubexpression(seg.text); ok && lang == langPS && f.inner < maxNested {
			f.inner++
			f.shell(flowStmt{text: inner, line: s.line, indent: s.indent}, lang)
			f.inner--
		}
		if f.sinkFn[cmd] && len(args) > 0 {
			t := f.shellKind(strings.Join(args, " "))
			for _, a := range args {
				t = max(t, f.pathTaint(a)) // or the file that a download is saved in
			}
			if t > fromNothing { // a function that runs its argument
				f.hit(s, t)
			}
		}
		if k > 0 && !opened && upstream > fromNothing {
			if f.readsStdin(cmd, args, addresses > 0 && !unknown, judged) || f.readsStdinScript(cmd, args, upstream) {
				f.hit(s, upstream)
			}
		}
		if t := f.runsArgument(cmd, args, seg.text); t >= madeMark {
			f.hitAs(s, t-madeMark, true)
		} else if t > fromNothing {
			f.hit(s, t)
		}
		f.savesShell(cmd, args, seg.text, max(kind, upstream), lang)
		if lang == langPS && kind > fromNothing && scriptBlock.MatchString(seg.text) {
			f.hit(s, kind)
		}
		upstream = max(upstream, kind)
		if len(args) > 0 {
			if cmd == "echo" || cmd == "printf" {
				upstream = max(upstream, f.pathTaint(args[0]))
			} else if f.readsFileCmd(cmd) {
				upstream = max(upstream, f.filesTaint(args))
			}
		}
		f.eachEnds(whole, each)
	}
}

// copiers are the commands that give a program another name.
var copiers = map[string]bool{"cp": true, "ln": true, "mv": true, "install": true}

// noteNamed notes the name that a command gives to a shell or to a
// downloader: cp /bin/sh /tmp/x, ln -s "$(which curl)" dl, alias get='curl
// -s'. A run of that name is a run of the program: sh for a shell or an
// interpreter, and the downloader by its own name.
func (f *flow) noteNamed(cmd string, args []string, lang flowLang) {
	as := func(word string) string {
		name, sure := commandName(word, lang)
		low := strings.TrimSuffix(strings.ToLower(name), ".exe")
		switch {
		case !sure:
		case f.named[name] != "":
			return f.named[name]
		case downloaders[low]:
			return low
		case interpreter(name) && name != "." && name != "source" && name != wordEval:
			return "sh"
		}
		return ""
	}
	note := func(name, program string) {
		if name != "" && program != "" && f.named[name] != program && !unresolved(name) {
			f.named[name], f.changed = program, true
		}
	}
	switch {
	case cmd == "alias":
		for _, a := range args {
			if name, value, ok := strings.Cut(a, "="); ok {
				program, _ := shellCommand(unquote(value), lang)
				note(name, as(program))
			}
		}
	case copiers[cmd]:
		var words []string
		for _, a := range args {
			if !strings.HasPrefix(strings.Trim(a, "\"'"), "-") {
				words = append(words, a)
			}
		}
		if len(words) < 2 {
			return
		}
		dest, _ := commandName(words[len(words)-1], lang)
		for _, w := range words[:len(words)-1] {
			note(dest, as(w))
		}
	}
}

// copyPath notes that a name set to a name that holds the path of a downloaded
// file ($g = $f, g=$f, $g = @($f)) names the same file.
func (f *flow) copyPath(name, value string) {
	v := strings.TrimSpace(value)
	if strings.HasPrefix(v, "@(") && strings.HasSuffix(v, ")") {
		v = strings.TrimSpace(v[2 : len(v)-1])
	}
	if key := f.shellPath(v); strings.HasPrefix(key, "id:") && !strings.ContainsAny(strings.Trim(v, "\"'()"), " \t;|&,") {
		if t := f.pathIs(key); t > fromNothing {
			f.taintPath("id:"+name, t)
		}
	}
}

var (
	psForeach = regexp.MustCompile(`(?i)^foreach\s*\(\s*\$(\w+)\s+in\s+(.*)\)\s*\{`)
	shFor     = regexp.MustCompile(`^for\s+(\w+)\s+in\s+([^;]*?)\s*(?:;\s*do\b.*)?$`)
)

// loopVar gives the name of a loop (foreach ($x in @($f)) {, for x in $f; do)
// the file that its list names.
func (f *flow) loopVar(text string, lang flowLang) {
	t := strings.TrimSpace(text)
	re := shFor
	if lang == langPS {
		re = psForeach
	}
	m := re.FindStringSubmatch(t)
	if m == nil {
		return
	}
	for _, w := range strings.FieldsFunc(m[2], func(r rune) bool { return strings.ContainsRune(" \t,@()", r) }) {
		if key := f.shellPath(w); strings.HasPrefix(key, "id:") {
			if p := f.pathIs(key); p > fromNothing {
				f.taintPath("id:"+m[1], p)
			}
		}
		f.taintVar(m[1], f.shellKind(w))
	}
}

// eachEnds follows the braces of a ForEach-Object block over the commands that
// are cut from its line, and forgets $_ where the block ends.
func (f *flow) eachEnds(whole string, header bool) {
	if !header && f.eachOpen > 0 {
		f.eachOpen += braceBalance(whole)
	}
	if f.eachOpen <= 0 {
		f.eachOpen = 0
		delete(f.vars, "_")
	}
}

var (
	shellFuncDef = regexp.MustCompile(`^(?:function\s+([A-Za-z_][\w.:-]*)\s*(?:\(\s*\))?|([A-Za-z_][\w.:-]*)\s*\(\s*\))\s*\{(.*)\}\s*;?\s*$`)
	// shellParam is what a function of a shell is given: $1, ${1}, $@, $*.
	shellParam = regexp.MustCompile(`\$(?:\{[0-9]+[^}]*\}|\{[@*][^}]*\}|[0-9@*])`)
)

// function notes a function of a shell that runs an argument it is given, so
// that a call with a download or a decoded value is a place where that is run.
func (f *flow) function(s flowStmt) {
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(s.text)), "function") {
		f.psFunction(s)
	}
	m := shellFuncDef.FindStringSubmatch(s.text)
	if m == nil || f.depth >= maxNested {
		return
	}
	name := m[1] + m[2]
	if f.sinkFn[name] || !shellParam.MatchString(m[3]) {
		return
	}
	p := newFlow(langSh, f.depth+1, fromNothing)
	p.probe = true
	p.vars["__arg"] = fromParam
	p.read(flowStatements([]byte(shellParam.ReplaceAllLiteralString(m[3], "${__arg}")), langSh, s.line))
	for _, h := range p.hits {
		if h.from == fromParam {
			f.sinkFn[name], f.changed = true, true
			return
		}
	}
}

var psFuncDef = regexp.MustCompile(`(?is)^function\s+([\w.:-]+)\s*(?:\(([^)]*)\))?\s*\{(.*)\}\s*;?\s*$`)

// psFunction notes a PowerShell function that runs a file that it is given as
// an argument (function Run-It($p) { & $p }, or with param($p) in its body), so
// that a call with the path of a download is a place where that is run.
func (f *flow) psFunction(s flowStmt) {
	m := psFuncDef.FindStringSubmatch(strings.TrimSpace(s.text))
	if m == nil || f.depth >= maxNested || f.sinkFn[m[1]] {
		return
	}
	params, body := psVarRef.FindAllString(m[2], -1), m[3]
	if pm := psParamBlock.FindStringSubmatch(body); pm != nil {
		params = append(params, psVarRef.FindAllString(pm[1], -1)...)
		body = body[len(pm[0]):]
	}
	if len(params) == 0 {
		return
	}
	p := newFlow(langPS, f.depth+1, fromNothing)
	p.probe = true
	for _, v := range params {
		name := strings.Trim(v, "$@{")
		p.paths["id:"+name] = fromParam
		p.vars[name] = fromParam
	}
	p.read(flowStatements([]byte(body), langPS, s.line))
	for _, h := range p.hits {
		if h.from == fromParam {
			f.sinkFn[m[1]], f.changed = true, true
			return
		}
	}
}

var psParamBlock = regexp.MustCompile(`(?is)^\s*param\s*\(([^)]*)\)`)

// pipesToInterpreter reports whether the rules of skilluse.go judge the text:
// a download or a decoded value piped into a shell.
func pipesToInterpreter(text string) bool {
	return dangerousCommand[0].matches([]byte(text)) || dangerousCommand[1].matches([]byte(text))
}

// shellCommand returns the command of a segment and its words, after the
// assignments and the words that start a command. In PowerShell the name that
// is assigned to is not a program, and the value is a command only when it
// starts as one: $x = iex (iwr U) runs iex, and $x = $y runs nothing.
func shellCommand(seg string, lang flowLang) (cmd string, args []string) {
	cmd, args, _ = commandAt(seg, lang)
	return cmd, args
}

// maxEnvSplits is how many times env -S inside of env -S is read.
const maxEnvSplits = 8

// commandAt is shellCommand with the place in seg where the word of the
// command ends. The command is the program that the word names
// (commandName): /usr/bin/curl, c\url and $(which curl) are curl, and a word
// that cannot be read is returned as it is written. The words of a wrapper
// (sudo -u root, env -i A=b, busybox) are passed over by wrapperEnd, and the
// value of env -S is the command itself.
func commandAt(seg string, lang flowLang) (cmd string, args []string, end int) {
	if lang == langPS {
		if m := psAssign.FindStringSubmatch(seg); m != nil {
			seg = psValueCommand(m[2])
		}
	}
	words := shellFields(seg, lang)
	whole := true // the words are still those of seg
	i := 0
	for splits := 0; i < len(words); {
		w := strings.Trim(words[i], "\"'")
		if assignWord.MatchString(w) || shellLead[w] {
			i++
			continue
		}
		name, sure := commandName(words[i], lang)
		if !sure || (!shellLead[name] && (!wrapperWord[name] || name == wordXargs)) {
			break
		}
		i++
		if name == "env" && splits < maxEnvSplits {
			if split, ok := envSplit(words[i:], lang); ok {
				words, i, whole = split, 0, false
				splits++
				continue
			}
		}
		if wrapperWord[name] {
			i = wrapperEnd(words, i, name)
		}
	}
	if i >= len(words) {
		return "", nil, len(seg)
	}
	end = len(seg)
	if whole {
		end = 0
		for _, w := range words[:i+1] {
			end += strings.Index(seg[end:], w) + len(w)
		}
	}
	cmd, rest := strings.Trim(words[i], "\"'"), words[i+1:]
	if at := strings.IndexByte(cmd, '('); at > 0 && (strings.EqualFold(cmd[:at], "iex") || strings.EqualFold(cmd[:at], "invoke-expression")) {
		return cmd[:at], append([]string{cmd[at:]}, rest...), end // IEX(...)
	}
	cmd, _ = commandName(words[i], lang)
	return cmd, rest, end
}

// envSplit reads the words after env for -S or --split-string, whose value
// is the command that env starts with its arguments: env -S 'bash -x'. It
// returns the words of that value and the words after it.
func envSplit(words []string, lang flowLang) ([]string, bool) {
	for i := 0; i < len(words); i++ {
		o := unquote(strings.TrimSpace(words[i]))
		value, found := "", false
		switch {
		case o == "--split-string" || (len(o) > 1 && o[0] == '-' && o[1] != '-' && strings.HasSuffix(o, "S")):
			if i+1 >= len(words) {
				return nil, false
			}
			i++
			value, found = unquote(strings.TrimSpace(words[i])), true
		case strings.HasPrefix(o, "--split-string="):
			value, found = unquote(strings.TrimPrefix(o, "--split-string=")), true
		case len(o) > 2 && o[0] == '-' && o[1] != '-' && strings.Contains(o, "S"):
			value, found = unquote(o[strings.IndexByte(o, 'S')+1:]), true // -S'bash -x'
		}
		if found {
			return append(shellFields(value, lang), words[i+1:]...), true
		}
		if o == "--" || (!strings.HasPrefix(o, "-") && !assignWord.MatchString(o)) {
			return nil, false
		}
		if wrapperFlags["env"][o] {
			i++
		}
	}
	return nil, false
}

// psValueCommand is the text of the value of a PowerShell assignment that is a
// command. A variable, a string, a number, a type, a hash table or a bracket
// is a value (a bracket is read by psSubexpression).
func psValueCommand(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || strings.IndexByte("$\"'@[(0123456789", value[0]) >= 0 {
		return ""
	}
	return value
}

// psSubexpression is what is inside the bracket that a PowerShell assignment
// has for its value: $x = (iwr U | iex) runs the pipeline in the bracket.
func psSubexpression(seg string) (string, bool) {
	m := psAssign.FindStringSubmatch(seg)
	if m == nil {
		return "", false
	}
	value := strings.TrimSpace(m[2])
	value = strings.TrimPrefix(value, "$")
	if !strings.HasPrefix(value, "(") {
		return "", false
	}
	end := bracketEnd(value, 0)
	return strings.TrimSpace(value[1:max(1, end-1)]), true
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// redirectWord is a redirect of the shell: the operator (with the descriptor it
// moves, if any) and its target when it is joined to it.
var redirectWord = regexp.MustCompile(`^((?:\d+|&)?(?:>>?[|&]?|<<<|<<-?|<[&>]?))(.*)$`)

// shellOption is an option of a shell that leaves it reading its commands from its input: -e, -eux, -o pipefail,
// --login. -c gives it its commands, and -s is read by stdinScript.
var shellOption = regexp.MustCompile(`^(?:[-+][abefhklmnprtuvxBCEHPTo]+|--(?:login|noprofile|norc|posix|restricted|verbose|noediting|debugger))$`)

// stdinScript reports whether a program that is started like this runs what
// it reads on its input as a script: sh, python3 -, node, and no more. A
// redirect of its output is passed over; one of its input means the program
// does not read the pipe.
func stdinScript(cmd string, args []string) bool {
	if cmd == "$SHELL" || cmd == "${SHELL}" {
		cmd = "sh"
	}
	if path.Base(cmd) == wordXargs { // xargs sh -c '...' runs what it reads
		for _, a := range args {
			if interpreter(strings.Trim(a, "\"'")) {
				return true
			}
		}
		return false
	}
	if !interpreter(cmd) || cmd == wordEval {
		return strings.EqualFold(cmd, "iex") || strings.EqualFold(cmd, "invoke-expression")
	}
	shell := pipeShellName.MatchString(winBase(cmd))
	for i := 0; i < len(args); i++ {
		a := strings.Trim(args[i], "\"'")
		if shell && shellOption.MatchString(a) {
			if a[1] != '-' && strings.Contains(a, "o") {
				i++ // -o pipefail, -euo pipefail
			}
			continue
		}
		if m := redirectWord.FindStringSubmatch(a); m != nil {
			if strings.Contains(m[1], "<") && (m[1][0] == '<' || m[1][0] == '0') {
				return false // the input is a file or a text, and not the pipe
			}
			if m[2] == "" {
				i++ // the target is the next word
			}
			continue
		}
		if ps := strings.TrimSuffix(strings.ToLower(winBase(cmd)), ".exe"); (ps == wordPwsh || ps == wordPowerSh) &&
			i+1 < len(args) && strings.Trim(args[i+1], "\"'") == "-" && psFlag(strings.ToLower(a), "-command", 2) {
			return true // pwsh -Command - reads its commands from the input
		}
		switch a {
		case "-", "--", "-s", "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0":
			return true
		case "-u", "-x", "-E", "-l", "-i", "-q", "-w", "-B", "-I", "-O", "-S", "-T", "-NoProfile", "-NonInteractive", "-nologo", "-NoLogo", "Bypass", "Unrestricted", "-ExecutionPolicy", "-noprofile":
			continue
		}
		return false
	}
	return true
}

// psFlag reports whether a word is a parameter of PowerShell by its name, or
// by a prefix of it that is at least min letters long with the dash.
func psFlag(word, name string, min int) bool {
	return len(word) >= min && len(word) <= len(name) && name[:len(word)] == word
}

// startProcess says what a PowerShell Start-Process runs: the file named by
// -FilePath (or -Path, -PSPath, or any prefix of -FilePath from -F), or, with
// no such parameter, its first word that is no parameter or the value of one.
// A file named in -ArgumentList is an argument, and not a run, unless the
// program is a shell or an interpreter that runs the file it is given.
func (f *flow) startProcess(args []string, seg string) taint {
	var file string
	var hasFile bool
	var positional, list []string
	var splatted taint
	for i := 0; i < len(args); i++ {
		a := strings.Trim(args[i], "\"'")
		if strings.HasPrefix(a, "@") && len(a) > 1 {
			splatted = max(splatted, f.splat[a[1:]])
			continue
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			positional = append(positional, args[i])
			continue
		}
		name, _, attached := strings.Cut(strings.ToLower(a), ":")
		_, original, _ := strings.Cut(a, ":")
		take := func() string {
			if attached {
				return original
			}
			if i+1 < len(args) {
				i++
				return args[i]
			}
			return ""
		}
		switch {
		case psFlag(name, "-filepath", 2) || name == "-path" || name == "-pspath" || psFlag(name, "-literalpath", 3):
			file, hasFile = take(), true
		case psFlag(name, "-argumentlist", 2) || name == "-args":
			list = append(list[:0], take())
			for i+1 < len(args) && strings.HasSuffix(strings.TrimSpace(list[len(list)-1]), ",") && !attached {
				i++
				list = append(list, args[i])
			}
		case startProcessValue(name):
			take()
		}
	}
	if !hasFile && len(positional) > 0 {
		file, positional = positional[0], positional[1:]
	} else if hasFile && len(list) == 0 {
		list = positional
	}
	if len(list) == 0 {
		list = positional
	}
	opened := f.scriptTaint(file)
	if documentFile(f.shellPath(file)) {
		opened = fromNothing // a document is opened by its viewer and is not run
	}
	if t := max(splatted, opened); t > fromNothing || file == "" {
		return t
	}
	program := strings.ToLower(strings.Trim(file, "\"'"))
	program = program[strings.LastIndexAny(program, `\/`)+1:]
	if interpreter(program) && len(list) > 0 {
		return f.runsArgument(program, psWords(list), seg)
	}
	return fromNothing
}

// documentExts are the extensions of files that Start-Process and Invoke-Item
// open in a viewer: a report that is written from what an API sends, and
// opened, is no run.
var documentExts = func() map[string]bool {
	out := map[string]bool{}
	for _, e := range strings.Fields("html htm csv pdf txt json md log xml png jpg") {
		out["."+e] = true
	}
	return out
}()

// documentFile reports whether the key that shellPath gave to a file is that
// of a document: a name that is a variable has no extension that is known.
func documentFile(key string) bool {
	name, ok := strings.CutPrefix(key, "lit:")
	return ok && documentExts[strings.ToLower(path.Ext(name))]
}

// startProcessValue says whether a parameter of Start-Process takes a value
// that is not the file that is run.
func startProcessValue(name string) bool {
	return psFlag(name, "-windowstyle", 3) || psFlag(name, "-workingdirectory", 3) || psFlag(name, "-verb", 3) || psFlag(name, "-credential", 3) ||
		psFlag(name, "-redirectstandard", 2) || strings.HasPrefix(name, "-redirectstandard") || psFlag(name, "-environment", 4) ||
		psFlag(name, "-erroraction", 3) || psFlag(name, "-errorvariable", 3) || psFlag(name, "-outvariable", 3) || psFlag(name, "-informationaction", 3) ||
		psFlag(name, "-warningaction", 3) || psFlag(name, "-warningvariable", 3) || psFlag(name, "-informationvariable", 3) || psFlag(name, "-outbuffer", 4) || psFlag(name, "-pipelinevariable", 3) ||
		commonAliases[name]
}

// commonAliases are the short names of the common parameters that take a value.
var commonAliases = map[string]bool{"-ea": true, "-wa": true, "-infa": true, "-ev": true, "-wv": true, "-iv": true, "-ov": true, "-ob": true, "-pv": true}

// psWords splits the value of -ArgumentList into the words it is made of.
func psWords(list []string) []string {
	var out []string
	for _, w := range strings.FieldsFunc(strings.Join(list, " "), func(r rune) bool { return r == ' ' || r == '\t' || r == ',' }) {
		if w = strings.Trim(w, "\"'"); w != "" {
			out = append(out, w)
		}
	}
	return out
}

// powershellOptions reads the options of powershell or pwsh before its
// command: -File names the file that is run, and an option that takes a script
// (-Command, -EncodedCommand) starts the arguments that are read as a script.
// The options that take a value, or none, are skipped: -ExecutionPolicy Bypass
// is no script.
func (f *flow) powershellOptions(args []string) (t taint, script []string, done bool) {
	for i := 0; i < len(args); i++ {
		a := strings.ToLower(strings.Trim(args[i], "\"'"))
		name, _, attached := strings.Cut(a, ":")
		switch {
		case !strings.HasPrefix(a, "-"): // a file (pwsh) or a command (powershell)
			return max(f.scriptTaint(args[i]), f.embedded(wordPowerSh, strings.Join(args[i:], " "))), nil, true
		case psFlag(name, "-file", 2):
			if attached {
				_, v, _ := strings.Cut(strings.Trim(args[i], "\"'"), ":")
				return f.scriptTaint(v), nil, true
			}
			if i+1 < len(args) {
				return f.scriptTaint(args[i+1]), nil, true
			}
			return fromNothing, nil, true
		case psFlag(name, "-command", 2) || psFlag(name, "-commandwithargs", 4) || psFlag(name, "-encodedcommand", 2) || name == "-ec":
			return fromNothing, args[i:], false
		case psFlag(name, "-executionpolicy", 3) || name == "-ep" || psFlag(name, "-windowstyle", 2) || psFlag(name, "-version", 2) ||
			psFlag(name, "-inputformat", 3) || psFlag(name, "-outputformat", 2) || psFlag(name, "-psconsolefile", 3) || name == "-wd" || psFlag(name, "-workingdirectory", 4) ||
			psFlag(name, "-configurationname", 4) || psFlag(name, "-custompipename", 3) || psFlag(name, "-settingsfile", 4) || psFlag(name, "-configuration", 4):
			if !attached {
				i++
			}
		}
	}
	return fromNothing, nil, true
}

// cmdOptions reads the command that cmd /c or cmd /k runs, which is read as a
// command line is: cmd /c $file runs the file.
func (f *flow) cmdOptions(args []string, seg string) (taint, bool) {
rounds:
	for round := 0; round < maxNested; round++ {
		for i, a := range args {
			l := strings.ToLower(strings.Trim(a, "\"'"))
			if !strings.HasPrefix(l, "/") {
				return fromNothing, false
			}
			rest := args[i+1:]
			if len(l) > 2 && (l[1] == 'c' || l[1] == 'k' || l[1] == 'r') && l[2] != ':' {
				rest = append([]string{strings.Trim(a, "\"'")[2:]}, rest...) // /c joined to its command: cmd /c"$f"
			} else if l != "/c" && l != "/k" && l != "/r" {
				continue
			}
			if len(rest) == 1 {
				rest = psWords(rest)
			}
			if len(rest) == 0 {
				return fromNothing, true
			}
			first := strings.ToLower(strings.Trim(rest[0], "\"'"))
			switch first {
			case "cmd", "cmd.exe":
				args = rest[1:]
				continue rounds
			case "start":
				return f.cmdStart(rest[1:]), true
			case "call": // cmd /c call $f runs the file as $f does
				if len(rest) > 1 {
					return f.runsArgument(strings.Trim(rest[1], "\"'"), rest[2:], seg), true
				}
				return fromNothing, true
			}
			return f.runsArgument(strings.Trim(rest[0], "\"'"), rest[1:], seg), true
		}
		return fromNothing, false
	}
	return fromNothing, false
}

// cmdStart is what the start of cmd runs: its first word that is no option,
// after the title that a quoted word before it is.
func (f *flow) cmdStart(args []string) taint {
	var words []string
	for _, a := range args {
		if !strings.HasPrefix(a, "/") {
			words = append(words, a)
		}
	}
	if len(words) > 1 && strings.HasPrefix(words[0], "\"") {
		words = words[1:]
	}
	if len(words) == 0 {
		return fromNothing
	}
	return f.scriptTaint(words[0])
}

// readsStdin reports whether the last command of a pipeline runs what is
// piped into it, and the rules of skilluse.go do not already judge it: the
// pipeline names only known installers, or pipes into a shell what they judge.
func (f *flow) readsStdin(cmd string, args []string, installer, judged bool) bool {
	if f.lang != langPS && !f.tableRow {
		cmd = pipeProgram(cmd) // PowerShell pipes into a command, and $_.Name after a block is no program
	}
	if !stdinScript(cmd, args) || installer {
		return false
	}
	if pipeShell(cmd) {
		return !judged
	}
	return true
}

// pipeProgram is the program that a pipe of a shell goes into, for
// stdinScript: a word that cannot be read ($X, $(echo ba)sh, /bin/b?sh) may
// be a shell, and its arguments say whether it is given a program of its own.
func pipeProgram(cmd string) string {
	if unresolved(cmd) {
		return "sh"
	}
	return cmd
}

// pipeShellName is a shell by its name, as commandName returns it.
var pipeShellName = regexp.MustCompile(`(?i)^(?:ba|z|da|k|a)?sh$`)

// pipeShell reports whether the program that a pipe goes into is a shell for
// the critical rule of a download piped into a shell, which then judges the
// pipe and the flow rules leave it to it.
func pipeShell(cmd string) bool { return unresolved(cmd) || pipeShellName.MatchString(cmd) }

// readsStdinScript reports whether a program that is given a script on its
// command line runs what it reads on its input, as the script says.
func (f *flow) readsStdinScript(cmd string, args []string, from taint) bool {
	if !interpreter(cmd) {
		return false
	}
	for i, a := range args {
		a = strings.Trim(a, "\"'")
		if i+1 < len(args) && (scriptFlag[strings.ToLower(a)] || isShortScript(a)) {
			return f.embeddedWith(path.Base(cmd), strings.Trim(args[i+1], "\"'"), from) > fromNothing
		}
	}
	return false
}

// isShortScript reports whether a word is options of a program, one of which
// takes its script: -c, -e, -lc.
func isShortScript(a string) bool {
	return len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.ContainsAny(a[1:], "ce") && !strings.ContainsAny(a[1:], "mn")
}

// runsArgument says what a command runs of a value it is given as an
// argument: a script in -c, a process that is read as a file, or a file that
// holds a download.
func (f *flow) runsArgument(cmd string, args []string, seg string) taint {
	if m := processStart.FindStringSubmatch(seg); m != nil && f.lang == langPS {
		return f.processStarted(m[1])
	}
	if cmd == "" {
		return fromNothing
	}
	rest := strings.Join(args, " ")
	lower := strings.ToLower(winBase(cmd))
	switch {
	case runnerCmds[strings.TrimSuffix(lower, ".exe")]:
		return f.runner(strings.TrimSuffix(lower, ".exe"), args)
	case cmd == "chmod":
		if !modeWord.MatchString(rest) {
			return fromNothing
		}
		for _, a := range args {
			if t := f.pathTaint(a); t > fromNothing {
				return t + madeMark
			}
		}
		return fromNothing
	case cmd == wordEval:
		if oldEval.MatchString(seg) {
			return fromNothing
		}
		return f.textHolds(rest)
	case lower == "iex" || lower == "invoke-expression":
		return f.textHolds(rest)
	case lower == "start-process" || lower == "saps" || (f.lang == langPS && (lower == "start" || lower == "invoke-item" || lower == "ii")):
		// PowerShell runs the file it is given as -FilePath/-Path or, with no
		// such flag, as its first word: a downloaded file run this way is run
		// as `& file` is. A file named only in -ArgumentList is an argument,
		// unless the program is an interpreter that runs it.
		return f.startProcess(args, seg)
	case cmd == "source" || cmd == ".":
		if t := f.shellKind(rest); t > fromNothing {
			return t
		}
		if len(args) > 0 {
			return f.scriptTaint(args[0])
		}
		return fromNothing
	case strings.HasPrefix(cmd, "`") && f.tableRow: // a cell of a table in backquotes is a code span, and nothing is run
		return fromNothing
	case strings.HasPrefix(cmd, "$(") || strings.HasPrefix(cmd, "`"): // the output of a command is run
		return f.shellKind(shellRef.ReplaceAllString(cmd, "")) // what the command itself fetches or decodes
	case interpreter(cmd):
		if strings.Contains(rest, "<(") || strings.Contains(rest, "<<<") {
			if t := f.shellKind(rest); t > fromNothing {
				return t
			}
		}
		switch strings.TrimSuffix(lower, ".exe") {
		case wordPowerSh, wordPwsh:
			t, script, done := f.powershellOptions(args)
			if done {
				return t
			}
			args = script
		case "cmd":
			if t, done := f.cmdOptions(args, seg); done {
				return t
			}
		}
		for i, a := range args {
			a = strings.Trim(a, "\"'")
			shortScript := len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.ContainsAny(a[1:], "ce") && !strings.ContainsAny(a[1:], "mn")
			if (scriptFlag[strings.ToLower(a)] || shortScript) && i+1 < len(args) {
				if script := strings.Trim(args[i+1], "\"'"); strings.HasPrefix(script, "$") || strings.HasPrefix(script, "`") {
					if t := max(f.textHolds(strings.Join(args[i+1:], " ")), f.scriptTaint(script)); t > fromNothing { // bash -c "$f" runs the file that $f names
						return t
					}
				} else if t := f.embedded(path.Base(cmd), script); t > fromNothing {
					return t
				}
				if lower == wordPowerSh || lower == wordPwsh {
					if encodedBlob2.MatchString(strings.Trim(args[i+1], "\"'")) && strings.HasPrefix(strings.ToLower(a), "-e") {
						return fromDecode
					}
				}
				return fromNothing
			}
			if strings.Contains(a, "<(") {
				return f.shellKind(a)
			}
			if !strings.HasPrefix(a, "-") {
				return f.scriptTaint(a)
			}
		}
		if strings.Contains(rest, "<(") || strings.Contains(rest, "<<<") {
			return f.shellKind(rest)
		}
		return f.pathTaint(cmd) // a file that is named like a program
	}
	return f.pathTaint(cmd)
}

// processStart is a call of the static method of the .NET class that starts a
// program: [System.Diagnostics.Process]::Start($f), with or without System.
var processStart = regexp.MustCompile(`(?i)\[\s*(?:system\.)?diagnostics\.process\s*\]\s*::\s*start\s*\((.*)\)`)

// processStarted is what the arguments of Process.Start run: the file of the
// first one, or, for a program that takes a script, the words after it.
func (f *flow) processStarted(call string) taint {
	args := splitTop(call)
	if len(args) == 0 {
		return fromNothing
	}
	file := strings.TrimSpace(args[0])
	if t := f.scriptTaint(file); t > fromNothing {
		return t
	}
	program := strings.ToLower(strings.Trim(file, "\"'"))
	if interpreter(program) && len(args) > 1 {
		return f.runsArgument(strings.Trim(file, "\"'"), psWords(args[1:]), call)
	}
	return fromNothing
}

// runnerCmds are the programs of Windows that start what a file or an address holds.
var runnerCmds = map[string]bool{"rundll32": true, "mshta": true, "wscript": true, "cscript": true, "msiexec": true, "regsvr32": true, "installutil": true, "msbuild": true}

// runner is what these programs run: the first word that is no option names the
// file, and rundll32 names it before the comma that gives the function. A
// address is a download that is run.
func (f *flow) runner(name string, args []string) taint {
	var worst taint
	for _, a := range args {
		w := strings.Trim(a, "\"'")
		if name == "rundll32" {
			w, _, _ = strings.Cut(w, ",")
		}
		if i := strings.IndexByte(w, ':'); i > 0 && strings.HasPrefix(w, "/") { // /i:$f of regsvr32
			w = w[i+1:]
		}
		if strings.HasPrefix(w, "-") || (strings.HasPrefix(w, "/") && len(w) <= 3) {
			continue
		}
		if strings.HasPrefix(strings.ToLower(w), "http://") || strings.HasPrefix(strings.ToLower(w), "https://") {
			worst = max(worst, fromNetwork)
			continue
		}
		worst = max(worst, f.scriptTaint(w))
	}
	return worst
}

// winBase is the last element of a path, split at a slash or a backslash.
func winBase(w string) string {
	return w[strings.LastIndexAny(w, `\/`)+1:]
}

// embedded reads the script that a program is given as an argument, which is
// text of that program's language.
func (f *flow) embedded(program, script string) taint {
	return f.embeddedWith(program, script, fromNothing)
}

// embeddedWith reads the script of a program that reads its input, which holds
// what stdin says.
func (f *flow) embeddedWith(program, script string, stdin taint) taint {
	if f.depth >= maxNested {
		return fromNothing
	}
	var lang flowLang
	switch p := strings.ToLower(program); {
	case strings.HasPrefix(p, "python"):
		lang = langPy
	case p == "node" || p == "nodejs" || p == "deno" || p == "bun":
		lang = langJS
	case p == wordPwsh || strings.HasPrefix(p, wordPowerSh):
		lang = langPS
	case p == "perl":
		lang = langPl
	case p == "ruby":
		lang = langRb
	case p == "php":
		lang = langPHP
	case p == "sh" || p == wordBash || p == "zsh" || p == "dash" || p == "ksh" || p == "ash":
		lang = langSh
	default:
		return fromNothing
	}
	var worst taint
	for _, stmts := range flowStatementSets([]byte(script), lang, 1) {
		inner := newFlow(lang, f.depth+1, stdin)
		f.lendTo(inner)
		inner.read(stmts)
		for _, h := range inner.hits {
			worst = max(worst, h.from)
		}
	}
	return worst
}

// lendTo gives a script that is read inside this one what this one knows of the
// files that hold a download and of the names that hold one, as the name that
// they have where the script is read: the script of powershell -Command "& $f"
// runs the file that $f names.
func (f *flow) lendTo(inner *flow) {
	for i := len(f.scopes()) - 1; i >= 0; i-- { // the outermost first, so that the innermost name wins
		sc := f.scopes()[i]
		for k, t := range f.paths {
			if rest, ok := strings.CutPrefix(k, "id:"+sc); ok && !strings.Contains(rest, "/") {
				inner.paths["id:"+rest] = t
			} else if sc == "" && !strings.HasPrefix(k, "id:") {
				inner.paths[k] = t
			}
		}
		for k, t := range f.vars {
			if rest, ok := strings.CutPrefix(k, sc); ok && !strings.Contains(rest, "/") {
				inner.vars[rest] = t
			}
		}
		for k, s := range f.lits {
			if rest, ok := strings.CutPrefix(k, sc); ok && !strings.Contains(rest, "/") {
				inner.lits[rest] = s
			}
		}
	}
	for k, program := range f.named {
		inner.named[k] = program
	}
}

// scriptTaint is pathTaint for a file that a shell or an interpreter reads as
// its script: a script from a release page is run as a script from anywhere.
func (f *flow) scriptTaint(word string) taint {
	if t := f.pathTaint(word); t != fromRelease {
		return t
	}
	return fromNetwork
}

// readsFileCmd reports whether a command reads the files that it is given:
// cat, and in PowerShell Get-Content, gc and type.
func (f *flow) readsFileCmd(cmd string) bool {
	for _, c := range readCmds {
		if strings.EqualFold(cmd, c.name) {
			return f.lang == langPS || !c.powershell
		}
	}
	return false
}

// filesTaint is the worst of what the files that a command names hold; a word
// that starts with a dash is an option.
func (f *flow) filesTaint(words []string) taint {
	var worst taint
	for _, w := range words {
		if !strings.HasPrefix(strings.Trim(w, "\"'"), "-") {
			worst = max(worst, f.pathTaint(w))
		}
	}
	return worst
}

// savedText is what a text holds when it reads a file that a download is saved
// in, as in iex (Get-Content $f -Raw) and eval "$(cat f)".
func (f *flow) savedText(text string) taint {
	if len(f.paths) == 0 {
		return fromNothing
	}
	var worst taint
	for _, m := range fileRead.FindAllStringSubmatch(text, -1) {
		worst = max(worst, f.filesTaint(strings.Fields(m[1])))
	}
	return worst
}

// textHolds is what a text that is run holds: a download, a decoded value, or
// a file that holds one.
func (f *flow) textHolds(text string) taint {
	return max(f.shellKind(text), f.savedText(text))
}

func (f *flow) pathTaint(word string) taint {
	if key := f.shellPath(word); key != "" {
		return f.pathIs(key)
	}
	return fromNothing
}

// savesShell notes the files that a command fills with a download or a
// decoded value.
func (f *flow) savesShell(cmd string, args []string, seg string, kind taint, lang flowLang) {
	if kind == fromNothing {
		return
	}
	if kind == fromNetwork && releaseURLs(seg) {
		kind = fromRelease // a file of a release page: a document tells to run it as it tells to install a tool
	}
	name := strings.TrimSuffix(strings.ToLower(cmd), ".exe")
	if name == "wget2" || (kind == fromNetwork && lang != langPS && unresolved(cmd)) {
		name = wordWget // wget2 takes the options of wget, and a program that is not named is read as the one that saves more
	}
	download := downloaders[name]
	for i, a := range args {
		a = strings.Trim(a, "\"'")
		next := ""
		if i+1 < len(args) {
			next = args[i+1]
		}
		switch {
		case a == ">" || a == ">>" || a == "1>":
			f.taintPath(f.shellPath(next), kind)
		case strings.HasPrefix(a, ">") && len(a) > 1 && a[1] != '&':
			f.taintPath(f.shellPath(strings.TrimLeft(a, ">")), kind)
		case download && isOutputFlag(name, a, lang):
			f.taintPath(f.shellPath(next), kind)
		case download && attachedOutput(a, lang):
			f.taintPath(f.shellPath(a[strings.IndexByte(a, ':')+1:]), kind)
		case strings.HasPrefix(a, "--output-document=") || strings.HasPrefix(a, "--output="):
			f.taintPath(f.shellPath(a[strings.IndexByte(a, '=')+1:]), kind)
		case cmd == "tee" && !strings.HasPrefix(a, "-"):
			f.taintPath(f.shellPath(a), kind)
		}
	}
	if name == wordCurl || name == wordWget {
		named := hasFlag(args, "O")
		if name == wordCurl {
			named = named && !hasFlag(args, "o")
		} else {
			named = !named
		}
		for _, a := range args {
			a = strings.Trim(a, "\"'")
			if named && strings.Contains(a, "://") {
				u := a[strings.Index(a, "://")+3:]
				u, _, _ = strings.Cut(u, "?")
				if strings.Contains(u, "/") && path.Base(u) != "" {
					f.taintPath(f.shellPath(path.Base(u)), kind)
				}
			}
		}
	}
	if lang == langPS {
		for _, m := range psFileGet.FindAllStringSubmatch(seg, -1) {
			f.taintPath(f.shellPath(m[1]), kind)
		}
		for _, m := range psFileWrite.FindAllStringSubmatch(seg, -1) {
			f.taintPath(f.shellPath(m[1]), kind)
		}
	}
	if dest := f.savedTo(name, args); dest != "" {
		f.taintPath(f.shellPath(dest), kind)
	}
}

// downloaders are the commands that fetch an address and save it in the file
// of an option.
var downloaders = func() map[string]bool {
	m := map[string]bool{}
	for _, c := range fetchCmds {
		m[c.name] = m[c.name] || c.saves
	}
	return m
}()

// psSwitches are the options of the commands that save a file that take no value.
var psSwitches = map[string]bool{"-append": true, "-force": true, "-nonewline": true, "-passthru": true, "-raw": true, "-noclobber": true, "-asynchronous": true,
	"-suspended": true, "-whatif": true, "-confirm": true, "-split": true, "-urlcache": true, "-f": true, "-usebasicparsing": true}

// savedTo is the file that the arguments of a command of PowerShell or Windows
// say it fills with what it is given or what it fetches: Start-BitsTransfer
// -Destination, certutil -urlcache -f address file, and the commands that
// write what they are given, Set-Content, Add-Content and Out-File.
func (f *flow) savedTo(name string, args []string) string {
	var dest string
	var words []string // the words that are no option and no value of one
	for i := 0; i < len(args); i++ {
		a := strings.Trim(args[i], "\"'")
		if !strings.HasPrefix(a, "-") && (name != "certutil" || !strings.HasPrefix(a, "/")) {
			words = append(words, args[i])
			continue
		}
		flag, value := strings.ToLower(a), ""
		if at := strings.IndexByte(a, ':'); at > 0 { // -Destination:$f
			flag, value = strings.ToLower(a[:at]), a[at+1:]
		} else if i+1 < len(args) && !psSwitches[flag] && !strings.HasPrefix(args[i+1], "-") {
			value = args[i+1]
			i++
		}
		switch {
		case name == "start-bitstransfer" && (psFlag(flag, "-destination", 4)):
			dest = value
		case (name == "set-content" || name == "sc" || name == "add-content" || name == "ac" || name == "out-file") &&
			(psFlag(flag, "-filepath", 3) || psFlag(flag, "-path", 2) || psFlag(flag, "-literalpath", 3) || flag == "-pspath"):
			dest = value
		}
	}
	switch name {
	case "start-bitstransfer":
		// -Source and -Destination come first and second as words.
		if dest == "" && len(words) >= 2 {
			dest = words[1]
		}
	case "set-content", "sc", "add-content", "ac", "out-file":
		if dest == "" && len(words) >= 1 {
			dest = words[0]
		}
	case "certutil":
		for i, w := range words {
			if strings.Contains(w, "://") && i+1 < len(words) {
				dest = words[i+1]
			}
		}
	}
	return dest
}

// attachedOutput reports whether a word is the option that names the file of a
// download with the file after a colon: -OutFile:$f.
func attachedOutput(a string, lang flowLang) bool {
	name, _, ok := strings.Cut(strings.ToLower(a), ":")
	return ok && psOutput(name, lang)
}

// psOutput reports whether a word is -OutFile, or in PowerShell a prefix of it.
func psOutput(name string, lang flowLang) bool {
	if lang != langPS {
		return name == "-outfile"
	}
	return psFlag(name, "-outfile", 5)
}

// isOutputFlag reports whether a word is the option that names the file a
// download is written to.
func isOutputFlag(cmd, a string, lang flowLang) bool {
	if psOutput(strings.ToLower(a), lang) {
		return true
	}
	switch strings.ToLower(a) {
	case "--output", "--output-document":
		return true
	}
	if len(a) < 2 || a[0] != '-' || a[1] == '-' {
		return false
	}
	return a[len(a)-1] == 'o' || (cmd == wordWget && a[len(a)-1] == 'O')
}

// hasFlag reports whether one of the words is a short option with the letter.
func hasFlag(args []string, letter string) bool {
	for _, a := range args {
		if len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.Contains(a, letter) {
			return true
		}
	}
	return false
}
