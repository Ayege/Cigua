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

var (
	shellSource  = regexp.MustCompile(`(?i)(?:^|[\s(\x60"'<>=|;&{])(?:curl|wget|aria2c|lwp-request|iwr|irm|invoke-webrequest|invoke-restmethod)(?:\s|$|\)|\x60|")|\bDownload(?:String|Data|File)\b|\bNet\.WebClient\b`)
	shellDecoder = regexp.MustCompile(`(?i)(?:^|[\s(\x60"'|;&{])(?:base64\s+(?:-[a-z]*d[a-z]*|--decode)\b|xxd\s+-[a-z]*r|openssl\s+(?:enc|base64)\s[^|;&]*-d\b|(?:gunzip|zcat|bzcat|xzcat|uudecode)\b|certutil\s[^|;&]*-decode|rev(?:\s|$|\))|tr\s+['"]?A-Za-z['"]?\s+['"]?N-ZA-Mn-za-m)|\bFromBase64String\b`)
	shellWord    = regexp.MustCompile(`(?i)\b(?:curl|wget|aria2c|iwr|irm|invoke-webrequest|invoke-restmethod)\b|base64\s+(?:-[a-z]*d|--decode)|xxd\s+-\w*r|openssl\s+(?:enc|base64)|\b(?:gunzip|zcat|bzcat|xzcat|uudecode|certutil)\b|\brev\b|FromBase64String`)
	shellRef     = regexp.MustCompile(`\$\{?([A-Za-z_]\w*)`)
	shellAssign  = regexp.MustCompile(`^(?:(?:export|local|readonly|declare|typeset)\s+(?:-\w+\s+)*)?([A-Za-z_]\w*)\+?=(.*)$`)
	psAssign     = regexp.MustCompile(`^\$([A-Za-z_]\w*)\s*\+?=\s*(.*)$`)
	psAssignLead = regexp.MustCompile(`^\$[A-Za-z_]\w*\s*\+?=`)
	psVarName    = regexp.MustCompile(`^\$[A-Za-z_]\w*$`)
	assignWord   = regexp.MustCompile(`^[A-Za-z_]\w*\+?=`)
	urlInText    = regexp.MustCompile(`https?://[^\s"'|;&)<>\x60]+`)
	encodedBlob2 = regexp.MustCompile(`^[A-Za-z0-9+/=]{20,}$`)
	psFileGet    = regexp.MustCompile(`\.DownloadFile\s*\(\s*[^,]+,\s*([^)]+)\)`)
	scriptBlock  = regexp.MustCompile(`(?i)scriptblock\]\s*::\s*Create`)
	oldEval      = dangerousCommand[5].re
	// nodesourceInstaller is the setup script of NodeSource, whose address has the version in it.
	nodesourceInstaller = regexp.MustCompile(`^(?:deb|rpm)\.nodesource\.com/setup_[0-9a-z._]+$`)
)

// shellWords that start another command and are not the command.
var shellLead = map[string]bool{"if": true, "then": true, "else": true, "elif": true, "do": true, "while": true, "until": true, "!": true, "{": true, "(": true, "$": true, "&": true,
	wordSudo: true, "env": true, "nohup": true, "time": true, wordCommand: true, "builtin": true, wordExec: true, "RUN": true, "CMD": true, "@": true, "doas": true, "setsid": true}

var sudoArgFlags = map[string]bool{"-u": true, "-g": true, "-h": true, "-p": true, "-C": true, "-D": true, "-R": true, "-T": true, "-U": true}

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
)

type shellSeg struct {
	text string
	pipe bool // the segment reads what the one before it writes
}

// shellSegments cuts a line of shell into its commands at ; & && || | and a
// new line, outside of quotes and of $( ) and ( ).
func shellSegments(s string) []shellSeg {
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
		case c == '\\':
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
func shellFields(s string) []string {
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
		case c == '\\':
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
	if shellSource.MatchString(text) && !installerURL(text) {
		worst = fromNetwork
	} else if shellDecoder.MatchString(text) {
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
// name of the variable that holds it.
func shellPath(word string) string {
	w := strings.Trim(strings.TrimSpace(word), "\"'`")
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
	return "lit:" + path.Base(w)
}

// shell reads a statement of shell or PowerShell.
func (f *flow) shell(s flowStmt, lang flowLang) {
	defer func(was bool) { f.inShell = was }(f.inShell)
	f.inShell = true
	f.function(s)
	segs := shellSegments(s.text)
	for i := 0; i < len(segs); {
		j := i + 1
		for j < len(segs) && segs[j].pipe {
			j++
		}
		f.pipeline(s, segs[i:j], lang)
		i = j
	}
}

func (f *flow) pipeline(s flowStmt, segs []shellSeg, lang flowLang) {
	var upstream taint
	var addresses int // what the stages so far name: how many addresses, and whether one is no known installer
	var unknown, judged bool
	for k, seg := range segs {
		kind := f.shellKind(seg.text)
		if m := shellAssign.FindStringSubmatch(seg.text); m != nil {
			f.taintVar(m[1], f.shellKind(m[2]))
		} else if m := psAssign.FindStringSubmatch(seg.text); m != nil {
			f.taintVar(m[1], f.shellKind(m[2]))
		}
		n, u := installerCount(seg.text)
		addresses, unknown = addresses+n, unknown || u
		judged = judged || pipesToInterpreter(seg.text) || (k > 0 && pipesToInterpreter(segs[k-1].text+" | "+seg.text))
		cmd, args := shellCommand(seg.text)
		if f.sinkFn[cmd] && len(args) > 0 {
			if t := f.shellKind(strings.Join(args, " ")); t > fromNothing { // a function that runs its argument
				f.hit(s, t)
			}
		}
		if k > 0 && upstream > fromNothing {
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
		if (cmd == "cat" || cmd == "echo" || cmd == "printf") && len(args) > 0 {
			upstream = max(upstream, f.pathTaint(args[0]))
		}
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

// pipesToInterpreter reports whether the rules of skilluse.go judge the text:
// a download or a decoded value piped into a shell.
func pipesToInterpreter(text string) bool {
	return dangerousCommand[0].re.MatchString(text) || dangerousCommand[1].re.MatchString(text)
}

// shellCommand returns the command of a segment and its words, after the
// assignments and the words that start a command.
func shellCommand(seg string) (cmd string, args []string) {
	words := shellFields(seg)
	i := 0
	for i < len(words) {
		w := strings.Trim(words[i], "\"'")
		// A PowerShell assignment ($name = value or $name=value) runs nothing:
		// without this, $out is read as the program, and a $out that names a
		// downloaded file is reported as a run (a shell's own name=value is
		// one token that assignWord already matches).
		if psAssignLead.MatchString(w) {
			i++
			continue
		}
		if psVarName.MatchString(w) && i+1 < len(words) && strings.HasPrefix(strings.TrimLeft(words[i+1], "+"), "=") {
			i += 2
			continue
		}
		lead := w
		if strings.Contains(w, "/") && !strings.HasPrefix(w, "$") {
			lead = path.Base(w) // /usr/bin/env
		}
		if !assignWord.MatchString(w) && !shellLead[lead] {
			break
		}
		i++
		for i < len(words) && (lead == wordSudo || lead == "env") && strings.HasPrefix(words[i], "-") {
			i += 1 + b2i(sudoArgFlags[words[i]])
		}
	}
	if i >= len(words) {
		return "", nil
	}
	cmd, rest := strings.Trim(words[i], "\"'"), words[i+1:]
	if at := strings.IndexByte(cmd, '('); at > 0 && (strings.EqualFold(cmd[:at], "iex") || strings.EqualFold(cmd[:at], "invoke-expression")) {
		return cmd[:at], append([]string{cmd[at:]}, rest...) // IEX(...)
	}
	return cmd, rest
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// stdinScript reports whether a program that is started like this runs what
// it reads on its input as a script: sh, python3 -, node, and no more.
func stdinScript(cmd string, args []string) bool {
	if path.Base(cmd) == "xargs" { // xargs sh -c '...' runs what it reads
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
	for _, a := range args {
		a = strings.Trim(a, "\"'")
		switch a {
		case "-", "--", "-s", "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0":
			return true
		case "-u", "-x", "-E", "-l", "-i", "-q", "-NoProfile", "-NonInteractive", "-nologo", "-NoLogo", "Bypass", "Unrestricted", "-ExecutionPolicy", "-noprofile":
			continue
		}
		return false
	}
	return true
}

// startProcess says what a PowerShell Start-Process runs: the file named by
// -FilePath/-Path, or, with no such flag, its first word. Only the program is
// a run; a file named in -ArgumentList is an argument, not run.
func (f *flow) startProcess(args []string) taint {
	for i, a := range args {
		switch strings.ToLower(strings.Trim(a, "\"'")) {
		case "-filepath", "-path":
			if i+1 < len(args) {
				return f.scriptTaint(args[i+1])
			}
			return fromNothing
		}
	}
	if len(args) > 0 && !strings.HasPrefix(strings.Trim(args[0], "\"'"), "-") {
		return f.scriptTaint(args[0])
	}
	return fromNothing
}

// readsStdin reports whether the last command of a pipeline runs what is
// piped into it, and the rules of skilluse.go do not already judge it: the
// pipeline names only known installers, or pipes into a shell what they judge.
func (f *flow) readsStdin(cmd string, args []string, installer, judged bool) bool {
	if !stdinScript(cmd, args) || installer {
		return false
	}
	if base := path.Base(cmd); base == "sh" || base == "bash" || base == "zsh" {
		return !judged
	}
	return true
}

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
	if cmd == "" {
		return fromNothing
	}
	rest := strings.Join(args, " ")
	lower := strings.ToLower(cmd)
	switch {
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
		return f.shellKind(rest)
	case lower == "iex" || lower == "invoke-expression":
		return f.shellKind(rest)
	case lower == "start-process" || lower == "saps":
		// PowerShell runs the file it is given as -FilePath/-Path or, with no
		// such flag, as its first word: a downloaded file run this way is run
		// as `& file` is. A file named only in -ArgumentList is an argument.
		return f.startProcess(args)
	case cmd == "source" || cmd == ".":
		if t := f.shellKind(rest); t > fromNothing {
			return t
		}
		if len(args) > 0 {
			return f.scriptTaint(args[0])
		}
		return fromNothing
	case strings.HasPrefix(cmd, "$(") || strings.HasPrefix(cmd, "`"): // the output of a command is run
		return f.shellKind(shellRef.ReplaceAllString(cmd, "")) // what the command itself fetches or decodes
	case interpreter(cmd):
		if strings.Contains(rest, "<(") || strings.Contains(rest, "<<<") {
			if t := f.shellKind(rest); t > fromNothing {
				return t
			}
		}
		for i, a := range args {
			a = strings.Trim(a, "\"'")
			shortScript := len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.ContainsAny(a[1:], "ce") && !strings.ContainsAny(a[1:], "mn")
			if (scriptFlag[strings.ToLower(a)] || shortScript) && i+1 < len(args) {
				if script := strings.Trim(args[i+1], "\"'"); strings.HasPrefix(script, "$") || strings.HasPrefix(script, "`") {
					if t := f.shellKind(strings.Join(args[i+1:], " ")); t > fromNothing {
						return t
					}
				} else if t := f.embedded(path.Base(cmd), script); t > fromNothing {
					return t
				}
				if lower == "powershell" || lower == "pwsh" {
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
	case p == "pwsh" || strings.HasPrefix(p, "powershell"):
		lang = langPS
	case p == "perl":
		lang = langPl
	case p == "ruby":
		lang = langRb
	case p == "php":
		lang = langPHP
	default:
		return fromNothing
	}
	var worst taint
	for _, h := range analyze([]byte(script), lang, 1, f.depth+1, stdin).result() {
		worst = max(worst, h.from)
	}
	return worst
}

// scriptTaint is pathTaint for a file that a shell or an interpreter reads as
// its script: a script from a release page is run as a script from anywhere.
func (f *flow) scriptTaint(word string) taint {
	if t := f.pathTaint(word); t != fromRelease {
		return t
	}
	return fromNetwork
}

func (f *flow) pathTaint(word string) taint {
	if key := shellPath(word); key != "" {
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
	for i, a := range args {
		a = strings.Trim(a, "\"'")
		next := ""
		if i+1 < len(args) {
			next = args[i+1]
		}
		switch {
		case a == ">" || a == ">>" || a == "1>":
			f.taintPath(shellPath(next), kind)
		case strings.HasPrefix(a, ">") && len(a) > 1 && a[1] != '&':
			f.taintPath(shellPath(strings.TrimLeft(a, ">")), kind)
		case (cmd == wordCurl || cmd == wordWget || strings.EqualFold(cmd, "invoke-webrequest") || strings.EqualFold(cmd, "iwr")) && isOutputFlag(cmd, a):
			f.taintPath(shellPath(next), kind)
		case strings.HasPrefix(a, "--output-document=") || strings.HasPrefix(a, "--output="):
			f.taintPath(shellPath(a[strings.IndexByte(a, '=')+1:]), kind)
		case cmd == "tee" && !strings.HasPrefix(a, "-"):
			f.taintPath(shellPath(a), kind)
		}
	}
	if cmd == wordCurl || cmd == wordWget {
		named := hasFlag(args, "O")
		if cmd == wordCurl {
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
					f.taintPath("lit:"+path.Base(u), kind)
				}
			}
		}
	}
	if lang == langPS {
		for _, m := range psFileGet.FindAllStringSubmatch(seg, -1) {
			f.taintPath(shellPath(m[1]), kind)
		}
	}
}

// isOutputFlag reports whether a word is the option that names the file a
// download is written to.
func isOutputFlag(cmd, a string) bool {
	switch strings.ToLower(a) {
	case "-outfile", "--output", "--output-document":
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
