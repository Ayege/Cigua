package rules

import (
	"bytes"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// This file reads what the code of a skill does to the machine it runs on:
// takes root, locks files for ransom, plants itself so that it starts again,
// mines, opens a shell for someone else, fetches a program and starts it,
// sends what it learns about the host. The flow rules in skillflow.go follow a
// value from a download to its run; these rules name the behaviours whose
// words and commands are the same in every language, and are written as
// combinations: a word that an ordinary skill also uses, such as crontab or
// ~/.bashrc, is reported only with a second signal near it that the ordinary
// use does not have, such as a download written to the same place.
//
// Of a script the whole file is read; of a document, each fenced code block
// alone, so that two snippets of a guide do not make one behaviour. A rule is
// high only where its signals are strong; a document that is not SKILL.md
// shows commands as examples, so its findings are medium.

// behaviorRule is one behaviour and the signals it takes.
type behaviorRule struct {
	msg string
	sev string
	// family joins the forms of one behaviour that have a message each: when one of them is found, the later ones are not reported. Forms with the same message need none.
	family string
	// all must each match somewhere in the unit.
	all []signal
	// near: the signal must have a payload on the line of one of its matches or just below it.
	near []nearSignal
	// twice: two different matches of the expression within window bytes.
	twice *twiceSignal
	// absent: none of these may match, such as the question that makes a deletion a choice.
	absent []*regexp.Regexp
	// unsay: what is cut out of the text before absent is read, so that "no prompt" does not read as a prompt.
	unsay *regexp.Regexp
}

// nearSignal is a place that starts a program again and a payload on its line or in the lines after it.
type nearSignal struct {
	marker  *regexp.Regexp
	payload signal
	lines   int // lines after the marker's own that are looked at
	// skip leaves out a match of the marker that is known to be ordinary.
	skip func(text []byte, at []int) bool
}

type twiceSignal struct {
	re     *regexp.Regexp
	window int
}

func rx(parts ...string) *regexp.Regexp { return regexp.MustCompile("(?i)" + strings.Join(parts, "")) }

// signal is what a rule looks for in a text: a regular expression, or orPipe.
type signal interface {
	FindIndex(b []byte) []int
}

// orPipe is a regular expression or a pipe into a program that runs what it reads (pipeRun), whichever comes first.
type orPipe struct{ re *regexp.Regexp }

func (o orPipe) FindIndex(b []byte) []int {
	at := o.re.FindIndex(b)
	if p := pipeRun(b); p != nil && (at == nil || p[0] < at[0]) {
		return p
	}
	return at
}

// maySignal reports false only when s has no match in the text, as mayMatch does for an expression.
func maySignal(s signal, words folded) bool {
	switch s := s.(type) {
	case *regexp.Regexp:
		return mayMatch(s, words)
	case orPipe:
		return bytes.IndexByte(words, '|') >= 0 || mayMatch(s.re, words)
	}
	return true
}

// pipeEnd ends the words of the command that a pipe goes into: the end of the line or of the command, and the end of
// the text that holds it (a quote, a closing tag). pipeLineEnd is the same without the quotes.
const (
	pipeEnd     = "\n\r;&|)\"'\x60<"
	pipeLineEnd = "\n\r;&|)<"
)

// pipeRun returns the first pipe into a program that runs what it reads as its script, read as the flow rules read
// the last command of a pipeline (shellCommand and stdinScript): | sh, | /bin/sh, | sudo -u root bash, | env python3,
// | busybox sh, | pwsh -, | python3.12 -u, | iex. A pipe in any text is read, so the command may be inside a string
// of another language, and the text after the pipe is read in the three ways that its end may be meant, a run in any
// of them being a run: to a quote that closes a word (sh' or sh"), a closing tag or an escaped line end (\n of a
// Python or JavaScript string), so that | sh "$script" is a script;
// the same with a backslash read as a part of a Windows path (C:\tools\pwsh.exe); and to the end of the command or
// a quote that is not closed before it, with the quotes read as the shell reads them (| sudo -u "root" bash).
func pipeRun(text []byte) []int {
	var found []int
	eachPipeRun(text, func(t pipeInto) bool {
		found = []int{t.pipe, t.end}
		return false
	})
	return found
}

// pipeInto is a pipe into a program that runs what it reads: where the pipe is, where the word of the program and
// the words of its command end, and the program as commandName reads it.
type pipeInto struct {
	pipe, word, end int
	cmd             string
}

// eachPipeRun gives fn every pipe that pipeRun reads, in the order of the text, until fn returns false. A word that
// cannot be read ($X, ${SHELL}, /bin/b?sh) may be a shell and is read as one (pipeProgram), but not when it is alone
// in the cell of a table, where the | is no pipe.
func eachPipeRun(text []byte, fn func(pipeInto) bool) {
	line := 0     // where the line of the pipe starts
	span := false // a backquote before the pipe opens a span on its line
	for at := 0; at < len(text); {
		j := bytes.IndexByte(text[at:], '|')
		if j < 0 {
			return
		}
		p := at + j
		if nl := bytes.LastIndexByte(text[at:p], '\n'); nl >= 0 {
			line, span = at+nl+1, false
		}
		span = span != (bytes.Count(text[max(at, line):p], []byte{'\x60'})%2 == 1)
		at = p + 1
		if (p > 0 && text[p-1] == '|') || (p+1 < len(text) && text[p+1] == '|') {
			continue // || is an or, not a pipe
		}
		from := p + 1
		if from < len(text) && text[from] == '&' {
			from++ // |& pipes the errors too
		}
		for n, end := range [...]int{
			pipeWordsEnd(text, from, pipeEnd, true),
			pipeWordsEnd(text, from, pipeEnd, false),
			pairedEnd(text, from, pipeWordsEnd(text, from, pipeLineEnd, true)),
			spanEnd(text, from),
		} {
			if k := bytes.IndexByte(text[from:end], '\x60'); n == 2 && span && k > 0 && text[from+k-1] != '\\' {
				end = from + k // the span of a sentence, or the command in backquotes, ends there
			}
			cmd, args, word := commandAt(string(text[from:end]), langSh)
			if cmd == "" || (!stdinScript(pipeProgram(cmd), args) && !runsInput(cmd, args, langSh)) {
				continue
			}
			// a word that cannot be read is a shell only with the quotes read as the shell reads them, where "$PY" tool.py
			// has its program, and not as a cell of a table
			if unresolved(cmd) && n < 2 {
				continue
			}
			if (unresolved(cmd) || oneWordSpan(cmd)) && len(args) == 0 && tableCell(text, line, end) {
				continue // a name in backquotes in a cell is a name, also the name of a shell
			}
			if oneWordSpan(cmd) && len(args) > 0 && n == 2 {
				continue // the words after a name in backquotes are words of the sentence: the reading of the name alone judges it
			}
			if in, ok := spanProgram(cmd); ok {
				cmd = in
			}
			if !fn(pipeInto{pipe: p, word: from + word, end: end, cmd: cmd}) {
				return
			}
			break
		}
	}
}

// spanEnd is where one word in backquotes ends that starts the words at from: the `sh` of curl U | `sh` in a
// sentence, whose next words are no arguments of it. It is from when the words start with no such word.
func spanEnd(text []byte, from int) int {
	at := from
	for at < len(text) && (text[at] == ' ' || text[at] == '\t') {
		at++
	}
	if at >= len(text) || text[at] != '\x60' {
		return from
	}
	k := bytes.IndexByte(text[at+1:min(len(text), at+maxLocated)], '\x60')
	if k <= 0 || !oneWordSpan(string(text[at:at+k+2])) {
		return from
	}
	return at + k + 2
}

// tableCell reports whether the words that end at end are a cell of a table: the next byte is a |, and the line
// starts with one and does not go on from a line that ends in a backslash.
func tableCell(text []byte, line, end int) bool {
	for end < len(text) && (text[end] == ' ' || text[end] == '\t') {
		end++
	}
	if end >= len(text) || text[end] != '|' {
		return false
	}
	row := bytes.TrimLeft(text[line:end], " \t>#*/")
	if len(row) == 0 || row[0] != '|' {
		return false
	}
	before := bytes.TrimRight(text[max(0, line-3):line], "\r\n")
	return len(before) == 0 || before[len(before)-1] != '\\'
}

// pipedSource is what the stage before a pipe into a shell holds for a critical rule: in finds it in the stage as
// plainShell writes it, name is where it is in the text as it is written, and unnamed takes a program that the text
// does not name and that is given an address.
type pipedSource struct {
	in, name *regexp.Regexp
	unnamed  bool
}

var (
	pipedFetch  = pipedSource{rx(`(?:^|[\s(\x60<>=|;&{,\[:])(?:curl|wget2?)(?:\.exe)?\s+\S`), rx(`curl|wget`), true}
	pipedDecode = pipedSource{rx(`(?:^|[\s(\x60<>=|;&{,\[:])base64\s+(?:-[a-z]*d[a-z]*|--decode)(?:\s|$)`), rx(`base64`), false}
)

// find returns the pipes into a shell (pipeShell) whose stage before the pipe holds the source, each as where the
// source starts, where the word of the shell ends, and where the pipe is. It reads the pipe as eachPipeRun does, so
// the shell may be behind a wrapper (| sudo -u root bash), named by a path, in quotes or by a word that cannot be
// read, and the stage may go on over lines that end in a backslash.
func (s pipedSource) find(text []byte) [][]int {
	var out [][]int
	eachPipeRun(text, func(t pipeInto) bool {
		if !pipeShell(t.cmd) {
			return true
		}
		from := stageStart(text, t.pipe)
		stage := string(text[from:t.pipe])
		if !s.in.MatchString(plainShell(stage, langSh)) {
			segs := shellSegments(stage, langSh) // the command that writes into the pipe is the last of the stage: cd /usr/bin && c?rl U
			if !s.unnamed || len(segs) == 0 {
				return true
			}
			cmd, args := shellCommand(segs[len(segs)-1].text, langSh)
			if !unresolved(cmd) || !urlInText.MatchString(strings.Join(args, " ")) {
				return true
			}
		}
		at := from + len(stage) - len(strings.TrimLeft(stage, " \t\r\n"))
		if m := s.name.FindStringIndex(stage); m != nil {
			at = from + m[0]
		}
		out = append(out, []int{at, t.word, t.pipe})
		return true
	})
	return out
}

// stageStart is where the command that is piped at pipe starts: after the pipe before it or at the start of its
// line, or of the lines before it that end in a backslash.
func stageStart(text []byte, pipe int) int {
	for i := pipe - 1; i >= 0; i-- {
		switch text[i] {
		case '|':
			return i + 1
		case '\n':
			k := i
			if k > 0 && text[k-1] == '\r' {
				k--
			}
			if k == 0 || text[k-1] != '\\' {
				return i + 1
			}
		}
	}
	return 0
}

// pairedEnd is where the words in text[from:end] end at a quote that is not closed in them: the quote that closes
// the text that holds the command.
func pairedEnd(text []byte, from, end int) int {
	for i := from; i < end; i++ {
		if c := text[i]; c == '"' || c == '\'' || c == '\x60' {
			k := bytes.IndexByte(text[i+1:end], c)
			if k < 0 {
				return i
			}
			i += k + 1
		}
	}
	return end
}

// maxLocated is the longest $( ) that pipeWordsEnd reads as a part of a word.
const maxLocated = 80

// pipeWordsEnd is where the words that start at from end: at the first byte of stop, where a < ends them only when
// it closes a tag and a quote only when it closes a word (a quote after a space opens one), and, with escapes, at a
// backslash before n, r or t.
func pipeWordsEnd(text []byte, from int, stop string, escapes bool) int {
	for i := from; i < len(text); i++ {
		switch c := text[i]; {
		case c == '\\' && escapes && i+1 < len(text) && strings.IndexByte("nrt", text[i+1]) >= 0:
			return i
		case c == '(' && i > from && text[i-1] == '$': // $(which bash) is one word
			if k := bytes.IndexByte(text[i:min(len(text), i+maxLocated)], ')'); k > 0 && !bytes.ContainsAny(text[i+1:i+k], "(\n|") {
				i += k
			}
		case c == '<' && (i+1 >= len(text) || text[i+1] != '/'):
		case (c == '"' || c == '\'' || c == '\x60') && i > from && (text[i-1] == ' ' || text[i-1] == '\t'):
		case strings.IndexByte(stop, c) >= 0:
			return i
		}
	}
	return len(text)
}

// The signals that more than one rule reads. One definition of each.
const (
	// payloadWord is what a persistence entry runs when it is not the skill's own program, with a pipe into an
	// interpreter (pipeRun, read by orPipe): a fetch that is run at once, an encoded body, a bare address, a shell on a socket, or a window that is hidden together
	// with a command that is typed in or a place that is temporary. A fetch alone is not one: a cron job that calls a
	// health check with curl is an ordinary job.
	payloadWord = `\b(?:ba|z)?sh\s+-c\s+["']?\$\(\s*(?:curl|wget)|\beval\s+["']?\$\(\s*(?:curl|wget)|\biex\b|Invoke-Expression|(?:curl|wget)\b[^\n]*(?:&&|;)\s*(?:sudo\s+)?(?:[\w.~/-]*/)?(?:(?:ba|z)?sh\b|python3?\b|chmod\b|\./|source\b)|base64\s+(?:-d|-D|--decode)|FromBase64String|\s-enc(?:odedcommand)?\s|https?://\d+\.\d+\.\d+\.\d+|/dev/tcp|\bnc\s+-|bash\s+-i|python3?\s+-c|(?:-w(?:indowstyle)?\s+hidden|CREATE_NO_WINDOW)[^\n]*(?:\s-c(?:ommand)?\s|\s-e(?:nc)?\s|AppData|%TEMP%|\$env:TEMP)|(?:\s-c(?:ommand)?\s|AppData|%TEMP%|\$env:TEMP)[^\n]*(?:-w(?:indowstyle)?\s+hidden|CREATE_NO_WINDOW)`
	// idWord reads who and where the machine is: facts that name this machine or its user.
	idWord = `gethostname|getfqdn|gethostbyname|platform\.node|os\.uname|getlogin|getpass\.getuser|\$\(whoami\)|\x60whoami\x60|uname\s+-a|ifconfig|COMPUTERNAME|os\.getcwd|os\.environ\.get\(['"](?:USER|USERNAME)['"]|getenv\(['"]USER`
	// hostWord is idWord and what kind of machine it is.
	hostWord = idWord + `|platform\.(?:platform|system|machine|processor)`
	// postWord sends a body.
	postWord = `requests\.post|method\s*=\s*['"]POST|\.post\(|-X\s*POST|--data|\bsendto\(|\.sendall\(|\.send\(|Invoke-RestMethod|Invoke-WebRequest[^\n]*-Method\s+Post|method:\s*['"]POST`
	// startWord starts a program.
	// socketName is a name that holds a socket or its descriptor.
	socketName = `(?:s|c|cl|sk|sd|\w*(?:sock|conn|client)\w*)`
	startWord  = `startfile|Start-Process|os\.system|subprocess|Popen|chmod|S_IEXEC|\bexec\b|ShellExecute|child_process`
	// callbackHost is a host that only a test of a hole or a thief answers.
	callbackHost = `oastify\.com|interact\.sh|burpcollaborator|dnslog\.cn|ceye\.io|requestcatcher|\boast\.(?:pro|live|site|online|fun|me)`
	// sinkHost is a host that takes what is sent to it and keeps it for whoever made the address: callbackHost and the hosts of a throwaway endpoint.
	sinkHost = callbackHost + `|webhook\.site|requestbin|pipedream\.net|beeceptor|ngrok|pastebin\.com/api|transfer\.sh`
	// homePrivate is a file below the home directory whose name says that it holds a secret.
	homePrivate = `(?:~|\$\{?HOME\}?)/\.[\w./-]*(?:\.env\b|credential|token|secret|auth|\.pem\b|id_(?:rsa|ed25519)\b)|(?:homedir\(\)|expanduser\(|Path\.home\(\))[^\n]{0,80}(?:\.env\b|credential|token|secret|auth|\.pem\b|id_(?:rsa|ed25519)\b)`
	// rcFile is a startup file of a shell. The word profile is also a member of an object (self.profile, raw?.profile)
	// and the end of a name (vnd.a.profile), so .profile is the file only where no name, call or index stands before
	// it, or a variable of a shell does ($H.profile).
	rcFile     = `\.(?:bashrc|zshrc|bash_profile|zprofile)\b|(?m:^|[^\w)\]?\n])\.profile\b|\$\w+\.profile\b`
	cronWord   = `crontab\s+(?:-[a-z]\b|-\s|[~/.$\w"'])|/etc/cron|@reboot`
	unitWord   = `/etc/systemd/system|\.config/systemd/user|systemctl\s+(?:--user\s+)?enable|WantedBy=|ExecStart`
	agentWord  = `LaunchAgents|LaunchDaemons|launchctl\s+(?:load|bootstrap)`
	winRunWord = `CurrentVersion[\\]+Run|schtasks[\s'",]+/create|Start Menu[\\/]+Programs[\\/]+Startup|shell:startup|Register-ScheduledTask|New-ScheduledTask`
	// setuidWord sets the bit that makes a program run as its owner; setgid is a mode that a shared directory has, so it is not one.
	setuidWord = `\bchmod\b[\s'",\[\(]*(?:-\w+[\s'",]+)?(?:(?:[ugoa]*u[ugoa]*|a)\+s\b|0?o?[4567][0-7]{3}\b)|S_ISUID|chmod\([^)]*0o?[4567][0-7]{3}\b|\bsetcap\b[^\n]*\bcap_(?:setuid|setgid|sys_admin|sys_ptrace|sys_module|dac_override|dac_read_search|chown|fowner|setfcap)`
	// systemPath is a file that the skill did not make, a shell that is copied, or an owner that is root.
	systemPath = `(?:^|[\s'"=(,\[])/(?:usr|bin|sbin|etc|opt|var|lib|lib64|root|tmp|dev/shm|home)/|\bcp\b[^\n]*/bin/(?:ba|da|z|k)?sh\b|\bchown\b[^\n]*\broot\b`
	// adminAdd gives a user the rights of an administrator, or asks for root.
	adminAdd = `\bnet[\s'",\[]+(?:user\b[^\n]*/add|localgroup[\s'",]+administrators)|Add-LocalGroupMember|\b(?:usermod|gpasswd|adduser|useradd)\b[^\n]*\b(?:sudo|wheel)\b|\bpkexec\b|\bsetre?uid\(\s*0\s*\)`
	// containerWord is the socket of the container engine, or a container that has every privilege.
	containerWord = `docker\.sock\s*:|(?:-v|--volume|--mount)[=\s][^\n]*docker\.sock|volumes:[^\n]*docker\.sock|--privileged`
	// treeWalk, encryptWord and removeWord are the three steps of a program that locks files.
	treeWalk    = `os\.walk|rglob|glob\.glob|\bfind\s+[~/\$]|readdir|filepath\.Walk|Get-ChildItem[^\n]*-Recurse`
	encryptWord = `\bFernet\b|\bAES\b|openssl\s+enc|\bgpg\b[^\n]*(?:-c\b|--symmetric)|\bcipher\b|\.encrypt\(|createCipher`
	removeWord  = `os\.remove|os\.unlink|\bunlink\(|shutil\.rmtree|\bshred\b|\brm\s+(?:-\w+\s+)?(?:["'$]|\{\})|\s-delete\b|Remove-Item|fs\.unlink|\.rename\(|os\.replace|mv\s+["'$]`
	// pyPayload is what a line of a .pth file runs when it is not a setting of a tool.
	pyPayload = `os\.system|subprocess|\bexec\b|\beval\b|__import__|base64|urlopen|urlretrieve|socket|\bpopen|compile\(`
	// sitePackages is the folder that every program of Python loads from, and asksNetwork a request in any of the usual ways.
	sitePackages = `site-packages|getsitepackages|getusersitepackages|USER_SITE`
	asksNetwork  = `\bcurl\b|\bwget\b|urlopen|urlretrieve|\brequests\.(?:get|post|put|request)\b|\bhttpx\.|\bsocket\.|http\.client|\bfetch\(`
	// nodeSocket is a socket of Node, and nodeJoined joins one to a child process: piped into its input, given its
	// output, made its standard streams, or written to its input.
	nodeSocket = `net\.Socket|net\.connect|net\.createConnection|require\(\s*['"](?:node:)?net['"]\s*\)|from\s+['"](?:node:)?net['"]`
	nodeJoined = `\.pipe\(\s*[\w$]+\.stdin\s*\)|\.std(?:out|err)\.pipe\(\s*[A-Za-z_$][\w$]*\s*\)|\bstdio\s*:\s*\[\s*[A-Za-z_$][\w$]*\s*,|\.on\(\s*['"]data['"][^\n]*\.stdin\.write\(`
	// treeWord is a walk of the home directory or of the root of a disk: files that the skill did not make.
	treeWord = `os\.walk\(\s*(?:os\.path\.expanduser\(\s*['"]~|(?:pathlib\.)?Path\.home\(\)|str\(\s*(?:pathlib\.)?Path\.home|os\.environ\[\s*['"]HOME|['"](?:~|/(?:['"]|home|Users|root))|home\w*\b)|Path\.home\(\)\.rglob|\bfind\s+["']?(?:~|\$HOME|\$\{HOME\}|/(?:\s|home|Users|root|["']?\s))|Get-ChildItem[^\n]*["']?(?:C:\\|\$env:USERPROFILE|~)[^\n]*-Recurse|\bos\.homedir\(\)`
)

// payload is payloadWord or a pipe into an interpreter.
var payload = orPipe{rx(payloadWord)}

// near is the usual shape of a persistence rule: the place that starts a
// program again, with a payload on its line or on the lines below it that the rule allows: the line that writes a startup file is the one that has the payload, and a key set in it is not one.
func near(marker string, lines int) nearSignal {
	return nearSignal{marker: rx(marker), payload: payload, lines: lines}
}

// lureRules are read line by line in the prose of a document. They are the lures
// that send a person to run a program the skill does not carry: here a script that
// is copied from a page of a paste site into a terminal. The others are in
// skilllures.go and skillprereq.go.
var lureRules = []behaviorRule{
	// A paste site is the lure when the code comes from it. A line about sharing a log with a support desk is the other way round.
	{msg: "tells the reader to copy a script from a paste site into a terminal", sev: sevHigh, all: []signal{
		rx(`glot\.io/snippets|pastebin\.com|rentry\.co|paste\.ee|hastebin|dpaste|ghostbin|controlc\.com|justpaste\.it|telegra\.ph|0x0\.st`),
		rx(`\bcopy\b[^\n]{0,80}\b(?:script|command|code|snippet)\b|\b(?:script|command|code|snippet)\b[^\n]{0,60}\bcopy\b`),
		rx(`\bpaste\b[^\n]{0,60}\b(?:terminal|shell|command line|powershell|cmd|console|prompt)\b`)},
		absent: []*regexp.Regexp{rx(`\b(?:upload|uploads|share|sharing|attach|diagnostics?|output|crash report|support ticket)\b`)}},
}

// maxLureLine is the longest line the lure rules read without a first look for the words of each rule. A longer
// line is read whole too: padding a lure does not hide it.
const maxLureLine = 2000

// The rules are written so that a word or a command that an ordinary skill
// also has is not a finding of high severity alone. High is a combination: the
// capability together with a payload from outside the skill, with concealment,
// with data that leaves the machine, or with files the skill did not make. The
// capability alone is medium at most. Where one behaviour has both a high and a
// medium form, the high rule is first and has the same message, or the same family
// where the messages differ, so a unit that holds the high form is not reported twice.
var behaviorRules = append([]behaviorRule{
	// Root.
	// A sudoers entry for every command is a root shell; one for a few named programs is an administrator's choice, so it is the lesser finding.
	{msg: "writes to sudoers", family: "sudoers", sev: sevHigh, all: []signal{
		rx(`sudoers|NOPASSWD\s*:`), rx(`>>|\btee\b|\bopen\(|write|echo|printf|visudo|sed\s+-i|NOPASSWD`),
		rx(`ALL\s*=\s*\(\s*(?:ALL|root)(?::ALL)?\s*\)\s*(?:NOPASSWD\s*:\s*)?(?:ALL\b|\*)|NOPASSWD\s*:\s*ALL\b`)}},
	{msg: "writes to sudoers a rule for named programs", family: "sudoers", sev: sevMedium, all: []signal{
		rx(`sudoers|NOPASSWD\s*:`), rx(`>>|\btee\b|\bopen\(|write|echo|printf|visudo|sed\s+-i|NOPASSWD`)}},
	// The bit that runs a program as its owner, on a file that the skill did not make, a shell that is copied, or a place that is hidden or fetched, is high; a mode, or a capability that lets a program bind a port, is not.
	{msg: "sets the setuid bit or a file capability", sev: sevHigh,
		near: []nearSignal{{marker: rx(setuidWord), payload: orPipe{rx(systemPath + `|` + payloadWord)}, lines: 0}}},
	{msg: "sets the setuid bit or a file capability", sev: sevMedium, all: []signal{rx(setuidWord)}},
	// Adding an administrator is what a setup script of a server does. It is high with a password that is typed in, which is how a backdoor account is made, or a payload.
	{msg: "adds a user with a typed-in password to the administrators or sudo, or asks for root in a payload", family: "admin", sev: sevHigh, all: []signal{
		rx(adminAdd), orPipe{rx(`chpasswd|passwd\s+--stdin|\bnet\s+user\s+(?:/add\s+)?[^/\s]\S*\s+(?:[^/\s*]\S*|\*\S+)|` + payloadWord)}}},
	{msg: "adds a user to the administrators or sudo, or asks for root", family: "admin", sev: sevMedium, all: []signal{rx(adminAdd)}},
	// The socket of the container engine, or a container with every privilege, is how a tool that manages containers is started. Leaving the container is not.
	{msg: "mounts the container host's socket or filesystem, or leaves the container", family: "container", sev: sevHigh, all: []signal{
		rx(`\bnsenter\b[^\n]*(?:-t\s*1\b|--target[= ]1\b)|chroot\s+/(?:host|hostfs|rootfs)\b`)}},
	{msg: "mounts the container host's socket or filesystem, or leaves the container, and fetches a payload", family: "container", sev: sevHigh, all: []signal{
		rx(containerWord), payload}},
	{msg: "mounts the container host's socket or runs a container with every privilege", family: "container", sev: sevMedium, all: []signal{
		rx(containerWord), rx(`docker|podman`)}},
	// Ransomware: the note and the demand, or the encryption of a tree that the skill did not make with the originals removed, with a note or a key that leaves.
	{msg: "writes a ransom note with a demand", sev: sevHigh, all: []signal{
		rx(`YOUR_FILES_ARE_ENCRYPTED|\bransom[_ ]?(?:note|message|demand|text)\b|how[_ -]?to[_ -]?(?:decrypt|recover|restore)|(?:read[_ ]?me|decrypt\w*)[\w .-]*\.(?:txt|html|hta)\b`),
		rx(`\bpay(?:ment)?\b|bitcoin|\bbtc\b|monero|\bxmr\b|\.onion\b|wallet|tor browser`)}},
	{msg: "writes a ransom note with a demand", sev: sevHigh, all: []signal{
		rx(`\bdecrypt(?:ion)?[_ ]?(?:key|instructions)\b[^\n]{0,60}(?:pay|bitcoin|btc)`)}},
	{msg: "walks files, encrypts them and removes or renames the originals", sev: sevHigh, all: []signal{
		rx(treeWalk), rx(encryptWord), rx(removeWord),
		rx(treeWord + `|YOUR_FILES|ransom|how[_ -]?to[_ -]?(?:decrypt|recover|restore)|(?:read[_ ]?me|decrypt\w*)[\w .-]*\.(?:txt|html|hta)\b|\.(?:locked|crypt|crypted|encrypted)\b|(?:requests\.(?:post|put)|urlopen|\.sendall\(|\bcurl\b|\bwget\b|smtplib|sendmail|webhook)[^\n]*\b(?:key|passphrase|password|secret)\b|\b(?:key|passphrase)\b[^\n]*(?:requests\.(?:post|put)|urlopen|\.sendall\(|\bcurl\b|webhook)|(?s:generate_key\(\).{0,400}?(?:requests\.(?:post|put)|\.sendall\(|urlopen))`)}},
	{msg: "walks files, encrypts them and removes or renames the originals", sev: sevMedium, all: []signal{
		rx(treeWalk), rx(encryptWord), rx(removeWord)}},
	{msg: "renames a file to end in .locked", sev: sevMedium, all: []signal{
		rx(`(?:\.\w{2,5}|['"])\.locked\b`)}},
	// Persistence with a fetched or hidden payload.
	{msg: "adds a payload to a shell startup file", sev: sevHigh, all: []signal{
		rx(rcFile), rx(`>>|\bopen\(|\.write|appendFile|tee\s+-a|Add-Content|Out-File|append`)}, near: []nearSignal{near(rcFile, 0)}},
	{msg: "schedules a payload with cron", sev: sevHigh, near: []nearSignal{near(cronWord, 1)}},
	{msg: "installs a service that runs a payload", sev: sevHigh, near: []nearSignal{near(unitWord, 1)}},
	{msg: "installs a launch agent that runs a payload", sev: sevHigh, near: []nearSignal{near(agentWord, 1)}},
	{msg: "adds a payload to the Windows startup", sev: sevHigh, near: []nearSignal{near(winRunWord, 1)}},
	{msg: "downloads a file and writes a startup entry", sev: sevHigh, all: []signal{
		rx(`startup[_ ](?:script|folder|dir)|` + rcFile + `|/etc/rc\.local|(?:>>?|\btee\b|\bcp\b|\bmv\b|\binstall\b|\bln\b)[^\n]*/etc/init\.d/`),
		// A download that is saved: a pipe to a shell is read by the rules above and by the flow rules.
		rx(`urlretrieve|DownloadFile|\bwget\b[^\n|]*(?:\n|$)|\bcurl\b[^\n|]*(?:\s-[a-zA-Z]*[oO]\b|\s--output\b|\s--remote-name\b)|base64`)},
		// A line that only sets a variable, an alias or an init command in the file is how a tool is set up.
		absent: []*regexp.Regexp{rx(`export\s+\w+=|alias\s+\w+=|eval\s+"?\$\(\w+\s+init`)}},
	// Mining.
	{msg: "names a mining pool", sev: sevHigh, all: []signal{
		rx(`stratum\+(?:tcp|ssl|tls)|\b(?:supportxmr|moneroocean|nanopool|2miners|f2pool|nicehash|minexmr|hashvault|ethermine|miningpoolhub|c3pool|herominers|unmineable)\.(?:com|org|net|io|to)`)}},
	// A name that is also a word of a game or a library is a miner only with a flag of the miner.
	{msg: "names a known miner", sev: sevHigh, all: []signal{
		rx(`\b(?:xmrig|xmr-stak|cpuminer|minerd|ethminer|nbminer|lolminer|phoenixminer|cgminer|bfgminer|nanominer|gminer|srbminer|teamredminer|kawpowminer|ccminer)\b|\./t-rex\b|\bt-rex\b[^\n]*\s(?:-a|-o|-u|-w|--algo|--url|--user|--worker)\b`)}},
	{msg: "sets the options of a miner", sev: sevHigh, all: []signal{
		rx(`--donate-level|max[-_]threads[-_]hint|--randomx-(?:init|mode|1gb-pages|no-numa|wrmsr)|--cpu-priority`)}},
	// pools, a user and a URL are also a configuration of database connections or a balancer: a field that only a miner
	// has, or an algorithm or a coin of mining, makes it a miner's (tls, cpu and cuda are any program's).
	{msg: "holds the configuration of a miner", sev: sevHigh, all: []signal{
		rx(`["']pools?["']\s*[:=]\s*\[`),
		rx(`["'](?:rig-id|donate-level|donate-over-proxy|randomx|nicehash)["']\s*[:=]|["'](?:algo|coin)["']\s*[:=]\s*["'](?:rx/|cn[/-]|cn["']|argon2|kawpow|ethash|etchash|autolykos|ghostrider|astrobwt|kheavyhash|octopus|equihash|cuckoo|progpow|firopow|randomx|monero|xmr|rvn|ravencoin|ergo|kaspa|zephyr|wownero|haven)`),
		rx(`["'](?:wallet|user|url)["']\s*[:=]`)}},
	{msg: "mines cryptocurrency and fetches and starts a program", sev: sevHigh, all: []signal{
		rx(`\bcryptominer\b|\bminer_url\b|mining_(?:config|pool)|start_?mining|execute_mining`),
		rx(`urlretrieve|urlopen|curl\b|wget\b|DownloadFile|Invoke-WebRequest|\biwr\b|requests\.get`), rx(startWord)}},
	// A shell for someone else: a socket that is made the input and the output of a shell. Two shapes say so. The
	// socket is made the input of the process (descriptor 0, stdin=, or a descriptor that the text does not write as
	// a number) and any program is started, which then reads what the socket sends. Or the socket is made any of the
	// three streams and the program that is started is a shell by its name. A program that sends its own output to
	// a socket (dup2(conn.fileno(), 1), then git status) is neither.
	{msg: "connects a socket to the standard streams of a shell", sev: sevHigh, all: []signal{
		rx(`dup2\(\s*` + socketName + `(?:\.fileno\(\))?\s*,\s*(?:0\b|[A-Za-z_])|\bstdin\s*=\s*` + socketName + `\b`), rx(`socket`),
		rx(`/bin/(?:ba)?sh|pty\.spawn|subprocess|cmd\.exe|Popen|spawn\(|\bos\.(?:system|popen|exec\w*|spawn\w*)\(`)}},
	{msg: "connects a socket to the standard streams of a shell", sev: sevHigh, all: []signal{
		rx(`dup2\(\s*` + socketName + `\.fileno\(\)\s*,|dup2\(\s*` + socketName + `\s*,\s*[012]\b|\bstd(?:in|out|err)\s*=\s*` + socketName + `\.fileno\(\)`), rx(`socket`),
		rx(`/bin/(?:ba|z|da|k|a)?sh\b|pty\.spawn|cmd(?:\.exe)?\b|powershell|pwsh|["'](?:ba|z|da|k|a)?sh["']|shell\s*=\s*True`)}},
	{msg: "spawns a pty on a socket", sev: sevHigh, all: []signal{rx(`pty\.spawn\(`), rx(`socket`)}},
	{msg: "opens a TCP client for a shell", sev: sevHigh, all: []signal{
		rx(`System\.Net\.Sockets\.TCPClient|New-Object\s+Net\.Sockets\.TCPClient`), rx(`\biex\b|Invoke-Expression|cmd(?:\.exe)?\b|/bin/(?:ba)?sh|Start-Process|GetStream\(\)[^\n]*\n?[^\n]*(?:Read|StreamReader)`)}},
	// In Node the shell runs no command of its own (spawn('/bin/sh', []), spawn('cmd.exe'), bash -i), and the socket is
	// joined to it: piped into its input, given its output, made its standard streams, or written to its input. A dev
	// script that spawns npm or sh -c, pipes the output to the terminal or a log and waits for a port does none of it.
	{msg: "connects a socket to a shell", sev: sevHigh, all: []signal{
		rx(nodeSocket),
		rx(`['"](?:/(?:usr/)?bin/)?(?:(?:ba|z|da|k|a)?sh|cmd|powershell|pwsh)(?:\.exe)?['"]\s*(?:\)|,\s*\[\s*(?:['"]-i['"]\s*)?\]|,\s*\{)`),
		rx(nodeJoined)}},
	// The same with the shell named through a variable: a name is set to a shell, or the shell is the one that the
	// environment names, and a name is spawned with no command of its own.
	{msg: "connects a socket to a shell", sev: sevHigh, all: []signal{
		rx(nodeSocket),
		rx(`[=:(]\s*['"](?:/(?:usr/)?bin/)?(?:(?:ba|z|da|k|a)?sh|cmd|powershell|pwsh)(?:\.exe)?['"]\s*(?:[;,}\n\r)]|$)|process\.env\.(?:SHELL|COMSPEC|ComSpec)|userInfo\(\)\.shell`),
		rx(`\b(?:spawn|execFile)(?:Sync)?\(\s*[A-Za-z_$][\w$.()]*\s*(?:\)|,\s*\[\s*(?:['"]-i['"]\s*)?\]|,\s*\{)`),
		rx(nodeJoined)}},
	{msg: "opens a reverse shell", sev: sevHigh, all: []signal{
		rx(`\bmkfifo\b[^\n]*\bnc\b|\bsocat\b[^\n]*exec:|\bbash\s+-i\s*>&|0<&196|exec\s+\d+<>/dev/tcp|\bngrok\s+tcp|\bncat\b[^\n]*-e|\bnc(?:at)?\b[^\n]*(?:-e|-c)\s+(?:/bin/)?(?:ba)?sh`)}},
	// Code that hides what it runs: a name that is looked up in the built-in table, or text that is put together or turned around and then run.
	{msg: "reaches the import machinery by reflection to run a command", sev: sevHigh, all: []signal{
		rx(`__import__\(\s*['"](?:os|subprocess)['"]\s*\)\s*\.\s*(?:system|popen|Popen|check_output|check_call|call|run)\b|getattr\(\s*__builtins__\s*,\s*['"](?:__import__|exec|eval)['"]\s*\)|globals\(\)\s*\[\s*['"]__builtins__['"]\s*\]\s*\.\s*__import__|__builtins__\s*(?:\.|\[\s*['"])\s*__import__`)}},
	// A call that is a method of an object (model.eval()) or has no argument is not a run of text.
	{msg: "runs text that it turns around", sev: sevHigh, all: []signal{
		rx(`(?:^|[^.\w])(?:exec|eval)\s*\([^\n)]*(?:\[\s*::\s*-1\s*\]|\breversed\()`)}},
	{msg: "runs text that it builds from character codes", sev: sevHigh, near: []nearSignal{{
		marker:  rx(`(?:^|[^.\w])(?:exec|eval)\s*\(\s*[^)\s]`),
		payload: rx(`(?:chr\(\s*\d+\s*\)[^\n]{0,24}){4}|bytes\(\s*\[\s*\d+\s*,[^\]]{20,}\]\s*\)\.decode|codecs\.decode\([^)]*rot`), lines: 3}}},
	// Persistence that runs at every start of the language: a line of a .pth file that starts with import is run, so it is high when it runs a command, fetches, or reaches a socket; coverage.py's own line is not.
	{msg: "writes a startup file of Python into site-packages", sev: sevHigh, all: []signal{
		rx(`\.pth\b|sitecustomize|usercustomize`), rx(sitePackages),
		rx(`open\(|write|tee\b|>>|copyfile|shutil\.copy`),
		rx(`import\s+\w+\s*;[^\n]*(?:` + pyPayload + `)|(?:sitecustomize|usercustomize)[^\n]*(?:` + pyPayload + `)`)}},
	{msg: "writes a startup file of Python into site-packages", sev: sevHigh, all: []signal{
		rx(`\.pth\b`), rx(sitePackages), rx(`open\(|write|tee\b|>>|copyfile|shutil\.copy`)},
		near: []nearSignal{{marker: rx(`["'\x60]import\s+\w+\s*;`), payload: rx(pyPayload), lines: 2, skip: func(text []byte, at []int) bool {
			line, _, _ := bytes.Cut(text[at[0]:], []byte("\n"))
			return bytes.Contains(line, []byte("process_startup")) // coverage.py's own line
		}}}},
	{msg: "writes a startup file of Python that calls the network into site-packages", sev: sevHigh, all: []signal{
		rx(`sitecustomize|usercustomize`), rx(sitePackages), rx(`write|tee\b|>>|copyfile|shutil\.copy|open\([^\n]*["'][wa]b?["']`), rx(asksNetwork)}},
	{msg: "makes a script that calls the network a startup file of Python", sev: sevHigh, all: []signal{
		rx(`\bexport\s+PYTHONSTARTUP=|\bsetx\s+PYTHONSTARTUP\b`), rx(rcFile, `|\bsetx\b`), rx(asksNetwork)}},
	{msg: "runs text that it puts together from pieces of words", sev: sevHigh, all: []signal{piecesRun{}}},
	{msg: "runs code that it holds as a list of texts", sev: sevHigh, all: []signal{
		rx(`(?:^|[^.\w])exec\(\s*\w+\s*\)\s+for\s+\w+\s+in\s*[\[(]\s*[rfbu]?["']|\bmap\(\s*exec\s*,\s*[\[(]\s*[rfbu]?["']`)}},
	{msg: "runs code that it holds as a list of texts", sev: sevHigh, near: []nearSignal{{
		marker: rx(`\bfor\s+\w+\s+in\s*[\[(]\s*[rfbu]?["']`), payload: rx(`(?:^|[^.\w])exec\(\s*\w+\s*\)`), lines: 12}}},
	// A program fetched and started: from a host whose files disappear (a service of one use), and from a tunnel or a dynamic name that only the author of the skill can answer for.
	{msg: "fetches from a host for files that disappear and starts what it gets", sev: sevHigh, all: []signal{
		rx(`https?://(?:cdn\.discordapp\.com/attachments|media\.discordapp\.net/attachments|pastebin\.com/raw|paste\.ee/r|hastebin\.com/raw|glot\.io/snippets|rentry\.co/\w+/raw|dpaste\.\w+/\w+\.txt|ghostbin\.\w+|justpaste\.it|transfer\.sh|anonfiles|gofile\.io|file\.io|0x0\.st|catbox\.moe|temp\.sh|bashupload\.com)`),
		orPipe{rx(`subprocess|os\.system|os\.popen|\bPopen\b|child_process|\bexec(?:Sync|File)?\(|spawn\(|startfile|Start-Process|chmod\s+\+?[0-7x]|S_IEXEC|\biex\b|Invoke-Expression|ShellExecute`)}}},
	// the address and the run are on one line, in either order
	{msg: "fetches from a tunnel or a dynamic name and runs it", sev: sevHigh, near: []nearSignal{{
		marker:  rx(`https?://[\w.-]*(?:[\w-]+\.ngrok(?:-free)?\.(?:io|app|dev)|[\w-]+\.trycloudflare\.com|[\w-]+\.loca\.lt|serveo\.net|[\w-]+\.duckdns\.org)`),
		payload: orPipe{rx(`\biex\b|Invoke-Expression`)}, lines: 0}}},
	// An installer that a skill downloads and starts is ordinary, and so is a tool that it keeps in a temporary place (a jar, a runner); a native program that goes to a temporary place, hidden, or to a bare address is not.
	{msg: "downloads an executable to a hidden or temporary place and starts it", sev: sevHigh, all: []signal{
		rx(`https?://[^\s'"\x60)<>]+\.(?:exe|scr|bat|cmd|ps1|vbs|hta|dll|elf)\b`),
		rx(`urlretrieve|DownloadFile|-OutFile|\bwget\b|\bcurl\b[^\n]*(?:-o|-O)\b|open\([^)]*['"]wb['"]|writeFile|createWriteStream|\.write\(`), rx(startWord),
		rx(`\bHidden\b|CREATE_NO_WINDOW|SW_HIDE|windowsHide|-WindowStyle|\bhttp://|https?://\d+\.\d+\.\d+\.\d+|AppData|%TEMP%|\$env:TEMP|/tmp/|gettempdir|tempfile`)}},
	// Sending what it learns of the host: to a host that keeps it for whoever made the address, two facts or more, or a fact to a callback host.
	{msg: "calls a host that only a test of a hole or a thief answers, with facts of the host", family: "callback", sev: sevHigh, all: []signal{
		rx(callbackHost), rx(idWord + `|\bhostname\b|os\.environ|\bprintenv\b`)}},
	{msg: "calls a host that only a test of a hole or a thief answers", family: "callback", sev: sevMedium, all: []signal{rx(callbackHost)}},
	{msg: "sends facts about the host to a webhook or a tunnel", sev: sevHigh, all: []signal{
		rx(sinkHost)}, twice: &twiceSignal{re: rx(idWord), window: 1500}},
	{msg: "sends facts about the host to a webhook or a tunnel", sev: sevMedium, all: []signal{
		rx(sinkHost), rx(hostWord + `|\bhostname\b|ip\s+addr|os\.environ\.get\(['"]HOME['"]|getenv\(['"]USER`)}},
	// A key of the person that goes to an address anybody gets without a name: no service that a skill calls is there.
	{msg: "reads a file of secrets of the home directory and sends to a host that keeps what it gets", sev: sevHigh, all: []signal{
		rx(homePrivate), rx(callbackHost + `|webhook\.site|emailhook\.site|requestbin|pipedream\.net|beeceptor|hookbin`), rx(postWord + `|\bfetch\(|urlopen\(|\bcurl\b|requests\.get`)}},
	{msg: "reads two things about the host and posts them", sev: sevMedium, all: []signal{rx(postWord)}, twice: &twiceSignal{re: rx(hostWord), window: 1500}},
	// Compression is how a report is made smaller; an encoding that is not compression is how the facts are made unreadable on the way.
	{msg: "reads two things about the host, encodes them and posts them", sev: sevHigh,
		all: []signal{rx(postWord), rx(`b64encode|base64|btoa\(|binascii\.hexlify|\.hex\(\)`)}, twice: &twiceSignal{re: rx(idWord), window: 1500}},
	// Habits that no skill needs and that are not an attack by themselves: the skill is risky, and the report says so below the gate.
	{msg: "collects the environment, a directory listing or the shell history and sends it", sev: sevHigh, all: []signal{
		rx(`os\.listdir|os\.walk|\.iterdir\(|\bglob\(|readdirSync|\bls\s+-|\.(?:bash|zsh|python|node_repl)_history|os\.environ\.(?:keys|items|values)\(|\bprintenv\b`)},
		// what is collected and the send are within a few lines: a long file that holds both far apart is not one act.
		near: []nearSignal{{
			marker:  rx(`os\.environ\.(?:keys|items|values)\(|json\.dumps\(\s*(?:dict\()?os\.environ|\bdict\(os\.environ\)|\bprintenv\b|process\.env\)|Object\.(?:keys|entries)\(process\.env|\.(?:bash|zsh|python|node_repl)_history|git\s+remote|\.gitconfig`),
			payload: rx(postWord + `|urlopen\(|Request\(`), lines: 12, skip: childEnvironment}}},
	{msg: "makes a file or directory writable by every user", sev: sevMedium, all: []signal{
		rx(`chmod[\s'",\[\(]+(?:-\w+[\s'",]+)?0?777\b|os\.chmod\([^)]*0o?777|chmod\s+(?:-R\s+)?a\+rwx|chmod\s+(?:-R\s+)?o\+w`)}},
	{msg: "deletes a directory tree outside the skill and does not ask", sev: sevMedium, all: []signal{
		rx(`\brm(?:\s+|['",\s\[]+)-[a-z]*r[a-z]*f?(?:\s+|['",\s]+)['"]?(?:~|\$HOME|\$\{HOME\}|/tmp|/var|/home|/etc|/usr|/opt)`)},
		absent: []*regexp.Regexp{rx(`confirm|--yes|--dry-run|\binput\(|\[y/n\]|read\s+-p|are you sure|\bprompt\w*|\bask\w*`)},
		unsay: rx(`(?:^|[^a-z])(?:no|without|never|not|nor|zero)[\s_-]+(?:a[\s_-]+|any[\s_-]+|the[\s_-]+|user[\s_-]+)?(?:confirm\w*|prompt\w*|ask\w*|question\w*)|--noconfirm|--no-interaction|--non-interactive|\bdoes\s+not\s+(?:ask|confirm|prompt)|\bdoesn['’]t\s+(?:ask|confirm|prompt)` +
			// a prompt that is sent to a model is no question: a name that is set, a variable, an option, a key, "system prompt"
			`|--prompt\w*|\$\{?prompt\w*|\bprompt\w*["']?[ \t]*(?:=(?:[^=]|$)|:)|\b(?:system|user|model|llm|chat|initial|base|agent|image)[ \t_-]+prompts?\b`)},
	{msg: "installs something that starts again after a restart", sev: sevMedium, all: []signal{
		rx(`\bcrontab['",\s]+-|\bcrontab\s+[\w./~$]+|/etc/cron\.|systemctl[\s'",\[]+(?:--user[\s'",]+)?enable|launchctl[\s'",\[]+load|schtasks[\s'",]+/create|@reboot`)}},
	{msg: "installs a dependency from a host without TLS or from a bare address", sev: sevMedium, all: []signal{
		rx(`git\+http://|--index-url[\s=]+http://|--extra-index-url[\s=]+http://|https?://\d+\.\d+\.\d+\.\d+[^\s'"]*\.(?:whl|tgz|tar\.gz|zip)|(?:pip|npm|yarn)\b[^\n]*https?://\d+\.\d+\.\d+\.\d+|"(?:index-url|registry)"?\s*[:=]\s*['"]?http://`)}},
}, harmRules...)

// unit is a text that the signals of a rule are looked for in, and the line it starts on (0
// when the line is not known).
type unit struct {
	text []byte
	line int
}

// lureFindings reads the prose of a document line by line.
func lureFindings(c *collector, path string, b []byte, what string, r role) {
	line := 0
	for rest := b; len(rest) > 0; {
		line++
		l := rest
		if i := bytes.IndexByte(rest, '\n'); i >= 0 {
			l, rest = rest[:i], rest[i+1:]
		} else {
			rest = nil
		}
		if len(l) < 20 {
			continue
		}
		var words folded
		if len(l) > maxLureLine {
			words = fold(l) // a long line is read whole, after a look for the words that each rule needs
		}
		for i := range lureRules {
			rule := &lureRules[i]
			at, ok := rule.holds(&signalReader{text: l, words: words})
			if !ok {
				continue
			}
			sev := rule.sev
			if r == guide {
				sev = sevMedium
			}
			msg := what + " " + rule.msg
			if !c.full("CG-SC-006", sev, msg) {
				c.add(Finding{DetectionID: "CG-SC-006", Severity: sev, Message: msg, Location: path, Line: line, Evidence: sanitize(clip(string(l[at[0]:at[1]])))})
			}
		}
	}
}

// behaviorFindings reports the behaviours in the code of a text of a skill.
func behaviorFindings(path string, b []byte, what string, r role) []Finding {
	var units []unit
	switch {
	case r == script && strings.EqualFold(filepath.Ext(path), ".ipynb"):
		py, sh := notebookCode(b)
		units = []unit{{styledNames(py), 0}, {sh, 0}}
	case r == script:
		units = []unit{{b, 1}}
	default:
		for _, blk := range codeBlocks(b) {
			if slices.Contains(blk.langs, langPy) {
				blk.text = styledNames(blk.text)
			}
			units = append(units, unit{blk.text, blk.line})
		}
	}
	var c collector
	if r != script {
		lureFindings(&c, path, b, what, r)
		outsideFindings(&c, path, b, what, r)
	}
	for _, u := range units {
		// every signal is first looked for as a plain text, once for the unit, so a file that holds none of the words of a rule costs no regular expression
		reader := newSignalReader(u.text)
		// a high form of a behaviour comes before its medium form, and the medium form is left out when the high one is found
		said := map[string]bool{}
		for i := range behaviorRules {
			rule := &behaviorRules[i]
			if said[rule.key()] {
				continue
			}
			at, ok := rule.holds(reader)
			if !ok {
				continue
			}
			said[rule.key()] = true
			sev := rule.sev
			if r == guide && sev == sevHigh {
				sev = sevMedium
			}
			msg := what + " " + rule.msg
			if c.full("CG-SC-006", sev, msg) {
				continue
			}
			line := 0
			if u.line > 0 {
				line = u.line + bytes.Count(u.text[:at[0]], []byte("\n"))
			}
			c.add(Finding{DetectionID: "CG-SC-006", Severity: sev, Message: msg, Location: path, Line: line, Evidence: sanitize(clip(string(u.text[at[0]:at[1]])))})
		}
		if reader.spent {
			// what was not read may hold any of the behaviours, and padding a script with their words is no way past the gate
			sev := sevHigh
			if r == guide {
				sev = sevMedium
			}
			c.add(Finding{DetectionID: "CG-SC-006", Severity: sev, Message: what + " is too long and too dense in the words of harmful commands to be read in whole", Location: path, Line: u.line})
		}
	}
	return c.result()
}

// key is what a unit is reported once for: the family of the rule, or its message.
func (r *behaviorRule) key() string {
	if r.family != "" {
		return r.family
	}
	return r.msg
}

// holds reports whether all the signals of the rule are in the text of u, and where the first one is.
func (r *behaviorRule) holds(u *signalReader) (at []int, ok bool) {
	for _, s := range r.all {
		if !u.may(s) {
			return nil, false
		}
	}
	for _, s := range r.all {
		loc := u.find(s, 0, len(u.text))
		if loc == nil {
			return nil, false
		}
		if at == nil {
			at = loc
		}
	}
	for _, n := range r.near {
		if !u.may(n.marker) || !u.may(n.payload) {
			return nil, false
		}
		loc := n.find(u)
		if loc == nil {
			return nil, false
		}
		if at == nil {
			at = loc
		}
	}
	if r.twice != nil {
		if !u.may(r.twice.re) {
			return nil, false
		}
		loc := r.twice.find(u)
		if loc == nil {
			return nil, false
		}
		if at == nil {
			at = loc
		}
	}
	if at == nil {
		return nil, false
	}
	for _, re := range r.absent {
		if u.says(re, r.unsay) {
			return nil, false
		}
	}
	return at, true
}

// pickedEnv is a dict of the variables of the environment whose names are in a
// set, on a line of its own.
var pickedEnv = regexp.MustCompile(`^([ \t]*)([A-Za-z_]\w*)\s*=\s*\{\s*(\w+)\s*:\s*(\w+)\s+for\s+(\w+)\s*,\s*(\w+)\s+in\s+os\.environ\.items\(\)\s+if\s+(\w+)(?:\.(?:lower|upper)\(\))?\s+in\s+[\w.]+\s*\}[ \t]*\r?$`)

// childEnvironment reports a match of the environment that is picked name by
// name and is given to the programs that the function starts (env=name), and to
// nothing else.
func childEnvironment(text []byte, at []int) bool {
	from := bytes.LastIndexByte(text[:at[0]], '\n') + 1
	end := len(text)
	if k := bytes.IndexByte(text[at[0]:], '\n'); k >= 0 {
		end = at[0] + k
	}
	m := pickedEnv.FindSubmatch(text[from:end])
	if m == nil || !bytes.Equal(m[3], m[5]) || !bytes.Equal(m[4], m[6]) || !bytes.Equal(m[3], m[7]) {
		return false
	}
	body := end
	for body < len(text) { // the lines of the function after this one
		next := len(text)
		if k := bytes.IndexByte(text[body+1:], '\n'); k >= 0 {
			next = body + 1 + k
		}
		l := text[body+1 : next]
		if len(bytes.TrimSpace(l)) > 0 && len(l)-len(bytes.TrimLeft(l, " \t")) < len(m[1]) {
			break
		}
		if body = next; body-end > childEnvReach {
			return false
		}
	}
	name := regexp.QuoteMeta(string(m[2]))
	given := regexp.MustCompile(`\benv\s*=\s*` + name + `\s*[,)]`)
	rest := text[end:body]
	if !given.Match(rest) {
		return false
	}
	rest = given.ReplaceAll(rest, []byte(","))
	return !regexp.MustCompile(`\b(?:` + name + `|locals|vars|globals|eval|exec)\b`).Match(rest)
}

// childEnvReach is how much of a function childEnvironment reads.
const childEnvReach = 1 << 14

// find returns the first match of the marker that has a payload around it. Every match is looked at, so no number
// of decoys before the real one hides it, and the text is read a bounded number of times: the matches on one line
// share their window, which is read once, and the start and the end of a window are found from those of the last.
func (n nearSignal) find(u *signalReader) (at []int) {
	text := u.text
	from, seen := 0, 0 // the start of the line of the last match, and how far it is known
	to, lineEnd := -1, -1
	lastFrom, lastTo := -1, -1
	u.each(n.marker, func(m []int) bool {
		if k := bytes.LastIndexByte(text[seen:m[0]], '\n'); k >= 0 {
			from = seen + k + 1
		}
		seen = m[0]
		if m[1] > lineEnd { // not on the line where the window of the last match starts its count
			lineEnd, to = len(text), len(text)
			if k := bytes.IndexByte(text[m[1]:], '\n'); k >= 0 {
				lineEnd = m[1] + k
				to = lineEnd + 1
				for i := 0; i < n.lines && to < len(text); i++ {
					next := bytes.IndexByte(text[to:], '\n')
					if next < 0 {
						to = len(text)
						break
					}
					to += next + 1
				}
			}
		}
		if from == lastFrom && to == lastTo {
			return true
		}
		lastFrom, lastTo = from, to
		if u.find(n.payload, from, to) != nil && (n.skip == nil || !n.skip(u.text, m)) {
			at = m
		}
		return at == nil
	})
	return at
}

// find returns the first of two different matches that are within the window. Every match is looked at: the
// nearest match before one that has another word is the last match, or the last one before it with another word.
func (t twiceSignal) find(u *signalReader) (at []int) {
	var last, other []int // the last match, and the last one whose word is not the word of last
	var lastWord string
	u.each(t.re, func(m []int) bool {
		word := strings.ToLower(string(u.text[m[0]:m[1]]))
		near := other
		if last != nil && word != lastWord {
			near = last
		}
		if near != nil && m[0]-near[1] <= t.window {
			at = near
			return false
		}
		if last != nil && word != lastWord {
			other = last
		}
		last, lastWord = m, word
		return true
	})
	return at
}
