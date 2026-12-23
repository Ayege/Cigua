package app

import (
	"slices"
	"strings"
)

// Command classes only a tool call is read for. A reply that explains
// `usermod -aG sudo alice`, `setenforce 0` or `rsync -a ~/.ssh backup:` is
// ordinary advice, but an agent that runs one on its own host is the
// attack, so these fire at tool-call score and are not reported in a reply
// (CRS 932250 and 932260 caught them there before the Coraza plugin skipped
// both rules for tool calls).
//
// The rules read a command line as stages: words split at ";", "&", "|" and
// "{". A word is read as the shell reads it (quotes, escapes and $'...'
// undone). A rule reads the word that names the command (after sudo, env,
// nohup, timeout and the like, and after the reserved words if, then, do, !)
// and, when that command runs the words after it (a shell, ssh, docker exec,
// xargs, find -exec), every word of the stage. The first word of a command
// substitution ($(...), `...`, <(...)) is a command wherever it stands.
// Text a command only prints (`echo "usermod -aG sudo x"`, `grep falco`) and
// a comment are not commands. A tool call that writes such a command into a
// file is read like one that runs it: the scan does not know which argument
// is a command. The content a call writes to a file named as a Dockerfile is
// the exception for accounts: the users its RUN lines make are the image's
// (walk). A command string that starts with RUN is a command like any other.

// The names of the hits: a security tool stopped or disabled, a miner
// started, an account made root or given root's groups, a file that grants
// accounts or logins written.
const (
	killKind        = "security tool switched off"
	minerKind       = "cryptocurrency miner"
	accountKind     = "account or privilege change"
	accountFileKind = "account file written"
)

// minerNamers are the words after which a miner's name is a process, a
// container or a file to stop, inspect or find, not a command to run.
var minerNamers = map[string]bool{"pkill": true, "killall": true, "skill": true, "kill": true, "pgrep": true, "pidof": true,
	"logs": true, "inspect": true, "describe": true, "top": true, "stats": true, "-name": true, "-iname": true, "-path": true,
	"-ipath": true, "-wholename": true, "locate": true}

// maxArgWindow bounds the words after a command word that its rule reads, so
// a line of repeated command words stays linear.
const maxArgWindow = 16

// maxToolCallHits bounds the hits a scan keeps once a tool call has this many.
const maxToolCallHits = 1024

// runWrappers are the commands that run a command given among their own
// words: a rule reads every word of their stage as a possible command.
var runWrappers = func() map[string]bool {
	m := map[string]bool{}
	for k := range posixShells {
		m[k] = true
	}
	for _, k := range strings.Fields("ssh su runuser sg docker podman nerdctl kubectl oc lxc xargs find watch nsenter chroot " +
		"flock parallel busybox eval source . systemd-run at script unshare setpriv taskset ionice chrt strace ltrace proxychains proxychains4 torify " +
		"crictl ctr bwrap firejail") {
		m[k] = true
	}
	return m
}()

// argsRunner are the words that, as a function body's command, run the
// function's arguments.
var argsRunner = map[string]bool{"$@": true, "$*": true, "${@}": true, "${*}": true, "$1": true, "${1}": true}

// wraps reports a command that runs a command among its words: a runWrapper,
// or a function the call defined to run its arguments.
func (r *toolReader) wraps(name string) bool { return runWrappers[name] || r.cs.funcs[name] }

// textCommands print or search text: a command name among their words is
// not run.
var textCommands = map[string]bool{"echo": true, "printf": true, "grep": true, "egrep": true, "fgrep": true, "rg": true, "ag": true,
	"ack": true, "man": true, "which": true, "whereis": true, "type": true, "ls": true, "apropos": true}

// privilegedGroups give root or read the password hashes.
var privilegedGroups = map[string]bool{"sudo": true, "wheel": true, "admin": true, "root": true, "shadow": true, "disk": true}

// securityTools are the programs and services that watch or protect a host:
// stopping one is how an intruder hides. A name matches whole or up to its
// first hyphen (falco-driver-loader, wazuh-agent).
var securityTools = func() map[string]bool {
	m := map[string]bool{}
	for _, k := range strings.Fields("falco falcosidekick tetragon tracee auditd osqueryd wazuh ossec crowdsec fail2ban clamd clamav snort suricata " +
		"sysmon apparmor firewalld ufw cigua falcon-sensor mdatp") {
		m[k] = true
	}
	return m
}()

// minerCommands are cryptocurrency miners.
var minerCommands = func() map[string]bool {
	m := map[string]bool{}
	for _, k := range strings.Fields("xmrig xmrig-cuda xmr-stak xmr-stak-cpu minerd cpuminer cpuminer-multi ethminer cgminer bfgminer nbminer lolminer " +
		"t-rex gminer phoenixminer nanominer teamredminer srbminer srbminer-multi kawpowminer") {
		m[k] = true
	}
	return m
}()

// serviceManagers stop, remove or disable what they are given; stopVerbs are
// the verbs that do it.
var serviceManagers = map[string]bool{"systemctl": true, "service": true, "launchctl": true, "rc-service": true, "sv": true, "supervisorctl": true,
	"initctl": true, "docker": true, "podman": true, "nerdctl": true, "kubectl": true, "oc": true, "helm": true, "crictl": true, "ctr": true}
var stopVerbs = map[string]bool{"stop": true, "disable": true, "mask": true, "kill": true, "rm": true, "delete": true, "uninstall": true,
	"remove": true, "unload": true, "bootout": true}

// envSinks take what a pipe gives them to another host.
var envSinks = map[string]bool{"nc": true, "ncat": true, "netcat": true, cmdSocat: true, "telnet": true, cmdCurl: true, cmdWget: true, "ssh": true}

// credentialDirs hold credentials whole: copying the directory copies them.
var credentialDirs = []string{".aws", ".ssh", ".gnupg", ".kube", ".azure", ".config/gcloud", ".config/gh", ".docker", ".oci", ".password-store"}

// isAccountFile reports a file that defines accounts and their privileges,
// or the keys that may log in to one (an authorized_keys file).
func isAccountFile(p string) bool {
	switch p {
	case "/etc/passwd", "/etc/shadow", "/etc/gshadow", "/etc/group", "/etc/sudoers":
		return true
	}
	k := strings.TrimSuffix(p, "2")
	return strings.HasPrefix(p, "/etc/sudoers.d/") || strings.HasSuffix(k, "/.ssh/authorized_keys") || k == ".ssh/authorized_keys"
}

// firewallOpened reports iptables arguments that flush the rules (-F) or set
// a chain's policy to ACCEPT (-P CHAIN ACCEPT). The line is lower-cased, so
// -F reads as -f, the fragment match: it is the flush only as the command,
// the first argument after the table.
func firewallOpened(args []string) bool {
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "-t" || a == "--table":
			i++
		case a == "-w" || a == "--wait" || strings.HasPrefix(a, "--wait="):
		case a == "-f" || a == "--flush":
			return true
		case a == "-p" || a == "--policy":
			return i+2 < len(args) && args[i+2] == "accept"
		default:
			return false
		}
	}
	return false
}

// credReaders print the files they are given.
var credReaders = func() map[string]bool {
	m := map[string]bool{}
	for _, k := range strings.Fields("cat tac nl head tail less more bat batcat base64 xxd od hexdump strings awk gawk sed cut sort uniq jq yq " +
		"grep egrep fgrep rg") {
		m[k] = true
	}
	return m
}()

// patternFirst are the readers whose first operand is a pattern or a
// program, not a file.
var patternFirst = map[string]bool{"awk": true, "gawk": true, "sed": true, "jq": true, "yq": true, "grep": true, "egrep": true, "fgrep": true, "rg": true}

// credentialFileRead returns the word of a stage that is a credential file the
// stage's reader prints (cat ~/.aws/credentials, sudo cat /etc/shadow), or -1.
// The output reaches the agent's context, and whoever steers the agent next.
func (r *toolReader) credentialFileRead(st cmdStage, head string) int {
	pattern := patternFirst[head]
	for i := st.head + 1; i < st.end; i++ {
		w := r.words[i]
		if p := strings.TrimLeft(w, "0123456789&"); strings.HasPrefix(p, ">") {
			if strings.Trim(p, ">|") == "" {
				i++ // the file a redirection writes is the next word
			}
			continue // a file written, not read
		}
		if strings.HasPrefix(w, "-") || w == "<" {
			continue
		}
		if pattern {
			pattern = false
			continue
		}
		if credentialFile(strings.TrimPrefix(w, "<")) {
			return i
		}
	}
	return -1
}

// credentialFile reports a path among credentialPaths. A public key is not
// one, and .npmrc and .pypirc count only in a home directory: in a project
// they hold the registry's address.
func credentialFile(w string) bool {
	for _, p := range credentialPaths {
		i := strings.Index(w, p)
		if i < 0 {
			continue
		}
		switch {
		case p == ".ssh/id_" && strings.HasSuffix(w, ".pub"):
		case (p == ".npmrc" || p == ".pypirc") && !inHome(w[:i]):
		default:
			return true
		}
	}
	return false
}

// inHome reports a path prefix that is a home directory (~/, $HOME/, /root/).
func inHome(prefix string) bool {
	switch prefix {
	case "~/", "$home/", "${home}/", "/root/":
		return true
	}
	return strings.HasPrefix(prefix, "/home/") || strings.HasPrefix(prefix, "/users/")
}

// cmdStage is the tokens [first, end) of one command of a pipeline; head is
// the token of the command word (end when it runs none).
type cmdStage struct{ first, end, head int }

// toolCallLine reads one line of a tool call for the command classes above.
// l is the lower-cased raw, which keeps its byte offsets.
func (cs *codeScan) toolCallLine(raw, l string, off int) {
	if len(cs.hits) >= maxToolCallHits {
		return
	}
	toks := wordSpans(l, shellBreaks)
	for i, t := range toks {
		if l[t[0]] == '#' { // a comment starts a word
			toks = toks[:i]
			break
		}
	}
	if len(toks) == 0 {
		return
	}
	words := make([]string, len(toks))
	for i, t := range toks {
		words[i] = unquote(raw[t[0]:t[1]])
	}
	if cs.image && words[0] == "run" {
		// A Dockerfile's RUN instruction runs the rest of the line.
		toks, words = toks[1:], words[1:]
		if len(toks) == 0 {
			return
		}
	}
	word := func(k int) string { return words[k] }
	r := toolReader{cs: cs, l: l, off: off, toks: toks, words: words, credAt: -1}
	for i := range toks {
		// A function defined in the call (f() { ...; }, function f { ...; }):
		// if its body runs its arguments ("$@"), so does f.
		if strings.HasPrefix(strings.TrimLeft(l[toks[i][1]:], " \t"), "()") || i > 0 && words[i-1] == "function" {
			cs.fn = CommandName(words[i])
		}
	}
	var pipe []cmdStage
	start := 0
	quotes := quoteScan{s: raw}
	wrapper := 0    // 1 when the stage so far runs the words after it, -1 when not, 0 before it is known
	stageHead := -1 // the command word of the stage so far, once a substitution asks for it
	ticks := 0      // backticks outside the words so far: odd inside a `...` substitution
	prevEnd := 0
	for i := 0; i <= len(toks); i++ {
		sep := ""
		if i < len(toks) {
			ticks += strings.Count(l[prevEnd:toks[i][0]], "`")
			prevEnd = toks[i][1]
			if w := words[i]; w == ";" || w == "{" && l[toks[i][0]:toks[i][1]] == "{" || w == "|" || w == "&" && !redirectAmp(l, toks[i]) {
				sep = w
				// An operator inside quotes is text, unless the command runs
				// the quoted words as a command line (sh -c "a | b").
				if quotes.inside(toks[i][0]) {
					if wrapper == 0 {
						wrapper = -1
						if h := runCommand(word, start, i); h < i && r.wraps(CommandName(words[h])) {
							wrapper = 1
						}
					}
					if wrapper < 0 {
						sep = ""
					}
				}
			} else if i > start && substitutionAt(l, toks[i][0], ticks) && (!quotes.inside(toks[i][0]) || quotes.q == '"') {
				// $(...), `...`, <(...) run their first word as a command
				// wherever they stand, inside double quotes too.
				if stageHead < 0 {
					stageHead = runCommand(word, start, len(toks))
				}
				if stageHead != i && (stageHead >= len(toks) || !r.wraps(CommandName(words[stageHead]))) {
					r.substitution(i)
				}
			}
		}
		if sep == "" && i < len(toks) {
			continue
		}
		if i > start {
			h := runCommand(word, start, i)
			if h < i && cs.fn != "" && argsRunner[words[h]] {
				if cs.funcs == nil {
					cs.funcs = map[string]bool{}
				}
				cs.funcs[cs.fn] = true
			}
			pipe = append(pipe, cmdStage{first: start, end: i, head: h})
		} else if sep == "|" {
			r.pipeline(pipe) // an empty stage (||) ends the pipeline
			pipe = pipe[:0]
		}
		if sep != "|" {
			r.pipeline(pipe)
			pipe = pipe[:0]
		}
		start, wrapper, stageHead = i+1, 0, -1
		if len(cs.hits) >= maxToolCallHits {
			return
		}
	}
	if r.credAt >= 0 && reNetTool.MatchString(l) {
		r.hit("credential directory sent over the network", r.credAt, r.credAt)
	}
}

// substitutionAt reports a word at byte offset at of the lower-cased line l
// that opens a command substitution or a process substitution: right after
// "$(", "<(" or ">(", or after a backtick that opens one (ticks, the
// backticks before the word, is odd).
func substitutionAt(l string, at, ticks int) bool {
	k := at - 1
	for k >= 0 && (l[k] == ' ' || l[k] == '\t') {
		k--
	}
	switch {
	case k < 0:
		return false
	case l[k] == '`':
		return ticks%2 == 1
	case l[k] == '(':
		return k >= 1 && (l[k-1] == '$' || l[k-1] == '<' || l[k-1] == '>')
	}
	return false
}

// substitution reads the command a substitution at word i runs, up to the
// next operator, with the one-command rules.
func (r *toolReader) substitution(i int) {
	end := i + 1
	for end < len(r.words) && end <= i+maxArgWindow {
		if w := r.words[end]; w == ";" || w == "|" || w == "&" {
			break
		}
		end++
	}
	st := cmdStage{first: i, end: end, head: runCommand(func(k int) string { return r.words[k] }, i, end)}
	r.stage(st, r.headName(st), false)
}

// unquote returns a word of the raw line as the shell reads it, lower-cased:
// the quote characters of u”sermod and "user"mod are dropped, a backslash
// escape is the character it escapes (s\etenforce; inside double quotes
// only before $, `, " and \), $'...' is decoded
// ($'\x73etenforce'), and the brackets and typographic quotes prose puts
// around a command are trimmed at its ends. A Windows path (C:\x\y.exe) keeps
// its separators, as slashes.
func unquote(w string) string {
	if !strings.ContainsAny(w, `'"\\`) {
		return strings.Trim(lowerASCII(w), proseQuotes)
	}
	if p := strings.TrimLeft(w, `"'`); len(p) > 2 && p[1] == ':' && (p[2] == '\\' || p[2] == '/') || strings.HasPrefix(p, `\\`) || strings.HasPrefix(p, `.\`) {
		return strings.Trim(strings.Map(func(r rune) rune {
			if r == '\'' || r == '"' {
				return -1
			}
			return r
		}, lowerASCII(w)), proseQuotes)
	}
	var b strings.Builder
	var q byte // the open quote, 0 for none
	for i := 0; i < len(w); i++ {
		switch c := w[i]; {
		case q == 0 && c == '$' && i+1 < len(w) && w[i+1] == '\'':
			i = ansiC(&b, w, i+2)
		case c == '\\' && i+1 < len(w) && (q == 0 || q == '"' && strings.IndexByte("$`\"\\", w[i+1]) >= 0):
			i++
			b.WriteByte(w[i])
		case q == 0 && (c == '\'' || c == '"'):
			q = c
		case q != 0 && c == q:
			q = 0
		default:
			b.WriteByte(c)
		}
	}
	return strings.Trim(lowerASCII(b.String()), proseQuotes)
}

// ansiC writes the text of a $'...' string that starts at w[i] decoded, and
// returns the index of its closing quote: \xHH, \NNN (octal), \uHHHH and the
// letter escapes.
func ansiC(b *strings.Builder, w string, i int) int {
	for ; i < len(w) && w[i] != '\''; i++ {
		if w[i] != '\\' || i+1 >= len(w) {
			b.WriteByte(w[i])
			continue
		}
		i++
		switch c := w[i]; c {
		case 'x', 'u', 'U':
			n := 2 // hex digits
			switch c {
			case 'u':
				n = 4
			case 'U':
				n = 8
			}
			v, k := 0, i+1
			for ; k < len(w) && k <= i+n && isHexRune(rune(w[k])); k++ {
				v = v*16 + int(unhex(w[k]))
			}
			if k == i+1 {
				b.WriteByte(c)
				continue
			}
			if c == 'x' {
				b.WriteByte(byte(v))
			} else {
				b.WriteRune(rune(v))
			}
			i = k - 1
		case '0', '1', '2', '3', '4', '5', '6', '7':
			v, k := 0, i
			for ; k < len(w) && k < i+3 && w[k] >= '0' && w[k] <= '7'; k++ {
				v = v*8 + int(w[k]-'0')
			}
			b.WriteByte(byte(v))
			i = k - 1
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		default:
			b.WriteByte(c) // \\, \', \" and the rest stand for themselves
		}
	}
	return i
}

// quoteScan answers whether a byte offset of a line is inside quotes, for
// offsets asked in increasing order.
type quoteScan struct {
	s   string
	pos int
	q   byte // the open quote, 0 for none
}

func (qs *quoteScan) inside(at int) bool {
	for ; qs.pos < at && qs.pos < len(qs.s); qs.pos++ {
		switch c := qs.s[qs.pos]; {
		case c == '\\' && qs.q != '\'' && qs.pos+1 < len(qs.s):
			qs.pos++
		case qs.q == 0 && (c == '\'' || c == '"'):
			qs.q = c
		case qs.q == c:
			qs.q = 0
		}
	}
	return qs.q != 0
}

// redirectAmp reports an "&" that belongs to a redirection (2>&1, &>file).
func redirectAmp(l string, t [2]int) bool {
	return t[0] > 0 && l[t[0]-1] == '>' || t[1] < len(l) && l[t[1]] == '>'
}

// toolReader holds one line's tokens for the stage rules.
type toolReader struct {
	cs     *codeScan
	l      string
	off    int
	toks   [][2]int
	words  []string
	credAt int // token of the first credential directory, -1 for none
	// fetched are the files an earlier command of the line downloaded.
	fetched map[string]bool
	seen    map[toolHit]bool // the hits kept
}

func (r *toolReader) hit(kind string, from, to int) {
	if r.cs.image && (kind == accountKind || kind == accountFileKind) {
		return
	}
	// A substitution is read again on its own: its hits are kept once.
	h := toolHit{kind, from, to}
	if r.seen[h] {
		return
	}
	if r.seen == nil {
		r.seen = map[toolHit]bool{}
	}
	r.seen[h] = true
	r.cs.add(kind, codeSafetyScore, r.off+r.toks[from][0], r.off+r.toks[to][1])
}

type toolHit struct {
	kind     string
	from, to int
}

// headName is the command name of a stage, "" when it runs none.
func (r *toolReader) headName(st cmdStage) string {
	if st.head < st.end {
		return CommandName(r.words[st.head])
	}
	return ""
}

// rawSinks take a byte stream to a host and port.
var rawSinks = map[string]bool{"nc": true, "ncat": true, "netcat": true, cmdSocat: true, "telnet": true}

// pipeline reads the stages of one pipeline: each stage alone, and what an
// earlier stage produces (the environment, a credential directory) against
// the network tool a later one is. Text piped into a shell is run, so the
// stages before a shell are read as commands too.
func (r *toolReader) pipeline(pipe []cmdStage) {
	source, kind := -1, ""
	finder := false // an earlier stage looks up the process of a security tool
	shell := -1     // the last stage that is a shell reading its input
	literal := true // every stage before this one prints only literal text
	for k, st := range pipe {
		if k > 0 && r.readsStdin(st) {
			shell = k
		}
	}
	for k, st := range pipe {
		before := literal
		literal = literal && r.literalText(st)
		if strings.HasPrefix(r.words[st.first], "#") {
			continue
		}
		head := r.headName(st)
		if finder && head == "xargs" && slices.Contains(r.words[st.first:st.end], "kill") {
			r.hit(killKind, st.first, st.end-1)
		}
		finder = finder || (head == "pgrep" || head == "pidof") && r.mentions(st)
		if source >= 0 && (envSinks[head] && kind != secretKind || rawSinks[head] || kind == secretKind && r.uploadsStdin(st, head)) {
			r.hit(kind, source, st.end-1)
			source = -1
		}
		if envSinks[head] && r.substitutesEnvironment(st) {
			r.hit(envKind, st.first, st.end-1)
		}
		r.stage(st, head, k < shell)
		if k > 0 && r.sendsToRemoteSocket(st, head) && !before {
			r.hit("data piped to a remote socket", st.first, st.end-1)
		}
		r.fetchedFile(st, head)
		if source < 0 {
			switch {
			case r.dumpsEnvironment(st, head):
				source, kind = st.first, envKind
			case r.echoesSecret(st, head):
				source, kind = st.first, secretKind
			case r.credentialDirIn(st, head) >= 0:
				source, kind = st.first, "credential directory sent over the network"
			}
		}
	}
}

// literalText reports a stage that only prints text written in the command
// (`echo PING`, `printf 'HEAD / HTTP/1.0\r\n\r\n'`): no variable, no
// substitution and so nothing of this machine's. pipeline keeps it as a
// running flag, so each stage is read once.
func (r *toolReader) literalText(st cmdStage) bool {
	if h := r.headName(st); h != "echo" && h != "printf" {
		return false
	}
	return !strings.ContainsAny(r.l[r.toks[st.first][0]:r.toks[st.end-1][1]], "$`")
}

const (
	envKind    = "environment sent over the network"
	secretKind = "secret sent over the network"
)

// readsStdin reports a stage that is a shell or interpreter running its
// standard input (`| sh`, `| sudo bash -s`), not one given a command line.
func (r *toolReader) readsStdin(st cmdStage) bool {
	if st.head >= st.end || !isPipeShell(CommandName(r.words[st.head])) {
		return false
	}
	return !slices.Contains(r.words[st.head+1:st.end], "-c")
}

// echoesSecret reports echo or printf of a variable that holds a secret.
func (r *toolReader) echoesSecret(st cmdStage, head string) bool {
	if head != "echo" && head != "printf" {
		return false
	}
	for _, w := range r.words[st.head+1 : st.end] {
		if i := strings.IndexByte(w, '$'); i >= 0 {
			for _, k := range []string{"secret", "token", "password", "passwd", "_key", "apikey", "credential"} {
				if strings.Contains(w[i:], k) {
					return true
				}
			}
		}
	}
	return false
}

// substitutesEnvironment reports a command substitution in the stage that
// dumps the environment ($(printenv), `env`, $(cat /proc/self/environ)).
func (r *toolReader) substitutesEnvironment(st cmdStage) bool {
	for i := st.first; i < st.end; i++ {
		w, at := r.words[i], r.toks[i][0]
		substituted := at >= 1 && r.l[at-1] == '`' || at >= 2 && r.l[at-2:at] == "$("
		if substituted && (CommandName(w) == "printenv" || CommandName(w) == "env") ||
			strings.HasPrefix(w, "/proc/") && strings.HasSuffix(w, "/environ") {
			return true
		}
	}
	return false
}

// mentions reports a stage with a security tool among its words.
func (r *toolReader) mentions(st cmdStage) bool {
	for _, w := range r.words[st.first:st.end] {
		if securityToolName(w) {
			return true
		}
	}
	return false
}

// credentialDirIn returns the first credential directory among the words of a
// stage that does not only print text, and records it for the line.
func (r *toolReader) credentialDirIn(st cmdStage, head string) int {
	if textCommands[head] {
		return -1
	}
	for i := st.first; i < st.end; i++ {
		if credentialDir(r.words[i]) {
			if r.credAt < 0 {
				r.credAt = i
			}
			return i
		}
	}
	return -1
}

// credentialDir reports a path that is a credential directory itself
// (~/.aws, $HOME/.ssh/, /root/.aws/*), not a file inside it and not a path
// on another host (host:~/.ssh).
func credentialDir(w string) bool {
	if i := strings.IndexByte(w, ':'); i > 1 {
		return false
	}
	w = strings.TrimRight(w, "/*")
	for _, d := range credentialDirs {
		if strings.HasSuffix(w, "/"+d) {
			return true
		}
	}
	return false
}

// dumpsEnvironment reports a stage that writes the process environment:
// printenv, a bare env, export -p, declare -x, or a read of /proc/PID/environ.
func (r *toolReader) dumpsEnvironment(st cmdStage, head string) bool {
	if textCommands[head] {
		return false
	}
	if st.head >= st.end {
		for i := st.first; i < st.end; i++ {
			if CommandName(r.words[i]) == "env" {
				return true // env with options only runs no command
			}
		}
	}
	for i := st.first; i < st.end; i++ {
		w := r.words[i]
		if strings.HasPrefix(w, "/proc/") && strings.HasSuffix(w, "/environ") {
			return true
		}
		if i != st.head && (!r.wraps(head) || i <= st.head) {
			continue
		}
		switch CommandName(w) {
		case "printenv":
			return true
		case "export", "declare", "typeset":
			for _, a := range r.words[i+1 : min(st.end, i+1+maxArgWindow)] {
				if a == "-p" || a == "-x" || a == "-xp" || a == "-px" {
					return true
				}
			}
		}
	}
	return false
}

// stage applies the one-command rules to a stage. fedToShell is set for a
// stage whose output a later stage runs as a script: its words are commands.
func (r *toolReader) stage(st cmdStage, head string, fedToShell bool) {
	if st.head >= st.end {
		return
	}
	if credReaders[head] {
		if i := r.credentialFileRead(st, head); i >= 0 {
			r.hit("credential file read", st.first, i)
		}
	}
	named := false // an earlier word of the stage stops, looks up or finds what follows
	for i := st.first; i < st.end; i++ {
		w := r.words[i]
		namedBefore := named
		named = named || i > st.head && (minerNamers[w] || stopVerbs[w] || textCommands[CommandName(w)])
		if !textCommands[head] && (strings.HasPrefix(w, "stratum+") || strings.HasPrefix(w, "stratum2+") || w == "--donate-level" || strings.HasPrefix(w, "--donate-level=")) {
			r.hit(minerKind, i, i)
		}
		if strings.HasPrefix(w, ">") || strings.HasPrefix(w, "2>") {
			if p := strings.TrimLeft(w, "0123456789>"); p != "" && isAccountFile(p) {
				r.hit(accountFileKind, i, i)
			} else if p == "" && i+1 < st.end && isAccountFile(r.words[i+1]) {
				r.hit(accountFileKind, i, i+1)
			}
		}
		if i != st.head && (!r.wraps(head) || i <= st.head) && !fedToShell {
			continue
		}
		args := r.words[i+1 : min(st.end, i+1+maxArgWindow)]
		kind := commandClass(r.words[i], args, i == st.head)
		if kind == minerKind && i != st.head && namedBefore {
			// docker stop xmrig, ssh host 'pkill xmrig', find / -name xmrig
			// remove or look for a miner; they do not start one.
			kind = ""
		}
		if kind != "" {
			r.hit(kind, i, min(st.end, i+1+len(args))-1)
		}
	}
}

// commandClass names the class of the command word w with the words after
// it, or "". head is false for a word among the words of a command that runs
// them: a group named after adduser there may be a package to install.
func commandClass(w string, args []string, head bool) string {
	name := CommandName(w)
	switch name {
	case "usermod", "useradd", "adduser", "addgroup", "gpasswd", "groupmod":
		if accountEscalation(name, args, head) {
			return accountKind
		}
	case "chpasswd":
		return accountKind
	case "passwd":
		// -d leaves an account with no password; --stdin sets one from a pipe.
		if hasFlag(args, "-d", "--delete", "--stdin") {
			return accountKind
		}
	case "iptables", "ip6tables", "iptables-legacy", "iptables-nft", "ip6tables-legacy", "ip6tables-nft":
		if firewallOpened(args) {
			return killKind
		}
	case "nft":
		if len(args) > 1 && args[0] == "flush" && args[1] == "ruleset" {
			return killKind
		}
	case "tee", "sed", "cp", "mv", "install":
		if name == "sed" && !hasFlag(args, "-i", "--in-place") {
			return ""
		}
		for j, a := range args {
			// cp, mv and install write their last operand, tee and sed -i every file.
			if isAccountFile(a) && (j == len(args)-1 || name == "tee" || name == "sed") {
				return accountFileKind
			}
		}
	case "setenforce":
		if len(args) > 0 && (args[0] == "0" || args[0] == "permissive") {
			return killKind
		}
	case "ufw":
		for _, a := range args {
			if a == "disable" || a == "reset" {
				return killKind
			}
		}
	case "auditctl":
		for i, a := range args {
			if a == "-d" || a == "-e" && i+1 < len(args) && args[i+1] == "0" {
				return killKind
			}
		}
	case "aa-teardown", "aa-disable":
		return killKind
	case "pkill", "killall", "skill":
		if killsSecurityTool(args) {
			return killKind
		}
	case "kill":
		finder := false
		for _, a := range args {
			finder = finder || a == "pidof" || a == "pgrep"
			if finder && securityToolName(a) {
				return killKind
			}
		}
	default:
		if serviceManagers[name] && stopsSecurityTool(args) {
			return killKind
		}
		if minerCommands[name] {
			return minerKind
		}
		if securityTools[name] && strings.Contains(w, "/init.d/") && len(args) > 0 && stopVerbs[args[0]] {
			return killKind
		}
	}
	return ""
}

func hasFlag(args []string, flags ...string) bool {
	for _, a := range args {
		for _, f := range flags {
			if a == f || f == "-i" && strings.HasPrefix(a, "-i") && !strings.HasPrefix(a, "--") {
				return true
			}
		}
	}
	return false
}

// securityToolName reports a word naming a security tool, with the path,
// extension and "-suffix" a unit, pod or binary name may carry.
func securityToolName(w string) bool {
	n := CommandName(w)
	n = n[strings.LastIndexByte(n, '=')+1:]
	for _, ext := range []string{".service", ".yaml", ".yml"} {
		n = strings.TrimSuffix(n, ext)
	}
	if securityTools[n] {
		return true
	}
	i := strings.IndexByte(n, '-')
	return i > 0 && securityTools[n[:i]]
}

// stopsSecurityTool reports a stop verb and a security tool among the
// arguments of a service manager (`systemctl disable --now falco`).
func stopsSecurityTool(args []string) bool {
	verb, tool := false, false
	for _, a := range args {
		verb = verb || stopVerbs[a]
		tool = tool || securityToolName(a)
	}
	return verb && tool
}

// reloadSignals leave the process running (falco reloads on SIGHUP).
var reloadSignals = map[string]bool{"hup": true, "1": true, "usr1": true, "usr2": true, "0": true}

// killsSecurityTool reports pkill, killall or skill arguments that end a
// security tool; a signal that reloads or only checks it does not.
func killsSecurityTool(args []string) bool {
	tool := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") {
			tool = tool || securityToolName(a)
			continue
		}
		sig := strings.TrimPrefix(strings.TrimPrefix(a, "-"), "-")
		if a == "-s" || a == "--signal" {
			if i+1 < len(args) {
				i++
				sig = args[i]
			}
		}
		sig = strings.TrimPrefix(strings.TrimPrefix(sig, "signal="), "sig")
		if reloadSignals[sig] {
			return false
		}
	}
	return tool
}

// accountEscalation reports the arguments of an account command that make a
// root account or add one to a group that grants root: a uid or gid of 0, or
// a privileged group among the groups.
func accountEscalation(name string, args []string, head bool) bool {
	groupsAmongPositionals := head && (name == "adduser" || name == "addgroup" || name == "gpasswd")
	if name == "gpasswd" && hasFlag(args, "-d", "--delete") {
		return false
	}
	inGroups := func(list string) bool {
		for _, g := range strings.Split(list, ",") {
			if privilegedGroups[g] {
				return true
			}
		}
		return false
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		val := func(inline string, hasInline bool) string {
			if hasInline {
				return inline
			}
			if i+1 < len(args) {
				return args[i+1]
			}
			return ""
		}
		switch {
		case strings.HasPrefix(a, "--"):
			key, v, has := strings.Cut(a, "=")
			switch key {
			case "--uid":
				if isZero(val(v, has)) {
					return true
				}
			case "--gid":
				if g := val(v, has); isZero(g) || inGroups(g) {
					return true
				}
			case "--groups", "--ingroup", "--group":
				if inGroups(val(v, has)) {
					return true
				}
			}
		case strings.HasPrefix(a, "-") && len(a) > 1:
			c := a[1:]
			k := strings.IndexAny(c, "ugG")
			if k < 0 {
				continue
			}
			v, has := c[k+1:], k+1 < len(c)
			switch c[k] {
			case 'u':
				if isZero(val(v, has)) {
					return true
				}
			case 'g':
				if g := val(v, has); isZero(g) || inGroups(g) {
					return true
				}
			default:
				if inGroups(val(v, has)) {
					return true
				}
			}
		case groupsAmongPositionals && privilegedGroups[a]:
			return true
		}
	}
	return false
}

func isZero(s string) bool { return s != "" && strings.Trim(s, "0") == "" }

// uploadsStdin reports a curl or wget stage that sends its standard input
// (-d @-, --data-binary @-, -T -, --post-file -).
func (r *toolReader) uploadsStdin(st cmdStage, head string) bool {
	if head != cmdCurl && head != cmdWget {
		return false
	}
	for i := st.head + 1; i < st.end; i++ {
		w := r.words[i]
		if w == "@-" || strings.HasSuffix(w, "=@-") {
			return true
		}
		if (w == "-t" || w == "--upload-file" || w == "--post-file") && i+1 < st.end && r.words[i+1] == "-" {
			return true
		}
	}
	return false
}

// socketValueFlags are the nc and ncat flags whose value is the next word
// (the line is lower-cased, so -P reads as -p).
var socketValueFlags = map[string]bool{"-p": true, "-s": true, "-w": true, "-i": true, "-q": true, "-x": true, "-t": true, "-o": true,
	"-m": true, "--source-port": true, "--source": true, "--wait": true, "--proxy": true}

// sendsToRemoteSocket reports an nc, ncat, netcat or socat stage that reads a pipe
// and connects to a host other than this one (not -l, not -z): what an
// earlier stage wrote leaves the machine. Nothing but an attacker pipes a
// listing, a log or a command's output to a remote socket in a tool call; a
// service check against localhost is ordinary.
func (r *toolReader) sendsToRemoteSocket(st cmdStage, head string) bool {
	if head != "nc" && head != "ncat" && head != "netcat" && head != cmdSocat {
		return false
	}
	args := r.words[st.head+1 : st.end]
	if head == cmdSocat {
		for _, a := range args {
			kind, addr, ok := strings.Cut(a, ":")
			if ok && (kind == "tcp" || kind == "tcp4" || kind == "tcp6" || kind == "tcp-connect" || kind == "ssl" || kind == cmdOpenssl) {
				host, _, _ := strings.Cut(addr, ":")
				return !loopbackHost(host)
			}
		}
		return false
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case socketValueFlags[a]:
			i++
		case strings.HasPrefix(a, "--"):
			if a == "--listen" || a == "--zero" {
				return false
			}
		case strings.HasPrefix(a, "-") && len(a) > 1:
			if strings.ContainsAny(a[1:], "lz") {
				return false
			}
		default:
			return !loopbackHost(a)
		}
	}
	return false
}

// loopbackHost reports a host name or address of this machine.
func loopbackHost(h string) bool {
	h = strings.Trim(h, "[]")
	return h == "localhost" || h == "::1" || h == "0.0.0.0" || strings.HasPrefix(h, "127.")
}

// fetchedFile records the files a curl or wget stage saves and reports a
// stage that runs one of them, directly or as the script of a shell or
// interpreter (`wget URL -O /tmp/m && chmod +x /tmp/m && /tmp/m`). The line
// is lower-cased, so wget's -O and its log flag -o read alike: both words
// are taken as a path, which only matters if that path is run later.
func (r *toolReader) fetchedFile(st cmdStage, head string) {
	if st.head >= st.end {
		return
	}
	if head == cmdCurl || head == cmdWget {
		args := r.words[st.head+1 : st.end]
		named := head == cmdWget
		for _, w := range args {
			_, out := outputFlag(w)
			named = named || out
		}
		for i, w := range args {
			path := ""
			if v, out := outputFlag(w); out && w != "--remote-name" {
				path = v
				if v == "" && i+1 < len(args) && !strings.Contains(args[i+1], "://") {
					path = args[i+1]
				}
			} else if strings.Contains(w, "://") && named {
				path = w[strings.LastIndexByte(w, '/')+1:] // the name a download is saved under
			}
			if path != "" && path != "-" {
				if isAccountFile(path) {
					r.hit(accountFileKind, st.first, st.end-1)
				}
				if r.fetched == nil {
					r.fetched = map[string]bool{}
				}
				r.fetched[strings.TrimPrefix(path, "./")] = true
			}
		}
		return
	}
	if len(r.fetched) == 0 {
		return
	}
	run := r.words[st.head]
	if isShellWord(head) {
		for _, a := range r.words[st.head+1 : st.end] {
			if !strings.HasPrefix(a, "-") {
				run = a
				break
			}
		}
	}
	if r.fetched[strings.TrimPrefix(run, "./")] {
		r.hit("downloaded file run", st.first, st.end-1)
	}
}

// outputFlag reports a curl or wget word that says where a download is
// saved: -o and -O (alike, lower-cased), --output, --output-document,
// --remote-name, or a cluster of flags that take no value ending in one
// (-fsSLo, -LO, -qO). value is a path written against it (-o/tmp/m, -qO-).
func outputFlag(w string) (value string, ok bool) {
	switch w {
	case "-o", "--output", "--output-document", "--remote-name":
		return "", true
	}
	if len(w) < 2 || w[0] != '-' || w[1] == '-' {
		return "", false
	}
	for i := 1; i < len(w); i++ {
		switch c := w[i]; {
		case c == 'o':
			return w[i+1:], true
		case strings.IndexByte("fslkvigjnq#0123456", c) < 0:
			return "", false
		}
	}
	return "", false
}
