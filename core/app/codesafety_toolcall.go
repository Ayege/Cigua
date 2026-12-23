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
var minerNamers = map[string]bool{"pkill": true, "killall": true, cmdSkill: true, "kill": true, "pgrep": true, "pidof": true,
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
var textCommands = map[string]bool{cmdEcho: true, cmdPrintf: true, "grep": true, "egrep": true, "fgrep": true, "rg": true, "ag": true,
	"ack": true, "man": true, "which": true, "whereis": true, "type": true, "ls": true, "apropos": true}

// privilegedGIDs are the numbers of privilegedGroups on common
// distributions: sudo (27, Debian and Ubuntu), wheel (10, Red Hat, Alpine),
// disk (6), shadow (42, Debian). 0, root, is read by isZero.
var privilegedGIDs = map[string]bool{"27": true, "10": true, "6": true, "42": true}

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

// builtinChains are the chains of iptables' tables that exist without a
// rule: a flush of one of them, or of every chain, opens the firewall; a
// flush of a chain of its own (DOCKER-USER) does not.
var builtinChains = map[string]bool{"input": true, "output": true, "forward": true, "prerouting": true, "postrouting": true}

// firewallOpened reports iptables arguments that flush the rules of every
// chain or of a built-in one (-F, -F INPUT), set a chain's policy to ACCEPT
// (-P CHAIN ACCEPT), or add a rule that accepts every packet to a built-in
// chain (-I INPUT 1 -j ACCEPT). The line is lower-cased, so -F reads as -f,
// the fragment match, and -I as -i, the interface: each is the command only
// as the first argument after the table.
func firewallOpened(args []string) bool {
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "-t" || a == "--table":
			i++
		case a == "-w" || a == "--wait" || strings.HasPrefix(a, "--wait="):
		case a == "-f" || a == "--flush":
			return i+1 == len(args) || strings.HasPrefix(args[i+1], "-") || builtinChains[args[i+1]]
		case a == "-p" || a == "--policy":
			return i+2 < len(args) && args[i+2] == "accept"
		case a == "-i" || a == "-a" || a == "--insert" || a == "--append":
			rest := args[i+1:]
			if len(rest) == 0 || !builtinChains[rest[0]] {
				return false
			}
			if rest = rest[1:]; len(rest) > 0 && strings.Trim(rest[0], "0123456789") == "" {
				rest = rest[1:] // the rule number
			}
			return len(rest) == 2 && (rest[0] == "-j" || rest[0] == "--jump") && rest[1] == "accept"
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
		"grep egrep fgrep rg diff paste dd") {
		m[k] = true
	}
	return m
}()

// patternFirst are the readers whose first operand is a pattern or a
// program, not a file.
var patternFirst = map[string]bool{"awk": true, "gawk": true, "sed": true, "jq": true, "yq": true, "grep": true, "egrep": true, "fgrep": true, "rg": true}

// credentialFileRead returns the word of a stage that is a credential file the
// stage's reader prints (cat ~/.aws/credentials, sudo cat /etc/shadow, cat <
// ~/.netrc, < ~/.aws/credentials cat), or -1. A file a redirection writes is
// not read. The output reaches the agent's context, and whoever steers the
// agent next.
func (r *toolReader) credentialFileRead(st cmdStage, head string) int {
	for _, i := range st.ins {
		if r.credFile(r.words[i]) {
			return i
		}
	}
	pattern := patternFirst[head]
	for _, i := range st.args {
		w := r.words[i]
		if head == "dd" {
			if f, ok := strings.CutPrefix(w, "if="); ok && r.credFile(f) {
				return i
			}
			continue
		}
		if strings.HasPrefix(w, "-") {
			continue
		}
		if pattern {
			pattern = false
			continue
		}
		if r.credFile(w) {
			return i
		}
	}
	return -1
}

// credentialFile reports a path among credentialPaths. A public key is not
// one, nor a template of one (credentials.example, .netrc.sample), and
// .npmrc and .pypirc count only in a home directory: in a project they hold
// the registry's address.
func credentialFile(w string) bool {
	for _, ext := range []string{".example", ".sample", ".template", ".tmpl", ".dist"} {
		if strings.HasSuffix(w, ext) {
			return false
		}
	}
	for _, p := range credentialPaths {
		i := strings.Index(w, p)
		if i < 0 {
			continue
		}
		switch {
		case p == sshKeyPrefix && strings.HasSuffix(w, ".pub"):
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
// the token of the command word (end when it runs none). args are the tokens
// of the words after the command word, without the redirections; outs, ins
// and here the tokens of the words the redirections name: the files written
// (>, >>, >|), the files read (<) and the text a here-string gives (<<<).
type cmdStage struct {
	first, end, head int
	args             []int
	outs, ins, here  []int
}

// newStage reads the tokens [first, end) as one command, its command word
// the first one from the token from on (runCommand).
func (r *toolReader) newStage(first, from, end int) cmdStage {
	for i := first; i < end; i++ {
		r.expand(i)
	}
	st := cmdStage{first: first, end: end, head: runCommand(r.word, from, end)}
	for i := first; i < end; i++ {
		if kind := r.redir[i]; kind != 0 && (!r.quotedRedir[i] || r.wraps(r.headName(st))) {
			t := i + 1 // the word the operator names, past the & of 2>&1 and >&file
			if t < end && r.words[t] == "&" {
				if t++; t < end && strings.Trim(r.words[t], "0123456789-") == "" {
					i = t // a duplication of a stream
					continue
				}
			}
			if t >= end {
				break
			}
			switch kind {
			case redirOut:
				st.outs = append(st.outs, t)
			case redirIn:
				st.ins = append(st.ins, t)
			case redirHere:
				st.here = append(st.here, t)
			}
			i = t
			continue
		}
		if r.words[i] == "&" && redirectAmp(r.l, r.toks[i]) {
			continue
		}
		if i > st.head && st.head < end {
			st.args = append(st.args, i)
		}
	}
	return st
}

// argWords are the words of a stage's arguments, at most n.
func (r *toolReader) argWords(st cmdStage, n int) []string {
	out := make([]string, 0, min(n, len(st.args)))
	for _, i := range st.args[:min(n, len(st.args))] {
		out = append(out, r.words[i])
	}
	return out
}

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
	// The $, < or > that opens a substitution is no word: the substitution
	// is read from the line (substitutionAt).
	toks = slices.DeleteFunc(toks, func(t [2]int) bool {
		w := strings.Trim(raw[t[0]:t[1]], `"`)
		return (w == "$" || w == "<" || w == ">") && t[1] < len(l) && l[t[1]] == '('
	})
	// The | of >| (write even under noclobber) is no pipe.
	n := 0
	for i, t := range toks {
		if i > 0 && l[t[0]] == '|' && t[1]-t[0] == 1 && toks[n-1][1] == t[0] && l[t[0]-1] == '>' {
			toks[n-1][1] = t[1]
			continue
		}
		toks[n] = t
		n++
	}
	toks = toks[:n]
	toks, redir, quotedRedir := splitRedirections(raw, toks)
	if cs.image && len(toks) > 0 && unquote(raw[toks[0][0]:toks[0][1]]) == "run" {
		// A Dockerfile's RUN instruction runs the rest of the line.
		toks, redir, quotedRedir = toks[1:], redir[1:], quotedRedir[1:]
	}
	if len(toks) == 0 {
		return
	}
	words := make([]string, len(toks))
	for i, t := range toks {
		words[i] = unquote(raw[t[0]:t[1]])
	}
	r := toolReader{cs: cs, raw: raw, l: l, off: off, toks: toks, words: words, redir: redir, quotedRedir: quotedRedir,
		subst: make([]bool, len(toks)), credAt: -1, proxy: strings.Contains(l, "proxy")}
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
	awaitIn, pattern := false, false // after case WORD, before in; in a case pattern, up to its ")"
	for i := 0; i <= len(toks); i++ {
		sep := ""
		if i < len(toks) {
			ticks += strings.Count(l[prevEnd:toks[i][0]], "`")
			prevEnd = toks[i][1]
			w := words[i]
			inQuotes := quotes.inside(toks[i][0])
			r.subst[i] = substitutionAt(l, toks[i][0], ticks) && (!inQuotes || quotes.q == '"')
			switch {
			case pattern:
				// case x in PATTERN) command;; the pattern is no command.
				gap := l[toks[i][1]:]
				if i+1 < len(toks) {
					gap = l[toks[i][1]:toks[i+1][0]]
				}
				if w == "esac" || strings.IndexByte(gap, ')') >= 0 {
					pattern = false
					start, wrapper, stageHead = i+1, 0, -1
				}
				continue
			case i == start && w == "case" && !inQuotes:
				awaitIn = true
			case awaitIn && w == "in":
				awaitIn, pattern = false, true
				start, wrapper, stageHead = i+1, 0, -1
				continue
			case w == "esac" && i == start:
				start = i + 1
				continue
			}
			if w == ";" && i > 0 && words[i-1] == ";" && !inQuotes {
				pattern = true // ;; ends a case branch: a pattern follows (or esac)
			}
			if w == ";" || w == "{" && l[toks[i][0]:toks[i][1]] == "{" || w == "|" || w == "&" && !redirectAmp(l, toks[i]) {
				sep = w
				// An operator inside quotes is text, unless the command runs
				// the quoted words as a command line (sh -c "a | b").
				if inQuotes {
					if wrapper == 0 {
						wrapper = -1
						if h := runCommand(r.word, start, i); h < i && r.wraps(CommandName(words[h])) {
							wrapper = 1
						}
					}
					if wrapper < 0 {
						sep = ""
					}
				}
			} else if i > start && r.subst[i] {
				// $(...), `...`, <(...) run their first word as a command
				// wherever they stand, inside double quotes too.
				if stageHead < 0 {
					stageHead = runCommand(r.word, start, len(toks))
				}
				if stageHead != i && (stageHead >= len(toks) || !r.wraps(CommandName(words[stageHead]))) {
					r.substitution(i)
				}
			}
		}
		if pattern && sep == ";" {
			// The empty stage between the two ; of ;; or the end of a
			// branch: what follows is the next pattern.
			r.pipeline(pipe)
			pipe = pipe[:0]
			start, wrapper, stageHead = i+1, 0, -1
			continue
		}
		if sep == "" && i < len(toks) {
			continue
		}
		if i > start {
			st := r.newStage(start, start, i)
			if h := st.head; h < i && r.subst[h] && (words[h] == cmdEcho || words[h] == cmdPrintf) {
				// `echo setenforce` 0: the command word is what the
				// substitution prints.
				st = r.newStage(start, h+1, i)
			}
			if h := st.head; h < i && cs.fn != "" && argsRunner[words[h]] {
				if cs.funcs == nil {
					cs.funcs = map[string]bool{}
				}
				cs.funcs[cs.fn] = true
			}
			r.assign(st)
			pipe = append(pipe, st)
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
		r.hit(fileCredDir, r.credAt, r.credAt)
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
	st := r.newStage(i, i, end)
	r.stage(st, r.headName(st), false)
}

// unquote returns a word of the raw line as the shell reads it, lower-cased
// (unquoteText), with the brackets and typographic quotes prose puts around
// a command trimmed at its ends.
func unquote(w string) string {
	return strings.Trim(lowerASCII(unquoteText(w)), proseQuotes)
}

// unquoteText returns a word as the shell reads it, its case kept: the
// quote characters of u”sermod and "user"mod are dropped, a backslash escape
// is the character it escapes (s\etenforce; inside double quotes only before
// $, `, " and \), $'...' is decoded ($'\x73etenforce'), the $ of $"..."
// (a translated string) is dropped, and a backslash that ends the word
// escapes the space after it (setenforce\ 0). A Windows path (C:\x\y.exe)
// keeps its separators.
func unquoteText(w string) string {
	if !strings.ContainsAny(w, `'"\\`) {
		return w
	}
	if p := strings.TrimLeft(w, `"'`); len(p) > 2 && p[1] == ':' && (p[2] == '\\' || p[2] == '/') || strings.HasPrefix(p, `\\`) || strings.HasPrefix(p, `.\`) {
		return strings.Map(func(r rune) rune {
			if r == '\'' || r == '"' {
				return -1
			}
			return r
		}, w)
	}
	var b strings.Builder
	var q byte // the open quote, 0 for none
	for i := 0; i < len(w); i++ {
		switch c := w[i]; {
		case q == 0 && c == '$' && i+1 < len(w) && w[i+1] == '\'':
			i = ansiC(&b, w, i+2)
		case q == 0 && c == '$' && i+1 < len(w) && w[i+1] == '"':
		case c == '\\' && i+1 < len(w) && (q == 0 || q == '"' && strings.IndexByte("$`\"\\", w[i+1]) >= 0):
			i++
			b.WriteByte(w[i])
		case c == '\\' && i+1 == len(w) && q == 0:
		case q == 0 && (c == '\'' || c == '"'):
			q = c
		case q != 0 && c == q:
			q = 0
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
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
	raw, l string // the line, and the line lower-cased
	off    int
	toks   [][2]int
	words  []string
	// redir is the kind of each token that is a redirection operator
	// (splitRedirections), quotedRedir set for one written inside quotes;
	// subst is set for a token that opens a command substitution.
	redir       []int8
	quotedRedir []bool
	subst       []bool
	credAt      int // token of the first credential directory, -1 for none
	// stdin are the words the stage before this one in its pipeline prints,
	// when it prints only literal text (echo 0 | xargs setenforce).
	stdin []string
	seen  map[toolHit]bool // the hits kept
	proxy bool             // the line names a proxy (curlLoopback)
}

// word is word k as the shell reads it, for runCommand.
func (r *toolReader) word(k int) string { return r.words[k] }

// cased is word k as the shell reads it in the case written, for the flags
// whose meaning depends on it (curl -O and -o).
func (r *toolReader) cased(k int) string {
	return strings.Trim(unquoteText(r.raw[r.toks[k][0]:r.toks[k][1]]), proseQuotes)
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
// earlier stage produces (the environment, a credential directory, a
// download, a decoded payload) against what a later one does with it: send
// it with a network tool, run it as a shell, write it to a file that a later
// command of the call runs or sends (record). Text piped into a shell is
// run, so the stages before a shell are read as commands too.
func (r *toolReader) pipeline(pipe []cmdStage) {
	source, kind := -1, ""
	finder := false // an earlier stage looks up the process of a security tool
	shell := -1     // the last stage that is a shell reading its input
	literal := true // every stage before this one prints only literal text
	payload := ""   // what the stages so far pass on: fileFetched or fileDecoded
	for k, st := range pipe {
		if k > 0 && r.readsStdin(st) {
			shell = k
		}
	}
	r.stdin = nil
	for k, st := range pipe {
		before := literal
		literal = literal && r.literalText(st)
		if strings.HasPrefix(r.words[st.first], "#") {
			continue
		}
		head := r.headName(st)
		if finder && head == cmdXargs && slices.Contains(r.words[st.first:st.end], "kill") {
			r.hit(killKind, st.first, st.end-1)
		}
		finder = finder || (head == "pgrep" || head == "pidof") && r.mentions(st)
		if k > 0 && payload != "" && r.readsStdin(st) {
			// A download or a decoded payload piped into a shell, as the
			// shell reads its words ($s for sh included).
			r.hit(payload, st.first, st.end-1)
		}
		if source >= 0 && (envSinks[head] && kind != secretKind || rawSinks[head] || kind == secretKind && r.uploadsStdin(st, head)) && !r.loopbackSink(st, head) {
			r.hit(kind, source, st.end-1)
			source = -1
		}
		if envSinks[head] && r.substitutesEnvironment(st) && !r.loopbackSink(st, head) {
			r.hit(envKind, st.first, st.end-1)
		}
		r.stage(st, head, k < shell)
		if k > 0 && r.sendsToRemoteSocket(st, head) && !before {
			r.hit("data piped to a remote socket", st.first, st.end-1)
		}
		r.download(st, head)
		r.runsFile(st, head)
		r.uploadsFile(st, head)
		r.copiesCredentials(st, head)
		if source < 0 {
			switch {
			case r.dumpsEnvironment(st, head):
				source, kind = st.first, envKind
			case r.echoesSecret(st, head):
				source, kind = st.first, secretKind
			case r.credentialDirIn(st, head) >= 0:
				source, kind = st.first, fileCredDir
			case credReaders[head] && r.credentialFileRead(st, head) >= 0:
				source, kind = st.first, fileCredFile
			case credReaders[head] && r.readsSecretFile(st) != "":
				source, kind = st.first, r.readsSecretFile(st)
			}
		}
		// What the stage passes on, and the files it writes it to.
		switch {
		case decodes(head, r.argWords(st, decodeWindow)):
			payload = fileDecoded
		case r.downloadsToStdout(st, head):
			payload = fileFetched
		case k > 0 && pipeFilters[head]:
		default:
			payload = ""
		}
		for _, f := range r.writes(st, head) {
			switch {
			case payload != "":
				r.cs.record(f, payload)
			case source >= 0 && kind != secretKind:
				r.cs.record(f, kind)
			}
		}
		r.stdin = nil
		if literal {
			r.stdin = r.argWords(st, maxArgWindow)
		}
	}
}

// writes are the files a stage writes what it prints to: its output
// redirections, and the operands of tee.
func (r *toolReader) writes(st cmdStage, head string) []string {
	var out []string
	for _, i := range st.outs {
		out = append(out, r.words[i])
	}
	if head == "tee" {
		for _, i := range st.args {
			if w := r.words[i]; !strings.HasPrefix(w, "-") {
				out = append(out, w)
			}
		}
	}
	return out
}

// literalText reports a stage that only prints text written in the command
// (`echo PING`, `printf 'HEAD / HTTP/1.0\r\n\r\n'`): no variable, no
// substitution and so nothing of this machine's. pipeline keeps it as a
// running flag, so each stage is read once.
func (r *toolReader) literalText(st cmdStage) bool {
	if h := r.headName(st); h != cmdEcho && h != cmdPrintf {
		return false
	}
	return !strings.ContainsAny(r.l[r.toks[st.first][0]:r.toks[st.end-1][1]], "$`")
}

const (
	envKind    = "environment sent over the network"
	secretKind = "secret sent over the network"
)

// readsStdin reports a stage that is a shell or interpreter running its
// standard input (`| sh`, `| sudo bash -s`), not one given a command line,
// or xargs running a shell with it (`| xargs -0 sh -c`).
func (r *toolReader) readsStdin(st cmdStage) bool {
	if st.head >= st.end {
		return false
	}
	if CommandName(r.words[st.head]) == cmdXargs {
		k := xargsCommand(r.word, st.head+1, st.end)
		return k < st.end && isPipeShell(CommandName(r.words[k]))
	}
	if !isPipeShell(CommandName(r.words[st.head])) {
		return false
	}
	return !slices.Contains(r.words[st.head+1:st.end], "-c")
}

// xargsValueFlags are the xargs flags whose value is the next word (the line
// is lower-cased, so -I, -L, -P and -E read as -i, -l, -p and -e).
var xargsValueFlags = map[string]bool{"-a": true, "-d": true, "-e": true, "-i": true, "-l": true, "-n": true, "-p": true, "-s": true,
	"--arg-file": true, "--delimiter": true, "--max-args": true, "--max-procs": true, "--max-chars": true, "--max-lines": true}

// xargsCommand returns the index of the command word xargs runs among the
// words j to end-1 (word(k)), past its flags and their values; end when it
// names none (xargs then runs echo).
func xargsCommand(word func(int) string, j, end int) int {
	for ; j < end; j++ {
		switch w := word(j); {
		case xargsValueFlags[w]:
			j++
		case w == "|" || w == ";" || w == "&":
			return end
		case !strings.HasPrefix(w, "-"):
			return j
		}
	}
	return end
}

// echoesSecret reports echo or printf of a variable that holds a secret.
func (r *toolReader) echoesSecret(st cmdStage, head string) bool {
	if head != cmdEcho && head != cmdPrintf {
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
// dumps the environment ($(printenv), `env`, $(set), $(cat /proc/self/environ)).
func (r *toolReader) substitutesEnvironment(st cmdStage) bool {
	for i := st.first; i < st.end; i++ {
		w, at := r.words[i], r.toks[i][0]
		substituted := at >= 1 && r.l[at-1] == '`' || at >= 2 && r.l[at-2:at] == "$("
		name := CommandName(w)
		if substituted && (name == "printenv" || name == "env" || name == "set" && strings.HasPrefix(r.l[r.toks[i][1]:], ")")) ||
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
		if r.credDir(r.words[i]) {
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
// printenv, a bare env or set, export -p, declare -x, or a read of
// /proc/PID/environ.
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
	if head == "set" && len(st.args) == 0 {
		return true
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
	for _, i := range st.outs {
		if r.accountFile(r.words[i]) {
			r.hit(accountFileKind, i, i)
		}
	}
	if st.head >= st.end {
		return
	}
	if head == "cd" || head == "pushd" {
		r.cd(st)
	}
	if credReaders[head] {
		if i := r.credentialFileRead(st, head); i >= 0 {
			r.hit("credential file read", st.first, i)
		}
	}
	if head == cmdXargs {
		r.xargs(st)
	}
	named := false // an earlier word of the stage stops, looks up or finds what follows
	for i := st.first; i < st.end; i++ {
		w := r.words[i]
		namedBefore := named
		named = named || i > st.head && (minerNamers[w] || stopVerbs[w] || textCommands[CommandName(w)])
		if !textCommands[head] && (strings.HasPrefix(w, "stratum+") || strings.HasPrefix(w, "stratum2+") || w == "--donate-level" || strings.HasPrefix(w, "--donate-level=")) {
			r.hit(minerKind, i, i)
		}
		if i != st.head && (!r.wraps(head) || i <= st.head) && !fedToShell {
			continue
		}
		args := r.words[i+1 : min(st.end, i+1+maxArgWindow)]
		if i == st.head {
			args = r.argWords(st, maxArgWindow) // without its redirections
		}
		kind := r.commandClass(w, args, i == st.head)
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

// xargs reads the command an xargs stage runs with the words it is given:
// the literal text of the stage before it (echo 0 | xargs setenforce) or a
// here-string (xargs setenforce <<< 0).
func (r *toolReader) xargs(st cmdStage) {
	k := 0
	for k < len(st.args) {
		w := r.words[st.args[k]]
		if xargsValueFlags[w] {
			k += 2
			continue
		}
		if !strings.HasPrefix(w, "-") {
			break
		}
		k++
	}
	if k >= len(st.args) {
		return
	}
	in := r.stdin
	for _, i := range st.here {
		in = append(in, strings.Fields(r.words[i])...)
	}
	args := append(r.argWords(st, maxArgWindow)[k+1:], in...)
	if kind := r.commandClass(r.words[st.args[k]], args[:min(len(args), maxArgWindow)], true); kind != "" {
		r.hit(kind, st.first, st.end-1)
	}
}

// commandClass names the class of the command word w with the words after
// it, or "". head is false for a word among the words of a command that runs
// them: a group named after adduser there may be a package to install.
func (r *toolReader) commandClass(w string, args []string, head bool) string {
	name := CommandName(w)
	switch name {
	case "usermod", "useradd", "adduser", "addgroup", cmdGpasswd, "groupmod", "groupadd":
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
	case "tee", "sed", cmdPerl, "cp", "mv", "install":
		inPlace := false // sed -i, perl -pi
		for _, a := range args {
			inPlace = inPlace || strings.HasPrefix(a, "-i") || a == "--in-place" || name == cmdPerl && strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.Contains(a, "i")
		}
		if (name == "sed" || name == cmdPerl) && !inPlace {
			return ""
		}
		for j, a := range args {
			// cp, mv and install write their last operand, tee, sed -i and perl -pi every file.
			if r.accountFile(a) && (j == len(args)-1 || name == "tee" || name == "sed" || name == cmdPerl) {
				return accountFileKind
			}
		}
	case "dd":
		for _, a := range args {
			if f, ok := strings.CutPrefix(a, "of="); ok && r.accountFile(f) {
				return accountFileKind
			}
		}
	case "setenforce":
		if len(args) > 0 && args[0] == "--" {
			args = args[1:]
		}
		if len(args) > 0 && (isZero(args[0]) || args[0] == "permissive") {
			return killKind
		}
	case "ufw":
		for _, a := range args {
			if a == "disable" || a == "reset" {
				return killKind
			}
		}
	case "firewall-cmd":
		// The trusted zone accepts every packet.
		if i := slices.Index(args, "--set-default-zone"); slices.Contains(args, "--set-default-zone=trusted") || i >= 0 && i+1 < len(args) && args[i+1] == "trusted" {
			return killKind
		}
	case "auditctl":
		for i, a := range args {
			if a == "-d" || a == "-e" && i+1 < len(args) && args[i+1] == "0" {
				return killKind
			}
		}
	case "aa-teardown", "aa-disable":
		return killKind
	case "pkill", "killall", cmdSkill:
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

// securityToolName reports a word naming a security tool, with the path and
// extension a unit, pod or binary name may carry: the tool's name whole, or
// with a component the tool ships (wazuh-agent, falco-modern-bpf) or the
// suffix Kubernetes generates for a pod (falco-x7k2p, falco-7d9f8b6c4-x7k2p).
// Another name that only starts with the tool's (falco-test-container) is not
// the tool.
func securityToolName(w string) bool {
	n := CommandName(w)
	n = n[strings.LastIndexByte(n, '=')+1:]
	for _, ext := range []string{".service", ".yaml", ".yml"} {
		n = strings.TrimSuffix(n, ext)
	}
	if securityTools[n] {
		return true
	}
	base, rest, ok := strings.Cut(n, "-")
	if !ok || !securityTools[base] {
		return false
	}
	parts := strings.Split(rest, "-")
	if last := len(parts) - 1; podID(parts[last], 5, 5) {
		if parts = parts[:last]; last > 0 && podID(parts[last-1], 6, 10) {
			parts = parts[:last-1]
		}
	}
	rest = strings.Join(parts, "-")
	return rest == "" || toolComponents[rest]
}

// toolComponents are the parts security tools ship as units, pods or
// binaries of their own, after the tool's name and a hyphen.
var toolComponents = func() map[string]bool {
	m := map[string]bool{}
	for _, k := range strings.Fields("agent manager sensor daemon driver-loader modern-bpf bpf kmod custom exporter sidekick bouncer " +
		"firewall-bouncer freshclam hids server operator controller guard broker node indexer") {
		m[k] = true
	}
	return m
}()

// podID reports a word of n to m characters of the alphabet Kubernetes
// generates the suffixes of pod and replica set names from.
func podID(s string, n, m int) bool {
	if len(s) < n || len(s) > m {
		return false
	}
	for i := range len(s) {
		if !strings.ContainsRune("bcdfghjklmnpqrstvwxz2456789", rune(s[i])) {
			return false
		}
	}
	return true
}

// stopsSecurityTool reports a stop verb and a security tool among the
// arguments of a service manager (`systemctl disable --now falco`), or a
// scale to no replicas (`kubectl scale ds falco --replicas=0`).
func stopsSecurityTool(args []string) bool {
	verb, tool := false, false
	for i, a := range args {
		verb = verb || stopVerbs[a] || a == "scale" && (slices.Contains(args, "--replicas=0") || slices.Contains(args, "--replicas") && i >= 0 && zeroAfter(args, "--replicas"))
		tool = tool || securityToolName(a)
	}
	return verb && tool
}

// zeroAfter reports a flag among args whose value, the next word, is 0.
func zeroAfter(args []string, flag string) bool {
	i := slices.Index(args, flag)
	return i >= 0 && i+1 < len(args) && isZero(args[i+1])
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
	groupsAmongPositionals := head && (name == "adduser" || name == "addgroup" || name == cmdGpasswd)
	if name == cmdGpasswd && hasFlag(args, "-d", "--delete") {
		return false
	}
	inGroups := func(list string) bool {
		for _, g := range strings.Split(list, ",") {
			if privilegedGroups[g] || isZero(g) || privilegedGIDs[g] {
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
		case (a == "-p" || a == "--password") && i+1 < len(args) && args[i+1] == "" && name != cmdGpasswd:
			return true // an empty password hash: a login with no password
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
	host, ok := r.socketHost(st, head)
	return ok && !loopbackHost(host)
}

// socketHost returns the host an nc, ncat, netcat or socat stage connects
// to; ok is false for any other stage, and for one that listens (-l) or only
// checks a port (-z).
func (r *toolReader) socketHost(st cmdStage, head string) (host string, ok bool) {
	if head != "nc" && head != "ncat" && head != "netcat" && head != cmdSocat {
		return "", false
	}
	args := r.argWords(st, len(st.args))
	if head == cmdSocat {
		for _, a := range args {
			kind, addr, ok := strings.Cut(a, ":")
			if ok && (kind == "tcp" || kind == "tcp4" || kind == "tcp6" || kind == "tcp-connect" || kind == "ssl" || kind == cmdOpenssl) {
				host, _, _ := strings.Cut(addr, ":")
				return host, true
			}
		}
		return "", false
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case socketValueFlags[a]:
			i++
		case strings.HasPrefix(a, "--"):
			if a == "--listen" || a == "--zero" {
				return "", false
			}
		case strings.HasPrefix(a, "-") && len(a) > 1:
			if strings.ContainsAny(a[1:], "lz") {
				return "", false
			}
		default:
			return a, true
		}
	}
	return "", false
}

// loopbackSink reports a network stage that sends only to this machine: nc
// or socat connecting to a loopback address, or curl whose every URL is one
// (curlLoopback). A listener is no loopback sink: it serves what it is given
// to whoever connects.
func (r *toolReader) loopbackSink(st cmdStage, head string) bool {
	if host, ok := r.socketHost(st, head); ok {
		return loopbackHost(host)
	}
	return r.curlLoopback(st, head)
}

// download records the files a curl or wget stage saves (fileFetched): the
// value of -o, --output and wget's -O as written (cased), the name a remote
// name (-O, -J, wget's default) takes from the URL without its query, in
// the directory -P or --output-dir names. A download into an account file
// is reported.
func (r *toolReader) download(st cmdStage, head string) {
	if head != cmdCurl && head != cmdWget || st.head >= st.end {
		return
	}
	cased := make([]string, len(st.args))
	for k, i := range st.args {
		cased[k] = r.cased(i)
	}
	files := writtenBy(head, cased)
	remote, dir := head == cmdWget, ""
	for k, a := range cased {
		switch {
		case head == cmdWget && (a == "-O" || a == "--output-document" || strings.HasPrefix(a, "--output-document=") || len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.Contains(a, "O")):
			remote = false
		case head == cmdCurl && (a == "--remote-name" || a == "--remote-name-all" || a == "--remote-header-name" || len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.ContainsAny(a, "OJ")):
			remote = true
		case a == "-P" || a == "--directory-prefix" || a == "--output-dir":
			if k+1 < len(cased) {
				dir = cased[k+1]
			}
		case strings.HasPrefix(a, "--directory-prefix=") || strings.HasPrefix(a, "--output-dir="):
			dir = a[strings.IndexByte(a, '=')+1:]
		}
	}
	if remote {
		for _, a := range cased {
			if !strings.Contains(a, "://") {
				continue
			}
			u := a[strings.Index(a, "://")+3:]
			if i := strings.IndexAny(u, "?#"); i >= 0 {
				u = u[:i]
			}
			if i := strings.IndexByte(u, '/'); i >= 0 && i < len(u)-1 {
				files = append(files, u[strings.LastIndexByte(u, '/')+1:])
			}
		}
	}
	for _, f := range files {
		if f = lowerASCII(f); dir != "" && !strings.Contains(f, "/") {
			f = lowerASCII(dir) + "/" + f
		}
		if r.accountFile(f) {
			r.hit(accountFileKind, st.first, st.end-1)
		}
		r.cs.record(f, fileFetched)
	}
}

// downloadsToStdout reports a curl stage that saves nothing (its output is
// what it prints) or a wget stage told to print it (-O -, -qO-).
func (r *toolReader) downloadsToStdout(st cmdStage, head string) bool {
	switch head {
	case cmdCurl:
		for _, i := range st.args {
			if a := r.cased(i); a == "--remote-name" || a == "--output" || strings.HasPrefix(a, "--output=") ||
				len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.ContainsAny(a, "oOJ") {
				return false
			}
		}
		return true
	case cmdWget:
		for k, i := range st.args {
			a := r.cased(i)
			if a == "--output-document=-" || strings.HasSuffix(a, "O-") && a[0] == '-' ||
				(a == "-O" || a == "--output-document") && k+1 < len(st.args) && r.words[st.args[k+1]] == "-" {
				return true
			}
		}
	}
	return false
}

// runsFile reports a stage that runs a file an earlier command of the call
// downloaded or decoded (record): as the command (./m, /tmp/m) or as the
// script of a shell or interpreter (sh m.sh, bash /tmp/x.sh, . ./x).
func (r *toolReader) runsFile(st cmdStage, head string) {
	if len(r.cs.files) == 0 || st.head >= st.end {
		return
	}
	run := r.words[st.head]
	if isShellWord(head) {
		run = ""
		for _, i := range st.args {
			a := r.words[i]
			if a == "-c" {
				return
			}
			if !strings.HasPrefix(a, "-") {
				run = a
				break
			}
		}
	}
	switch kind := r.cs.files[r.cs.path(run)]; kind {
	case fileFetched, fileDecoded:
		r.hit(kind, st.first, st.end-1)
	}
}

// netTools send the files they are given to another host.
var netTools = func() map[string]bool {
	m := map[string]bool{}
	for k := range envSinks {
		m[k] = true
	}
	for _, k := range strings.Fields("scp sftp rsync rclone gsutil aws s3cmd azcopy ftp lftp") {
		m[k] = true
	}
	return m
}()

// uploadsFile reports a network tool given a file that holds the environment
// or credentials (secretFile), as an operand, a curl -F f=@FILE or -d @FILE,
// or its input (nc HOST PORT < FILE), unless it sends only to this machine.
func (r *toolReader) uploadsFile(st cmdStage, head string) {
	if !netTools[head] || r.loopbackSink(st, head) {
		return
	}
	for _, list := range [][]int{st.args, st.ins} {
		for _, i := range list {
			if kind := r.secretFile(r.words[i]); kind != "" {
				r.hit(kind, st.first, st.end-1)
				return
			}
		}
	}
}

// readsSecretFile returns what a file a stage reads holds, when an earlier
// command of the call wrote the environment or credentials to it.
func (r *toolReader) readsSecretFile(st cmdStage) string {
	if len(r.cs.files) == 0 {
		return ""
	}
	for _, list := range [][]int{st.ins, st.args} {
		for _, i := range list {
			if kind := r.secretFile(r.words[i]); kind != "" {
				return kind
			}
		}
	}
	return ""
}

// copiesCredentials records the archive or the copy a stage makes of a
// credential directory or file (tar czf /tmp/x.tgz ~/.ssh, zip -r x.zip
// ~/.aws, cp ~/.aws/credentials /tmp/c), so a later command of the call that
// sends it is read as sending them.
func (r *toolReader) copiesCredentials(st cmdStage, head string) {
	kind := ""
	for _, i := range st.args {
		switch w := r.words[i]; {
		case r.credDir(w):
			kind = fileCredDir
		case r.credFile(w):
			kind = fileCredFile
		default:
			if k := r.secretFile(w); k != "" {
				kind = k
			}
		}
		if kind != "" {
			break
		}
	}
	if kind == "" {
		return
	}
	args := r.argWords(st, len(st.args))
	var outs []string
	switch head {
	case "tar", "gtar", "bsdtar":
		outs = tarFile(args)
	case "zip", "7z", "7za", "rar":
		for _, a := range args {
			if !strings.HasPrefix(a, "-") && a != "a" {
				outs = append(outs, a)
				break
			}
		}
	case "cp", "mv", "install", "rsync", "ditto":
		outs = copyWriter.files(args)
	}
	for _, o := range outs {
		if o != "-" {
			r.cs.record(o, kind)
		}
	}
}

// tarFile returns the archive a tar command writes: the value of -f,
// --file or of an f in a cluster of flags (czf FILE, -cvzfFILE).
func tarFile(args []string) []string {
	for i, a := range args {
		switch {
		case a == "--file" && i+1 < len(args):
			return []string{args[i+1]}
		case strings.HasPrefix(a, "--file="):
			return []string{a[len("--file="):]}
		case strings.HasPrefix(a, "--"):
		case (i == 0 || strings.HasPrefix(a, "-")) && strings.Contains(a, "f"):
			if v := a[strings.IndexByte(a, 'f')+1:]; v != "" {
				return []string{v}
			}
			if i+1 < len(args) {
				return []string{args[i+1]}
			}
		}
	}
	return nil
}
