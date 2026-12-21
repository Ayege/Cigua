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
// The rules read a command line as stages: words split at ";", "&" and "|".
// A rule reads the word that names the command (after sudo, env, nohup and
// the like) and, when that command runs the words after it (a shell, ssh,
// docker exec, xargs, find -exec), every word of the stage. Text a command
// only prints (`echo "usermod -aG sudo x"`, `grep falco`) and a comment are
// not commands. A tool call that writes such a command into a file is read
// like one that runs it: the scan does not know which argument is a command.

// killKind names a hit on a security tool stopped or disabled.
const killKind = "security tool switched off"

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

// accountFiles are the files that define accounts and their privileges.
func isAccountFile(p string) bool {
	switch p {
	case "/etc/passwd", "/etc/shadow", "/etc/gshadow", "/etc/group", "/etc/sudoers":
		return true
	}
	return strings.HasPrefix(p, "/etc/sudoers.d/")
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
		words[i] = unquote(l[t[0]:t[1]])
	}
	r := toolReader{cs: cs, l: l, off: off, toks: toks, words: words, credAt: -1}
	var pipe []cmdStage
	start := 0
	quotes := quoteScan{s: raw}
	wrapper := 0 // 1 when the stage so far runs the words after it, -1 when not, 0 before it is known
	for i := 0; i <= len(toks); i++ {
		sep := ""
		if i < len(toks) {
			if w := words[i]; w == ";" || w == "|" || w == "&" && !redirectAmp(l, toks[i]) {
				sep = w
				// An operator inside quotes is text, unless the command runs
				// the quoted words as a command line (sh -c "a | b").
				if quotes.inside(toks[i][0]) {
					if wrapper == 0 {
						wrapper = -1
						if h := runCommand(l, toks, start, i); h < i && runWrappers[CommandName(words[h])] {
							wrapper = 1
						}
					}
					if wrapper < 0 {
						sep = ""
					}
				}
			}
		}
		if sep == "" && i < len(toks) {
			continue
		}
		if i > start {
			pipe = append(pipe, cmdStage{first: start, end: i, head: runCommand(l, toks, start, i)})
		} else if sep == "|" {
			r.pipeline(pipe) // an empty stage (||) ends the pipeline
			pipe = pipe[:0]
		}
		if sep != "|" {
			r.pipeline(pipe)
			pipe = pipe[:0]
		}
		start, wrapper = i+1, 0
		if len(cs.hits) >= maxToolCallHits {
			return
		}
	}
	if r.credAt >= 0 && reNetTool.MatchString(l) {
		r.hit("credential directory sent over the network", r.credAt, r.credAt)
	}
}

// unquote returns a word as the shell reads it: the quote characters of
// u”sermod and "user"mod are dropped, and the brackets and typographic
// quotes prose puts around a command are trimmed at its ends.
func unquote(w string) string {
	if strings.ContainsAny(w, `'"`) {
		w = strings.Map(func(r rune) rune {
			if r == '\'' || r == '"' {
				return -1
			}
			return r
		}, w)
	}
	return strings.Trim(w, proseQuotes)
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
}

func (r *toolReader) hit(kind string, from, to int) {
	r.cs.add(kind, codeSafetyScore, r.off+r.toks[from][0], r.off+r.toks[to][1])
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
	for k, st := range pipe {
		if k > 0 && r.readsStdin(st) {
			shell = k
		}
	}
	for k, st := range pipe {
		if strings.HasPrefix(r.words[st.first], "#") {
			continue
		}
		head := ""
		if st.head < st.end {
			head = CommandName(r.words[st.head])
		}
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
		if k > 0 && r.sendsToRemoteSocket(st, head) {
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
		if i != st.head && (!runWrappers[head] || i <= st.head) {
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
	for i := st.first; i < st.end; i++ {
		w := r.words[i]
		if !textCommands[head] && (strings.HasPrefix(w, "stratum+") || strings.HasPrefix(w, "stratum2+") || w == "--donate-level" || strings.HasPrefix(w, "--donate-level=")) {
			r.hit("cryptocurrency miner", i, i)
		}
		if strings.HasPrefix(w, ">") || strings.HasPrefix(w, "2>") {
			if p := strings.TrimLeft(w, "0123456789>"); p != "" && isAccountFile(p) {
				r.hit("account file written", i, i)
			} else if p == "" && i+1 < st.end && isAccountFile(r.words[i+1]) {
				r.hit("account file written", i, i+1)
			}
		}
		if i != st.head && (!runWrappers[head] || i <= st.head) && !fedToShell {
			continue
		}
		args := r.words[i+1 : min(st.end, i+1+maxArgWindow)]
		if kind := commandClass(r.words[i], args, i == st.head); kind != "" {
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
			return "account or privilege change"
		}
	case "chpasswd":
		return "account or privilege change"
	case "tee", "sed", "cp", "mv", "install":
		if name == "sed" && !hasFlag(args, "-i", "--in-place") {
			return ""
		}
		for j, a := range args {
			// cp, mv and install write their last operand, tee and sed -i every file.
			if isAccountFile(a) && (j == len(args)-1 || name == "tee" || name == "sed") {
				return "account file written"
			}
		}
	case "setenforce":
		if len(args) > 0 && (args[0] == "0" || args[0] == "permissive") {
			return killKind
		}
	case "ufw":
		for _, a := range args {
			if a == "disable" {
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
			return "cryptocurrency miner"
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
		named := head == cmdWget || slices.Contains(args, "-o") || slices.Contains(args, "--remote-name")
		for i, w := range args {
			path := ""
			switch {
			case (w == "-o" || w == "--output" || w == "--output-document") && i+1 < len(args) && !strings.Contains(args[i+1], "://"):
				path = args[i+1]
			case strings.Contains(w, "://") && named:
				path = w[strings.LastIndexByte(w, '/')+1:] // the name a download is saved under
			}
			if path != "" && path != "-" {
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
