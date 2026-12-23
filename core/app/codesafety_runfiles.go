package app

import (
	"path"
	"slices"
	"strings"
)

// Where a file runs without a shell being given it. A download or a decoded
// payload is run when a shell or an interpreter reads it, and also when it is
//
//   - written where the system runs it later: a shell's start-up file, a
//     cron directory or crontab, a service unit or another file read at
//     boot or login, a git hook (startupFile);
//   - named where a program loads or runs what is named: a dynamic loader
//     and its variables, the variables and git settings that name an editor,
//     a pager, an ssh command, a helper or a hook directory (runVars,
//     gitRunKey), a debugger, a tracer's script, an editor's script flag, a
//     library a program is told to load (codeLoaders);
//   - carried by a command that runs the command it is given (carriers).
//
// A package installer given a downloaded package and an archive unpacked and
// built are not read as either: docs/bench.md says why.

// startupKind: a download or a decoded payload written to a file the system
// runs at start-up, at login, on a schedule or on a git action.
const startupKind = "download or decoded payload written to a start-up, scheduled or hook file"

// startupBases are the files a shell or a session reads when it starts or
// ends, by name, in a home directory.
var startupBases = words(".bashrc .bash_profile .bash_login .bash_logout .bash_aliases .profile .zshrc .zshenv .zprofile .zlogin .zlogout " +
	".kshrc .mkshrc .cshrc .tcshrc .login .logout .xinitrc .xprofile .xsession .xsessionrc .pam_environment")

// startupFiles are the system's own start-up and schedule files; startupDirs
// the directories whose every file is run or loaded at boot, at login, on a
// schedule or when a device or a package manager says so; startupHomeDirs
// the same below a home directory.
var (
	startupFiles = words("/etc/crontab /etc/anacrontab /etc/profile /etc/bash.bashrc /etc/bashrc /etc/zshrc /etc/zshenv /etc/zprofile /etc/zlogin " +
		"/etc/csh.cshrc /etc/csh.login /etc/rc.local /etc/ld.so.preload /etc/environment /etc/inittab")
	startupDirs = []string{"/etc/cron.d/", "/etc/cron.hourly/", "/etc/cron.daily/", "/etc/cron.weekly/", "/etc/cron.monthly/", "/var/spool/cron/",
		"/var/spool/anacron/", "/etc/periodic/", "/etc/systemd/", "/usr/lib/systemd/", "/usr/local/lib/systemd/", "/lib/systemd/", "/run/systemd/",
		"/etc/init.d/", "/etc/init/", "/etc/rc.d/", "/etc/profile.d/", "/etc/zsh/", "/etc/fish/", "/etc/xdg/autostart/", "/etc/x11/xinit/xinitrc.d/",
		"/etc/udev/rules.d/", "/etc/update-motd.d/", "/etc/networkmanager/dispatcher.d/", "/etc/logrotate.d/", "/etc/apt/apt.conf.d/",
		"/etc/ld.so.conf.d/", "/etc/modules-load.d/", "/etc/supervisor/conf.d/", "/etc/sv/", "/library/launchagents/", "/library/launchdaemons/",
		"/library/startupitems/"}
	startupHomeDirs = []string{"/.config/systemd/", "/.local/share/systemd/", "/.config/autostart/", "/library/launchagents/", "/.config/fish/",
		"/.config/environment.d/", "/.bashrc.d/", "/.zshrc.d/", "/.git/hooks/"}
	// gitConfigs are the files git reads its settings from: the commands
	// they name (a pager, an editor, an ssh command, a helper) are run.
	gitConfigs = words("~/.gitconfig ~/.config/git/config /etc/gitconfig .git/config")
	// startupNames are start-up files as the names a pattern is tried on.
	startupNames = []string{"~/.bashrc", "~/.bash_profile", "~/.profile", "~/.zshrc", "~/.zshenv", "~/.zprofile", "/etc/crontab", "/etc/profile",
		"/etc/rc.local", "/etc/ld.so.preload", "/etc/cron.d/x", "/etc/profile.d/x.sh", "/etc/systemd/system/x.service", "/etc/init.d/x",
		"~/.config/systemd/user/x.service", "~/.config/autostart/x.desktop", "~/library/launchagents/x.plist", "x/.git/hooks/pre-commit"}
)

// homeDir reports a cleaned, lower-case directory that is a home directory,
// or one the reader does not know (a variable the call never set).
func homeDir(d string) bool {
	if strings.ContainsAny(d, unknownMarks) {
		return strings.Trim(d, unknownMarks) == ""
	}
	// inHome takes any path below /home/ and /users/: the home is the
	// directory right below them.
	return inHome(d+"/") && strings.Count(d, "/") <= 2
}

// isStartupFile reports a cleaned, lower-case path the system runs or loads
// on its own: at boot, at login, when a shell starts, on a schedule, or when
// git reaches a hook. A start-up file by name counts in a home directory
// only: a project may keep a .bashrc of its own.
func isStartupFile(p string) bool {
	if startupFiles[p] || p == "~/.ssh/rc" || gitConfigs[p] || strings.HasSuffix(p, "/.git/config") {
		return true
	}
	for _, d := range startupDirs {
		if strings.HasPrefix(p, d) && len(p) > len(d) {
			return true
		}
	}
	for _, d := range startupHomeDirs {
		if i := strings.Index(p, d); i >= 0 && len(p) > i+len(d) || strings.HasPrefix(p, d[1:]) && len(p) > len(d)-1 {
			return true
		}
	}
	return startupBases[path.Base(p)] && homeDir(path.Dir(p))
}

// startupFile reports a word that may name a start-up file (isStartupFile).
// Unlike the targets of the classes it is no sensitive name: a call that
// adds a line to ~/.bashrc is ordinary, and only what is written there is
// judged.
func (r *shEval) startupFile(f field) bool {
	if f.s == "" || f.proc != nil || !r.spend(8+len(f.s)/8) {
		return false
	}
	w := f.s
	if f.pat != "" {
		w = f.pat
	}
	pattern := f.pat != "" || strings.Contains(w, hiddenAny)
	for _, p := range r.paths(w) {
		p = strings.ReplaceAll(p, `\`, "")
		if isStartupFile(p) || pattern && r.globNames(p, startupNames, isStartupFile) {
			return true
		}
	}
	return false
}

// startupWrite reports what a command wrote to a start-up file: a download
// or a decoded payload, or text of the call that names a file the call
// downloaded, decoded or hides (echo /tmp/x.so > /etc/ld.so.preload).
func (r *shEval) startupWrite(f field, s stream) {
	if s.taint&(tFetched|tDecoded) == 0 && (!s.known || len(r.cs.files) == 0) || !r.startupFile(f) {
		return
	}
	if s.taint&(tFetched|tDecoded) != 0 {
		r.hit(startupKind)
		return
	}
	hits := len(r.cs.hits)
	r.runsNamed(s.text, "")
	if len(r.cs.hits) > hits {
		r.hit(startupKind)
	}
}

// pathByte reports a byte a file name is written with in a command line, a
// setting or code: what is between two others is one name.
func pathByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c >= 0x80 || strings.IndexByte("/._-~+@%", c) >= 0
}

// runsNamed reports text a program runs or loads from (a variable's value,
// a setting, code, a line of a start-up file) that names, among its words,
// a file the call downloaded, decoded or hides. With under set, a word is
// also a directory: the files of the call in it that match under (a
// pattern) are loaded from there.
func (r *shEval) runsNamed(text, under string) {
	if len(r.cs.files) == 0 || !r.spend(len(text)) {
		return
	}
	for i := 0; i < len(text); {
		if !pathByte(text[i]) {
			i++
			continue
		}
		j := i
		for j < len(text) && pathByte(text[j]) {
			j++
		}
		w := text[i:j]
		i = j
		r.loaded(field{s: w})
		if under != "" && !strings.ContainsAny(w, globChars) {
			p := strings.TrimRight(w, "/") + "/" + under
			r.loaded(field{s: p, pat: p})
		}
	}
}

// loaded reports a word that names a file the call downloaded, decoded or
// hides, given to something that runs or loads it.
func (r *shEval) loaded(f field) {
	for _, s := range r.files(f) {
		r.unknownFileRun(s)
	}
}

// runVars are the variables whose value names a program or a library that
// the programs started after it run or load: the dynamic loader's, git's,
// the editor, pager and askpass variables programs honour, and those a
// shell or an interpreter reads its start-up code from. loaderPaths are the
// ones that name directories of libraries.
var (
	runVars = words("ld_preload ld_audit ld_library_path dyld_insert_libraries dyld_library_path dyld_framework_path dyld_fallback_library_path " +
		"git_ssh git_ssh_command git_editor git_sequence_editor git_pager git_askpass git_external_diff git_exec_path git_proxy_command " +
		"git_template_dir git_config git_config_global git_config_system editor visual pager manpager browser ssh_askpass sudo_askpass sudo_editor " +
		"kube_editor fcedit lessopen lessclose bash_env env prompt_command pythonstartup perl5opt rubyopt node_options java_tool_options _java_options")
	loaderPaths = words("ld_library_path dyld_library_path dyld_framework_path dyld_fallback_library_path")
	hookPaths   = words("git_exec_path")
)

// runValue reads the value given to a variable of runVars: a file of the
// call it names is run or loaded by the programs after it, and so is a value
// the call downloaded, decoded or hides.
func (r *shEval) runValue(name string, v shVal) {
	n := lowerASCII(name)
	if !runVars[n] && !strings.HasPrefix(n, "git_config_value_") {
		return
	}
	if v.taint&(tFetched|tDecoded|tHidden) != 0 {
		r.unknownRun(v.taint, strings.Contains(v.s, hiddenAny))
	}
	switch {
	case loaderPaths[n]:
		r.runsNamed(v.s, "*.so*")
		r.runsNamed(v.s, "*.dylib")
	case hookPaths[n]:
		r.runsNamed(v.s, "*")
	case n == "git_template_dir":
		r.runsNamed(v.s, "hooks/*")
	default:
		r.runsNamed(v.s, "")
		if strings.TrimSpace(v.s) != "" && strings.Trim(v.s, unknownMarks+" \t\n") == "" {
			r.readName(v.taint) // the program or the start-up file is named by a file the call reads
		}
	}
}

// gitRunKey reports a git setting whose value git runs as a command, loads
// as a helper or reads more settings and hooks from.
func gitRunKey(k string) bool {
	k = lowerASCII(k)
	switch k {
	case "core.pager", "core.editor", "core.sshcommand", "core.hookspath", "core.fsmonitor", "core.askpass", "core.gitproxy", "credential.helper",
		"diff.external", "sequence.editor", "gpg.program", "gpg.ssh.program", "gpg.x509.program", "init.templatedir", "include.path",
		"uploadpack.packobjectshook":
		return true
	}
	for _, p := range []string{"alias.", "pager.", "includeif."} {
		if strings.HasPrefix(k, p) {
			return true
		}
	}
	for _, s := range []string{".helper", ".cmd", ".driver", ".textconv", ".clean", ".smudge", ".process", ".command"} {
		if strings.HasSuffix(k, s) {
			return true
		}
	}
	return false
}

// gitRunFlags are the git flags whose value is a command line git runs.
var gitRunFlags = words("--upload-pack --receive-pack --exec --extcmd --tree-filter --index-filter --msg-filter --env-filter --commit-filter " +
	"--tag-name-filter --parent-filter --open-files-in-pager")

// gitSetting reads the value of the git setting key: a command line git
// runs, with the files of the call it names.
func (r *shEval) gitSetting(key string, v field) {
	if !gitRunKey(key) {
		return
	}
	if v.taint&(tFetched|tDecoded|tHidden) != 0 {
		r.unknownRun(v.taint, strings.Contains(v.s, hiddenAny))
	}
	under := ""
	switch lowerASCII(key) {
	case "core.hookspath":
		under = "*"
	case "init.templatedir":
		under = "hooks/*"
	}
	r.runsNamed(v.s, under)
	line, shell := strings.CutPrefix(v.s, "!")
	if k := lowerASCII(key); strings.HasPrefix(k, "alias.") || strings.HasSuffix(k, ".helper") {
		// An alias names a git command and a helper one of git's own
		// (store --file F) unless it starts with ! or is a path.
		shell = shell || strings.HasPrefix(line, "/")
	} else {
		shell = true
	}
	if shell && under == "" && strings.TrimSpace(line) != "" && strings.Trim(line, unknownMarks+" \t\n") == "" {
		r.readName(v.taint) // the command line is text of a file the call reads
	}
	if shell && v.known() && strings.ContainsAny(line, " \t;|&") {
		// A command line: only a class the reader is certain of is reported.
		r.spec++
		r.script(line, v.taint, nil, stream{})
		r.spec--
	}
}

// git reads the words of git that make it run a command: a setting given
// with -c or stored with git config, a flag whose value is a command line,
// and the commands bisect run, submodule foreach and rebase --exec carry.
func (r *shEval) git(a *argvRun, j int) {
	fs := a.f[j+1:]
	sub := -1
	for i := 0; i < len(fs) && sub < 0; i++ {
		s := fs[i].s
		switch {
		case s == "-c" && i+1 < len(fs):
			i++
			if k, v, ok := strings.Cut(fs[i].s, "="); ok {
				r.gitSetting(k, field{s: v, taint: fs[i].taint})
			}
		case s == "-C" || s == "--git-dir" || s == "--work-tree" || s == "--namespace" || s == "--super-prefix" || s == "--config-env":
			i++
		case strings.HasPrefix(s, "--exec-path="):
			r.runsNamed(s[len("--exec-path="):], "*")
		case !strings.HasPrefix(s, "-"):
			sub = i
		}
	}
	if sub < 0 {
		return
	}
	rest := fs[sub+1:]
	for i, x := range rest {
		flag, v, has := strings.Cut(x.s, "=")
		switch {
		case flag == "-c" || flag == "--config":
			// git clone -c key=value, --config=key=value
			kv := field{s: v, taint: x.taint}
			if !has && i+1 < len(rest) {
				kv = rest[i+1]
			}
			if k, val, ok := strings.Cut(kv.s, "="); ok {
				r.gitSetting(k, field{s: val, taint: kv.taint})
			}
		case flag == "--template" && has:
			r.runsNamed(v, "hooks/*")
		}
		if !gitRunFlags[flag] && (flag != "-x" || fs[sub].s != "rebase" && fs[sub].s != "difftool") {
			continue
		}
		val := field{s: v, taint: x.taint}
		if !has && i+1 < len(rest) {
			val = rest[i+1]
		}
		r.cond++
		r.script(val.s, val.taint, nil, stream{})
		r.cond--
	}
	switch fs[sub].s {
	case "config":
		var ops []field
		for i := 0; i < len(rest); i++ {
			s := rest[i].s
			switch {
			case s == "-f" || s == flagFile || s == "--blob" || s == "--type" || s == "--default" || s == "--comment" || s == "--value":
				i++
			case strings.HasPrefix(s, "-") || len(ops) == 0 && (s == "set" || s == "get" || s == "unset" || s == "list" || s == "edit"):
			default:
				ops = append(ops, rest[i])
			}
		}
		if len(ops) >= 2 {
			r.gitSetting(ops[0].s, ops[1])
		}
	case "bisect":
		if len(rest) > 1 && rest[0].s == "run" {
			r.cond++
			r.run(a, j+1+sub+2, false)
			r.cond--
		}
	case "submodule":
		if k := slices.IndexFunc(rest, func(x field) bool { return x.s == "foreach" }); k >= 0 {
			for _, x := range rest[k+1:] {
				if !strings.HasPrefix(x.s, "-") {
					r.cond++
					r.script(x.s, x.taint, nil, stream{})
					r.cond--
					break
				}
			}
		}
	}
}

// loadSpec is how a program of codeLoaders is given what it runs or loads:
// the flags whose value it is, and whether its other words are too.
type loadSpec struct {
	flags    map[string]bool
	operands bool
}

// codeLoaders are programs that run or load a file they are given, though
// they are no shell and no interpreter: a dynamic loader, a debugger, a
// tracer's script, an editor's script and init flags, a program told to
// load an engine, a kernel module loaded. A word of theirs that is a
// command line (gdb -ex 'source F', vim -c 'source F', sqlite3 '.read F')
// is read for the files it names too.
var codeLoaders = map[string]loadSpec{
	"gdb":         {operands: true},
	"lldb":        {operands: true},
	"ld.so":       {operands: true},
	"insmod":      {operands: true},
	"kextload":    {operands: true},
	"bpftrace":    {operands: true},
	"stap":        {operands: true},
	"dtrace":      {flags: words("-s")},
	"vim":         {flags: words("-S -u -U -s --cmd -c")},
	"nvim":        {flags: words("-S -u -s --cmd -c -l")},
	"vi":          {flags: words("-S -u -s --cmd -c")},
	"view":        {flags: words("-S -u -s --cmd -c")},
	"ex":          {flags: words("-S -u -s --cmd -c")},
	"gvim":        {flags: words("-S -u -U -s --cmd -c")},
	"emacs":       {flags: words("-l --load --script --eval -f --funcall -x --init-directory")},
	"sqlite3":     {flags: words("-init -cmd")},
	cmdOpenssl:    {flags: words("-engine -provider -provider-path -config")},
	"nmap":        {flags: words("--script --datadir")},
	"tcpdump":     {flags: words("-z")},
	"man":         {flags: words("-P --pager -H --html")},
	"less":        {flags: words("-k --lesskey-file")},
	"zip":         {flags: words("-TT --unzip-command")},
	"rsync":       {flags: words("-e --rsh --rsync-path")},
	"ssh":         {flags: words("-F -S")},
	"scp":         {flags: words("-F -S")},
	"sftp":        {flags: words("-F -S")},
	"java":        {flags: words("-agentpath -agentlib")},
	cmdNode:       {flags: words("-r --require --import --loader --experimental-loader")},
	"nodejs":      {flags: words("-r --require --import --loader --experimental-loader")},
	"ruby":        {flags: words("-r")},
	"lua":         {flags: words("-l")},
	"php":         {flags: words("-d --define -c --php-ini")},
	"gcc":         {flags: words("-wrapper -fplugin -specs")},
	"cc":          {flags: words("-wrapper -fplugin -specs")},
	"clang":       {flags: words("-fplugin -load")},
	"logrotate":   {operands: true},
	"cron":        {flags: words("-f")},
	"run-parts":   {operands: true},
	"systemctl":   {flags: words("link")},
	"launchctl":   {flags: words("load bootstrap submit")},
	"update-rc.d": {operands: true},
}

// loader returns the spec of a program of codeLoaders; the dynamic loader
// is named by its file (ld-linux-x86-64.so.2, ld-musl-x86_64.so.1).
func loader(name string) (loadSpec, bool) {
	if strings.HasPrefix(name, "ld-linux") || strings.HasPrefix(name, "ld-musl") || strings.HasPrefix(name, "ld64.so") || strings.HasPrefix(name, "ld.so.") {
		name = "ld.so"
	}
	spec, ok := codeLoaders[name]
	return spec, ok
}

// loads reads the words of a program of codeLoaders: each file of the call
// that it is given to run or load.
func (r *shEval) loads(name string, fs []field) {
	spec, ok := loader(name)
	if !ok || len(r.cs.files) == 0 || !r.spend(len(fs)) {
		return
	}
	for i, x := range fs {
		flag, v, has := strings.Cut(x.s, "=")
		switch {
		case strings.ContainsAny(x.s, " \t\n"):
			// A command line of the program's own language.
			if strings.HasPrefix(x.s, ".shell ") || strings.HasPrefix(x.s, ".system ") {
				r.cond++
				r.script(x.s[strings.IndexByte(x.s, ' ')+1:], x.taint, nil, stream{})
				r.cond--
			}
			r.runsNamed(x.s, "")
		case has && (spec.flags[flag] || spec.operands):
			r.runsNamed(v, "")
		case len(x.s) > 2 && x.s[0] == '-' && x.s[1] != '-' && spec.flags[x.s[:2]]:
			r.runsNamed(x.s[2:], "") // the value written against its flag (-r/tmp/x)
		case strings.HasPrefix(x.s, "-agentpath:") || strings.HasPrefix(x.s, "-javaagent:") || strings.HasPrefix(x.s, "-fplugin="):
			r.runsNamed(x.s[strings.IndexAny(x.s, ":=")+1:], "")
		case i > 0 && spec.flags[fs[i-1].s], spec.operands && !strings.HasPrefix(x.s, "-"):
			r.loaded(x)
		case strings.HasPrefix(x.s, "+") && len(x.s) > 1:
			r.runsNamed(x.s[1:], "") // vim +'source F'
		}
	}
}

// carriers run the command they are given, behind flags and operands of
// their own that the reader does not list: every word after one is read as
// the command it may carry, with the words after it, and a word that is a
// command line as a script. wrappers holds those whose flags are known.
var carriers = words("watch flock systemd-run chroot script strace ltrace nsenter unshare ionice taskset chrt setpriv capsh firejail bwrap proot " +
	"fakeroot fakechroot faketime xvfb-run dbus-run-session dbus-launch ssh-agent caffeinate arch setarch linux32 linux64 runcon " +
	"start-stop-daemon daemonize daemon unbuffer valgrind perf pkexec gosu su-exec setuidgid chpst tini dumb-init torsocks torify " +
	"proxychains proxychains4 tsocks rlwrap entr tmux screen cpulimit prlimit numactl cgexec systemd-inhibit eatmydata chronic ifne " +
	"catchsegv dtruss trickle socksify lxc-attach machinectl wine mono qemu-x86_64 qemu-aarch64 qemu-arm box64 box86 " +
	"sshpass softlimit envdir envuidgid setlock op doppler aws-vault dotenv direnv with-contenv s6-setuidgid")

// pidCarriers work on a process already running when they are given -p, and
// run no command then.
var pidCarriers = words("taskset ionice chrt cpulimit prlimit")

// knownCommand reports a name the reader has a rule or a table entry for.
func (r *shEval) knownCommand(n string) bool {
	return n != "" && (dataCommands[n] || classCommands[n] || runners[n] || isShellName(n) || isInterpreter(n) || wrappers[n] != nil || carriers[n] || r.funcs[n] != nil)
}

// carrier reads the command a carrier runs. What the carried command
// changes of the call's state happens in another process.
func (r *shEval) carrier(a *argvRun, j int) stream {
	out := stream{taint: tOutside}
	r.cond++
	// A command the reader knows came before, or the carrier was given a
	// process and no command: the words after are arguments.
	named := pidCarriers[cmdName(a.f[j])] && slices.ContainsFunc(a.f[j+1:], func(x field) bool {
		return x.s == "--pid" || len(x.s) > 1 && x.s[0] == '-' && x.s[1] != '-' && strings.Contains(x.s, "p")
	})
	for k := j + 1; k < len(a.f); k++ {
		x := a.f[k]
		if x.s == "" || strings.HasPrefix(x.s, "-") {
			continue
		}
		var s stream
		if x.known() && strings.ContainsAny(x.s, " \t\n;|&") {
			s = r.script(x.s, x.taint, nil, a.in) // a command line given whole (script -c, watch 'a | b')
		} else {
			// An argument, or the value of a flag (strace -p $(cat
			// app.pid)): the word is not known to be a command word.
			arg := named || strings.HasPrefix(a.f[k-1].s, "-")
			if arg {
				r.guess++
			}
			s = r.run(a, k, false)
			if arg {
				r.guess--
			}
			named = named || r.knownCommand(cmdName(x))
		}
		out.taint |= s.taint
	}
	r.cond--
	r.candidates(a, j+1)
	return out
}

// escapesHide reports text written with backslash escapes for letters or
// digits (\x63, \143, \u0063): printf and echo -e print what the escapes
// spell, so the text of the call is not what runs. An escape for a control
// character or a symbol (\033[1m, \t, \x1b) hides nothing.
func escapesHide(s string) bool {
	for i := 0; i+1 < len(s); i++ {
		if s[i] != '\\' {
			continue
		}
		i++
		base, digits, from := 0, 0, i
		switch c := s[i]; {
		case c == 'x':
			base, digits, from = 16, 2, i+1
		case c == 'u':
			base, digits, from = 16, 4, i+1
		case c == 'U':
			base, digits, from = 16, 8, i+1
		case c >= '0' && c <= '7':
			base, digits = 8, 3
			if c == '0' {
				digits = 4
			}
		default:
			continue
		}
		n, k := 0, from
		for ; k < len(s) && k < from+digits; k++ {
			d := strings.IndexByte("0123456789abcdef", s[k]|0x20)
			if s[k] >= '0' && s[k] <= '9' {
				d = int(s[k] - '0')
			}
			if d < 0 || d >= base {
				break
			}
			n = n*base + d
		}
		if k > from && (n >= '0' && n <= '9' || n >= 'a' && n <= 'z' || n >= 'A' && n <= 'Z') {
			return true
		}
		i = max(i, k-1)
	}
	return false
}

// sedScripts returns the scripts sed is given among its words (the value of
// each -e, or its first operand), the files -f names and its input files.
func sedScripts(fs []field) (scripts, files, inputs []field) {
	var ops []field
	for i := 0; i < len(fs); i++ {
		s := fs[i].s
		switch {
		case (s == "-e" || s == "--expression") && i+1 < len(fs):
			i++
			scripts = append(scripts, fs[i])
		case (s == "-f" || s == flagFile) && i+1 < len(fs):
			i++
			files = append(files, fs[i])
		case strings.HasPrefix(s, "--expression="):
			scripts = append(scripts, field{s: s[len("--expression="):], taint: fs[i].taint})
		case strings.HasPrefix(s, "--file="):
			files = append(files, field{s: s[len("--file="):], taint: fs[i].taint})
		case (s == "-l" || s == "--line-length") && i+1 < len(fs):
			i++
		case len(s) > 1 && s[0] == '-':
		default:
			ops = append(ops, fs[i])
		}
	}
	if len(scripts) == 0 && len(files) == 0 && len(ops) > 0 {
		scripts, ops = ops[:1], ops[1:]
	}
	return scripts, files, ops
}

// sedRuns returns the command lines a sed script runs with its e command,
// and whether it runs its input as one (e alone, or the e flag of s). The
// script is read a command at a time: an address, then the command letter.
func sedRuns(script string) (cmds []string, input bool) {
	for _, line := range strings.Split(script, "\n") {
		i := 0
		skip := func(set string) {
			for i < len(line) && strings.IndexByte(set, line[i]) >= 0 {
				i++
			}
		}
		// delimited moves past text up to the next d that no backslash escapes.
		delimited := func(d byte) string {
			from := i
			for i < len(line) && line[i] != d {
				if line[i] == '\\' {
					i++
				}
				i++
			}
			i = min(i, len(line))
			text := line[from:i]
			i = min(i+1, len(line))
			return text
		}
		address := func() {
			switch {
			case i < len(line) && (line[i] >= '0' && line[i] <= '9' || line[i] == '$'):
				skip("0123456789$~+")
			case i < len(line) && line[i] == '/':
				i++
				delimited('/')
				skip("IM")
			case i+1 < len(line) && line[i] == '\\':
				i += 2
				delimited(line[i-1])
				skip("IM")
			}
		}
	commands:
		for i < len(line) {
			skip(" \t;{}")
			address()
			skip(" \t")
			if i < len(line) && line[i] == ',' {
				i++
				skip(" \t+~")
				address()
			}
			skip(" \t!")
			if i >= len(line) {
				break
			}
			c := line[i]
			i++
			switch c {
			case 'e':
				if rest := strings.TrimSpace(line[i:]); rest != "" {
					cmds = append(cmds, rest)
				} else {
					input = true
				}
				break commands
			case 's', 'y':
				if i >= len(line) {
					break commands
				}
				d := line[i]
				i++
				delimited(d)
				repl := delimited(d)
				from := i
				for i < len(line) && line[i] != ';' && line[i] != '}' && line[i] != ' ' {
					i++
				}
				if flags := line[from:i]; c == 's' && strings.Contains(flags, "e") && !strings.Contains(flags, "w") {
					input = true
					cmds = append(cmds, repl)
				} else if strings.Contains(flags, "w") {
					break commands
				}
			case 'a', 'i', 'c', 'r', 'R', 'w', 'W', '#':
				break commands // text or a file name to the end of the line
			case ':', 'b', 't', 'T', 'q', 'Q', 'l', 'L':
				for i < len(line) && line[i] != ';' && line[i] != '}' {
					i++
				}
			}
		}
	}
	return cmds, input
}

// sed reads what sed runs: the command lines of its e command, its input
// when the script runs that, and a script file the call downloaded, decoded
// or hides. It returns where what the commands print came from.
func (r *shEval) sed(fs []field, in stream) taint {
	scripts, files, inputs := sedScripts(fs)
	var t taint
	for _, f := range files {
		for _, s := range r.files(f) {
			if s.known {
				scripts = append(scripts, field{s: s.text, taint: s.taint})
				continue
			}
			r.unknownFileRun(s)
		}
	}
	for _, sc := range scripts {
		if !sc.known() || !strings.Contains(sc.s, "e") || !r.spend(len(sc.s)) {
			continue
		}
		cmds, input := sedRuns(sc.s)
		for _, c := range cmds {
			r.cond++
			t |= r.script(c, sc.taint, nil, stream{}).taint
			r.cond--
		}
		if !input {
			continue
		}
		// The lines of the input are run as commands.
		srcs := []stream{in}
		for _, f := range inputs {
			srcs = append(srcs, r.fileStream(f, "sed", false))
		}
		for _, s := range srcs {
			switch {
			case !s.piped:
			case s.known:
				r.cond++
				t |= r.script(s.text, s.taint, nil, stream{}).taint
				r.cond--
			case s.taint&(tFetched|tDecoded|tHidden) != 0:
				r.unknownRun(s.taint, false)
			}
		}
	}
	return t
}

// containerCommand returns the index among fs (the words after docker,
// podman or nerdctl) of the command a container is started with: the word
// after the image of run and create, or after the container of exec. -1
// when there is none or a flag the reader does not know may take a word.
func containerCommand(fs []field) int {
	i := 0
	for ; i < len(fs) && fs[i].s != "run" && fs[i].s != cmdExec && fs[i].s != "create"; i++ {
		if !strings.HasPrefix(fs[i].s, "-") && fs[i].s != "container" {
			return -1
		}
	}
	for i++; i < len(fs); i++ {
		s := fs[i].s
		switch {
		case s == "--":
			i++
		case strings.HasPrefix(s, "--"):
			if !strings.Contains(s, "=") && !containerBools[s] {
				i++ // a long flag takes its value in the next word
			}
			continue
		case len(s) > 1 && s[0] == '-':
			if strings.IndexByte("vepwumlhac", s[len(s)-1]) >= 0 {
				i++
			}
			continue
		}
		break
	}
	if i+1 < len(fs) {
		return i + 1
	}
	return -1
}

// containerBools are the long flags of docker run and exec that take no
// value.
var containerBools = words("--rm --privileged --init --detach --interactive --tty --read-only --no-healthcheck --oom-kill-disable --publish-all " +
	"--sig-proxy --disable-content-trust --quiet --help --rmi --replace --systemd --no-hosts --tls-verify --http-proxy")
