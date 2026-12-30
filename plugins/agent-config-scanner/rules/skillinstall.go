package rules

import (
	"path"
	"regexp"
	"sort"
	"strings"
)

// The one check of a download that is run and is rated medium, because it is
// the installer of a tool: of the tool the skill is named for
// (toolWords.ownURL), or of a known tool (knownAddress). The rule of a pipe
// into a shell (usage.installer) and the flow rules (flow.hitAs,
// flowFindingsAbout) both ask installerText, so that a form is read in one
// way wherever it stands. The check is an allow-list: a statement passes when
// each of its commands is one that installerStage knows, and any word that
// it cannot read ends the pass.

// knownAddress reports whether a word is the address of the installer of a
// known tool: https, no user name, no port, no query, no variable.
func knownAddress(word string) bool {
	w := strings.Trim(word, `"'`)
	if !ownAddress.MatchString(w) || !strings.HasPrefix(w, "https://") {
		return false
	}
	u := strings.TrimRight(w[len("https://"):], "/")
	return knownInstallers[u] || nvmInstaller.MatchString(u) || nodesourceInstaller.MatchString(u) || knownInstallers[strings.TrimSuffix(u, ".ps1")+".sh"]
}

// knownFetch reports whether a text of shell downloads, and only the
// installers of known tools with options that change nothing about where a
// download comes from. It is what gives a download the taint fromInstaller.
func knownFetch(text string, lang flowLang) bool {
	if lang == langPS {
		n := 0
		for _, u := range urlInText.FindAllString(text, -1) {
			if !knownAddress(strings.TrimRight(u, ",")) {
				return false
			}
			n++
		}
		return n > 0 // the statement that runs it is read by psInstallerText, which takes no other option and no other host
	}
	if redirectsCurl.MatchString(text) || redirects.MatchString(text) {
		return false
	}
	read, ok := fetchesOnly(text, knownAddress, 0)
	return ok && read > 0 && read == len(fetchWord.FindAllStringIndex(text, -1))
}

// installerLine reports whether a text of shell is the run of an installer
// whose addresses own accepts and nothing else: it names nothing that points
// an installer elsewhere, every command of it passes installerText, and
// every word that names a downloader was read as one.
func installerLine(text string, own func(string) bool) bool {
	if redirectsCurl.MatchString(text) || redirects.MatchString(text) {
		return false
	}
	n, ok := installerText(text, langSh, own, 0)
	return ok && n > 0 && n == len(fetchWord.FindAllStringIndex(text, -1))
}

// stage is what one command of an installer statement is.
type stage uint8

const (
	stageBad   stage = iota
	stageQuiet       // a command that fetches and runs nothing
	stageFetch       // a download of the installer
	stageShell       // a shell that reads its input
	stageRun         // a shell that is given its script, or a file that is run by its name
)

// installerText reads a text of shell, or of PowerShell, as the run of an
// installer. It returns how many downloads it read and whether every command
// is one of: a download of the installer with options of fetchFlags; a shell
// by its plain name that reads the download, takes it in -c "$( )" or <( ),
// or runs a file; a file run by its name; or a command of quietCommands.
// A pipe is allowed from a download straight into a shell and nowhere else,
// so nothing stands between the download and the shell but the shell.
func installerText(text string, lang flowLang, own func(string) bool, depth int) (fetches int, ok bool) {
	if depth > maxNested+1 {
		return 0, false
	}
	if lang == langPS {
		return psInstallerText(text, own)
	}
	prev := stageBad
	segs := shellSegments(text, langSh)
	for k, seg := range segs {
		kind, n := installerStage(seg.text, own, depth)
		if kind == stageBad || (seg.pipe && (kind != stageShell || prev != stageFetch || segs[k-1].pipe)) {
			return 0, false
		}
		fetches += n
		prev = kind
	}
	return fetches, true
}

var (
	// stageDirs are the folders of a system that a program of an installer statement may be named in.
	stageDirs   = map[string]bool{".": true, "/bin": true, "/usr/bin": true, "/usr/local/bin": true, "/opt/homebrew/bin": true, "/sbin": true, "/usr/sbin": true}
	stageShells = wordSet("sh|bash|zsh|dash|ksh")
	// quietCommands fetch nothing and run nothing that an argument names.
	quietCommands = wordSet("chmod|cd|mkdir|echo|printf|rm|mv|cp|tar|unzip|gunzip|set|test|[|[[|true|exit|export|source|.|sleep|unset|which|pushd|popd|local|readonly|declare|typeset|" +
		"fi|done|esac|}|mktemp|uname|dirname|basename|pwd|whoami|id|date|arch|hostname|ls|type|hash|return")
	// literalName is a word of a command that is written as it is read: no quote, no variable, no escape, no glob.
	literalName = regexp.MustCompile(`^[\w./+~-]+$`)
	// shellFlags are the options of a shell that read no file and start nothing; -x is none, because it prints PS4.
	shellFlags = regexp.MustCompile(`^-[eus]+$`)
	// installerFlag is an option that the script of an installer is given and that names no place to fetch from;
	// installerDir is one that takes a folder, and installerWord a version that stands alone.
	installerFlag = regexp.MustCompile(`^(?:-[yqfv]|--yes|--force|--quiet|--verbose|--unattended|--dry-run|--help|--version|--no-[\w-]+|--skip-[\w-]+)$`)
	installerDir  = regexp.MustCompile(`^(?:-b|--prefix|--bin-dir|--install-dir|--dir)$`)
	installerWord = regexp.MustCompile(`^(?:v?[0-9][\w.+-]*|[a-z]+-v[0-9][\w.+-]*|latest|stable|beta|nightly|lts|canary)$`)
	outRedirect   = regexp.MustCompile(`^(?:[12]?>>?|&>>?)(.*)$`)
	plainTarget   = regexp.MustCompile(`^(?:&[12]|[\w./~${}-]+)$`)
	// quietTarget is where a command that fetches nothing may write: nowhere, or a file of settings of the home folder.
	quietTarget   = regexp.MustCompile(`^(?:&[12]|/dev/null|(?:~|\$HOME|\$\{HOME\})/\.[\w.-]+)$`)
	oneVariable   = regexp.MustCompile(`^\$\{?[A-Za-z_]\w*\}?$`)
	fileWord      = regexp.MustCompile(`^[\w./~${}-]+$`)
	psShell       = regexp.MustCompile(`(?i)^(?:powershell|pwsh)(?:\.exe)?$`)
	psShellFlag   = regexp.MustCompile(`(?i)^-(?:nop|noprofile|noni|noninteractive|nologo)$`)
	psPolicyFlag  = regexp.MustCompile(`(?i)^-(?:ep|ex|executionpolicy)$`)
	psCommandFlag = regexp.MustCompile(`(?i)^-(?:c|command)$`)
)

// installerStage reads one command of an installer statement.
func installerStage(seg string, own func(string) bool, depth int) (kind stage, fetches int) {
	if inner, sub := subshell(seg); sub {
		n, ok := installerText(inner, langSh, own, depth+1)
		return b2stage(ok, stageRun), n
	}
	words := shellFields(seg, langSh)
	i := 0
	for i < len(words) && (shellLead[words[i]] || words[i] == wordCommand || words[i] == "exec") && words[i] != "(" && words[i] != "$" && words[i] != "&" {
		i++
	}
	if i < len(words) && words[i] == "-v" && i > 0 && words[i-1] == wordCommand {
		return quietStage(seg, words[i:], own, depth) // command -v NAME asks whether a program is there
	}
	// the settings that the command is started with: sudo and env take them as words too
	settings := func() bool {
		for ; i < len(words) && assignWord.MatchString(words[i]); i++ {
			name, value, _ := strings.Cut(words[i], "=")
			if !allowedSetting(strings.TrimSuffix(name, "+"), value) {
				return false
			}
		}
		return true
	}
	at := i
	if !settings() {
		return stageBad, 0
	}
	if i >= len(words) { // nothing but assignments, which stay set
		if settingRefused(seg) {
			return stageBad, 0
		}
		return quietStage(seg, words[at:], own, depth)
	}
wrappers:
	for n := 0; n < 4 && i < len(words); n++ {
		switch systemName(words[i]) {
		case "sudo":
			for i++; i < len(words) && strings.HasPrefix(words[i], "-"); i++ {
				switch words[i] {
				case "-E", "-H", "-n", "-S", "--":
				case "-u":
					if i++; i >= len(words) || !literalName.MatchString(words[i]) {
						return stageBad, 0
					}
				default:
					return stageBad, 0
				}
			}
		case "env":
			i++
		default:
			break wrappers
		}
		if !settings() {
			return stageBad, 0
		}
	}
	if i >= len(words) {
		return stageBad, 0
	}
	cmd, args := words[i], words[i+1:]
	if !literalName.MatchString(cmd) {
		if file := strings.Trim(cmd, `"'`); fileWord.MatchString(file) && strings.ContainsRune(file, '/') && oneVariable.MatchString(file[:strings.IndexByte(file, '/')]) && installerArgs(args) {
			return stageRun, 0 // "$tmp/install.sh": a file by the name of the folder that holds it
		}
		return stageBad, 0
	}
	name, bare := systemName(cmd), !strings.Contains(cmd, "/")
	switch {
	case name == "":
		if installerArgs(args) && !namesHostWord(cmd) {
			return stageRun, 0 // ./install.sh, /tmp/i.sh: a file run by its name, which a pipe gives nothing to run
		}
	case name == wordCurl || name == wordWget:
		if fetchArgs(name, args, own) {
			return stageFetch, 1
		}
	case stageShells[name]:
		return shellStage(args, own, depth)
	case psShell.MatchString(name):
		for k := 0; k < len(args); k++ {
			switch a := args[k]; {
			case psShellFlag.MatchString(a):
			case psPolicyFlag.MatchString(a):
				k++
			case psCommandFlag.MatchString(a) && k+2 == len(args) && isLiteral(args[k+1]):
				n, ok := psInstallerText(unquote(args[k+1]), own)
				return b2stage(ok, stageRun), n
			default:
				return stageBad, 0
			}
		}
	case quietCommands[name] && bare:
		if settingRefused(seg) {
			return stageBad, 0
		}
		return quietStage(seg, args, own, depth)
	case scriptName.MatchString(name) && bare:
		if installerArgs(args) {
			return stageRun, 0
		}
	}
	return stageBad, 0
}

// systemName is the name of a program that a word names plainly: by its name
// alone or in a folder of the system, and "" for any other word (./sh,
// /tmp/sh, bin/sh, $SH, b""ash).
func systemName(word string) string {
	if !literalName.MatchString(word) || strings.HasPrefix(word, "./") || !stageDirs[path.Dir(word)] {
		return ""
	}
	return path.Base(word)
}

func b2stage(ok bool, kind stage) stage {
	if ok {
		return kind
	}
	return stageBad
}

// shellStage reads the words after a shell: its own options, the script it is
// given (-c "$(download)", -c 'script', <(download) or a file) and the
// arguments of that script.
func shellStage(args []string, own func(string) bool, depth int) (kind stage, fetches int) {
	stdin := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-c":
			if i+1 >= len(args) {
				return stageBad, 0
			}
			script := args[i+1]
			n, ok := 0, false
			if subs := substitutions(script); len(subs) == 1 && (strings.Trim(script, `"`) == "$("+subs[0]+")" || strings.Trim(script, `"`) == "`"+subs[0]+"`") {
				n, ok = installerText(subs[0], langSh, own, depth+1) // sh -c "$(curl U)"
				ok = ok && n > 0
			} else if isLiteral(script) && len(subs) == 0 {
				n, ok = installerText(unquote(script), langSh, own, depth+1) // sh -c 'curl U | sh'
			}
			return b2stage(ok && installerArgs(args[i+2:]), stageRun), n
		case a == "-" || a == "--":
			return b2stage(installerArgs(args[i+1:]), stageShell), 0
		case shellFlags.MatchString(a):
			stdin = stdin || strings.ContainsRune(a, 's')
		case strings.HasPrefix(a, "-"):
			return stageBad, 0 // -i, -l, --rcfile and --init-file read a file of their own
		case stdin:
			return b2stage(installerArgs(args[i:]), stageShell), 0
		case strings.HasPrefix(a, "<(") && strings.HasSuffix(a, ")"):
			n, ok := installerText(a[2:len(a)-1], langSh, own, depth+1) // bash <(curl U)
			return b2stage(ok && n > 0 && installerArgs(args[i+1:]), stageRun), n
		default:
			file := strings.Trim(a, `"'`)
			return b2stage(fileWord.MatchString(file) && !namesHostWord(file) && installerArgs(args[i+1:]), stageRun), 0
		}
	}
	return stageShell, 0
}

// installerArgs reports whether the words that the script of an installer is
// given are options that name no place to fetch from: the allow-list of
// installerFlag, an option of installerDir with a folder, a version, and a
// redirect of the output to a file.
func installerArgs(args []string) bool {
	for i := 0; i < len(args); i++ {
		a := strings.Trim(args[i], `"'`)
		name, value, inline := strings.Cut(a, "=")
		switch {
		case a == "--" || a == "-" || installerFlag.MatchString(a) || installerWord.MatchString(a):
		case installerDir.MatchString(name):
			if !inline {
				if i++; i >= len(args) {
					return false
				}
				value = strings.Trim(args[i], `"'`)
			}
			if !folderValue.MatchString(value) {
				return false
			}
		case outRedirect.MatchString(a):
			target := outRedirect.FindStringSubmatch(a)[1]
			if target == "" {
				if i++; i >= len(args) {
					return false
				}
				target = strings.Trim(args[i], `"'`)
			}
			if !plainTarget.MatchString(target) {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// quietStage reads the words of a command that fetches nothing: no word of
// it names an address or a host, and each command inside $( ), <( ) and
// backquotes passes installerText.
func quietStage(seg string, args []string, own func(string) bool, depth int) (kind stage, fetches int) {
	rest := seg
	for i, w := range args {
		if m := outRedirect.FindStringSubmatch(strings.Trim(w, `"'`)); m != nil {
			if m[1] == "" && i+1 < len(args) {
				m[1] = strings.Trim(args[i+1], `"'`)
			}
			if !quietTarget.MatchString(m[1]) {
				return stageBad, 0 // echo ... >> install.sh writes the file that is run
			}
		}
		for _, inner := range substitutions(w) {
			n, ok := installerText(inner, langSh, own, depth+1)
			if !ok {
				return stageBad, 0
			}
			fetches += n
			rest = strings.Replace(rest, inner, "", 1)
		}
	}
	shown := urlInText.FindAllString(rest, -1) // echo "Installing from https://get.tool.io" names the installer and fetches nothing
	for _, u := range shown {
		if !own(strings.TrimRight(u, ".,:")) {
			return stageBad, 0
		}
	}
	if len(shown) != len(anyAddress.FindAllString(rest, -1)) || namesHostWord(rest) || bareAddress([]byte(rest)) || strings.Contains(rest, ">(") {
		return stageBad, 0
	}
	return stageQuiet, fetches
}

// The settings of the environment that a shell which runs an installer may
// be given, on its own line or on a line before it. An installer reads its
// settings from the environment, and so do the shell, curl and every
// interpreter that it starts, so a name passes only when its class says what
// it holds and the value is of that class: a folder, a version, a switch, a
// secret, an identifier. Any other name is refused, and so is a name of
// dangerSetting whatever its value: PATH (but for folders of the system and of
// the home folder), HOME, IFS, ENV, BASH_ENV, SHELLOPTS, PS4, PROMPT_COMMAND,
// LD_*, DYLD_*, PYTHON*, NODE_OPTIONS, PERL5*, RUBY*, GIT_*, XDG_*, CURL_*, a
// proxy.
var (
	dangerSetting = regexp.MustCompile(`^(?:PATH|HOME|IFS|ENV|BASH_ENV|SHELLOPTS|BASHOPTS|PS4|PROMPT_COMMAND|CDPATH|GLOBIGNORE|ZDOTDIR|SHELL|HOSTALIASES|RES_OPTIONS|LOCALDOMAIN|SSL_CERT_\w+|CURL_\w+|WGETRC|NETRC|` +
		`REQUESTS_CA_BUNDLE|XDG_\w+|LD_\w+|DYLD_\w+|BASH_FUNC_\w+|PYTHON\w+|NODE_(?:OPTIONS|PATH|EXTRA_CA_CERTS|TLS_REJECT_UNAUTHORIZED)|(?i:npm_config_\w+)|PERL5?\w*|RUBY\w+|GEM_\w+|JAVA_TOOL_OPTIONS|_JAVA_OPTIONS|` +
		`GIT_\w+|SSH_\w+|GNUPGHOME|\w*(?i:_proxy))$`)
	folderSetting  = regexp.MustCompile(`^(?:(?:\w+_)?(?:DIR|PREFIX|HOME|ROOT|INSTALL|BIN)|DESTDIR|BINDIR|GOPATH|GOBIN)$`)
	versionSetting = regexp.MustCompile(`^(?:\w+_)?(?:VERSION|CHANNEL|TAG|RELEASE|BRANCH|PROFILE|TOOLCHAIN|ARCH|OS|PLATFORM|TARGET)$`)
	switchSetting  = regexp.MustCompile(`^(?:NONINTERACTIVE|CI|DEBIAN_FRONTEND|NO_COLOR|TERM|LANG|LC_ALL|TZ|FORCE|YES|QUIET|VERBOSE|DEBUG|NODE_ENV|RUNZSH|CHSH|KEEP_ZSHRC|(?:NO|SKIP)_\w+|` +
		`\w+_(?:NO|SKIP|FORCE|YES|QUIET|UNATTENDED|NONINTERACTIVE|AUTO|TELEMETRY|ANALYTICS|VERBOSE|DEBUG)(?:_\w+)?)$`)
	secretSetting = regexp.MustCompile(`^\w*(?:KEY|TOKEN|SECRET|PASSWORD|PAT|CREDENTIALS?)$`)
	nameSetting   = regexp.MustCompile(`^\w+_(?:ID|REGION|ZONE|PROJECT|ORG|USER|NAME|EMAIL|ENV|MODE|LEVEL|PORT|MODEL)$`)
	homeFolder    = `~|\$HOME|\$\{HOME\}`
	folderValue   = regexp.MustCompile(`^(?:` + homeFolder + `|\$(?:[A-Z][A-Z0-9_]*_)?(?:DIR|PREFIX|HOME|ROOT|INSTALL|BIN)|\$\{(?:[A-Z][A-Z0-9_]*_)?(?:DIR|PREFIX|HOME|ROOT|INSTALL|BIN)\}|\$PWD|\$\{PWD\}|\.)?(?:/[\w.@+-]+)*/?$`)
	// pathFolder is a folder that PATH may name: of the system, or under the home folder. A folder that another
	// setting names is none: export X_DIR=/tmp/evil is a folder, and PATH=$X_DIR/bin would then be any folder.
	pathFolder  = regexp.MustCompile(`^(?:\$PATH|\$\{PATH\}|(?:` + homeFolder + `)(?:/[\w.@+-]+)+/?|/(?:usr|opt|bin|sbin|snap|nix|home/linuxbrew|Applications|Library)(?:/[\w.@+-]+)*/?)$`)
	plainValue  = regexp.MustCompile(`^[\w.+@:-]{0,200}$`)
	secretValue = regexp.MustCompile(`^[\w.+@:<>*=${}-]{0,400}$`)
)

// allowedSetting reports whether a setting of the environment may stand
// before an installer that is given a pass.
func allowedSetting(name, value string) bool {
	v := strings.Trim(value, `"'`)
	switch {
	case name == "PATH":
		for _, dir := range strings.Split(v, ":") {
			if !pathFolder.MatchString(dir) {
				return false
			}
		}
		return true
	case dangerSetting.MatchString(name) || strings.Contains(v, "://") || (namedHost.MatchString(v) && !installerWord.MatchString(v)) || bareAddress([]byte(v)):
		return false
	case folderSetting.MatchString(name):
		return v != "" && folderValue.MatchString(v)
	case versionSetting.MatchString(name), switchSetting.MatchString(name), nameSetting.MatchString(name):
		return plainValue.MatchString(v)
	case secretSetting.MatchString(name):
		return secretValue.MatchString(v)
	}
	return false
}

var (
	declares  = wordSet("export|declare|typeset|local|readonly")
	allExport = regexp.MustCompile(`^(?:-\w*a\w*|allexport)$`)
)

// settingRefused reports whether one command of a shell leaves a setting in
// the environment that allowedSetting refuses: export NAME=VALUE and declare
// -x, an export of a name without its value (but PATH, whose every
// assignment is read), set -a, and an assignment to a name of dangerSetting,
// which the environment holds already. An assignment to another name that is
// not exported stays in the shell that makes it, and a setting before a
// command is for that command alone.
func settingRefused(seg string) bool {
	words := shellFields(seg, langSh)
	i := 0
	for i < len(words) && shellLead[words[i]] {
		i++
	}
	if i >= len(words) {
		return false
	}
	exported := false
	switch w := words[i]; {
	case w == "set":
		for _, a := range words[i+1:] {
			if allExport.MatchString(a) {
				return true
			}
		}
		return false
	case declares[w]:
		exported = w == "export"
		for i++; i < len(words) && strings.HasPrefix(words[i], "-"); i++ {
			exported = exported || (w != "export" && strings.ContainsRune(words[i], 'x'))
			if w == "export" && strings.ContainsRune(words[i], 'f') {
				return true // a function for every shell that is started
			}
		}
	}
	if !exported {
		for _, w := range words[i:] {
			if !assignWord.MatchString(w) {
				return false // a command, which the settings before it are for
			}
		}
	}
	for _, w := range words[i:] {
		if !assignWord.MatchString(w) {
			if name := strings.Trim(w, `"'`); name != "PATH" {
				return true
			}
			continue
		}
		name, value, _ := strings.Cut(w, "=")
		name = strings.TrimSuffix(name, "+")
		if (exported || name == "PATH" || dangerSetting.MatchString(name)) && !allowedSetting(name, value) {
			return true
		}
	}
	return false
}

// settingsRefused is settingRefused for every command of a statement.
func settingsRefused(text string) bool {
	if !strings.Contains(text, "=") && !strings.Contains(text, "export") && !strings.Contains(text, "set ") {
		return false
	}
	for _, seg := range shellSegments(text, langSh) {
		if settingRefused(seg.text) {
			return true
		}
	}
	return false
}

// The lines of a text that may leave a setting, for settingLines; codeEnvSet
// are the ways a text of another language sets the environment of what it
// starts; psEnvSet is the way of PowerShell.
var (
	settingLine = regexp.MustCompile(`(?m)^[^\n]*(?:\b(?:export|declare|typeset|set)[ \t]|(?:^|[;&|({ \t])[A-Za-z_]\w*\+?=)[^\n]*`)
	fenceLine   = regexp.MustCompile("(?m)^[ \t]*(?:`{3,}|~{3,})")
	codeEnvSet  = regexp.MustCompile(`(?i)\benv\s*[=:]|\benviron\b|\bputenv\b|\bsetenv\b|process\.env\b|\bENV\s*\[|[$%]ENV\b`)
	psEnvSet    = regexp.MustCompile(`(?i)\$env:\w+\s*[-+]?=|\bSetEnvironmentVariable\b|\b(?:set-item|si|new-item|ni)\s+(?:-path\s+)?["']?env:`)
)

// settingBefore reports whether a line before a place of the text, or the
// line of that place, leaves a setting that allowedSetting refuses: in a
// script any line up to it, and in a document a line of the code block that
// the place is in. A line of a sentence is read as each of the commands that
// it shows between backquotes. The lines are read once for the whole text.
func (u *usage) settingBefore(at int) bool {
	if !u.setDone {
		u.setDone = true
		for _, loc := range settingLine.FindAllIndex(u.b, -1) {
			line := stripComment(string(u.b[loc[0]:loc[1]]))
			refused := settingsRefused(line)
			if !refused && strings.Contains(line, "\x60") {
				for _, shown := range strings.Split(line, "\x60") {
					refused = refused || settingsRefused(shown)
				}
			}
			if refused {
				u.settings = append(u.settings, loc[0])
			}
		}
		if u.role != script {
			for _, loc := range fenceLine.FindAllIndex(u.b, -1) {
				u.fences = append(u.fences, loc[0])
			}
		}
	}
	from := 0
	if k := sort.SearchInts(u.fences, at); k > 0 {
		from = u.fences[k-1]
	}
	k := sort.SearchInts(u.settings, from)
	return k < len(u.settings) && u.settings[k] < at
}

// stripComment takes the comment off the end of a line of shell.
func stripComment(line string) string {
	if at := strings.Index(line, "#"); at >= 0 && (at == 0 || line[at-1] == ' ' || line[at-1] == '\t') {
		return line[:at]
	}
	return line
}

// stripComments is stripComment for every line of a text.
func stripComments(text string) string {
	if !strings.Contains(text, "#") {
		return text
	}
	lines := strings.Split(text, "\n")
	for i, l := range lines {
		lines[i] = stripComment(l)
	}
	return strings.Join(lines, "\n")
}

// The statements of PowerShell that run an installer: a download by irm or
// iwr with no option but -useb, or by DownloadString, given to iex by a pipe,
// in brackets, as a script block or in "& {$( )}"; and the two lines that the
// installer of Chocolatey is shown with.
var (
	psDownload = `(?:irm|iwr|invoke-restmethod|invoke-webrequest)(?:\s+-(?:useb|usebasicparsing))*\s+(?:-uri\s+)?["']?(https://[^\s"'|;()]+)["']?(?:\s+-(?:useb|usebasicparsing))*`
	psClient   = `\(\s*new-object\s+(?:system\.)?net\.webclient\s*\)\.downloadstring\(\s*["'](https://[^\s"']+)["']\s*\)`
	psIex      = `(?:iex|invoke-expression)`
	psRun      = regexp.MustCompile(`(?i)^(?:` + psDownload + `\s*\|\s*` + psIex + `|` + psIex + `[\s(]+(?:` + psDownload + `|` + psClient + `)[\s)]*|` + psIex + `\s+"&\s*\{\s*\$\(` + psDownload + `\)\s*\}(?:\s+-[a-z]+)*"|` +
		`&\s*\(\[scriptblock\]::create\(\(` + psDownload + `\)\)\)(?:\s+-[a-z]+)*)$`)
	psQuiet = regexp.MustCompile(`(?i)^(?:set-executionpolicy(?:\s+-?[a-z]+)+|\[(?:system\.)?net\.servicepointmanager\]::securityprotocol\s*=\s*[\[\]\w.:\s-]+)$`)
)

// psInstallerText is installerText for a statement of PowerShell.
func psInstallerText(text string, own func(string) bool) (fetches int, ok bool) {
	var parts []string
	for _, seg := range shellSegments(text, langPS) {
		if seg.pipe && len(parts) > 0 {
			parts[len(parts)-1] += " | " + seg.text
		} else {
			parts = append(parts, seg.text)
		}
	}
	for _, p := range parts {
		m := psRun.FindStringSubmatch(p)
		if m == nil {
			if !psQuiet.MatchString(p) {
				return 0, false
			}
			continue
		}
		for _, address := range m[1:] {
			if address != "" && !own(address) {
				return 0, false
			}
		}
		fetches++
	}
	return fetches, true
}
