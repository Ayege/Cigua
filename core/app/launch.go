package app

import (
	"encoding/base64"
	"iter"
	"maps"
	"slices"
	"strings"
	"unicode/utf16"

	"github.com/ayege/cigua/core/domain"
)

// The launch-line reader the agent-config scanner and the filesystem
// inventory share (B333): a command the scanner checks is the command the
// inventory lists. It unwraps the launchers an MCP server's command goes
// through, so the checks see the command that actually runs: npm's Windows
// shims (npx.cmd), cmd /c and /k, sh -c and its relatives, PowerShell
// -Command and env (B199), PowerShell -EncodedCommand, sudo and doas
// (B244), and the package managers' own runners: npm exec, pnpm dlx, yarn
// dlx and bun x (B224), and their create commands: npm init and create,
// pnpm create, yarn create and bun create (B416), and the commands that run
// the command after them: exec, command, time, coproc, nohup, nice, timeout,
// setsid and cmd's call (B561 audit).
// Flow control reads the files a command line writes with the same
// tokenizer and launchers (shellwrites.go, B244).

// posixShells run the command line given after -c.
var posixShells = map[string]bool{"sh": true, "bash": true, "zsh": true, "dash": true, "ash": true, "ksh": true, "fish": true}

// IsShell reports a command name (CommandName) that runs a command line
// rather than a server: a POSIX shell, cmd or PowerShell.
func IsShell(name string) bool {
	return posixShells[name] || name == "cmd" || name == "powershell" || name == "pwsh"
}

// Launch is one command a server's launch line runs.
type Launch struct {
	Cmd  string   // CommandName of the program
	Args []string // its arguments
	Via  []string // the launchers it was unwrapped from, outermost first ("cmd /c")
	Line string   // the command line it came from, as the launcher reads it
	// Behind is the command whose arguments held this launch when the reader
	// does not unwrap that command; empty for a launch it unwraps exactly.
	Behind string
}

const (
	maxUnwrapDepth = 4  // launchers inside launchers
	maxLaunches    = 32 // commands per launch line
)

// CommandName is the program a command names, as the OS resolves it: lower
// case (Windows and macOS file systems ignore case), without its directory,
// and without a Windows executable or shim extension, so `C:\...\NPX.CMD`
// is npx.
func CommandName(cmd string) string {
	s := strings.ToLower(strings.Trim(strings.TrimSpace(cmd), `"'`))
	s = strings.ReplaceAll(s, "\\", "/")
	if i := strings.LastIndexByte(s, '/'); i >= 0 {
		s = s[i+1:]
	}
	for _, ext := range []string{".exe", ".cmd", ".bat", ".com", ".ps1"} {
		if strings.HasSuffix(s, ext) && len(s) > len(ext) {
			return strings.TrimSuffix(s, ext)
		}
	}
	return s
}

// Launches returns every command the launch line command+args runs, with
// launchers unwrapped up to maxUnwrapDepth levels and each command list
// split at its operators (&&, ||, &, |, ;). A command that is not a known
// launcher, or a launcher whose command line cannot be found, is returned
// as itself. A command line a shell runs (sh -c, cmd /c, PowerShell
// -Command, npx -c) is read as the flow reader reads one (shellwrites.go,
// B561): past the reserved words and assignments before a command (if,
// then, do, {, A=1), and into its command substitutions ($(...), `...`,
// also double-quoted). whole is false when the line has more commands than
// maxLaunches or nests more launchers than maxUnwrapDepth: the launches
// returned are then not all it runs, and the caller reports that and does
// not trust them as the whole. A package runner among the arguments of a
// command that is not a launcher is a launch with Behind set to that command.
func Launches(command string, args []string) (out []Launch, whole bool) {
	whole = true
	var walk func(cmd string, args, pre, via []string, line string, depth int, sh bool)
	behind := "" // the command whose arguments walk is reading for a runner
	var commands func(words, via []string, line string, depth int, sh bool)
	// expand walks the command substitutions in words, which a shell runs
	// before the command they belong to.
	expand := func(words, via []string, depth int) {
		for _, s := range substitutions(words) {
			if depth >= maxUnwrapDepth {
				whole = false
				continue
			}
			inner := commandWords(s, '\\', true)
			commands(inner, append(via[:len(via):len(via)], "command substitution"), plainLine(inner), depth+1, true)
		}
	}
	// commands walks each command of a command line's words. sh is set for
	// a line a shell reads: what comes before a command's name (reserved
	// words, assignments) and its redirections are read, and so are the
	// command substitutions in them and in the words of a command that is
	// not a launcher (a launcher's line is read whole, by its unwrapping).
	commands = func(words, via []string, line string, depth int, sh bool) {
		for _, c := range split(words) {
			if len(out) >= maxLaunches {
				whole = false
				return
			}
			start, pre := c.words, c.writes
			// cmd's if is followed by a condition, not a command: the
			// command after it is read as behind if.
			cmdIf := len(c.words) > 0 && strings.EqualFold(c.words[0], "if") && len(via) > 0 && strings.HasPrefix(via[len(via)-1], "cmd /")
			if sh && !cmdIf {
				start = pwshAssigned(commandStart(c.words))
				pre = slices.Concat(c.words[:len(c.words)-len(start)], c.writes)
			}
			if len(start) == 0 {
				expand(pre, via, depth)
				continue
			}
			walk(start[0], start[1:], pre, via, line, depth, sh)
		}
	}
	// walk reads one command: pre are the words of a shell line that belong
	// to it but are not its name or arguments.
	walk = func(cmd string, args, pre, via []string, line string, depth int, sh bool) {
		name := CommandName(cmd)
		words, wrapper, launcher := unwrap(name, args)
		if sh {
			expand(pre, via, depth)
			if !launcher {
				expand(append([]string{cmd}, args...), via, depth)
			}
		}
		if launcher {
			if depth >= maxUnwrapDepth {
				whole = false // the line it runs is not read
			} else {
				via = append(via[:len(via):len(via)], wrapper)
				commands(words, via, plainLine(words), depth+1, sh || IsShell(name))
				return
			}
		}
		out = append(out, Launch{Cmd: name, Args: args, Via: via, Line: line, Behind: behind})
		if _, prefix := prefixCommands[name]; behind == "" && !launcher && !prefix && !runnerCommands[name] {
			// Every runner among the arguments is tried, not only the first:
			// an option's value can name a runner (strace -o npx npx pkg,
			// start "npx" npx pkg).
			words, shallow := flattenWords(args)
			whole = whole && shallow
			tries := 0
			for _, c := range split(words) {
				for j, w := range c.words {
					if !runnerCommands[CommandName(w)] {
						continue
					}
					if tries++; tries > maxLaunches || len(out) >= maxLaunches {
						whole = false
						break
					}
					n := len(out)
					behind = name
					walk(w, c.words[j+1:], nil, via, line, depth+1, false)
					behind = ""
					// A package already found, exactly or behind, is not
					// reported again at this reading's lower severity.
					kept := slices.DeleteFunc(out[n:], func(l Launch) bool {
						_, specs := l.Packages()
						return len(specs) == 0 || slices.ContainsFunc(out[:n], func(o Launch) bool {
							_, seen := o.Packages()
							return o.Cmd == l.Cmd && slices.Equal(seen, specs)
						})
					})
					out = out[:n+len(kept)]
				}
			}
		}
		// npx -c and --call run a command line in a shell beside the
		// packages npx fetches (B419): its commands are launches too.
		if call, ok := npxCall(name, args); ok {
			if depth >= maxUnwrapDepth {
				whole = false
				return
			}
			words := commandWords(call, '\\', true)
			commands(words, append(via[:len(via):len(via)], name+" -c"), plainLine(words), depth+1, true)
		}
	}
	walk(command, args, nil, nil, strings.Join(append([]string{command}, args...), " "), 0, false)
	return out, whole
}

// runnerCommands are the commands that fetch and run a package: the package
// runners and the package managers whose subcommands are runners.
var runnerCommands = func() map[string]bool {
	m := map[string]bool{}
	for _, names := range []iter.Seq[string]{maps.Keys(launchRunners), maps.Keys(managerRunners)} {
		for k := range names {
			m[strings.Fields(k)[0]] = true
		}
	}
	return m
}()

// flattenWords returns args with each word that holds white space read as
// the command line it may be (eval "npx x", iex 'npx x'), down to the depth
// the launchers nest. whole is false when a word that holds white space is
// left unread at that depth.
func flattenWords(args []string) (words []string, whole bool) {
	whole = true
	var flat func(ws []string, d int)
	flat = func(ws []string, d int) {
		for _, w := range ws {
			switch {
			case !strings.ContainsAny(w, " \t\n"):
				// A PowerShell array is one word ('-y','pkg' reads as -y,pkg).
				words = append(words, strings.FieldsFunc(w, func(r rune) bool { return r == ',' })...)
			case d >= maxUnwrapDepth:
				whole = false
				words = append(words, w)
			default:
				flat(commandWords(w, '\\', true), d+1)
			}
		}
	}
	flat(args, 0)
	return words, whole
}

// pwshAssigned drops a PowerShell assignment before the command whose
// output it takes ($x = npx ..., $env:X += npx ..., $x=npx ...; B561 audit).
// In a POSIX shell $x = npx runs the command $x names, so npx is read there
// too, the safe way.
func pwshAssigned(words []string) []string {
	if len(words) == 0 || len(words[0]) < 2 || words[0][0] != '$' {
		return words
	}
	name, val, inline := strings.Cut(words[0][1:], "=")
	for _, c := range name {
		if !isASCIILetter(c) && c != '_' && c != ':' && (c < '0' || c > '9') {
			return words
		}
	}
	switch {
	case inline && val != "":
		return append([]string{val}, words[1:]...)
	case inline:
		return words[1:]
	case len(words) > 1 && strings.HasSuffix(words[1], "=") && len(words[1]) <= 3:
		return words[2:] // =, +=, -=, *=, /=, %=, ??=
	}
	return words
}

// npxCall returns the command line npx runs with -c or --call, read as npx
// reads its flags.
func npxCall(name string, args []string) (line string, ok bool) {
	if name != "npx" {
		return "", false
	}
	packageRunners[name].read(args, func(_ int, flag, val string, kind runnerArg) bool {
		if kind == argValue && (flag == "-c" || flag == "--call") {
			line, ok = val, true
			return false
		}
		return true
	})
	return line, ok
}

// pwshParam returns the name of a PowerShell parameter in lower case, without
// the prefix PowerShell accepts (-, --, /, or an en dash, em dash or
// horizontal bar); "" when a is not a parameter.
func pwshParam(a string) string {
	for _, p := range []string{"--", "-", "/", "\u2013", "\u2014", "\u2015"} {
		if name, ok := strings.CutPrefix(a, p); ok {
			return strings.ToLower(name)
		}
	}
	return ""
}

// abbrev reports p as an abbreviation of name at least n letters long, as
// PowerShell accepts a parameter name.
func abbrev(p, name string, n int) bool { return len(p) >= n && strings.HasPrefix(name, p) }

// managerRunners are the package manager subcommands that fetch and run a
// package as npx does, and the runner whose reading they get. The create
// commands are runners of their own, named by their subcommand, that read
// the name they are given by their createRule (B416).
var managerRunners = map[string]string{"npm exec": "npx", "npm x": "npx", "pnpm dlx": "pnpx", "yarn dlx": "npx", "bun x": "bunx",
	npmInit: npmInit, "npm create": npmInit, "npm innit": npmInit, "pnpm create": "pnpm create",
	"yarn create": "yarn create", "bun create": "bun create"}

// npmInit is the runner npm init, npm create and npm innit act as;
// flagPython is the interpreter flag of the Python tools; managerYarn is
// the manager whose workspace NAME comes before its subcommand.
const (
	npmInit     = "npm init"
	flagPython  = "--python"
	flagIndex   = "--index" // uv's index flag: URL or NAME=URL (B418)
	managerYarn = "yarn"
)

// createRule is how a create command (npm init foo) names the package it
// fetches and runs from the name it is given: create-foo, @scope/create-foo
// for @scope/foo and @scope/create for @scope, with the version kept. Each
// rule is read from the tool's own source (npm's lib/commands/init.js,
// pnpm's convertToCreateName, Yarn 1's coerceCreatePackageName, Yarn 2's
// plugin-dlx create) or, for bun, from the names it fetches.
type createRule uint8

const (
	createNone createRule = iota
	// createNPM and createBun: npm init and bun create add create- to every
	// name, so npm init create-foo runs create-create-foo. A GitHub
	// repository (user/project, github:user/project) is user/create-project
	// for npm and user/project for bun.
	createNPM
	createBun
	// createPNPM: pnpm create keeps a name that already starts with create-
	// and prefixes every other word whole, so user/project is the GitHub
	// repository create-user/project.
	createPNPM
	// createYarn: which package yarn create runs depends on the yarn
	// installed, so both are read: Yarn 1 adds create- to every name and
	// keeps only the name before a "/" (user/project runs the npm package
	// create-user), and Yarn 2 and later keep a name that is create or
	// starts with create-.
	createYarn
)

// pkgs returns the package specs the create command may run for name, one
// for each reading of it. A URL or a path is returned as written.
func (c createRule) pkgs(name string) []string {
	if c == createNone || name == "" || strings.ContainsAny(name[:1], "./~") {
		return []string{name}
	}
	if c == createNPM { // npm replaces user/project in a hosted shorthand too
		for _, host := range []string{"github:", "gitlab:", "bitbucket:"} {
			if user, project, ok := strings.Cut(strings.TrimPrefix(name, host), "/"); ok && strings.HasPrefix(name, host) && user != "" && project != "" {
				return []string{host + user + "/create-" + project}
			}
		}
	}
	if strings.Contains(name, ":") {
		return []string{name}
	}
	repo := name[0] != '@' && strings.Contains(name, "/")
	switch c {
	case createNPM:
		if repo {
			user, project, _ := strings.Cut(name, "/")
			return []string{"github:" + user + "/create-" + project}
		}
		return []string{createName(name, nil)}
	case createBun:
		if repo {
			return []string{"github:" + name}
		}
		return []string{createName(name, nil)}
	case createPNPM:
		if repo {
			if !strings.HasPrefix(name, "create-") {
				name = "create-" + name
			}
			return []string{"github:" + name}
		}
		return []string{createName(name, func(n string) bool { return strings.HasPrefix(n, "create-") })}
	}
	// Yarn 1 reads the name before any further "/": @scope/foo/x is
	// @scope/foo, user/project is user.
	v1 := name
	if i := strings.IndexByte(name, '/'); i >= 0 && name[0] != '@' {
		v1 = name[:i]
	} else if j := strings.IndexByte(name[i+1:], '/'); i >= 0 && j >= 0 {
		v1 = name[:i+1+j]
	}
	out := []string{createName(v1, nil)}
	if v2 := createName(name, func(n string) bool { return n == "create" || strings.HasPrefix(n, "create-") }); !repo && v2 != out[0] {
		out = append(out, v2)
	}
	return out
}

// createName returns the create- package of a registry name (foo@1,
// @scope/foo, @scope): the name with create- added, unless keep reports
// that it is kept as it is.
func createName(name string, keep func(string) bool) string {
	spec, ver := name, ""
	if v := strings.IndexByte(name[1:], '@'); v >= 0 {
		spec, ver = name[:1+v], name[1+v:]
	}
	prefixed := func(n string) string {
		if keep != nil && keep(n) {
			return n
		}
		return "create-" + n
	}
	if spec[0] == '@' {
		if scope, n, ok := strings.Cut(spec, "/"); ok && n != "" {
			return scope + "/" + prefixed(n) + ver
		}
		return strings.TrimSuffix(spec, "/") + "/create" + ver
	}
	return prefixed(spec) + ver
}

// packageRunner is a command that fetches a package and runs it: the
// ecosystem it fetches from, the subcommand words that follow it (pipx run,
// uv tool run), the flags whose value names the package, the flags whose
// value is a comma list of other packages it installs beside it (uvx
// --with, read by withSpecs; npm's -p beside a create command is read the
// same way, and a comma is no npm name character), and the common flags whose value is something
// else (uvx -p is --python, not a package). program is set for a command
// whose first word that is not a flag is a program to run, not a package
// (uv run --with pkg script.py). short is set for a runner whose parser
// reads a cluster of short flags and a short flag's value in the same word
// (clap and argparse: uvx -qw X, uvx -wX), abbrev for one that takes a
// unique prefix of a long flag for the flag (argparse: pipx run --spe=X).
type packageRunner struct {
	eco        string
	sub        []string
	pkgFlags   []string
	withFlags  []string
	valueFlags []string
	program    bool
	short      bool
	abbrev     bool
	create     createRule
}

// flagOf reads a runner's argument a that is not a flag of its table as
// the flag of the table it stands for, with the value written in the same
// word (B419 audit): a cluster of short flags whose first letter that takes
// a value comes after letters that take none, its value the rest of the
// word (uvx -qwX and -wX are -w X; inline is false when the word ends
// there, uvx -qw X), or a unique prefix of a long flag (pipx run --spe=X is
// --spec=X). ok is false when a is neither.
func (r packageRunner) flagOf(a string) (flag, val string, inline, ok bool) {
	known := func(f string) bool {
		return slices.Contains(r.pkgFlags, f) || slices.Contains(r.withFlags, f) || slices.Contains(r.valueFlags, f)
	}
	name, v, eq := strings.Cut(a, "=")
	switch {
	case known(name):
	case r.short && len(a) > 2 && a[0] == '-' && a[1] != '-':
		for k := 1; k < len(a); k++ {
			f := "-" + a[k:k+1]
			if known(f) {
				val = strings.TrimPrefix(a[k+1:], "=")
				return f, val, val != "", true
			}
			if !isBoolFlag(f) {
				break
			}
		}
	case r.abbrev && len(name) > 3 && strings.HasPrefix(name, "--"):
		for _, l := range [][]string{r.pkgFlags, r.withFlags, r.valueFlags} {
			for _, f := range l {
				if !strings.HasPrefix(f, name) {
					continue
				}
				if flag != "" && flag != f {
					return "", "", false, false // ambiguous: argparse refuses it
				}
				flag = f
			}
		}
		if flag != "" {
			return flag, v, eq, true
		}
	}
	return "", "", false, false
}

// specs returns the package specs a package argument val names: val, or
// the packages a create command may run for it (createRule.pkgs).
func (r packageRunner) specs(val string) []string { return r.create.pkgs(val) }

var (
	npmPackageFlags = []string{"--package", "-p"}
	npmValueFlags   = []string{"--registry", "--cache", "--userconfig", "--prefix", "--workspace", "-w"}
	pipIndexFlags   = []string{"--index-url", "-i"}
	pipxValueFlags  = append([]string{flagPython, "--pip-args", "--backend"}, pipIndexFlags...)
	// uv's flags with a value, before its subcommand and in uvx, uv tool
	// run and uv run (B419): the interpreter, the indexes, the resolver's
	// settings and the packages they name.
	uvValueFlags = append([]string{flagPython, "-p", "--with-editable", "--with-requirements", flagIndex,
		"--default-index", "--extra-index-url", "--find-links", "-f", "--directory", "--env-file", "--prerelease",
		"--resolution", "--exclude-newer", "--index-strategy", "--keyring-provider", "--link-mode", "--config-setting",
		"-C", "--constraints", "-c", "--overrides", "--build-constraints", "-b", "--refresh-package", "--reinstall-package",
		"--upgrade-package", "-P", "--no-binary-package", "--no-build-package", "--python-preference", "--cache-dir",
		"--config-file", "--project", "--color", "--allow-insecure-host"}, pipIndexFlags...)
)

// managerValueFlags are the flags a package manager takes before its
// subcommand whose value is the next word (npm --prefix DIR exec pkg),
// read by managerSubcommands (B417), and that its package runners take
// (npx --loglevel LEVEL pkg, npm init --scope @s name), read by
// packageRunner.read (B419). A flag the list lacks is read both ways, so
// the list only spares a second reading.
var managerValueFlags = func() map[string][]string {
	npm := append([]string{"--globalconfig", "-C", "--loglevel", "--call", "-c", "--tag", "--otp", "--scope",
		"--include", "--omit", "--node-options", "--script-shell", "--location", "--dir", "--filter", "-F",
		"--store-dir", "--reporter", "--cwd", "--cache-folder", "--modules-folder", "--global-folder",
		"--network-timeout", "--mutex", "--config", "--env-file", "--before", "--workspaces-update", "--auth-type"},
		append(npmPackageFlags, npmValueFlags...)...)
	pip := []string{"--proxy", "--log", "--cert", "--client-cert", "--cache-dir", "--timeout", "--retries",
		"--exists-action", "--trusted-host", "--keyring-provider", "--use-feature", "--use-deprecated", flagPython}
	// pnpm -w is --workspace-root, without a value; npm -w is --workspace.
	// npm -c is --call, a command line; pnpm -c is --shell-mode, without a
	// value (pnpm -c dlx 'cmd', B419); bun -c is --config.
	drop := func(flags ...string) []string {
		return slices.DeleteFunc(slices.Clone(npm), func(f string) bool { return slices.Contains(flags, f) })
	}
	return map[string][]string{
		"npm": npm, "pnpm": drop("-w", "-c", "--call"), managerYarn: drop("-w", "-c", "--call"), "bun": drop("-w", "--call"),
		"pip": pip, "pip3": pip, "uv": uvValueFlags,
		"pipx":   append([]string{"--spec"}, pipxValueFlags...),
		"poetry": {"-C", "--directory", "-P", "--project"},
		"cargo":  {"-Z", "--config", "--color", "-C"},
		"go":     {"-C"},
	}
}()

// managerSubcommands yields each index of args where a package manager's
// subcommand may start: the first word that is not a flag (-x, --x=v,
// cargo's +toolchain) or a flag's value. A flag in managerValueFlags takes
// the next word, and so does any flag before "true" or "false" (npm --yes
// true). Any other flag before a word may or may not take it (a value flag
// the table lacks, npm --before DATE, or one abbreviated, npm --regi), so
// both readings are yielded, the shorter first; the shorter ends at that
// word, so the readings together take one pass over args (B417). yarn
// workspace NAME before the subcommand is read as a flag and its value.
func managerSubcommands(manager string, args []string) iter.Seq[int] {
	values := managerValueFlags[manager]
	return func(yield func(int) bool) {
		for i := 0; i < len(args); i++ {
			a := args[i]
			switch {
			case a == "--":
				if i+1 < len(args) {
					yield(i + 1)
				}
				return
			case manager == managerYarn && a == "workspace" && i+1 < len(args):
				i++
			case !isManagerFlag(a):
				yield(i)
				return
			case strings.Contains(a, "=") || i+1 >= len(args) || isManagerFlag(args[i+1]):
			case slices.Contains(values, a) || args[i+1] == "true" || args[i+1] == "false":
				i++
			case isBoolFlag(a):
			default:
				if !yield(i + 1) {
					return
				}
				i++
			}
		}
	}
}

// managerCommands yields each reading of a package manager's words as a
// command that known reports (single-spaced, "uv tool run"), and the index
// of the first word after it. The manager's flags may come before each
// word of the command (uv -q tool --python 3.12 run pkg), read by
// managerSubcommands; prefix reports the words that start a longer command
// ("uv tool"), which are read both as their own command and as its start.
// A word read as a flag's value continues the same reading as a word read
// as the start of a command does, so a start is followed from the first
// place it may be (and once more after the last word the reading ends at),
// and all the readings take two passes over args (B417).
func managerCommands(manager string, args []string, known, prefix func(string) bool) iter.Seq2[string, int] {
	return func(yield func(string, int) bool) {
		var starts []string
		last := -1
		for q := range managerSubcommands(manager, args) {
			last = q
			for _, st := range starts {
				if c := st + " " + args[q]; known(c) && !yield(c, q+1) {
					return
				}
			}
			c := manager + " " + args[q]
			if known(c) && !yield(c, q+1) {
				return
			}
			if prefix(c) && !slices.Contains(starts, c) {
				starts = append(starts, c)
			}
		}
		if last < 0 || !prefix(manager+" "+args[last]) {
			return
		}
		st := manager + " " + args[last]
		for q := range managerSubcommands(manager, args[last+1:]) {
			if c := st + " " + args[last+1+q]; known(c) && !yield(c, last+2+q) {
				return
			}
		}
	}
}

// managerBoolFlags are the common flags of the package managers and their
// runners that take no value (npm -g, pip -q, uvx --isolated, pnpm dlx -c),
// so the word after one is not read as a value too ("use npm -g to install
// it" is no install). A flag a manager or runner lists in managerValueFlags
// takes a value there (npm -c is --call). isBoolFlag adds the --no- flags.
var managerBoolFlags = map[string]bool{"-g": true, "--global": true, "-y": true, "--yes": true, "-D": true,
	"--save-dev": true, "-f": true, "--force": true, "-s": true, "--silent": true, "-q": true, "--quiet": true,
	"-v": true, "--verbose": true, "--prefer-offline": true, "--prefer-online": true, "--offline": true,
	"--ignore-scripts": true, "--ignore-existing": true, "--shell-auto-fallback": true, "--legacy-peer-deps": true,
	"--foreground-scripts": true, "--json": true, "--bun": true, "-c": true, "--shell-mode": true,
	"--isolated": true, "--refresh": true, "-U": true, "--upgrade": true, "--reinstall": true, "--native-tls": true,
	"-n": true, "--compile-bytecode": true, "--preview": true, "--managed-python": true, "--pypackages": true,
	"--system-site-packages": true, "--fetch-missing-python": true}

// isBoolFlag reports a flag that takes no value: one of managerBoolFlags,
// or a --no- flag that does not name a package (uv --no-cache, npm
// --no-install; uv --no-binary-package takes one).
func isBoolFlag(f string) bool {
	return managerBoolFlags[f] || strings.HasPrefix(f, "--no-") && !strings.HasSuffix(f, "-package")
}

// isManagerFlag reports a flag of a package manager: -x, --x, or a cargo
// +toolchain.
func isManagerFlag(a string) bool { return len(a) > 1 && (a[0] == '-' || a[0] == '+') }

// packageRunners are read by Launch.Package, after unwrap has turned the
// package managers' subcommands into the runner they act as, and by the
// package guard's ParseInstalls (B373).
//
// A runner takes its manager's value flags (managerValueFlags, B419): npx
// and npm's runners npm's, so npx -c and --call take the command line they
// run (read for installs by the package guard as a command of its own);
// pnpx and pnpm's runners pnpm's, whose -c takes no value.
var packageRunners = map[string]packageRunner{
	"npx":  {eco: domain.EcosystemNPM, pkgFlags: npmPackageFlags, valueFlags: managerValueFlags["npm"]},
	"bunx": {eco: domain.EcosystemNPM, pkgFlags: npmPackageFlags, valueFlags: managerValueFlags["bun"]},
	"pnpx": {eco: domain.EcosystemNPM, pkgFlags: npmPackageFlags[:1], valueFlags: managerValueFlags["pnpm"]}, // pnpm dlx takes no -p
	"uvx":  {eco: domain.EcosystemPyPI, pkgFlags: []string{"--from"}, withFlags: []string{"--with", "-w"}, valueFlags: uvValueFlags, short: true},
	"uv":   {eco: domain.EcosystemPyPI, sub: []string{"tool", "run"}, pkgFlags: []string{"--from"}, withFlags: []string{"--with", "-w"}, valueFlags: uvValueFlags, short: true},
	"pipx": {eco: domain.EcosystemPyPI, sub: []string{"run"}, pkgFlags: []string{"--spec"}, valueFlags: pipxValueFlags, short: true, abbrev: true},
	// The create commands (managerRunners). npm init and yarn create take
	// --package/-p for a package to install beside the create- one.
	npmInit:       {eco: domain.EcosystemNPM, withFlags: npmPackageFlags, valueFlags: managerValueFlags["npm"], create: createNPM},
	"yarn create": {eco: domain.EcosystemNPM, withFlags: npmPackageFlags, valueFlags: managerValueFlags[managerYarn], create: createYarn},
	"pnpm create": {eco: domain.EcosystemNPM, valueFlags: managerValueFlags["pnpm"], create: createPNPM},
	"bun create":  {eco: domain.EcosystemNPM, valueFlags: managerValueFlags["bun"], create: createBun},
}

// uvRun is uv run: it runs a program (uv run --with pkg script.py), so the
// packages it names are the --with ones. It is read by Launch.Packages
// (B415) and the package guard.
var uvRun = packageRunner{eco: domain.EcosystemPyPI, sub: []string{"run"}, withFlags: packageRunners["uvx"].withFlags, program: true, short: true,
	valueFlags: append([]string{"--package", "--extra", "--group", "--only-group", "--no-group"}, uvValueFlags...)}

// launchRunners are the runners a launch of each command may be read as:
// the package runners, and uv run beside uv tool run.
var launchRunners = func() map[string][]packageRunner {
	m := make(map[string][]packageRunner, len(packageRunners))
	for name, r := range packageRunners {
		m[name] = []packageRunner{r}
	}
	m["uv"] = append(m["uv"], uvRun)
	return m
}()

// runnerSeen is the words of one command that a runner's readings have
// come to (readOnce), by their index in the command and whether the package
// was named there.
type runnerSeen struct {
	base int
	at   map[[2]int]bool
}

// visit records word i of the args a reading walks and reports whether a
// reading came to it before in the same state; a nil seen records nothing.
func (s *runnerSeen) visit(i int, named bool) bool {
	if s == nil {
		return false
	}
	k := [2]int{s.base + i, 0}
	if named {
		k[1] = 1
	}
	if s.at[k] {
		return true
	}
	s.at[k] = true
	return false
}

// runnerArg is what a value in a package runner's arguments is.
type runnerArg int

const (
	argPackage runnerArg = iota // the package it runs
	argWith                     // another package it installs beside it
	argValue                    // the value of another flag (--registry URL)
)

// read walks the arguments of a package runner, after its subcommand words,
// as the runner reads them, and calls yield for every flag value and
// package: i is the index of the argument that holds val, which is the
// argument itself or the part after "=" ("--package=pkg"). The package is
// the value of a package flag (npx --package, uvx --from, pipx run --spec;
// npx takes several), else the first argument that is not a flag. Reading
// stops at the first argument that is not a flag, since the arguments after
// it are the program's own, or when yield returns false.
//
// Any flag before "true" or "false" takes it (npx --yes true pkg). A flag
// that is neither the runner's value flag nor a known boolean (isBoolFlag)
// may or may not take the next word, so both readings are read, as the
// managers' flags are (B417, B419): the word is yielded as the package of
// the reading without a value, which ends there, and the reading with one
// goes on after it, so the readings together take one pass over args.
func (r packageRunner) read(args []string, yield func(i int, flag, val string, kind runnerArg) bool) {
	r.readOnce(args, nil, yield)
}

// readOnce is read, for a caller that reads one command several times from
// different words (one reading of the manager's flags each, B417): seen
// holds each word a reading has come to, with whether the package was
// named, and a reading that comes to one already in seen stops there, since
// the reading before it read the same words the same way from there on.
// The readings then take one pass over the words together. The indexes in
// seen are those of the slice args was cut from: args[0] is base.
func (r packageRunner) readOnce(args []string, seen *runnerSeen, yield func(i int, flag, val string, kind runnerArg) bool) {
	named := r.program
	for i := 0; i < len(args); i++ {
		if seen.visit(i, named) {
			return
		}
		if args[i] == "--" { // the end of the runner's flags
			if i+1 < len(args) && !named {
				yield(i+1, "", args[i+1], argPackage)
			}
			return
		}
		if !strings.HasPrefix(args[i], "-") {
			if !named {
				yield(i, "", args[i], argPackage)
			}
			return
		}
		flag, val, eq := strings.Cut(args[i], "=")
		if f, v, inline, ok := r.flagOf(args[i]); ok { // uvx -wX, pipx run --spe=X
			flag, val, eq = f, v, inline
		}
		var kind runnerArg
		switch {
		case slices.Contains(r.pkgFlags, flag):
			kind, named = argPackage, true
		case slices.Contains(r.withFlags, flag):
			kind = argWith
		case slices.Contains(r.valueFlags, flag):
			kind = argValue
		case eq || i+1 >= len(args) || strings.HasPrefix(args[i+1], "-"):
			continue // a flag without a value
		case args[i+1] == "true" || args[i+1] == "false":
			i++
			continue
		case isBoolFlag(flag):
			continue
		default: // a flag the table lacks
			if !named && !yield(i+1, "", args[i+1], argPackage) {
				return
			}
			i++
			continue
		}
		at := i
		if !eq {
			if i++; i >= len(args) {
				return
			}
			at, val = i, args[i]
		}
		if !yield(at, flag, val, kind) {
			return
		}
	}
}

// withSpecs calls yield with each requirement of a --with value and its
// byte offset in val, as uv reads the list: split at the commas outside
// extras brackets, except a comma before a version bound ("a>=1,<2" is one
// requirement), with spaces around each trimmed and empty ones dropped
// (uv's CommaSeparatedRequirements, B414).
func withSpecs(val string, yield func(off int, spec string)) {
	emit := func(start, end int) {
		part := strings.TrimSpace(val[start:end])
		if part != "" {
			yield(start+strings.Index(val[start:end], part), part)
		}
	}
	depth, start := 0, 0
	for i := 0; i < len(val); i++ {
		switch val[i] {
		case '[':
			depth++
		case ']':
			depth = max(0, depth-1)
		case ',':
			if next := strings.TrimLeft(val[i+1:], " \t"); depth > 0 || next != "" && strings.IndexByte("!=<>~", next[0]) >= 0 {
				continue
			}
			emit(start, i)
			start = i + 1
		}
	}
	emit(start, len(val))
}

// Package returns the ecosystem and the package spec, as written
// ("name@1.2.3", "name==1.2.3"), of a launch that fetches and runs a package
// (npx, bunx, pnpx, uvx, uv tool run, pipx run, and the manager runners
// unwrapped to them), as packageRunner.read finds it: the first value of the
// runner's package flag (npx --package, uvx --from, pipx run --spec), else
// the first argument that is not a flag. ok is false for any other command,
// or when no package is named. It is the first of Packages.
func (l Launch) Package() (eco, spec string, ok bool) {
	eco, specs := l.packages(true)
	if len(specs) == 0 {
		return "", "", false
	}
	return eco, specs[0], true
}

// Packages returns every package spec the launch may fetch and run: each
// value of the package flag, and each reading of a flag the table lacks
// (npx --frobnicate x pkg may run x or pkg, B419) and of a create command
// (yarn create foo, Yarn 1 and 2), then the packages it installs beside the
// one it runs (uvx --with, uv run --with, the -p of a create command, B415).
// The agent-config scanner checks them all, and the inventory lists them.
func (l Launch) Packages() (eco string, specs []string) { return l.packages(false) }

// packages is Packages, or Package when first is set.
func (l Launch) packages(first bool) (string, []string) {
	eco := ""
	var specs, with []string
	have := map[string]bool{}
	// A package the launch names twice is read once.
	note := func(into *[]string, spec string) {
		if !have[spec] {
			have[spec] = true
			*into = append(*into, spec)
		}
	}
	for _, r := range launchRunners[l.Cmd] {
		eco = r.eco
		// The readings of the manager's flags share what they read, so that
		// together they take one pass over the words (B419 audit), as in the
		// package guard.
		seen := map[[2]int]bool{}
		from := func(base int) bool { // false: stop
			more := true
			r.readOnce(l.Args[base:], &runnerSeen{base: base, at: seen}, func(_ int, _, val string, kind runnerArg) bool {
				switch {
				case kind == argWith && !first && val != "":
					// The packages installed beside the one it runs (B415).
					withSpecs(val, func(_ int, spec string) { note(&with, spec) })
				case kind != argPackage:
				case first:
					if val != "" {
						specs = append(specs, r.specs(val)[0]) // the first reading (Yarn 1 for yarn create)
					}
					more = false
					return false
				case val != "":
					for _, s := range r.specs(val) {
						note(&specs, s)
					}
				}
				return true
			})
			return more
		}
		if len(r.sub) == 0 {
			from(0)
		} else {
			// After the manager's flags: uv -q tool --offline run pkg (B417).
			want := strings.Join(append([]string{l.Cmd}, r.sub...), " ")
			for _, n := range managerCommands(l.Cmd, l.Args, func(c string) bool { return c == want },
				func(c string) bool { return strings.HasPrefix(want, c+" ") }) {
				if !from(n) || first {
					break
				}
			}
		}
		if first && len(specs) > 0 {
			break
		}
	}
	// The packages it runs come before those beside them, so the first is
	// the one it runs.
	return eco, append(specs, with...)
}

// unwrap returns the command line a launcher runs, as words and operator
// tokens (commandWords), and how it was launched (for messages). ok is
// false when name is not a launcher or names no command line.
func unwrap(name string, args []string) (words []string, wrapper string, ok bool) {
	if posixShells[name] {
		// sh [-flags] -c [-flags] [--] 'command line' (also clustered: -lc, -ec)
		for i, a := range args {
			if len(a) < 2 || a[0] != '-' || a[1] == '-' || !strings.ContainsRune(a, 'c') || !isASCIILetters(a[1:]) {
				continue
			}
			rest := args[i+1:]
			if name == "fish" {
				// fish's -c takes the next word as its value, even one that
				// starts with a dash.
				if a[len(a)-1] != 'c' || len(rest) == 0 {
					continue
				}
			} else if rest = afterShellOptions(name, rest[min(len(rest), shellValues(name, a)):]); len(rest) == 0 {
				continue
			}
			return commandWords(rest[0], '\\', true), name + " -c", true
		}
		return nil, "", false
	}
	if _, ok := prefixCommands[name]; ok { // the words that run the command after them (B561 audit)
		words = prefixed(prefixCommands[name], args)
		return words, name, len(words) > 0
	}
	switch name {
	case "cmd":
		// cmd [/s] [/q] [/d] ... /c|/k command line
		for i, a := range args {
			l := strings.ToLower(a)
			if !strings.HasPrefix(l, "/c") && !strings.HasPrefix(l, "/k") {
				if strings.HasPrefix(a, "/") {
					continue // another switch: /s, /q, /d, /v:on, ...
				}
				return nil, "", false
			}
			rest := args[i+1:]
			if len(a) > 2 { // "/cnpx": cmd reads the command right after the switch
				rest = append([]string{a[2:]}, rest...)
			}
			line := strings.TrimSpace(joinArgs(rest))
			if len(line) >= 2 && line[0] == '"' && line[len(line)-1] == '"' {
				line = line[1 : len(line)-1] // cmd strips the outer quotes of the command line
			}
			return commandWords(line, '^', false), "cmd " + l[:2], true
		}
	case "powershell", "pwsh":
		// -Command and -EncodedCommand, or an abbreviation PowerShell accepts
		// (-c, -co, ...; -e, -ec, -en, -enc, ...).
		for i, a := range args[:max(0, len(args)-1)] {
			switch p := pwshParam(a); {
			case abbrev(p, "command", 1):
				// -Command joins the arguments after it with spaces into one script.
				return commandWords(strings.Join(args[i+1:], " "), '`', true), name + " -Command", true
			case p == "ec" || abbrev(p, "encodedcommand", 1):
				script, ok := decodePwsh(args[i+1])
				if !ok {
					return nil, "", false
				}
				return commandWords(script, '`', true), name + " -EncodedCommand", true
			}
		}
	case "npm", "pnpm", "yarn", "bun":
		// The subcommand comes after the manager's flags, as
		// managerSubcommands reads them: npm -y exec pkg, npm --prefix /x
		// exec pkg (B417). The manager's own flags are dropped, so the
		// runner's reading sees the package as its first word. When a flag
		// may be read either way, each reading is a command of its own.
		wrapper := ""
		for i := range managerSubcommands(name, args) {
			runner, ok := managerRunners[name+" "+args[i]]
			if !ok {
				continue
			}
			if wrapper == "" {
				wrapper = name + " " + args[i]
			} else {
				words = append(words, opMark+";")
			}
			words = append(append(words, runner), args[i+1:]...)
		}
		return words, wrapper, wrapper != ""
	case "sudo", "doas":
		// sudo [-u user] [flags] [--] command [args]
		for i := 0; i < len(args); i++ {
			switch a := args[i]; {
			case a == "--":
				return args[i+1:], name, i+1 < len(args)
			case sudoValueFlags[a]:
				i++
			case !strings.HasPrefix(a, "-"):
				return args[i:], name, true
			}
		}
	case "env":
		// env [-i] [-u NAME] [NAME=value]... command [args]
		for i := 0; i < len(args); i++ {
			a := args[i]
			switch {
			case a == "-u" || a == "--unset" || a == "-C" || a == "--chdir":
				i++
			case a == "-S" || a == "--split-string":
				if i+1 < len(args) {
					return append(commandWords(args[i+1], '\\', true), args[i+2:]...), "env", true
				}
				return nil, "", false
			case strings.HasPrefix(a, "-") || strings.Contains(a, "="):
			default:
				return args[i:], "env", true
			}
		}
	}
	return nil, "", false
}

// shellValues is how many of the words after a shell option or cluster of
// options are its values: bash and dash take one for each o in the
// cluster, in order (-oo a b, -oc a), bash one for each O too, and zsh's
// -O takes none.
func shellValues(shell, a string) int {
	if a == "--rcfile" || a == "--init-file" {
		return 1
	}
	if len(a) < 2 || a[0] != '-' && a[0] != '+' || a[1] == '-' {
		return 0
	}
	n := strings.Count(a, "o")
	if shell == "bash" || shell == "sh" {
		n += strings.Count(a, "O")
	}
	return n
}

// afterShellOptions returns the words of a shell's arguments past its
// options: the flags, the values of those that take one, and the -- that
// ends them.
func afterShellOptions(shell string, args []string) []string {
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "--" || a == "-":
			return args[i+1:]
		case len(a) > 1 && (a[0] == '-' || a[0] == '+'):
			i += shellValues(shell, a)
		default:
			return args[i:]
		}
	}
	return nil
}

// prefixCommand is a command that runs the command after it: the flags
// whose value is the next word, the flags with which it runs none, and the
// operands before the command.
type prefixCommand struct {
	values, none []string
	operands     int
}

// prefixTime is the time command and reserved word.
const prefixTime = "time"

// prefixCommands are a shell's exec, command, time and coproc (bash's
// reserved words time and coproc), cmd's call, and nohup, nice, timeout
// (timeout DURATION command) and setsid. command -v and -V name a command
// and run none.
var prefixCommands = map[string]prefixCommand{"exec": {values: []string{"-a"}}, "command": {none: []string{"-v", "-V"}},
	prefixTime: {values: []string{"-f", "--format", "-o", "--output"}}, "coproc": {}, "nohup": {}, "setsid": {}, "call": {},
	"nice":    {values: []string{"-n", "--adjustment"}},
	"timeout": {values: []string{"-s", "--signal", "-k", "--kill-after"}, operands: 1}}

// prefixed returns the command line a prefix command p runs with args; nil
// when it runs none.
func prefixed(p prefixCommand, args []string) []string {
	operands := p.operands
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "--":
			if rest := args[i+1:]; len(rest) > operands {
				return rest[operands:]
			}
			return nil
		case slices.Contains(p.none, a):
			return nil
		case slices.Contains(p.values, a):
			i++
		case len(a) > 1 && a[0] == '-':
		case operands > 0:
			operands--
		default:
			return args[i:]
		}
	}
	return nil
}

// sudoValueFlags are the sudo and doas flags whose value is the next word.
var sudoValueFlags = map[string]bool{"-u": true, "-g": true, "-C": true, "-D": true, "-h": true, "-p": true, "-r": true,
	"-t": true, "-U": true, "-T": true, "-R": true, "--user": true, "--group": true, "--chdir": true, "--host": true,
	"--prompt": true, "--role": true, "--type": true, "--other-user": true, "--command-timeout": true, "--chroot": true,
	"--close-from": true}

// decodePwsh decodes an -EncodedCommand value as PowerShell does: base64
// (white space ignored) of UTF-16LE text.
func decodePwsh(s string) (string, bool) {
	s = strings.Join(strings.Fields(s), "")
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		if b, err = base64.RawStdEncoding.DecodeString(s); err != nil {
			return "", false
		}
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
	}
	return string(utf16.Decode(u)), len(u) > 0
}

// isASCIILetters reports a non-empty run of ASCII letters (a cluster of
// single-letter shell flags).
func isASCIILetters(s string) bool {
	for _, c := range s {
		if !isASCIILetter(c) {
			return false
		}
	}
	return s != ""
}

// joinArgs joins arguments into one command line, quoting those with
// spaces, as a client does when it starts the launcher.
func joinArgs(args []string) string {
	q := make([]string, len(args))
	for i, a := range args {
		if strings.ContainsAny(a, " \t") && !strings.HasPrefix(a, `"`) {
			a = `"` + a + `"`
		}
		q[i] = a
	}
	return strings.Join(q, " ")
}

// opMark starts an operator token in a word list. A program cannot receive a
// NUL in a command line (C strings end there), so reading a word that
// starts with one as an operator hides no command the OS would run.
const opMark = "\x00"

// redirMark is the operator token of an output redirection; the word after
// it is the file written, which is no argument of the command.
const redirMark = opMark + ">"

// commandWords splits a command line into words and operator tokens (opMark
// followed by the operator). esc is the escape character (^ for cmd, \ for
// POSIX shells, ` for PowerShell, 0 for none); single quotes group only when
// single is true (not in cmd). Outside quotes, &, &&, |, ||, ;, newlines and
// parentheses are operators, as is a backtick (command substitution) when
// single quotes group and it is no escape, and an output redirection (>, >>, >|, &>, &>>,
// N>, N>>, *> and >&file) is redirMark (B244). A duplication (2>&1, >&2,
// >&-) writes no file and is dropped.
func commandWords(line string, esc byte, single bool) []string {
	var out []string
	var w strings.Builder
	inWord := false
	flush := func() {
		if inWord {
			out = append(out, w.String())
			w.Reset()
			inWord = false
		}
	}
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '>' || c == '&' && i+1 < len(line) && line[i+1] == '>':
			if fd := w.String(); inWord && (fd == "*" || strings.Trim(fd, "0123456789") == "") {
				w.Reset() // the stream number of "2>" or PowerShell's "*>"
				inWord = false
			}
			flush()
			if c == '&' {
				i++
			}
			if i+1 < len(line) && (line[i+1] == '>' || line[i+1] == '|') {
				i++
			}
			if i+1 < len(line) && line[i+1] == '&' {
				if j := i + 2; j < len(line) && (line[j] == '-' || line[j] >= '0' && line[j] <= '9') {
					for i = j; i+1 < len(line) && line[i+1] >= '0' && line[i+1] <= '9'; i++ {
					}
					continue // 2>&1: a duplication
				}
				i++ // >&file: both streams to the file
			}
			out = append(out, redirMark)
		case c == esc && i+1 < len(line):
			i++
			w.WriteByte(line[i])
			inWord = true
		case c == '"' || (c == '\'' && single):
			end := strings.IndexByte(line[i+1:], c)
			if end < 0 {
				end = len(line) - i - 1
			}
			w.WriteString(line[i+1 : i+1+end])
			inWord = true
			i += end + 1
		case c == ' ' || c == '\t' || c == '\r':
			flush()
		case c == '&' || c == '|' || c == ';' || c == '\n' || c == '(' || c == ')' || c == '`' && single && esc != '`':
			flush()
			op := string(c)
			if (c == '&' || c == '|') && i+1 < len(line) && line[i+1] == c {
				op += string(c)
				i++
			}
			out = append(out, opMark+op)
		default:
			w.WriteByte(c)
			inWord = true
		}
	}
	flush()
	return out
}

// plainLine is the command line of words as the launcher reads it, with
// quotes and escapes resolved, for the dangerous-command patterns.
func plainLine(words []string) string {
	parts := make([]string, len(words))
	for i, w := range words {
		parts[i] = strings.TrimPrefix(w, opMark)
	}
	return strings.Join(parts, " ")
}

// command is one command of a word list: its words, and the files its
// output redirections write.
type command struct {
	words, writes []string
}

// split cuts a word list at its operator tokens into commands. The word
// after a redirection is the file it writes, not an argument.
func split(words []string) []command {
	var out []command
	var cur command
	for i := 0; i < len(words); i++ {
		w := words[i]
		switch {
		case w == redirMark:
			if i+1 < len(words) && !strings.HasPrefix(words[i+1], opMark) {
				i++
				cur.writes = append(cur.writes, words[i])
			}
		case strings.HasPrefix(w, opMark):
			if len(cur.words)+len(cur.writes) > 0 {
				out = append(out, cur)
			}
			cur = command{}
		default:
			cur.words = append(cur.words, w)
		}
	}
	if len(cur.words)+len(cur.writes) > 0 {
		out = append(out, cur)
	}
	return out
}
