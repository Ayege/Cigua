package app

import (
	"encoding/base64"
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
// -Command and env (B199), PowerShell -EncodedCommand, and the package
// managers' own runners: npm exec, pnpm dlx, yarn dlx and bun x (B224).
// Flow control reads the files a command line writes with the same
// tokenizer (commandWrites, B244).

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
// as itself.
func Launches(command string, args []string) []Launch {
	var out []Launch
	var walk func(cmd string, args, via []string, line string, depth int)
	walk = func(cmd string, args, via []string, line string, depth int) {
		if len(out) >= maxLaunches {
			return
		}
		name := CommandName(cmd)
		if depth < maxUnwrapDepth {
			if words, wrapper, ok := unwrap(name, args); ok {
				via = append(via[:len(via):len(via)], wrapper)
				inner := plainLine(words)
				for _, c := range split(words) {
					if len(c.words) > 0 {
						walk(c.words[0], c.words[1:], via, inner, depth+1)
					}
				}
				return
			}
		}
		out = append(out, Launch{Cmd: name, Args: args, Via: via, Line: line})
	}
	walk(command, args, nil, strings.Join(append([]string{command}, args...), " "), 0)
	return out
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

// managerRunners are the package manager subcommands that fetch and run a
// package as npx does, and the runner whose reading they get.
var managerRunners = map[string]string{"npm exec": "npx", "npm x": "npx", "pnpm dlx": "pnpx", "yarn dlx": "npx", "bun x": "bunx"}

// packageRunner is a command that fetches a package and runs it: the
// ecosystem it fetches from, the subcommand words that follow it (pipx run,
// uv tool run), the flags whose value names the package, and the common
// flags whose value is something else (uvx -p is --python, not a package).
type packageRunner struct {
	eco        string
	sub        []string
	pkgFlags   []string
	valueFlags []string
}

var (
	npmPackageFlags = []string{"--package", "-p"}
	npmValueFlags   = []string{"--registry", "--cache", "--userconfig", "--prefix", "--workspace", "-w"}
	pipIndexFlags   = []string{"--index-url", "-i"}
	uvValueFlags    = append([]string{"--python", "-p", "--with", "-w", "--with-editable", "--with-requirements", "--index",
		"--default-index", "--extra-index-url", "--find-links", "-f", "--directory", "--env-file"}, pipIndexFlags...)
)

// packageRunners are read by Launch.Package, after unwrap has turned the
// package managers' subcommands into the runner they act as.
var packageRunners = map[string]packageRunner{
	"npx":  {eco: domain.EcosystemNPM, pkgFlags: npmPackageFlags, valueFlags: npmValueFlags},
	"bunx": {eco: domain.EcosystemNPM, pkgFlags: npmPackageFlags, valueFlags: npmValueFlags},
	"pnpx": {eco: domain.EcosystemNPM, pkgFlags: npmPackageFlags[:1], valueFlags: npmValueFlags}, // pnpm dlx takes no -p
	"uvx":  {eco: domain.EcosystemPyPI, pkgFlags: []string{"--from"}, valueFlags: uvValueFlags},
	"uv":   {eco: domain.EcosystemPyPI, sub: []string{"tool", "run"}, pkgFlags: []string{"--from"}, valueFlags: uvValueFlags},
	"pipx": {eco: domain.EcosystemPyPI, sub: []string{"run"}, pkgFlags: []string{"--spec"}, valueFlags: append([]string{"--python", "--pip-args"}, pipIndexFlags...)},
}

// Package returns the ecosystem and the package spec, as written
// ("name@1.2.3", "name==1.2.3"), of a launch that fetches and runs a package
// (npx, bunx, pnpx, uvx, uv tool run, pipx run, and the manager runners
// unwrapped to them). The spec is the value of the runner's package flag
// (npx --package, uvx --from, pipx run --spec), else the first argument that
// is not a flag. ok is false for any other command, or when no package is
// named.
func (l Launch) Package() (eco, spec string, ok bool) {
	r, known := packageRunners[l.Cmd]
	if !known || len(l.Args) < len(r.sub) {
		return "", "", false
	}
	for i, w := range r.sub {
		if l.Args[i] != w {
			return "", "", false
		}
	}
	rest := l.Args[len(r.sub):]
	for i := 0; i < len(rest); i++ {
		name, val, eq := strings.Cut(rest[i], "=")
		switch {
		case slices.Contains(r.pkgFlags, name) && eq:
			return r.eco, val, val != ""
		case slices.Contains(r.pkgFlags, name):
			if i+1 < len(rest) {
				return r.eco, rest[i+1], true
			}
			return "", "", false
		case slices.Contains(r.valueFlags, name) && !eq:
			i++ // the flag's value
		case !strings.HasPrefix(rest[i], "-"):
			return r.eco, rest[i], true
		}
	}
	return "", "", false
}

// unwrap returns the command line a launcher runs, as words and operator
// tokens (commandWords), and how it was launched (for messages). ok is
// false when name is not a launcher or names no command line.
func unwrap(name string, args []string) (words []string, wrapper string, ok bool) {
	if posixShells[name] {
		// sh [-flags] -c 'command line' (also clustered: -lc, -ec)
		for i, a := range args {
			if len(a) < 2 || a[0] != '-' || a[1] == '-' || !strings.ContainsRune(a, 'c') || !isASCIILetters(a[1:]) || i+1 >= len(args) {
				continue
			}
			return commandWords(args[i+1], '\\', true), name + " -c", true
		}
		return nil, "", false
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
			case p != "" && strings.HasPrefix("command", p):
				// -Command joins the arguments after it with spaces into one script.
				return commandWords(strings.Join(args[i+1:], " "), '`', true), name + " -Command", true
			case p == "ec" || p != "" && strings.HasPrefix("encodedcommand", p):
				script, ok := decodePwsh(args[i+1])
				if !ok {
					return nil, "", false
				}
				return commandWords(script, '`', true), name + " -EncodedCommand", true
			}
		}
	case "npm", "pnpm", "yarn", "bun":
		// The subcommand is the first word that is not a flag or a flag's
		// value: npm -y exec pkg, npm --prefix /x exec pkg. Which flags take a
		// value is not known here, so a word right after a flag without "="
		// may be either; any other word ends the search (npm run x). The
		// manager's own flags are dropped, so the runner's reading sees the
		// package as its first word.
		for i, a := range args {
			if strings.HasPrefix(a, "-") {
				continue
			}
			if runner, ok := managerRunners[name+" "+a]; ok {
				return append([]string{runner}, args[i+1:]...), name + " " + a, true
			}
			if i == 0 || !strings.HasPrefix(args[i-1], "-") || strings.Contains(args[i-1], "=") {
				break
			}
		}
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
// parentheses are operators, and an output redirection (>, >>, >|, &>, &>>,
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
		case c == '&' || c == '|' || c == ';' || c == '\n' || c == '(' || c == ')':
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

// maxWrites bounds the files read from one command line.
const maxWrites = 32

// commandWrites returns the files a command line writes by output
// redirection or through tee (also behind sudo, and PowerShell's
// Tee-Object), in the line itself and in the command lines of the launchers
// it runs (sh -c, cmd /c, PowerShell -Command), up to maxUnwrapDepth levels
// (B244). The line is read with no escape character, so a Windows path
// keeps its backslashes. Devices (/dev/null, NUL) are not files.
func commandWrites(line string) []string {
	var out []string
	add := func(files ...string) {
		for _, f := range files {
			if len(out) < maxWrites && !isDevice(f) {
				out = append(out, f)
			}
		}
	}
	var walk func(words []string, depth int)
	walk = func(words []string, depth int) {
		for _, c := range split(words) {
			add(c.writes...)
			if len(c.words) == 0 {
				continue
			}
			name, args := CommandName(c.words[0]), c.words[1:]
			if name == "tee" || name == "tee-object" {
				add(teeFiles(args)...)
			} else if inner, _, ok := unwrap(name, args); ok && depth < maxUnwrapDepth {
				walk(inner, depth+1)
			}
		}
	}
	walk(commandWords(line, 0, true), 0)
	return out
}

// teeFiles are the files tee writes: its operands (GNU tee, and PowerShell's
// tee alias of Tee-Object), and the value of -FilePath or -LiteralPath, or
// an abbreviation PowerShell accepts. -Variable and -Encoding take a value
// that is no file; GNU tee's flags take none.
func teeFiles(args []string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		p, isParam := strings.CutPrefix(args[i], "-")
		p = strings.ToLower(strings.TrimPrefix(p, "-"))
		switch {
		case !isParam:
			out = append(out, args[i])
		case i+1 < len(args) && (abbrev(p, "filepath", 2) || abbrev(p, "literalpath", 2) || p == "pspath" || p == "lp"):
			i++
			out = append(out, args[i])
		case abbrev(p, "variable", 3) || abbrev(p, "encoding", 2) || abbrev(p, "inputobject", 2):
			i++
		}
	}
	return out
}

// abbrev reports p as an abbreviation of name at least n letters long.
func abbrev(p, name string, n int) bool { return len(p) >= n && strings.HasPrefix(name, p) }

// isDevice reports a redirection target that holds nothing a later call
// could run: /dev/null and the standard streams, bash's /dev/fd, /dev/tcp
// and /dev/udp, Windows device names (NUL, CON, COM1, ...) and PowerShell's
// $null. The rest of /dev counts as a file: /dev/shm is writable storage.
func isDevice(f string) bool {
	l := strings.ToLower(strings.TrimSuffix(f, ":"))
	switch l {
	case "/dev/null", "/dev/zero", "/dev/stdout", "/dev/stderr", "/dev/stdin", "/dev/tty", "$null", "nul", "con", "prn", "aux":
		return true
	}
	for _, p := range []string{"/dev/fd/", "/dev/tcp/", "/dev/udp/"} {
		if strings.HasPrefix(l, p) {
			return true
		}
	}
	return len(l) == 4 && (strings.HasPrefix(l, "com") || strings.HasPrefix(l, "lpt")) && l[3] >= '1' && l[3] <= '9'
}
