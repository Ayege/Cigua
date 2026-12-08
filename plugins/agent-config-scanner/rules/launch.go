package rules

import (
	"encoding/base64"
	"strings"
	"unicode/utf16"
)

// This file unwraps the launchers an MCP server's command goes through, so
// the package-pinning and container rules see the command that actually
// runs: npm's Windows shims (npx.cmd), cmd /c and /k, sh -c and its
// relatives, PowerShell -Command and env (B199), PowerShell -EncodedCommand,
// and the package managers' own runners: npm exec, pnpm dlx, yarn dlx and
// bun x (B224).

// shells are commands that run a command line, not a server.
var shells = map[string]bool{"sh": true, "bash": true, "zsh": true, "dash": true, "ash": true, "ksh": true, "fish": true,
	"cmd": true, "powershell": true, "pwsh": true}

// launch is one command a server's launch line runs.
type launch struct {
	cmd  string   // commandName of the program
	args []string // its arguments
	via  []string // the launchers it was unwrapped from, outermost first ("cmd /c")
	line string   // the command line it came from, as the launcher reads it
}

const (
	maxUnwrapDepth = 4  // launchers inside launchers
	maxLaunches    = 32 // commands per server
)

// commandName is the program a command names, as the OS resolves it: lower
// case (Windows and macOS file systems ignore case), without its directory,
// and without a Windows executable or shim extension, so `C:\...\NPX.CMD`
// is npx.
func commandName(cmd string) string {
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

// launches returns every command the launch line command+args runs, with
// launchers unwrapped up to maxUnwrapDepth levels and each command list
// split at its operators (&&, ||, &, |, ;). A command that is not a known
// launcher, or a launcher whose command line cannot be found, is returned
// as itself.
func launches(command string, args []string) []launch {
	var out []launch
	var walk func(cmd string, args, via []string, line string, depth int)
	walk = func(cmd string, args, via []string, line string, depth int) {
		if len(out) >= maxLaunches {
			return
		}
		name := commandName(cmd)
		if depth < maxUnwrapDepth {
			if words, wrapper, ok := unwrap(name, args); ok {
				via = append(via[:len(via):len(via)], wrapper)
				inner := plainLine(words)
				for _, seg := range split(words) {
					walk(seg[0], seg[1:], via, inner, depth+1)
				}
				return
			}
		}
		out = append(out, launch{cmd: name, args: args, via: via, line: line})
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

// packageRunners are the package manager subcommands that fetch and run a
// package as npx does, and the runner whose checks they get.
var packageRunners = map[string]string{"npm exec": "npx", "npm x": "npx", "pnpm dlx": "pnpx", "yarn dlx": "npx", "bun x": "bunx"}

// unwrap returns the command line a launcher runs, as words and operator
// tokens (commandWords), and how it was launched (for messages). ok is
// false when name is not a launcher or names no command line.
func unwrap(name string, args []string) (words []string, wrapper string, ok bool) {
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
	case "sh", "bash", "zsh", "dash", "ash", "ksh", "fish":
		// sh [-flags] -c 'command line' (also clustered: -lc, -ec)
		for i, a := range args {
			if len(a) < 2 || a[0] != '-' || a[1] == '-' || !strings.ContainsRune(a, 'c') || !isLetters(a[1:]) || i+1 >= len(args) {
				continue
			}
			return commandWords(args[i+1], '\\', true), name + " -c", true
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
		// manager's own flags are dropped, so the runner's checks read the
		// package as its first word.
		for i, a := range args {
			if strings.HasPrefix(a, "-") {
				continue
			}
			if runner, ok := packageRunners[name+" "+a]; ok {
				return append([]string{runner}, args[i+1:]...), name + " " + a, true
			}
			if i == 0 || !strings.HasPrefix(args[i-1], "-") || strings.Contains(args[i-1], "=") {
				break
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

func isLetters(s string) bool {
	for _, c := range s {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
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

// commandWords splits a command line into words and operator tokens (opMark
// followed by the operator). esc is the escape character (^ for cmd, \ for
// POSIX shells, ` for PowerShell); single quotes group only when single is
// true (not in cmd). Outside quotes, &, &&, |, ||, ;, newlines and
// parentheses are operators.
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

// split cuts a word list at its operator tokens into commands.
func split(words []string) [][]string {
	var out [][]string
	var cur []string
	for _, w := range words {
		if strings.HasPrefix(w, opMark) {
			if len(cur) > 0 {
				out = append(out, cur)
			}
			cur = nil
			continue
		}
		cur = append(cur, w)
	}
	if len(cur) > 0 {
		out = append(out, cur)
	}
	return out
}
