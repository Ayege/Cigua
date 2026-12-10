package app

import "strings"

// The files a command line writes, for flow control (MarkWritten, B244). It
// reads the line with the launch reader's tokenizer (commandWords, split)
// and unwraps the same launchers (unwrap), so a redirection behind sh -c,
// cmd /c, PowerShell or sudo counts as one in the line itself.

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
