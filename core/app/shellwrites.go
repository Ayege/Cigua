package app

import (
	"regexp"
	"slices"
	"strings"
)

// The files a command line writes, for flow control (MarkWritten, B244). It
// reads the line with the launch reader's tokenizer (commandWords, split)
// and unwraps the same launchers (unwrap), so a redirection behind sh -c,
// cmd /c, PowerShell or sudo counts as one in the line itself.

// maxWrites bounds the files read from one command line.
const maxWrites = 32

// commandWrites returns the files a command line writes by output
// redirection, through tee (also behind sudo, and PowerShell's Tee-Object)
// or by a command that writes the file it is given (writers, B374), in the
// line itself and in the command lines of the launchers it runs (sh -c,
// cmd /c, PowerShell -Command) and of its command substitutions ($(...),
// `...`, also double-quoted), up to maxUnwrapDepth levels (B244), past the
// reserved words and assignments before a command (if, then, do, {, A=1),
// each file once and at most maxWrites. whole is false when the line writes more
// files or nests more launchers than that: the files returned are then not
// all it writes, and the caller fails closed. The line is read with no escape
// character, so a Windows path keeps its backslashes. Devices (/dev/null,
// NUL) are not files.
func commandWrites(line string) (out []string, whole bool) {
	whole = true
	add := func(files ...string) {
		for _, f := range files {
			switch {
			case !whole:
				return
			case isDevice(f) || slices.Contains(out, f):
			case len(out) == maxWrites:
				whole = false
			default:
				out = append(out, f)
			}
		}
	}
	var walk func(words []string, depth int)
	walk = func(words []string, depth int) {
		for _, c := range split(words) {
			add(c.writes...)
			// The command lines it runs: a launcher's, and those of the
			// command substitutions in its assignments, redirections and,
			// unless it is a launcher (whose line is read whole), arguments.
			start := commandStart(c.words)
			var nested [][]string
			for _, s := range substitutions(append(slices.Clip(c.words[:len(c.words)-len(start)]), c.writes...)) {
				nested = append(nested, commandWords(s, '\\', true))
			}
			if len(start) > 0 {
				name, args := CommandName(start[0]), start[1:]
				if inner, _, ok := unwrap(name, args); ok {
					nested = append(nested, inner)
				} else {
					if name == "tee" || name == "tee-object" {
						add(teeFiles(args)...)
					} else {
						add(writtenBy(name, args)...)
					}
					for _, s := range substitutions(start) {
						nested = append(nested, commandWords(s, '\\', true))
					}
				}
			}
			if len(nested) > 0 && depth == maxUnwrapDepth {
				whole = false
				return
			}
			for _, n := range nested {
				walk(n, depth+1)
			}
		}
	}
	walk(commandWords(line, 0, true), 0)
	return out, whole
}

// shellPrefixes are the reserved words a POSIX shell reads before the
// command they precede: `if x; then curl ...; fi` runs curl.
var shellPrefixes = func() map[string]bool {
	set := map[string]bool{}
	for _, w := range strings.Fields("if then else elif while until do ! {") {
		set[w] = true
	}
	return set
}()

// commandStart drops what a POSIX shell reads before a command's name: its
// reserved words and variable assignments (`A=1 curl ...`).
func commandStart(words []string) []string {
	for len(words) > 0 && (shellPrefixes[words[0]] || isAssignment(words[0])) {
		words = words[1:]
	}
	return words
}

// isAssignment reports a POSIX variable assignment: name=value, the name a
// letter or _ followed by letters, digits or _.
func isAssignment(w string) bool {
	name, _, ok := strings.Cut(w, "=")
	if !ok || name == "" || name[0] >= '0' && name[0] <= '9' {
		return false
	}
	for _, c := range name {
		if !isASCIILetter(c) && c != '_' && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

// substitutions are the words that hold a command substitution, $(...) or
// `...`, which the shell runs before the command. Outside quotes the
// tokenizer splits one at its parentheses or backticks; a double-quoted one
// ("$(curl ...)") stays in its word and is read again. An escaped backtick
// is a word's text, so a substitution nested in backticks (an escaped
// backtick inside a backtick substitution) leaves its words split at their
// spaces: a word with an odd number of backticks is read with the words up
// to the next such one (B561 audit).
func substitutions(words []string) []string {
	var out []string
	for i := 0; i < len(words); i++ {
		w := words[i]
		if !strings.Contains(w, "$(") && !strings.Contains(w, "`") {
			continue
		}
		if strings.Count(w, "`")%2 == 1 {
			for j := i + 1; j < len(words); j++ {
				if strings.Count(words[j], "`")%2 == 1 {
					w, i = strings.Join(words[i:j+1], " "), j
					break
				}
			}
		}
		out = append(out, w)
	}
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

// argKind says what an option's value is.
type argKind int

const (
	otherValue argKind = iota + 1 // a value that is no file: read so it is not mistaken for an operand
	fileValue                     // the file the command writes
	dirValue                      // the directory the command writes its operands into (cp -t)
)

// operandAt says which operand of a command is a file it writes.
type operandAt int

const (
	noOperand operandAt = iota
	lastOperand
	firstOperand
)

// writer describes how a command names the files it writes (B374):
// options holds those of its flags that take a value (POSIX: -o file,
// -ofile, -so file in a cluster, --output file, --output=file; the short
// flags are one letter, the long ones are at least two), operand the
// operand that is a file, and of the "of=" operand of dd.
type writer struct {
	options map[string]argKind
	operand operandAt
	of      bool
}

// Options of curl and wget that write a file (a remote name, -O of curl,
// takes the file's name from the URL and is not read) and the common ones
// that take another value. A value of "-" is standard output.
var curlWriter = writer{options: map[string]argKind{
	"o": fileValue, "output": fileValue, "D": fileValue, "dump-header": fileValue, "c": fileValue, "cookie-jar": fileValue,
	"stderr": fileValue, "trace": fileValue, "trace-ascii": fileValue,
	"H": otherValue, "header": otherValue, "d": otherValue, "data": otherValue, "data-raw": otherValue,
	"data-binary": otherValue, "data-urlencode": otherValue, "X": otherValue, "request": otherValue, "u": otherValue,
	"user": otherValue, "A": otherValue, "user-agent": otherValue, "e": otherValue, "referer": otherValue,
	"b": otherValue, "cookie": otherValue, "F": otherValue, "form": otherValue, "T": otherValue, "upload-file": otherValue,
	"x": otherValue, "proxy": otherValue, "m": otherValue, "max-time": otherValue, "w": otherValue, "write-out": otherValue,
	"K": otherValue, "config": otherValue, "E": otherValue, "cert": otherValue, "key": otherValue, "cacert": otherValue,
	"retry": otherValue, "connect-timeout": otherValue, "url": otherValue, "output-dir": otherValue,
}}

var wgetWriter = writer{options: map[string]argKind{
	"O": fileValue, "output-document": fileValue, "o": fileValue, "output-file": fileValue, "a": fileValue,
	"append-output": fileValue, "save-cookies": fileValue, "save-headers": otherValue,
	"e": otherValue, "t": otherValue, "tries": otherValue, "T": otherValue, "timeout": otherValue, "P": otherValue,
	"directory-prefix": otherValue, "U": otherValue, "user-agent": otherValue, "i": otherValue, "input-file": otherValue,
	"H": otherValue, "header": otherValue, "w": otherValue, "wait": otherValue, "Q": otherValue, "quota": otherValue,
	"user": otherValue, "password": otherValue, "post-data": otherValue, "post-file": otherValue, "load-cookies": otherValue,
}}

// cp, mv and install write their last operand, or, under -t, each operand
// inside the directory it names (an existing directory as the last operand
// is read the same way: the operands are written inside it as well).
var copyWriter = writer{operand: lastOperand, options: map[string]argKind{
	"t": dirValue, "target-directory": dirValue, "S": otherValue, "suffix": otherValue, "m": otherValue, "mode": otherValue,
	"o": otherValue, "owner": otherValue, "g": otherValue, "group": otherValue, "backup": otherValue,
}}

// writers are the commands other than tee that write a file they are given
// (curl -o, wget -O, cp, mv, install, dd of=); psWriters are PowerShell's.
// The write by a program the agent runs is not read, except Python's
// open(file, "w") and Path(file).write_text(...) in -c code (pythonWrites).
var writers = map[string]writer{
	"curl": curlWriter, "wget": wgetWriter, "cp": copyWriter, "mv": copyWriter, "install": copyWriter, "dd": {of: true},
}

// pathName is the parameter of PowerShell file commands that names the file.
const pathName = "path"

// psParam is a PowerShell parameter by the shortest abbreviation it takes.
type psParam struct {
	name string
	min  int
	kind argKind
}

// psWriter is the PowerShell form of writer: parameters are matched
// case-insensitively and by abbreviation, and the operand is the first or
// last positional argument.
type psWriter struct {
	params  []psParam
	operand operandAt
}

var (
	pathParams = []psParam{{pathName, 2, fileValue}, {"filepath", 2, fileValue}, {"literalpath", 1, fileValue},
		{"pspath", 2, fileValue}, {"lp", 2, fileValue}, {"value", 1, otherValue}, {"encoding", 2, otherValue},
		{"inputobject", 2, otherValue}, {"width", 1, otherValue}, {"stream", 2, otherValue}, {"delimiter", 1, otherValue}}
	outFile    = psWriter{operand: firstOperand, params: pathParams}
	copyItem   = psWriter{operand: lastOperand, params: []psParam{{pathName, 2, otherValue}, {"literalpath", 1, otherValue}, {"destination", 4, fileValue}, {"filter", 1, otherValue}, {"include", 1, otherValue}, {"exclude", 1, otherValue}}}
	webRequest = psWriter{params: []psParam{{"outfile", 4, fileValue}, {"uri", 1, otherValue}, {"body", 1, otherValue}, {"method", 1, otherValue}, {"headers", 2, otherValue}, {"infile", 1, otherValue}}}
)

var psWriters = map[string]psWriter{
	"out-file": outFile, "set-content": outFile, "sc": outFile, "add-content": outFile, "ac": outFile,
	"export-csv": outFile, "export-clixml": outFile,
	"copy-item": copyItem, "move-item": copyItem, "cpi": copyItem, "mi": copyItem, "copy": copyItem, "move": copyItem,
	"invoke-webrequest": webRequest, "iwr": webRequest, "invoke-restmethod": webRequest, "irm": webRequest,
	"curl": webRequest, "wget": webRequest,
}

// writtenBy returns the files a command writes besides redirections and
// tee (B374).
func writtenBy(name string, args []string) []string {
	var out []string
	if w, ok := writers[name]; ok {
		out = append(out, w.files(args)...)
	}
	if w, ok := psWriters[name]; ok {
		out = append(out, w.files(args)...)
	}
	if strings.HasPrefix(name, "python") || name == "py" || name == "pypy" {
		for i, a := range args {
			if a == "-c" && i+1 < len(args) {
				out = append(out, pythonWrites(args[i+1])...)
			}
		}
	}
	return out
}

// files are the files the command writes, read from its arguments.
func (w writer) files(args []string) []string {
	var out, operands []string
	dir := ""
	value := func(kind argKind, v string) {
		switch {
		case v == "-":
		case kind == fileValue:
			out = append(out, v)
		case kind == dirValue:
			dir = v
		}
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--":
			operands = append(operands, args[i+1:]...)
			i = len(args)
		case strings.HasPrefix(a, "--"):
			name, v, has := strings.Cut(a[2:], "=")
			kind := w.options[name]
			if kind != 0 && !has && i+1 < len(args) {
				i++
				v = args[i]
			}
			value(kind, v)
		case len(a) > 1 && a[0] == '-':
			for j := 1; j < len(a); j++ { // a cluster: -sSo file, -ofile
				kind := w.options[a[j:j+1]]
				if kind == 0 {
					continue
				}
				v := a[j+1:]
				if v == "" && i+1 < len(args) {
					i++
					v = args[i]
				}
				value(kind, v)
				break
			}
		case w.of && strings.HasPrefix(a, "of="):
			out = append(out, a[len("of="):])
		default:
			operands = append(operands, a)
		}
	}
	return append(out, operandFiles(w.operand, operands, dir)...)
}

// operandFiles are the files a copy writes. Under -t, each operand inside
// the directory it names. Otherwise the last of two or more operands, and,
// when that one reads as a directory (a trailing separator) or there are
// several sources, each source inside it too. One operand (cp file) writes
// nothing. Whether the last operand is an existing directory is not known,
// so cp a dir (no separator) marks only dir.
func operandFiles(at operandAt, operands []string, dir string) []string {
	if at != lastOperand {
		return nil
	}
	if dir != "" {
		return inside(dir, operands)
	}
	if len(operands) < 2 {
		return nil
	}
	dest, sources := operands[len(operands)-1], operands[:len(operands)-1]
	if len(sources) == 1 && !strings.HasSuffix(dest, "/") && !strings.HasSuffix(dest, `\`) {
		return []string{dest}
	}
	return append([]string{dest}, inside(dest, sources)...)
}

// inside are the operands as files of dir.
func inside(dir string, operands []string) []string {
	dir = strings.TrimRight(dir, `/\`)
	out := make([]string, 0, len(operands))
	for _, o := range operands {
		o = strings.TrimRight(o, `/\`)
		out = append(out, dir+"/"+o[strings.LastIndexAny(o, `/\`)+1:])
	}
	return out
}

// files are the files the PowerShell command writes, read from its
// arguments: the value of a path parameter and the first or last
// positional argument. A parameter that takes a value does not leave it as
// a positional one.
func (w psWriter) files(args []string) []string {
	var out, operands []string
	for i := 0; i < len(args); i++ {
		p := pwshParam(args[i])
		if p == "" {
			operands = append(operands, args[i])
			continue
		}
		for _, c := range w.params {
			if abbrev(p, c.name, c.min) {
				if i+1 < len(args) {
					i++
					if c.kind == fileValue {
						out = append(out, args[i])
					}
				}
				break
			}
		}
	}
	switch {
	case w.operand == firstOperand && len(operands) > 0:
		out = append(out, operands[0])
	case w.operand == lastOperand && len(operands) > 1:
		out = append(out, operands[len(operands)-1])
	}
	return out
}

// Python's -c code that writes a file named by a literal: open(file, mode)
// with a write, append, create or update mode, and Path(file).write_text
// or write_bytes.
var (
	pyOpen  = regexp.MustCompile(`\bopen\(\s*['"]([^'"]+)['"]\s*,\s*['"][rbt]*[wxa][bt+]*\+?['"]`)
	pyWrite = regexp.MustCompile(`Path\(\s*['"]([^'"]+)['"]\s*\)\s*\.write_(?:text|bytes)\(`)
)

func pythonWrites(code string) []string {
	var out []string
	for _, rx := range []*regexp.Regexp{pyOpen, pyWrite} {
		// Every match: repeats of one file are counted once (commandWrites),
		// so a limit here would let them hide the file after them.
		for _, m := range rx.FindAllStringSubmatch(code, -1) {
			out = append(out, m[1])
		}
	}
	return out
}
