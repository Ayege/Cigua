package rules

import (
	"bytes"
	"regexp"
	"strings"
)

// A download that a program of Python only reads. python3 - "$f" <<'PY' gives
// the interpreter its program in the here-document, and the file after the dash
// is an argument of that program. Whether the file is run is then for the
// program to say, and it is written out in the text. The pass is given only
// when the whole program can be read and has no way to run or to write
// anything: it imports modules of a short list, which start no program and
// load no code, and holds none of the words by which Python gets at the rest.

var (
	// pythonName is Python by its plain name, with a version or without.
	pythonName = regexp.MustCompile(`^(?:/usr/bin/|/usr/local/bin/)?python3?(?:\.\d+)?$`)
	// hereLine opens a here-document whose word is quoted, so that the shell writes nothing into it.
	hereLine = regexp.MustCompile(`<<(-?)\s*(?:'([A-Za-z_]\w*)'|"([A-Za-z_]\w*)")(?:[\s;|&)<>]|$)`)
	// reachesOut are the words by which a program of Python runs a text, starts a program, writes a file, or gets at
	// a name that it does not write out. A program that names one of them anywhere, also in a string, gets no pass.
	reachesOut = regexp.MustCompile(`__|\*\*|\\\n|"""|'''|\b(?:exec|eval|compile|getattr|setattr|delattr|attrgetter|methodcaller|globals|locals|vars|breakpoint|input|help|modules|types|FunctionType|CodeType|MethodType|Formatter|get_field|format_map|meta_path|builtins|codecs|importlib|imp|` +
		`runpy|system|popen\w*|spawn\w*|startfile|fork\w*|pty|ctypes|marshal|pickle|shelve|subprocess|os|io|FileIO|coding|file|dump|truncate|writelines|write_\w+|writer\w*|DictWriter|_\w+|f_\w+|gi_\w+|cr_\w+|tb_\w+)\b|\.\s*path\b`)
	// writes is a write to anything but what the program shows.
	pyWrites = regexp.MustCompile(`(\bsys\s*\.\s*std(?:out|err)\s*\.\s*)?\bwrite\b`)
	// pySys is a use of the module sys with what follows it.
	pySys = regexp.MustCompile(`\bsys\b(\s*\.\s*(?:argv|exit|stdin|stdout\s*\.\s*(?:write|flush)|stderr\s*\.\s*(?:write|flush))\b)?`)
	// pyImport is a line that imports modules of the list.
	readers = `(?:json|sys|re|csv|datetime|time|math|html|textwrap|itertools|collections|statistics|decimal|unicodedata|urllib\.parse|xml\.etree\.ElementTree)`
	// takenNames are what a program may take out of a module by name. The other names of a module can be modules too.
	takenNames = `(?:datetime|date|timedelta|timezone|Counter|defaultdict|OrderedDict|deque|escape|unescape|sqrt|ceil|floor|log|chain|groupby|islice|mean|median|stdev|Decimal|urlparse|urlsplit|parse_qs|quote|unquote|urlencode|dedent|wrap|shorten|DictReader|reader)`
	pyImport   = regexp.MustCompile(`^\s*(?:import\s+` + readers + `(?:\s+as\s+\w+)?(?:\s*,\s*` + readers + `(?:\s+as\s+\w+)?)*|from\s+(?:datetime|collections|html|math|itertools|statistics|decimal|urllib\.parse|textwrap|csv)\s+import\s+` + takenNames + `(?:\s*,\s*` + takenNames + `)*)\s*$`)
	// importsSys is the import of sys under its own name, which pySys reads.
	sysImport = regexp.MustCompile(`\bimport\b[^\n;]*\bsys\b(?:\s+as\b)?`)
	// dataName is a file that no import finds: it has the ending of data.
	dataName = regexp.MustCompile(`(?i)^lit:[^/]*\.(?:json|jsonl|ndjson|geojson|html?|txt|xml|csv|tsv|md|ya?ml|log|rss|atom|ics)$`)
	// madeFile is a new file with a name that nobody picks.
	madeFile = regexp.MustCompile(`^"?\$\(mktemp(?:\s+-t\s+[\w.-]+)?\)"?$`)
)

const (
	maxHereBody   = 16 << 10 // the longest here-document that is read as a program
	maxTaintFiles = 64       // the files of a text that are looked at
)

// hereBody is the text of the here-document that a line of shell opens, with
// the count of its lines, and "" when it is not certain where it ends: a word
// without quotes, two here-documents, no line that is the word and nothing else.
func hereBody(line string, rest []byte) (body string, lines int) {
	m := hereLine.FindStringSubmatch(line)
	if m == nil || strings.Count(line, "<<") != 1 {
		return "", 0
	}
	end, rest := m[2]+m[3], rest[:min(len(rest), maxHereBody)]
	for from := 0; from < len(rest); lines++ {
		l, _, more := bytes.Cut(rest[from:], []byte("\n"))
		if !more && len(rest) == maxHereBody {
			return "", 0
		}
		if m[1] != "" {
			l = bytes.TrimLeft(l, "\t")
		}
		if string(l) == end {
			return string(rest[:from]), lines
		}
		if string(bytes.TrimSpace(l)) == end {
			return "", 0 // the shell reads on, and a reader stops here
		}
		from += bytes.IndexByte(rest[from:], '\n') + 1
		if !more {
			break
		}
	}
	return "", 0
}

// onlyReads reports whether a program of Python can do nothing with what it
// is given but read it and show something.
func onlyReads(program string) bool {
	program = string(styledNames([]byte(program)))
	if reachesOut.MatchString(program) {
		return false
	}
	for _, m := range pyWrites.FindAllStringSubmatch(program, -1) {
		if m[1] == "" {
			return false
		}
	}
	rest := sysImport.ReplaceAllStringFunc(program, func(s string) string {
		if strings.HasSuffix(s, "as") {
			return s // the module has another name, which is not followed
		}
		return "import"
	})
	for _, m := range pySys.FindAllStringSubmatch(rest, -1) {
		if m[1] == "" {
			return false
		}
	}
	for _, l := range strings.FieldsFunc(program, func(r rune) bool { return r == '\n' || r == ';' }) {
		if strings.Contains(l, "import") && !pyImport.MatchString(l) {
			return false
		}
	}
	return true
}

// parsesFile reports whether a command gives a download to a program of
// Python that is written out in a here-document and only reads it. The file
// must have a name that no import finds, since Python looks for modules in the
// folder it is started in first, and what the program writes must go nowhere:
// not into a file, and not out of a block or a function that is piped on.
func (f *flow) parsesFile(cmd string, args []string, s flowStmt) bool {
	if s.here == "" || len(f.blocks) > 0 || len(f.defs) > 0 || !pythonName.MatchString(cmd) || len(args) < 2 || args[0] != "-" {
		return false
	}
	inputs := 0
	for _, a := range args {
		bare := strings.TrimLeft(a, "012&")
		if strings.Contains(a, "<(") || strings.Contains(a, ">(") || (strings.HasPrefix(bare, ">") && a != "2>/dev/null" && a != "2>&1") {
			return false
		}
		inputs += b2i(strings.HasPrefix(bare, "<"))
	}
	return inputs == 1 && f.holdsData() && onlyReads(s.here)
}

// holdsData reports whether each file that a download is saved in has the name of data, or a new name from mktemp.
func (f *flow) holdsData() bool {
	if len(f.paths) > maxTaintFiles || f.setOnce() == nil || f.putsFiles {
		return false
	}
	for key := range f.paths {
		if name, ok := strings.CutPrefix(key, "id:"); ok {
			if value, once := f.setOnce()[name]; !once || !madeFile.MatchString(value) {
				return false
			}
		} else if !dataName.MatchString(key) {
			return false
		}
	}
	return true
}

// readsAsData reports whether a command is a program of Python on its command
// line that only reads: a ">(" in it is a part of a pattern, and starts nothing.
func readsAsData(cmd string, args []string) bool {
	return pythonName.MatchString(cmd) && len(args) == 2 && args[0] == "-c" && isLiteral(args[1]) &&
		(args[1][0] == '\'' || !strings.ContainsAny(args[1], "$\x60")) && onlyReads(unquote(args[1]))
}

var (
	// setsName is an assignment of a shell where a command starts.
	setsName = regexp.MustCompile(`(?:^|[\s;&|({])([A-Za-z_]\w*)(\[[^\]]*\])?(\+?=)`)
	// setsOther are the commands that give a value to a name that they are given, or whose words the shell reads again.
	setsOther = regexp.MustCompile(`(?:^|[\s;&|({])(?:read|for|select|declare|typeset|local|export|readonly|mapfile|readarray|getopts|let|unset|printf\s+-v)\s([^;&|\n]*)`)
	bareWord  = regexp.MustCompile(`[A-Za-z_]\w*`)
	// putsFiles is a command that puts files in place, which an import may find.
	putsFiles = regexp.MustCompile(`(?:^|[;&|({\n]|\b(?:sudo|then|do|else|env|command))\s*(?:/\S*/)?(?:tar|bsdtar|unzip|7z|7za|unar|gunzip|zcat|cpio|git|cp|mv|ln|install|rsync|dd)\s`)
	// renames is what makes a word of the text stand for another program, or runs a text that is not read here.
	renames = regexp.MustCompile(`(?:^|[\s;&|({])(?:alias|hash|enable|trap|eval|exec|source|\.)\s|(?:^|[\s;&|({])(?:function\s+)?(?:python[\d.]*|curl|wget|sh|bash|shasum|sha256sum|awk|cut|exit|echo|rm|mktemp|test|\[)\s*\(\s*\)|` +
		`\bfunction\s+(?:python[\d.]*|curl|wget|sh|bash|shasum|sha256sum|awk|cut|exit|echo|rm|mktemp|test)\b`)
)

// setOnce are the names of a text of shell that are set one time, as a
// statement of their own or after another command, with the value as it is
// written. It is nil when the text gives a program another
// meaning, or sends all that it writes somewhere.
func (f *flow) setOnce() map[string]string {
	if f.onceDone {
		return f.once
	}
	f.onceDone, f.once = true, map[string]string{}
	count := map[string]int{}
	for _, s := range f.stmts {
		if s.inHere {
			continue
		}
		f.putsFiles = f.putsFiles || putsFiles.MatchString(s.text)
		if renames.MatchString(s.text) {
			f.once = nil
			return nil
		}
		text := s.text
		if m := ownValue.FindStringSubmatch(text); m != nil && m[1] == m[2] {
			text = text[len(m[0]):] // V="$V" changes nothing
		}
		for _, m := range setsName.FindAllStringSubmatch(text, -1) {
			count[m[1]] += 1 + b2i(m[2] != "" || m[3] != "=")
		}
		for _, m := range setsOther.FindAllStringSubmatch(s.text, -1) {
			for _, w := range bareWord.FindAllString(m[1], -1) {
				count[w] += 2
			}
		}
		for _, seg := range shellSegments(s.text, langSh) {
			if m := shellAssign.FindStringSubmatch(seg.text); m != nil && len(shellFields(seg.text, langSh)) == 1 {
				f.once[m[1]] = m[2]
			}
		}
	}
	for name := range f.once {
		if count[name] != 1 {
			delete(f.once, name)
		}
	}
	return f.once
}
