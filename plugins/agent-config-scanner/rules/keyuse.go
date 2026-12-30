package rules

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// This file follows a key through a script of Python that is given it. The key may go to the requests of the script and
// through its own names and functions. A script that prints it, writes it or gives it to a call that is not known hands
// it to whoever reads that later, so it is not one that only calls the service.

const (
	maxKeyRounds = 10      // how many names and functions the key can go through after each other
	maxKeyDepth  = 40      // how many brackets can be inside each other
	maxKeyPiece  = 8 << 10 // how long a statement can be
)

var (
	keyWord = regexp.MustCompile(`'[^']*'|[A-Za-z_]\w*`)
	// keyInName is a string that is the name of a key.
	keyInName  = regexp.MustCompile(`(?i)key|token|secret`)
	keyArgv    = regexp.MustCompile(`^sys\.argv\s*\[\s*(\d+)\s*\]`)
	keyArgvOK  = regexp.MustCompile(`\bsys\.argv\s*\[\s*\d+\s*\]|\blen\(\s*sys\.argv\s*\)`)
	keyEnvOK   = regexp.MustCompile(`^os\.(?:environ\.get|getenv|environ)\s*[(\[]\s*'x'`)
	keyNamed   = regexp.MustCompile(`^(\w+)\s*=([^=].*)$`)
	keyPlain   = regexp.MustCompile(`^[A-Za-z_][\w.]*$`)
	keyFor     = regexp.MustCompile(`\bfor\s+([\w\s,()]+?)\s+in\b`)
	keyExcept  = regexp.MustCompile(`^except\b.*\bas\s+(\w+)\s*:$`)
	keyAs      = regexp.MustCompile(`\bas\s+(\w+)`)
	keyFirst   = regexp.MustCompile(`^(\w+)\b\s*(.*)$`)
	keyClass   = regexp.MustCompile(`^class\s+(\w+)\s*(?:\(\s*(?:object|ABC)?\s*\)\s*)?:$`)
	keyMarks   = regexp.MustCompile(`^@(?:property|staticmethod|classmethod|abstractmethod)$`)
	keyOdd     = regexp.MustCompile(`\b(?:lambda|yield|await|match|case|exec)\b|:=`)
	keyCallee  = regexp.MustCompile(`[A-Za-z_.][\w.]*\s*$`)
	keyShows   = regexp.MustCompile(`(\w*)\s*\.\s*(?:url|request|history|next|raw|connection)\b`)
	keyTraces  = regexp.MustCompile(`\b(?:traceback|exc_info)\b`)
	keyBraceAs = regexp.MustCompile(`=\s*(?:[!:][^=]*)?$`)
	keyAnnot   = regexp.MustCompile(`^([\w.]+)\s*:[^=]*$`)
	keyInIndex = regexp.MustCompile(`\[[^\[\]]*\]`)

	// keyEnds are the calls whose answer says nothing of the key, and keyGoesOn those whose answer has it.
	keyEnds    = wordSet("len|bool|isinstance|startswith|endswith|raise_for_status")
	keyBuiltin = wordSet("len|bool|isinstance|str|dict|list|tuple|requests|os|sys")
	keyGoesOn  = wordSet("str|dict|list|tuple|format|get|getenv|strip|lstrip|rstrip|lower|upper|split|replace|join|items|keys|values|copy|encode|decode|urlencode|quote|parse_args|parse_known_args")
	keyFills   = wordSet("update|setdefault|append|extend")
	// keySinks are the names of functions that a file or a module has too, so that one of the script tells nothing.
	keySinks = wordSet("write|writelines|write_text|write_bytes|writerow|writerows|dump|dumps|open|print|exit|warn|mkdir|makedirs|touch|rename|info|debug|error|warning|critical|exception|log|send|sendall|post|put|request")
	// keyDunder are the methods with a name of Python that nothing but their own statements calls in a way that is not seen.
	keyDunder = wordSet("__init__|__enter__|__exit__|__str__|__repr__|__len__")
	keySelf   = wordSet("self|cls")
	keyHeads  = wordSet("return|def") // which are read on their own
	// keyPasses are the statements that a key can stand in with no more to it.
	keyPasses = wordSet("if|elif|else|while|for|try|finally|global|nonlocal|del|not|pass|break|continue")
)

// keyWay is one reading of a script for its key.
type keyWay struct {
	ps    []piece
	at    []int // the places of the key among the arguments, nil when they are not known
	in    []string
	defs  map[string][]string // the parameters of a function or of a class, by its name
	holds map[string]bool     // the names that may hold the key
	more  bool                // a name was added
	leaks bool                // the key is in an address, which an error tells
}

// keepsKey reports whether a script gives its key to nothing but its own functions and its requests. at are the places
// of the key among the arguments, nil for all of them.
func keepsKey(code []byte, at []int) bool {
	ps, ok := pyPiecesAs(code, keyPiece)
	if !ok {
		return false
	}
	k := &keyWay{ps: ps, at: at, defs: map[string][]string{}, holds: map[string]bool{}}
	if !k.learn() {
		return false
	}
	for range maxKeyRounds {
		k.more = false
		for i := range ps {
			if !k.read(i) {
				return false // more names can only make it worse
			}
		}
		if !k.more {
			return true
		}
	}
	return false
}

// keyPiece writes a string for keyWay: whether it names a key, and the code in its braces.
func keyPiece(text string, holds bool) (string, bool) {
	is := "'x'"
	if keyInName.MatchString(text) {
		is = "'KEY'"
	}
	if !holds {
		return is, true
	}
	text = strings.ReplaceAll(strings.ReplaceAll(text, "{{", ""), "}}", "")
	if strings.ContainsAny(inBracesOut.ReplaceAllString(text, ""), "{}") {
		return "", false
	}
	for _, code := range inBracesOut.FindAllString(text, -1) {
		code = strings.Trim(code, "${}")
		code = quotedIn.ReplaceAllStringFunc(code, func(s string) string {
			s, _ = keyPiece(s, false)
			return s
		})
		if strings.ContainsAny(strings.ReplaceAll(strings.ReplaceAll(code, "'x'", ""), "'KEY'", ""), "'\"\\") || strings.Count(code, "(") != strings.Count(code, ")") {
			return "", false
		}
		is += "+(" + keyBraceAs.ReplaceAllString(code, "") + ")"
	}
	return is, true
}

// learn finds the functions and the classes of the script. It reports false for a script that gives a name it relies on
// another meaning, or that has more ways to run a function than a call.
func (k *keyWay) learn() bool {
	type open struct {
		depth       int
		name, class string
	}
	stack := []open{{-1, "", ""}}
	for i, p := range k.ps {
		for len(stack) > 1 && stack[len(stack)-1].depth >= p.depth {
			stack = stack[:len(stack)-1]
		}
		top := stack[len(stack)-1]
		k.in = append(k.in, top.name)
		if len(p.text) > maxKeyPiece || strings.Contains(p.text, ":=") || strings.HasPrefix(p.text, "@") && !keyMarks.MatchString(p.text) {
			return false
		}
		for _, m := range keyShows.FindAllStringSubmatch(p.text, -1) {
			if !keySelf[m[1]] && !strings.HasPrefix(p.text, "import ") && !strings.HasPrefix(p.text, "from ") {
				return false // the address of an answer has the key in it
			}
		}
		if rest := keyArgvOK.ReplaceAllString(p.text, ""); strings.Contains(rest, "sys.argv") {
			k.at = nil // it may take the arguments apart
		}
		if strings.HasPrefix(p.text, "class ") {
			class := ""
			if m := keyClass.FindStringSubmatch(p.text); m != nil {
				class = m[1]
			}
			stack = append(stack, open{p.depth, top.name, "class " + class})
			continue
		}
		if !pickPy.anon.MatchString(p.text) {
			continue
		}
		m := pickPy.def.FindStringSubmatch(p.text)
		if m == nil || strings.HasPrefix(m[1], "__") && !keyDunder[m[1]] {
			return false
		}
		var params []string
		for _, a := range splitArgs(m[2]) {
			a, _, _ = strings.Cut(a, "=")
			a, _, _ = strings.Cut(a, ":")
			if a = strings.Trim(a, " *"); a != "" && a != "/" {
				params = append(params, a)
			}
		}
		if class, ok := strings.CutPrefix(top.class, "class "); ok {
			if len(params) > 0 && (keySelf[params[0]]) {
				params = params[1:]
			} else if i == 0 || k.ps[i-1].text != "@staticmethod" {
				return false
			}
			if m[1] == "__init__" && class != "" {
				k.define(class, params)
			}
		}
		k.define(m[1], params)
		stack = append(stack, open{p.depth, m[1], ""})
	}
	return !slices.ContainsFunc(k.ps, func(p piece) bool { return k.renames(p.text) })
}

func (k *keyWay) define(name string, params []string) {
	k.defs[name] = append(append(k.defs[name], params...), "") // two of a name share what they are given
}

// renames reports whether a statement gives another meaning to a name that the reading relies on.
func (k *keyWay) renames(text string) bool {
	var plain, members []string
	if targets, _, ok := cutSet(text); ok {
		for _, t := range splitArgs(strings.ReplaceAll(targets, "=", ",")) {
			if t = strings.Trim(t, " ()[]*"); strings.Contains(t, ".") {
				members = append(members, t[strings.LastIndexByte(t, '.')+1:])
			} else {
				plain = append(plain, t)
			}
		}
	}
	for _, re := range []*regexp.Regexp{keyFor, keyAs} {
		for _, m := range re.FindAllStringSubmatch(text, -1) {
			plain = append(plain, keyWord.FindAllString(m[1], -1)...)
		}
	}
	if m := importsFrom.FindStringSubmatch(text); m != nil {
		plain = append(plain, keyWord.FindAllString(m[2], -1)...)
	}
	if m := pickPy.def.FindStringSubmatch(text); m != nil {
		plain = append(plain, paramNames(m[2])...)
	}
	known := func(n string) bool { return keyBuiltin[n] || k.defs[n] != nil }
	return slices.ContainsFunc(plain, known) || slices.ContainsFunc(members, func(n string) bool {
		return known(n) || keyEnds[n] || keyGoesOn[n] || keyFills[n]
	})
}

// cutSet cuts an assignment into what is given a value and the value.
func cutSet(text string) (targets, value string, ok bool) {
	depth, at := 0, -1
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case '\'':
			i += 1 + strings.IndexByte(text[i+1:], '\'')
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case '=':
			if i+1 < len(text) && text[i+1] == '=' {
				i++
			} else if depth == 0 && i > 0 && strings.IndexByte("<>!", text[i-1]) < 0 {
				at = i
			}
		}
	}
	if m := keyFirst.FindStringSubmatch(text); at < 0 || m != nil && (keyPasses[m[1]] || keyHeads[m[1]]) {
		return "", "", false
	}
	targets = strings.TrimSpace(strings.TrimRight(text[:at], "+-*/|&% "))
	if m := keyAnnot.FindStringSubmatch(targets); m != nil {
		targets = m[1]
	}
	return targets, text[at+1:], true
}

// add notes that the names in a text may hold the key.
func (k *keyWay) add(names string) {
	for _, n := range keyWord.FindAllString(names, -1) {
		if n[0] != '\'' && !keySelf[n] && !k.holds[n] {
			k.holds[n], k.more = true, true
		}
	}
}

// read follows the key through a statement. It reports false when the key gets out of the script there.
func (k *keyWay) read(i int) bool {
	text := k.ps[i].text
	if strings.HasPrefix(text, "import ") || strings.HasPrefix(text, "from ") {
		return true
	}
	if m := keyExcept.FindStringSubmatch(text); m != nil {
		if k.leaks {
			k.add(m[1])
		}
		return true
	}
	if k.leaks && keyTraces.MatchString(text) {
		return false
	}
	if m := pickPy.def.FindStringSubmatch(text); m != nil {
		for _, a := range splitArgs(m[2]) {
			name, value, _ := strings.Cut(a, "=")
			name, _, _ = strings.Cut(name, ":")
			live, ok := k.uses(value)
			if !ok {
				return false
			}
			if live {
				k.add(name)
			}
		}
		return true
	}
	live, ok := k.uses(text)
	if !ok || !k.calls(text) {
		return false
	}
	if targets, value, is := cutSet(text); is {
		names := keyInIndex.ReplaceAllString(targets, "")
		if live {
			k.add(names)
		}
		if value = strings.TrimSpace(value); keyPlain.MatchString(value) && slices.ContainsFunc(keyWord.FindAllString(names, -1), func(n string) bool { return k.holds[n] }) {
			k.add(value) // two names of one object
		}
	}
	if !live {
		return true
	}
	for _, m := range keyFor.FindAllStringSubmatch(text, -1) {
		k.add(m[1])
	}
	if keyOdd.MatchString(text) {
		return false
	}
	m := keyFirst.FindStringSubmatch(text)
	switch {
	case m == nil || keyPasses[m[1]]:
	case keyHeads[m[1]]: // return
		if k.in[i] == "" || strings.HasPrefix(k.in[i], "__") {
			return false
		}
		k.add(k.in[i])
	case m[1] == "raise" || m[1] == "assert" || m[1] == "with" || m[1] == "class" || m[1] == "except" || m[1] == "async" || m[1] == "print":
		return false
	}
	return true
}

// uses looks at every place of an expression that has the key. live says that the value of the expression may have it
// too, and ok is false when a call that is not known is given it.
func (k *keyWay) uses(text string) (live, ok bool) {
	var open []int
	from := 0
	for _, w := range keyWord.FindAllStringIndex(text, -1) {
		for ; from < w[0]; from++ {
			switch text[from] {
			case '(', '[', '{':
				open = append(open, from)
			case ')', ']', '}':
				open = open[:max(0, len(open)-1)]
			}
		}
		if from = w[1]; text[w[0]] == '\'' || !k.isKey(text, w, len(open) > 0) {
			continue
		}
		if len(open) > maxKeyDepth {
			return false, false
		}
		out, known := k.leaves(text, w[0], open)
		if !known {
			return false, false
		}
		live = live || out
	}
	return live, true
}

// isKey reports whether a word of an expression may stand for the key.
func (k *keyWay) isKey(text string, w []int, inside bool) bool {
	word, rest := text[w[0]:w[1]], text[w[0]:]
	after := strings.TrimLeft(text[w[1]:], " ")
	if inside && strings.HasPrefix(after, "=") && !strings.HasPrefix(after, "==") {
		return false // the name of a parameter
	}
	switch {
	case k.holds[word]:
		return true
	case word == "sys":
		if !strings.HasPrefix(rest, "sys.argv") {
			return false
		}
		m := keyArgv.FindStringSubmatch(rest)
		if m == nil || k.at == nil {
			return true
		}
		n, err := strconv.Atoi(m[1])
		return err != nil || slices.Contains(k.at, n)
	case word == "os":
		return (strings.HasPrefix(rest, "os.environ") || strings.HasPrefix(rest, "os.getenv")) && !keyEnvOK.MatchString(rest)
	}
	return word == "parse_args" || word == "parse_known_args"
}

// leaves reports whether the key at a place of an expression, inside the brackets that are open there, gets out of them.
func (k *keyWay) leaves(text string, at int, open []int) (out, known bool) {
	for i := len(open) - 1; i >= 0; i-- {
		if text[open[i]] != '(' {
			continue
		}
		before := strings.TrimRight(text[:open[i]], " ")
		callee := strings.TrimSpace(keyCallee.FindString(before))
		if callee == "" {
			if strings.HasSuffix(before, ")") || strings.HasSuffix(before, "]") || strings.HasSuffix(before, "}") {
				return false, false // what is called is not known
			}
			continue
		}
		if isHead[callee] {
			continue
		}
		base, name := member(callee)
		switch {
		case base == "requests" && (name == "get" || name == "post"):
			args := splitArgs(text[open[i]+1 : at+1])
			if len(args) == 0 || !strings.HasPrefix(strings.ReplaceAll(args[len(args)-1], " ", ""), "headers=") && !k.leaks {
				k.leaks, k.more = true, true
			}
			return false, true
		case name == "__init__":
			return false, false // of a class that is not known
		case k.own(base, name):
			return false, true // calls gives it to the parameter
		case keyEnds[name]:
			return false, true
		case keyFills[name] && base != "" && !keySelf[base]:
			k.add(base)
		case !keyGoesOn[name]:
			return false, false
		}
	}
	return true, true
}

// member cuts what is called into an object and its function. The object is "." when it has no name.
func member(callee string) (base, name string) {
	dot := strings.LastIndexByte(callee, '.')
	if dot == 0 {
		return ".", callee[1:]
	}
	return callee[:max(dot, 0)], callee[dot+1:]
}

// own reports whether a call is one of a function of the script.
func (k *keyWay) own(base, name string) bool {
	if k.defs[name] == nil {
		return false
	}
	top, _, _ := strings.Cut(base, ".")
	return base == "" && name != "" || !plainModules[top] && (!keySinks[name] || keySelf[top])
}

// calls gives the key on to the parameters of the functions of the script, and back to an object that one of them fills.
func (k *keyWay) calls(text string) bool {
	for _, w := range keyWord.FindAllStringIndex(text, -1) {
		name := text[w[0]:w[1]]
		at := w[1]
		for at < len(text) && text[at] == ' ' {
			at++
		}
		if at >= len(text) || text[at] != '(' || k.defs[name] == nil {
			continue
		}
		base, _ := member(strings.TrimSpace(keyCallee.FindString(text[:w[0]])) + name)
		if !k.own(base, name) {
			continue
		}
		end := bracketEnd(text, at)
		params := k.defs[name]
		for i, a := range splitArgs(text[at+1 : max(at+1, end-1)]) {
			to := ""
			if m := keyNamed.FindStringSubmatch(a); m != nil {
				if a = strings.TrimSpace(m[2]); slices.Contains(params, m[1]) {
					to = m[1]
				}
			} else if n := slices.Index(params, ""); n == len(params)-1 && k.defs[base] == nil && !strings.HasPrefix(a, "*") {
				if i < n {
					to = params[i]
				}
			}
			live, ok := k.uses(a)
			switch {
			case !ok:
				return false
			case live && to == "": // it is not known which one takes it
				k.add(strings.Join(params, " "))
			case live:
				k.add(to)
			case to != "" && k.holds[to] && keyPlain.MatchString(a) && a != "None" && a != "True" && a != "False":
				k.add(a)
			}
		}
	}
	return true
}

// pyModules are the modules that come with Python, and those that requests loads. Python takes a file beside the script
// that has the name of one instead of it.
var pyModules = wordSet("__future__|_abc|_aix_support|_android_support|_ast|_asyncio|_bisect|_blake2|_bz2|_codecs|_codecs_cn|_codecs_hk|_codecs_iso2022|_codecs_jp|_codecs_kr" +
	"|_codecs_tw|_collections|_collections_abc|_colorize|_compat_pickle|_compression|_contextvars|_csv|_ctypes|_curses|_curses_panel|_datetime|_dbm|_decimal" +
	"|_elementtree|_frozen_importlib|_frozen_importlib_external|_functools|_gdbm|_hashlib|_heapq|_imp|_interpchannels|_interpqueues|_interpreters|_io" +
	"|_ios_support|_json|_locale|_lsprof|_lzma|_markupbase|_md5|_multibytecodec|_multiprocessing|_opcode|_opcode_metadata|_operator|_osx_support|_overlapped" +
	"|_pickle|_posixshmem|_posixsubprocess|_py_abc|_pydatetime|_pydecimal|_pyio|_pylong|_pyrepl|_queue|_random|_scproxy|_sha1|_sha2|_sha3|_signal" +
	"|_sitebuiltins|_socket|_sqlite3|_sre|_ssl|_stat|_statistics|_string|_strptime|_struct|_suggestions|_symtable|_sysconfig|_thread|_threading_local" +
	"|_tkinter|_tokenize|_tracemalloc|_typing|_uuid|_warnings|_weakref|_weakrefset|_winapi|_wmi|_zoneinfo|abc|antigravity|argparse|array|ast|asyncio|atexit" +
	"|base64|bdb|binascii|bisect|builtins|bz2|calendar|cmath|cmd|code|codecs|codeop|collections|colorsys|compileall|concurrent|configparser|contextlib" +
	"|contextvars|copy|copyreg|cprofile|csv|ctypes|curses|dataclasses|datetime|dbm|decimal|difflib|dis|doctest|email|encodings|ensurepip|enum|errno" +
	"|faulthandler|fcntl|filecmp|fileinput|fnmatch|fractions|ftplib|functools|gc|genericpath|getopt|getpass|gettext|glob|graphlib|grp|gzip|hashlib|heapq" +
	"|hmac|html|http|idlelib|imaplib|importlib|inspect|io|ipaddress|itertools|json|keyword|linecache|locale|logging|lzma|mailbox|marshal|math|mimetypes|mmap" +
	"|modulefinder|msvcrt|multiprocessing|netrc|nt|ntpath|nturl2path|numbers|opcode|operator|optparse|os|pathlib|pdb|pickle|pickletools|pkgutil|platform" +
	"|plistlib|poplib|posix|posixpath|pprint|profile|pstats|pty|pwd|py_compile|pyclbr|pydoc|pydoc_data|pyexpat|queue|quopri|random|re|readline|reprlib" +
	"|resource|rlcompleter|runpy|sched|secrets|select|selectors|shelve|shlex|shutil|signal|site|smtplib|socket|socketserver|sqlite3|sre_compile" +
	"|sre_constants|sre_parse|ssl|stat|statistics|string|stringprep|struct|subprocess|symtable|sys|sysconfig|syslog|tabnanny|tarfile|tempfile|termios" +
	"|textwrap|this|threading|time|timeit|tkinter|token|tokenize|tomllib|trace|traceback|tracemalloc|tty|turtle|turtledemo|types|typing|unicodedata|unittest" +
	"|urllib|uuid|venv|warnings|wave|weakref|webbrowser|winreg|winsound|wsgiref|xml|xmlrpc|zipapp|zipfile|zipimport|zlib|zoneinfo" +
	"|requests|urllib3|idna|certifi|charset_normalizer|chardet|simplejson|brotli|brotlicffi|zstandard|socks|openssl|cryptography|cffi|_cffi_backend|h2|hpack|hyperframe|sniffio|pyodide|js|sitecustomize|usercustomize")

// hidesModule reports whether a file or a directory of a directory would be loaded for a module of the list. A disk may
// read a name in any case.
func hidesModule(dir string) bool {
	entries, err := os.ReadDir(dir)
	return err != nil || slices.ContainsFunc(entries, func(e os.DirEntry) bool {
		name, ext, _ := strings.Cut(strings.ToLower(e.Name()), ".")
		if !pyModules[name] {
			return false
		}
		return !e.Type().IsRegular() || pyLoads.MatchString(ext)
	})
}

var (
	pyLoads = regexp.MustCompile(`(?:^|\.)(?:py[cdw]?|so|dll)$`)
	// writesModule is a command that may put a module beside the script.
	writesModule = regexp.MustCompile(`(?:>|\btee\b|\s-[a-zA-Z]*[oO]|--output|\b(?:cp|mv|ln|install)\b|\bsed\s+-i)[^\n]*\.(?:py[cdw]?|so|pth)\b|\b(?:unzip|untar|patch)\s|\btar\s+-?\w*x|\bgit\s+(?:apply|pull|checkout|clone)\b`)
	// installsFrom is an installer of Python that takes a package from another place than the usual index.
	installsFrom = regexp.MustCompile(`\b(?:pip|pipx|uv|poetry|conda)\b[^\n]*(?:://|\s-[if]\b|--(?:extra-)?index|--find-links|\s-e\b|--editable|\s["']?\.{1,2}(?:/|\s|$)|\bconfig\b|\S\.(?:whl|zip|tar)\b)|\b(?:PIP|UV)_[A-Z_]+=|\bpip\.conf\b`)
	installsList = regexp.MustCompile(`\s(?:-r|--requirement)[ =]?\s*["']?([\w./-]+)`)
	// listsFrom is a line of a list of packages that names another place.
	listsFrom = regexp.MustCompile(`(?m)://|^\s*-|^\s*\.{0,2}/|@|\.(?:whl|zip|tar)\b`)
)

// installsOther reports whether a text has packages of Python installed from another place than the usual index.
func installsOther(b []byte, root string) bool {
	if installsFrom.Match(b) {
		return true
	}
	lists, err := filepath.Glob(filepath.Join(globText(root), "*requirements*"))
	more, err2 := filepath.Glob(filepath.Join(globText(root), "*", "*requirements*"))
	if err != nil || err2 != nil {
		return true
	}
	lists = append(lists, more...)
	for _, m := range installsList.FindAllSubmatch(b, -1) {
		lists = append(lists, filepath.Join(root, string(m[1])))
	}
	slices.Sort(lists)
	for _, p := range slices.Compact(lists) {
		if rel, err := filepath.Rel(root, p); err != nil || !filepath.IsLocal(rel) {
			return true
		}
		info, err := os.Lstat(p)
		if err != nil || !info.Mode().IsRegular() || info.Size() > maxFileSize {
			return true
		}
		text, err := readFile(p)
		if err != nil || listsFrom.Match(text) {
			return true
		}
	}
	return false
}
