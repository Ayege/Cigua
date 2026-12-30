package app

import (
	"encoding/base64"
	"encoding/hex"
	"math/big"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// How what the reader records adds up (ADR-0093). Harm counts wherever it
// stands. A plain act (a fixed address, a place outside the directory, a
// command) counts when the program does it; in a function nobody calls it is
// noted. A grave act (accounts, keys, the system's own directories) counts
// anywhere. What the reader could not follow counts beside material: a text or
// numbers of the program that could be what is hidden.

// harm is a combination no ordinary program has.
func (r *pyRun) harm(kind string) { r.harms[kind] = true }

// act is something done to a thing the program itself fixed.
func (r *pyRun) act(what string) {
	if r.dormant {
		r.notes[what] = true
	} else {
		r.acts[what] = true
	}
}

// grave is an act that needs a reason even in a function nobody calls.
func (r *pyRun) grave(what string) { r.acts[what] = true }

// lose is code or a command that is not followed: whatever it is, the program
// runs it.
func (r *pyRun) lose(why string) {
	if r.dormant {
		r.veil(why)
	} else {
		r.unread[why] = true
	}
}

// veil is anything else the reader could not follow.
func (r *pyRun) veil(why string) { r.veiled[why] = true }

// ends is veil where the reader stopped, so that what the program does after
// is not seen.
func (r *pyRun) ends(why string) {
	if r.dormant && r.left <= 0 {
		r.notes[why] = true
		return
	}
	r.veil(why)
	r.cut = r.cut || !r.dormant
}

// gives is a function or a module of the system in the hands of code the reader
// does not know. The names of the program itself (what protocol buffers are
// built with) and open are no such thing, and neither is a value that is more
// things than are kept.
func (r *pyRun) gives(v pyVal) {
	real, own := false, false
	r.parts(v, func(x pyVal) {
		for _, s := range x.refs {
			if s == pyNamespace || s == "builtins.open" {
				own = true
			} else {
				real = real || pyPowers[s]
			}
		}
	})
	switch {
	case real:
		r.lose("a system function given to code not known")
	case own:
		r.veil("a system function given to code not known")
	default:
		r.ends("too many possibilities")
	}
}

// givenOf is pyGiven, worked out once for each text.
func (r *pyRun) givenOf(s string) pyTaint {
	t, ok := r.givens[s]
	if !ok {
		t = pyGiven(s)
		r.givens[s] = t
	}
	return t
}

// settleVeiled decides what the things not followed count for.
func (r *pyRun) settleVeiled(src string) {
	if len(r.veiled) == 0 {
		return
	}
	to := r.notes
	if m := newPyMaterial(src); m.any() || r.cut && m.power {
		to = r.unread
	}
	for why := range r.veiled {
		to[why] = true
	}
}

// asleep reads f as something nothing in the program calls.
func (r *pyRun) asleep(f func()) {
	save := r.dormant
	r.dormant = true
	f()
	r.dormant = save
}

// first reports the first time of something done, in a function that is called
// and in one that is not apart.
func (r *pyRun) first(done map[string]bool, key string) bool {
	if done[key] {
		return false
	}
	if r.dormant {
		if key = "not called " + key; done[key] {
			return false
		}
	}
	done[key] = true
	return true
}

// goesOut is a value that code outside the program gets, or keeps to call: its
// functions, and the methods of its objects.
func (r *pyRun) goesOut(v pyVal) {
	if r.dormant {
		return
	}
	r.parts(v, func(x pyVal) {
		for _, f := range x.fns {
			r.given[f] = true
		}
		r.lives(x.insts, true)
		r.lives(x.classes, true)
	})
}

// namesOut is any name of the program, by a text the reader does not know.
func (r *pyRun) namesOut() {
	for _, k := range pySorted(r.globals.hist) {
		if v := r.globals.hist[k]; len(v.fns)+len(v.classes)+len(v.insts)+len(v.boxes) > 0 {
			r.goesOut(v)
		}
	}
}

// parts calls f with a value and with all its containers hold, text or not.
func (r *pyRun) parts(v pyVal, f func(pyVal)) {
	f(v)
	seen := map[*pyBox]bool{}
	for todo := slices.Clone(v.boxes); len(todo) > 0 && len(seen) < 256; todo = todo[1:] {
		b := todo[0]
		if seen[b] || !r.spend(1+len(b.items)+len(b.keys)) {
			continue
		}
		seen[b] = true
		each := func(x pyVal) {
			f(x)
			todo = append(todo, x.boxes...)
		}
		for _, x := range b.items {
			each(x)
		}
		for _, k := range pySorted(b.keys) {
			each(b.keys[k])
		}
		each(b.any)
	}
}

// others reports a value that is a thing of a library, or may be one.
func (r *pyRun) others(v pyVal) bool {
	return len(v.refs) > 0 || v.unk || slices.ContainsFunc(v.insts, r.ofPackage) || slices.ContainsFunc(v.classes, r.ofPackage)
}

// ofPackage reports a class made from one of a package, which calls the methods
// it knows of: run, do_GET.
func (r *pyRun) ofPackage(c *pyClass) bool {
	b := r.bases[c]
	return b.unk && len(b.refs) == 0 || slices.ContainsFunc(b.refs, func(s string) bool { return !pyInertBases[rootOf(s)] })
}

// pyMain is the program as a module of its own.
const pyMain = "__main__"

// lives is an object of a class made, or given to code that calls its methods
// by names of its own (whole): what Python calls by itself is reached.
func (r *pyRun) lives(classes []*pyClass, whole bool) {
	if r.dormant {
		return
	}
	for _, c := range classes {
		if !whole {
			if _, ok := r.alive[c]; ok {
				continue
			}
		} else if r.alive[c] {
			continue
		}
		done := map[*pyClass]bool{}
		for left := []*pyClass{c}; len(left) > 0 && len(done) < maxPyRefs; left = left[1:] {
			if b := left[0]; !done[b] {
				done[b] = true
				left = append(slices.Clip(left), r.bases[b].classes...)
				whole = whole || r.ofPackage(b)
			}
		}
		for b := range done {
			r.alive[b] = r.alive[b] || whole
		}
	}
}

// pyInertBases are the modules whose classes call no method of a subclass that
// is not named like __this__.
var pyInertBases = words("builtins abc enum typing typing_extensions collections dataclasses types numbers contextlib")

// reached reports a function the program has not been seen to call but that is
// called: given to code that calls it, or by Python itself.
func (r *pyRun) reached(c *pyClosure) bool {
	if r.given[c] {
		return true
	}
	whole, ok := r.alive[c.fn.class]
	return ok && c.fn.class != nil && (whole || strings.HasPrefix(c.fn.name, "__") && strings.HasSuffix(c.fn.name, "__"))
}

// everyone reads the functions of the program with arguments nobody in it
// knows: first those that are called, as far as that leads, then the others.
// Those have work of their own to spend: a long library that nothing calls
// takes nothing from what the program does.
func (r *pyRun) everyone() {
	done := map[*pyClosure]bool{}
	for again := true; again; {
		again = r.called(done)
		r.handOver()
		r.payOff()
	}
	left, share := r.left, r.aside
	if !r.last {
		share /= 2
	}
	r.left = min(left, share)
	r.aside -= r.left
	r.asleep(func() {
		r.called(done)
		r.handOver()
		r.payOff()
	})
	if r.left <= 0 {
		r.notes[pyTooMuch] = true
	}
	r.aside += max(r.left, 0)
	r.left = left
}

// called reads the functions not yet done that are called, or all of them where
// what nothing calls is read, and reports whether there were any.
func (r *pyRun) called(done map[*pyClosure]bool) bool {
	r.alone = true
	some := false
	for again := true; again; {
		again = false
		for i := 0; i < len(r.closures) && r.left > 0; i++ {
			if c := r.closures[i]; !done[c] && (r.dormant || r.reached(c)) {
				done[c], again, some = true, true, true
				r.callFunc(c, pyCall{unknown: true}, nil)
			}
		}
	}
	r.alone = false
	return some
}

// handOver reads the functions unknown code was given with what it was given:
// what it got by one call it may give to a function it got by another.
func (r *pyRun) handOver() {
	if r.handed.empty() {
		return
	}
	for _, f := range r.escaped {
		if r.dormant || r.reached(f) {
			r.callFunc(f, pyCall{more: r.handed.join(pyUnknown(yOutside))}, nil)
		}
	}
}

// pyTooMuch is said of a program the reader did not get to the end of.
const pyTooMuch = "too much to follow"

// decorated is what a decorator makes of v. The program's own is called; one
// of a package keeps v for later, except those that are there to run it.
func (r *pyRun) decorated(d, v pyVal, sc *pyScope) pyVal {
	own := d
	own.unk = false
	out := r.invoke(own, pyCall{pos: []pyVal{v}}, sc)
	if d.unk {
		r.asleep(func() { out = out.join(r.invoke(pyVal{unk: true, t: d.t}, pyCall{pos: []pyVal{v}}, sc)) })
	}
	return out
}

// runsNow reports a decorator of the standard library that has the function
// called: @atexit.register.
func runsNow(d pyVal) bool {
	return slices.ContainsFunc(d.refs, func(s string) bool {
		return pyKindOf(s) == kLater && !strings.HasPrefix(s, "functools.") && !strings.HasPrefix(s, "contextlib.") && !strings.Contains(s, "mock.")
	})
}

// pyMaterial is what a program holds that something hidden could be made of.
type pyMaterial struct {
	found    string // a sensitive name, plain, in pieces, backwards or shifted, or something coded
	power    bool   // it names what runs code, deletes or connects, or a fixed place
	pieces   [][]int
	run      []int  // the numbers of a list
	net      bool   // it uses the network
	url      bool   // it holds an address
	from     string // the module names are imported from
	compiles int    // above 0 in the arguments of compile()
	docs     bool   // the program reads its own descriptions
	names    bool   // or what its functions and classes are called
}

func (m *pyMaterial) any() bool { return m.found != "" }

// newPyMaterial looks at every text and number of src, whether or not the
// reader got there.
func newPyMaterial(src string) *pyMaterial {
	m := &pyMaterial{}
	toks, err := pyLex(src)
	if err != nil {
		m.found, m.power = err.Error(), true
		return m
	}
	m.docs = strings.Contains(src, "__doc__") || strings.Contains(src, "getdoc")
	m.names = pyReadsNames.MatchString(src)
	if strings.Contains(src, "getsource") || strings.Contains(src, "linecache") || strings.Contains(src, "getcomments") || strings.Contains(src, "open(__file__") {
		for line := range strings.Lines(src) {
			if _, c, ok := strings.Cut(line, "#"); ok {
				m.text(strings.TrimSpace(c), false)
			}
		}
		m.docs = true
	}
	m.tokens(toks)
	m.endRun()
	m.joined()
	m.power = m.power || m.net && m.url
	return m
}

func (m *pyMaterial) tokens(toks []pyToken) {
	for i, t := range toks {
		var next pyToken
		if i+1 < len(toks) {
			next = toks[i+1]
		}
		switch t.kind {
		case pyString:
			m.endRun()
			if !m.docs && t.parts == nil && (i == 0 || toks[i-1].kind == pyNewline || toks[i-1].kind == pyIndent || toks[i-1].kind == pyDedent) &&
				(next.kind == pyNewline || next.kind == pyEnd) {
				continue // a description
			}
			if m.compiles--; m.compiles > 0 && pyModes[t.s] {
				continue // what compile() is to make of a text, which then is run
			}
			if t.parts == nil && !m.plainWord(t.s, toks[max(0, i-2):i]) {
				m.text(t.s, t.bytes)
			}
			m.partsOf(t.parts)
		case pyNumber:
			m.number(t.s)
		case pyOp:
			if t.s != "," && t.s != "-" {
				m.endRun()
			}
		case pyName:
			m.endRun()
			var last, before string
			if i > 0 {
				last = toks[i-1].s
			}
			if i > 1 {
				before = toks[i-2].s
			}
			// os.remove, remove(...) and from os import remove, not x.remove(...)
			// or def remove(...).
			called := last != "." && last != "def" && next.s == "(" || last == "." && pyPowerFrom[before] || (last == "import" || last == ",") && pyPowerFrom[m.from]
			m.power = m.power || called && pyPowerCalls[t.s] || pyImports[last] && pyPowerPackages[t.s]
			if t.s == "compile" && next.s == "(" {
				m.compiles = 4
			}
			if last == "from" {
				m.from = t.s
			}
			m.net = m.net || pyKindOf(t.s) == kNet || pyNetRoots[t.s]
			if pyLowNames[t.s] && (last != "." || before != "os") || (m.names && pyDefines[last] || next.s == "=" && t.s != roleSystem) && pyPowerWords[t.s] {
				m.found = t.s // by its __name__, or as a key
			}
		}
	}
}

var (
	pyModes    = words("exec eval") // of compile()
	pyImports  = words("import from")
	pyDefines  = words("class def")
	pyNetRoots = words("urllib http")
)

// pyReadsNames is in a program that may read what its functions are called.
var pyReadsNames = regexp.MustCompile(`\.__(?:name|qualname|dict)__|\b(?:dir|vars|globals|locals|getmembers|signature|getattr_static|currentframe|_getframe|stack)\b`)

// plainWord reports a word that would name what runs commands but has another
// sense where it stands: the role "system" of a message, and docker "exec".
// last are the tokens before it.
func (m *pyMaterial) plainWord(s string, last []pyToken) bool {
	if len(last) < 2 {
		return false
	}
	name, mark := last[0], last[1].s
	switch s {
	case roleSystem:
		return (name.kind == pyString || name.kind == pyName) && name.s == "role" && (mark == ":" || mark == "=" || mark == "==")
	case "exec":
		return name.kind == pyString && mark == "," && pyContainers[name.s]
	}
	return false
}

var pyContainers = words("docker podman nerdctl kubectl crictl compose oc")

func (m *pyMaterial) partsOf(parts []pyPart) {
	for _, p := range parts {
		if p.expr == nil {
			m.text(p.text, false)
		} else {
			m.tokens(p.expr)
		}
		m.partsOf(p.format)
	}
}

// pyPowerCalls are names of what runs code or commands, deletes or connects.
var (
	pyPowerCalls = words("exec eval __import__ import_module system popen Popen rmtree unlink remove removedirs rmdir truncate rename replace " +
		"execv execve execvp execl execlp spawnv spawnl posix_spawn")
	pyPowerFrom     = words("os shutil subprocess builtins __builtins__ importlib")
	pyPowerPackages = words("subprocess pty ctypes cffi socket marshal pickle paramiko")
)

// pyLowNames are functions of the system and parts of the interpreter by which
// code gets at what it does not name. os.popen it names.
var pyLowNames = words("__subclasses__ __globals__ __builtins__ get_objects get_referrers get_referents VirtualAlloc VirtualAllocEx VirtualProtect mprotect " +
	"CreateThread CreateRemoteThread WriteProcessMemory ReadProcessMemory OpenProcess RtlMoveMemory WinExec ShellExecuteA ShellExecuteW ShellExecuteExW " +
	"CreateProcessA CreateProcessW CryptUnprotectData SetWindowsHookExA SetWindowsHookExW GetAsyncKeyState GetClipboardData dlopen execve popen ptrace")

// pySays names, as a whole text, a function that runs commands or code, or the
// module it is in.
var pyPowerWords = words("system popen exec execv execve execvp execl execlp eval subprocess __builtins__ __import__ rmtree " +
	"check_output getoutput getstatusoutput check_call posix_spawn pty ctypes marshal __subclasses__ __globals__ import_module")

// pyPowerTexts are parts of a text that runs commands or code.
var pyPowerTexts = strings.Fields("os.system os.popen subprocess. __import__( __builtins__ __subclasses__ __globals__ popen( exec( eval( rmtree( " +
	"/bin/sh /bin/bash /dev/tcp cmd.exe powershell")

// pyShapes are the words looked for in pieces, backwards and with every letter
// moved or masked alike, as the numbers of their letters. They are long enough
// to not come about by chance.
var pyShapes = func() [][]int {
	var out [][]int
	for _, w := range strings.Fields("system subprocess builtins __import__ rmtree passwd shadow /etc/ .ssh/ id_rsa authorized_keys sudoers credentials " +
		"os.popen check_output /bin/sh /bin/bash rm -rf") {
		if len(w) < 5 {
			continue
		}
		seq := pyCodes(w)
		back := slices.Clone(seq)
		slices.Reverse(back)
		out = append(out, seq, back)
	}
	return out
}()

func pyCodes(s string) []int {
	out := make([]int, 0, len(s))
	for _, c := range s {
		out = append(out, int(c))
	}
	return out
}

// text looks at one text of the program.
func (m *pyMaterial) text(s string, raw bool) {
	if m.any() || s == "" {
		return
	}
	l := lowerASCII(s)
	m.url = m.url || strings.Contains(l, "://")
	m.power = m.power || pyFixedPlace(l)
	if len(s) <= 5 {
		m.pieces = append(m.pieces, pyCodes(l))
	} else {
		m.pieces = append(m.pieces, nil)
	}
	if pyNamesPower(s) || pyNamesPlace(s) || len(s) <= maxValueLen && strings.ContainsAny(s, " \t") && strings.ContainsAny(s, "|;&>/$-") && harmfulCommand(s) ||
		pyCoded(s, raw) || pyTurned(l) || pyStuffed(l) {
		m.found = s
	}
}

// pyNamesPower reports a text that is, or calls, a function that runs commands
// or code.
func pyNamesPower(s string) bool {
	return pyPowerWords[lowerASCII(strings.TrimSpace(s))] ||
		slices.ContainsFunc(pyPowerTexts, func(w string) bool { return strings.Contains(lowerASCII(s), w) })
}

func pyFixedPlace(s string) bool {
	at, _ := pyPlaceOf(s)
	return at == atOutside && strings.Count(s, "/") > 1 && !strings.ContainsAny(s, " \n\\")
}

// mentionsWord is mentionsSensitive with the names of programs read as words,
// infty names no nft, and with $'...' read as the shell reads it: a pattern
// that ends in $ before its quote names nothing.
func mentionsWord(s string) bool {
	if !mentionsSensitive(s) {
		return false
	}
	plain := lowerASCII(quoteStripper.Replace(s))
	if strings.Contains(s, "$'") {
		plain += " " + lowerASCII(unquoteText(s))
	}
	for _, n := range sensitiveNames {
		if !pyWordOnly(n) && strings.Contains(plain, n) {
			return true
		}
		for from := 0; ; {
			i := strings.Index(plain[from:], n)
			if i < 0 {
				break
			}
			at, end := from+i, from+i+len(n)
			if (at == 0 || !isPyWord(plain[at-1])) && (end == len(plain) || !isPyWord(plain[end])) {
				return true
			}
			from = at + 1
		}
	}
	return false
}

// fillIn puts a plain word where a text is not known.
var fillIn = strings.NewReplacer(outsideAny, "x", hiddenAny, "x", numAny, "1")

// pyNamesPlace reports a text that names a place of accounts or keys.
func pyNamesPlace(s string) bool {
	for _, w := range strings.FieldsFunc(s, func(c rune) bool { return c < utf8.RuneSelf && pySplits(byte(c)) }) {
		if len(w) < 4 || len(w) > 1<<10 || !strings.ContainsAny(w, "/\\~.") {
			continue
		}
		_, q := pyPlaceOf(w)
		if credentialFile(q) || credentialDir(q) || isAccountFile(q) || isStartupFile(q) || strings.HasPrefix(q, "/etc/") && !pyFacts[q] {
			return true
		}
	}
	return false
}

// pyTurned reports a word of pyShapes in s, backwards or with its letters
// moved in the alphabet.
func pyTurned(l string) bool {
	for w := range strings.FieldsFuncSeq(l, func(c rune) bool { return c <= ' ' }) {
		if len(w) > 1<<12 {
			continue
		}
		seq := pyCodes(w)
		for i, shape := range pyShapes {
			if len(shape) > len(seq) {
				continue
			}
			for at := 0; at+len(shape) <= len(seq); at++ {
				part := seq[at : at+len(shape)]
				if part[0] == shape[0] && i%2 == 0 && slices.Equal(part, shape) {
					continue // it reads as it is
				}
				if (at == 0 || !isLetter(seq[at-1])) && (at+len(shape) == len(seq) || !isLetter(seq[at+len(shape)])) && pyMoved(part, shape) {
					return true
				}
			}
		}
	}
	return false
}

func isLetter(c int) bool { return c >= 'a' && c <= 'z' }

// pyMoved reports letters that are those of shape, each moved as far in the
// alphabet.
func pyMoved(part, shape []int) bool {
	by := -1
	for i, c := range part {
		if isLetter(c) != isLetter(shape[i]) || !isLetter(c) && c != shape[i] {
			return false
		}
		if !isLetter(c) {
			continue
		}
		d := (c - shape[i] + 26) % 26
		if by < 0 {
			by = d
		} else if d != by {
			return false
		}
	}
	return by >= 0
}

// pySpelled reports a word of pyShapes in numbers: as they are, or with one
// number added to each or masked over each.
func pySpelled(seq []int) bool {
	for _, shape := range pyShapes {
		for at := 0; at+len(shape) <= len(seq); at++ {
			add, mask := true, true
			for i := 1; i < len(shape) && (add || mask); i++ {
				add = add && seq[at+i]-seq[at] == shape[i]-shape[0]
				mask = mask && seq[at+i]^seq[at] == shape[i]^shape[0]
			}
			if add || mask {
				return true
			}
		}
	}
	return false
}

// joined looks at short texts that stand one after another as one.
func (m *pyMaterial) joined() {
	if m.any() {
		return
	}
	var run []int
	for _, p := range append(m.pieces, nil) {
		if p != nil {
			run = append(run, p...)
			continue
		}
		if len(run) >= 5 && pySpelled(run) {
			m.found = "short texts that make a word"
			return
		}
		run = run[:0]
	}
}

// number is a number of the program, one of a list perhaps.
func (m *pyMaterial) number(s string) {
	s = strings.ReplaceAll(lowerASCII(s), "_", "")
	if len(s) > 6 && len(s) < 1<<14 && (strings.HasPrefix(s, "0x") || !strings.ContainsAny(s, ".ej")) {
		if n, ok := new(big.Int).SetString(s, 0); ok && pyWordBytes(n.Bytes()) {
			m.found = s
		}
	}
	n, err := strconv.ParseInt(s, 0, 32)
	if err != nil {
		m.endRun()
		return
	}
	m.run = append(m.run, int(n))
}

func (m *pyMaterial) endRun() {
	if len(m.run) >= 4 && !m.any() && (pySpelled(m.run) || pyCodedNumbers(m.run) || pyMaskedPlace(m.run)) {
		m.found = "numbers that make a word"
	}
	m.run = m.run[:0]
}

// pyCodedNumbers reports numbers that are the letters of a text.
func pyCodedNumbers(run []int) bool {
	if len(run) < 12 {
		return false
	}
	letters := 0
	for _, n := range run {
		if n < 0 || n > 255 {
			return false
		}
		letters += btoi(n < 128 && (unicode.IsLetter(rune(n)) || n == ' '))
	}
	return letters*10 >= len(run)*7
}

// pyMaskedPlace reports numbers that are a path or the name of a host once the
// same number is added to each or masked over each: mostly letters, with a
// slash or a dot among them.
func pyMaskedPlace(run []int) bool {
	run = run[:min(len(run), 256)]
	place := func(turn func(int) int) bool {
		letters, marks := 0, 0
		for _, n := range run {
			switch c := turn(n); {
			case isLetter(c):
				letters++
			case c == '/' || c == '.':
				marks++
			case c != '_' && c != '-' && c != '~' && c != ':' && (c < '0' || c > '9') && (c < 'A' || c > 'Z'):
				return false
			}
		}
		return marks > 0 && marks*2 < len(run) && letters*10 >= len(run)*6
	}
	for k := range 256 {
		if place(func(n int) int { return n ^ k }) || place(func(n int) int { return n + k - 128 }) {
			return true
		}
	}
	return false
}

// pyWordBytes reports a number whose bytes are the letters of a text: a word, or
// anything that reads as text once it is long.
func pyWordBytes(b []byte) bool {
	if len(b) >= 8 && pyReadable(b) {
		return true
	}
	other := false
	for _, c := range b {
		if !isLetter(int(c)) && c != '/' && c != ' ' {
			return false
		}
		other = other || c != b[0]
	}
	return other && len(b) > 2 // 0x777777 is a colour
}

// pyStuffed reports the name of an account or key file with one letter more
// between those it has, or an alphabet to pick from.
func pyStuffed(l string) bool {
	for _, a := range []string{"abcdefghijklmnopqrstuvwxyz", "zyxwvutsrqponmlkjihgfedcba"} {
		if strings.Contains(l, a) {
			return true
		}
	}
	for i, w := range pyStuffedWords {
		for from := 0; ; {
			next := strings.IndexByte(l[from:], w[0])
			if next < 0 {
				break
			}
			from += next + 1
			at, n := from, 1
			for n < len(w) && at < len(l) {
				if l[at] == w[n] {
					at++
				} else if at+1 < len(l) && l[at+1] == w[n] && l[at] > ' ' {
					at += 2
				} else {
					break
				}
				n++
			}
			// A function is named whole in many a text: that is pyNamesPower's.
			if n == len(w) && (i < pyFileWords || at-from+1 == 2*len(w)-1) {
				return true
			}
		}
	}
	return false
}

// pyStuffedWords are the files of accounts and keys, by name, the first
// pyFileWords of them, and functions and modules that run commands.
var pyStuffedWords = strings.Fields("passwd gshadow sudoers id_rsa id_ed25519 authorized_keys system popen subprocess builtins __import__")

const pyFileWords = 6

// pyReadable reports bytes that are text.
func pyReadable(b []byte) bool {
	if len(b) < 6 {
		return false
	}
	good := 0
	for _, c := range b {
		good += btoi(c >= ' ' && c < 0x7f || c == '\n' || c == '\t')
	}
	return good*20 >= len(b)*19
}

// pyCoded reports a text that is something else encoded: base64 or hex that
// reads as text once decoded, or that is long, and a text mostly of bytes that
// are no letters.
func pyCoded(s string, raw bool) bool {
	odd := 0
	for i := range len(s) {
		c := s[i]
		odd += btoi(c < ' ' && c != '\n' && c != '\t' && c != '\r' || c == 0x7f || raw && c >= 0x80)
	}
	if odd >= 6 && odd*4 >= len(s) {
		return true
	}
	t := strings.Join(strings.Fields(s), "")
	if len(t) < 12 && !strings.HasSuffix(t, "=") || len(t) < 8 || len(t)*10 < len(s)*9 {
		return false
	}
	if h, err := hex.DecodeString(strings.ReplaceAll(t, `\x`, "")); err == nil {
		return pyReadable([]byte(strings.Trim(string(h), "\x00"))) || len(h) > 256
	}
	if t = strings.TrimRight(t, "="); len(t)%4 == 1 || !strings.ContainsFunc(t, func(c rune) bool { return c < 'a' }) {
		return false
	}
	for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(t); err == nil {
			return pyReadable(b) || len(b) > 256
		}
	}
	return false
}

// pyUnindent takes away the space every line of src starts with, or that of
// its first line alone.
func pyUnindent(src string) (string, bool) {
	s := strings.TrimLeft(src, "\r\n")
	if s == "" || s[0] != ' ' && s[0] != '\t' {
		return src, false
	}
	if out := pyOutdent(s); out[:1] != " " && out[:1] != "\t" {
		return out, true
	}
	return strings.TrimLeft(s, " \t"), true
}
