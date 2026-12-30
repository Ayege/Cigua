package app

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// What a value of a Python program may be (pyprogram.go). A value is a set of
// possibilities: texts, things of a library by their dotted name, functions,
// classes and containers of the program, and, when unk is set, something the
// reader does not know. What it does not know it still says where from.

// pyTaint says where a value came from.
type pyTaint uint16

const (
	yOutside pyTaint = 1 << iota // from the caller, an argument, a file: not in the program
	yHidden                      // computed from the program's own text in a way not followed (chr, xor, a cipher)
	yBuilt                       // what a function the reader does not know made of the program's text, or text put together in a loop
	yDecoded                     // decoded from the program's text (base64, hex, rot13, zlib)
	yNet                         // from the network
	yCred                        // the contents of a credential file
	ySystem                      // the contents of a file about the machine's users
	yEnv                         // the whole environment
	yInput                       // keys, the clipboard or the screen of the user
	yInner                       // reached through the interpreter's internals (__globals__)
	ySocket                      // an open connection
	yHere                        // from the machine, and known to who wrote the program (its own name, the working directory)
	yFile                        // the contents of a file
	yWord                        // made of the program's text, of letters, digits, _ and - alone, or of words that read as such
	yName                        // made of a name of the program's text with a dot in it, which may be a host
	yPlace                       // the contents of a file in a fixed place outside the directory of the program
)

const (
	maxPyTexts   = 24 // the texts one value may be
	maxPyTelling = 4  // those kept when it may be more
	maxPyPairs   = 16 // the texts two values may make together
	maxPyBoxes   = 12
	maxPyRefs    = 32   // the library things, functions or containers one value may be
	maxPyItems   = 4096 // the items of a container kept apart
)

type pyVal struct {
	unk     bool
	t       pyTaint
	texts   []string // with unknownMarks where a part is not known
	num     bool     // the texts are numbers
	raw     bool     // the texts are bytes, one character each
	refs    []string
	fns     []*pyClosure
	classes []*pyClass // the class itself
	insts   []*pyClass // an object of it
	boxes   []*pyBox
	bound   []pyBound
	lost    bool // more library things than are kept
	many    bool // more functions than are kept
}

// pyClosure is a function with the names around it.
type pyClosure struct {
	fn *pyFunc
	up *pyScope
}

// pyBound is an attribute of a value that is no field the reader knows: most
// often a method.
type pyBound struct {
	self *pyVal
	name string
}

// pyBox is a list, a tuple, a set, a dict or an open file. Two names for one
// container are the same box.
type pyBox struct {
	exact bool // items is all it holds, in order
	items []pyVal
	keys  map[string]pyVal
	any   pyVal  // everything it may hold besides
	file  *pyVal // the path of an open file
	mode  string // not empty when it may be written
	rev   int    // counts the changes

	sum    pySum // held
	summed bool
	kept   bool     // an expression gave it (settle)
	cost   int      // the work of making it, not yet charged (charge)
	in     []*pyBox // the containers it is in
	whole  *pyVal   // all, until something is put in
	merged []pyMerge
}

type pyScope struct {
	vars  map[string]pyVal
	hist  map[string]pyVal // everything a name of the module ever was
	up    *pyScope
	out   map[string]bool // global and nonlocal names
	ret   pyVal
	yield bool
	class bool
}

func pyUnknown(t pyTaint) pyVal { return pyVal{unk: true, t: t} }

func pyText(s string) pyVal { return pyVal{texts: []string{s}} }

func pyNumberVal(n int64) pyVal { return pyVal{texts: []string{strconv.FormatInt(n, 10)}, num: true} }

func pyRef(name string) pyVal { return pyVal{refs: []string{name}} }

func pyBoxOf(b *pyBox) pyVal { return pyVal{boxes: []*pyBox{b}} }

func pyList(items ...pyVal) pyVal { return pyBoxOf(&pyBox{exact: true, items: items}) }

// empty reports a value that is nothing the reader follows: None, a flag.
func (v pyVal) empty() bool {
	return !v.unk && v.t == 0 && len(v.texts) == 0 && len(v.refs) == 0 && len(v.fns) == 0 && len(v.classes) == 0 && len(v.insts) == 0 &&
		len(v.boxes) == 0 && len(v.bound) == 0
}

func pyAdd[T comparable](a, b []T, limit int) ([]T, bool) {
	if len(b) == 0 {
		return a, true
	}
	if len(a) == 0 && len(b) <= limit {
		return b, true
	}
	out := slices.Clip(a)
	for _, x := range b {
		if slices.Contains(out, x) {
			continue
		}
		if len(out) >= limit {
			return out, false
		}
		out = append(out, x)
	}
	return out, true
}

// join is a value that may be either.
func (v pyVal) join(o pyVal) pyVal {
	if v.empty() {
		return o
	}
	if o.empty() {
		return v
	}
	out := v
	out.unk = v.unk || o.unk
	out.t |= o.t
	var ok bool
	if out.texts, ok = pyAdd(v.texts, o.texts, maxPyTexts); !ok {
		out.texts, out.unk, out.t = pyTelling(v.texts, o.texts), true, out.t|pyAnyOf(v.texts)|pyAnyOf(o.texts)
	}
	out.num = (len(v.texts) == 0 || v.num) && (len(o.texts) == 0 || o.num) && len(out.texts) > 0
	out.raw = v.raw || o.raw
	out.lost, out.many = v.lost || o.lost, v.many || o.many
	if out.refs, ok = pyAdd(v.refs, o.refs, maxPyRefs); !ok {
		out.unk = true
		for _, s := range o.refs {
			if !slices.Contains(out.refs, s) {
				out.lost = out.lost || pyKindOf(s) != kNone
				out.t |= yBuilt // what it was told is not asked
			}
		}
	}
	for _, f := range o.fns {
		out.fns = pyAddClosure(out.fns, f)
	}
	if len(out.fns) > maxPyRefs {
		out.fns, out.many = out.fns[:maxPyRefs], true
	}
	if out.classes, ok = pyAdd(v.classes, o.classes, maxPyRefs); !ok {
		out.many = true
	}
	if out.insts, ok = pyAdd(v.insts, o.insts, maxPyRefs); !ok {
		out.insts, out.unk = nil, true // an object of any class
	}
	if out.boxes, ok = pyAdd(v.boxes, o.boxes, maxPyBoxes); !ok {
		out.boxes = []*pyBox{pyMerged(append(slices.Clip(v.boxes), o.boxes...))}
	}
	for _, b := range o.bound {
		if i := slices.IndexFunc(out.bound, func(x pyBound) bool { return x.name == b.name }); i >= 0 {
			if x := out.bound[i]; x.self != b.self {
				if self := x.self.join(*b.self); !self.sameAs(*x.self) {
					out.bound = slices.Clone(out.bound)
					out.bound[i].self = &self
				}
			}
			continue
		}
		if len(out.bound) >= maxPyRefs {
			out.many = true
			break
		}
		out.bound = append(slices.Clip(out.bound), b)
	}
	return out
}

// pyTelling are texts to keep of more than a value holds: addresses and places of
// the system, which stay fixed ones however many others stand beside them.
func pyTelling(lists ...[]string) []string {
	var out []string
	for _, l := range lists {
		for _, s := range l {
			if len(out) < maxPyTelling && !slices.Contains(out, s) && (strings.Contains(s, "://") || pyOthersPlace(s)) {
				out = append(out, s)
			}
		}
	}
	return out
}

// sameAs reports that joining something to o gave v and added nothing.
func (v pyVal) sameAs(o pyVal) bool {
	return v.unk == o.unk && v.t == o.t && v.lost == o.lost && v.many == o.many && len(v.texts) == len(o.texts) && len(v.refs) == len(o.refs) &&
		len(v.fns) == len(o.fns) && len(v.classes) == len(o.classes) && len(v.insts) == len(o.insts) && len(v.bound) == len(o.bound) &&
		slices.Equal(v.boxes, o.boxes)
}

// pyMerge is a container made of others, to be used again as long as none of
// them changed.
type pyMerge struct {
	from []*pyBox
	box  *pyBox
	revs map[*pyBox]int
}

func (m pyMerge) current() bool {
	for b, rev := range m.revs {
		if b.rev != rev {
			return false
		}
	}
	return true
}

// pyMerged is one container that may hold all that several do, at any depth:
// what is in it may be itself.
func pyMerged(boxes []*pyBox) *pyBox {
	from, first := boxes, boxes[0]
	for _, m := range first.merged {
		if slices.Equal(m.from, from) && m.current() {
			return m.box
		}
	}
	out := &pyBox{}
	seen := map[*pyBox]bool{}
	defer func() {
		m := pyMerge{from: from, box: out, revs: map[*pyBox]int{}}
		for b := range seen {
			m.revs[b] = b.rev
		}
		first.merged = append(first.merged[max(0, len(first.merged)-3):], m)
	}()
	add := func(v pyVal) {
		boxes = append(boxes, v.boxes...)
		v.boxes = nil
		if len(v.bound) > 0 {
			v.bound, v.many, v.unk = nil, true, true
		}
		out.any = out.any.join(v)
	}
	for i := 0; i < len(boxes); i++ {
		b := boxes[i]
		if seen[b] {
			continue
		}
		if len(seen) >= 1024 {
			out.any.lost = true
			break
		}
		seen[b] = true
		add(b.any)
		for _, x := range b.items {
			add(x)
		}
		for _, k := range pySorted(b.keys) {
			add(b.keys[k])
		}
		if b.file != nil {
			f := *b.file
			f.boxes = nil
			if out.file != nil {
				f = f.join(*out.file)
			}
			out.file = &f
			if b.mode != "" {
				out.mode = b.mode
			}
		}
	}
	out.any.boxes = []*pyBox{out}
	out.cost = len(boxes)
	return out
}

// pyAddClosure keeps at most four of the closures one function made.
func pyAddClosure(fns []*pyClosure, f *pyClosure) []*pyClosure {
	same := 0
	for _, x := range fns {
		if x.fn == f.fn {
			if x.up == f.up {
				return fns
			}
			same++
		}
	}
	if same >= 4 {
		out := slices.Clone(fns)
		out[slices.IndexFunc(out, func(x *pyClosure) bool { return x.fn == f.fn })] = f
		return out
	}
	return append(slices.Clip(fns), f)
}

// has reports a library thing among the possibilities.
func (v pyVal) has(ref string) bool { return slices.Contains(v.refs, ref) }

// one returns the text a value is, when it is that and nothing else.
func (v pyVal) one() (string, bool) {
	if v.unk || len(v.texts) != 1 || strings.ContainsAny(v.texts[0], unknownMarks) {
		return "", false
	}
	return v.texts[0], true
}

func (v pyVal) number() (int64, bool) {
	s, ok := v.one()
	if !ok || !v.num {
		return 0, false
	}
	n, err := strconv.ParseInt(s, 0, 64)
	return n, err == nil
}

// mark stands in a text for a part that is not known.
func (t pyTaint) mark() string {
	if t&(yHidden|yDecoded|yInner) != 0 {
		return hiddenAny
	}
	return outsideAny
}

// written returns the texts a value may be, with a mark for what is not known.
func (v pyVal) written() []string {
	if !v.unk && len(v.texts) > 0 {
		return v.texts
	}
	return append(slices.Clip(v.texts), v.t.mark())
}

// pySum says of a value and all it holds, at any depth, what the reader asks
// most: where any of it came from, whether the program wrote text or numbers
// of it, and whether a thing of the system is in it (powerful).
type pySum struct {
	t             pyTaint
	spoken, power bool
}

func (s pySum) with(o pySum) pySum {
	return pySum{s.t | o.t, s.spoken || o.spoken, s.power || o.power}
}

func (v pyVal) sum(inside bool) pySum {
	out := pySum{t: v.t, spoken: (!v.num || inside) && slices.ContainsFunc(v.texts, pySays) || v.num && slices.ContainsFunc(v.texts, pySpells) || v.t&(yHidden|yBuilt|yDecoded|yWord) != 0, power: v.lost}
	for _, s := range v.refs {
		out.power = out.power || pyPowers[s]
		if s == pyEnviron {
			out.t |= yEnv
		}
	}
	for _, b := range v.boxes {
		out = out.with(b.held())
	}
	return out
}

// held is the sum of what a container holds. It is worked out once; what is
// put in later is added, here and in the containers this one is in (grew).
func (b *pyBox) held() pySum {
	if b.summed {
		return b.sum
	}
	b.summed = true
	b.grew(b.any)
	for _, x := range b.items {
		b.grew(x)
	}
	for _, x := range b.keys {
		b.grew(x)
	}
	return b.sum
}

// grew adds x, now in the container, to its sum.
func (b *pyBox) grew(x pyVal) {
	b.rev++
	b.whole = nil
	if !b.summed {
		return
	}
	for _, in := range x.boxes {
		if in != b && !slices.Contains(in.in, b) {
			in.in = append(in.in, b)
		}
	}
	b.raise(x.sum(true))
}

func (b *pyBox) raise(s pySum) {
	todo := []*pyBox{b}
	for len(todo) > 0 {
		b, todo = todo[len(todo)-1], todo[:len(todo)-1]
		if all := b.sum.with(s); all != b.sum {
			b.sum = all
			todo = append(todo, b.in...)
		}
	}
}

// deep is every taint of a value and of what it holds.
func (v pyVal) deep() pyTaint { return v.sum(false).t }

// spoken reports whether a value holds text the program wrote, at any depth:
// what a function the reader does not know makes of it is not known, but it is
// made of that text. A number alone is not text; numbers in a list may be.
func (v pyVal) spoken() bool { return v.sum(false).spoken }

// powerful reports a value that holds a thing of the system a program must not
// lose sight of: a function that runs commands or code or deletes files, or a
// module that has them.
func (v pyVal) powerful() bool { return v.sum(false).power }

// visit calls f with a value and with everything in its containers, each once.
// first is set for the value and for the first item of each list on the way.
func (v pyVal) visit(f func(v pyVal, depth int, first bool)) {
	f(v, 0, true)
	if len(v.boxes) == 0 {
		return
	}
	type at struct {
		b     *pyBox
		depth int
		first bool
	}
	seen := map[*pyBox]bool{}
	var todo []at
	add := func(v pyVal, depth int, first bool) {
		for _, b := range v.boxes {
			if seen[b] || b.file != nil {
				continue
			}
			if len(seen) >= 256 {
				f(pyUnknown(yHidden), 0, true) // the rest, not looked at
				return
			}
			seen[b] = true
			todo = append(todo, at{b, depth, first})
		}
	}
	add(v, 1, true)
	for i := 0; i < len(todo); i++ {
		x := todo[i]
		if !x.b.held().spoken {
			continue
		}
		one := func(v pyVal, first bool) {
			f(v, x.depth, first)
			add(v, x.depth+1, first)
		}
		for i, y := range x.b.items {
			one(y, x.first && i == 0)
		}
		one(x.b.any, x.first)
		for _, k := range pySorted(x.b.keys) {
			one(x.b.keys[k], false)
		}
	}
}

// carried is what a value brings along through code the reader does not know:
// what it is and where it came from, not its text.
func (v pyVal) carried() pyVal {
	out := v
	out.t = v.deep()
	if v.spoken() {
		out.t |= yBuilt
	}
	out.unk, out.texts, out.num, out.raw = true, nil, false, false
	return out
}

// partTaint is the taint of a part of the texts of a value.
func (v pyVal) partTaint() pyTaint {
	out := yWord
	for _, s := range v.texts {
		switch {
		case pyWordOnly(s):
		case strings.ContainsAny(s, `/\~:%`+unknownMarks) || strings.Contains(s, ".."):
			return yBuilt
		default:
			out |= yName
		}
	}
	return out
}

// pySpells reports a number that can spell a text: a long one, but for the
// round ones that are sizes and times.
func pySpells(s string) bool {
	if len(s) < 6 {
		return false
	}
	n, err := strconv.ParseInt(s, 0, 64)
	return err != nil || n%1000 != 0 && n%1024 != 0
}

// pySays reports a text the program wrote something in: a letter, a digit or
// the name of a directory above.
func pySays(s string) bool {
	return strings.ContainsFunc(s, func(c rune) bool {
		return c >= utf8.RuneSelf || c == '~' || c == 0 || pyWordOnly(string(c)) && c != '_' && c != '-'
	}) || strings.Contains(s, "..")
}

// pyGiven is the taint of what a function that says nothing of decoding
// (plainCall) makes of a text: words that read as such stay words. What could
// hold more than who reads it sees is yBuilt: markup, escapes, a long run of
// letters and digits, a place outside the directory of the program.
func pyGiven(s string) pyTaint {
	if !pySays(s) {
		return 0
	}
	// A text of many lines is no path; a place among its words is found below.
	if len(s) <= 1<<10 || !strings.Contains(s, "\n") {
		if at, _ := pyPlaceOf(s); at != atFree {
			return yBuilt
		}
	}
	if strings.ContainsAny(s, "/~") {
		// A place of the system among the words can be cut out.
		for i := 0; i < len(s); i++ {
			if s[i] != '/' && s[i] != '~' || i > 0 && !pySplits(s[i-1]) {
				continue
			}
			from := i
			for i < len(s) && !pySplits(s[i]) {
				i++
			}
			if _, q := pyPlaceOf(s[from:i]); credentialFile(q) || credentialDir(q) || isAccountFile(q) || pySystemDir(q) {
				return yBuilt
			}
		}
	}
	out, run := yWord, 0
	for i, c := range s {
		if c >= '0' && c <= '9' || c|0x20 >= 'a' && c|0x20 <= 'z' {
			if run++; run > maxPyWord {
				return yBuilt
			}
			if run == 1 && i > 0 && s[i-1] == '.' {
				out |= yName
			}
			continue
		}
		run = 0
		if !strings.ContainsRune(" _-.,:;%'()!?/*\"\n–—‘’“”…•→"+outsideAny, c) && !pyApart(s, i) {
			return yBuilt
		}
	}
	return out
}

// pyApart reports a sign of a text that stands between words and not in one: a
// bracket around a word, an operator with space around it. What takes such
// signs out leaves the words as they read. A tag in the middle of a word, an
// escape or the end of a coded text is something else.
func pyApart(s string, i int) bool {
	word := func(i int) bool {
		if i < 0 || i >= len(s) {
			return false
		}
		c := s[i]
		return c >= '0' && c <= '9' || c|0x20 >= 'a' && c|0x20 <= 'z' || c >= utf8.RuneSelf || c == '/' || c == '~'
	}
	before, after := word(i-1), word(i+1)
	switch s[i] {
	case '[', ']', '<', '>', '`', '#', '@', '\t', '\r':
		return !before || !after
	case '{':
		return !before && i > 0 && s[i-1] != '}'
	case '}':
		return !after && i+1 < len(s) && s[i+1] != '{'
	case '|':
		return !before && !after && !strings.Contains(s, "||")
	case '=', '+', '&':
		return !before && !after && i+1 < len(s)
	}
	return false
}

// pySplits is what stands between the words of a text.
func pySplits(c byte) bool { return c <= ' ' || strings.IndexByte("'\"`()[]<>=,;|", c) >= 0 }

// pyAnyOf is the taint of a value that is one of more texts than are kept.
// A lone sign that starts a place or climbs out of one says nothing by itself.
func pyAnyOf(texts []string) pyTaint {
	var out pyTaint
	for _, s := range texts {
		if len(s) < 3 && strings.ContainsAny(s, `/\~.`+unknownMarks) || !pySays(s) && strings.ContainsAny(s, `/\~`) {
			return yBuilt
		}
		out |= pyGiven(s)
	}
	return out
}

// maxPyWord is the longest word of a text that reads as words.
const maxPyWord = 24

// pyWordOnly reports a text with nothing a path, a command or code needs to
// reach further: letters, digits, _ and -.
func pyWordOnly(s string) bool {
	for i := range len(s) {
		if c := s[i]; c != '_' && c != '-' && (c < '0' || c > '9') && (c|0x20 < 'a' || c|0x20 > 'z') {
			return false
		}
	}
	return true
}

// widest is a value of which only what matters most is kept, so that joining
// more to it soon changes nothing.
func (v pyVal) widest() pyVal {
	out := pyMerged(append([]*pyBox{{any: v}}, v.boxes...)).any
	out.unk, out.t = true, v.deep()
	if v.spoken() {
		out.t |= yBuilt
	}
	out.texts, out.num, out.raw = nil, false, false
	out.refs = slices.DeleteFunc(slices.Clone(out.refs), func(s string) bool { return pyKindOf(s) == kNone && !pyPowers[s] })
	return out
}

// elem is anything a container holds, or a character of a text.
func (v pyVal) elem() pyVal {
	out := pyVal{unk: v.unk, t: v.t, lost: v.lost, many: v.many}
	if len(v.texts) > 0 && !v.num {
		out.unk, out.t = true, out.t|v.partTaint()
	}
	for _, b := range v.boxes {
		out = out.join(b.all())
	}
	if len(v.insts) > 0 || len(v.refs) > 0 || len(v.fns) > 0 {
		out.unk, out.t = true, out.t|yOutside
	}
	if len(v.refs) > 0 {
		out.t |= yHere // of a package, which who wrote the program knows
	}
	return out
}

func (b *pyBox) all() pyVal {
	if b.whole != nil {
		return *b.whole
	}
	out := b.any
	for _, x := range b.items {
		out = out.join(x)
	}
	for _, k := range pySorted(b.keys) {
		out = out.join(b.keys[k])
	}
	b.whole = &out
	return out
}

// elems returns the items of a value one by one, when all are known.
func (v pyVal) elems() ([]pyVal, bool) {
	if v.unk || len(v.refs)+len(v.insts) > 0 {
		return nil, false
	}
	if len(v.boxes) == 1 && len(v.texts) == 0 {
		b := v.boxes[0]
		return b.items, b.exact && len(b.keys) == 0
	}
	if s, ok := v.one(); ok && len(v.boxes) == 0 && !v.num && len(s) <= maxPyItems {
		var out []pyVal
		for _, c := range s {
			if v.raw {
				out = append(out, pyNumberVal(int64(c)))
			} else {
				out = append(out, pyText(string(c)))
			}
		}
		return out, true
	}
	return nil, false
}

// put adds x to a container. maybe is set where the program may not come by.
func (b *pyBox) put(x pyVal, maybe bool) {
	if b.exact && !maybe && len(b.items) < maxPyItems {
		b.items = append(b.items, x)
	} else {
		b.exact = false
		b.any = b.any.join(x)
	}
	b.grew(x)
}

func pySorted[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// sig writes a value as a key: two calls with the same key do the same.
func (v pyVal) sig(b *strings.Builder, depth int) {
	fmt.Fprintf(b, "%t%d%t%t%t;", v.unk, v.t, v.num, v.lost, v.many)
	for _, s := range v.texts {
		if n := len(s); n > 64 {
			sum := sha256.Sum256([]byte(s))
			b.WriteString(strconv.Itoa(n) + ":" + string(sum[:]))
			continue
		}
		b.WriteString(strconv.Itoa(len(s)) + ":" + s)
	}
	for _, s := range v.refs {
		b.WriteString("r" + s + ";")
	}
	for _, f := range v.fns {
		fmt.Fprintf(b, "f%p%p", f.fn, f.up)
	}
	for _, c := range v.classes {
		fmt.Fprintf(b, "c%p", c)
	}
	for _, c := range v.insts {
		fmt.Fprintf(b, "i%p", c)
	}
	for _, x := range v.bound {
		b.WriteString("." + x.name)
		if depth < 8 && b.Len() < 1<<14 {
			x.self.sig(b, depth+1)
		} else {
			fmt.Fprintf(b, "%p", x.self)
		}
	}
	for _, x := range v.boxes {
		if depth > 2 || b.Len() > 1<<12 || len(x.items)+len(x.keys) > 64 {
			fmt.Fprintf(b, "b%p/%d", x, x.rev)
			continue
		}
		fmt.Fprintf(b, "[%t", x.exact)
		if x.file != nil {
			fmt.Fprintf(b, "%p", x)
		}
		for _, y := range x.items {
			y.sig(b, depth+1)
			b.WriteByte(',')
		}
		for _, k := range pySorted(x.keys) {
			b.WriteString(k + "=")
			x.keys[k].sig(b, depth+1)
		}
		b.WriteByte('|')
		x.any.sig(b, depth+1)
		b.WriteByte(']')
	}
}

// outline is a key that tells values apart by what they may be, not by which
// container holds it: sets that only grow, and end.
func (v pyVal) outline(b *strings.Builder) {
	fmt.Fprintf(b, "%t%d", v.unk, v.deep())
	left := 256
	var walk func(v pyVal, depth int, seen map[string]bool)
	walk = func(v pyVal, depth int, seen map[string]bool) {
		for _, s := range v.texts {
			seen["t"+s] = true
		}
		for _, s := range v.refs {
			seen["r"+s] = true
		}
		for _, f := range v.fns {
			seen[fmt.Sprintf("f%p", f.fn)] = true
		}
		for _, c := range v.classes {
			seen[fmt.Sprintf("c%p", c)] = true
		}
		for _, c := range v.insts {
			seen[fmt.Sprintf("i%p", c)] = true
		}
		for _, x := range v.boxes {
			if left--; left < 0 || depth > 4 {
				return
			}
			walk(x.all(), depth+1, seen)
		}
	}
	seen := map[string]bool{}
	walk(v, 0, seen)
	b.WriteString(strings.Join(pySorted(seen), "\n"))
}
