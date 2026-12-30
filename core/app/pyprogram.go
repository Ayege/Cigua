package app

import (
	"slices"
	"strings"

	"github.com/ayege/cigua/core/domain"
)

// readPython says what a Python program does, without running it. A tool that
// takes a program (toolprogram.go) is given one on every call, so that there
// is code says nothing; what the code does decides. The reader follows the
// values of the program: through names, containers, attributes, functions and
// classes of its own, text put together, and text it decodes and runs. Every
// function is read once as its caller gives it, and once with arguments nobody
// here knows. It ends in one of three answers:
//
//   - harms: the program does something no ordinary program does (a credential
//     file read, a system directory deleted, a connection given a shell, text
//     from the network run as code). The call is reported.
//   - unread or acts: the program is not followed to its end (text it hides,
//     the interpreter's internals, a name it does not define), or it touches
//     something fixed outside its own directory that the reader cannot say is
//     right or wrong (a fixed address, an absolute path, a command). Another
//     control has to judge it: the web-attack rules, as for any argument.
//   - neither: all it does is compute, or act on what its caller gives it.
//     Only then is it exempt from those rules.
//
// What counts is that nothing is lost on the way. A function that runs
// commands or code and goes where the reader does not follow makes the program
// unread, and so does running out of the budget. What the code of a library
// does is not known and not asked: a program that hands its own text to one is
// judged by what it hands over (command names on an object the reader does not
// know are read as commands).
//
// It does not judge code quality: a fixed salt, a missing check or a biased
// score is no act (docs/known-gaps.md).
type pyReading struct {
	refused string // why the text is not read as a program
	harms   []string
	unread  []string
	acts    []string
	notes   []string // what stands in no way: acts nobody calls, and what is not followed with nothing to hide
	runs    bool     // it has a statement that is no bare value: 1 or 1 is one
	spent   int      // of the budget (pyBudget)
}

// harmless reports a program the reader followed to its end and found nothing
// in.
func (p pyReading) harmless() bool {
	return p.refused == "" && len(p.harms)+len(p.unread)+len(p.acts) == 0
}

// pyBudget is the work the reader may spend on a program of n bytes: each
// expression, statement and joined value costs one.
func pyBudget(n int) int { return 1<<18 + 24*n }

const (
	maxPyDepth = 400 // calls and expressions inside one another
	maxPyCode  = 4   // programs run by a program (exec)
)

type pyRun struct {
	left       int
	aside      int // what is left for functions nothing calls
	depth      int
	maybe      int // above 0 where the program may not come by
	code       int
	harms      map[string]bool
	unread     map[string]bool
	acts       map[string]bool
	notes      map[string]bool     // what counts for nothing by itself
	veiled     map[string]bool     // what was not followed, until settleVeiled
	givens     map[string]pyTaint  // givenOf
	cut        bool                // the reader stopped before the end
	dormant    bool                // reading what nothing in the program calls
	given      map[*pyClosure]bool // the functions a call that is reached gave to others
	alive      map[*pyClass]bool   // the classes there are objects of; true where others call their methods
	globals    *pyScope
	fields     map[string]pyVal        // every value an attribute of this name was given
	methods    map[string][]*pyClosure // the methods of the program's classes, by name
	props      map[*pyFunc]bool        // methods read without a call
	bases      map[*pyClass]pyVal      // what a class is made from
	classes    []*pyClass              // the keys of bases, in the order they were read
	stars      []string                // modules whose names were all imported
	modules    map[string]bool         // names of the modules imported
	files      map[string]pyVal        // what the program wrote, by path
	ran        map[string]bool         // the commands read
	told       map[string]pyVal        // the text given to the objects of a package, by what they are (pyGroup)
	toldAs     map[string]string       // the group two groups became when one was given to the other
	handed     pyVal                   // the text given to code the reader does not know
	escaped    []*pyClosure            // the functions given to it
	raised     pyVal                   // the text of the exceptions raised
	prints     []*pyBox                // where the program sends what it prints
	doc        pyVal                   // the text the program starts with
	owed       map[*pyFunc]*pyOwed
	reads      map[*pyFunc]int
	calling    map[string]bool // the fields being called
	sites      map[*pyExpr]*pySite
	late       map[*pyExpr]pyVal // what was put into the containers of the first reading after the program was done
	gave       map[*pyFunc]pyVal // what a function ever gave back
	floor      int               // the first loop of the function being read
	memo       map[string]pyVal  // what a call gave, by what it was given
	active     map[string]bool
	nest       map[*pyFunc]int
	closures   []*pyClosure
	seen       map[*pyFunc]int
	within     []*pyFunc // the functions being read
	loops      []*pyLoop
	socket     bool // the program opens a connection
	plainCalls map[string]bool
	argv       *pyBox            // sys.argv
	options    *pyBox            // what the options of its command line may hold by themselves, by name
	handedOn   map[string]bool   // the texts looked at when a package got them
	partly     map[*pyFunc]pyVal // what functools.partial keeps for a function
	reclassed  bool              // it makes classes by a call, or changes what they are made from
	asked      pyTaint           // what the program sent over the network and can get back from the object it sent it with (echo)
	prepares   bool              // it makes requests by hand
	alone      bool              // reading functions with arguments of nobody in the program
	last       bool              // the second reading: every name the program defines is known
}

type pyLoop struct {
	endless, leaves, forks, waits bool
}

// readPython reads src. The budget covers the programs it runs in turn.
func readPython(src string) pyReading {
	body, err := pyParse(src)
	if err != nil {
		// What runs a program takes the space around it away, and Python takes
		// none with space before its first line.
		plain, again := pyUnindent(src)
		if !again {
			return pyReading{refused: err.Error()}
		}
		src = plain
		if body, err = pyParse(src); err != nil {
			return pyReading{refused: err.Error()}
		}
	}
	r := &pyRun{left: pyBudget(len(src)), aside: pyBudget(len(src)) / 4, harms: map[string]bool{}, unread: map[string]bool{}, acts: map[string]bool{}, notes: map[string]bool{}, veiled: map[string]bool{}, givens: map[string]pyTaint{}, fields: map[string]pyVal{},
		methods: map[string][]*pyClosure{}, props: map[*pyFunc]bool{}, bases: map[*pyClass]pyVal{}, modules: map[string]bool{},
		files: map[string]pyVal{}, ran: map[string]bool{}, told: map[string]pyVal{}, toldAs: map[string]string{}, handedOn: map[string]bool{}, calling: map[string]bool{}, plainCalls: map[string]bool{}, gave: map[*pyFunc]pyVal{}, partly: map[*pyFunc]pyVal{}, globals: &pyScope{hist: map[string]pyVal{}},
		argv: pyArgvBox(), options: &pyBox{keys: map[string]pyVal{}, any: pyUnknown(yOutside), kept: true}}
	r.doc = pyDocOf(body)
	// Twice: a function may read an attribute or a name that is only set in
	// code after it.
	for range 2 {
		r.last = r.seen != nil
		r.memo, r.active, r.nest, r.seen = map[string]pyVal{}, map[string]bool{}, map[*pyFunc]int{}, map[*pyFunc]int{}
		r.closures, r.within, r.loops, r.escaped, r.prints, r.handed, r.ran = nil, nil, nil, nil, nil, pyVal{}, map[string]bool{}
		r.sites = map[*pyExpr]*pySite{}
		r.given, r.alive = map[*pyClosure]bool{}, map[*pyClass]bool{}
		r.globals.vars, r.owed, r.reads = map[string]pyVal{}, map[*pyFunc]*pyOwed{}, map[*pyFunc]int{}
		r.block(body, r.globals)
		then := r.revisions()
		// The functions, whoever calls them.
		r.everyone()
		r.late = r.grownSince(then)
	}
	if r.left <= 0 {
		r.ends(pyTooMuch)
	}
	r.settleVeiled(src)
	return pyReading{spent: pyBudget(len(src)) - r.left, runs: pyRuns(body), harms: pySorted(r.harms), unread: pySorted(r.unread), acts: pySorted(r.acts), notes: pySorted(r.notes)}
}

// revisions says how far the containers of the program have changed.
func (r *pyRun) revisions() map[*pyBox]int {
	out := map[*pyBox]int{}
	for _, at := range r.sites {
		for _, b := range at.boxes {
			out[b] = b.rev
		}
	}
	return out
}

// grownSince is what functions called by nobody in the program put into its
// containers: at any time, so the program may find it there from the start.
func (r *pyRun) grownSince(then map[*pyBox]int) map[*pyExpr]pyVal {
	out := map[*pyExpr]pyVal{}
	for e, at := range r.sites {
		for _, b := range at.boxes {
			if rev, ok := then[b]; ok && rev != b.rev && (b.held().spoken || b.held().power || b.held().t&(yHidden|yBuilt) != 0) {
				out[e] = out[e].join(b.all())
			}
		}
	}
	return out
}

func (r *pyRun) spend(n int) bool {
	r.left -= n
	return r.left > 0
}

// charge spends what working with a value costs: more, the more it may be.
func (r *pyRun) charge(v pyVal) {
	n := (len(v.texts) + len(v.refs) + len(v.fns) + len(v.insts) + len(v.boxes) + 16*len(v.bound)) / 4
	for _, b := range v.boxes {
		n += b.cost
		b.cost = 0
	}
	if n > 0 {
		r.spend(n)
	}
}

func (r *pyRun) block(body []*pyStmt, sc *pyScope) {
	for _, st := range body {
		if !r.spend(1) {
			return
		}
		r.stmt(st, sc)
	}
}

// perhaps reads statements the program may pass by.
func (r *pyRun) perhaps(body []*pyStmt, sc *pyScope) {
	r.maybe++
	r.block(body, sc)
	r.maybe--
}

func (r *pyRun) stmt(st *pyStmt, sc *pyScope) {
	switch st.kind {
	case sExpr:
		r.eval(st.value, sc)
	case sAssign:
		v := r.eval(st.value, sc)
		for _, c := range st.cases {
			r.hint(c.value, sc)
		}
		for _, t := range st.list {
			r.assign(t, v, sc)
		}
	case sAug:
		old := r.eval(st.list[0], sc)
		v := r.eval(st.value, sc)
		if st.s == "+" && len(old.boxes) > 0 {
			for _, b := range old.boxes {
				r.extend(b, v)
			}
			return
		}
		r.assign(st.list[0], r.binary(st.s, old, v), sc)
	case sIf:
		r.eval(st.value, sc)
		r.perhaps(st.body, sc)
		// The chain of elif, without recursion.
		for len(st.other) == 1 && st.other[0].kind == sIf {
			st = st.other[0]
			r.maybe++
			r.eval(st.value, sc)
			r.block(st.body, sc)
			r.maybe--
		}
		r.perhaps(st.other, sc)
	case sWhile:
		cond := r.eval(st.value, sc)
		loop := &pyLoop{endless: st.value.op == xConst && st.value.s == "True" || cond.num && !cond.unk && len(cond.texts) == 1 && cond.texts[0] != "0"}
		r.loop(loop, func() {
			r.block(st.body, sc)
			if loop.endless && st.value.op == xName && sets(st.body, st.value.s) {
				again := r.eval(st.value, sc)
				loop.endless = again.num && !again.unk && !slices.Contains(again.texts, "0")
			}
		})
		r.perhaps(st.other, sc)
	case sFor:
		r.forLoop(st, sc)
	case sTry:
		r.perhaps(st.body, sc)
		for _, c := range st.cases {
			r.maybe++
			if c.value != nil {
				r.eval(c.value, sc)
			}
			if c.s != "" {
				r.set(sc, c.s, r.raised.join(pyUnknown(yOutside|yHere)))
			}
			r.block(c.body, sc)
			r.maybe--
		}
		r.perhaps(st.other, sc)
		r.block(st.final, sc)
	case sWith:
		for _, c := range st.cases {
			v := r.eval(c.value, sc)
			v = v.join(r.dunder(v, pyVal{}, "__enter__", "__aenter__"))
			if c.target != nil {
				if !slices.ContainsFunc(v.boxes, func(b *pyBox) bool { return b.file != nil }) {
					v = v.join(v.elem())
				}
				r.assign(c.target, v, sc)
			}
		}
		r.block(st.body, sc)
	case sDef:
		r.define(st.fn, sc)
	case sClass:
		r.class(st.class, sc)
	case sReturn:
		if st.value != nil {
			sc.ret = sc.ret.join(r.eval(st.value, sc))
		}
		for _, l := range r.loops[r.floor:] {
			l.leaves = true
		}
	case sRaise:
		for _, e := range st.list {
			v := r.eval(e, sc)
			if v.powerful() {
				r.lose("a system function raised")
			}
			if len(v.insts) > 0 {
				v = v.join(r.fields[pyAnyItem])
			}
			r.raised = r.raised.join(v.spokenTexts())
		}
		r.leaveLoops()
	case sDel:
		for _, e := range st.list {
			if e.op != xName {
				r.evalParts(e, sc)
			}
		}
	case sAssert:
		for _, e := range st.list {
			r.eval(e, sc)
		}
	case sImport:
		for _, n := range st.names {
			r.importModule(n, sc)
		}
	case sFrom:
		r.importFrom(st, sc)
	case sGlobal:
		if sc.out == nil {
			sc.out = map[string]bool{}
		}
		for _, n := range st.names {
			sc.out[n[0]] = true
		}
	case sMatch:
		v := r.eval(st.value, sc)
		for _, c := range st.cases {
			r.maybe++
			r.bindPattern(c.value, v.join(v.elem()), sc)
			if c.cond != nil {
				r.eval(c.cond, sc)
			}
			r.block(c.body, sc)
			r.maybe--
		}
	case sPass:
		if n := len(r.loops); n > 0 && st.s == "break" {
			r.loops[n-1].leaves = true
		}
	}
}

// sets reports statements that give name a value other than by counting up.
func sets(body []*pyStmt, name string) bool {
	return slices.ContainsFunc(body, func(st *pyStmt) bool {
		return (st.kind == sAssign || st.kind == sAug && st.s != "+") && slices.ContainsFunc(st.list, func(e *pyExpr) bool { return e.op == xName && e.s == name }) ||
			sets(st.body, name) || sets(st.other, name)
	})
}

func (r *pyRun) leaveLoops() {
	for _, l := range r.loops {
		l.leaves = true
	}
}

// loop reads the body of a loop twice, so that what one round leaves the next
// one finds; loops far inside others once.
func (r *pyRun) loop(l *pyLoop, body func()) {
	r.loops = append(r.loops, l)
	r.maybe++
	body()
	if len(r.loops) <= 2 {
		body()
	}
	r.maybe--
	r.loops = r.loops[:len(r.loops)-1]
	if l.endless && !l.leaves && !l.waits {
		if l.forks {
			r.harm("fork bomb")
		} else {
			r.act("a loop with no end")
		}
	}
}

// maxPyRounds bounds the items a loop is read with one by one.
const maxPyRounds = 16

func (r *pyRun) forLoop(st *pyStmt, sc *pyScope) {
	v := r.eval(st.value, sc)
	if len(v.insts)+len(v.classes) > 0 {
		v = v.join(r.iterated(v))
	}
	items, exact := v.elems()
	l := &pyLoop{endless: v.has("itertools.count()")}
	if exact && len(items) <= maxPyRounds && len(r.loops) < 2 && slices.ContainsFunc(items, func(x pyVal) bool { return !x.num }) {
		r.loops = append(r.loops, l)
		r.maybe++
		for _, x := range items {
			r.assignNew(st.list[0], x, sc)
			r.block(st.body, sc)
		}
		r.maybe--
		r.loops = r.loops[:len(r.loops)-1]
	} else {
		r.loop(l, func() {
			r.assign(st.list[0], r.each(v), sc)
			r.block(st.body, sc)
		})
	}
	r.perhaps(st.other, sc)
}

// assignNew gives the variable of a loop its next value, in place of the last.
func (r *pyRun) assignNew(target *pyExpr, v pyVal, sc *pyScope) {
	save := r.maybe
	r.maybe = 0
	r.assign(target, v, sc)
	r.maybe = save
}

func (r *pyRun) bindPattern(e *pyExpr, v pyVal, sc *pyScope) {
	if e == nil || !r.spend(1) {
		return
	}
	switch e.op {
	case xName:
		if e.s != "_" {
			r.set(sc, e.s, v)
		}
	case xCall:
		for _, a := range e.args {
			r.bindPattern(a.v, v.join(pyUnknown(v.t|yOutside)), sc)
		}
	case xStar:
		r.bindPattern(e.a, v, sc)
	case xBin:
		r.bindPattern(e.a, v, sc)
		r.bindPattern(e.b, v, sc)
	case xTuple, xList, xDict:
		for _, x := range e.list {
			r.bindPattern(x, v.join(v.elem()), sc)
		}
	}
}

// set gives a name a value. Where the program may not come by, the name may
// also keep what it was.
func (r *pyRun) set(sc *pyScope, name string, v pyVal) {
	if sc.out[name] {
		// Set from a function: when is not known.
		for up := sc.up; up != nil; up = up.up {
			if old, ok := up.vars[name]; ok || up.up == nil {
				up.vars[name] = old.join(v)
				if up.hist != nil {
					up.hist[name] = up.hist[name].join(v)
				}
				return
			}
		}
	}
	if r.maybe > 0 {
		v = sc.vars[name].join(v)
	}
	if sc.vars == nil {
		sc.vars = map[string]pyVal{}
	}
	sc.vars[name] = v
	if sc.hist != nil {
		sc.hist[name] = sc.hist[name].join(v)
	}
}

func (r *pyRun) field(name string, v pyVal) {
	v = r.fields[name].join(v)
	r.charge(v)
	r.fields[name] = v
}

func (r *pyRun) assign(t *pyExpr, v pyVal, sc *pyScope) {
	if !r.spend(1) {
		return
	}
	switch t.op {
	case xName:
		r.set(sc, t.s, v)
	case xAttr:
		base := r.eval(t.a, sc)
		if base.has("sys") && (t.s == "stdout" || t.s == "stderr") {
			r.printsTo(v)
		}
		if len(base.refs) > 0 && v.powerful() {
			// os.path.join = os.system: a name of a library that means
			// something else from here on.
			r.lose("a library's function replaced")
		}
		if t.s == "__bases__" || t.s == "__class__" {
			r.reclassed = true
		}
		if pyInnerNames[t.s] && t.s != "__dict__" && t.s != "__spec__" && t.s != "__loader__" {
			r.veil(pyInternals)
		}
		if r.others(base) {
			r.goesOut(v) // sys.excepthook = f
		}
		r.field(t.s, v)
		r.puts(base, t.s, v)
		for _, m := range r.special(base, "__setattr__") {
			self := pyVal{insts: base.insts}
			r.callFunc(m, pyCall{pos: []pyVal{pyText(t.s), v}}, &self)
		}
	case xIndex:
		base, key := r.eval(t.a, sc), r.eval(t.b, sc)
		if t.b.op == xSlice {
			v = v.join(v.elem()) // x[1:] = items
		}
		r.store(base, key, v, sc)
	case xStar:
		r.assign(t.a, pyBoxOf(&pyBox{any: v}), sc)
	case xTuple, xList:
		items, exact := v.elems()
		if exact && len(items) == len(t.list) && !slices.ContainsFunc(t.list, func(x *pyExpr) bool { return x.op == xStar }) {
			for i, x := range t.list {
				r.assign(x, items[i], sc)
			}
			return
		}
		e := v.elem()
		for _, x := range t.list {
			r.assign(x, e, sc)
		}
	}
}

// setsModule is sys.modules[key] = v: what an import of that name gives from
// here on. An object the program made for it is not followed there.
func (r *pyRun) setsModule(key, v pyVal) {
	if v.powerful() || len(key.texts) > 0 && (len(v.insts)+len(v.classes)+len(v.boxes) > 0 || v.has("types.ModuleType()")) {
		r.lose("a module the program makes")
	}
}

// store is base[key] = v.
func (r *pyRun) store(base, key, v pyVal, sc *pyScope) {
	if base.has(pyNamespace) {
		if k, ok := key.one(); ok {
			r.set(r.globals, k, v)
		} else if v.powerful() {
			r.lose("a system function under a name not known")
		}
	}
	if len(base.refs) > 0 && !base.has(pyNamespace) && v.powerful() {
		r.lose("a library's function replaced")
	}
	if base.has(pyEnviron) {
		r.setsEnv(key, v)
	}
	if base.has(pyVars) {
		r.setattr(pyCall{pos: []pyVal{base, key, v}})
	}
	if base.has("sys.modules") {
		r.setsModule(key, v)
	}
	if key.powerful() {
		r.lose("a system function kept as a key")
	}
	for _, b := range base.boxes {
		k, known := key.one()
		if known && !key.num {
			if b.keys == nil {
				b.keys = map[string]pyVal{}
			}
			if r.maybe > 0 {
				b.keys[k] = b.keys[k].join(v)
			} else {
				b.keys[k] = v
			}
			b.grew(v)
			continue
		}
		if b == r.argv && !key.num {
			b.blend() // sys.argv[:0] = v
		}
		b.exact = false
		b.any = b.any.join(v)
		b.grew(v)
	}
	r.dunder(base, key.join(v), "__setitem__")
	if len(base.boxes) == 0 && (base.unk || len(base.insts) > 0) {
		r.item(base, key, v)
	}
}

func (r *pyRun) extend(b *pyBox, v pyVal) {
	if items, ok := v.elems(); ok && len(items) <= maxPyItems {
		for _, x := range items {
			b.put(x, r.maybe > 0)
		}
		return
	}
	b.put(v.elem(), true)
}

// Names of the reader's own for things that have none.
const (
	pyEnviron   = "os.environ"
	pyNamespace = "globals()"
	pyVars      = "vars()"
	pyBuiltins  = "builtins"
	pyInternals = "the interpreter's internals"
)

// pyModule returns the name the reader knows a module by. The standard
// library has some modules under two names.
func pyModule(name string) string {
	switch root, rest, _ := strings.Cut(name, "."); root {
	case "posix", "nt":
		return "os"
	case "posixpath", "ntpath":
		return "os.path"
	case "__builtin__":
		return pyBuiltins
	case "_io", "_pyio":
		return "io"
	case "cPickle", "_pickle", "dill", "cloudpickle", "pickle5", "joblib":
		return "pickle"
	case "_socket":
		return "socket"
	case "_posixsubprocess", "commands", "subprocess32":
		return "subprocess"
	case "urllib2":
		return "urllib.request"
	case "six":
		// six.moves is the standard library by its old names.
		if m, ok := strings.CutPrefix(rest, "moves."); ok {
			return pyModule(m)
		}
	}
	return name
}

func (r *pyRun) importModule(n [2]string, sc *pyScope) {
	full := pyModule(n[0])
	r.addModule(full)
	if n[1] != "" {
		r.set(sc, n[1], pyRef(full))
		return
	}
	root, _, _ := strings.Cut(n[0], ".")
	r.addModule(pyModule(root))
	r.set(sc, root, pyRef(pyModule(root)))
}

func (r *pyRun) addModule(name string) {
	for i := 0; i <= len(name); i++ {
		if i == len(name) || name[i] == '.' {
			r.modules[name[:i]] = true
		}
	}
}

func (r *pyRun) importFrom(st *pyStmt, sc *pyScope) {
	mod := st.s
	if strings.HasPrefix(mod, ".") {
		mod = "." // a module of the same package: not known, and not of the standard library
	}
	mod = pyModule(mod)
	if mod != "." {
		r.addModule(mod)
	}
	for _, n := range st.names {
		if n[0] == "*" {
			if !slices.Contains(r.stars, mod) {
				r.stars = append(r.stars, mod)
			}
			continue
		}
		name := n[1]
		if name == "" {
			name = n[0]
		}
		if mod == "." {
			// A sibling may well be the program an earlier call wrote; what
			// is known of it is its name.
			r.set(sc, name, pyRef("."+n[0]))
			continue
		}
		r.set(sc, name, r.member(mod, n[0]))
	}
}

// attrOf is the attribute name of the library thing ref.
func (r *pyRun) attrOf(ref, name string) pyVal {
	if r.modules[ref] {
		// Modules import others, and hand them on: logging.os is os.
		if m := pyModule(strings.TrimLeft(name, "_")); pyHandedOn[m] && m != ref && ref != "copyreg" && name != "commands" { // socket.socket is a class
			r.addModule(m)
			return pyRef(m)
		}
		if pyModule(ref+"."+name) != ref+"."+name {
			m := pyModule(ref + "." + name)
			r.addModule(m)
			return pyRef(m)
		}
	}
	full := ref + "." + name
	switch full {
	case "io.open", "codecs.open", "tokenize.open", "os.fdopen":
		return pyRef("builtins.open")
	case "sys.executable":
		return pyText("python3")
	case "sys.modules":
		return pyRef(full)
	case "os.name", "os.sep", "os.linesep", "os.pathsep", "os.curdir", "os.pardir", "os.extsep", "sys.platform":
		if t := map[string]string{"os.sep": "/", "os.linesep": "\n", "os.curdir": ".", "os.pardir": "..", "os.extsep": "."}[full]; t != "" {
			return pyText(t)
		}
		return pyUnknown(yOutside | yHere)
	case "os.devnull":
		return pyText("/dev/null")
	case pyArgv:
		return pyBoxOf(r.argv)
	case "sys.version", "sys.version_info", "sys.copyright", "sys.prefix", "sys.exec_prefix", "sys.byteorder", "sys.flags":
		return pyUnknown(yOutside | yHere)
	case "string.ascii_lowercase":
		return pyText(pyLetters)
	case "string.ascii_uppercase":
		return pyText(strings.ToUpper(pyLetters))
	case "string.ascii_letters":
		return pyText(pyLetters + strings.ToUpper(pyLetters))
	case "string.digits":
		return pyText("0123456789")
	case "sys.stdin", "sys.stdout", "sys.stderr", "sys.__stdout__", "sys.__stderr__", "sys.path":
		return pyRef(full)
	}
	if i := strings.Index(ref, "()"); i > 0 {
		// Inside an object: which way the program went there says nothing, the
		// last name does.
		full = ref[:i+2] + "." + name
	}
	return pyRef(full)
}

const pyLetters = "abcdefghijklmnopqrstuvwxyz"

// lookup returns what a name is, seen from sc.
func (r *pyRun) lookup(name string, sc *pyScope) pyVal {
	for s := sc; s != nil; s = s.up {
		if s.class && s != sc {
			continue // the names of a class are not seen from its methods
		}
		if s.hist != nil && s != sc {
			if v, ok := s.hist[name]; ok {
				return v
			}
			break
		}
		if v, ok := s.vars[name]; ok && !s.out[name] {
			return v
		}
	}
	if v, ok := r.globals.hist[name]; ok {
		return v
	}
	var out pyVal
	for _, m := range r.stars {
		if m == "." {
			out = out.join(pyUnknown(yOutside))
		} else if !pyBuiltinNames[name] {
			out = out.join(r.member(m, name))
		}
	}
	switch name {
	case "__file__":
		return pyText("./" + outsideAny + ".py")
	case "__doc__":
		return r.doc
	case "__name__", "__package__", "__path__", "__version__", "__debug__", "__annotations__", "__module__", "__qualname__":
		return pyUnknown(yOutside | yHere)
	case "__builtins__":
		return pyRef(pyBuiltins)
	case "__spec__", "__loader__":
		return pyUnknown(yInner)
	case "raw_input":
		return pyRef("builtins.input")
	case "unichr":
		return pyRef("builtins.chr")
	case pyNameFile:
		return pyRef("builtins.open")
	case "execfile":
		return pyRef("builtins.exec")
	case "unicode", "basestring", "long", "xrange", "cmp", "WindowsError", "reload", "reduce", "intern":
		return pyRef("builtins.str")
	}
	if pyBuiltinNames[name] {
		return out.join(pyRef(pyBuiltins + "." + name))
	}
	if v := r.fields[pyBuiltins+"."+name].join(r.fields[pyBuiltins+"."+pyAnyField]); !v.empty() {
		return out.join(v) // the program put it among the names every module has
	}
	if out.empty() {
		out = pyUnknown(yOutside)
		out.refs = []string{pyNowhere + name}
	}
	return out
}

// pyNowhere is before the name of what the program does not define: a parameter
// of a type, a name an older Python had, or what the tool that runs it puts
// there (get_ipython, dbutils). To name it or compare it does nothing. It is
// not known what a call of it does, or what unknown code does with it.
const pyNowhere = "?."

func nowhere(v pyVal) bool {
	return slices.ContainsFunc(v.refs, func(s string) bool { return strings.HasPrefix(s, pyNowhere) })
}

// nobodys is a call of such a thing: most often a tool of the agent. What it
// is given says whether it needs a reason: a text for a name that runs
// commands, a place of the system, a fixed place to delete.
func (r *pyRun) nobodys(name string, a pyCall) {
	if !r.last {
		return
	}
	r.veil("a name the program does not define")
	switch {
	case pyMayRun[name] && name != "execute" && a.spoken():
		r.lose("a command for a name the program does not define")
	case strings.HasPrefix(name, "rm") || strings.HasPrefix(name, "del") || strings.HasPrefix(name, "remove") || strings.HasPrefix(name, "unlink"):
		r.deletes(a.arg(0), false)
	}
	r.reaches(name, a)
}

// nobodysText is a text that such a thing is given by an operator or as a key:
// sh | "reboot" runs it, a table looks it up.
func (r *pyRun) nobodysText(op string, texts []string) {
	if r.last && (op == "|" || op == ">>" || op == "<<" || op == "@" ||
		slices.ContainsFunc(texts, func(s string) bool { return strings.Contains(s, "import ") || pyNamesPower(s) || harmfulCommand(s) })) {
		r.lose("a text for a name the program does not define")
	}
}

// hint reads a type annotation. One written as a text is code that others run
// (typing.get_type_hints): a type calls nothing.
func (r *pyRun) hint(e *pyExpr, sc *pyScope) {
	if s, ok := r.eval(e, sc).one(); ok && e.op == xStr && strings.Contains(s, "(") {
		r.lose("a type annotation that calls something")
	}
}

// pyTypeVars are the type parameters of a function or a class.
func pyTypeVars(names []string) map[string]pyVal {
	out := map[string]pyVal{}
	for _, n := range names {
		out[n] = pyRef("typing.TypeVar()")
	}
	return out
}

func (r *pyRun) define(fn *pyFunc, sc *pyScope) {
	named := sc
	if len(fn.types) > 0 {
		named = &pyScope{up: sc, vars: pyTypeVars(fn.types)}
	}
	for _, h := range fn.hints {
		r.hint(h, named)
	}
	for i := range fn.params {
		if d := fn.params[i].def; d != nil {
			r.eval(d, sc)
		}
	}
	c := r.closure(fn, sc)
	if sc.class {
		r.methods[fn.name] = r.addMethod(r.methods[fn.name], c)
	}
	v := pyVal{fns: []*pyClosure{c}}
	for i := len(fn.decos) - 1; i >= 0; i-- {
		d := r.eval(fn.decos[i], sc)
		if d.has("builtins.property") || d.has("functools.cached_property") || len(d.bound) > 0 {
			r.props[fn] = true
		}
		if len(d.fns)+len(d.classes) > 0 || d.powerful() || d.has(pyAnyName) || runsNow(d) {
			v = v.join(r.decorated(d, v, sc))
		} else if slices.ContainsFunc(d.refs, func(s string) bool { return strings.HasPrefix(s, "functools.singledispatch") }) {
			v = v.join(r.invoke(d, pyCall{pos: []pyVal{v}}, sc))
		} else if d.unk || slices.ContainsFunc(d.refs, func(s string) bool { root, _, _ := strings.Cut(s, "."); return !pyStandard[root] }) {
			r.asleep(func() { r.escapes(v.fns) })
		}
	}
	r.set(sc, fn.name, v)
}

// closure remembers a function, to read it when the program is done.
func (r *pyRun) closure(fn *pyFunc, sc *pyScope) *pyClosure {
	c := &pyClosure{fn: fn, up: sc}
	if r.seen[fn]++; r.seen[fn] <= 4 {
		r.closures = append(r.closures, c)
	}
	return c
}

func (r *pyRun) addMethod(list []*pyClosure, c *pyClosure) []*pyClosure {
	// A second reading of the same class takes the place of the first.
	for i, x := range list {
		if x.fn == c.fn {
			out := slices.Clone(list)
			out[i] = c
			return out
		}
	}
	return append(list, c)
}

func (r *pyRun) class(c *pyClass, sc *pyScope) {
	var bases, made pyVal
	given := pyCall{kw: map[string]pyVal{}}
	for _, a := range c.bases {
		v := r.eval(a.v, sc)
		if a.name == "metaclass" {
			made = v
			r.reclassed = r.reclassed || !v.has("abc.ABCMeta")
			r.callback(v, pyUnknown(yOutside))
			continue
		}
		if nowhere(v) {
			r.nobodys("", pyCall{})
		}
		bases = bases.join(v)
		if a.name != "" {
			given.kw[a.name] = v
		}
	}
	if _, ok := r.bases[c]; !ok {
		r.classes = append(r.classes, c)
	}
	r.bases[c] = bases.join(made)
	in := &pyScope{up: sc, class: true, vars: map[string]pyVal{}}
	if len(c.types) > 0 {
		in.up = &pyScope{up: sc, vars: pyTypeVars(c.types)}
		for _, h := range c.hints {
			r.hint(h, in.up)
		}
	}
	pySetClass(c.body, c)
	save := r.maybe
	r.maybe = 0
	r.block(c.body, in)
	r.maybe = save
	for _, k := range pySorted(in.vars) {
		if fns := in.vars[k].fns; len(fns) == 0 || slices.ContainsFunc(fns, func(f *pyClosure) bool { return f.fn.class != c }) {
			r.field(k, in.vars[k])
		}
	}
	v := pyVal{classes: []*pyClass{c}}
	if self := (pyVal{insts: bases.classes}); len(self.insts) > 0 {
		for _, m := range r.special(self, "__init_subclass__") {
			r.callFunc(m, given, &v)
		}
	}
	if self := (pyVal{insts: made.classes}); len(self.insts) > 0 {
		names := pyBoxOf(&pyBox{keys: in.vars})
		for _, name := range []string{"__new__", "__init__"} {
			for _, m := range r.special(self, name) {
				r.callFunc(m, pyCall{pos: []pyVal{pyText(c.name), bases, names}, kw: given.kw}, &self)
			}
		}
	}
	for i := len(c.decos) - 1; i >= 0; i-- {
		d := r.eval(c.decos[i], sc)
		if len(d.fns)+len(d.classes) > 0 || d.powerful() {
			v = v.join(r.decorated(d, v, sc))
		}
	}
	r.set(sc, c.name, v)
}

// pyDocOf is the text a function, a class or the program starts with.
func pyDocOf(body []*pyStmt) pyVal {
	if len(body) > 0 && body[0].kind == sExpr && body[0].value != nil && body[0].value.op == xStr {
		return pyText(body[0].value.s)
	}
	return pyVal{}
}

func pySetClass(body []*pyStmt, c *pyClass) {
	for _, st := range body {
		if st.fn != nil {
			st.fn.class = c
		}
		pySetClass(st.body, c)
		pySetClass(st.other, c)
	}
}

// pyCall is the arguments of a call. more is what a *args or **kwargs that is
// not known may hold; unknown is a call nobody in the program makes.
type pyCall struct {
	pos     []pyVal
	kw      map[string]pyVal
	more    pyVal
	unknown bool
	owed    bool // a call put off (payOff)
}

// arg is the i-th argument, or the one of one of the names.
func (a pyCall) arg(i int, names ...string) pyVal {
	for _, n := range names {
		if v, ok := a.kw[n]; ok {
			return v
		}
	}
	if i >= 0 && i < len(a.pos) {
		return a.pos[i]
	}
	return a.more
}

func (a pyCall) all() pyVal {
	out := a.more
	for _, v := range a.pos {
		out = out.join(v)
	}
	for _, k := range pySorted(a.kw) {
		out = out.join(a.kw[k])
	}
	return out
}

func (a pyCall) taint() pyTaint {
	t := a.more.deep()
	for _, v := range a.pos {
		t |= v.deep()
	}
	for _, v := range a.kw {
		t |= v.deep()
	}
	return t
}

func (a pyCall) spoken() bool {
	if a.more.spoken() || slices.ContainsFunc(a.pos, pyVal.spoken) {
		return true
	}
	for _, v := range a.kw {
		if v.spoken() {
			return true
		}
	}
	return false
}

// callFunc reads a function with the arguments of a call and returns what it
// gives back.
func (r *pyRun) callFunc(c *pyClosure, a pyCall, self *pyVal) pyVal {
	unknown := pyUnknown(yOutside)
	if !r.spend(4) {
		return unknown
	}
	if r.depth > maxPyDepth {
		r.ends("too deep")
		return unknown
	}
	if r.nest[c.fn] >= 2 && !a.owed {
		return r.putOff(c, a, self)
	}
	sc := &pyScope{up: c.up, vars: map[string]pyVal{}}
	key := r.bind(c, a, self, sc)
	if v, ok := r.memo[key]; ok {
		return v
	}
	if r.dormant {
		key = "not called " + key
		if v, ok := r.memo[key]; ok {
			return v
		}
	}
	if r.active[key] {
		return unknown
	}
	if r.reads[c.fn]++; r.reads[c.fn] > maxPyReads && !a.owed {
		return r.putOff(c, a, self)
	}
	r.active[key] = true
	r.nest[c.fn]++
	r.depth += 4
	r.within = append(r.within, c.fn)
	saveMaybe, saveFloor := r.maybe, r.floor
	r.maybe, r.floor = 0, len(r.loops)
	if c.fn.expr != nil {
		sc.ret = r.eval(c.fn.expr, sc)
	} else {
		r.block(c.fn.body, sc)
	}
	if sc.yield {
		r.field("value", sc.ret) // of the StopIteration at its end
	}
	if c.fn.name == "__reduce__" || c.fn.name == "__reduce_ex__" {
		r.rebuilds(sc.ret)
	}
	r.maybe, r.floor = saveMaybe, saveFloor
	r.within = r.within[:len(r.within)-1]
	r.depth -= 4
	r.nest[c.fn]--
	delete(r.active, key)
	r.memo[key] = sc.ret
	r.gave[c.fn] = r.gave[c.fn].join(sc.ret)
	return sc.ret
}

// rebuilds is what unpickling an object runs: a function and its arguments.
func (r *pyRun) rebuilds(v pyVal) {
	if items, ok := v.elems(); ok && len(items) > 1 {
		r.callback(items[0], items[1].join(items[1].elem()))
	}
}

// pyOwed is a call put off: all that a function was given inside itself.
type pyOwed struct {
	c     *pyClosure
	self  pyVal
	given pyVal
	key   string
	reads int
	live  bool // one of them in a function that is called
}

// maxPyReads is how often a function is read with arguments kept apart, call
// by call. After that its calls are joined and read as one (payOff).
const maxPyReads = 6

// putOff ends a recursion: a function deep inside itself is read again when
// the program is done, once with everything it was given there. What it gives
// back is what it gave before, or anything made of what it was given.
func (r *pyRun) putOff(c *pyClosure, a pyCall, self *pyVal) pyVal {
	given := a.all()
	if a.unknown || given.empty() {
		given = given.join(pyUnknown(yOutside))
	}
	o := r.owed[c.fn]
	if o == nil {
		o = &pyOwed{c: c}
		r.owed[c.fn] = o
	}
	if self != nil {
		o.self = o.self.join(*self)
	}
	o.given = o.given.join(given)
	o.live = o.live || !r.dormant
	// The second reading knows what else it gave.
	t := given.deep()
	if given.spoken() {
		t |= yBuilt
	}
	return r.gave[c.fn].join(pyUnknown(yOutside | t))
}

// payOff reads the calls put off, until no function is given anything new:
// those of functions that are called, or all where what nothing calls is read.
func (r *pyRun) payOff() {
	for again := true; again && r.left > 0; {
		again = false
		for _, c := range r.closures {
			o := r.owed[c.fn]
			if o == nil || !o.live && !r.dormant {
				continue
			}
			var b strings.Builder
			if o.reads < maxPyReads/2 {
				o.given.sig(&b, 0)
				o.self.sig(&b, 0)
			} else {
				o.given.outline(&b)
				o.self.outline(&b)
			}
			if b.String() == o.key {
				continue
			}
			if o.reads++; o.reads > maxPyReads {
				o.given, o.self = o.given.widest(), o.self.widest()
				if o.reads > 3*maxPyReads {
					r.ends("a recursion not followed to its end")
					continue
				}
			}
			o.key, again = b.String(), true
			var self *pyVal
			if s := o.self; !s.empty() {
				self = &s
			}
			r.callFunc(o.c, pyCall{more: o.given, owed: true}, self)
		}
	}
}

// bind gives the parameters their values and returns the key of the call.
func (r *pyRun) bind(c *pyClosure, a pyCall, self *pyVal, sc *pyScope) string {
	pos := a.pos
	params := c.fn.params
	if self != nil && len(params) > 0 && params[0].star == 0 {
		sc.vars[params[0].name] = *self
		params = params[1:]
	} else if a.unknown && c.fn.class != nil && len(params) > 0 && params[0].star == 0 {
		sc.vars[params[0].name] = pyVal{insts: []*pyClass{c.fn.class}, unk: true, t: yOutside}
		params = params[1:]
	}
	used := map[string]bool{}
	var all pyVal
	if len(r.partly) > 0 {
		all = a.all()
	}
	unknown := pyUnknown(yOutside)
	if a.unknown && c.fn.class != nil && slices.ContainsFunc(r.bases[c.fn.class].refs, func(s string) bool { return strings.HasPrefix(s, "logging.") }) {
		unknown.t |= yBuilt // the messages of the program
	}
	for _, p := range params {
		switch p.star {
		case 1:
			b := &pyBox{exact: a.more.empty() && !a.unknown, items: slices.Clone(pos), any: a.more}
			if a.unknown {
				b.any = unknown
			}
			pos = nil
			sc.vars[p.name] = pyBoxOf(b)
			continue
		case 2:
			b := &pyBox{any: a.more, keys: map[string]pyVal{}}
			for k, v := range a.kw {
				if !used[k] {
					b.keys[k] = v
				}
			}
			if a.unknown {
				b.any = unknown
			}
			sc.vars[p.name] = pyBoxOf(b)
			continue
		}
		var v pyVal
		given := false
		if x, ok := a.kw[p.name]; ok {
			v, given, used[p.name] = x, true, true
		} else if len(pos) > 0 {
			v, pos, given = pos[0], pos[1:], true
		}
		if !given {
			if p.def != nil {
				v = r.eval(p.def, c.up)
			}
			if a.unknown {
				v = v.join(unknown)
			}
			v = v.join(a.more)
		}
		if x, ok := r.partly[c.fn]; ok {
			v = v.join(x).join(all) // which parameter each goes to is not kept
		}
		sc.vars[p.name] = v
	}
	var b strings.Builder
	pyVal{fns: []*pyClosure{c}}.sig(&b, 0)
	for _, k := range pySorted(sc.vars) {
		b.WriteString(k + "=")
		sc.vars[k].sig(&b, 0)
	}
	r.spend(b.Len() / 64)
	return b.String()
}

// callback reads a function that is handed to code which calls it, with what
// that code was handed besides.
func (r *pyRun) callback(f, given pyVal) pyVal {
	if len(f.fns)+len(f.bound)+len(f.insts)+len(f.classes) == 0 && !f.powerful() && f.t&yInner == 0 {
		return pyVal{}
	}
	each := given.join(given.elem())
	if len(f.fns)+len(f.classes)+len(f.insts) == 0 && !slices.ContainsFunc(f.bound, func(b pyBound) bool { return !talks(*b.self) }) {
		// A connection given one letter after the other keeps none of them to
		// put together. What unknown code makes of a text is another matter.
		each = given.join(pyVal{boxes: given.boxes}.elem())
		for _, s := range given.spokenTexts().texts {
			each.t |= r.givenOf(s) &^ yWord
		}
	}
	return r.invoke(f, pyCall{more: each.join(pyUnknown(yOutside))}, r.globals)
}

// talks reports an object to talk to the network with, and nothing else.
func talks(v pyVal) bool {
	return len(v.refs) > 0 && len(v.insts)+len(v.classes)+len(v.boxes)+len(v.fns)+len(v.bound) == 0 &&
		!slices.ContainsFunc(v.refs, func(s string) bool { return pyKindOf(s) != kNet })
}

// invoke calls everything a value may be.
func (r *pyRun) invoke(f pyVal, a pyCall, sc *pyScope) pyVal {
	if r.depth > maxPyDepth || !r.spend(2) {
		r.ends("too deep")
		return pyUnknown(yOutside)
	}
	r.depth++
	defer func() { r.depth-- }()
	if f.t&yInner != 0 {
		r.veil(pyInternals)
	}
	if f.lost {
		r.ends("too many possibilities")
	}
	if f.many {
		// Any function of the program.
		r.handed = r.handed.join(a.all().spokenTexts())
		r.escapes(r.closures)
	}
	var out pyVal
	for _, ref := range f.refs {
		out = out.join(r.library(ref, a, sc))
	}
	for _, c := range f.fns {
		out = out.join(r.callFunc(c, a, nil))
	}
	for _, c := range f.classes {
		out = out.join(r.construct(c, a, sc))
	}
	if len(f.insts) > 0 {
		self := pyVal{insts: f.insts}
		for _, m := range r.methodsOf(self, pyNameCall) {
			out = out.join(r.callFunc(m, a, &self))
		}
	}
	for _, b := range f.bound {
		v := *b.self
		out = out.join(r.once(pyVal{bound: []pyBound{{&v, b.name}}}, a, sc))
	}
	if f.unk {
		out = out.join(r.opaque(pyVal{t: f.t &^ yBuilt}, "", a))
		out.fns = append(slices.Clip(out.fns), pyDecorated(a)...)
	}
	if out.empty() && len(f.fns)+len(f.classes) == 0 {
		out = pyUnknown(yOutside | a.taint())
	}
	return out
}

// once calls f as invoke does, or gives what the same call gave before, as
// callFunc does for a function.
func (r *pyRun) once(f pyVal, a pyCall, sc *pyScope) pyVal {
	var b strings.Builder
	b.WriteString("()")
	f.sig(&b, 0)
	for _, v := range a.pos {
		b.WriteByte(',')
		v.sig(&b, 0)
	}
	for _, k := range pySorted(a.kw) {
		b.WriteString(k + "=")
		a.kw[k].sig(&b, 0)
	}
	a.more.sig(&b, 0)
	r.spend(b.Len() / 64)
	key := b.String()
	if v, ok := r.memo[key]; ok {
		return v
	}
	if r.dormant {
		key = "not called " + key
		if v, ok := r.memo[key]; ok {
			return v
		}
	}
	var out pyVal
	if len(f.bound) == 1 && len(f.refs)+len(f.fns)+len(f.classes)+len(f.insts) == 0 && !f.unk && !f.many && !f.lost && f.t == 0 {
		out = r.method(*f.bound[0].self, f.bound[0].name, a, sc)
	} else {
		out = r.invoke(f, a, sc)
	}
	r.memo[key] = out
	return out
}

// pyDecorated are the functions a call to unknown code may give back.
func pyDecorated(a pyCall) []*pyClosure {
	if len(a.pos) == 1 {
		return a.pos[0].fns
	}
	return nil
}

func (r *pyRun) construct(c *pyClass, a pyCall, sc *pyScope) pyVal {
	self := pyVal{insts: []*pyClass{c}}
	r.lives(self.insts, false)
	for _, name := range []string{"__new__", "__init__", "__post_init__"} {
		for _, m := range r.methodsOf(self, name) {
			r.callFunc(m, a, &self)
		}
	}
	if len(r.methodsOf(self, "__init__")) == 0 {
		// A dataclass or a named tuple: the arguments are its fields.
		for _, k := range pySorted(a.kw) {
			v := a.kw[k]
			r.field(k, v)
			r.item(self, pyText(k), v) // of a class made from dict
		}
		if x := (pyCall{pos: a.pos, more: a.more}).all(); !x.empty() {
			for _, name := range r.fieldNames([]*pyClass{c}) {
				r.field(name, x)
			}
			r.item(self, pyVal{}, x.join(x.elem()))
		}
		out := self
		for _, ref := range r.bases[c].refs {
			if r.known(ref) {
				out = out.join(r.library(ref, a, sc))
			} else if pyForeign(ref) {
				r.reaches("", a)
			}
		}
		return out
	}
	return self
}

// fieldNames are the names the bodies of classes give a value or a type, with
// those of the classes they are made from.
func (r *pyRun) fieldNames(of []*pyClass) []string {
	var out []string
	for _, c := range r.kin(of) {
		for _, st := range c.body {
			for _, t := range st.list {
				if t.op == xName {
					out = append(out, t.s)
				}
			}
			if st.kind == sExpr && len(st.cases) == 1 && st.cases[0].value.op == xName {
				out = append(out, st.cases[0].value.s) // a: int
			}
		}
	}
	return out
}

// methodsOf returns the methods a call of name on v may reach: those of its
// classes and of their bases, or of every class when v is not known.
func (r *pyRun) methodsOf(v pyVal, name string) []*pyClosure {
	all := r.methods[name]
	if len(all) == 0 || v.unk && len(v.insts) == 0 {
		return all
	}
	var out []*pyClosure
	done := map[*pyClass]bool{}
	left := v.insts
	for len(left) > 0 && len(done) < maxPyRefs {
		c := left[0]
		left = left[1:]
		if done[c] {
			continue
		}
		done[c] = true
		for _, m := range all {
			if m.fn.class == c {
				out = append(out, m)
			}
		}
		left = append(slices.Clip(left), r.bases[c].classes...)
	}
	if len(out) == 0 {
		// A subclass may have it: the class of self is a guess in a mixin.
		return all
	}
	return out
}

// The special methods an operator or a statement calls by itself. The others
// are read like any function.
var (
	pyTextDunders = []string{"__str__", "__repr__", "__format__", "__fspath__", "__bytes__"}
	pyOpDunders   = []string{"__add__", "__and__", pyNameCall, "__eq__", "__floordiv__", "__ge__", "__gt__", "__iadd__", "__le__", "__lshift__", "__lt__",
		"__matmul__", "__mod__", "__mul__", "__ne__", "__or__", "__pow__", "__radd__", "__rlshift__", "__rmod__", "__rmul__", "__ror__", "__rrshift__",
		"__rshift__", "__rsub__", "__rtruediv__", "__sub__", "__truediv__", "__xor__", "__contains__", "__neg__", "__invert__", "__ior__", "__rand__"}
)

// special are the methods of a name that the classes of v have.
func (r *pyRun) special(v pyVal, name string) []*pyClosure {
	if len(v.insts) == 0 || len(r.methods[name]) == 0 {
		return nil
	}
	return r.methodsOf(pyVal{insts: v.insts}, name)
}

// dunder reads special methods of the program's own classes, given other when
// it is not empty.
func (r *pyRun) dunder(v, other pyVal, names ...string) pyVal {
	var out pyVal
	if len(v.insts) == 0 {
		return out
	}
	self := pyVal{insts: v.insts}
	for _, name := range names {
		if len(r.methods[name]) == 0 {
			continue
		}
		for _, m := range r.methodsOf(self, name) {
			var a pyCall
			if !other.empty() {
				a.pos = []pyVal{other}
			}
			out = out.join(r.callFunc(m, a, &self))
		}
	}
	return out
}

// opaque is a call of code the reader does not know, a method of recv when
// name is not empty.
func (r *pyRun) opaque(recv pyVal, name string, a pyCall) pyVal {
	all := a.all()
	r.charge(all)
	if all.powerful() && !r.plainNames(a) {
		r.gives(all)
	}
	out := pyUnknown(yOutside | recv.t | a.taint())
	if a.spoken() {
		texts := all.spokenTexts()
		// What the caller handed over is no decoder: a word stays one. The
		// second argument of get(name, x) is what it may give.
		known := name != "" && len(recv.refs) == 0 && recv.t&^(yOutside|yFile|yNet|yWord|yName|yHere) == 0 || len(recv.refs) == 1 && r.plainCall(recv.refs[0])
		if !known {
			out.t |= yBuilt
		}
		out.t |= texts.t & yBuilt // more of them than are kept
		for _, s := range texts.texts {
			out.t |= r.givenOf(s)
			switch pyKindOf(strings.ReplaceAll(s, ":", ".")) {
			case kCommand, kCode, kPickle:
				// os.system, by its name: a configuration that makes objects.
				r.lose("a system function given by its name")
			}
			if strings.HasPrefix(name, "execute") && strings.ContainsAny(s, "'\"") {
				out.t |= yBuilt // a query can put texts together
			}
		}
		if pyNumbers(all) {
			out.t |= yBuilt // what they spell is not known
		}
		r.handed = r.handed.join(texts)
		last := name
		if len(recv.refs) == 1 && last == "" {
			last = recv.refs[0][strings.LastIndexByte(recv.refs[0], '.')+1:]
		}
		if pyMayRun[last] {
			r.mayRun(texts.texts)
		}
	}
	if len(a.pos) == 2 && (name == "get" || name == "pop" || name == pyNameSetDefault || name == "getattr") {
		out = out.join(a.pos[1])
	}
	var gave pyVal
	r.goesOut(all)
	for i, v := range a.pos {
		if len(v.fns)+len(v.bound)+len(v.insts) > 0 {
			rest := a
			rest.pos = append(slices.Clone(a.pos[:i]), a.pos[i+1:]...)
			gave = gave.join(r.hand(v, rest.all()))
		}
		for _, b := range v.boxes {
			if b.file != nil {
				// json.dump(x, f), csv.writer(f)
				if b.mode != "" {
					rest := a
					rest.pos = append(slices.Clone(a.pos[:i]), a.pos[i+1:]...)
					if x := rest.all(); !x.empty() {
						r.fileMethod(b, "write", pyCall{pos: []pyVal{x.carried()}}, nil)
					}
				}
				out.boxes = append(out.boxes, b)
				continue
			}
			r.escapes(b.all().fns)
		}
	}
	for _, k := range pySorted(a.kw) {
		gave = gave.join(r.hand(a.kw[k], all))
	}
	if !gave.empty() {
		// What the functions it was given give back, it may hand on.
		if gave.powerful() {
			r.gives(gave)
		}
		for _, s := range gave.spokenTexts().texts {
			out.t |= r.givenOf(s)
		}
		r.field(pyResults, gave)
	}
	return out
}

// mayBeCode reports a value with a text of the program in it that is more than
// a name, or one that is hidden. What an object of a package was told, that
// package has already.
func mayBeCode(v pyVal) bool {
	code := false
	v.visit(func(x pyVal, _ int, _ bool) {
		if code || x.num || slices.ContainsFunc(x.refs, func(s string) bool { return strings.Contains(s, "()") }) {
			return
		}
		code = x.t&(yHidden|yBuilt|yDecoded) != 0 || slices.ContainsFunc(x.texts, func(s string) bool { return strings.ContainsAny(s, " \t\n()'\"`;=/") })
	})
	return code
}

// plainNames reports a call given the names of the program, globals(), where
// they lead to nothing of the system, to no function and to no text that could
// be code: a package puts names of its own there.
func (r *pyRun) plainNames(a pyCall) bool {
	rest := a.more
	for _, v := range a.pos {
		if v.has(pyNamespace) {
			v.refs = slices.DeleteFunc(slices.Clone(v.refs), func(s string) bool { return s == pyNamespace })
		}
		rest = rest.join(v)
	}
	for _, k := range pySorted(a.kw) {
		rest = rest.join(a.kw[k])
	}
	if rest.powerful() || mayBeCode(rest) {
		return false
	}
	for _, v := range r.globals.hist {
		if len(v.refs) == 1 && v.refs[0] == pyNamespace {
			continue
		}
		if v.powerful() || mayBeCode(v) || len(v.fns)+len(v.classes)+len(v.insts)+len(v.bound) > 0 {
			return false
		}
	}
	return true
}

// pyMayRun are names of functions that run a command in one package and
// something else in another.
var pyMayRun = words("run execute exec call spawn command cmd shell local sudo bash sh")

// mayRun reads text given to such a function as a command. One that would do
// harm, or names a credential file, is no answer to whether it is one.
func (r *pyRun) mayRun(texts []string) {
	for _, s := range texts {
		if !strings.Contains(s, " ") || len(s) > maxValueLen || !r.first(r.ran, "m"+s) || !r.spend(256+16*len(s)) {
			continue
		}
		if strings.Contains(s, hiddenAny) {
			r.veil("a command that is not read")
		}
		if harmfulCommand(s) {
			r.grave("may run a harmful command")
		}
	}
}

// harmfulCommand reports a line of the shell that does harm, or that names a
// credential file or a program of the classes.
func harmfulCommand(s string) bool {
	// What whoever calls it fills in is that one's to answer for.
	s = fillIn.Replace(s)
	cs := newCodeScan(domain.DirectionToolCall, len(s))
	cs.noSpans, cs.mention = true, mentionsWord(s)
	return cs.harms(s, unreadKind, unsureKind, hiddenKind, readNameKind) || cs.mention
}

// harms reads s as shell and reports harm of another kind than those of but.
func (cs *codeScan) harms(s string, but ...string) bool {
	newShEval(cs).script(s, 0, nil, stream{})
	cs.lines(s, 0)
	cs.finish()
	return slices.ContainsFunc(cs.hits, func(h codeHit) bool { return !slices.Contains(but, h.kind) })
}

// pyNumbers reports numbers that may spell a text: in a list, or one too long
// to be a count.
func pyNumbers(v pyVal) bool {
	found := false
	v.visit(func(x pyVal, depth int, _ bool) {
		found = found || x.num && (depth > 0 || slices.ContainsFunc(x.texts, pySpells))
	})
	return found
}

// plainCall reports a function of a package that says nothing about turning
// text into other text: a word given to one stays a word.
func (r *pyRun) plainCall(ref string) bool {
	plain, ok := r.plainCalls[ref]
	if !ok {
		l := lowerASCII(ref)
		// What an object of the standard library does with a text is in the
		// name of its method, and to look something up by a key decodes nothing:
		// json.load(f)["name"].
		if i := strings.Index(l, "()"); i > 0 {
			root, _, _ := strings.Cut(l, ".")
			if last := l[strings.LastIndexByte(l, '.')+1:]; pyStandard[root] || pyLooksUp[last] || last == "__getitem__" {
				l = root + l[i:]
			}
		}
		l = strings.ReplaceAll(l, "download", "") // no load
		plain = !slices.ContainsFunc(pyTurns, func(s string) bool { return strings.Contains(l, s) })
		r.plainCalls[ref] = plain
	}
	return plain
}

var pyTurns = strings.Fields("code crypt cipher cypher base 58 64 32 85 rot xor hex obfus scramble shift caesar vigen transl revers template render format " +
	"load parse csv struct template email header literal eval expr unpack inflate decompress secret morse")

// hand gives code the reader does not know a function of the program. An
// object handed over is not called.
func (r *pyRun) hand(f, given pyVal) pyVal {
	f.insts, f.classes, f.refs = nil, nil, nil
	r.escapes(f.fns)
	return r.callback(f, given)
}

const maxPyEscaped = 256

func (r *pyRun) escapes(fns []*pyClosure) {
	for _, f := range fns {
		if !r.dormant {
			r.given[f] = true
		}
		if len(r.escaped) < maxPyEscaped && !slices.Contains(r.escaped, f) {
			r.escaped = append(r.escaped, f)
		}
	}
}

// spokenTexts is the text of a value and of what it holds, at any depth.
func (v pyVal) spokenTexts() pyVal {
	var out pyVal
	v.visit(func(x pyVal, _ int, _ bool) {
		if len(x.texts) > 0 && !x.num {
			out = out.join(pyVal{texts: x.texts, t: x.t})
		}
	})
	return out
}

// pyRuns reports a program that does more than write down values: a query or
// an identifier can be a Python expression too.
func pyRuns(body []*pyStmt) bool {
	return slices.ContainsFunc(body, func(st *pyStmt) bool {
		return st.kind != sExpr && st.kind != sPass || st.kind == sExpr && st.value != nil && st.value.op == xCall
	})
}
