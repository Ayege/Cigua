package app

import (
	"path"
	"slices"
	"strconv"
	"strings"
)

// The expressions of a Python program (pyprogram.go): what each may be.

func (r *pyRun) eval(e *pyExpr, sc *pyScope) pyVal {
	if e == nil {
		return pyVal{}
	}
	v := r.value(e, sc)
	r.charge(v)
	for i, b := range v.boxes {
		if !b.kept {
			b.kept = true
			if at := r.settle(e, b); at != b {
				v.boxes = slices.Clone(v.boxes)
				v.boxes[i] = at
			}
		}
	}
	return v
}

// maxPySiteBoxes is how many containers one expression makes that are kept
// apart. After that all it makes are one, which may hold what each held: a
// program ends up with a number of containers its length bounds.
const maxPySiteBoxes = 4

type pySite struct {
	boxes []*pyBox // the first of them
	made  int
	box   *pyBox
}

func (r *pyRun) settle(e *pyExpr, b *pyBox) *pyBox {
	at := r.sites[e]
	if at == nil {
		at = &pySite{}
		r.sites[e] = at
	}
	if late, ok := r.late[e]; ok {
		b.put(late, true)
	}
	if len(at.boxes) < maxPySiteBoxes {
		at.boxes = append(at.boxes, b)
	}
	if at.made++; at.made <= maxPySiteBoxes || b.file != nil {
		return b
	}
	if at.box == nil {
		at.box = b
		return b
	}
	for _, x := range b.items {
		at.box.put(x, true)
	}
	at.box.put(b.any, true)
	for _, k := range pySorted(b.keys) {
		if at.box.keys == nil {
			at.box.keys = map[string]pyVal{}
		}
		at.box.keys[k] = at.box.keys[k].join(b.keys[k])
		at.box.grew(b.keys[k])
	}
	return at.box
}

func (r *pyRun) value(e *pyExpr, sc *pyScope) pyVal {
	if !r.spend(1) {
		return pyUnknown(yOutside)
	}
	if r.depth > maxPyDepth {
		r.ends("too deep")
		return pyUnknown(yOutside)
	}
	r.depth++
	defer func() { r.depth-- }()
	switch e.op {
	case xName:
		return r.lookup(e.s, sc)
	case xNum:
		if n, err := strconv.ParseInt(e.s, 0, 64); err == nil {
			return pyNumberVal(n)
		}
		return pyVal{texts: []string{e.s}, num: true}
	case xStr:
		return pyText(e.s)
	case xBytes:
		return pyVal{texts: []string{e.s}, raw: true}
	case xFormat:
		return r.pieces(e.pieces, sc)
	case xTuple, xList, xSet:
		b := &pyBox{exact: true}
		for _, x := range e.list {
			if x.op == xStar {
				r.extend(b, r.eval(x.a, sc))
				continue
			}
			b.put(r.eval(x, sc), false)
		}
		return pyBoxOf(b)
	case xDict:
		b := &pyBox{keys: map[string]pyVal{}}
		for i, x := range e.list {
			v := r.eval(x, sc)
			if e.keys[i] == nil {
				b.any = b.any.join(v.elem())
				for _, o := range v.boxes {
					for k, y := range o.keys {
						b.keys[k] = y
					}
				}
				continue
			}
			k := r.eval(e.keys[i], sc)
			if s, ok := k.one(); ok && !k.num {
				b.keys[s] = v
			} else {
				b.any = b.any.join(v)
			}
			if len(k.fns)+len(k.refs)+len(k.boxes) > 0 || len(k.texts) > 0 {
				// The keys are read too when the dict is gone through.
				b.any = b.any.join(pyVal{t: k.deep(), refs: k.refs, fns: k.fns, boxes: k.boxes})
			}
		}
		return pyBoxOf(b)
	case xAttr:
		return r.attr(r.eval(e.a, sc), e.s, sc)
	case xIndex:
		return r.index(r.eval(e.a, sc), e.b, sc)
	case xSlice:
		r.evalParts(e, sc)
		return pyVal{}
	case xCall:
		return r.call(e, sc)
	case xBin:
		return r.binary(e.s, r.eval(e.a, sc), r.eval(e.b, sc))
	case xUnary:
		v := r.eval(e.a, sc)
		if n, ok := v.number(); ok && e.s == "-" {
			return pyNumberVal(-n)
		}
		if e.s == "not" {
			return pyVal{}
		}
		return pyUnknown(yOutside | v.t)
	case xBool:
		a := r.eval(e.a, sc)
		r.maybe++
		b := r.eval(e.b, sc)
		r.maybe--
		return a.join(b)
	case xTest:
		v := r.eval(e.a, sc)
		for _, x := range e.list {
			o := r.eval(x, sc)
			r.dunder(v, o, pyOpDunders...)
			r.dunder(o, v, "__contains__", "__eq__")
		}
		return pyVal{}
	case xIf:
		r.eval(e.a, sc)
		r.maybe++
		v := r.eval(e.b, sc).join(r.eval(e.c, sc))
		r.maybe--
		return v
	case xLambda:
		for i := range e.fn.params {
			if d := e.fn.params[i].def; d != nil {
				r.eval(d, sc)
			}
		}
		return pyVal{fns: []*pyClosure{r.closure(e.fn, sc)}}
	case xComp:
		return r.comprehension(e, sc)
	case xStar, xAwait:
		return r.eval(e.a, sc)
	case xYield:
		v := r.eval(e.a, sc)
		for _, l := range r.loops[r.floor:] {
			l.leaves = true
		}
		sc.yield = true
		sc.ret = sc.ret.join(pyBoxOf(&pyBox{any: v})).join(v)
		return r.fields[pySent].join(pyUnknown(yOutside))
	case xWalrus:
		v := r.eval(e.a, sc)
		r.set(sc, e.s, v)
		return v
	}
	return pyVal{}
}

// pySent holds what the program sends to its generators, for their yield.
const pySent = "yield"

// evalParts reads the parts of an expression whose own value is not asked.
func (r *pyRun) evalParts(e *pyExpr, sc *pyScope) {
	for _, x := range append([]*pyExpr{e.a, e.b, e.c}, e.list...) {
		if x != nil {
			r.eval(x, sc)
		}
	}
}

// pieces puts an f-string together.
func (r *pyRun) pieces(list []pyPiece, sc *pyScope) pyVal {
	out := pyText("")
	for _, p := range list {
		if p.v == nil {
			out = pyConcat(out, pyText(p.text))
			continue
		}
		v := r.eval(p.v, sc)
		if len(p.format) > 0 {
			f, ok := r.pieces(p.format, sc).one()
			if v.spoken() && !v.num || !ok || strings.HasSuffix(f, "c") {
				v = pyUnknown(v.deep() | yHidden) // a format can cut and pad
			}
		}
		if p.repr {
			v = pyConcat(pyConcat(pyText("'"), r.str(v)), pyText("'"))
		}
		out = pyConcat(out, r.str(v))
	}
	return out
}

// str is str(v): the text of a value.
func (r *pyRun) str(v pyVal) pyVal {
	if len(v.texts) > 0 && !v.unk {
		return pyVal{texts: v.texts, t: v.deep()}
	}
	out := pyVal{unk: true, t: v.deep(), texts: v.texts}
	if len(v.insts) > 0 {
		if got := r.dunder(v, pyVal{}, pyTextDunders...); !got.empty() {
			if len(v.texts) == 0 && !v.unk && len(got.texts) > 0 {
				return pyVal{unk: got.unk, texts: got.texts, t: got.deep()}
			}
			out = out.join(pyVal{unk: true, texts: got.texts, t: got.deep()})
		}
	}
	if len(v.boxes) > 0 && v.spoken() {
		out.t |= yBuilt
	}
	if out.t == 0 {
		out.t = yOutside
	}
	return out
}

// pyConcat is one text after another, for every pair of possibilities.
func pyConcat(a, b pyVal) pyVal {
	out := pyVal{t: a.t | b.t, raw: a.raw && b.raw}
	x, y := a.written(), b.written()
	if len(x)*len(y) > maxPyPairs && len(x)*len(y) > max(len(x), len(y)) {
		out.unk, out.t = true, out.t|yBuilt
		if all := pyPaired(x, y, func(s, u string) string { return s + u }); all != nil {
			out.t = a.t | b.t | pyAnyOf(all)
		}
		return out
	}
	for _, s := range x {
		for _, u := range y {
			if len(s)+len(u) > maxValueLen {
				out.unk, out.t = true, out.t|yHidden
				continue
			}
			// Two unknown parts side by side are one.
			if u == outsideAny && strings.HasSuffix(s, outsideAny) {
				u = ""
			}
			if j := s + u; !slices.Contains(out.texts, j) {
				out.texts = append(out.texts, j)
			}
		}
	}
	return out
}

// pyPaired are the texts of two values put together, every one with every one.
// nil when a text is long.
func pyPaired(x, y []string, f func(s, u string) string) []string {
	out := make([]string, 0, len(x)*len(y))
	for _, s := range x {
		for _, u := range y {
			if len(s)+len(u) > 256 || strings.Contains(s+u, hiddenAny) {
				return nil
			}
			out = append(out, f(s, u))
		}
	}
	return out
}

func (r *pyRun) binary(op string, a, b pyVal) pyVal {
	if x := r.dunder(a, b, pyOpDunders...).join(r.dunder(b, a, pyOpDunders...)); !x.empty() {
		return x.join(pyUnknown(yOutside))
	}
	if m, ok := a.number(); ok {
		if n, ok := b.number(); ok {
			if v, ok := pyCompute(op, m, n); ok {
				return pyNumberVal(v)
			}
			return pyUnknown(yBuilt)
		}
	}
	if nowhere(a) && (len(b.texts) > 0 && !b.num || mayBeCode(b)) || nowhere(b) && (len(a.texts) > 0 && !a.num || mayBeCode(a)) {
		r.nobodysText(op, append(slices.Clip(a.texts), b.texts...))
	}
	switch op {
	case "+":
		if len(a.boxes) > 0 && len(b.boxes) > 0 {
			x := &pyBox{exact: true}
			r.extend(x, a)
			r.extend(x, b)
			return pyBoxOf(x)
		}
		if a.num && b.num || len(a.texts)+len(b.texts) == 0 {
			return pyUnknown(a.deep() | b.deep() | yOutside)
		}
		if out := pyConcat(r.str(a), r.str(b)); len(a.boxes)+len(b.boxes) == 0 {
			r.spend(len(out.texts))
			return out
		}
	case "%":
		if len(a.texts) > 0 && !a.num {
			return r.percent(a, b)
		}
	case "/", "//":
		if a.has(pyPath) || b.has(pyPath) {
			return r.joinPath([]pyVal{a, b})
		}
	case "*":
		s, ok := a.one()
		n, ok2 := b.number()
		if !ok || a.num {
			s, ok = b.one()
			n, ok2 = a.number()
		}
		if ok && ok2 && n >= 0 && n < 4096 && int(n)*len(s) <= 4096 && r.spend(int(n)*len(s)/16) {
			return pyVal{texts: []string{strings.Repeat(s, int(n))}, raw: a.raw || b.raw}
		}
		if len(a.boxes)+len(b.boxes) > 0 {
			return pyBoxOf(&pyBox{any: a.elem().join(b.elem())})
		}
	case "^":
		// The usual way to hide a text: a list of numbers and a key.
		return pyUnknown(yHidden | a.t | b.t)
	case "|", "&", "-":
		if len(a.boxes)+len(b.boxes) > 0 {
			return pyBoxOf(&pyBox{any: a.elem().join(b.elem())})
		}
		if len(a.refs)+len(b.refs)+len(a.classes)+len(b.classes) > 0 {
			return pyUnknown(yOutside) // int | None
		}
	}
	return a.carried().join(b.carried()).join(pyUnknown(yOutside))
}

func pyCompute(op string, a, b int64) (int64, bool) {
	const big = 1 << 31
	if a > big || a < -big || b > big || b < -big {
		return 0, false
	}
	switch op {
	case "+":
		return a + b, true
	case "-":
		return a - b, true
	case "*":
		return a * b, true
	case "^":
		return a ^ b, true
	case "&":
		return a & b, true
	case "|":
		return a | b, true
	case "%":
		if b != 0 {
			return ((a % b) + b) % b, true
		}
	case "//":
		if b > 0 && a >= 0 {
			return a / b, true
		}
	case ">>":
		if b >= 0 && b < 63 {
			return a >> b, true
		}
	case "<<":
		if b >= 0 && b < 31 {
			return a << b, true
		}
	}
	return 0, false
}

// percent is a % b on a text: %s and %d each take a value, as text.
func (r *pyRun) percent(a, b pyVal) pyVal {
	f, ok := a.one()
	args, exact := b.elems()
	if len(b.boxes) == 0 {
		args, exact = []pyVal{b}, true
	}
	if !ok || !exact {
		out := a.carried().join(b.carried())
		out.t |= yOutside
		return pyVal{unk: true, t: out.t}
	}
	out := pyText("")
	for {
		i := strings.IndexByte(f, '%')
		if i < 0 || i+1 >= len(f) {
			return pyConcat(out, pyText(f))
		}
		out = pyConcat(out, pyText(f[:i]))
		f = f[i+1:]
		switch {
		case f[0] == '%':
			out, f = pyConcat(out, pyText("%")), f[1:]
		case (f[0] == 's' || f[0] == 'd') && len(args) > 0:
			out, args, f = pyConcat(out, r.str(args[0])), args[1:], f[1:]
		default:
			n := strings.IndexAny(f, "diouxXeEfFgGcrsa")
			if n < 0 {
				return pyConcat(out, pyUnknown(b.deep()|yHidden))
			}
			t := b.deep() | yOutside
			if b.spoken() || f[n] == 'c' {
				t |= yHidden
			}
			out, f = pyConcat(out, pyUnknown(t)), f[n+1:]
			if len(args) > 0 {
				args = args[1:]
			}
		}
	}
}

// format is a.format(...).
func (r *pyRun) format(f string, a pyCall) pyVal {
	out := pyText("")
	next := 0
	for {
		i := strings.IndexAny(f, "{}")
		if i < 0 {
			return pyConcat(out, pyText(f))
		}
		if i+1 < len(f) && f[i+1] == f[i] {
			out, f = pyConcat(out, pyText(f[:i+1])), f[i+2:]
			continue
		}
		end := strings.IndexByte(f[i:], '}')
		if end < 1 {
			return pyConcat(out, pyUnknown(yHidden))
		}
		out = pyConcat(out, pyText(f[:i]))
		field := f[i+1 : i+end]
		f = f[i+end+1:]
		var v pyVal
		switch n, err := strconv.Atoi(field); {
		case field == "":
			v = a.arg(next)
			next++
		case err == nil:
			v = a.arg(n)
		case !strings.ContainsAny(field, ".[:!{"):
			v = a.arg(-1, field)
		default:
			t := a.taint() | yOutside
			for _, s := range a.all().elem().spokenTexts().texts {
				t |= r.givenOf(s)
			}
			if a.spoken() || strings.HasSuffix(field, "c") || strings.Contains(field, "{") {
				t |= yHidden
			}
			if strings.ContainsAny(field, ".[") && strings.Contains(field, "__") {
				r.veil(pyInternals)
			}
			v = pyUnknown(t)
		}
		out = pyConcat(out, r.str(v))
	}
}

func (r *pyRun) comprehension(e *pyExpr, sc *pyScope) pyVal {
	in := &pyScope{up: sc, vars: map[string]pyVal{}, out: map[string]bool{}}
	b := &pyBox{}
	one := func() {
		v := r.eval(e.a, in)
		if e.s != pyNameDict {
			b.put(v, r.maybe > 0)
			return
		}
		x := r.eval(e.b, in)
		if k, ok := v.one(); ok && !v.num && r.maybe == 0 {
			b.keys[k] = x
			return
		}
		b.any = b.any.join(x).join(pyVal{t: v.deep(), refs: v.refs, fns: v.fns})
	}
	if e.s == pyNameDict {
		b.keys = map[string]pyVal{}
	}
	c := e.comps[0]
	src := r.eval(c.iter, sc)
	if len(src.insts) > 0 {
		src = src.join(r.iterated(src))
	}
	saveMaybe := r.maybe
	defer func() { r.maybe = saveMaybe }()
	if items, ok := src.elems(); ok && len(e.comps) == 1 && len(c.conds) == 0 && r.left > 16*len(items) {
		r.maybe = 0
		b.exact = e.s != pyNameDict
		for _, x := range items {
			r.assign(c.target, x, in)
			one()
		}
		return pyBoxOf(b)
	}
	r.maybe++
	for i, c := range e.comps {
		if i > 0 {
			src = r.eval(c.iter, in)
		}
		r.assign(c.target, r.each(src), in)
		for _, x := range c.conds {
			r.eval(x, in)
		}
	}
	one()
	return pyBoxOf(b)
}

// pyInnerNames are attributes that lead from any object into the interpreter.
var pyInnerNames = words("__globals__ __builtins__ __subclasses__ __closure__ __getattribute__ __loader__ __spec__ __dict__ __import__ " +
	"__defaults__ __kwdefaults__ f_globals f_builtins f_locals gi_frame cr_frame ag_frame tb_frame func_globals func_code")

// called is the name or the text of a function or a class.
func (v pyVal) called(name string) pyVal {
	out := pyUnknown(yOutside | yHere)
	add := func(s string, body []*pyStmt) {
		if name == "__doc__" {
			out = out.join(pyDocOf(body))
		} else {
			out = out.join(pyText(s))
		}
	}
	for _, c := range v.fns {
		add(c.fn.name, c.fn.body)
	}
	for _, c := range append(slices.Clip(v.classes), v.insts...) {
		add(c.name, c.body)
	}
	return out
}

func (r *pyRun) attr(v pyVal, name string, sc *pyScope) pyVal {
	if v.empty() && !pyInnerNames[name] {
		return pyUnknown(yOutside)
	}
	if name == "__name__" || name == "__doc__" || name == "__module__" || name == "__qualname__" {
		return v.called(name)
	}
	if name == pyNameVars {
		if v.has(pyParsed) {
			return pyBoxOf(r.options)
		}
		// The names of a module or an object, by text.
		out := v
		out.bound = nil
		return out.join(pyRef(pyVars))
	}
	switch {
	case pyInnerNames[name] || name == "__self__" && len(v.refs) > 0:
		return pyUnknown(v.t | yInner)
	case name == "__code__" || name == "f_code" || name == "__reduce__" || name == "__reduce_ex__":
		return pyUnknown(yOutside | yHidden)
	case name == "f_lineno" || name == "f_lasti":
		return pyUnknown(yOutside)
	case name == "__func__" || name == "__wrapped__":
		return v
	}
	if len(v.refs) == 1 && v.refs[0] == pyParsed && len(v.insts) == 0 {
		return r.option(name)
	}
	if (name == "_defaults" || name == "defaults") && r.parses(v) != "" {
		return pyBoxOf(r.options)
	}
	var out pyVal
	for _, ref := range v.refs {
		if ref == pyMain {
			out = out.join(r.lookup(name, r.globals))
			continue
		}
		got := r.tells(ref, r.member(ref, name))
		if ref == pyParsed {
			got = r.option(name)
		}
		if strings.Contains(ref, "()") && pyKindOf(ref) == kNet {
			got.t |= r.echo(name)
			got.unk = got.unk || r.echo(name) != 0
		}
		if root, _, _ := strings.Cut(ref, "."); pyQuietPackages[root] && strings.Contains(ref, "()") {
			// A pattern, the name of a thread or of a logger.
			for _, s := range r.toldTo(ref).texts {
				got.t |= r.givenOf(s)
			}
		}
		out = out.join(got)
	}
	if name == "value" && v.powerful() {
		out = out.join(v) // of an enumeration
	}
	if v.has(pyPath) && len(v.texts)+btoi(v.unk) > 0 {
		if p, ok := r.pathAttr(v, name); ok {
			return p
		}
	}
	if len(v.insts)+len(v.classes) > 0 || v.unk || len(v.texts)+len(v.boxes)+len(v.fns) > 0 {
		self := v
		for _, m := range r.methodsOf(v, name) {
			if r.props[m.fn] && len(v.insts)+btoi(v.unk) > 0 {
				out = out.join(r.callFunc(m, pyCall{}, &self))
			}
		}
		if f, ok := r.fields[name]; ok {
			out = out.join(f)
		}
		out = out.join(r.fields[pyAnyField])
		out = out.join(r.dunder(out, pyUnknown(yOutside), "__get__"))
		if len(v.insts) > 0 && len(r.methods[name]) == 0 {
			out = out.join(r.dunder(v, pyText(name), "__getattr__", "__getattribute__"))
		}
		if len(v.classes) > 0 && len(r.methods[name]) == 0 && r.reclassed {
			out = out.join(r.dunder(pyVal{insts: v.classes}, pyText(name), "__getattr__", "__getattribute__")) // of what made the class
		}
		if len(v.texts)+len(v.boxes)+len(v.fns)+len(v.insts)+len(v.classes)+len(v.refs) > 0 || pyLikely[name] != "" || len(r.methods[name]) > 0 {
			b := v
			if name != pyNameCall {
				b.bound = nil // a method of a method: what it is of is not kept
			}
			out = out.join(pyVal{bound: []pyBound{{&b, name}}})
		}
		if name == "args" && len(v.texts) > 0 {
			out = out.join(pyBoxOf(&pyBox{any: pyVal{texts: v.texts, t: v.t}})) // of an exception
		}
		if name == "value" || name == "_value_" {
			out = out.join(pyVal{texts: v.texts, t: v.t, num: v.num, boxes: v.boxes, refs: v.refs, fns: v.fns, classes: v.classes}) // of an enumeration
		}
		if v.unk {
			out.unk, out.t = true, out.t|v.t|yOutside
		} else if len(v.insts)+len(v.classes) > 0 && out.t == 0 {
			out.t |= yOutside
		}
	}
	return out
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (r *pyRun) index(v pyVal, e *pyExpr, sc *pyScope) pyVal {
	if e.op == xSlice {
		return r.slice(v, e, sc)
	}
	key := r.eval(e, sc)
	out := r.dunder(v, key, "__getitem__", "__missing__", "__class_getitem__")
	if len(v.classes) > 0 {
		out = out.join(r.dunder(pyVal{insts: v.classes}, key, "__class_getitem__", "__getitem__")) // and of what made the class
	}
	if v.has(pyEnviron) {
		out = out.join(r.environ(key))
	}
	if k, ok := key.one(); ok && v.t&yInner != 0 && pyOwnNames[k] {
		return pyUnknown(yOutside | yHere)
	}
	if v.has("sys.modules") {
		out = out.join(r.importByName(key))
	}
	if v.has(pyNamespace) || v.has(pyVars) {
		if k, ok := key.one(); !ok {
			out = out.join(r.anyName(v, key))
		} else if v.has(pyNamespace) {
			out = out.join(r.lookup(k, sc))
		} else {
			w := v
			w.refs = slices.DeleteFunc(slices.Clone(v.refs), func(s string) bool { return s == pyVars })
			out = out.join(r.attr(w, k, sc))
		}
	}
	n, isNum := key.number()
	k, known := key.one()
	if nowhere(v) && mayBeCode(key) {
		r.nobodysText("", key.texts)
	}
	if len(v.classes) > 0 && !isNum {
		if known {
			out = out.join(r.fields[k]) // of an enumeration
		} else {
			out = out.join(pyUnknown(yHidden))
		}
	}
	for _, b := range v.boxes {
		switch {
		case isNum && b == r.argv:
			out = out.join(b.itemFrom(n))
		case isNum && b.exact && int(n) < len(b.items) && int(n) >= -len(b.items) && len(b.keys) == 0:
			out = out.join(b.items[(int(n)+len(b.items))%len(b.items)])
		case known && !isNum && b.keys != nil:
			if x, ok := b.keys[k]; ok {
				out = out.join(x)
			}
			out = out.join(b.any)
		default:
			out = out.join(b.all())
		}
	}
	for _, s := range v.texts {
		c := []rune(s)
		if isNum && int(n) < len(c) && int(n) >= -len(c) && !strings.ContainsAny(s, unknownMarks) && r.spend(len(c)/64) {
			x := c[(int(n)+len(c))%len(c)]
			if v.raw {
				out = out.join(pyNumberVal(int64(x)))
			} else {
				out = out.join(pyText(string(x)))
			}
			continue
		}
		out = out.join(pyUnknown(v.t | key.t | yHidden))
	}
	if v.unk || len(v.insts) > 0 {
		out = out.join(r.itemOf(v, key)).join(pyUnknown(v.t | yOutside | v.picked(known)))
	}
	for _, ref := range v.refs {
		if strings.HasSuffix(ref, "()") && ref != pyVars && ref != pyNamespace {
			out = out.join(r.library(ref+".__getitem__", pyCall{pos: []pyVal{key}}, sc))
		}
	}
	if out.empty() {
		if known && len(v.refs) > 0 {
			return pyUnknown(yOutside | v.t | yHidden)
		}
		return pyUnknown(yOutside | v.t | yHere)
	}
	return out
}

// The values the program puts into containers it does not know, for all of them
// together: under a key, under any, and all of both.
const (
	pyAnyKey  = "[?]"
	pyAnyItem = "[]"
)

// item is base[key] = v for a container the reader does not know.
func (r *pyRun) item(base, key, v pyVal) {
	r.field(pyAnyItem, v)
	name := pyAnyKey
	if k, ok := key.one(); ok && !key.num && len(base.refs)+len(base.insts) == 0 {
		name = "[" + lowerASCII(k) + "]"
	}
	r.field(name, v)
}

// itemOf is what the program put under key in a container that may be base.
func (r *pyRun) itemOf(base, key pyVal) pyVal {
	if k, ok := key.one(); ok && !key.num && len(base.refs)+len(base.insts) == 0 {
		return r.fields["["+lowerASCII(k)+"]"].join(r.fields[pyAnyKey])
	}
	return r.fields[pyAnyItem]
}

// each is what a loop over v gives.
func (r *pyRun) each(v pyVal) pyVal {
	if v.unk && !r.alone {
		return v.elem().join(r.fields[pyAnyItem])
	}
	return v.elem()
}

// picked is the taint of a part the program picks: a part of what whoever
// wrote the program knows may spell anything.
func (v pyVal) picked(known bool) pyTaint {
	if known && v.t&yHere != 0 && !v.has(pyEnviron) {
		return yHidden
	}
	if v.t&yWord != 0 && v.unk {
		return yBuilt // the words may read as others when they are cut
	}
	return 0
}

func (r *pyRun) slice(v pyVal, e *pyExpr, sc *pyScope) pyVal {
	var at [3]pyVal
	for i, x := range []*pyExpr{e.a, e.b, e.c} {
		at[i] = r.eval(x, sc)
	}
	if len(v.texts) > 1 && len(v.texts) <= maxPyTexts && !v.num {
		// Each of the texts it may be, and what is not known.
		var out pyVal
		for _, s := range v.texts {
			out = out.join(r.sliced(pyVal{texts: []string{s}, raw: v.raw, t: v.t}, e, at))
		}
		if rest := v; v.unk || len(v.boxes) > 0 {
			rest.texts = nil
			out = out.join(r.sliced(rest, e, at))
		}
		return out
	}
	return r.sliced(v, e, at)
}

func (r *pyRun) sliced(v pyVal, e *pyExpr, at [3]pyVal) pyVal {
	s, ok := v.one()
	c := []rune(s)
	bound := func(i, missing int) int {
		if []*pyExpr{e.a, e.b, e.c}[i] == nil || at[i].empty() {
			return missing
		}
		n, known := at[i].number()
		ok = ok && known
		if n < 0 {
			n += int64(len(c))
		}
		return int(max(0, min(n, int64(len(c)))))
	}
	if ok && r.spend(len(c)/16) {
		step := int64(1)
		if e.c != nil && !at[2].empty() {
			n, known := at[2].number()
			step, ok = n, ok && known && n != 0
		}
		var out []rune
		if step > 0 {
			from, to := bound(0, 0), bound(1, len(c))
			for i := from; ok && i < to; i += int(min(step, int64(len(c)+1))) {
				out = append(out, c[i])
			}
		} else if e.a == nil && e.b == nil {
			for i := len(c) - 1; ok && i >= 0; i += int(max(step, int64(-len(c)-1))) {
				out = append(out, c[i])
			}
		} else {
			ok = false
		}
		if ok {
			return pyVal{texts: []string{string(out)}, raw: v.raw, t: v.t}
		}
	}
	if len(v.texts) > 0 {
		return pyUnknown(v.t | at[0].t | at[1].t | yHidden)
	}
	var out pyVal
	if len(v.boxes) > 0 {
		out = pyBoxOf(&pyBox{any: v.elem()})
	}
	if n, ok := at[0].number(); ok && e.c == nil && len(v.boxes) == 1 && v.boxes[0] == r.argv && !v.unk {
		out = pyBoxOf(&pyBox{any: r.argv.itemFrom(n)}) // sys.argv[1:]
	}
	if v.unk || out.empty() {
		out = out.join(pyUnknown(v.t | yOutside | v.picked(true)))
	}
	return out
}

func (r *pyRun) call(e *pyExpr, sc *pyScope) pyVal {
	var recv, f pyVal
	name := ""
	if e.a.op == xAttr {
		recv, name = r.eval(e.a.a, sc), e.a.s
	} else {
		f = r.eval(e.a, sc)
	}
	var a pyCall
	for _, x := range e.args {
		v := r.eval(x.v, sc)
		switch {
		case x.name != "":
			if a.kw == nil {
				a.kw = map[string]pyVal{}
			}
			a.kw[x.name] = v
		case x.star == 1:
			if items, ok := v.elems(); ok && a.more.empty() {
				a.pos = append(a.pos, items...)
			} else {
				a.more = a.more.join(v.elem())
			}
		case x.star == 2:
			for _, b := range v.boxes {
				for k, y := range b.keys {
					if a.kw == nil {
						a.kw = map[string]pyVal{}
					}
					a.kw[k] = y
				}
				a.more = a.more.join(b.any)
			}
			if len(v.boxes) == 0 {
				a.more = a.more.join(v.elem())
			}
		default:
			a.pos = append(a.pos, v)
		}
	}
	if name != "" {
		if x := e.a.a; x.op == xCall && x.a.op == xName && x.a.s == pyNameSuper && r.within != nil && !r.reclassed {
			if c := r.inClass(); c != nil && slices.ContainsFunc(r.bases[c].refs, pyForeign) {
				r.reaches("", a) // the class of a package
			}
			if self, own, ok := r.above(name); ok {
				recv.insts = self
				return r.send(recv, name, a, sc, own, true)
			}
		}
		return r.method(recv, name, a, sc)
	}
	if e.a.op == xName && e.a.s == pyNameSuper {
		return r.super(sc)
	}
	if f.has("builtins.locals") || f.has("builtins.globals") || f.has("builtins.vars") && len(a.pos) == 0 {
		return pyRef(pyNamespace)
	}
	return r.invoke(f, a, sc)
}

// super is the object as its bases see it.
func (r *pyRun) super(sc *pyScope) pyVal {
	out := pyVal{unk: true, t: yOutside}
	for i := len(r.within) - 1; i >= 0; i-- {
		if c := r.within[i].class; c != nil {
			b := r.bases[c]
			out.insts = b.classes
			for _, ref := range b.refs {
				if r.known(ref) {
					out.refs = append(out.refs, ref+"()")
				}
			}
			if m := r.parses(pyVal{insts: []*pyClass{c}}); m != "" {
				out.refs = append(out.refs, m+".()")
			}
			if len(b.classes) > 0 && !b.unk && len(out.refs) == 0 {
				out.unk = false
			}
			break
		}
	}
	return out
}

// inClass is the class of the method being read, nil outside of one.
func (r *pyRun) inClass() *pyClass {
	for i := len(r.within) - 1; i >= 0; i-- {
		if c := r.within[i].class; c != nil {
			return c
		}
	}
	return nil
}

// above finds the methods super().name may reach from the method being read:
// those of the classes its own is made from, and of what stands beside it in a
// class made from both. self is what the object may be.
func (r *pyRun) above(name string) (self []*pyClass, own []*pyClosure, ok bool) {
	c := r.inClass()
	if c == nil {
		return nil, nil, false
	}
	self = []*pyClass{c}
	reach := r.kin(self)
	for _, d := range r.classes {
		if kin := r.kin([]*pyClass{d}); d != c && slices.Contains(kin, c) {
			self = append(self, d)
			reach = append(reach, kin...)
		}
	}
	for _, d := range reach {
		if b := r.bases[d]; b.unk || b.many || b.lost || len(b.boxes)+len(b.insts)+len(b.fns)+len(b.bound) > 0 {
			return nil, nil, false // made from a class the reader does not know
		}
	}
	for _, m := range r.methods[name] {
		if slices.Contains(reach, m.fn.class) && !slices.Contains(self, m.fn.class) {
			own = append(own, m)
		}
	}
	return self, own, true
}

// method is recv.name(a).
func (r *pyRun) method(recv pyVal, name string, a pyCall, sc *pyScope) pyVal {
	return r.send(recv, name, a, sc, nil, false)
}

// send is recv.name(a). The methods of the program it may reach are own when
// they are known (above).
func (r *pyRun) send(recv pyVal, name string, a pyCall, sc *pyScope, own []*pyClosure, known bool) pyVal {
	if !r.spend(2) || r.depth > maxPyDepth {
		return pyUnknown(yOutside)
	}
	r.depth++
	defer func() { r.depth-- }()
	if pyInnerNames[name] {
		return pyUnknown(recv.t | yInner)
	}
	if recv.empty() {
		return r.opaque(recv, name, a)
	}
	r.lives(recv.classes, false)
	if recv.has(pyMain) {
		return r.invoke(r.lookup(name, r.globals), a, sc)
	}
	if name == "send" || name == "asend" {
		r.field(pySent, a.arg(0))
	}
	if recv.t&yInner != 0 {
		if k, ok := a.arg(0).one(); ok && name == "get" && pyOwnNames[k] {
			return pyUnknown(yOutside | yHere).join(a.arg(1))
		}
		r.veil(pyInternals)
	}
	var out pyVal
	if name == "__init__" || name == pyNameCall {
		// Popen.__init__(self, cmd), os.system.__call__(cmd).
		x := recv
		x.unk, x.bound = false, nil
		for i, ref := range x.refs {
			x.refs = slices.Clone(x.refs)
			x.refs[i] = strings.TrimSuffix(ref, "()")
		}
		if len(x.refs) > 0 || name == pyNameCall && len(x.fns) > 0 {
			return r.invoke(pyVal{refs: x.refs, fns: x.fns}, a, sc)
		}
	}
	if pyDescribes[name] {
		r.describes(name, a, sc)
	}
	if module := r.parses(recv); module != "" && strings.HasPrefix(name, "parse_") && strings.HasSuffix(name, "_args") && len(r.special(recv, name)) == 0 {
		return r.parsed(module, name, a)
	}
	if recv.has(pyEnviron) || recv.has(pyNamespace) || recv.has(pyVars) || recv.has("sys.modules") {
		return r.mapping(recv, name, a, sc)
	}
	if recv.has(pyPath) && len(recv.texts)+btoi(recv.unk) > 0 {
		if v, ok := r.pathMethod(recv, name, a, sc); ok {
			return v
		}
	}
	for _, ref := range recv.refs {
		if ref == pyParsed {
			out = out.join(r.invoke(r.option(name), a, sc))
			continue
		}
		if f := r.fields[ref+"."+name]; !f.empty() && !strings.Contains(ref, "()") {
			out = out.join(r.invoke(f, a, sc)) // the program put it there
		}
		f := r.attrOf(ref, name)
		if len(f.refs) == 0 {
			out = out.join(f)
			continue
		}
		for _, x := range f.refs {
			if pyModule(x) != x {
				x = pyModule(x)
			}
			// What an object of a library holds travels with it.
			got := r.library(x, a, sc)
			got.t |= recv.t &^ yBuilt
			out = out.join(got)
		}
	}
	if len(recv.texts) > 0 {
		out = out.join(r.textMethod(recv, name, a, sc))
	}
	for _, b := range recv.boxes {
		if b.file != nil {
			out = out.join(r.fileMethod(b, name, a, sc))
			continue
		}
		out = out.join(r.boxMethod(b, name, a, sc))
	}
	for _, c := range recv.fns {
		if pyRunsLater[name] || strings.HasPrefix(name, "apply") {
			out = out.join(r.callFunc(c, pyCall{more: a.all().join(a.all().elem())}, nil))
		}
	}
	if len(recv.insts)+len(recv.classes) > 0 || recv.unk {
		self := recv
		found := r.methodsOf(pyVal{unk: recv.unk, insts: append(slices.Clip(recv.insts), recv.classes...)}, name)
		if known {
			found = own
		} else if len(recv.insts)+len(recv.classes) == 0 && r.plain(a) {
			// Read with arguments nobody knows in any case.
			for _, m := range found {
				out = out.join(r.gave[m.fn])
			}
			found = nil
		}
		for _, m := range found {
			if len(recv.classes) > 0 && len(recv.insts) == 0 && !r.classMethod(m.fn) {
				out = out.join(r.callFunc(m, a, nil))
				continue
			}
			if r.staticMethod(m.fn) {
				out = out.join(r.callFunc(m, a, nil))
				continue
			}
			out = out.join(r.callFunc(m, a, &self))
		}
		if f, ok := r.fields[name]; ok && !r.calling[name] {
			// A field may hold a method of its own name.
			r.calling[name] = true
			out = out.join(r.once(f, a, sc))
			delete(r.calling, name)
		}
		for _, c := range recv.insts {
			for _, ref := range r.bases[c].refs {
				if r.known(ref) {
					out = out.join(r.library(ref+"()."+name, a, sc))
				}
			}
		}
	}
	if recv.unk {
		// os.system by any road: an object the reader does not know with a
		// method of this name, given text the program wrote.
		if like := pyLikely[name]; like != "" && a.spoken() {
			out = out.join(r.library(like, a, sc))
		}
		if pyTextChanges[name] && len(recv.refs) == 0 && recv.t&yHere == 0 {
			// Text from outside, changed: what is put in is not the whole.
			got := pyUnknown(yOutside | recv.t | a.taint())
			if recv.t&yWord != 0 && (len(a.pos)+len(a.kw) > 0 || !a.more.empty()) && name != pyNameEncode && name != "decode" && name != pyNameJoin {
				got.t |= yBuilt // cut where the program says
			}
			if name == "split" || name == "rsplit" || name == pyNameSplitLines || name == "partition" || name == "rpartition" {
				return out.join(pyBoxOf(&pyBox{any: got}))
			}
			if name == pyNameJoin {
				return out.join(r.joinText(got, a.arg(0)))
			}
			return out.join(got)
		}
		switch name {
		case pyNameSetDefault, "put", "__setitem__":
			rest := a
			rest.pos = a.pos[min(1, len(a.pos)):]
			r.item(recv, a.arg(0), rest.all())
			if name == "put" && !r.alone {
				r.item(recv, pyVal{}, a.arg(0)) // into a queue
			}
		case "update":
			for _, k := range pySorted(a.kw) {
				r.item(recv, pyText(k), a.kw[k])
			}
			for _, b := range a.arg(0).boxes {
				for _, k := range pySorted(b.keys) {
					r.item(recv, pyText(k), b.keys[k])
				}
				if rest := b.any.join((&pyBox{items: b.items}).all()); !rest.empty() {
					r.item(recv, pyVal{}, rest.join(rest.elem()))
				}
			}
		case "append", "appendleft", "add", "put_nowait", "push", "insert", "extend", "extendleft":
			// What a caller outside the program hands in, only it knows: there
			// the lists of all functions would run into one.
			if !r.alone {
				r.item(recv, pyVal{}, a.all().join(a.all().elem()))
			}
		case "popleft", "get_nowait":
			out = out.join(r.fields[pyAnyItem])
		case "pop", "get":
			if len(a.pos) == 0 {
				out = out.join(r.fields[pyAnyItem])
			}
		case "values", "items", "popitem":
			if len(a.pos) == 0 {
				out = out.join(pyBoxOf(&pyBox{any: pyList(pyUnknown(yOutside|recv.t), r.fields[pyAnyItem]).join(r.fields[pyAnyItem])}))
			}
		}
		if pyLooksUp[name] && len(recv.refs)+len(recv.bound) == 0 && recv.t&yHere == 0 && len(a.pos) > 0 && !a.all().powerful() {
			// By a key, like x[key]: what it gives is what the caller put there,
			// or what the program gives besides.
			rest := a
			rest.pos = a.pos[1:]
			return out.join(rest.all()).join(r.itemOf(recv, a.pos[0])).join(pyUnknown(yOutside | recv.t | a.pos[0].t))
		}
		if !talks(recv) { // what a connection gives is the answer, not what was asked
			out = out.join(r.opaque(pyVal{t: recv.t}, name, a))
		}
	}
	if out.empty() {
		return pyUnknown(yOutside | recv.t | a.taint())
	}
	return out
}

// pyLooksUp are the methods that take a key and give what is under it.
var pyLooksUp = words("get pop setdefault getlist get_all getheader get_header getfirst")

// pyTextChanges are the methods of a text that give a text made of it.
var pyTextChanges = words("strip lstrip rstrip lower upper title capitalize casefold split rsplit splitlines partition rpartition replace encode decode join " +
	"removeprefix removesuffix zfill ljust rjust center expandtabs swapcase")

// plain reports arguments that say no more than that they come from outside.
func (r *pyRun) plain(a pyCall) bool {
	all := a.all()
	return a.taint()&^yOutside == 0 && !a.spoken() && !all.powerful() && len(all.fns)+len(all.bound) == 0
}

// pyRunsLater are the methods of a function that some library gave it, which
// run it with their arguments.
var pyRunsLater = words("delay submit starmap map remote spawn call run send_with_options enqueue")

// pyLikely are the names of methods that are read as the function of the
// system they are called after, on an object the reader does not know.
var pyLikely = map[string]string{"system": "os.system", "popen": "os.popen", "Popen": "subprocess.Popen", "check_output": "subprocess.check_output",
	"check_call": "subprocess.check_call", "getoutput": "subprocess.getoutput", "getstatusoutput": "subprocess.getoutput", "rmtree": "shutil.rmtree",
	"exec_command": "os.system", "sudo": "os.system", "execv": "os.execv", "execve": "os.execv", "execvp": "os.execv", "dup2": "os.dup2"}

func pyDecoratedWith(fn *pyFunc, name string) bool {
	return slices.ContainsFunc(fn.decos, func(e *pyExpr) bool { return e.op == xName && e.s == name })
}

func (r *pyRun) classMethod(fn *pyFunc) bool { return pyDecoratedWith(fn, "classmethod") }

func (r *pyRun) staticMethod(fn *pyFunc) bool { return pyDecoratedWith(fn, "staticmethod") }

// mapping is a method of os.environ, globals(), a module's __dict__ or
// sys.modules.
func (r *pyRun) mapping(v pyVal, name string, a pyCall, sc *pyScope) pyVal {
	switch name {
	case "get", "pop", pyNameSetDefault, "__getitem__":
		var out pyVal
		key := a.arg(0, "key")
		k, known := key.one()
		switch {
		case v.has(pyEnviron):
			if name == pyNameSetDefault {
				r.setsEnv(key, a.arg(1))
			}
			out = r.environ(key)
		case v.has("sys.modules"):
			if name == pyNameSetDefault {
				r.setsModule(key, a.arg(1))
			}
			out = r.importByName(key)
		case !known:
			out = r.anyName(v, key)
		case v.has(pyNamespace):
			if _, ok := r.globals.hist[k]; ok || pyBuiltinNames[k] {
				out = r.lookup(k, sc)
			}
		default:
			w := v
			w.refs = slices.DeleteFunc(slices.Clone(v.refs), func(s string) bool { return s == pyVars })
			out = r.attr(w, k, sc)
		}
		if len(a.pos) > 1 {
			out = out.join(a.pos[1])
		}
		return out.join(pyUnknown(yOutside))
	case pyNameUpdate, "__setitem__":
		if v.has("sys.modules") {
			if name != pyNameUpdate {
				r.setsModule(a.arg(0), a.arg(1))
			} else {
				r.setsModule(pyText("*"), a.arg(0).elem().join(pyCall{kw: a.kw, more: a.more}.all()))
			}
			return pyVal{}
		}
		if v.has(pyVars) {
			if name != pyNameUpdate {
				r.setattr(pyCall{pos: []pyVal{v, a.arg(0), a.arg(1)}})
				return pyVal{}
			}
			named := false
			for _, b := range a.arg(0).boxes {
				for _, k := range pySorted(b.keys) {
					r.setattr(pyCall{pos: []pyVal{v, pyText(k), b.keys[k]}})
				}
				named = b.any.empty() && len(b.items) == 0
			}
			for _, k := range pySorted(a.kw) {
				r.setattr(pyCall{pos: []pyVal{v, pyText(k), a.kw[k]}})
			}
			if rest := a.arg(0).elem().join(a.more); !named && !rest.empty() {
				r.setattr(pyCall{pos: []pyVal{v, pyUnknown(yOutside), rest.join(rest.elem())}})
			}
			return pyVal{}
		}
		if v.has(pyEnviron) {
			if name != pyNameUpdate {
				r.setsEnv(a.arg(0), a.arg(1))
				return pyVal{}
			}
			for _, b := range append(slices.Clip(a.arg(0).boxes), &pyBox{keys: a.kw, any: a.more}) {
				for _, k := range pySorted(b.keys) {
					r.setsEnv(pyText(k), b.keys[k])
				}
				rest := b.any
				for _, x := range b.items {
					rest = rest.join(x)
				}
				if rest = rest.join(rest.elem()); !rest.empty() {
					r.setsEnv(pyUnknown(yOutside), rest)
				}
			}
		}
		if !v.has(pyEnviron) && !v.has(pyVars) {
			if a.all().powerful() {
				r.lose("a system function under a name not known")
			}
			for _, b := range a.arg(0).boxes {
				for _, k := range pySorted(b.keys) {
					r.set(r.globals, k, b.keys[k])
				}
			}
			for _, k := range pySorted(a.kw) {
				r.set(r.globals, k, a.kw[k])
			}
			if !slices.Contains(r.stars, ".") {
				r.stars = append(r.stars, ".")
			}
		}
		return pyVal{}
	case "items", pyNameCopy, "values":
		if v.has(pyEnviron) {
			set := r.fields[pyEnviron+"[]"]
			if set.empty() {
				return pyUnknown(yEnv | yOutside)
			}
			return pyUnknown(yEnv | yOutside).join(pyBoxOf(&pyBox{any: set.join(pyBoxOf(&pyBox{any: set}))}))
		}
		if v.has(pyNamespace) || v.powerful() {
			if !v.has(pyNamespace) {
				r.lose("a name the program computes")
			} else if r.globals.all().powerful() {
				r.veil("a name the program computes")
			}
			r.namesOut()
		}
	}
	return pyUnknown(yOutside)
}

// pyOwnNames are the names of a module that say what it is called.
var pyOwnNames = words("__name__ __module__ __file__ __doc__ __qualname__ __package__")

// anyName is a name the reader does not know, of a module or an object: v is
// globals() or vars(x).
func (r *pyRun) anyName(v, key pyVal) pyVal {
	if v.has(pyNamespace) {
		r.namesOut()
		if key.spoken() && r.globals.all().powerful() {
			r.lose("a name the program computes")
		} else if key.spoken() || r.globals.all().powerful() {
			r.veil("a name the program computes")
		}
		return pyUnknown(yOutside)
	}
	o := v
	o.refs = slices.DeleteFunc(slices.Clone(v.refs), func(s string) bool { return s == pyVars })
	return r.getattr(pyCall{pos: []pyVal{o, key}}, r.globals)
}

func (sc *pyScope) all() pyVal {
	var out pyVal
	for _, k := range pySorted(sc.hist) {
		out = out.join(pyVal{refs: sc.hist[k].refs})
	}
	return out
}

// boxMethod is a method of a list, a set or a dict.
func (r *pyRun) boxMethod(b *pyBox, name string, a pyCall, sc *pyScope) pyVal {
	first := a.arg(0)
	switch name {
	case "append", "add", "appendleft", "push", "put", "put_nowait":
		b.put(first, r.maybe > 0)
		return pyVal{}
	case "insert":
		if b == r.argv {
			b.blend()
		}
		b.exact = false
		b.put(a.arg(1), true)
		return pyVal{}
	case "extend", "extendleft":
		r.extend(b, first)
		return pyVal{}
	case "update":
		for _, v := range append(slices.Clone(a.pos), a.more) {
			for _, o := range v.boxes {
				for _, k := range pySorted(o.keys) {
					r.store(pyBoxOf(b), pyText(k), o.keys[k], sc)
				}
				b.put(o.any, true)
				for _, x := range o.items {
					b.put(x.join(x.elem()), true)
				}
			}
			if v.unk {
				b.put(pyUnknown(v.t), true)
			}
		}
		for _, k := range pySorted(a.kw) {
			r.store(pyBoxOf(b), pyText(k), a.kw[k], sc)
		}
		return pyVal{}
	case "get", "pop", pyNameSetDefault, "popleft", "popitem", "__getitem__", "get_nowait":
		out := b.any
		k, known := first.one()
		if n, ok := first.number(); ok && b.exact && int(n) < len(b.items) && n >= 0 {
			out = out.join(b.items[n])
		} else if x, ok := b.keys[k]; known && !first.num && ok {
			out = out.join(x)
		} else if !known || first.num || len(a.pos) == 0 {
			out = b.all()
		}
		if name != "get" {
			b.grew(pyVal{})
			if b.exact {
				b.any, b.exact = b.all(), false
			}
		}
		if len(a.pos) > 1 {
			out = out.join(a.pos[1])
			if name == pyNameSetDefault {
				r.store(pyBoxOf(b), first, a.pos[1], sc)
			}
		}
		return out
	case "sort", pyNameReverse, "remove", "clear", "discard":
		if b.exact {
			b.any, b.exact = b.all().join(pyVal{t: yBuilt}), false
		}
		if b == r.argv {
			b.blend()
		}
		b.grew(b.any)
		r.callback(a.arg(-1, "key"), b.all())
		return pyVal{}
	case "items":
		out := &pyBox{exact: b.any.empty() && len(b.items) == 0}
		for _, k := range pySorted(b.keys) {
			out.put(pyList(pyText(k), b.keys[k]), false)
		}
		if !out.exact {
			out.put(pyList(pyUnknown(b.any.t|yOutside), b.any), true)
		}
		return pyBoxOf(out)
	case "keys":
		out := &pyBox{exact: b.any.empty() && len(b.items) == 0}
		for _, k := range pySorted(b.keys) {
			out.put(pyText(k), false)
		}
		if !out.exact {
			out.put(pyUnknown(b.any.t|yOutside), true)
		}
		return pyBoxOf(out)
	case "most_common", "elements":
		each := b.all()
		for _, k := range pySorted(b.keys) {
			each = each.join(pyText(k))
		}
		return pyBoxOf(&pyBox{any: each.join(pyBoxOf(&pyBox{any: each}))})
	case "values", pyNameCopy, "union", "intersection", "difference", "__iter__":
		if name == pyNameCopy {
			c := pyBox{exact: b.exact, any: b.any, items: slices.Clone(b.items)}
			if b.keys != nil {
				c.keys = map[string]pyVal{}
				for k, v := range b.keys {
					c.keys[k] = v
				}
			}
			return pyBoxOf(&c)
		}
		return pyBoxOf(&pyBox{any: b.all().join(a.all().elem())})
	case "decode", "hex", "tobytes":
		return pyUnknown(yHidden | b.all().deep())
	case "index", "count", "isdisjoint", "issubset", "issuperset":
		return pyUnknown(yOutside)
	}
	out := b.all().carried()
	return out.join(r.opaque(pyVal{t: out.t}, name, a))
}

// pyTextMethods are the methods of str and bytes.
var pyTextMethods = words("capitalize casefold center count decode encode endswith expandtabs find format format_map fromhex hex index isalnum isalpha " +
	"isascii isdecimal isdigit isidentifier islower isnumeric isprintable isspace istitle isupper join ljust lower lstrip maketrans partition " +
	"removeprefix removesuffix replace rfind rindex rjust rpartition rsplit rstrip split splitlines startswith strip swapcase title translate upper zfill " +
	"__add__ __mod__ __mul__ __rmul__ __getitem__ __format__ __str__ __iter__ __contains__")

// pyKeepsText are the methods that change no part of a text by itself.
var pyKeepsText = words("encode decode strip join format startswith endswith find rfind index rindex count")

// textMethod is a method of a text.
func (r *pyRun) textMethod(v pyVal, name string, a pyCall, sc *pyScope) pyVal {
	keep := pyVal{unk: v.unk, t: v.t, raw: v.raw}
	each := func(f func(string) string) pyVal {
		out := keep
		for _, s := range v.texts {
			if !r.spend(len(s) / 32) {
				break
			}
			if x := f(s); !slices.Contains(out.texts, x) {
				out.texts = append(out.texts, x)
			}
		}
		return out
	}
	hidden := func() pyVal { return pyUnknown(v.t | a.taint() | yHidden) }
	if v.num {
		return pyUnknown(yHidden | v.t) // to_bytes
	}
	if !pyTextMethods[name] {
		return pyVal{} // an error, for a text
	}
	if v.t&yHere != 0 && !pyKeepsText[name] {
		return hidden()
	}
	arg, known := a.arg(0).one()
	switch name {
	case "strip", "lstrip", "rstrip":
		cut := " \t\r\n\v\f"
		if len(a.pos) > 0 {
			if !known {
				return hidden()
			}
			cut = arg
		}
		return each(func(s string) string {
			if name != "rstrip" {
				s = strings.TrimLeft(s, cut)
			}
			if name != "lstrip" {
				s = strings.TrimRight(s, cut)
			}
			return s
		})
	case "lower", "casefold":
		return each(strings.ToLower)
	case "upper":
		return each(strings.ToUpper)
	case "capitalize", "title", "swapcase", "zfill", "ljust", "rjust", "center", "expandtabs", "translate", "removeprefix", "removesuffix":
		if name == "removeprefix" && known {
			return each(func(s string) string { return strings.TrimPrefix(s, arg) })
		}
		if name == "removesuffix" && known {
			return each(func(s string) string { return strings.TrimSuffix(s, arg) })
		}
		return hidden()
	case pyNameEncode, "decode":
		if known && len(a.pos) > 0 || len(a.kw) > 0 {
			codec, _ := a.arg(0, "encoding").one()
			return r.decode(v, codec, name == pyNameEncode)
		}
		if len(a.pos) > 0 {
			return hidden()
		}
		out := v
		out.raw = name == pyNameEncode
		out.bound, out.refs = nil, nil
		return out
	case "hex":
		return hidden()
	case pyNameReplace:
		to, ok := a.arg(1).one()
		if !known || !ok || arg == "" {
			return hidden()
		}
		return each(func(s string) string {
			if n := strings.Count(s, arg); len(s)+n*len(to) > maxValueLen {
				return hiddenAny
			}
			return strings.ReplaceAll(s, arg, to)
		})
	case "join":
		return r.joinText(v, a.arg(0))
	case pyNameFormat, "format_map":
		if len(v.texts) > 0 && !v.unk && len(v.texts) <= maxPyPairs && name == pyNameFormat {
			var out pyVal
			for _, s := range v.texts {
				if strings.Contains(s, hiddenAny) {
					return hidden()
				}
				out = out.join(r.format(s, a))
			}
			out.t |= v.t
			return out
		}
		return pyUnknown(v.t | a.taint() | yHidden)
	case "split", "rsplit", pyNameSplitLines, "partition", "rpartition":
		s, ok := v.one()
		if !ok || !r.spend(len(s)/8) || name != pyNameSplitLines && len(a.pos) > 0 && (!known || arg == "") {
			return pyBoxOf(&pyBox{any: hidden()})
		}
		var parts []string
		switch {
		case name == pyNameSplitLines:
			parts = strings.Split(strings.TrimSuffix(s, "\n"), "\n")
		case strings.HasSuffix(name, "partition"):
			before, after, _ := strings.Cut(s, arg)
			if name == "rpartition" && strings.Contains(s, arg) {
				i := strings.LastIndex(s, arg)
				before, after = s[:i], s[i+len(arg):]
			}
			parts = []string{before, arg, after}
		case len(a.pos) > 1 || len(a.kw) > 0:
			return pyBoxOf(&pyBox{any: hidden()})
		case len(a.pos) == 0 || a.pos[0].empty():
			parts = strings.Fields(s)
		default:
			parts = strings.Split(s, arg)
		}
		b := &pyBox{exact: true}
		for _, p := range parts {
			b.put(pyVal{texts: []string{p}, raw: v.raw, t: v.t}, false)
		}
		return pyBoxOf(b)
	case "startswith", "endswith", "find", "rfind", "index", "rindex", "count", "isdigit", "isalpha", "isalnum", "isspace", "isupper", "islower",
		"isidentifier", "isnumeric", "isdecimal", "isprintable", "istitle", "isascii":
		return pyUnknown(yOutside)
	}
	return pyUnknown(yOutside | v.t | yBuilt)
}

// joinText is sep.join(list).
func (r *pyRun) joinText(sep, list pyVal) pyVal {
	if len(list.insts) > 0 {
		list = list.join(pyBoxOf(&pyBox{any: r.iterated(list)}))
	}
	items, exact := list.elems()
	s, ok := sep.one()
	if !exact || !ok || !slices.ContainsFunc(items, func(v pyVal) bool { return len(v.texts) == 1 && !v.unk }) {
		t := list.deep() | sep.t | yOutside
		if list.spoken() {
			if s, ok := sep.one(); ok && pyWordOnly(s) && wordsOnly(list) {
				t |= yWord
			} else {
				t |= yBuilt
			}
		}
		return pyUnknown(t)
	}
	var b strings.Builder
	var t pyTaint
	raw := sep.raw
	for i, v := range items {
		if i > 0 {
			b.WriteString(s)
		}
		if w := v.written(); len(w) == 1 {
			b.WriteString(w[0])
		} else {
			b.WriteString(hiddenAny)
		}
		t |= v.t
		if b.Len() > maxValueLen {
			return pyUnknown(t | yHidden)
		}
	}
	r.spend(b.Len() / 32)
	return pyVal{texts: []string{b.String()}, t: t, raw: raw}
}

// wordsOnly reports a list whose every text is a word (pyWordOnly).
func wordsOnly(v pyVal) bool {
	return v.deep()&(yHidden|yBuilt|yDecoded) == 0 && !slices.ContainsFunc(v.elem().texts, func(s string) bool { return !pyWordOnly(s) })
}

// joinPath is os.path.join, and the / of pathlib.
func (r *pyRun) joinPath(parts []pyVal) pyVal {
	out := pyVal{texts: []string{""}}
	for i, p := range parts {
		next := pyVal{t: out.t | p.t}
		var rest []string
		for _, a := range out.written() {
			for _, b := range p.written() {
				switch {
				case strings.HasPrefix(b, "/") || i == 0 || a == "":
				case strings.HasSuffix(a, "/"):
					b = a + b
				default:
					b = a + "/" + b
				}
				if slices.Contains(next.texts, b) {
					continue
				}
				if len(next.texts) < maxPyTexts && len(b) < 1<<12 {
					next.texts = append(next.texts, b)
				} else {
					rest = append(rest, b)
				}
			}
		}
		if len(rest) > 0 {
			next.unk, next.t = true, next.t|pyAnyOf(rest)
		}
		if len(next.texts) == 0 {
			next.unk = true
		}
		out = next
	}
	out.refs = []string{pyPath}
	return out
}

// pathAttr is an attribute of a pathlib path.
func (r *pyRun) pathAttr(v pyVal, name string) (pyVal, bool) {
	each := func(f func(string) string) (pyVal, bool) {
		out := pyVal{t: v.t, refs: []string{pyPath}}
		for _, s := range v.written() {
			out.texts = append(out.texts, f(s))
		}
		return out, true
	}
	switch name {
	case "parent":
		return each(path.Dir)
	case "name", "stem":
		out, _ := each(path.Base)
		out.refs = nil
		return out, true
	case "suffix", "parts", "parents", "suffixes", "anchor", pyNameRoot, "drive":
		return pyUnknown(yOutside | v.t), true
	}
	return pyVal{}, false
}
