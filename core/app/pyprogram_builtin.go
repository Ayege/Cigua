package app

import (
	"slices"
	"strconv"
	"strings"
)

// Names of Python, of an object's attribute or of a function.
const (
	pyNameFile       = "file"
	pyNameCall       = "__call__"
	pyNameSetDefault = "setdefault"
	pyNameOpen       = "open"
	pyNameFormat     = "format"
	pyNameReplace    = "replace"
	pyNameDict       = "dict"
	pyNameEncode     = "encode"
	pyNameUpdate     = "update"
	pyNameJoin       = "join"
	pyNameDefault    = "default"
	pyNameBase32     = "base32"
	pyNameSplitLines = "splitlines"
	pyNameCopy       = "copy"
	pyNameReverse    = "reverse"
	pyNameRoot       = "root"
	pyNameVars       = "__dict__"
	pyNameSuper      = "super"
)

// pyTypeNames are the types whose methods are called with the object first:
// str.join(",", items).
var pyTypeNames = words("str bytes bytearray list dict set frozenset tuple object int")

// builtin is a function every Python program has (pyprogram_calls.go).
func (r *pyRun) builtin(name string, a pyCall, sc *pyScope) pyVal {
	if typ, m, ok := strings.Cut(name, "."); ok {
		switch {
		case name == "str.maketrans" || name == "int.from_bytes" || !pyTypeNames[typ] || strings.HasPrefix(m, "__new__"):
			return pyUnknown(yOutside | a.taint() | yHidden)
		case name == "dict.fromkeys":
			return pyBoxOf(&pyBox{any: a.arg(0).elem().join(a.arg(1))})
		case len(a.pos) == 0:
			return r.opaque(pyVal{}, m, a)
		}
		rest := a
		rest.pos = a.pos[1:]
		return r.method(a.pos[0], strings.TrimSuffix(m, "()"), rest, sc)
	}
	first := a.arg(0)
	switch name {
	case pyNameOpen:
		return r.open(a.arg(0, pyNameFile), a.arg(1, "mode"))
	case "getattr":
		return r.getattr(a, sc)
	case "setattr":
		r.setattr(a)
		return pyVal{}
	case "vars":
		if first.has(pyParsed) {
			return pyBoxOf(r.options)
		}
		return first.join(pyRef(pyVars))
	case "globals", "locals":
		return pyRef(pyNamespace)
	case "__import__":
		v := r.importByName(first)
		for i, ref := range v.refs {
			// The package, not the module in it.
			root, _, _ := strings.Cut(ref, ".")
			v.refs = slices.Clone(v.refs)
			v.refs[i] = root
		}
		return v
	case "print":
		r.shown(a.all())
		for _, b := range append(slices.Clip(a.arg(-1, pyNameFile).boxes), r.prints...) {
			if b.file != nil {
				r.fileMethod(b, "write", pyCall{pos: []pyVal{(pyCall{pos: a.pos, more: a.more}).all()}}, sc)
			}
		}
		return pyVal{}
	case "input":
		return pyUnknown(yOutside)
	case "chr":
		if n, ok := first.number(); ok && n >= 0 && n < 0x110000 {
			return pyText(string(rune(n)))
		}
		return pyUnknown(yHidden)
	case "ord":
		if s, ok := first.one(); ok {
			if c := []rune(s); len(c) == 1 {
				return pyNumberVal(int64(c[0]))
			}
		}
		return pyUnknown(yOutside)
	case "len":
		if s, ok := first.one(); ok && !first.num {
			return pyNumberVal(int64(len([]rune(s))))
		}
		if items, ok := first.elems(); ok {
			return pyNumberVal(int64(len(items)))
		}
		return pyUnknown(yOutside)
	case "int":
		if s, ok := first.one(); ok {
			base := int64(10)
			if len(a.pos)+len(a.kw) > 1 {
				base, _ = a.arg(1, "base").number()
			}
			if n, err := strconv.ParseInt(strings.TrimSpace(s), int(base), 64); err == nil {
				return pyNumberVal(n)
			}
		}
		return pyUnknown(yOutside)
	case "float", "bool", "complex", "hash", "id", "isinstance", "issubclass", "hasattr", "callable", "any", "all", "delattr", "round", "abs",
		"divmod", "slice", "copyright", "credits", "license":
		return pyUnknown(yOutside)
	case "help":
		if len(r.prints) > 0 {
			r.lose("the program itself, as text")
		}
		return pyVal{}
	case "hex", "oct", "bin":
		// Digits and one letter, whatever the number.
		if n, ok := first.number(); ok && n >= 0 {
			base := map[string]int{"hex": 16, "oct": 8, "bin": 2}[name]
			return pyText("0" + map[string]string{"hex": "x", "oct": "o", "bin": "b"}[name] + strconv.FormatInt(n, base))
		}
		return pyUnknown(yOutside)
	case "str", "repr", "ascii", pyNameFormat:
		if len(a.pos) == 0 && a.more.empty() {
			return pyText("")
		}
		if name == pyNameFormat && len(a.pos) > 1 {
			if f, ok := a.pos[1].one(); (!ok || strings.HasSuffix(f, "c")) || first.spoken() {
				return pyUnknown(first.deep() | yHidden)
			}
			return pyUnknown(yOutside)
		}
		if first.raw && name == "str" && len(a.pos) == 1 || name == "repr" && len(first.texts) > 0 && !first.num {
			return pyConcat(pyConcat(pyText("'"), r.str(first)), pyText("'"))
		}
		return r.str(first)
	case "bytes", "bytearray", "memoryview":
		return r.bytes(name, a)
	case "range":
		return r.numbers(a)
	case "list", "tuple", "set", "frozenset", "iter", "aiter":
		if len(a.pos) == 0 && a.more.empty() {
			return pyBoxOf(&pyBox{exact: true})
		}
		if name == "iter" || name == "aiter" {
			if len(a.pos) == 2 {
				return pyBoxOf(&pyBox{any: r.callback(first, pyVal{}).join(pyUnknown(yOutside))})
			}
			return first
		}
		if items, ok := first.elems(); ok && r.spend(len(items)/8) {
			return pyBoxOf(&pyBox{exact: true, items: slices.Clone(items)})
		}
		return pyBoxOf(&pyBox{any: r.iterated(first)})
	case pyNameDict:
		return r.dict(a, sc)
	case "next", "anext":
		return r.iterated(first).join(a.arg(1))
	case "reversed":
		if items, ok := first.elems(); ok && r.spend(len(items)/8) {
			items = slices.Clone(items)
			slices.Reverse(items)
			return pyBoxOf(&pyBox{exact: true, items: items})
		}
		return pyBoxOf(&pyBox{any: r.iterated(first)})
	case "sorted", "min", "max", "sum":
		all := pyCall{pos: a.pos, more: a.more}.all()
		r.callback(a.arg(-1, "key"), all.elem())
		if name == "sum" {
			return all.elem().carried()
		}
		b := &pyBox{any: r.iterated(all)}
		if name == "sorted" {
			return pyBoxOf(b)
		}
		return all.join(b.any)
	case "zip", "enumerate":
		return r.zipped(name, a)
	case "type":
		if len(a.pos) > 1 || !a.more.empty() {
			r.reclassed = true
		}
		if len(a.pos) > 1 {
			all := a.all()
			if all.powerful() {
				r.lose("a class made at run time")
			}
			for _, b := range a.arg(2).boxes {
				for _, k := range pySorted(b.keys) {
					r.field(k, b.keys[k])
				}
				r.field(pyAnyField, b.any)
			}
			out := r.anyOf(all.join(all.elem()))
			out.refs, out.classes = nil, all.elem().classes
			return out
		}
		out := pyVal{classes: first.insts}
		for _, ref := range first.refs {
			out.refs = append(out.refs, strings.TrimSuffix(ref, "()"))
		}
		if out.empty() {
			return pyUnknown(yOutside | yHere)
		}
		return out
	case "property", "staticmethod", "classmethod":
		if name == "property" {
			for _, f := range a.all().fns {
				first = first.join(r.callFunc(f, pyCall{unknown: true}, nil))
			}
		}
		return first
	case "object":
		return pyUnknown(yOutside)
	case "dir":
		return pyBoxOf(&pyBox{any: pyUnknown(yOutside | yHere)})
	case "pow":
		return pyUnknown(yOutside)
	}
	// The exceptions, and names of another time.
	r.raised = r.raised.join(a.all().spokenTexts())
	return r.opaque(pyVal{}, name, a)
}

// iterated is what going through a value gives: as elem, and what a value the
// reader does not know may hold.
func (r *pyRun) iterated(v pyVal) pyVal {
	it := r.dunder(v, pyVal{}, "__iter__", "__aiter__", "__next__", "__anext__")
	if len(v.classes) > 0 {
		for _, name := range r.fieldNames(v.classes) {
			it = it.join(r.fields[name]) // of an enumeration
		}
	}
	if it.empty() {
		return r.each(v)
	}
	return r.each(v).join(it).join(it.elem())
}

// getattr is getattr(o, name, default).
func (r *pyRun) getattr(a pyCall, sc *pyScope) pyVal {
	o, name := a.arg(0), a.arg(1)
	out := a.arg(2)
	if len(a.pos) < 3 {
		out = pyVal{}
	}
	if o.has(pyParsed) && (name.unk || len(name.texts) != 1) {
		out = out.join(r.options.all())
	}
	if name.unk {
		// Of a name that is one of several, the ones written out are read
		// below; the others are the caller's, unless they are made of text.
		hides := name.t&(yHidden|yBuilt|yDecoded|yWord) != 0
		switch {
		case o.powerful(), o.t&yInner != 0,
			// The module it asks may hand on another: flask.os.
			hides && slices.ContainsFunc(o.refs, func(s string) bool { return r.modules[s] }):
			if hides && o.powerful() {
				r.lose("a name the program computes")
			} else {
				r.veil("a name the program computes")
			}
		}
		got := r.anyMember(o, "")
		if hides {
			got.t |= yHidden
			got.refs = []string{pyAnyName}
		}
		out = out.join(got)
	}
	for _, s := range name.texts {
		if i := strings.IndexAny(s, unknownMarks); i >= 0 {
			if o.powerful() && strings.Contains(s, hiddenAny) {
				r.lose("a name the program computes")
			} else if o.powerful() || strings.Contains(s, hiddenAny) {
				r.veil("a name the program computes")
			}
			out = out.join(r.anyMember(o, s[:i]))
			continue
		}
		out = out.join(r.attr(o, s, sc))
	}
	return out
}

// pyAnyName is what an object has under a name the program hides: calling it
// with a text of the program may be anything.
const pyAnyName = "a hidden name()"

// anyMember is a method or field of o whose name starts with prefix.
func (r *pyRun) anyMember(o pyVal, prefix string) pyVal {
	out := pyUnknown(yOutside | o.t)
	if len(o.insts)+len(o.classes)+btoi(o.unk) == 0 {
		return out
	}
	for _, name := range pySorted(r.methods) {
		if strings.HasPrefix(name, prefix) && !strings.HasPrefix(name, "__") {
			self := o
			out.bound = append(out.bound, pyBound{&self, name})
			for _, m := range r.methodsOf(o, name) {
				if r.props[m.fn] {
					out = out.join(r.callFunc(m, pyCall{}, &self))
				}
			}
		}
	}
	out = out.join(r.dunder(o, pyUnknown(yOutside), "__getattr__", "__getattribute__"))
	if len(out.bound) > 8 {
		out.bound, out.many = nil, true
	}
	for _, name := range pySorted(r.fields) {
		if strings.HasPrefix(name, prefix) && (name == pyAnyField || !strings.ContainsAny(name, ".(")) { // others are no names of members
			out = out.join(r.fields[name])
		}
	}
	return out
}

func (r *pyRun) setattr(a pyCall) {
	o, name, v := a.arg(0), a.arg(1), a.arg(2)
	if len(o.refs) > 0 && !o.unk && v.powerful() {
		r.lose("a library's function replaced")
	}
	if name.unk || len(name.texts) == 0 {
		if v.powerful() {
			r.lose("a system function under a name not known")
		}
		r.reclassed = r.reclassed || len(v.classes) > 0 || len(v.boxes) > 0
		r.field(pyAnyField, v)
		r.puts(o, pyAnyField, v)
	}
	for _, s := range name.texts {
		if strings.ContainsAny(s, unknownMarks) {
			s = pyAnyField
		}
		if r.others(o) {
			r.goesOut(v)
		}
		r.reclassed = r.reclassed || s == "__bases__" || s == "__class__"
		r.field(s, v)
		r.puts(o, s, v)
	}
}

// pyAnyField holds the values set under a name the reader does not know.
const pyAnyField = "*"

func (r *pyRun) bytes(name string, a pyCall) pyVal {
	first := a.arg(0)
	if len(a.pos) == 0 && a.more.empty() {
		return pyVal{texts: []string{""}, raw: true}
	}
	if len(first.texts) > 0 && !first.num {
		if name == "bytearray" {
			return pyUnknown(first.t | yHidden) // changed in place
		}
		out := first
		out.raw = true
		return out
	}
	if items, ok := first.elems(); ok && name == "bytes" && r.spend(len(items)/8) {
		var b strings.Builder
		for _, x := range items {
			n, ok := x.number()
			if !ok || n < 0 || n > 255 {
				return pyUnknown(yHidden)
			}
			b.WriteRune(rune(n))
		}
		return pyVal{texts: []string{b.String()}, raw: true}
	}
	if first.spoken() || len(first.boxes) > 0 {
		return pyUnknown(yHidden | first.deep())
	}
	return pyUnknown(yOutside | first.deep())
}

// numbers is range(...).
func (r *pyRun) numbers(a pyCall) pyVal {
	at := [3]int64{0, 0, 1}
	known := len(a.pos) > 0 && len(a.pos) < 4
	for i, v := range a.pos {
		if n, ok := v.number(); ok && i < 3 {
			at[i] = n
		} else {
			known = false
		}
	}
	if len(a.pos) == 1 {
		at[0], at[1] = 0, at[0]
	}
	if n := at[1] - at[0]; !known || at[2] == 0 || max(n, -n) > maxPyItems || !r.spend(int(max(n, -n))/8) {
		return pyBoxOf(&pyBox{any: pyUnknown(yOutside)})
	}
	b := &pyBox{exact: true}
	for i := at[0]; at[2] > 0 && i < at[1] || at[2] < 0 && i > at[1]; i += at[2] {
		b.items = append(b.items, pyNumberVal(i))
	}
	return pyBoxOf(b)
}

func (r *pyRun) dict(a pyCall, sc *pyScope) pyVal {
	b := &pyBox{keys: map[string]pyVal{}}
	out := pyBoxOf(b)
	if v := a.arg(0); !v.empty() {
		if v.has(pyEnviron) {
			b.any = pyUnknown(yEnv | yOutside)
		}
		if items, ok := v.elems(); ok && len(items) <= 64 {
			for _, x := range items {
				if kv, ok := x.elems(); ok && len(kv) == 2 {
					r.store(out, kv[0], kv[1], sc)
				} else {
					b.any = b.any.join(x.elem())
				}
			}
		} else {
			r.boxMethod(b, pyNameUpdate, pyCall{pos: []pyVal{v}}, sc)
			if len(v.boxes) == 0 || len(v.boxes[0].keys) == 0 {
				b.any = b.any.join(v.elem().elem())
			}
		}
	}
	for _, k := range pySorted(a.kw) {
		b.keys[k] = a.kw[k]
	}
	b.any = b.any.join(a.more)
	return out
}

func (r *pyRun) zipped(name string, a pyCall) pyVal {
	lists := make([][]pyVal, 0, len(a.pos))
	n := maxPyItems
	exact := a.more.empty() && len(a.pos) > 0 && (name == "zip" || len(a.pos)+len(a.kw) == 1)
	for _, v := range a.pos {
		items, ok := v.elems()
		exact = exact && ok
		lists = append(lists, items)
		n = min(n, len(items))
	}
	if exact && r.spend(n*len(lists)/4) {
		b := &pyBox{exact: true}
		for i := range n {
			var row []pyVal
			if name == "enumerate" {
				row = append(row, pyNumberVal(int64(i)))
			}
			for _, l := range lists {
				row = append(row, l[i])
			}
			b.items = append(b.items, pyList(row...))
		}
		return pyBoxOf(b)
	}
	row := &pyBox{exact: a.more.empty()}
	if name == "enumerate" {
		row.items = append(row.items, pyUnknown(yOutside))
		row.items = append(row.items, a.arg(0, "iterable").elem())
	} else {
		for _, v := range a.pos {
			row.items = append(row.items, v.elem())
		}
		row.any = a.more.elem()
	}
	return pyBoxOf(&pyBox{any: pyBoxOf(row)})
}
