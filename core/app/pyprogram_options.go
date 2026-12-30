package app

import (
	"slices"
	"strings"
)

// The command line of a Python program (pyprogram.go): sys.argv, and the
// parsers of argparse and optparse. What a user types comes from outside. What
// the program says about an option (its help, the names) is not what the option
// holds; a default, a constant, a type that changes it and arguments the
// program gives the parser itself are.

const (
	pyMocked = "mock()"
	pyArgv   = "sys.argv"
	pyParsed = "argparse.parse_args()" // what a parser gives: an attribute for each option
)

// pyArgvBox is sys.argv: first the program's own name, which who wrote it knows,
// then what the caller says.
func pyArgvBox() *pyBox {
	return &pyBox{items: []pyVal{pyUnknown(yOutside | yHere)}, any: pyUnknown(yOutside), kept: true}
}

// itemFrom is any item of a container from the n-th on, when it is not exact.
func (b *pyBox) itemFrom(n int64) pyVal {
	if !b.exact && b.keys == nil && n >= int64(len(b.items)) {
		return b.any
	}
	return b.all()
}

// blend forgets which item of a container is the first.
func (b *pyBox) blend() {
	b.any, b.items, b.exact = b.all(), nil, false
	b.grew(b.any)
}

// member is the attribute name of the library thing ref, and what the program
// put there itself.
func (r *pyRun) member(ref, name string) pyVal {
	v := r.attrOf(ref, name)
	if strings.Contains(ref, "()") {
		return v
	}
	return v.join(r.fields[ref+"."+name]).join(r.fields[ref+"."+pyAnyField])
}

// puts is ref.name = v for the library things a value may be.
func (r *pyRun) puts(o pyVal, name string, v pyVal) {
	for _, ref := range o.refs {
		if ref == pyVars {
			continue
		}
		r.field(ref+"."+name, v)
		if name == pyAnyField {
			r.field(pyArgv, v) // any module by any name
		}
	}
}

// patched is unittest.mock.patch and its like: a name of a module means
// something else for a while.
func (r *pyRun) patched(last string, a pyCall) {
	switch last {
	case "object":
		r.setattr(pyCall{pos: []pyVal{a.arg(0, "target"), a.arg(1, "attribute"), a.arg(2, "new").join(a.more)}})
	case pyNameDict:
		in, values := a.arg(0, "in_dict"), a.arg(1, "values")
		if s, ok := in.one(); ok && len(in.boxes) == 0 {
			i := strings.LastIndexByte(s, '.')
			in = pyRef(pyModule(s[:max(i, 0)]) + s[max(i, 0):])
		}
		if len(in.boxes)+len(in.refs) == 0 {
			r.field(pyAnyField, values.elem())
		}
		r.method(in, pyNameUpdate, pyCall{pos: []pyVal{values}}, r.globals)
	case "multiple":
		for _, k := range pySorted(a.kw) {
			r.setattr(pyCall{pos: []pyVal{a.arg(0, "target"), pyText(k), a.kw[k]}})
			r.field(pyArgv, a.kw[k])
		}
		r.field(pyAnyField, a.more)
	default:
		name, v := a.arg(0, "target"), a.arg(1, "new").join(a.arg(-1, "return_value")).join(a.more)
		if s, ok := name.one(); ok && strings.Contains(s, ".") {
			i := strings.LastIndexByte(s, '.')
			r.setattr(pyCall{pos: []pyVal{pyRef(pyModule(s[:i])), pyText(s[i+1:]), v}})
			return
		}
		r.field(pyArgv, v)
		r.field(pyAnyField, v)
	}
}

// parses returns the module of a parser, argparse or optparse, or of the
// parser that a class of the program is made from. Empty for anything else.
func (r *pyRun) parses(v pyVal) string {
	is := func(refs []string, object bool) string {
		for _, s := range refs {
			if root, _, _ := strings.Cut(s, "."); (root == "argparse" || root == "optparse") && s != pyParsed && strings.Contains(s, "()") == object {
				return root
			}
		}
		return ""
	}
	if root := is(v.refs, true); root != "" {
		return root
	}
	for _, c := range r.kin(v.insts) {
		if root := is(r.bases[c].refs, false); root != "" {
			return root
		}
	}
	return ""
}

// kin are classes of the program and those they are made from.
func (r *pyRun) kin(of []*pyClass) []*pyClass {
	out := slices.Clone(of)
	for i := 0; i < len(out) && i < maxPyRefs; i++ {
		for _, c := range r.bases[out[i]].classes {
			if !slices.Contains(out, c) {
				out = append(out, c)
			}
		}
	}
	return out
}

// pyDescribes are the methods that say what an option is and what it holds
// when the user says nothing.
var pyDescribes = words("add_argument add_option set_defaults set_default make_option Option Action ArgumentParser OptionParser")

// describes remembers what an option of the program may hold by itself.
func (r *pyRun) describes(last string, a pyCall, sc *pyScope) {
	v := a.arg(-1, pyNameDefault).join(a.arg(-1, "const")).join(a.arg(-1, "argument_default"))
	var names []string
	known := a.more.empty()
	for _, x := range append(slices.Clone(a.pos), a.arg(-1, "dest")) {
		if s, ok := x.one(); ok && !x.num {
			names = append(names, strings.ReplaceAll(strings.TrimLeft(s, "-"), "-", "_"))
		} else if !x.empty() {
			known = false
		}
		for _, s := range x.texts {
			if t := pyGiven(s); t&yBuilt != 0 {
				r.options.put(pyUnknown(yOutside|t), true) // the names can be read too
			}
		}
	}
	switch last {
	case "set_defaults":
		for _, k := range pySorted(a.kw) {
			r.options.holds(k, a.kw[k])
		}
		r.options.put(a.more, true)
		return
	case "set_default":
		names, v = names[:min(1, len(names))], a.arg(1)
	case "ArgumentParser", "OptionParser":
		known = false
	}
	if typ := a.arg(-1, "type"); !typ.empty() {
		// A default written as text goes through the type as well.
		given := v
		if v.empty() {
			given = pyUnknown(yOutside)
		}
		if slices.ContainsFunc(typ.refs, func(s string) bool { return strings.HasPrefix(s, "argparse.FileType()") }) {
			if v.spoken() {
				v = v.join(r.open(v, pyVal{}))
			}
		} else if len(typ.refs)+len(typ.fns)+len(typ.classes)+len(typ.insts)+len(typ.bound) > 0 && !typ.powerful() {
			if got := r.invoke(typ, pyCall{pos: []pyVal{given}}, sc); got.spoken() || !v.empty() {
				v = v.join(got)
			}
		}
	}
	if act := a.arg(-1, "action"); len(act.classes) > 0 {
		for _, k := range pySorted(a.kw) {
			r.field(k, a.kw[k])
		}
	}
	if v.empty() {
		return
	}
	if !known || len(names) == 0 {
		r.options.put(v, true)
		return
	}
	for _, n := range names {
		r.options.holds(n, v)
	}
}

// holds is b[k] = v, or what it was.
func (b *pyBox) holds(k string, v pyVal) {
	if b.keys == nil {
		b.keys = map[string]pyVal{}
	}
	b.keys[k] = b.keys[k].join(v)
	b.grew(v)
}

// parsed is what a parser makes of the command line, or of the arguments the
// program gives it.
func (r *pyRun) parsed(module, name string, a pyCall) pyVal {
	given := a.arg(0, "args").join(r.fields[pyArgv])
	if given.spoken() || given.deep()&^(yOutside|yHere) != 0 {
		r.options.put(given.join(given.elem()), true)
	}
	out := pyVal{unk: true, t: yOutside, refs: []string{pyParsed}, boxes: []*pyBox{r.options}}
	if x := a.arg(1, "namespace", "values"); !x.empty() {
		out = out.join(x)
	}
	if module == "argparse" && !strings.HasPrefix(name, "parse_known") {
		return out
	}
	// And the arguments that are no option.
	return pyList(out, pyBoxOf(&pyBox{any: r.argv.any.join(r.options.any)}))
}

// option is an attribute of what a parser gave.
func (r *pyRun) option(name string) pyVal {
	if strings.HasPrefix(name, "_get_") {
		return pyBoxOf(r.options)
	}
	out := r.options.keys[name].join(r.options.any)
	for _, f := range []string{name, pyNameDefault, "const", pyAnyField} {
		out = out.join(r.fields[f])
	}
	return out
}
