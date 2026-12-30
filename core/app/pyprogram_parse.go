package app

import (
	"slices"
	"strings"
)

// The grammar of a Python 3 program (pyprogram.go), as much of it as a reader
// of what the program does needs. Text that is not in the grammar is refused,
// not repaired: two statements side by side, an operator with nothing after
// it. What Python itself refuses later (a `return` outside a function) is let
// through, because reading more than Python runs does no harm.

type pyOpKind uint8

const (
	xName   pyOpKind = iota
	xConst           // None, True, False, ...
	xNum             // s
	xStr             // s
	xBytes           // s
	xFormat          // pieces
	xTuple           // list
	xList            // list
	xSet             // list
	xDict            // keys (nil for **), list
	xAttr            // a.s
	xIndex           // a[b]
	xSlice           // a:b:c
	xCall            // a(args)
	xBin             // a s b
	xUnary           // s a
	xBool            // a and b, a or b
	xTest            // a compared with list: a truth value
	xIf              // b if a else c
	xLambda          // fn
	xComp            // s is list, set, gen or dict; a the element (b the value), comps
	xStar            // *a, **a
	xYield           // a or nil
	xAwait           // a
	xWalrus          // s := a
)

type pyExpr struct {
	op      pyOpKind
	s       string
	pos     int
	a, b, c *pyExpr
	list    []*pyExpr
	keys    []*pyExpr
	args    []pyArg
	fn      *pyFunc
	comps   []pyComp
	pieces  []pyPiece
}

// pyArg is an argument of a call: star is 1 for *a and 2 for **a.
type pyArg struct {
	name string
	star int
	v    *pyExpr
}

type pyComp struct {
	target, iter *pyExpr
	conds        []*pyExpr
}

// pyPiece is a piece of an f-string: text when v is nil.
type pyPiece struct {
	text   string
	v      *pyExpr
	repr   bool
	format []pyPiece
}

type pyParam struct {
	name string
	star int
	def  *pyExpr
}

// pyFunc is a function or a lambda (expr).
type pyFunc struct {
	name   string
	pos    int
	params []pyParam
	body   []*pyStmt
	expr   *pyExpr
	decos  []*pyExpr
	class  *pyClass
	hints  []*pyExpr
	types  []string // its type parameters: def f[T]
}

type pyClass struct {
	name  string
	types []string // its type parameters: class C[T]
	hints []*pyExpr
	bases []pyArg
	body  []*pyStmt
	decos []*pyExpr
}

type pyStmtKind uint8

const (
	sExpr   pyStmtKind = iota
	sAssign            // list = value, for every one of list
	sAug               // list[0] s= value
	sIf                // value, body, other
	sWhile             // value, body, other
	sFor               // list[0] in value, body, other
	sTry               // body, cases (the handlers), other, final
	sWith              // items, body
	sDef               // fn
	sClass             // class
	sReturn            // value
	sRaise             // list
	sDel               // list
	sImport            // names
	sFrom              // s, names
	sGlobal            // names: global and nonlocal
	sAssert            // list
	sMatch             // value, cases
	sPass              // pass, break, continue
)

type pyStmt struct {
	kind  pyStmtKind
	s     string
	pos   int
	list  []*pyExpr
	value *pyExpr
	body  []*pyStmt
	other []*pyStmt
	final []*pyStmt
	cases []pyCase
	names [][2]string // what is imported, and the name it gets
	fn    *pyFunc
	class *pyClass
}

// pyCase is a handler of a try (value the exception, bound to s), an item of
// a with (value bound to target) or a case of a match (value the pattern).
type pyCase struct {
	value, target, cond *pyExpr
	s                   string
	body                []*pyStmt
}

type pyParser struct {
	t     []pyToken
	i     int
	depth int
	pat   bool // the pattern of a case is read
	err   error
}

// pyParse returns the statements of a program.
func pyParse(src string) ([]*pyStmt, error) {
	toks, err := pyLex(src)
	if err != nil {
		return nil, err
	}
	p := &pyParser{t: toks}
	var out []*pyStmt
	for p.err == nil && p.cur().kind != pyEnd {
		out = append(out, p.statement()...)
	}
	return out, p.err
}

// sub reads the tokens of an f-string's expression.
func (p *pyParser) sub(toks []pyToken) *pyExpr {
	q := &pyParser{t: append(slices.Clone(toks), pyToken{kind: pyEnd}), depth: p.depth}
	var e *pyExpr
	if q.word("yield") {
		e = q.yield()
	} else {
		e = q.exprList(true)
	}
	if q.err == nil && q.cur().kind != pyEnd {
		q.fail()
	}
	if q.err != nil && p.err == nil {
		p.err = q.err
	}
	return e
}

func (p *pyParser) cur() pyToken { return p.t[min(p.i, len(p.t)-1)] }

func (p *pyParser) peek(n int) pyToken { return p.t[min(p.i+n, len(p.t)-1)] }

func (p *pyParser) fail() *pyExpr {
	if p.err == nil {
		p.err = pyRefused("not a Python program")
	}
	p.i = len(p.t) - 1
	return &pyExpr{op: xConst}
}

func (p *pyParser) enter() bool {
	if p.depth++; p.depth > 2*maxPyNest {
		p.err = pyRefused("too deep")
		p.i = len(p.t) - 1
		return false
	}
	return true
}

func (p *pyParser) op(s string) bool {
	if t := p.cur(); t.kind == pyOp && t.s == s {
		p.i++
		return true
	}
	return false
}

func (p *pyParser) isOp(s string) bool { t := p.cur(); return t.kind == pyOp && t.s == s }

func (p *pyParser) word(s string) bool { t := p.cur(); return t.kind == pyName && t.s == s }

func (p *pyParser) take(s string) bool {
	if p.word(s) {
		p.i++
		return true
	}
	return false
}

func (p *pyParser) need(s string) {
	if !p.op(s) {
		p.fail()
	}
}

var pyKeywords = words("False None True and as assert async await break class continue def del elif else except finally for from global if import in is lambda nonlocal not or pass raise return try while with yield")

func (p *pyParser) name() string {
	t := p.cur()
	if t.kind != pyName || pyKeywords[t.s] {
		p.fail()
		return ""
	}
	p.i++
	return t.s
}

func (p *pyParser) dotted() string {
	var b strings.Builder
	for p.isOp(".") || p.isOp("...") {
		b.WriteString(p.cur().s)
		p.i++
	}
	if b.Len() > 0 && p.word("import") {
		return b.String()
	}
	b.WriteString(p.name())
	for p.op(".") {
		b.WriteString("." + p.name())
	}
	return b.String()
}

// block reads what follows a colon: a block, or statements on the same line.
func (p *pyParser) block() []*pyStmt {
	p.need(":")
	if !p.enter() {
		return nil
	}
	defer func() { p.depth-- }()
	if p.cur().kind != pyNewline {
		return p.simpleLine()
	}
	p.i++
	if p.cur().kind != pyIndent {
		p.fail()
		return nil
	}
	p.i++
	var out []*pyStmt
	for p.err == nil && p.cur().kind != pyDedent {
		if p.cur().kind == pyEnd {
			p.fail()
			return nil
		}
		out = append(out, p.statement()...)
	}
	p.i++
	return out
}

func (p *pyParser) simpleLine() []*pyStmt {
	var out []*pyStmt
	for p.err == nil {
		out = append(out, p.simple())
		if p.op(";") {
			if p.cur().kind != pyNewline {
				continue
			}
		}
		if p.cur().kind != pyNewline {
			p.fail()
			return nil
		}
		p.i++
		return out
	}
	return nil
}

func (p *pyParser) statement() []*pyStmt {
	t := p.cur()
	if t.kind == pyOp && t.s == "@" {
		return pyOne(p.decorated())
	}
	if t.kind != pyName {
		return p.simpleLine()
	}
	st := &pyStmt{pos: t.pos}
	switch t.s {
	case "if":
		p.i++
		return pyOne(p.ifRest(st))
	case "while":
		p.i++
		st.kind, st.value, st.body = sWhile, p.namedExpr(), p.block()
		st.other = p.elseBlock()
	case "for":
		p.forStmt(st)
	case "try":
		p.tryStmt(st)
	case "with":
		p.withStmt(st)
	case "def":
		st.kind, st.fn = sDef, p.def(nil)
	case "class":
		st.kind, st.class = sClass, p.classDef(nil)
	case "async":
		p.i++
		switch {
		case p.word("def"):
			st.kind, st.fn = sDef, p.def(nil)
		case p.word("for"):
			p.forStmt(st)
		case p.word("with"):
			p.withStmt(st)
		default:
			p.fail()
		}
	case "match":
		if !p.isMatch() {
			return p.simpleLine()
		}
		p.matchStmt(st)
	default:
		return p.simpleLine()
	}
	return pyOne(st)
}

func pyOne(st *pyStmt) []*pyStmt { return []*pyStmt{st} }

func (p *pyParser) elseBlock() []*pyStmt {
	if p.take("else") {
		return p.block()
	}
	return nil
}

func (p *pyParser) ifRest(st *pyStmt) *pyStmt {
	if !p.enter() {
		return st
	}
	defer func() { p.depth-- }()
	st.kind, st.value, st.body = sIf, p.namedExpr(), p.block()
	// A chain of elif is as long as its author likes: no recursion.
	last := st
	for p.word("elif") {
		next := &pyStmt{kind: sIf, pos: p.cur().pos}
		p.i++
		next.value, next.body = p.namedExpr(), p.block()
		last.other = pyOne(next)
		last = next
	}
	last.other = p.elseBlock()
	return st
}

func (p *pyParser) forStmt(st *pyStmt) {
	p.i++
	st.kind, st.list = sFor, []*pyExpr{p.targets()}
	if !p.take("in") {
		p.fail()
	}
	st.value, st.body = p.exprList(true), p.block()
	st.other = p.elseBlock()
}

func (p *pyParser) tryStmt(st *pyStmt) {
	p.i++
	st.kind, st.body = sTry, p.block()
	for p.take("except") {
		p.op("*")
		var c pyCase
		if !p.isOp(":") {
			c.value = p.exprList(true)
			if p.take("as") {
				c.s = p.name()
			}
		}
		c.body = p.block()
		st.cases = append(st.cases, c)
	}
	st.other = p.elseBlock()
	if p.take("finally") {
		st.final = p.block()
	} else if len(st.cases) == 0 {
		p.fail()
	}
}

func (p *pyParser) withStmt(st *pyStmt) {
	p.i++
	st.kind = sWith
	// `with (a as b, c as d):` and `with (a, b):` differ only by what
	// follows the bracket: the first reading that ends at the colon counts.
	if p.isOp("(") {
		save, err := p.i, p.err
		p.i++
		items := p.withItems(")")
		if p.op(")") && p.isOp(":") && p.err == nil {
			st.cases, st.body = items, p.block()
			return
		}
		p.i, p.err = save, err
	}
	st.cases = p.withItems(":")
	st.body = p.block()
}

func (p *pyParser) withItems(end string) []pyCase {
	var out []pyCase
	for p.err == nil && !p.isOp(end) {
		c := pyCase{value: p.namedExpr()}
		if p.take("as") {
			c.target = p.target()
		}
		out = append(out, c)
		if !p.op(",") {
			break
		}
	}
	return out
}

func (p *pyParser) decorated() *pyStmt {
	st := &pyStmt{pos: p.cur().pos}
	var decos []*pyExpr
	for p.op("@") {
		decos = append(decos, p.namedExpr())
		if p.cur().kind != pyNewline {
			p.fail()
			return st
		}
		p.i++
	}
	p.take("async")
	switch {
	case p.word("def"):
		st.kind, st.fn = sDef, p.def(decos)
	case p.word("class"):
		st.kind, st.class = sClass, p.classDef(decos)
	default:
		p.fail()
	}
	return st
}

// typeParams reads the `[T: int]` of a generic function, class or alias: the
// names, and the types beside them.
func (p *pyParser) typeParams() (names []string, out []*pyExpr) {
	if !p.op("[") {
		return nil, nil
	}
	for p.err == nil && !p.op("]") {
		if !p.op("*") {
			p.op("**")
		}
		names = append(names, p.name())
		if p.op(":") {
			out = append(out, p.expr())
		}
		if p.op("=") {
			p.op("*")
			out = append(out, p.expr())
		}
		if !p.isOp("]") {
			p.need(",")
		}
	}
	return names, out
}

func (p *pyParser) def(decos []*pyExpr) *pyFunc {
	fn := &pyFunc{decos: decos, pos: p.cur().pos}
	p.i++
	fn.name = p.name()
	fn.types, fn.hints = p.typeParams()
	p.need("(")
	p.params(fn, ")", true)
	p.need(")")
	if p.op("->") {
		fn.hints = append(fn.hints, p.exprList(true))
	}
	fn.body = p.block()
	return fn
}

func (p *pyParser) params(fn *pyFunc, end string, hints bool) {
	for p.err == nil && !p.isOp(end) {
		var q pyParam
		switch {
		case p.op("/"):
			if !p.isOp(end) {
				p.need(",")
			}
			continue
		case p.op("**"):
			q.star = 2
		case p.op("*"):
			if p.op(",") {
				continue
			}
			q.star = 1
		}
		q.name = p.name()
		if hints && p.op(":") {
			p.op("*")
			fn.hints = append(fn.hints, p.expr())
		}
		if p.op("=") {
			q.def = p.expr()
		}
		fn.params = append(fn.params, q)
		if !p.isOp(end) {
			p.need(",")
		}
	}
}

func (p *pyParser) classDef(decos []*pyExpr) *pyClass {
	c := &pyClass{decos: decos}
	p.i++
	c.name = p.name()
	c.types, c.hints = p.typeParams()
	if p.op("(") {
		c.bases = p.callArgs()
	}
	c.body = p.block()
	return c
}

// isMatch tells the statement from a variable called match: its line ends
// with a colon and a block of cases follows.
func (p *pyParser) isMatch() bool {
	for j := p.i + 1; j < len(p.t); j++ {
		if p.t[j].kind == pyNewline {
			return p.t[j-1].kind == pyOp && p.t[j-1].s == ":" && j+2 < len(p.t) && p.t[j+1].kind == pyIndent && p.t[j+2].s == "case"
		}
	}
	return false
}

func (p *pyParser) matchStmt(st *pyStmt) {
	p.i++
	st.kind, st.value = sMatch, p.exprList(true)
	p.need(":")
	p.i += 2 // the line's end and the indentation, seen by isMatch
	for p.err == nil && p.cur().kind != pyDedent {
		if !p.take("case") {
			p.fail()
			return
		}
		c := pyCase{value: p.pattern()}
		if p.take("if") {
			c.cond = p.namedExpr()
		}
		c.body = p.block()
		st.cases = append(st.cases, c)
	}
	p.i++
}

// pattern reads the pattern of a case as an expression: every plain name in it
// is one the pattern binds.
func (p *pyParser) pattern() *pyExpr {
	out := &pyExpr{op: xTuple, pos: p.cur().pos}
	p.pat = true
	defer func() { p.pat = false }()
	for p.err == nil {
		out.list = append(out.list, p.starred())
		if !p.op(",") || p.isOp(":") || p.word("if") {
			break
		}
	}
	return out
}

// simple reads one statement of a line.
func (p *pyParser) simple() *pyStmt {
	t := p.cur()
	st := &pyStmt{pos: t.pos}
	if t.kind == pyName {
		switch t.s {
		case "pass", "break", "continue":
			p.i++
			st.kind, st.s = sPass, t.s
			return st
		case "return":
			p.i++
			st.kind = sReturn
			if !p.lineEnd() {
				st.value = p.exprList(true)
			}
			return st
		case "raise":
			p.i++
			st.kind = sRaise
			if !p.lineEnd() {
				st.list = append(st.list, p.expr())
				if p.take("from") {
					st.list = append(st.list, p.expr())
				}
			}
			return st
		case "del":
			p.i++
			st.kind, st.list = sDel, []*pyExpr{p.targets()}
			return st
		case "assert":
			p.i++
			st.kind, st.list = sAssert, []*pyExpr{p.expr()}
			if p.op(",") {
				st.list = append(st.list, p.expr())
			}
			return st
		case "global", "nonlocal":
			p.i++
			st.kind = sGlobal
			for {
				st.names = append(st.names, [2]string{p.name(), ""})
				if !p.op(",") {
					return st
				}
			}
		case "import":
			p.i++
			st.kind = sImport
			for {
				n := [2]string{p.dotted(), ""}
				if p.take("as") {
					n[1] = p.name()
				}
				st.names = append(st.names, n)
				if !p.op(",") {
					return st
				}
			}
		case "from":
			p.i++
			p.fromImport(st)
			return st
		case "type":
			// `type X = ...`, where type(x) is a call and type = 1 a variable.
			if n := p.peek(1); n.kind == pyName && !pyKeywords[n.s] {
				p.i += 2
				p.typeParams()
				p.need("=")
				st.kind, st.value = sExpr, p.expr()
				return st
			}
		}
	}
	return p.assignment(st)
}

func (p *pyParser) lineEnd() bool { return p.cur().kind == pyNewline || p.isOp(";") }

func (p *pyParser) fromImport(st *pyStmt) {
	st.kind, st.s = sFrom, p.dotted()
	if !p.take("import") {
		p.fail()
	}
	if p.op("*") {
		st.names = [][2]string{{"*", ""}}
		return
	}
	bracket := p.op("(")
	for p.err == nil {
		n := [2]string{p.name(), ""}
		if p.take("as") {
			n[1] = p.name()
		}
		st.names = append(st.names, n)
		if !p.op(",") || bracket && p.isOp(")") {
			break
		}
	}
	if bracket {
		p.need(")")
	}
}

func (p *pyParser) assignment(st *pyStmt) *pyStmt {
	value := func() *pyExpr {
		if p.word("yield") {
			return p.yield()
		}
		return p.exprList(true)
	}
	e := value()
	switch t := p.cur(); {
	case p.isOp("="):
		st.kind = sAssign
		for p.op("=") {
			if !pyAssignable(e) {
				p.fail()
			}
			st.list = append(st.list, e)
			e = value()
		}
		st.value = e
	case t.kind == pyOp && len(t.s) >= 2 && t.s[len(t.s)-1] == '=' && !slices.Contains([]string{"==", "!=", "<=", ">=", ":="}, t.s):
		p.i++
		if !pyAssignable(e) {
			p.fail()
		}
		st.kind, st.s, st.list, st.value = sAug, t.s[:len(t.s)-1], []*pyExpr{e}, value()
	case p.op(":"):
		// An annotation is run where the variable is one of a module or a class.
		hint := p.expr()
		st.kind, st.value, st.cases = sExpr, hint, []pyCase{{value: e}}
		if p.op("=") {
			st.kind, st.list, st.value = sAssign, []*pyExpr{e}, value()
			st.cases = []pyCase{{value: hint}}
		}
	default:
		st.kind, st.value = sExpr, e
	}
	return st
}

// pyAssignable reports what may stand left of an equals sign.
func pyAssignable(e *pyExpr) bool {
	switch e.op {
	case xName, xAttr, xIndex:
		return true
	case xStar:
		return e.s == "*" && pyAssignable(e.a)
	case xTuple, xList:
		return !slices.ContainsFunc(e.list, func(x *pyExpr) bool { return !pyAssignable(x) })
	}
	return false
}

// targets reads the variables of a for or a del, which end at `in`.
func (p *pyParser) targets() *pyExpr {
	first := p.target()
	if !p.isOp(",") {
		return first
	}
	out := &pyExpr{op: xTuple, pos: first.pos, list: []*pyExpr{first}}
	for p.op(",") {
		if p.word("in") || p.lineEnd() {
			break
		}
		out.list = append(out.list, p.target())
	}
	return out
}

func (p *pyParser) target() *pyExpr {
	pos := p.cur().pos
	if p.op("*") {
		return &pyExpr{op: xStar, s: "*", pos: pos, a: p.target()}
	}
	e := p.postfix()
	if !pyAssignable(e) {
		p.fail()
	}
	return e
}

func (p *pyParser) yield() *pyExpr {
	e := &pyExpr{op: xYield, pos: p.cur().pos}
	p.i++
	if p.take("from") {
		e.a = p.expr()
		return e
	}
	if t := p.cur(); t.kind != pyNewline && t.kind != pyEnd && !p.isOp(")") && !p.isOp(";") && !p.isOp("=") {
		e.a = p.exprList(true)
	}
	return e
}

// exprList reads one expression, or several as a tuple.
func (p *pyParser) exprList(star bool) *pyExpr {
	pos := p.cur().pos
	next := p.namedExpr
	if star {
		next = p.starred
	}
	first := next()
	if !p.isOp(",") {
		return first
	}
	out := &pyExpr{op: xTuple, pos: pos, list: []*pyExpr{first}}
	for p.op(",") {
		if t := p.cur(); t.kind == pyNewline || t.kind == pyEnd || t.kind == pyOp && strings.Contains(")]}:=;", t.s) {
			break
		}
		out.list = append(out.list, next())
	}
	return out
}

func (p *pyParser) starred() *pyExpr {
	pos := p.cur().pos
	for _, s := range []string{"*", "**"} {
		if p.op(s) {
			return &pyExpr{op: xStar, s: s, pos: pos, a: p.binary(1)}
		}
	}
	return p.namedExpr()
}

func (p *pyParser) namedExpr() *pyExpr {
	e := p.expr()
	if p.isOp(":=") {
		if e.op != xName {
			return p.fail()
		}
		p.i++
		return &pyExpr{op: xWalrus, s: e.s, pos: e.pos, a: p.expr()}
	}
	return e
}

func (p *pyParser) expr() *pyExpr {
	if !p.enter() {
		return p.fail()
	}
	defer func() { p.depth-- }()
	pos := p.cur().pos
	if p.take("lambda") {
		fn := &pyFunc{name: "<lambda>", pos: pos}
		p.params(fn, ":", false)
		p.need(":")
		fn.expr = p.expr()
		return &pyExpr{op: xLambda, pos: pos, fn: fn}
	}
	e := p.or()
	if p.pat {
		// In a pattern an `if` starts the guard, and `as` may stand anywhere.
		if p.take("as") {
			e = &pyExpr{op: xTuple, pos: pos, list: []*pyExpr{e, {op: xName, s: p.name()}}}
		}
		return e
	}
	if p.take("if") {
		cond := p.or()
		if !p.take("else") {
			return p.fail()
		}
		return &pyExpr{op: xIf, pos: pos, a: cond, b: e, c: p.expr()}
	}
	return e
}

func (p *pyParser) or() *pyExpr {
	return p.boolean("or", func() *pyExpr { return p.boolean("and", p.not) })
}

func (p *pyParser) boolean(word string, next func() *pyExpr) *pyExpr {
	e := next()
	for p.take(word) {
		e = &pyExpr{op: xBool, s: word, pos: e.pos, a: e, b: next()}
	}
	return e
}

func (p *pyParser) not() *pyExpr {
	pos, n := p.cur().pos, 0
	for p.take("not") {
		n++
	}
	e := p.comparison()
	if n > 0 {
		return &pyExpr{op: xUnary, s: "not", pos: pos, a: e}
	}
	return e
}

func (p *pyParser) comparison() *pyExpr {
	e := p.binary(1)
	var rest []*pyExpr
	for {
		t := p.cur()
		switch {
		case t.kind == pyOp && slices.Contains([]string{"==", "!=", "<", ">", "<=", ">="}, t.s):
			p.i++
		case p.word("in"):
			p.i++
		case p.word("is"):
			p.i++
			p.take("not")
		case p.word("not") && p.peek(1).kind == pyName && p.peek(1).s == "in":
			p.i += 2
		default:
			if rest == nil {
				return e
			}
			return &pyExpr{op: xTest, pos: e.pos, a: e, list: rest}
		}
		rest = append(rest, p.binary(1))
	}
}

// pyBinary is how tightly each operator binds.
var pyBinary = map[string]int{"|": 1, "^": 2, "&": 3, "<<": 4, ">>": 4, "+": 5, "-": 5, "*": 6, "/": 6, "//": 6, "%": 6, "@": 6}

func (p *pyParser) binary(level int) *pyExpr {
	e := p.unary()
	for {
		t := p.cur()
		n := pyBinary[t.s]
		if t.kind != pyOp || n < level {
			return e
		}
		p.i++
		if !p.enter() {
			return e
		}
		right := p.binary(n + 1)
		p.depth--
		e = &pyExpr{op: xBin, s: t.s, pos: e.pos, a: e, b: right}
	}
}

func (p *pyParser) unary() *pyExpr {
	pos := p.cur().pos
	var signs strings.Builder
	for {
		if t := p.cur(); t.kind == pyOp && (t.s == "-" || t.s == "+" || t.s == "~") {
			signs.WriteString(t.s)
			p.i++
			continue
		}
		break
	}
	e := p.postfix()
	if p.isOp("**") {
		if !p.enter() {
			return e
		}
		p.i++
		e = &pyExpr{op: xBin, s: "**", pos: pos, a: e, b: p.unary()}
		p.depth--
	}
	if sign := signs.String(); sign != "" {
		return &pyExpr{op: xUnary, s: sign, pos: pos, a: e}
	}
	return e
}

func (p *pyParser) postfix() *pyExpr {
	pos := p.cur().pos
	if p.take("await") {
		if !p.enter() {
			return p.fail()
		}
		defer func() { p.depth-- }()
		return &pyExpr{op: xAwait, pos: pos, a: p.postfix()}
	}
	e := p.atom()
	for p.err == nil {
		switch {
		case p.op("."):
			e = &pyExpr{op: xAttr, pos: p.cur().pos, a: e, s: p.name()}
		case p.op("("):
			e = &pyExpr{op: xCall, pos: e.pos, a: e, args: p.callArgs()}
		case p.op("["):
			e = &pyExpr{op: xIndex, pos: e.pos, a: e, b: p.subscript()}
		default:
			return e
		}
	}
	return e
}

func (p *pyParser) subscript() *pyExpr {
	item := func() *pyExpr {
		e := &pyExpr{op: xSlice, pos: p.cur().pos}
		if !p.isOp(":") {
			first := p.starred()
			if !p.isOp(":") {
				return first
			}
			e.a = first
		}
		for _, to := range []**pyExpr{&e.b, &e.c} {
			if p.op(":") && !p.isOp(":") && !p.isOp("]") && !p.isOp(",") {
				*to = p.expr()
			}
		}
		return e
	}
	first := item()
	if !p.isOp(",") {
		p.need("]")
		return first
	}
	out := &pyExpr{op: xTuple, pos: first.pos, list: []*pyExpr{first}}
	for p.op(",") {
		if p.isOp("]") {
			break
		}
		out.list = append(out.list, item())
	}
	p.need("]")
	return out
}

// callArgs reads the arguments of a call, after its bracket.
func (p *pyParser) callArgs() []pyArg {
	var out []pyArg
	for p.err == nil && !p.op(")") {
		var a pyArg
		switch {
		case p.op("**"):
			a.star, a.v = 2, p.expr()
		case p.op("*"):
			a.star, a.v = 1, p.expr()
		case p.cur().kind == pyName && p.peek(1).kind == pyOp && p.peek(1).s == "=":
			a.name = p.name()
			p.i++
			a.v = p.expr()
		default:
			a.v = p.namedExpr()
			if p.word("for") || p.word("async") {
				a.v = p.comprehension("gen", a.v, nil)
			}
		}
		out = append(out, a)
		if !p.isOp(")") {
			p.need(",")
		}
	}
	return out
}

func (p *pyParser) comprehension(kind string, a, b *pyExpr) *pyExpr {
	e := &pyExpr{op: xComp, s: kind, pos: a.pos, a: a, b: b}
	for p.err == nil && (p.word("for") || p.word("async")) {
		p.take("async")
		if !p.take("for") {
			return p.fail()
		}
		c := pyComp{target: p.targets()}
		if !p.take("in") {
			return p.fail()
		}
		c.iter = p.or()
		for p.take("if") {
			cond := p.or()
			if p.op(":=") {
				cond = &pyExpr{op: xWalrus, s: cond.s, pos: cond.pos, a: p.or()}
			}
			c.conds = append(c.conds, cond)
		}
		e.comps = append(e.comps, c)
	}
	return e
}

func (p *pyParser) atom() *pyExpr {
	t := p.cur()
	e := &pyExpr{pos: t.pos}
	switch t.kind {
	case pyNumber:
		p.i++
		e.op, e.s = xNum, t.s
		return e
	case pyString:
		return p.strings()
	case pyName:
		switch t.s {
		case "None", "True", "False":
			p.i++
			e.op, e.s = xConst, t.s
			return e
		}
		e.op, e.s = xName, p.name()
		return e
	case pyOp:
		if !p.enter() {
			return p.fail()
		}
		defer func() { p.depth-- }()
		switch t.s {
		case "...":
			p.i++
			e.op = xConst
			return e
		case "(":
			p.i++
			return p.bracket(e)
		case "[":
			p.i++
			e.op = xList
			return p.elements(e, "]", "list")
		case "{":
			p.i++
			return p.braces(e)
		}
	}
	return p.fail()
}

func (p *pyParser) bracket(e *pyExpr) *pyExpr {
	if p.op(")") {
		e.op = xTuple
		return e
	}
	if p.word("yield") {
		y := p.yield()
		p.need(")")
		return y
	}
	first := p.starred()
	if p.word("for") || p.word("async") {
		first = p.comprehension("gen", first, nil)
	} else if p.isOp(",") {
		e.op, e.list = xTuple, []*pyExpr{first}
		for p.op(",") {
			if p.isOp(")") {
				break
			}
			e.list = append(e.list, p.starred())
		}
		first = e
	}
	p.need(")")
	return first
}

func (p *pyParser) elements(e *pyExpr, end, kind string) *pyExpr {
	if p.op(end) {
		return e
	}
	return p.elementsAfter(e, p.starred(), end, kind)
}

// elementsAfter reads the rest of a list or a set whose first element is read.
func (p *pyParser) elementsAfter(e, first *pyExpr, end, kind string) *pyExpr {
	if p.word("for") || p.word("async") {
		c := p.comprehension(kind, first, nil)
		p.need(end)
		return c
	}
	e.list = append(e.list, first)
	for p.err == nil && !p.op(end) {
		if p.need(","); !p.isOp(end) {
			e.list = append(e.list, p.starred())
		}
	}
	return e
}

func (p *pyParser) braces(e *pyExpr) *pyExpr {
	e.op = xDict
	if p.op("}") {
		return e
	}
	if !p.isOp("**") {
		key := p.starred()
		if !p.op(":") {
			// Not read a second time: sets inside sets would double the work
			// at each level.
			e.op = xSet
			return p.elementsAfter(e, key, "}", "set")
		}
		v := p.expr()
		if p.word("for") || p.word("async") {
			c := p.comprehension(pyNameDict, key, v)
			p.need("}")
			return c
		}
		e.keys, e.list = append(e.keys, key), append(e.list, v)
		if !p.isOp("}") {
			p.need(",")
		}
	}
	for p.err == nil && !p.op("}") {
		if p.op("**") {
			e.keys, e.list = append(e.keys, nil), append(e.list, p.binary(1))
		} else {
			key := p.expr()
			p.need(":")
			e.keys, e.list = append(e.keys, key), append(e.list, p.expr())
		}
		if !p.isOp("}") {
			p.need(",")
		}
	}
	return e
}

// strings joins the literals that stand side by side.
func (p *pyParser) strings() *pyExpr {
	e := &pyExpr{op: xStr, pos: p.cur().pos}
	var pieces []pyPiece
	format := false
	for n := 0; p.cur().kind == pyString && p.err == nil; n++ {
		t := p.cur()
		p.i++
		if t.bytes {
			e.op = xBytes
		}
		if t.parts != nil {
			format = true
			pieces = append(pieces, p.pieces(t.parts)...)
			continue
		}
		pieces = append(pieces, pyPiece{text: t.s})
	}
	if format {
		e.op, e.pieces = xFormat, pieces
		return e
	}
	var b strings.Builder
	for _, x := range pieces {
		b.WriteString(x.text)
	}
	e.s = b.String()
	return e
}

func (p *pyParser) pieces(parts []pyPart) []pyPiece {
	if !p.enter() {
		return nil
	}
	defer func() { p.depth-- }()
	out := make([]pyPiece, 0, len(parts))
	for _, x := range parts {
		if x.expr == nil {
			out = append(out, pyPiece{text: x.text})
			continue
		}
		out = append(out, pyPiece{v: p.sub(x.expr), repr: x.repr, format: p.pieces(x.format)})
	}
	return out
}
