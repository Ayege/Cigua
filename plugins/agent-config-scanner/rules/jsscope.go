package rules

import (
	"bytes"
	"math"
	"regexp"
	"strings"
)

// This file says how far a name of JavaScript reaches. A name that var, let or
// const sets in a function is seen in that function alone, and code that a
// compiler wrote uses the same short names in each: one "var tmp = Function"
// must not make every other tmp of the file a call that runs code. Where the
// braces are in doubt, a name reaches the whole text.

// jsScope is the body of a function, with the function around it.
type jsScope struct {
	to    int // the line it closes on
	outer *jsScope
	depth int
	names map[string]string // what the names that it declares stand for
	vars  map[string]taint  // what the names that it declares hold
	own   map[string]bool   // the names that it declares with var, which reach all of it
}

// maxFunctions is how many functions inside each other are told apart: a name
// of one deeper down is taken for one of the last that is.
const maxFunctions = 64

var (
	jsDeclares = regexp.MustCompile(`^(?:export\s+)?(?:var|let|const)\s`)
	// jsVars holds the names that a line declares with var, up to the first value.
	jsVars = regexp.MustCompile(`^\s*var\s+([\w$]+(?:\s*,\s*[\w$]+)*)`)
	// jsControl ends the text before a parenthesis that opens no list of
	// parameters.
	jsControl = regexp.MustCompile(`(?:^|[^\w$.])(?:if|for|while|switch|with|catch|await)\s*$`)
)

// jsScopes returns, for each line of a reading of JavaScript, the innermost
// function that is open where the line starts. The reading holds each string on
// one line and no comment (skilllex.go), so its braces are those of the code.
func jsScopes(text []byte, first int) map[int]*jsScope {
	type open struct {
		brace   bool
		control bool // a parenthesis after if, for, while, ...
		fn      *jsScope
	}
	at := map[int]*jsScope{}
	var stack []open
	var in *jsScope
	last := byte(0)    // the last byte of code that is no blank
	arrow := false     // the last two bytes are =>
	params := false    // the last bracket that closed held the parameters of a function
	var before []byte  // the code of the line up to a parenthesis, for the word before it
	var carried []byte // the end of the line before, when the word may stand there
	line := first
	for off := 0; off < len(text); line++ {
		end := bytes.IndexByte(text[off:], '\n')
		next := len(text)
		if end >= 0 {
			end, next = off+end, off+end+1
		} else {
			end = len(text)
		}
		if in != nil {
			at[line] = in
		}
		l := []byte(maskJS(string(text[off:end])))
		off = next
		if m := jsVars.FindSubmatch(l); m != nil && in != nil {
			for _, n := range bytes.Split(m[1], []byte{','}) {
				in.own[string(bytes.TrimSpace(n))] = true
			}
		}
		for i, c := range l {
			switch c {
			case ' ', '\t', '\r':
				continue
			case '(', '[':
				before = l[max(0, i-16):i]
				if len(bytes.TrimSpace(l[:i])) == 0 {
					before = carried
				}
				stack = append(stack, open{control: c == '[' || jsControl.Match(before)})
			case '{':
				o := open{brace: true, fn: in}
				if (arrow || (last == ')' && params)) && (in == nil || in.depth < maxFunctions) {
					n := &jsScope{to: math.MaxInt, outer: in, names: map[string]string{}, vars: map[string]taint{}, own: map[string]bool{}}
					if in != nil {
						n.depth = in.depth + 1
					}
					in = n
				}
				stack = append(stack, o)
			case ')', ']', '}':
				params = false
				if n := len(stack); n > 0 {
					o := stack[n-1]
					stack = stack[:n-1]
					if o.brace != (c == '}') {
						return nil // brackets that do not pair: nothing is known of the scopes
					}
					if o.brace && in != o.fn {
						in.to = line
						in = o.fn
					}
					params = c == ')' && !o.control
				}
			}
			arrow = last == '=' && c == '>'
			last = c
		}
		if t := bytes.TrimSpace(l); len(t) > 0 {
			carried = append([]byte(nil), t[max(0, len(t)-16):]...)
		}
	}
	return at
}

// maskJS is maskStrings for JavaScript, where a brace is code in a template and
// is text in a string of single or double quotes.
func maskJS(s string) string {
	if !strings.ContainsAny(s, `"'`) {
		return maskStrings(s)
	}
	b := []byte(s)
	var q byte
	depth := 0 // braces open in a template: what is in them is left to maskStrings
	for i := 0; i < len(b); i++ {
		switch c := b[i]; {
		case q == '`':
			switch {
			case c == '\\':
				i++
			case c == '`' && depth == 0:
				q = 0
			case c == '{':
				depth++
			case c == '}' && depth > 0:
				depth--
			}
		case q != 0:
			switch c {
			case '\\':
				i++
			case q:
				q = 0
			case '{', '}':
				b[i] = ' '
			}
		case c == '\'' || c == '"' || c == '`':
			q, depth = c, 0
		}
	}
	return maskStrings(string(b))
}

// mask is maskStrings as the language of the text writes its strings.
func (f *flow) mask(s string) string {
	if f.lang == langJS {
		return maskJS(s)
	}
	return maskStrings(s)
}

// enclosing is the innermost function that is open all through the statement, or
// nil at the top of the text and where that is not known.
func (f *flow) enclosing() *jsScope {
	in := f.scopeOf[f.at.line]
	for in != nil && in.to <= f.at.last {
		in = in.outer // the function closes in the statement
	}
	return in
}

// scopeAlias keeps what a name stands for in the function that declares it. It
// is false when the name reaches the whole text.
func (f *flow) scopeAlias(target, name string) bool {
	in := f.enclosing()
	if in == nil {
		return false
	}
	if in.names[target] != name {
		in.names[target], f.changed = name, true
	}
	return true
}

// aliasFor is what a name stands for where the statement is.
func (f *flow) aliasFor(name string) (string, bool) {
	for in := f.scopeOf[f.at.line]; in != nil; in = in.outer {
		if a, ok := in.names[name]; ok {
			return a, true
		}
	}
	a, ok := f.alias[name]
	return a, ok
}

// taintLocal is taintVar for a name that the statement declares, or for the
// parameter of a callback in it: neither is seen outside the function around
// the statement.
func (f *flow) taintLocal(name string, t taint) {
	in := f.enclosing()
	if in == nil {
		f.taintVar(name, t)
		return
	}
	if t > fromNothing && (t < fromParam || f.probe) && in.vars[name] < t {
		in.vars[name], f.changed = t, true
	}
}

// taintSet is taintVar for a name that a statement sets and does not declare: it
// is that of the nearest function that declares it with var. A let of a block is
// not looked for, since the name may be another one outside the block.
func (f *flow) taintSet(name string, t taint) {
	for in := f.enclosing(); in != nil; in = in.outer {
		if in.own[name] {
			if t > fromNothing && (t < fromParam || f.probe) && in.vars[name] < t {
				in.vars[name], f.changed = t, true
			}
			return
		}
	}
	f.taintVar(name, t)
}

// localTaint is what such a name holds where the statement is.
func (f *flow) localTaint(name string) taint {
	var worst taint
	for in := f.scopeOf[f.at.line]; in != nil; in = in.outer {
		worst = max(worst, in.vars[name])
	}
	return worst
}
