package domain

import "strings"

// ShellRefuses reports whether a POSIX shell takes no command line that v is
// put into. A shell reads a line whole before it runs the first command of it,
// so a line with an error of syntax runs nothing. v is refused when it is one
// line and, whether the program puts it in bare, between single or between
// double quotes, that line has an error, or v stays inside its quotes and has
// no substitution. Most regular expressions are refused: a word followed by a
// bracket, as in `\s*;(a|b)c(d)`, is an error.
//
// It knows errors that dash, the shell of busybox and bash share. What it does
// not know is no error, and a line without a certain one is not refused. ksh,
// zsh, fish, cmd.exe and PowerShell have another syntax, and a value put between
// backticks is read otherwise: a caller keeps what it asks for them.
func ShellRefuses(v string) bool {
	if strings.ContainsAny(v, "\n\r\x00") {
		return false
	}
	for _, quote := range []byte{0, '\'', '"'} {
		r := shellLine{v: v}
		if !r.refused(quote) {
			return false
		}
	}
	return true
}

// shellLine is a line read from left to right.
type shellLine struct {
	v string
	i int
	// word says that the byte before belongs to a word, which starts at start,
	// and command that a command can begin here.
	word, command bool
	start         int
	after         byte   // the operator before, when nothing stands between
	open          []byte // the open brackets: '(' of a subshell, '$' of a substitution
	closed        bool   // a subshell ended before
	redirected    bool   // this command has a redirection
	pattern       int    // where a pattern of extglob ended last, which is an error without it
	active        bool   // an operator or a substitution was read
}

// refused reads the value from inside the given quote, or from none.
func (r *shellLine) refused(quote byte) bool {
	if quote != 0 {
		end, closed, inert := shellQuoted(r.v, 0, quote)
		if !inert {
			return false
		} else if !closed {
			return true
		}
		r.i, r.word = end, true
	} else {
		r.command = true
	}
	for r.i < len(r.v) {
		if refused, known := r.next(); refused || !known {
			return refused
		}
	}
	// What only extglob accepts, and v adds no command to the line.
	return r.pattern > 0 && !r.active
}

// next reads one mark. refused says that it is an error; known is false where
// the reader cannot tell what the shell does with the rest.
func (r *shellLine) next() (refused, known bool) {
	c := r.v[r.i]
	peek := func(set string) bool { return r.i+1 < len(r.v) && strings.IndexByte(set, r.v[r.i+1]) >= 0 }
	if r.word && strings.IndexByte(" \t;|&()<>", c) >= 0 && r.i-r.start <= len("namespace") && reservedShell[r.v[r.start:r.i]] {
		return false, false // the grammar behind it is another one
	}
	switch c {
	case ' ', '\t':
		r.word = false
		r.i++
		return false, true
	case '#':
		if !r.word {
			return false, false // a comment hides the rest
		}
	case ';', '|', '&':
		if c == ';' && peek(";&") || c == '&' && peek(">") {
			return false, false // of a case, and a redirection
		} else if r.after == ';' {
			return false, false // of a case, or a mistake a shell forgives
		} else if r.after != 0 {
			return true, true // two operators with nothing between
		}
		if c == '|' && peek("|&") || c == '&' && peek("&") {
			r.i++
		}
		r.i++
		r.word, r.command, r.closed, r.redirected, r.active, r.after = false, true, false, false, true, c
		return false, true
	case ')':
		return r.closeBracket()
	case '(':
		return r.openBracket()
	}
	if r.closed && c != '<' && c != '>' {
		return c < '0' || c > '9', false // a word behind a subshell, not 2>x
	}
	if !r.word {
		r.start = r.i
	}
	switch c {
	case '`':
		return false, false
	case '\\':
		r.i++
	case '\'', '"':
		end, closed, inert := shellQuoted(r.v, r.i+1, c)
		if !closed || !inert {
			return false, false
		}
		r.i = end - 1
	case '$', '<', '>':
		if peek("(") && !(r.i+2 < len(r.v) && r.v[r.i+2] == '(') {
			r.open = append(r.open, '$')
			r.i += 2
			r.word, r.command, r.active, r.after = false, true, true, 0
			return false, true
		}
		if peek("({'\"[") && c == '$' || peek("(<>&|") && c != '$' {
			return false, false
		}
		if c != '$' {
			r.i++
			r.word, r.closed, r.after, r.redirected = false, false, 0, true
			return false, true
		}
	}
	r.i++
	r.word, r.command, r.after = true, false, 0
	return false, true
}

func (r *shellLine) closeBracket() (refused, known bool) {
	if r.after == '(' || r.after == '|' {
		return true, true
	}
	n := len(r.open)
	if n == 0 {
		return false, false // of the template, whose own text goes on behind it
	}
	r.closed = r.open[n-1] == '('
	r.word, r.command, r.after = !r.closed, false, 0
	r.start = r.i
	r.i++
	r.open = r.open[:n-1]
	return false, true
}

func (r *shellLine) openBracket() (refused, known bool) {
	behind := strings.TrimLeft(r.v[r.i+1:], " \t")
	switch {
	case behind == "" || behind[0] == ')':
		return false, false // a function, or not all of it
	case r.closed:
		return true, true
	case r.word:
		switch before := r.v[r.i-1]; {
		case before == ')' && r.pattern == r.i:
			return true, true
		case before == '=':
			return false, false // an array
		case strings.IndexByte("?*+@!", before) < 0:
			return true, true
		}
		// bash reads x*(a|b) as one word when it is told to (extglob).
		end, ok := shellPattern(r.v, r.i)
		if !ok {
			return false, false
		}
		r.i, r.pattern = end, end
		return false, true
	case r.redirected:
		return false, false
	case !r.command:
		return true, true
	case behind[0] == '(':
		return false, false // arithmetic
	}
	r.open = append(r.open, '(')
	r.i++
	r.after, r.active = '(', true
	return false, true
}

// shellPattern returns where the brackets that open at i end. ok is false when
// they do not, or when the shell runs something between them.
func shellPattern(v string, i int) (end int, ok bool) {
	for depth := 0; i < len(v); i++ {
		switch c := v[i]; c {
		case '(':
			depth++
		case ')':
			if depth--; depth == 0 {
				return i + 1, true
			}
		case '\\':
			i++
		case '\'', '"':
			end, closed, inert := shellQuoted(v, i+1, c)
			if !closed || !inert {
				return 0, false
			}
			i = end - 1
		case '`', '$', '<', '>':
			if c == '`' || i+1 < len(v) && (v[i+1] == '(' || v[i+1] == '{') {
				return 0, false
			}
		}
	}
	return 0, false
}

// shellQuoted reads from inside a quote to behind its end. inert is false where
// the shell runs something inside, or v ends in the middle of an escape.
func shellQuoted(v string, i int, quote byte) (end int, closed, inert bool) {
	for ; i < len(v); i++ {
		switch c := v[i]; {
		case c == quote:
			return i + 1, true, true
		case quote == '\'':
		case c == '\\':
			if i++; i == len(v) {
				return i, false, false
			}
		case c == '`', c == '$' && i+1 < len(v) && strings.IndexByte("({[", v[i+1]) >= 0:
			return i, false, false
		}
	}
	return i, false, true
}

// reservedShell are the words with a grammar of their own.
var reservedShell = map[string]bool{"case": true, "esac": true, "in": true, "for": true, "select": true, "function": true, "coproc": true, "[[": true, "]]": true,
	"if": true, "then": true, "else": true, "elif": true, "fi": true, "do": true, "done": true, "while": true, "until": true, "!": true, "{": true, "}": true, "time": true, "namespace": true}

// CommandArgument reports whether the name of a tool's argument, in lower case
// and without "_", says that it holds a command line or a program.
func CommandArgument(name string) bool {
	for _, s := range []string{"command", "commands", "commandline", "cmd", "script", "scripts", "shell", "code", "source", "snippet", "run", "exec", "entrypoint"} {
		if strings.HasSuffix(name, s) {
			return true
		}
	}
	return false
}
