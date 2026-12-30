package rules

import (
	"path"
	"regexp"
	"strings"
)

// This file tells where a fetched value is in the shell command that a
// program builds around it. A value that is the program, or the file that a
// shell or an interpreter reads, is run. A value that is an argument of
// another command is an injection, which is a lesser harm than the run.

const (
	valueFetched = '\x01' // a value that is fetched, or decoded, or given to the function
	valueOther   = '\x00' // any other value
)

var (
	commandCut  = regexp.MustCompile(`\s*(?:&&|\|\||[;&|\n])\s*|\b(?:do|then|else)\s+`)
	formatHole  = regexp.MustCompile(`%[-+ #0-9.]*[sdrif]|\{[A-Za-z0-9_.]*\}`)
	commandLead = map[string]bool{wordSudo: true, "nohup": true, wordStartCmd: true, "call": true, wordOpen: true, "exec": true, wordCommand: true, "env": true, "time": true, "nice": true,
		"cmd": true, "cmd.exe": true, "/c": true, "/k": true, "/b": true, "/min": true, "/wait": true, "xdg-open": true, "setsid": true}
)

// maxSkeleton is how far a name that holds a command is followed into the commands that are made of it.
const maxSkeleton = 3

const (
	// maxLiteral is how much of a string that a name holds is written in a
	// command for each use of the name: the end of it, which is what comes
	// before the value (r = "cd /x && bash -c").
	maxLiteral = 128
	// maxSubstituted is how much text the names of an expression may write
	// into its command in all, from the strings and the commands that they hold.
	maxSubstituted = 8192
)

// commandSkeleton writes an expression of a string as the text that it makes:
// what is written in quotes stays, and each other value is a mark that says
// whether it holds a fetched value. A command that the names in it make too
// long to follow is written as the value that it holds, which is a run.
func (f *flow) commandSkeleton(expr string) string {
	return f.skeleton(expr, 0)
}

func (f *flow) skeleton(expr string, depth int) string {
	var b strings.Builder
	spent := 0 // the text that names wrote in b
	formatted := strings.Contains(expr, "%") || strings.Contains(expr, ".format")
	whole := formatted && f.holds(expr)
	for i := 0; i < len(expr); {
		c := expr[i]
		switch {
		case c == ' ' || c == '\t' || c == '+':
			i++
		case c == '"' || c == '\'' || c == '`' || (i+1 < len(expr) && strings.IndexByte("fFrRbBuU", c) >= 0 && (expr[i+1] == '"' || expr[i+1] == '\'')):
			template := c == '`'
			for expr[i] != '"' && expr[i] != '\'' && expr[i] != '`' {
				template = template || c == 'f' || c == 'F'
				i++
			}
			q := expr[i]
			j := i + 1
			for j < len(expr) && expr[j] != q {
				if expr[j] == '\\' {
					j++
				}
				j++
			}
			body := expr[i+1 : min(j, len(expr))]
			i = min(j+1, len(expr))
			if template {
				spent += f.templateText(&b, body)
			} else if whole {
				b.WriteString(formatHole.ReplaceAllString(body, string(valueFetched)))
			} else {
				b.WriteString(body)
			}
		default:
			j := i
			for j < len(expr) && expr[j] != '+' && expr[j] != '"' && expr[j] != '\'' && expr[j] != '`' {
				if strings.IndexByte("([{", expr[j]) >= 0 { // a call or an index is one value
					j = bracketEnd(expr, j)
					continue
				}
				j++
			}
			term := strings.TrimSpace(expr[i:j])
			i = max(j, i+1)
			var text string
			switch {
			case term == "" || term[0] == '%' || strings.HasPrefix(term, ".format"):
			case depth < maxSkeleton && bareName.MatchString(term) && f.mixedCommand(term) != "":
				text = f.mixedCommand(term)
			case f.holds(term): // a name that holds a value is the value, whatever string it held before
				b.WriteByte(valueFetched)
			case bareName.MatchString(term) && f.literalCommand(term) != "":
				// A name that holds a plain string is that string in the command,
				// so `r = "bash -c"; os.system(r + " '" + v + "'")` runs the value.
				text = f.literalCommand(term)
			default:
				b.WriteByte(valueOther)
			}
			if spent += len(text); spent > maxSubstituted {
				return f.unfollowed(expr)
			}
			b.WriteString(text)
		}
	}
	return b.String()
}

// unfollowed is the text of a command that is too long to follow: the value
// that it holds, if it holds one, so that a command that is padded to be too
// long is reported as a run and not passed.
func (f *flow) unfollowed(expr string) string {
	if f.holds(expr) {
		return string(valueFetched)
	}
	return string(valueOther)
}

// templateText writes the body of a template string, where {x} and ${x} are
// values, and says how much text the names in it wrote.
func (f *flow) templateText(b *strings.Builder, body string) (spent int) {
	for i := 0; i < len(body); i++ {
		if body[i] != '{' && (body[i] != '$' || i+1 >= len(body) || body[i+1] != '{') {
			b.WriteByte(body[i])
			continue
		}
		if body[i] == '$' {
			i++
		}
		end := bracketEnd(body, i)
		inner := body[i+1 : max(i+1, end-1)]
		switch {
		case f.holds(inner):
			b.WriteByte(valueFetched)
		case bareName.MatchString(strings.TrimSpace(inner)) && f.literalCommand(strings.TrimSpace(inner)) != "":
			lit := f.literalCommand(strings.TrimSpace(inner))
			b.WriteString(lit)
			spent += len(lit)
		default:
			b.WriteByte(valueOther)
		}
		i = end - 1
	}
	return spent
}

// bracketEnd is the index after the bracket that closes the one at s[at].
func bracketEnd(s string, at int) int {
	depth := 0
	for i := at; i < len(s); i++ {
		switch s[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth--; depth <= 0 {
				return i + 1
			}
		}
	}
	return len(s)
}

// holds says whether a piece of an expression holds a fetched value, an argument or the name of a file that a download is saved in.
func (f *flow) holds(piece string) bool {
	masked := f.mask(piece)
	in := f.scan(masked, piece)
	if in.from > fromNothing || in.param || f.pathIn(piece, masked) > fromNothing { // a name of a file that holds a download
		return true
	}
	root, _, dotted := strings.Cut(strings.TrimSpace(piece), ".") // the name of a file, or a part of it
	return dotted && bareName.MatchString(root) && f.pathIn(root, root) > fromNothing
}

// mixedCommand is the text of a name that holds a command that was built around a value.
func (f *flow) mixedCommand(name string) string {
	for _, sc := range f.scopes() {
		if s, ok := f.mixed[sc+name]; ok {
			return s
		}
	}
	return ""
}

// literalCommand is the plain string that a name holds, so the command a value
// is built into shows the interpreter that a name stands for (r = "bash -c").
func (f *flow) literalCommand(name string) string {
	for _, sc := range f.scopes() {
		if s, ok := f.lits[sc+name]; ok {
			return s[max(0, len(s)-maxLiteral):]
		}
	}
	return ""
}

// fetchedCommand says whether a fetched value is the program of a command, or
// the file or the script that a shell or an interpreter is given.
func fetchedCommand(skeleton string) bool {
	made := map[string]bool{} // the files that an earlier command made executable
	for _, c := range commandCut.Split(skeleton, -1) {
		words := strings.Fields(c)
		if len(words) > 1 && words[0] == wordChmod && modeWord.MatchString(" "+words[1]+" ") {
			for _, w := range words[2:] {
				made[path.Clean(w)] = true
			}
		} else if len(words) > 0 && made[path.Clean(words[0])] {
			return true // the file is run in the command that made it executable
		}
		if fetchedFirst(words) {
			return true
		}
	}
	return false
}

// interpretsFetched is fetchedCommand for the name of a file: only an interpreter that is given it runs it. A file that
// is opened (open report.pdf) or that another program reads is data.
func interpretsFetched(skeleton string) bool {
	for _, c := range commandCut.Split(skeleton, -1) {
		words := strings.Fields(c)
		for len(words) > 0 && commandLead[strings.ToLower(words[0])] {
			words = words[1:]
		}
		if len(words) > 1 && interpreter(strings.Trim(words[0], "\"'")) && fetchedFirst(words) {
			return true
		}
	}
	return false
}

func fetchedFirst(words []string) bool {
	for i := 0; i < len(words); i++ {
		w := words[i]
		lower := strings.ToLower(strings.Trim(w, "\"'"))
		switch {
		case commandLead[lower] || assignWord.MatchString(w):
		case interpreter(lower) && !strings.ContainsAny(lower, "\x00\x01"):
			for _, a := range words[i+1:] {
				if scriptFlag[strings.ToLower(a)] {
					return strings.ContainsRune(strings.Join(words[i+1:], " "), valueFetched)
				}
			}
			for _, a := range words[i+1:] {
				if !strings.HasPrefix(a, "-") {
					return strings.ContainsRune(a, valueFetched) // the file that it reads
				}
			}
			return false
		case strings.HasPrefix(lower, "-") && i > 0:
		default:
			return strings.ContainsRune(w, valueFetched) && path.Base(lower) != "" // the program itself
		}
	}
	return false
}
