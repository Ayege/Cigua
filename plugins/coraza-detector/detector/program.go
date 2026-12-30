package detector

import (
	"regexp"
	"strings"
)

// A value can be a whole program: a tool runs it, or writes it to a file that is
// run. Its lines hold separators and names that are commands somewhere, and what
// they do is not in the form of any one of them. So the rules that structure.go
// overrules in an argument count in a program as the rule set has them. Text
// about a program (a page with a listing, a sentence that quotes a line) is no
// program: nearly every line has to read as one.

const programShare = 4 // at most one line in this many may read as something else

var (
	// pythonHead is a line that a Python program has and little else.
	pythonHead = regexp.MustCompile(`^(?:import [A-Za-z_][\w.]*(?: as \w+)?(?:\s*[,;#].*)?|from [A-Za-z_.][\w.]* import [\w*(].*|(?:async )?def \w+\(.*|class \w+(?:\(.*\))?:.*|` +
		`(?:async )?with .+ as [\w(].*:.*|(?:for .+ in .+|while .+|if .+|elif .+|except\b.*|try|else|finally):(?:\s*#.*)?|@\w[\w.]*(?:\(.*\))?|(?:exec|eval|print|open|__import__)\(.*)$`)
	// pythonLine is any other line of one.
	pythonLine = regexp.MustCompile(`^(?:#.*|(?:return|raise|yield|assert|del|global|nonlocal|await)\b.*|pass|break|continue|[A-Za-z_][\w.]*(?:\[.*\])?(?:\s*,\s*[A-Za-z_]\w*)*(?:: ?[\w\[\], .|]+)? ?[-+*/%|&^]?= ?\S.*|` +
		`[A-Za-z_][\w.]*(?:\(.*|\[.*)|(?:[)\]}(\d]|[rbfuRBFU]{0,2}["']).*|(?:(?:async )?for .+ in .+|while .+|if .+|elif .+|with .+|match .+|case .+|except\b.*|else|try|finally):.*)$`)
	shellHead = regexp.MustCompile(`^#!\s*/\S*\b(?:(?:ba|z|k|da)?sh|python[\d.]*|env)\b`)
	// shellWord is a line of a shell script that is no command.
	shellWord = regexp.MustCompile(`^(?:#.*|[A-Za-z_]\w*=\S*|(?:if|for|while|until|case)\b.*(?:;\s*(?:then|do)|\bin)|then|do|done|fi|else|esac|;;|\w+ ?\(\) ?\{|\{|\}|set -\w+)$`)
)

// readsAsProgram reports whether v reads as a program, in Python or in shell.
func readsAsProgram(v string) bool {
	if shellHead.MatchString(v) {
		return true
	}
	lines, head, python, shell, commands := 0, 0, 0, 0, 0
	open := 0    // brackets a statement of Python left open
	quoted := "" // the marks that opened a text of several lines
	continued := false
	for line := range strings.Lines(v) {
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		lines++
		inside := open > 0 || quoted != "" || continued
		continued = strings.HasSuffix(line, `\`)
		quoted = tripleQuote(line, quoted)
		if quoted == "" {
			open = max(0, open+strings.Count(line, "(")+strings.Count(line, "[")+strings.Count(line, "{")-strings.Count(line, ")")-strings.Count(line, "]")-strings.Count(line, "}"))
		}
		switch {
		case pythonHead.MatchString(line):
			head++
			python++
		case inside, pythonLine.MatchString(line):
			python++
		}
		switch {
		case shellWord.MatchString(line):
			shell++
		case shellCommand(line):
			shell++
			commands++
		}
	}
	return head > 0 && (lines-python)*programShare <= lines || commands > 1 && shell == lines
}

// tripleQuote returns the marks of the text of several lines that is open after
// line, given the ones open before it.
func tripleQuote(line, open string) string {
	for {
		if open != "" {
			i := strings.Index(line, open)
			if i < 0 {
				return open
			}
			line, open = line[i+3:], ""
		}
		i := strings.IndexAny(line, "'\"")
		for i >= 0 && !strings.HasPrefix(line[i:], `"""`) && !strings.HasPrefix(line[i:], "'''") {
			line = line[i+1:]
			i = strings.IndexAny(line, "'\"")
		}
		if i < 0 {
			return ""
		}
		open, line = line[i:i+3], line[i+3:]
	}
}

// shellCommand reports whether line runs a program somebody would run from a
// script: a known one, with an argument no sentence has when its name is a word.
func shellCommand(line string) bool {
	ws, _ := words(line, 0)
	for len(ws) > 1 && (wrappers[strings.ToLower(ws[0].text)] || assignment.MatchString(ws[0].text)) {
		ws = ws[1:]
	}
	if len(ws) == 0 {
		return false
	}
	name := ws[0].program()
	switch {
	case programPath.MatchString(ws[0].text):
		return true
	case !isProgram(name) || strings.HasSuffix(ws[0].text, ":"):
		return false
	}
	return !englishPrograms[name] || len(ws) > 1 && ws[1].isArgument(len(ws) == 2)
}

// programs returns the values of args that read as a program, but for those of
// an argument that its tool runs (sinkArg), which cigua-code-safety reads.
func programs(args [][2]string) map[string]bool {
	out := map[string]bool{}
	for _, kv := range args {
		if !sinkArg(kv[0]) && readsAsProgram(kv[1]) {
			out[kv[1]] = true
		}
	}
	return out
}
