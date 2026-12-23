package rules

import (
	"regexp"
	"strings"
)

// This file is the one reading of the word that names a program in a text of
// shell. Every rule that asks which program a command starts (the flow rules,
// the pipe reader of the behaviour rules, the critical rule of a download
// piped into a shell, the installer check) asks commandName, through
// shellCommand, and the rules that look for the name of a downloader or a
// decoder in a text read the text as plainShell writes it.

var (
	// locatedWord is a substitution that prints where a program is: $(which curl), $(command -v curl), `type -P sh`.
	locatedWord = regexp.MustCompile(`^(?:\$\(\s*|\x60\s*)(?:which|whence(?:\s+-p)?|command\s+-v|type\s+-[pP])\s+([^\s)\x60$]+)\s*[)\x60]$`)
	// defaultWord is a parameter with the value that it has when it is not set: ${SHELL:-sh}, ${CURL-curl}, ${X:=bash}.
	defaultWord = regexp.MustCompile(`^\$\{\w+:?[-=]([^{}]+)\}$`)
)

// locatedText and defaultText are locatedWord and defaultWord anywhere in a text.
var (
	locatedText = regexp.MustCompile(`\$\(\s*(?:which|whence(?:\s+-p)?|command\s+-v|type\s+-[pP])\s+([^\s)\x60$]+)\s*\)|\x60\s*(?:which|whence(?:\s+-p)?|command\s+-v|type\s+-[pP])\s+([^\s)\x60$]+)\s*\x60`)
	defaultText = regexp.MustCompile(`\$\{\w+:?[-=]([^{}$]+)\}`)
)

// foldedCommands are the commands whose name the rules compare as it is
// written; a disk that does not tell the case of a name apart (macOS,
// Windows) starts SUDO as sudo, so these and the wrappers are read in lower case.
var foldedCommands = func() map[string]bool {
	m := map[string]bool{wordChmod: true, "tee": true, "cat": true, "base64": true, "source": true}
	for _, c := range fetchCmds {
		m[c.name] = true
	}
	return m
}()

// commandName is the program that a word of a shell names when the shell
// runs it: the word without its quotes and backslashes (cu”rl, c\url and
// "curl" are curl), without its directory (/usr/bin/curl, $HOME/bin/curl),
// through a substitution that only finds the program ($(which curl),
// $(command -v curl)) and by the default of a parameter (${SHELL:-sh}).
// sure is false for a word that is made where the text does not say: a
// variable, another substitution, a glob (/bin/b?sh), $'...'. Such a word is
// returned as it is written, without the quotes around it, and a rule that
// would pass a harmless program does not pass it (unresolved).
func commandName(word string, lang flowLang) (name string, sure bool) {
	raw := strings.TrimSpace(word)
	if raw == "?" || raw == "%" || strings.HasPrefix(raw, "?{") || strings.HasPrefix(raw, "%{") {
		return raw, true // Where-Object and ForEach-Object of PowerShell, by their short names
	}
	w := raw
	for n := 0; n < 3; n++ {
		w = plainWord(w, lang)
		if m := locatedWord.FindStringSubmatch(w); m != nil {
			w = m[1]
		} else if m := defaultWord.FindStringSubmatch(w); m != nil {
			w = m[1]
		} else {
			break
		}
	}
	if strings.Contains(w, "://") {
		return w, true // an address is no program
	}
	if oneWordSpan(w) {
		// One word in backquotes is a name in a document. In a shell it is the output of that program, run as a
		// command, and the program has the input of the command: after a pipe a shell in backquotes reads what the
		// pipe gives (spanProgram), in a document too, and in a script any program in backquotes does (scriptSpan).
		return w, true
	}
	name = w
	if lang == langPS || windowsPath(w) {
		name = winBase(w)
	} else if at := lastSlash(w); at >= 0 && at+1 < len(w) {
		name = w[at+1:]
	}
	if name == "" || unresolved(name) || (name != w && (strings.ContainsAny(name, "*?") || globSet.MatchString(name))) {
		return strings.Trim(raw, "\"'"), false
	}
	if l := strings.ToLower(name); l != name && (wrapperWord[l] || foldedCommands[l]) {
		name = l
	}
	return name, true
}

// unresolved reports whether a command, as commandName returns it, is a word
// whose program the text does not say.
func unresolved(cmd string) bool {
	if oneWordSpan(cmd) {
		return false
	}
	if strings.ContainsAny(cmd, "$\x60") || (len(cmd) > 2 && cmd[0] == '%' && cmd[len(cmd)-1] == '%') {
		return true
	}
	if strings.Contains(cmd, "://") || (!strings.ContainsAny(cmd, "*?") && !globSet.MatchString(cmd)) {
		return false
	}
	// a pattern names the file that matches it, and without a directory the shell then finds that name on PATH: c?rl is
	// curl where a file named curl lies. What a document writes with the same signs is no pattern: **bold**, a
	// bullet, [1], [text](address), a question
	return strings.Contains(cmd, "/") || (patternWord.MatchString(cmd) && cmd[0] != '*' && cmd != "?" && !wholeSet.MatchString(cmd))
}

// oneWordSpan reports whether a word is one word in backquotes with no variable in it: a name in a document, and in
// a shell a command with no arguments whose output is run.
func oneWordSpan(w string) bool {
	return len(w) > 2 && w[0] == '\x60' && w[len(w)-1] == '\x60' && !strings.ContainsAny(w[1:len(w)-1], " \t$\x60")
}

// spanProgram is the shell or the interpreter that one word in backquotes names: `sh` is sh, `/bin/bash`
// is bash. It has the input of the command that it is written in, so that after a pipe it reads what the pipe gives.
func spanProgram(w string) (string, bool) {
	if !oneWordSpan(w) {
		return "", false
	}
	in, sure := commandName(w[1:len(w)-1], langSh)
	return in, sure && interpreter(in)
}

// scriptSpan is the program that a pipe of a script or of a block of code goes into when the word is one word in
// backquotes: the shell that it names, or, for any other program, a shell, because the output of that program is run
// as a command and the program has the pipe as its input (curl U | `cat`). Another word is returned as it is.
func scriptSpan(cmd string) string {
	if in, ok := spanProgram(cmd); ok {
		return in
	}
	if oneWordSpan(cmd) {
		return "sh"
	}
	return cmd
}

// globSet is the part of a glob that names a set of bytes: /bin/[b]ash. The words [ and [[ are commands.
var (
	globSet     = regexp.MustCompile(`\[[^\[\]]+\]`)
	patternWord = regexp.MustCompile(`^[\w.+~*?\[\]!^-]+$`) // a pattern of file names and nothing else
	wholeSet    = regexp.MustCompile(`^\[[^\[\]]*\]$`)
)

// windowsPath reports whether a word is a path of Windows, whose backslashes
// are a part of it and no escape: C:\tools\pwsh.exe, \\host\share\x, .\setup.exe.
func windowsPath(w string) bool {
	return (len(w) > 2 && w[1] == ':' && (w[2] == '\\' || w[2] == '/')) || strings.HasPrefix(w, `\\`) || strings.HasPrefix(w, `.\`) || strings.HasPrefix(w, `..\`)
}

// lastSlash is the last slash of a word outside of $( ) and backquotes.
func lastSlash(w string) int {
	at, depth, tick := -1, 0, false
	for i := 0; i < len(w); i++ {
		switch c := w[i]; {
		case c == '\x60':
			tick = !tick
		case c == '(' && i > 0 && w[i-1] == '$':
			depth++
		case c == '(' && depth > 0:
			depth++
		case c == ')' && depth > 0:
			depth--
		case c == '/' && depth == 0 && !tick:
			at = i
		}
	}
	return at
}

// plainWord writes a word as the shell reads it: without the quotes, and
// without the backslash before a byte that it escapes. What is in $( ) and in
// backquotes is kept as it is, and so is $'...', which the rules do not
// decode. PowerShell escapes with a backquote and has no backslash escape,
// and a path of Windows keeps its backslashes.
func plainWord(w string, lang flowLang) string {
	if !strings.ContainsAny(w, "\"'\\\x60") {
		return w
	}
	keepSlash := lang == langPS || windowsPath(strings.TrimLeft(w, "\"'"))
	var out strings.Builder
	var q byte
	depth := 0
	for i := 0; i < len(w); i++ {
		c := w[i]
		switch {
		case depth > 0:
			switch c {
			case '(':
				depth++
			case ')':
				depth--
			}
		case q == '\x60':
			if c == '\x60' {
				q = 0
			}
		case q == '\'':
			if c == '\'' {
				q = 0
				continue
			}
		case c == '$' && i+1 < len(w) && w[i+1] == '(':
			depth++
			out.WriteString("$(")
			i++
			continue
		case c == '$' && i+1 < len(w) && w[i+1] == '\'' && q == 0:
			out.WriteString(w[i:]) // $'\x63url' is not decoded: the word stays one that cannot be read
			return out.String()
		case c == '\\' && !keepSlash:
			if i+1 < len(w) {
				i++
				out.WriteByte(w[i])
			}
			continue
		case c == '\x60' && lang == langPS:
			continue
		case c == '\x60':
			q = c
		case c == '"':
			if q == '"' {
				q = 0
			} else {
				q = '"'
			}
			continue
		case c == '\'' && q == 0:
			q = '\''
			continue
		}
		out.WriteByte(c)
	}
	return out.String()
}

// plainShell writes a text of shell without its quotes and backslashes and
// without the directory of a word that is a path, so that the rules that
// look for the name of a program in a text find /usr/bin/curl, c\url, cu”rl
// and "curl" as curl. It keeps no state of what is quoted: a text that an
// apostrophe opens and nothing closes is read like any other. An address
// keeps its path, and a path of Windows is cut at its backslashes. The text
// is the same when it has none of these.
func plainShell(text string, lang flowLang) string {
	if !strings.ContainsAny(text, "\"'\\/\x60") {
		return text
	}
	if strings.Contains(text, "$") || strings.Contains(text, "\x60") {
		text = defaultText.ReplaceAllString(locatedText.ReplaceAllString(text, " $1$2 "), " $1 ") // $(which curl) and ${CURL:-curl} are curl
	}
	out := make([]byte, 0, len(text))
	word, slash, address := 0, -1, false
	win := lang == langPS
	end := func() {
		if slash >= word && slash+1 < len(out) && !address {
			out = append(out[:word], out[slash+1:]...)
		}
		word, slash, address, win = len(out), -1, false, lang == langPS
	}
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case c == '"' || c == '\'':
			continue
		case c == '\x60' && lang == langPS:
			continue // i`ex
		case c == '\\' && !win && len(out)-word == 2 && out[len(out)-1] == ':': // C:\tools
			win = true
		case c == '\\' && !win:
			if i+1 == len(text) || text[i+1] == '\n' || text[i+1] == '\r' {
				continue // a line that goes on
			}
			i++
			if c = text[i]; c == 'n' || c == 't' || c == 'r' { // \n in a string of code ends a command
				c = ' '
			}
		}
		if strings.IndexByte(" \t\n\r;|&()<>{}=,\x60", c) >= 0 {
			out = append(out, c)
			end()
			continue
		}
		if c == '/' || (c == '\\' && win) {
			if c == '/' && len(out) > word && out[len(out)-1] == ':' {
				address = true
			}
			slash = len(out)
		}
		out = append(out, c)
	}
	end()
	return string(out)
}
