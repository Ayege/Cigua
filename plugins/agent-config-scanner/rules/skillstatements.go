package rules

import (
	"bytes"
	"regexp"
	"strings"
)

// This file finds the statements of code that lost its line breaks, for
// skillrelined.go. A shell has no sign between two commands but the break, so
// a command is known by its name; in the other languages two operands with no
// operator between them cannot be one statement.
//
// A comment ends where its line did, and that place is lost. It is taken to
// end before the next word that starts a statement and has what a statement
// takes with it (curl with an option or an address, x = …, import x), and not
// at a word that only could: "# download it with curl first" stays one
// comment. In doubt the text is code, so a comment hides nothing behind it.

// startsCommand are the programs whose name starts a command in a shell.
var startsCommand = func() map[string]bool {
	words := wordSet(strings.Join([]string{
		"apt|apt-get|brew|bun|bunx|cargo|cd|certutil|conda|cp|crontab|dd|dnf|docker|docker-compose|gem|gh|git|go|helm|insmod|iptables|kubectl|launchctl",
		"make|mkfifo|modprobe|mount|nc|ncat|netcat|npm|npx|openssl|passwd|pip|pip3|pipx|pkill|pnpm|poetry|rsync|scp|screen|service|sftp|shred|socat|ssh|ssh-keygen",
		"systemctl|systemd-run|sysctl|terraform|tmux|ufw|useradd|usermod|adduser|chpasswd|visudo|uv|uvx|yarn|yum|xmrig|bash|sh|zsh|dash|ksh|fish|python|python3|python2",
		"perl|ruby|node|nodejs|deno|php|pwsh|powershell|osascript|source|eval|busybox|alias|history|nslookup|dig|ping|xclip|pbpaste|gpg|insmod|setcap|chattr|killall|schtasks|reg|bitsadmin|mshta|rundll32|regsvr32|wscript|cscript|msiexec",
	}, "|"))
	for _, c := range fetchCmds {
		words[c.name] = true
	}
	for w := range commonPrograms {
		if w[0] >= 'a' && w[0] <= 'z' {
			words[w] = true
		}
	}
	for w := range wrapperWord {
		words[w] = true
	}
	for w := range joinsCommand {
		delete(words, w)
	}
	for w := range wordSet("in|file|find|install|split|join|less|more|time|type|watch|hash|head|command|test|fmt|read|sort|who|patch|expand") {
		delete(words, w) // words of a comment or of an argument far more often
	}
	return words
}()

// hasCommands are the programs whose next word is a command of their own or a text: deno eval, docker exec, echo curl.
var hasCommands = wordSet("deno|bun|docker|docker-compose|kubectl|npm|npx|pnpm|yarn|git|gh|uv|uvx|cargo|go|pip|pip3|pipx|poetry|conda|brew|which|whereis|alias|echo|printf")

// takesSettings are the programs that take NAME=value as an argument.
var takesSettings = wordSet("dd|export|declare|local|alias|readonly|typeset|docker|make")

// joinsCommand are the words of a shell after which the command goes on.
var joinsCommand = wordSet("then|do|else|if|while|until|elif|!|{|(|$(|[|[[")

var (
	assignsWord = regexp.MustCompile(`^[A-Za-z_]\w*(?:\[\w*\])?\+?=`)
	cmdletWord  = regexp.MustCompile(`^(?:[A-Z][a-z]+-[A-Z]\w+|iex|iwr|irm|sal|nal)$`)
	definesWord = regexp.MustCompile(`^[A-Za-z_]\w*\(\)$`)
	shellName   = regexp.MustCompile(`^\$\w+$`)
	hereOpens   = regexp.MustCompile(`(?:^|[^<])<<-?(["']?)([A-Za-z_]\w*)?(["']?)$`)
	// takesArgument is a word that shows that the word before it is a command: an option, a path, an address, a variable, a string.
	takesArgument = regexp.MustCompile("^(?:-[\\w-]|[/~$\"'<>]|\\.{1,2}/)|://|^[\\w./-]+\\.[A-Za-z][A-Za-z0-9]{0,4}$|^[\\w.-]+=|^(?:install|clone|add|run|update|upgrade|enable|start|restart|exec|push)$")
)

// maxHereDepth is how deep a here-document in a here-document is read.
const maxHereDepth, maxLost = 2, 32

// statements writes the code l[from:to] of a line with each statement on a line of its own.
func (r *reliner) statements(p *runLine, from, to int, langs []flowLang, depth int) {
	for from < to && isBlank(p.l[from]) {
		from++
	}
	if from >= to || len(langs) == 0 {
		return
	}
	lang := langs[0]
	if len(langs) > 1 {
		lang = likelyLang(p.l[from:min(to, from+4096)])
	}
	switch lang {
	case langSh, langPS, langBat:
		r.commands(p, from, to, lang, depth)
	default:
		operands(p, from, to, lang)
	}
}

var (
	pythonSign = regexp.MustCompile(`(?:^|\s)(?:import\s+[a-z_][\w.]*(?:\s|$)|from\s+[\w.]+\s+import\s|def\s+\w+\(|print\()`)
	scriptSign = regexp.MustCompile(`(?:^|\s)(?:const|let|var)\s+[\w${]|=>|\brequire\(|\bfunction\s*\w*\s*\(.*\)\s*\{|(?:^|\s)import\s[^;]*\sfrom\s+['"]`)
)

// likelyLang is the language of a block of code that names none.
func likelyLang(s []byte) flowLang {
	switch {
	case scriptSign.Match(s):
		return langJS
	case pythonSign.Match(s):
		return langPy
	}
	return langSh
}

// wordReader reads the words of the code l[:to].
type wordReader struct {
	l      []byte
	to     int
	closed map[byte]int // for each quote, the place after which no other closes it
	open   bool         // a bracket of a command in the text is never closed
}

func (w *wordReader) quoteEnd(i int, triple bool) int {
	q := w.l[i]
	if at, ok := w.closed[q]; ok && i >= at {
		return -1
	}
	if triple {
		if k := bytes.Index(w.l[i+3:w.to], w.l[i:i+3]); k >= 0 {
			return i + 3 + k + 3
		}
		return -1
	}
	for j := i + 1; j < w.to; j++ {
		if w.l[j] == '\\' && q != '\'' {
			j++
		} else if w.l[j] == q {
			return j + 1
		}
	}
	w.closed[q] = i
	return -1
}

// shellWord is where the word at i ends, with the strings and the commands in it: X=$(cat a), <(echo b).
func (w *wordReader) shellWord(i int) int {
	depth, blank := 0, 0 // how many brackets of a command are open, and the first blank inside them
	for j := i; j < w.to; j++ {
		switch c := w.l[j]; {
		case isBlank(c):
			if depth == 0 || w.open {
				return j
			}
			if blank == 0 {
				blank = j
			}
		case (c == '"' || c == '\'') && (j == i || !isWordByte(w.l[j-1])): // not the apostrophe of a word
			if end := w.quoteEnd(j, false); end > 0 {
				j = end - 1
			}
		case c == '\\' && j+1 < w.to && !isBlank(w.l[j+1]):
			j++
		case c == '(' && (depth > 0 || j > i && strings.IndexByte("$<>", w.l[j-1]) >= 0):
			depth++
		case c == ')' && depth > 0:
			if depth--; depth == 0 {
				blank = 0
			}
		}
	}
	if blank > 0 {
		w.open = true // a bracket is never closed: from here on none holds a word together
		return blank
	}
	return w.to
}

func (w *wordReader) skip(i int) int {
	for i < w.to && isBlank(w.l[i]) {
		i++
	}
	return i
}

// next is the word after the one that ends at i, as it is written.
func (w *wordReader) next(i int) string {
	i = w.skip(i)
	j := i
	for j < w.to && !isBlank(w.l[j]) {
		j++
	}
	return string(w.l[i:j])
}

// commands cuts commands of a shell.
func (r *reliner) commands(p *runLine, from, to int, lang flowLang, depth int) {
	w := &wordReader{l: p.l, to: to, closed: map[byte]int{}}
	var (
		comment  bool
		pending  = true // the program of the command is still to come
		wrapped  bool   // and it comes after the options of a wrapper
		piped    bool   // and what is before it writes to it
		prev     string
		prevRuns bool // prev is the program of its command
		held     int  // the words that follow and are no programs
		lost     int
		named    = map[string]bool{} // the files that the commands name
		declares bool                // the command takes NAME=value
	)
	for i := w.skip(from); i < to; i = w.skip(i) {
		if comment {
			end := i
			for end < to && !isBlank(p.l[end]) {
				end++
			}
			word := string(p.l[i:end])
			if (word[0] != '#' || p.intact) && !startsSurely(word, w.next(end), named) {
				i = end
				continue
			}
			p.endComment(i, "")
			comment, pending, wrapped, declares, prev = false, true, false, false, ""
		}
		if p.l[i] == '#' {
			end := i
			for end < to && !isBlank(p.l[end]) {
				end++
			}
			if end-i > 2 && p.l[i+1] == '!' { // the interpreter of a script, and its options
				p.cut(i, "")
				for more := w.next(end); interpreter(more) || strings.HasPrefix(more, "-"); more = w.next(end) {
					end = w.skip(end) + len(more)
				}
				p.cut(end, "")
				i, pending, prev = end, true, ""
				continue
			}
			p.openComment(i, "")
			i, comment = end, true
			continue
		}
		end := w.shellWord(i)
		word := string(p.l[i:end])
		if strings.Contains(word, "$(") { // lines of a command inside the word
			for k := 1; k+1 < len(word); k++ {
				if word[k] == '\\' && isBlank(word[k-1]) && isBlank(word[k+1]) {
					p.cut(i+k+1, "  ")
				}
			}
		}
		if word == `\` { // the command goes on in the next line
			p.cut(end, "  ")
			i = end
			continue
		}
		name := strings.TrimRight(word, ";")
		program := startsCommand[name] || cmdletWord.MatchString(name)
		file := strings.HasPrefix(name, "./") && named[strings.TrimPrefix(name, "./")] || strings.HasPrefix(name, "/") && named[name]
		assigns := assignsWord.MatchString(word) && !declares && !strings.HasPrefix(prev, "-") ||
			shellName.MatchString(word) && w.next(end) == "=" || definesWord.MatchString(word)
		switch {
		case held > 0:
			held--
		case !pending && (program && (!prevRuns || !hasCommands[prev]) || file && !interpreter(prev) && prev != "+x" && !strings.HasPrefix(prev, "-") || assigns || lang != langBat && joinsCommand[name] && len(name) > 1 && name != "[[") && !takesWord(prev):
			p.cut(i, "")
			pending, wrapped, declares, piped = true, false, false, false
		}
		runs := pending && program && !wrapperWord[name] && name != "ssh"
		if pending {
			switch {
			case wrapperWord[name], name == "ssh", name == "builtin": // the command is the one that it starts, for ssh on another host
				wrapped = true
			case assigns:
				pending = wrapped || piped || p.intact // NAME=value sh, or a line that only sets it
			case joinsCommand[name]:
			case program:
				pending, wrapped = false, false
				if name == "sal" || name == "nal" || strings.HasSuffix(name, "-Alias") {
					held = 2 // a name and the command that it stands for
				}
				declares = takesSettings[name]
			case !wrapped || strings.Contains(name, "/") && !strings.Contains(name, "="):
				pending, wrapped = false, false
			}
		}
		if n := strings.Trim(name, `"'`); strings.ContainsAny(n, "./") && !strings.Contains(n, "://") {
			named[strings.TrimPrefix(n, "./")] = true
		}
		if m := hereOpens.FindStringSubmatch(word); m != nil && depth < maxHereDepth && lost < maxLost {
			mark := m[2]
			if mark == "" {
				mark = strings.Trim(w.next(end), `"'`)
				end = w.skip(end) + len(w.next(end))
			}
			body := w.redirects(end)
			if at := w.lineWord(body, mark); mark != "" && at >= 0 {
				p.cut(body, "")
				r.statements(p, body, at, []flowLang{langSh, langPy, langJS}, depth+1)
				p.cut(at, "")
				p.cut(at+len(mark), "")
				i, pending, prev = at+len(mark), true, ""
				continue
			}
			lost++
		}
		switch last := word[len(word)-1]; last {
		case '|', '&', ';', '(', '{', '`':
			pending, wrapped, declares, piped = true, false, false, last == '|' && word != "||"
		}
		prev, prevRuns, i = word, runs, end
	}
}

// takesWord reports whether the word before a program's name takes it as its value: bash -c, python -m, -exec, a redirect, the name of a function.
func takesWord(prev string) bool {
	switch prev {
	case "-c", "-m", "-exec", "-execdir", "-Value", "-FilePath", "-o", "-O", ">", ">>", "<", "2>", "&>", "=", "in", "function":
		return true
	}
	return false
}

// startsSurely reports whether a word of a comment starts a command: it has what a command takes with it.
func startsSurely(word, next string, named map[string]bool) bool {
	switch {
	case assignsWord.MatchString(word), definesWord.MatchString(word):
		return true
	case startsCommand[word], cmdletWord.MatchString(word):
		return takesArgument.MatchString(next) || startsCommand[next] && wrapperWord[word]
	case shellName.MatchString(word):
		return next == "="
	case word == "if" || word == "while":
		return strings.HasPrefix(next, "[") || next == "true" || next == "!" || next == ":"
	}
	return strings.HasPrefix(word, "./") && len(word) > 2 || word[0] == '/' && named[word]
}

// redirects is where the words after a here-document's mark end that still belong to its command: > file, | command.
func (w *wordReader) redirects(i int) int {
	for {
		word := w.next(i)
		if word == "" || strings.IndexByte(">|&2", word[0]) < 0 || word[0] == '2' && !strings.HasPrefix(word, "2>") {
			return i
		}
		i = w.skip(i) + len(word)
		if word == ">" || word == ">>" || word == "|" || word == "2>" || word == "&&" {
			if next := w.next(i); next != "" {
				i = w.skip(i) + len(next)
				if word == "|" && wrapperWord[next] {
					i = w.skip(i) + len(w.next(i))
				}
			}
		}
	}
}

// lineWord finds a word that stands alone at or after i.
func (w *wordReader) lineWord(i int, word string) int {
	for word != "" {
		k := bytes.Index(w.l[i:w.to], []byte(word))
		if k < 0 {
			break
		}
		at, end := i+k, i+k+len(word)
		if at > 0 && isBlank(w.l[at-1]) && (end == w.to || isBlank(w.l[end])) {
			return at
		}
		i = end
	}
	return -1
}

var (
	// infixWords go on with an expression, or need an operand after them.
	infixWords = wordSet("in|is|and|or|not|as|instanceof|of|extends|from|lambda|new|typeof|unless")
	// openWords have their operand after them.
	openWords = wordSet("except|catch|else|return|import|in|is|not|and|or|if|elif|while|with|for|from|as|assert|del|global|nonlocal|raise|yield|await|async|lambda|def|class|const|let|var|function|new|throw|typeof|instanceof|of|export|extends|case|use|my|our|puts|require|require_once|include|echo|unless|print")
	// blockWords open a block with a colon in Python.
	blockWords = wordSet("def|class|if|elif|else|for|while|with|try|except|finally|async")
	// onlyStarts are the words of Python that nothing but the start of a statement has outside of brackets.
	onlyStarts = wordSet("if|elif|else|for|while|try|except|finally|with|def|class|import|return|raise|pass|break|continue")
	// definesFunction are the words that a function of Python starts with.
	definesFunction = wordSet("def|async")
	// strongStarts are the words that no expression holds.
	strongStarts = wordSet("import|def")
	// startsPlain start a statement that is in no function.
	startsPlain = wordSet("def|class|async")
	// statementSure are the words after which a comment is over, when what follows them fits.
	statementSure = regexp.MustCompile(`^(?:import\s+[\w.*{]+|from\s+[\w.]+\s+import\s|(?:async\s+)?def\s+\w+\s*\(|class\s+\w+\s*[:({]|(?:const|let|var|my)\s+[\w${\[@%]+|(?:async\s+)?function\s*\w*\s*\(|(?:if|while|for|switch|catch)\s*\(|(?:if|while)\s(?:[^#.!?]|[.!]\S){1,60}:(?:\s|$)|for\s[\w\s,()]{1,40}\sin\s[^#]{1,60}:(?:\s|$)|with\s+[\w.]+\([^#]{0,60}:(?:\s|$)|try\s*[:{]|return\s+[\w$]+[(.]|@\w|(?:await\s+)?[$\w]+(?:(?:\.|->|::)\w+)*\(|[$\w]+(?:(?:\.|->)\w+|\[[^\]]{1,60}\])*\s*(?:[+|-]|\.)?=\s*[^=\s])`)
)

const sureReach = 160

// operands cuts the statements of a language whose statements are made of operands and operators.
func operands(p *runLine, from, to int, lang flowLang) {
	w := &wordReader{l: p.l, to: to, closed: map[byte]int{}}
	slashes, hashes := lang == langJS || lang == langPHP, lang != langJS
	indent := "" // of the body of a function in Python
	next := ""   // the indent from the next statement on
	var open []byte
	var prevWord, first string
	operand := false // what is before the next word is a whole operand
	fresh := true    // nothing of the statement is read
	cut := func(i int) {
		p.cut(i, indent)
		first, prevWord, operand, fresh = "", "", false, true
	}
	comment, unclosed := false, false // a comment is open; no /* that is left ends
	shell, last := false, ""          // a command of a shell is open, which stays whole like a comment, and its last word
	for i := from; i < to; {
		c := p.l[i]
		if isBlank(c) {
			i++
			continue
		}
		start := i == from || isBlank(p.l[i-1])
		if comment {
			if !start || shell && argumentAt(last, p.l[i:to]) || !statementSure.Match(p.l[i:min(to, i+sureReach)]) {
				if start && shell {
					last = w.next(i)
				}
				i++
				continue
			}
			comment, shell, open, indent = false, false, open[:0], next
			p.endComment(i, indent)
			first, prevWord, operand, fresh = "", "", false, true
		}
		flat := len(open) == 0 || open[len(open)-1] == 'b' // not inside brackets that hold an expression
		if (start || p.l[i-1] == '!') && flat && isWordByte(c) {
			if word := w.next(i); (startsCommand[word] || cmdletWord.MatchString(word)) && startsSurely(word, w.next(i+len(word)), nil) {
				if start && operand {
					cut(i)
				}
				comment, shell, last = true, true, word
				i += len(word)
				continue
			}
		}
		switch {
		case start && (hashes && c == '#' || slashes && c == '/' && i+1 < to && p.l[i+1] == '/'):
			p.openComment(i, indent)
			comment = true
			i++
			continue
		case slashes && c == '/' && i+1 < to && p.l[i+1] == '*':
			i++
			if !unclosed {
				if k := bytes.Index(p.l[i+1:to], []byte("*/")); k >= 0 {
					i += k + 3
				} else {
					unclosed = true
				}
			}
			continue
		case c == '"' || c == '\'' || c == '`':
			triple := i+2 < to && p.l[i+1] == c && p.l[i+2] == c && !slashes
			if triple && start && operand && flat {
				cut(i)
			}
			if end := w.quoteEnd(i, triple); end > 0 {
				i = end
			} else {
				i++
			}
			operand, fresh, prevWord = true, false, ""
			continue
		case c == '(' || c == '[' || c == '{':
			kind := c
			if c == '{' && lang != langPy && (operand || prevWord != "" && (!openWords[prevWord] || prevWord == wordElse) || i > 1 && string(p.l[i-2:i]) == "> ") {
				kind = 'b' // a block: its statements are lines
			}
			open = append(open, kind)
			i++
			operand, prevWord = false, ""
			if kind == 'b' && i < to && isBlank(p.l[i]) {
				cut(i)
			}
			continue
		case c == ')' || c == ']' || c == '}':
			if len(open) > 0 {
				open = open[:len(open)-1]
			}
			i++
			operand, prevWord = true, ""
			continue
		case c == ';' && flat && lang != langPy:
			i++
			if i < to && isBlank(p.l[i]) {
				cut(i)
			}
			continue
		case c == ':' && lang == langPy && flat && blockWords[first] && i+1 < to && isBlank(p.l[i+1]):
			if definesFunction[first] {
				next = "    "
			}
			indent = next
			cut(i + 1)
			i++
			continue
		case !isWordByte(c) && c != '$' && (c != '@' || i+1 >= to || !isWordByte(p.l[i+1])):
			i++
			operand, prevWord, fresh = false, "", false
			continue
		}
		end := i + 1
		for end < to && (isWordByte(p.l[end]) || p.l[end] == '.' && end+1 < to && isWordByte(p.l[end+1])) {
			end++
		}
		word := string(p.l[i:end])
		strong := start && !fresh && !flat && strongStarts[word] && statementSure.Match(p.l[i:min(to, i+sureReach)])
		if strong { // no expression holds these: a bracket before was never closed
			open, operand, flat = open[:0], true, true
		}
		begins := operand || lang == langPy && !fresh && onlyStarts[word] && prevWord != "async"
		if start && flat && begins && !infixWord(word, first, p.l[i:min(to, i+sureReach)], lang) && !quotePrefix(p.l, end, to, word) {
			if startsPlain[word] || word[0] == '@' || word == "if" && strings.HasPrefix(w.next(end), "__name__") {
				next = ""
			}
			indent = next
			cut(i)
		}
		if fresh {
			first, fresh = word, false
		}
		if first == "from" && strongStarts[word] {
			first = word
		}
		prevWord, operand = word, !openWords[word]
		i = end
	}
}

// argumentAt reports whether a command of a shell goes on at s, after the word last: a value of an option, a command after a
// pipe, a command in brackets.
func argumentAt(last string, s []byte) bool {
	return strings.HasPrefix(last, "-") || last == "|" || last == "||" || last == "&&" || bytes.HasPrefix(s, []byte("$("))
}

// choosesValue is the middle of a value that depends on a condition: x if a else y.
var choosesValue = regexp.MustCompile(`^if\s[^:]*\selse\s+[^:\s]|^else\s+[^:{\s]`)

// infixWord reports whether a word goes on with the statement that starts with the word first; after is the text from the word on.
func infixWord(word, first string, after []byte, lang flowLang) bool {
	switch word {
	case "import":
		return first == "from"
	case "from":
		return lang != langPy
	case "if", wordElse:
		return lang == langPy && choosesValue.Match(after)
	}
	return infixWords[word]
}

// quotePrefix reports whether the word before end is the letter of a string, such as f"…".
func quotePrefix(l []byte, end, to int, word string) bool {
	return len(word) <= 2 && end < to && (l[end] == '"' || l[end] == '\'')
}
