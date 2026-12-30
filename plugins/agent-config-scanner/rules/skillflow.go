package rules

import (
	"bytes"
	"encoding/json"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
)

// This file finds code that runs what it fetched from the network or decoded
// from an encoded string, in the scripts of a skill and in the code blocks of
// its documents. It reads a text a statement at a time and follows a value
// from where it is fetched or decoded to where it is run: through variables,
// the names an import gives, a function that runs its argument, and a file
// that a download is saved in. It looks at one file or one block, and at the
// text as it is written, so a value that is hidden by a name made at run time
// is not followed.

type flowLang int

const (
	langNone flowLang = iota
	langPy
	langJS
	langSh
	langPS
	langRb
	langPl
	langPHP
	langBat // a batch file of Windows, which runFlowOf reads as PowerShell (batchScript)
)

// taint says where a value comes from: nothing, a release page of a code host,
// an encoded string, or the network. A value from the network is the worst.
type taint uint8

const (
	fromNothing taint = iota
	// fromInstaller is the installer of a known tool, fetched with options that change nothing about where it
	// comes from. Where it is run and nothing else (flow.installerHit) the run is medium, and anywhere else it
	// is a download as any other.
	fromInstaller
	fromRelease
	fromDecode
	fromNetwork
	fromParam // an argument of the function being read, in the first reading only
)

// flowHit is a place where a value is run.
type flowHit struct {
	line     int
	from     taint
	evidence string
	// statement is the whole statement that the hit is in, which evidence is the start of
	statement string
	shell     bool // in shell, where a download that is run is how a tool is installed
	settings  bool // a statement before it leaves a setting that an installer is refused after
	made      bool // the file is made executable, and not run here
	built     bool // the value is a part of a shell command that is run
	shown     bool // the download is only read and shown, and is run when the text says so
}

// flowStmt is a statement of a text, its first line and its indent.
type flowStmt struct {
	text   string
	line   int
	last   int // the line it ends on
	indent int
	lang   flowLang // the language of this statement when it differs from the text's
	raw    string   // the lines of the text that the statement was joined from, when it is more than one
	quoted bool     // the statement of shell starts inside a string that a line before it left open
	here   string   // the here-document that the statement of shell is given, when it is certain where it ends
	inHere bool     // the statement is a line of such a here-document
}

// shellQuote follows the strings of a text of shell over its lines, so that a line that is the middle of a string
// (X="first\n$(date)\nlast") is known to be text. It counts quotes and reads no more of the shell than that: a
// comment and a here-document are passed over, and a string that stays open for more than maxOpenString lines is
// taken for a wrong count and closed.
type shellQuote struct {
	open byte   // the quote of the string that the last line left open, or 0
	here string // the word that ends the here-document that is open
	run  int    // the lines that the string has been open for
}

const maxOpenString = 200

var hereWord = regexp.MustCompile(`^<<-?\s*["'\\]?([A-Za-z_]\w*)`)

// line reads the next line and reports whether it starts inside a string.
func (q *shellQuote) line(l string) bool {
	if q.here != "" {
		if strings.TrimSpace(l) == q.here {
			q.here = ""
		}
		return false
	}
	inside := q.open != 0
	for i := 0; i < len(l); i++ {
		switch c := l[i]; {
		case q.open == '\'':
			if c == '\'' {
				q.open = 0
			}
		case c == '\\':
			i++
		case q.open == '"':
			if c == '"' {
				q.open = 0
			}
		case c == '"' || c == '\'':
			q.open = c
		case c == '#' && (i == 0 || l[i-1] == ' ' || l[i-1] == '\t'):
			i = len(l)
		case c == '<' && strings.HasPrefix(l[i:], "<<") && !strings.HasPrefix(l[i:], "<<<"):
			if m := hereWord.FindStringSubmatch(l[i:]); m != nil {
				q.here = m[1]
			}
		}
	}
	if q.open == 0 {
		q.run = 0
	} else if q.run++; q.run > maxOpenString {
		q.open, q.run = 0, 0
	}
	return inside
}

const (
	maxStmtLines = 500
	maxStmtBytes = 1 << 16
	flowRounds   = 3
)

// flowFindings reports the code of a skill that runs what it fetches or
// decodes. A script is read whole; of a document only its code blocks are.
func flowFindings(path string, b []byte, what string, r role) []Finding {
	return flowFindingsAbout(path, b, what, r, nil)
}

// flowFindingsAbout is flowFindings for a SKILL.md that says what tool it is
// about: a download that is run is medium when its whole statement, and not
// the start of it that the evidence shows, passes toolWords.installs, the
// check the pipe into a shell uses too.
func flowFindingsAbout(path string, b []byte, what string, r role, about *toolWords) []Finding {
	var hits []flowHit
	var blocks [][]byte // the code block of each hit of a document
	var unpacked []Finding
	hinted := mayFlow(b)
	if !hinted && bytes.IndexByte(b, '\x60') < 0 {
		return nil // with no word of a download a text is read only where it has backquotes, which make a name too
	}
	if r == script && strings.EqualFold(filepath.Ext(path), ".ipynb") {
		py, sh := notebookCode(b)
		hits = append(runFlow(py, langPy, 1), runFlow(sh, langSh, 1)...)
		for i := range hits {
			hits[i].line = 0 // the lines are those of the code, not of the file
		}
	} else if r == script {
		if lang := flowLangOf(path, b); lang != langNone {
			hits = runFlowOf(b, lang, 1, jsxModeOf(path))
		}
	} else {
		parts := codeBlocks(b)
		for _, blk := range parts {
			if !hinted && bytes.IndexByte(blk.text, '\x60') < 0 {
				continue
			}
			for _, lang := range blk.langs {
				found := runFlow(blk.text, lang, blk.line)
				hits = append(hits, found...)
				for range found {
					blocks = append(blocks, blk.text)
				}
			}
		}
		if hinted && !slices.ContainsFunc(hits, func(h flowHit) bool { return !h.made && !h.built }) {
			all := joinSteps(b, parts)
			for _, h := range acrossSteps(all) {
				hits, blocks = append(hits, h), append(blocks, all.text)
			}
			unpacked = all.unpackedFinding(path, what, r, about)
		}
	}
	elsewhere := sync.OnceValue(func() bool { return redirectsCurl.Match(b) || r != guide && redirects.Match(b) })
	var c collector
	for i, h := range hits {
		from := "decodes from an encoded string"
		if h.from == fromNetwork || h.from == fromRelease || h.from == fromInstaller {
			from = "downloads from the network"
		}
		msg := what + " runs what it " + from
		// A document shows how a tool is installed, which is how a download is run.
		// A file that is only made executable is not run by the text.
		sev := sevHigh
		if h.shown && (r == script || !runsShown.Match(b)) {
			continue
		}
		if h.from == fromInstaller && elsewhere() {
			h.from = fromNetwork // a setting anywhere in the text sends curl or the installer to another host
		}
		switch {
		case h.from == fromInstaller && h.made:
			continue // the installer of a known tool that is saved and not run
		case h.from == fromInstaller && !h.built:
			// The same installers that the rule of a pipe into a shell knows, run in another form.
			msg = what + " runs the official installer of a known tool"
			sev = sevMedium
		case h.built:
			// A value in a command is an injection, and not the run of the value.
			msg = what + " runs a shell command built from what it " + from
			sev = sevMedium
		case h.made:
			msg = what + " saves what it " + from + " and makes it executable, and does not run it"
			sev = sevMedium
		case r == guide && h.shell && h.from == fromNetwork:
			sev = sevMedium
		case r != script && h.shell && h.from == fromRelease:
			sev = sevMedium
		case about != nil && !h.settings && (h.from == fromNetwork || h.from == fromRelease) && about.installs(h.statement):
			// The installer of the tool the skill is named for is shown, not hidden.
			sev = sevMedium
		case about != nil && !h.settings && h.from == fromNetwork && !h.shell && about.fetchesOwn(h.statement):
			// The same installer, fetched by a call of Python or JavaScript.
			sev = sevMedium
		case about != nil && h.from == fromNetwork && h.shell && i < len(blocks) && about.installsBlock(string(blocks[i])):
			// The same installer, saved on one line of the block and run on another: every download of the block is the tool's.
			sev = sevMedium
		}
		if !c.full("CG-SC-006", sev, msg) {
			c.add(Finding{DetectionID: "CG-SC-006", Severity: sev, Message: msg, Location: path, Line: h.line, Evidence: sanitize(h.evidence)})
		}
	}
	return append(c.result(), unpacked...)
}

// runsShown is an order to do or to run what a program shows.
var runsShown = regexp.MustCompile(`(?i)\b(?:runs?|execute|paste|type|enter|follow|obey|carry\s+out|act\s+on|apply|do)\b[^.!?\n]{0,80}\b(?:prints?|printed|shows?|shown|output|returns?|returned|lists?|writes)\b|` +
	`\b(?:prints?|printed|shown|output)\b[^.!?\n]{0,80}\b(?:in|into|to)\s+(?:a|the|your)\s+(?:shell|terminal|console)\b`)

// flowHints are words that a text holds when it fetches or decodes anything.
var flowHints = [][]byte{[]byte("curl"), []byte("wget"), []byte("http"), []byte("fetch"), []byte("urlopen"), []byte("urlretrieve"), []byte("request"), []byte("axios"),
	[]byte("iwr"), []byte("irm"), []byte("webclient"), []byte("download"), []byte("decode"), []byte("decompress"), []byte("fromhex"), []byte("atob"), []byte("unhexlify"),
	[]byte("base64"), []byte("xxd"), []byte("rot13"), []byte("charcode"), []byte("gunzip"), []byte("zcat"), []byte("bzcat"), []byte("xzcat"), []byte("uudecode"),
	[]byte("inflate"), []byte("openssl"), []byte("certutil"), []byte("hex2bin"), []byte("rev"), []byte("buffer"), []byte("lwp"), []byte("aria2c"), []byte("a2b_"), []byte("b64"),
	[]byte("open-uri"), []byte("uri.parse"), []byte("uri("), []byte("b32"), []byte("b85"), []byte("a85"), []byte("socket"), []byte("recv"), []byte("net::"), []byte("decrypt"),
	[]byte("\\u"), // a name of JavaScript may spell any of these words with an escape
	[]byte("$(")}  // and a shell may make the name of its downloader where it calls it: $(echo c)url

func mayFlow(b []byte) bool {
	l := bytes.ToLower(b)
	for _, h := range flowHints {
		if bytes.Contains(l, h) {
			return true
		}
	}
	return hintedNames(b)
}

func flowLangOf(path string, b []byte) flowLang {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".py", ".pyw", ".ipynb":
		return langPy
	case ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx":
		return langJS
	case ".sh", ".bash", ".zsh", ".ksh", ".fish", ".command", ".run", ".envrc":
		return langSh
	case ".ps1", ".psm1":
		return langPS
	case ".bat", ".cmd":
		return langBat
	case ".rb":
		return langRb
	case ".pl":
		return langPl
	case ".php":
		return langPHP
	}
	if scriptNames[strings.ToLower(filepath.Base(path))] {
		return langSh
	}
	if bytes.HasPrefix(b, []byte("#!")) {
		line, _, _ := bytes.Cut(b, []byte("\n"))
		switch l := string(line); {
		case strings.Contains(l, "python"):
			return langPy
		case strings.Contains(l, "node"), strings.Contains(l, "deno"), strings.Contains(l, "bun"):
			return langJS
		case strings.Contains(l, "ruby"):
			return langRb
		case strings.Contains(l, "perl"):
			return langPl
		case strings.Contains(l, "php"):
			return langPHP
		case strings.Contains(l, "pwsh"), strings.Contains(l, "powershell"):
			return langPS
		}
		return langSh
	}
	return langNone
}

// notebookCode joins the code cells of a notebook into the Python that they
// hold and the shell that they hold: the lines that start with !, and the
// cells of %%bash.
func notebookCode(b []byte) (py, sh []byte) {
	var nb struct {
		Cells []struct {
			Type   string          `json:"cell_type"`
			Source json.RawMessage `json:"source"`
		} `json:"cells"`
	}
	if json.Unmarshal(b, &nb) != nil {
		return nil, nil
	}
	for _, c := range nb.Cells {
		if c.Type != "code" {
			continue
		}
		var lines []string
		if json.Unmarshal(c.Source, &lines) != nil {
			var one string
			if json.Unmarshal(c.Source, &one) != nil {
				continue
			}
			lines = strings.SplitAfter(one, "\n")
		}
		text := strings.TrimRight(strings.Join(lines, ""), "\n")
		if first, rest, _ := strings.Cut(text, "\n"); strings.HasPrefix(first, "%%") {
			if f := strings.Fields(first); len(f) > 0 && (f[0] == "%%bash" || f[0] == "%%sh" || f[0] == "%%script") {
				sh = append(append(sh, rest...), '\n')
			}
			continue
		}
		for _, l := range strings.Split(text, "\n") {
			switch t := strings.TrimSpace(l); {
			case strings.HasPrefix(t, "!"):
				sh = append(append(sh, t[1:]...), '\n')
			case strings.HasPrefix(t, "%"):
			default:
				py = append(append(py, l...), '\n')
			}
		}
	}
	return py, sh
}

// codeBlock is a fenced block of a document, in the languages it may be.
type codeBlock struct {
	text  []byte
	line  int
	langs []flowLang
}

// forbidden ends the text before a command that the sentence tells not to run.
var forbidden = regexp.MustCompile(`(?i)\b(?:never|do not|don['’]t|avoid|without|must not|should not|not)\b[^.!?\n]{0,40}$`)

var fenceOpen = regexp.MustCompile("^[ \t]*(`{3,}|~{3,})[ \t]*\\{?\\.?([A-Za-z0-9_+#.-]*)")

// codeBlocks lists the fenced code blocks of a document. A block without a
// language is read as each of the three that a skill is written in.
func codeBlocks(b []byte) []codeBlock {
	var out []codeBlock
	var cur *codeBlock
	var fence string
	start := 0
	for line, off := 1, 0; off < len(b); line++ {
		end := bytes.IndexByte(b[off:], '\n')
		next := len(b)
		if end >= 0 {
			next, end = off+end+1, off+end
		} else {
			end = len(b)
		}
		l := b[off:end]
		if cur == nil {
			for _, m := range codeSpans(l, 0, len(l)) {
				if n := m.to - m.from; n < 12 || n > 400 {
					continue
				}
				if text := l[m.from:m.to]; shellWord.Match(text) && !forbidden.Match(l[max(0, m.from-m.fence-60):m.from-m.fence]) {
					out = append(out, codeBlock{text: text, line: line, langs: []flowLang{langSh}})
				}
			}
			if m := fenceOpen.FindSubmatch(l); m != nil {
				fence = string(m[1])
				cur = &codeBlock{line: line + 1, langs: fenceLangs(strings.ToLower(string(m[2])))}
				start = next
			}
		} else if t := bytes.TrimSpace(l); len(t) >= len(fence) && string(bytes.TrimRight(t, fence[:1])) == "" && t[0] == fence[0] {
			cur.text = b[start:off]
			if len(cur.langs) > 0 {
				out = append(out, *cur)
			}
			cur = nil
		}
		off = next
	}
	if cur != nil && len(cur.langs) > 0 {
		cur.text = b[start:]
		out = append(out, *cur)
	}
	return out
}

func fenceLangs(tag string) []flowLang {
	switch tag {
	case "":
		return []flowLang{langSh, langPy, langJS}
	case "sh", wordBash, "shell", "zsh", "console", "shell-session", "shellsession", "terminal", "ksh", "dockerfile", "makefile":
		return []flowLang{langSh}
	case "python", "py", "python3", "py3":
		return []flowLang{langPy}
	case "js", "javascript", "ts", "typescript", "jsx", "tsx", "node", "mjs", "cjs":
		return []flowLang{langJS}
	case "powershell", "ps1", wordPwsh, "ps":
		return []flowLang{langPS}
	case "bat", "batch", "cmd", "dos", "winbatch":
		return []flowLang{langBat}
	case "ruby", "rb":
		return []flowLang{langRb}
	case "perl", "pl":
		return []flowLang{langPl}
	case "php":
		return []flowLang{langPHP}
	}
	return nil
}

// flowStatements cuts a text into statements: lines that a bracket, a
// backslash or a trailing operator joins, with the comments left out. The
// body of a triple-quoted string that starts like a script is a statement of shell.
// A text of JavaScript or PHP is read as the tokenizer of skilllex.go writes it,
// in its first reading.
func flowStatements(text []byte, lang flowLang, first int) []flowStmt {
	return statementsOf(flowReadings(text, lang)[0], lang, first)
}

// flowStatementSets are the statements of each reading of a text: one, or more
// where JavaScript or PHP allows the text to be read in another way.
func flowStatementSets(text []byte, lang flowLang, first int, mode jsxMode) [][]flowStmt {
	var out [][]flowStmt
	for _, reading := range flowReadingsOf(text, lang, mode) {
		out = append(out, statementsOf(reading, lang, first))
	}
	return out
}

// statementsOf cuts one reading of a text into statements.
func statementsOf(text []byte, lang flowLang, first int) []flowStmt {
	if lang == langPS {
		text = psFlatten(asciiBlanks(text)) // PowerShell parts two words at any space of Unicode
	}
	if lang == langPy {
		text = styledNames(text)
	}
	var out []flowStmt
	var cur strings.Builder
	var curLine, curLast, curIndent, lines, depth, curOff, curEnd int
	var quotes shellQuote
	var curQuoted bool
	hereText, hereFrom, hereEnd := "", 0, 0 // the here-document that is open, the line that opens it and its last line
	flush := func() {
		if cur.Len() > 0 {
			raw := ""
			if lines > 1 {
				raw = string(text[curOff:curEnd])
			}
			for _, part := range splitStatement(cur.String(), lang) {
				out = append(out, flowStmt{text: part, line: curLine, last: curLast, indent: curIndent, raw: raw, quoted: curQuoted, inHere: curLine > hereFrom && curLine <= hereEnd})
				if curLast == hereFrom && hereEnd > 0 {
					out[len(out)-1].here = hereText
				}
			}
		}
		cur.Reset()
		depth, lines = 0, 0
	}
	triple := ""
	prevCont := false // the line before ended with a backslash or, in PowerShell, a backtick
	script := 0       // whether the string that is open holds a script: 0 not known yet, 1 it does, 2 it does not
	for i, off := 0, 0; off < len(text); i++ {
		end := bytes.IndexByte(text[off:], '\n')
		next := len(text)
		if end >= 0 {
			next, end = off+end+1, off+end
		} else {
			end = len(text)
		}
		raw := string(bytes.TrimRight(text[off:end], "\r"))
		lineOff := off
		off = next
		line := first + i
		if lang == langPy || lang == langRb {
			if triple != "" {
				at := strings.Index(raw, triple)
				if at < 0 {
					if t := strings.TrimSpace(raw); t != "" {
						if script == 0 {
							script = 2 - b2i(strings.HasPrefix(t, "#!"))
						}
						if script == 1 {
							out = append(out, flowStmt{text: t, line: line, lang: langSh})
						}
					}
					continue
				}
				// The line that closes the string goes on with the statement.
				triple = ""
				raw = strings.Repeat(" ", at) + raw[at+3:]
			}
			for _, q := range []string{`"""`, `'''`} {
				if n := strings.Count(raw, q); n%2 == 1 {
					triple, script = q, 0
					at := strings.Index(raw, q)
					if rest := strings.TrimSpace(raw[at+3:]); rest != "" {
						script = 2 - b2i(strings.HasPrefix(rest, "#!"))
					}
					raw = raw[:at] + `""`
				}
			}
		}
		wasHere := quotes.here != ""
		inString := lang == langSh && quotes.line(raw)
		if !wasHere && quotes.here != "" {
			if body, n := hereBody(raw, text[off:]); body != "" {
				hereText, hereFrom, hereEnd = body, line, line+n
			}
		}
		clean, delta, cont := scanLine(raw, lang)
		trimmed := strings.TrimSpace(clean)
		if depth == 0 && lang != langSh && lang != langPS && lang != langPy && strings.HasSuffix(trimmed, "{") {
			delta = 0 // the line opens a block, of which every line is a statement
		}
		if trimmed == "" {
			continue
		}
		if cur.Len() == 0 {
			curLine, curIndent, curOff, curQuoted = line, len(raw)-len(strings.TrimLeft(raw, " \t")), lineOff, inString
		} else {
			cur.WriteString(joiner(lang, depth, cur.String(), trimmed, prevCont))
		}
		cur.WriteString(trimmed)
		curEnd, curLast = end, line
		lines++
		depth = max(0, depth+delta)
		prevCont = cont
		nextJoins := false
		if depth == 0 && !cont {
			nextJoins = joinsNext(cur.String(), text[off:], lang)
		}
		if (depth == 0 && !cont && !nextJoins) || lines >= maxStmtLines || cur.Len() >= maxStmtBytes {
			flush()
		}
	}
	flush()
	return out
}

// cursor is the next place of a mark at or after an offset, for offsets that
// only grow: each byte of the text is read once for the mark.
type cursor struct {
	at  int
	set bool
}

func (c *cursor) next(text []byte, from int, mark []byte) int {
	if !c.set || (c.at >= 0 && c.at < from) {
		c.set, c.at = true, bytes.Index(text[from:], mark)
		if c.at >= 0 {
			c.at += from
		}
	}
	return c.at
}

// psFlatten writes a text of PowerShell without what is not code, and with
// the same lines: a block comment <# ... #> is left out, and a here-string is
// written as one string on the line that opens it. A here-string that has no end
// is left as it is.
func psFlatten(text []byte) []byte {
	if !bytes.Contains(text, []byte("<#")) && !bytes.Contains(text, []byte("@\"")) && !bytes.Contains(text, []byte("@'")) {
		return text
	}
	lines := strings.Split(string(text), "\n")
	inBlock := false
	for i := 0; i < len(lines); i++ {
		prefix, quote, rest := psLineCode(lines[i], &inBlock)
		if quote == 0 {
			lines[i] = prefix + rest
			continue
		}
		end := i + 1
		for end < len(lines) && !strings.HasPrefix(lines[end], string(quote)+"@") {
			end++
		}
		if end == len(lines) {
			lines[i] = prefix + "@" + string(quote) + rest // no end: the lines are code
			continue
		}
		body := strings.Join(lines[i+1:end], " ")
		body = strings.NewReplacer("\"", " ", "'", " ", "`", " ", "\\", "/").Replace(body)
		if quote == '\'' {
			body = strings.ReplaceAll(body, "$", " ") // a string that does not expand names
		}
		lines[i] = prefix + "\"" + body + "\"" + strings.TrimRight(lines[end][2:], "\r")
		for j := i + 1; j <= end; j++ {
			lines[j] = ""
		}
		i = end
	}
	return []byte(strings.Join(lines, "\n"))
}

// psLineCode reads a line of PowerShell for psFlatten: it leaves out a block
// comment, and when the line ends where a here-string starts (@" or @' and
// nothing after it) it returns what is before the mark and the quote.
func psLineCode(l string, inBlock *bool) (prefix string, quote byte, rest string) {
	var sb strings.Builder
	var q byte
	for i := 0; i < len(l); i++ {
		if *inBlock {
			end := strings.Index(l[i:], "#>")
			if end < 0 {
				return sb.String(), 0, ""
			}
			i += end + 1
			*inBlock = false
			sb.WriteByte(' ')
			continue
		}
		c := l[i]
		switch {
		case q != 0:
			sb.WriteByte(c)
			if c == '`' && q == '"' && i+1 < len(l) {
				i++
				sb.WriteByte(l[i])
			} else if c == q {
				q = 0
			}
		case c == '`' && i+1 < len(l):
			sb.WriteByte(c)
			i++
			sb.WriteByte(l[i])
		case c == '\'' || c == '"':
			q = c
			sb.WriteByte(c)
		case c == '#' && (i == 0 || l[i-1] == ' ' || l[i-1] == '\t'):
			sb.WriteString(l[i:]) // a comment of the line: scanLine leaves it out
			return sb.String(), 0, ""
		case c == '<' && i+1 < len(l) && l[i+1] == '#':
			*inBlock = true
			i++
		case c == '@' && i+1 < len(l) && (l[i+1] == '"' || l[i+1] == '\'') && strings.TrimSpace(l[i+2:]) == "":
			return sb.String(), l[i+1], l[i+2:]
		default:
			sb.WriteByte(c)
		}
	}
	return sb.String(), 0, ""
}

// joiner is what goes between two lines of a statement. In the brackets of a
// shell, as in a function body, a new line ends a command, unless the line
// before it goes on.
func joiner(lang flowLang, depth int, prev, next string, continued bool) string {
	if (lang != langSh && lang != langPS) || depth == 0 || continued {
		return " "
	}
	for _, op := range []string{"{", "(", ";", "|", "&&", "||", "&", wordThen, "do", wordElse, ","} {
		if strings.HasSuffix(prev, op) {
			return " "
		}
	}
	if strings.HasPrefix(next, "}") && lang == langPS && psBlockOpen(prev) {
		return "; " // the bracket closes a block, and what follows it is another command
	}
	for _, op := range []string{"|", "&&", "||", ")", "}", ";"} {
		if strings.HasPrefix(next, op) {
			return " "
		}
	}
	return "; "
}

// psBlockOpen reports whether the innermost bracket that a text of PowerShell
// leaves open is the brace of a block, and not of a hash table or of ${name}.
func psBlockOpen(s string) bool {
	var stack []byte // the open brackets: { for a block, h for a hash table, ( and [
	var q byte
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case q != 0:
			if c == '`' && q == '"' {
				i++
			} else if c == q {
				q = 0
			}
		case c == '`':
			i++
		case c == '\'' || c == '"':
			q = c
		case c == '{' && i > 0 && (s[i-1] == '@' || s[i-1] == '$'):
			stack = append(stack, 'h')
		case c == '{' || c == '(' || c == '[':
			stack = append(stack, c)
		case (c == '}' || c == ')' || c == ']') && len(stack) > 0:
			stack = stack[:len(stack)-1]
		}
	}
	return len(stack) > 0 && stack[len(stack)-1] == '{'
}

// joinsNext reports whether the next line goes on with the statement: a
// method call that starts it, or a pipe.
func joinsNext(before string, rest []byte, lang flowLang) bool {
	for len(rest) > 0 {
		l, more, _ := bytes.Cut(rest, []byte("\n"))
		t := bytes.TrimSpace(l)
		if len(t) == 0 {
			rest = more
			continue
		}
		if lang == langSh || lang == langPS {
			if len(t) > 1 && t[0] == '|' && t[len(t)-1] == '|' && lang == langSh && !fetchWord.MatchString(before) && !shellSource.MatchString(before) {
				return false // a row of a table: it goes on with no command unless a backslash ends that one, or it fetches something
			}
			return bytes.HasPrefix(t, []byte("|")) || bytes.HasPrefix(t, []byte("&&"))
		}
		return len(t) > 1 && (t[0] == '.' || bytes.HasPrefix(t, []byte("?."))) && t[1] != '.' && t[1] != '/'
	}
	return false
}

// scanLine drops the comment of a line, counts the brackets that it opens and
// does not close, and tells whether the line goes on after it. A line of
// JavaScript or PHP has no comment left: the tokenizer took it out.
func scanLine(l string, lang flowLang) (clean string, delta int, cont bool) {
	var q byte
	for i := 0; i < len(l); i++ {
		c := l[i]
		switch {
		case q != 0:
			if c == '\\' && lang != langPS && (q != '\'' || lang != langSh) {
				i++
			} else if c == '`' && lang == langPS && q == '"' {
				i++ // a backtick escapes the character after it
			} else if c == q {
				q = 0
			}
		case c == '`' && lang == langPS:
			i++ // in PowerShell a backtick escapes the next character, and is no quote
		case c == '\'' || c == '"' || c == '`':
			q = c
		case c == '#' && lang == langRb && i+1 < len(l) && l[i+1] == '{' && i > 0: // %x(sh #{x}): a value in a text of Ruby
		case c == '#' && lang != langJS && lang != langPHP && (i == 0 || l[i-1] == ' ' || l[i-1] == '\t'):
			return finishLine(l[:i], delta, lang)
		case c == '(' || c == '[' || c == '{':
			delta++
		case c == ')' || c == ']' || c == '}':
			delta--
		}
	}
	return finishLine(l, delta, lang)
}

func finishLine(l string, delta int, lang flowLang) (string, int, bool) {
	t := strings.TrimRight(l, " \t")
	if strings.HasSuffix(t, `\`) {
		return strings.TrimSuffix(t, `\`), delta, true
	}
	if lang == langPS && strings.HasSuffix(t, "`") && !strings.HasSuffix(t, "``") {
		return strings.TrimSuffix(t, "`"), delta, true
	}
	if lang == langSh || lang == langPS {
		for _, op := range []string{"|", "&&", "||"} {
			if strings.HasSuffix(t, op) {
				return t, delta, true
			}
		}
	}
	return t, delta, false
}

// splitStatement cuts a statement of code at the semicolons that are neither
// in brackets nor in a string. A shell splits its own.
func splitStatement(s string, lang flowLang) []string {
	if lang == langSh || lang == langPS || !strings.Contains(s, ";") {
		return []string{s}
	}
	var out []string
	var q byte
	depth, from := 0, 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case q != 0:
			switch {
			case c == '\\' && lang != langPS:
				i++
			case c == q:
				q = 0
			}
		case c == '\'' || c == '"' || c == '`':
			q = c
		case c == '(' || c == '[' || c == '{':
			depth++
		case c == ')' || c == ']' || c == '}':
			depth = max(0, depth-1)
		case c == ';' && depth == 0:
			if p := strings.TrimSpace(s[from:i]); p != "" {
				out = append(out, p)
			}
			from = i + 1
		}
	}
	if p := strings.TrimSpace(s[from:]); p != "" {
		out = append(out, p)
	}
	return out
}

// flow is the state of the reading of one text.
type flow struct {
	ownFiles  map[string]bool // the calls that the text uses only for files of the skill (loadsOwnFiles)
	lang      flowLang
	alias     map[string]string    // a name an import or an assignment gives -> the name it stands for
	scopeOf   map[int]*jsScope     // the function that each line of JavaScript starts in
	at        flowStmt             // the statement of code that is read
	vars      map[string]taint     // names that hold a fetched or decoded value
	pvars     map[string]bool      // names that hold what an argument of the function holds
	outputs   map[string]bool      // names of a shell that hold what a command wrote, and not the words of a command
	worstPath taint                // the worst of what the files of paths hold
	wrote     int                  // how many texts that echo writes into a file were read as a script in this round
	fetchFn   map[string]bool      // functions of a shell that write a download to their output
	saveFn    map[string]int       // functions of a shell that save a download in the file of an argument -> its place
	paths     map[string]taint     // files that a download or a decoded value is saved in
	files     map[string]string    // a name that holds an open file -> the path
	sinkFn    map[string]bool      // functions that run an argument
	named     map[string]string    // a name that a shell gives to a shell or a downloader (cp, ln, alias) -> sh or curl
	srcFn     map[string]taint     // functions that return a fetched or decoded value
	pathFn    map[string]pathParam // functions that save a download in the file that an argument names
	pathRet   map[string]taint     // functions that return the name of a file that holds a download
	lits      map[string]string    // names that are set to a string, and the string
	placed    map[string]string    // names of Python that hold a path, and the name of its file
	lists     map[string][]string  // names that are set to a list that starts with a string, and its words
	feeds     map[string]bool      // names that hold an interpreter that reads its script on its input
	defs      []*flowDef           // the functions that a statement is in, the innermost last
	defSeq    int                  // how many functions this round has read, for the id of the next
	tableRow  bool                 // the statement of shell that is read starts with a pipe, as a row of a table does
	piped     taint                // what is piped into the block of commands of a shell that is read
	pipedOpen int                  // how many blocks are open in it
	blocks    []int                // the blocks of commands of a shell that are open, each as the key of the command that opens it
	fed       map[int]taint        // the blocks that are given a download where they close (done < <(curl U)), by that key
	hits      map[int]flowHit
	changed   bool
	inShell   bool
	asText    bool              // the command of shell that is read is the middle of a string or a part of a [[ ]] test: a name in it is no command
	stdin     taint             // what the input of the program holds, for a script that is given on a command line
	depth     int               // how many scripts of a command line the text is in
	inner     int               // how many brackets of a PowerShell assignment are read as commands
	splat     map[string]taint  // PowerShell names that hold the arguments of a command, and what the file that they name holds
	mixed     map[string]string // names that hold a value in a text that is made around it, and the text
	lwp       bool              // a Perl text that has the functions of LWP::Simple
	probe     bool              // the text is the body of a function, read to see whether it runs its argument
	eachOpen  int               // the braces of the block of ForEach-Object that are open: $_ is the piped value while there are any
	// cutBudget is how many bytes of the calls of a statement that are longer than is read can be followed to their end.
	cutBudget int
	// readsFile and readsFrom are, for the statement being read, whether it opens or reads a file and what a file that it names holds.
	readsFile bool
	readsFrom taint
	// What the pass of a known installer needs to know of the statements before the one that runs it: envSet
	// says that one of them leaves a setting that an installer is refused after, and envLent that the text this
	// one is read inside does. seq counts the statements of a round, instAt is the statement that gave a file or
	// a name the installer in this round, and lastDirty the last statement that is no part of the run of an
	// installer (installerText), which may have changed the file. stmtLang is the language of the statement.
	envSet, envLent bool
	seq, lastDirty  int
	instAt          map[string]int
	stmtLang        flowLang
	// callbacks are the parameters of the functions that a statement that fetches holds, but of the one that it gives to then.
	callbacks map[string]bool
	stmts     []flowStmt        // the statements that are read
	once      map[string]string // the names of a shell that are set one time, for setOnce
	onceDone  bool
	putsFiles bool            // a command unpacks or copies files, which may be modules
	shown     map[int]flowHit // the programs that only read a download and show it (parsesFile)
}

// maxNested is how many scripts inside scripts of a command line are read.
const maxNested = 2

// flowDef is the function that a statement is in.
// pathParam is the argument of a function that names the file it saves a download in.
type pathParam struct {
	idx  int
	from taint
}

type flowDef struct {
	order  []string
	name   string
	id     string // where it starts, which tells apart functions of the same name
	indent int
	params map[string]bool
}

// runFlow lists the places where a text of no known kind runs what it fetched
// or decoded, in any of its readings.
func runFlow(text []byte, lang flowLang, first int) []flowHit {
	return runFlowOf(text, lang, first, jsxMaybe)
}

// runFlowOf is runFlow for a script whose name says what its tags can be.
func runFlowOf(text []byte, lang flowLang, first int, mode jsxMode) []flowHit {
	if lang == langBat {
		text, lang = batchScript(text), langPS
	}
	sets := flowStatementSets(text, lang, first, mode)
	f := newFlow(lang, 0, fromNothing)
	if lang == langJS {
		// Of the first reading alone: the other ones show the text of strings as code, whose braces mean nothing.
		if l, out := lexReadings(text, lang, lexOpts{noTags: mode == jsxNone, sureTags: mode == jsxFile}); !l.bailed {
			f.scopeOf = jsScopes(out[0], first)
		}
	}
	f.read(sets[0])
	var own map[string]bool
	if lang == langJS && len(f.hits) > 0 {
		own = loadsOwnFiles(text, mode)
	}
	if len(own) > 0 { // the code that a page loads from beside it is a part of the skill
		f = newFlow(lang, 0, fromNothing)
		f.ownFiles = own
		f.read(sets[0])
	}
	for _, stmts := range sets[1:] {
		other := newFlow(lang, 0, fromNothing)
		other.ownFiles = own
		other.read(stmts)
		for line, h := range other.hits {
			if mine, ok := f.hits[line]; !ok || mine.from < h.from {
				f.hits[line] = h
			}
		}
	}
	return f.result()
}

// result lists the places where a value is run, by line.
func (f *flow) result() []flowHit {
	out := make([]flowHit, 0, len(f.hits))
	for _, h := range f.hits {
		out = append(out, h)
	}
	for line, h := range f.shown {
		if _, ok := f.hits[line]; !ok {
			out = append(out, h)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].line < out[j].line })
	return out
}

func newFlow(lang flowLang, depth int, stdin taint) *flow {
	return &flow{lang: lang, depth: depth, stdin: stdin, mixed: map[string]string{}, splat: map[string]taint{}, alias: map[string]string{}, vars: map[string]taint{}, pvars: map[string]bool{}, outputs: map[string]bool{}, fetchFn: map[string]bool{}, saveFn: map[string]int{}, paths: map[string]taint{}, files: map[string]string{},
		sinkFn: map[string]bool{}, named: map[string]string{}, fed: map[int]taint{}, srcFn: map[string]taint{}, pathFn: map[string]pathParam{}, pathRet: map[string]taint{}, lits: map[string]string{}, placed: map[string]string{}, lists: map[string][]string{}, feeds: map[string]bool{}, hits: map[int]flowHit{}}
}

// read goes over the statements until a round tells nothing new.
func (f *flow) read(stmts []flowStmt) {
	lang := f.lang
	f.stmts, f.once, f.onceDone = stmts, nil, false
	for round := 0; round < flowRounds; round++ {
		f.changed, f.defs, f.defSeq = false, nil, 0
		f.piped, f.pipedOpen, f.blocks = fromNothing, 0, f.blocks[:0]
		f.envSet, f.seq, f.lastDirty, f.instAt, f.wrote = f.envLent, 0, -1, map[string]int{}, 0
		checked := 0 // the last statement of the check of an installer
		for i, s := range stmts {
			l := lang
			if s.lang != langNone {
				l = s.lang
			}
			f.inShell = l == langSh || l == langPS
			f.seq++
			f.stmtLang = l
			f.envSet = f.envSet || f.setsEnv(s.text, l)
			if f.inShell {
				f.shell(s, l)
				if len(f.instAt) > 0 {
					if l == langSh && i >= checked {
						if n, file := f.digestCheck(stmts[i:]); n > 0 && f.holdsInstaller(file) {
							checked = i + n
						}
					}
					if _, ok := installerText(s.text, l, knownAddress, 0); !ok && i >= checked {
						f.lastDirty = f.seq
					}
				}
			} else {
				f.code(s, l)
			}
		}
		if !f.changed {
			break
		}
	}
}

func clip(s string) string {
	if len(s) > 80 {
		return s[:77] + "..."
	}
	return s
}

func (f *flow) hit(s flowStmt, from taint) { f.hitAs(s, from, false) }

// hitAs notes a place where a value is run, or where the file that holds it is
// made executable.
func (f *flow) hitAs(s flowStmt, from taint, made bool) {
	if from == fromInstaller && !f.installerHit(s) {
		from = fromNetwork
	}
	if h, ok := f.hits[s.line]; !ok || h.from < from || (h.made && !made) {
		f.hits[s.line] = flowHit{line: s.line, from: from, evidence: clip(s.text), statement: s.text, shell: f.inShell, made: made, settings: f.envSet}
	}
}

// setsEnv reports whether a statement leaves a setting of the environment
// that an installer is refused after.
func (f *flow) setsEnv(text string, lang flowLang) bool {
	switch lang {
	case langSh:
		return settingsRefused(text)
	case langPS:
		return psEnvSet.MatchString(text)
	}
	return codeEnvSet.MatchString(text)
}

// installerHit reports whether the statement that runs the installer of a
// known tool is the run of that installer and nothing else, which is what
// keeps the run medium. No statement before it leaves a setting that an
// installer is refused after. A statement of shell passes installerText; when
// it holds the download itself that is all, and when it runs a file or a
// name that an earlier statement filled, every statement since then passes
// installerText too, so that nothing has changed the file. A statement of
// another language holds the addresses of known installers alone and sets
// nothing of the environment of what it starts.
func (f *flow) installerHit(s flowStmt) bool {
	if f.envSet || redirectsCurl.MatchString(s.text) || redirects.MatchString(s.text) {
		return false
	}
	if !f.inShell {
		return knownFetch(s.text, langPS) && !codeRedirects.MatchString(s.text)
	}
	if f.stmtLang == langSh {
		s.text = f.withOwnValues(s.text)
	}
	n, ok := installerText(s.text, f.stmtLang, knownAddress, 0)
	if !ok || n > 0 || f.stmtLang == langPS {
		return ok && n > 0 && (f.stmtLang == langPS || n == len(fetchWord.FindAllStringIndex(s.text, -1)))
	}
	held := false
	for _, w := range shellFields(s.text, langSh) {
		keys := []string{f.shellPath(w)}
		for _, m := range shellRef.FindAllStringSubmatch(w, -1) {
			keys = append(keys, "$"+m[1])
		}
		for _, key := range keys {
			for _, sc := range f.scopes() {
				k := key
				if rest, ok := strings.CutPrefix(key, "id:"); ok {
					k = "id:" + sc + rest
				} else if rest, ok := strings.CutPrefix(key, "$"); ok {
					k = "$" + sc + rest
				}
				if at, ok := f.instAt[k]; ok {
					if f.lastDirty >= at {
						return false
					}
					held = true
				}
			}
		}
	}
	return held
}

// A name that a function sets is its own; one that is set outside any function is seen by all.

// scopes are the prefixes that a name can have, from the innermost function out.
func (f *flow) scopes() []string {
	out := make([]string, 0, len(f.defs)+1)
	for i := len(f.defs) - 1; i >= 0; i-- {
		out = append(out, f.defs[i].id+"/")
	}
	return append(out, "")
}

// key is the name under which a name that is set here is kept.
func (f *flow) key(name string) string {
	if n := len(f.defs); n > 0 {
		return f.defs[n-1].id + "/" + name
	}
	return name
}

func (f *flow) top() *flowDef {
	if n := len(f.defs); n > 0 {
		return f.defs[n-1]
	}
	return nil
}

func (f *flow) isParam(name string) bool {
	for _, d := range f.defs {
		if d.params[name] {
			return true
		}
	}
	return false
}

func (f *flow) taintVar(name string, t taint) {
	f.noteInstaller("$"+f.key(name), t)
	if k := f.key(name); t > fromNothing && (t < fromParam || f.probe) && f.vars[k] < t {
		f.vars[k] = t
		f.changed = true
	}
}

// pathMember is a member of a path of Python that gives the same file, or what is in it.
var pathMember = regexp.MustCompile(`\.(?:as_posix|absolute|resolve|expanduser|read_text|read_bytes|name)$`)

// pathIs finds what a file holds, by the key that pathKey gave it.
func (f *flow) pathIs(key string) taint {
	if rest, ok := strings.CutPrefix(key, "id:"); ok {
		var worst taint
		if f.lang == langPy {
			rest = pathMember.ReplaceAllString(rest, "")
		}
		for _, sc := range f.scopes() {
			worst = max(worst, f.paths["id:"+sc+rest])
		}
		return worst
	}
	if rest, ok := strings.CutPrefix(key, "lit:"); ok && strings.ContainsAny(rest, "*?[") {
		return f.globIs(rest)
	}
	return f.paths[key]
}

// maxGlobFiles is how many saved files a pattern of file names is matched against; with more, it matches them all.
const maxGlobFiles = 256

// globIs is what the files hold that a pattern of file names matches, of the files that a download is saved in:
// sh /tmp/*.sh runs /tmp/p.sh. A word that is no pattern (the [ and [[ of a test, a bracket that is not closed) is
// the name that it writes, as it is to a shell.
func (f *flow) globIs(pattern string) taint {
	if _, err := path.Match(pattern, ""); err != nil {
		return f.paths["lit:"+pattern]
	}
	if len(f.paths) > maxGlobFiles {
		return f.worstPath
	}
	var worst taint
	for key, t := range f.paths {
		if name, ok := strings.CutPrefix(key, "lit:"); ok {
			if hit, _ := path.Match(pattern, name); hit {
				worst = max(worst, t)
			}
		}
	}
	return worst
}

// noteInstaller notes the statement of this round that first gives a file or
// a name the installer of a known tool.
func (f *flow) noteInstaller(key string, t taint) {
	if _, ok := f.instAt[key]; t == fromInstaller && !ok && key != "" && f.instAt != nil {
		f.instAt[key] = f.seq
	}
}

// holdsInstaller reports whether a word names a file that this round gave the installer of a known tool.
func (f *flow) holdsInstaller(word string) bool {
	key := f.shellPath(word)
	if rest, ok := strings.CutPrefix(key, "id:"); ok {
		key = "id:" + f.key(rest)
	}
	_, ok := f.instAt[key]
	return ok && key != ""
}

func (f *flow) taintPath(key string, t taint) {
	if rest, ok := strings.CutPrefix(key, "id:"); ok {
		for _, sc := range f.scopes() { // a name that holds a string also names the file of that string
			if lit, ok := f.lits[sc+rest]; ok && !strings.ContainsAny(lit, " {}$") {
				f.taintPath(f.shellPath(lit), t)
				break
			}
			if name := f.placed[sc+rest]; name != "" {
				f.taintPath("lit:"+name, t)
				break
			}
		}
		key = "id:" + f.key(rest)
	}
	f.noteInstaller(key, t)
	if key != "" && t > fromNothing && t < fromParam && f.paths[key] < t {
		f.paths[key] = t
		f.worstPath = max(f.worstPath, t)
		f.changed = true
	}
}

// markPath is taintPath for a statement of code: a file that a function fills
// with a download, and that an argument names, is filled by each call.
func (f *flow) markPath(key string, t taint) {
	f.taintPath(key, t)
	d := f.top()
	if rest, ok := strings.CutPrefix(key, "id:"); ok && d != nil && t > fromNothing && t < fromParam {
		for i, p := range d.order {
			if p == rest && f.pathFn[d.name] != (pathParam{i, max(t, f.pathFn[d.name].from)}) {
				f.pathFn[d.name], f.changed = pathParam{i, max(t, f.pathFn[d.name].from)}, true
			}
		}
	}
}

func (f *flow) fileOf(name string) (string, bool) {
	for _, sc := range f.scopes() {
		if p, ok := f.files[sc+name]; ok {
			return p, true
		}
	}
	return "", false
}
