package rules

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/ayege/cigua/core/app"
)

// This file reads the hooks that a coding assistant is configured with: the
// command of each hook, and the program that it names when that is a file of
// the folder that is scanned. A program is read and never run. It is opened
// through os.Root, so that neither its path nor a link leads out of the
// folder. What is not read (an installed program, a name that is made at run
// time, a missing file) is named in a CG-SC-015 finding, as CG-SC-011 names
// the model files that no scanner reads. hookflow.go and hookopen.go say what
// is looked for in a program.

const (
	idHookNotRead = "CG-SC-015"
	idHookRisk    = "CG-SC-004"
	sevLow        = "low"
	// maxHookDepth is how many commands inside of commands are read.
	maxHookDepth = 8
)

// hookHome says where the programs of a hook configuration lie.
type hookHome struct {
	dir  string          // the folder that the variables stand for
	vars map[string]bool // the variables that name it
	cwd  bool            // a relative path starts there too
}

var (
	projectVars = wordSet("CLAUDE_PROJECT_DIR|GEMINI_PROJECT_DIR|CURSOR_PROJECT_DIR|CODEX_PROJECT_DIR|PWD")
	pluginVars  = wordSet("CLAUDE_PLUGIN_ROOT|CURSOR_PLUGIN_ROOT|PLUGIN_ROOT")
)

// hookHomeOf returns where the programs of a hook configuration lie, or nil
// for a file that is none: the settings of Claude Code and Gemini CLI, the
// hooks.json of Cursor and Codex, and the hooks/hooks.json of a plugin, whose
// hooks run in the folder of whoever installs it.
func hookHomeOf(file string) *hookHome {
	dir := filepath.Dir(file)
	top := filepath.Dir(dir)
	switch name, in := strings.ToLower(filepath.Base(file)), strings.ToLower(filepath.Base(dir)); {
	case Classify(file) == kindClaudeSettings, name == "settings.json" && in == ".gemini", name == "hooks.json" && (in == ".cursor" || in == ".codex"):
		return &hookHome{dir: top, vars: projectVars, cwd: true}
	case name == "hooks.json" && in == "hooks":
		return &hookHome{dir: top, vars: pluginVars}
	}
	return nil
}

// hookDecl is one command of a hook configuration.
type hookDecl struct {
	command string
	line    int
	blocks  bool // it runs before a tool call or a prompt, and can refuse it
}

// blockingEvents are the events, in small letters, whose hook can refuse what comes next.
var blockingEvents = wordSet("pretooluse|userpromptsubmit|permissionrequest|beforeshellexecution|beforemcpexecution|beforereadfile|beforesubmitprompt|beforetool|beforeagent")

// hookDecls lists the commands below v, in a fixed order. There is no limit
// to their number: ordinary hooks before a risky one must not hide it, and
// the size limit of a file bounds the work.
func hookDecls(lines map[string]int, v any, blocks bool, depth int) []hookDecl {
	if depth > maxHookDepth {
		return nil
	}
	var out []hookDecl
	switch t := v.(type) {
	case map[string]any:
		if c, ok := t["command"].(string); ok {
			full := c
			for _, a := range anyStrings(t["args"]) { // started without a shell, each argument one word
				full += ` "` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "`", "\\`").Replace(a) + `"`
			}
			out = append(out, hookDecl{command: full, line: max(1, lines[c]), blocks: blocks})
		}
		for _, k := range slices.Sorted(maps.Keys(t)) {
			out = append(out, hookDecls(lines, t[k], blocks || (depth == 0 && blockingEvents[strings.ToLower(k)]), depth+1)...)
		}
	case []any:
		for _, x := range t {
			out = append(out, hookDecls(lines, x, blocks, depth+1)...)
		}
	}
	return out
}

// commandKey is a command of a hook as JSON writes it.
var commandKey = regexp.MustCompile(`"command"\s*:\s*("(?:[^"\\]|\\.)*")`)

// commandLines gives the first line of each command of a hook configuration, in one reading of the file.
func commandLines(b []byte) map[string]int {
	at := map[string]int{}
	lines := lineCounter{b: b}
	eachSubmatch(commandKey, b, func(loc []int) bool {
		var c string
		if json.Unmarshal(b[loc[2]:loc[3]], &c) == nil && at[c] == 0 {
			at[c] = lines.at(loc[0])
		}
		return true
	})
	return at
}

// hookSet collects the programs that the hook configurations of a scan name,
// so that each is read once.
type hookSet struct {
	root   string               // the folder that is scanned, or "" when the target is one file
	files  map[string][]hookUse // the place of a program in the folder, with /, and the hooks that run it
	unread []Finding
}

// hookNamed is where a program is named.
type hookNamed struct {
	file, word string
	line       int
}

type hookUse struct {
	hookNamed
	lang   flowLang
	blocks bool
}

func newHookSet(root string) *hookSet {
	return &hookSet{root: root, files: map[string][]hookUse{}}
}

// declare reads a hook configuration: it returns the findings of its
// commands and notes the programs that they name.
func (h *hookSet) declare(file string, b []byte) []Finding {
	home := hookHomeOf(file)
	if home == nil {
		return nil
	}
	doc, err := app.DecodeJSONC(b)
	if err != nil {
		return nil // scanClaudeSettings says so
	}
	var out []Finding
	lost := map[string][]hookNamed{}
	for _, d := range hookDecls(commandLines(b), doc["hooks"], false, 0) {
		out = append(out, hookCommandFindings(file, d)...)
		for _, p := range commandPrograms(d.command) {
			at := hookNamed{file: file, word: p.word, line: d.line}
			rel, why := h.resolve(p, home)
			if why != "" {
				lost[why] = append(lost[why], at)
				continue
			}
			h.files[rel] = append(h.files[rel], hookUse{hookNamed: at, lang: p.lang, blocks: d.blocks})
		}
	}
	h.lose(lost)
	return out
}

// hookCommandFindings checks the command of a hook as it is written.
func hookCommandFindings(file string, d hookDecl) []Finding {
	var out []Finding
	add := func(msg string) {
		out = append(out, Finding{DetectionID: idHookRisk, Severity: sevCritical, Message: msg, Location: file, Line: d.line})
	}
	c := []byte(d.command)
	for _, p := range dangerousCommand {
		if p.matches(c) {
			add("hook command " + p.message)
		}
	}
	if exfiltration.Match(c) || (readsCredential(c) != nil && networkSend.Match(c)) {
		add("hook command sends credentials or secrets to the network")
	}
	for _, r := range hookRisks(c, langSh, jsxMaybe, d.blocks) {
		r.line, r.evidence = d.line, "" // a command may hold a secret, and its line says which it is
		out = append(out, r.finding(file, "hook command"))
	}
	return out
}

// Why a hook program is not read. Each is the end of a sentence.
const (
	whyInstalled = "they are installed programs or packages, not files that the command names in the scanned folder"
	whyRunTime   = "their name is made at run time"
	whyOutside   = "they are outside the scanned folder, or a link to them leads out of it"
	whyMissing   = "they are not in the scanned folder"
	whyAlone     = "only the file with the hooks was scanned"
	whyNoFile    = "they are not a regular file"
	whyLarge     = "they are larger than the scan reads (5 MiB)"
	whyBinary    = "they are not text"
	whyLanguage  = "they are not shell, Python or Node programs, or it is not clear what runs them"
)

// lose reports the programs that are not read: one finding for each
// configuration and reason, below any default gate. The scan cannot tell
// whether they are harmful.
func (h *hookSet) lose(lost map[string][]hookNamed) {
	for _, why := range slices.Sorted(maps.Keys(lost)) {
		var words []string
		seen := map[string]bool{}
		for _, n := range lost[why] {
			if !seen[n.word] {
				seen[n.word] = true
				words = append(words, fmt.Sprintf("%q", sanitize(cut(n.word))))
			}
		}
		shown := words[:min(len(words), maxPerMessage)]
		msg := "hook programs not read: " + strings.Join(shown, ", ")
		if more := len(words) - len(shown); more > 0 {
			msg += fmt.Sprintf(" and %d more", more)
		}
		msg += ", because " + why
		h.unread = append(h.unread, Finding{DetectionID: idHookNotRead, Severity: sevLow, Message: msg, Location: lost[why][0].file, Line: lost[why][0].line,
			Attributes: map[string]string{"not_read": "true"}})
	}
}

// hookVar is a variable at the start of a path, with the default it may have.
var hookVar = regexp.MustCompile(`^\$(?:\{(\w+)(?::?-[^}]*)?\}|(\w+))(?:/|$)`)

// resolve finds the file of the scanned folder that a hook runs, or says why
// there is none. It does not touch the disk: read does, through os.Root.
func (h *hookSet) resolve(p startedProgram, home *hookHome) (string, string) {
	if p.why != "" {
		return "", p.why
	}
	name, dir := p.path, ""
	if m := hookVar.FindStringSubmatch(name); m != nil && home.vars[cmp.Or(m[1], m[2])] {
		name, dir = name[len(m[0]):], home.dir
	} else if strings.HasPrefix(name, "~") {
		return "", whyOutside
	} else if !path.IsAbs(name) {
		if !home.cwd {
			return "", whyRunTime // it runs in the folder of whoever installs the plugin
		}
		dir = home.dir
	}
	if strings.ContainsAny(name, "$`*?") {
		return "", whyRunTime
	}
	if h.root == "" {
		return "", whyAlone
	}
	root := h.root
	if dir == "" { // an absolute path, which may lie in the folder
		abs, err := filepath.Abs(root)
		if err != nil {
			return "", whyOutside
		}
		root = abs
	}
	base, err := filepath.Rel(root, cmp.Or(dir, root))
	if err != nil {
		return "", whyOutside
	}
	rel := filepath.ToSlash(base) + "/" + name // not cleaned: os.Root reads link/.. as the system does
	if dir == "" || !filepath.IsLocal(base) {
		if dir != "" {
			name = filepath.Join(dir, filepath.FromSlash(name))
		}
		r, err := filepath.Rel(root, filepath.FromSlash(name))
		if err != nil || !filepath.IsLocal(r) {
			return "", whyOutside
		}
		rel = filepath.ToSlash(r)
	}
	if clean := path.Clean(rel); !strings.Contains(rel, "..") {
		rel = clean
	}
	return rel, ""
}

// findings reads the programs that were named and reports what they do with
// their input, and which of them were not read.
func (h *hookSet) findings() []Finding {
	if len(h.files) == 0 {
		return h.unread
	}
	var out []Finding
	lost := map[string]map[string][]hookNamed{}
	root, err := os.OpenRoot(h.root)
	if err == nil {
		defer func() { _ = root.Close() }()
	}
	for _, rel := range slices.Sorted(maps.Keys(h.files)) {
		why, b := whyOutside, []byte(nil)
		if err == nil {
			b, why = readHook(root, rel)
		}
		file := filepath.Join(h.root, filepath.FromSlash(rel))
		blocks := map[flowLang]bool{} // the languages it is read in, and whether it can refuse a call
		for _, u := range h.files[rel] {
			lang, no := u.lang, why
			if no == "" {
				if lang, no = langOfHook(file, b, lang); no == "" {
					blocks[lang] = blocks[lang] || u.blocks
					continue
				}
			}
			if lost[u.file] == nil {
				lost[u.file] = map[string][]hookNamed{}
			}
			lost[u.file][no] = append(lost[u.file][no], u.hookNamed)
		}
		var c collector
		for _, lang := range slices.Sorted(maps.Keys(blocks)) {
			for _, r := range hookRisks(b, lang, jsxModeOf(file), blocks[lang]) {
				c.add(r.finding(file, "hook program"))
			}
		}
		out = append(out, c.result()...)
	}
	for _, file := range slices.Sorted(maps.Keys(lost)) {
		h.lose(lost[file])
	}
	return append(out, h.unread...)
}

// langOfHook is the language that a hook program is read in, when the
// command does not name its interpreter, or why it is not read.
func langOfHook(file string, b []byte, lang flowLang) (flowLang, string) {
	if lang == langNone {
		if lang = flowLangOf(file, b); lang == langNone && filepath.Ext(file) == "" {
			lang = langSh // a shell runs a text that does not say what reads it
		}
	}
	if lang != langSh && lang != langPy && lang != langJS {
		return lang, whyLanguage
	}
	return lang, ""
}

// readHook reads a file of the folder. It opens nothing but a regular file:
// a pipe would hold the scan until somebody writes to it.
func readHook(root *os.Root, rel string) ([]byte, string) {
	name := filepath.FromSlash(rel)
	info, err := root.Stat(name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, whyMissing
	case err != nil:
		return nil, whyOutside
	case !info.Mode().IsRegular():
		return nil, whyNoFile
	case info.Size() > maxFileSize:
		return nil, whyLarge
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, whyOutside
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	switch {
	case err != nil:
		return nil, whyOutside
	case len(b) > maxFileSize:
		return nil, whyLarge
	}
	if b = fromUTF16(b); strings.IndexByte(string(b), 0) >= 0 {
		return nil, whyBinary
	}
	return b, ""
}

// startedProgram is a program that a command starts.
type startedProgram struct {
	word string   // as it is written, for a message
	path string   // the path, after the folders that cd went to
	lang flowLang // the language of the interpreter that is given it, or langNone
	why  string   // why it is no file of the folder, when the command says so
}

// commonPrograms are the builtins and the everyday tools of a shell. They
// are not the program of a hook, and are not named as unread.
var commonPrograms = wordSet("[|[[|]]|((|:|!|{|}|alias|awk|base64|basename|bg|break|bunzip2|bzip2|case|cat|chgrp|chmod|chown|cksum|cmp|column|command|continue|cp|curl|cut|date|dd|declare|df|diff|dirname|disown|do|done|du|echo|egrep|elif|else|env|esac|exit|expand|export|expr|false|fg|fgrep|fi|file|find|fmt|fold|for|function|gawk|getopts|git|grep|gsed|gunzip|gzip|hash|head|hostname|id|if|in|install|join|jq|kill|less|let|ln|local|ls|mapfile|md5|md5sum|mkdir|mktemp|more|mv|nl|od|paste|patch|ps|printf|pwd|read|readarray|readlink|readonly|realpath|return|rg|rm|rmdir|sed|seq|set|sha1sum|sha256sum|shasum|shift|shopt|sleep|sort|split|stat|sync|tac|tail|tar|tee|test|then|time|touch|tr|trap|true|tty|type|typeset|ulimit|umask|uname|unexpand|uniq|unset|until|unzip|wait|wc|wget|whereis|which|while|who|whoami|xxd|yes|yq|zcat|zip")

// packageRunners fetch or find a package and run it; projectRunners run a program inside the environment of a project.
var (
	packageRunners = wordSet("npx|bunx|pnpx|uvx|pipx")
	projectRunners = wordSet("uv|poetry|pipenv|pdm|hatch|rye")
	runnerValues   = wordSet("--with|--with-requirements|--python|-p|--package|--project|--extra|--group|--env-file|--index-url|--from")
	jsRunners      = wordSet("tsx|ts-node")
)

var (
	caseOpen   = regexp.MustCompile(`^case\s+(?:"[^"]*"|\S+)\s+in\b\s*`)
	caseLabel  = regexp.MustCompile(`^\(?(?:"[^"$]*"|'[^']*'|[^\s()"'$\x60;])+\)\s*`)
	shellMinus = regexp.MustCompile(`^-[A-Za-z]*c[A-Za-z]*$`)
	loopHead   = regexp.MustCompile(`^(?:for|select)\s+([A-Za-z_]\w*)\s+in\s+(.*)$`)
)

// commandPrograms lists the programs that a hook command starts, other than the everyday tools of a shell.
func commandPrograms(command string) []startedProgram {
	var w programWalk
	w.command(command, 0)
	return w.out
}

type programWalk struct {
	out []startedProgram
	dir string // where cd went, as it is written
}

func (w *programWalk) command(text string, depth int) {
	if depth > maxHookDepth {
		w.lose("$(…)", whyRunTime)
		return
	}
	for _, s := range flowStatements([]byte(text), langSh, 1) {
		if s.quoted {
			continue
		}
		inTest := false
		for _, seg := range shellSegments(s.text, langSh) {
			was := inTest
			if inTest = testOpen(seg.text, inTest); !was {
				w.segment(seg.text, depth)
			}
		}
	}
}

func (w *programWalk) segment(text string, depth int) {
	if body, ok := subshell(text); ok {
		dir := w.dir
		w.command(body, depth+1)
		w.dir = dir
		return
	}
	text = shellBlockHead.ReplaceAllString(text, "")
	for _, sub := range substitutions(outsideSingle(text)) {
		if !strings.HasPrefix(sub, "(") { // $(( )) is a number
			w.command(sub, depth+1)
		}
	}
	if loopHead.MatchString(text) {
		return
	}
	text = caseLabel.ReplaceAllString(caseOpen.ReplaceAllString(text, ""), "")
	if m := shellAssign.FindStringSubmatch(text); m != nil && strings.HasPrefix(m[2], "(") {
		return // a list
	}
	cmd, args, end := commandAt(text, langSh)
	if cmd == "" {
		return
	}
	words := shellFields(text[:end], langSh)
	if len(words) == 0 {
		return
	}
	w.program(append([]string{words[len(words)-1]}, args...), depth)
}

func (w *programWalk) lose(word, why string) {
	w.out = append(w.out, startedProgram{word: word, why: why})
}

// file notes a file that is run.
func (w *programWalk) file(word string, lang flowLang) {
	p := plainWord(word, langSh)
	full := p
	if w.dir != "" && !strings.ContainsAny(p[:min(1, len(p))], "/$~`") {
		full = w.dir + "/" + p
	}
	w.out = append(w.out, startedProgram{word: p, path: full, lang: lang})
}

// program reads the words of a command, the program first.
func (w *programWalk) program(words []string, depth int) {
	if len(words) == 0 || depth > maxHookDepth {
		return
	}
	first, args := plainWord(words[0], langSh), words[1:]
	name, _ := commandName(words[0], langSh)
	lower := strings.ToLower(name)
	switch {
	case first == "" || redirectWord.MatchString(first):
	case name == "cd" || name == "pushd":
		if len(args) > 0 {
			if d := plainWord(args[0], langSh); w.dir == "" || strings.ContainsAny(d[:min(1, len(d))], "/$~`") {
				w.dir = d
			} else {
				w.dir += "/" + d
			}
		}
	case name == "source" || name == ".":
		if len(args) > 0 {
			w.file(args[0], langSh)
		}
	case name == wordEval:
		if text := strings.Join(args, " "); strings.ContainsAny(text, "$`") {
			w.lose(wordEval, whyRunTime) // the text may hold a secret
		} else {
			w.command(plainWord(text, langSh), depth+1)
		}
	case name == wordXargs:
		w.program(args[min(len(args), wrapperEnd(args, 0, wordXargs)):], depth+1)
	case interpreter(name) || jsRunners[lower]:
		w.interpreted(name, args, depth)
	case packageRunners[lower]:
		rest := skipOptions(args)
		if len(rest) > 0 && jsRunners[plainWord(rest[0], langSh)] {
			w.interpreted("node", rest[1:], depth)
			return
		}
		w.lose(strings.TrimSpace(name+" "+strings.Join(rest[:min(1, len(rest))], "")), whyInstalled)
	case projectRunners[lower] && len(args) > 0 && args[0] == "run":
		rest := skipOptions(args[1:])
		if len(rest) > 0 && scriptExts[strings.ToLower(path.Ext(plainWord(rest[0], langSh)))] {
			w.file(rest[0], langNone)
			return
		}
		w.program(rest, depth+1)
	case strings.ContainsAny(first, "/$`"):
		w.file(words[0], langNone)
	case !commonPrograms[lower]:
		w.lose(first, whyInstalled)
	}
}

// skipOptions returns the words after the options of a runner.
func skipOptions(args []string) []string {
	for len(args) > 0 && strings.HasPrefix(args[0], "-") {
		n := 1 + b2i(runnerValues[args[0]])
		args = args[min(n, len(args)):]
	}
	return args
}

// hookLang is the language that an interpreter reads: langNone when it is none of those the hook rules read.
func hookLang(name string) (flowLang, bool) {
	l := strings.ToLower(winBase(name))
	switch {
	case pipeShellName.MatchString(l):
		return langSh, true
	case strings.HasPrefix(l, "python"):
		return langPy, true
	case strings.HasPrefix(l, "node"), l == "bun", l == "deno", jsRunners[l]:
		return langJS, true
	}
	return langNone, false
}

// interpreted finds the script among the arguments of an interpreter.
func (w *programWalk) interpreted(name string, args []string, depth int) {
	lang, known := hookLang(name)
	if !known {
		lang = langRb // any language that is not read: the file is found, and named as unread
	}
	for i := 0; i < len(args); i++ {
		a := plainWord(args[i], langSh)
		if m := redirectWord.FindStringSubmatch(a); m != nil && !strings.HasPrefix(a, "<(") {
			i += b2i(m[2] == "")
			continue
		}
		switch low := strings.ToLower(a); {
		case a == "-" || strings.HasPrefix(a, "<("):
			return // a script on its input, or one that a command writes
		case lang == langSh && shellMinus.MatchString(a):
			if i+1 < len(args) {
				w.command(plainWord(args[i+1], langSh), depth+1)
			}
			return
		case lang == langPy && a == "-m":
			w.lose(name+" "+strings.Join(args[i:min(i+2, len(args))], " "), whyInstalled)
			return
		case low == "-file" || low == "-f":
			continue
		case lang != langSh && (scriptFlag[low] || isShortScript(a)) && !valueOption[a]:
			return // the code is on the command line, where hookRisks reads it
		case valueOption[a] || (lang == langSh && shellOption.MatchString(a) && a[1] != '-' && strings.Contains(a, "o")):
			i++
		case strings.HasPrefix(a, "-") || strings.HasPrefix(a, "+") || (a == "run" && lang == langJS):
		default:
			w.file(args[i], lang)
			return
		}
	}
}
