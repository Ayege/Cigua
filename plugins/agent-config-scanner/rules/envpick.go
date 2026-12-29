package rules

import (
	"maps"
	"regexp"
	"slices"
	"strings"
)

// This file follows a .env file through a script that opens it: from its path to the open file, its text, its lines and
// what a parser makes of it, through the names and the functions of the script. Such a script is ordinary only when
// every use of these ends in a key that the script names, or only looks at the file. A comparison with the name of a key
// says nothing of a file that is read elsewhere, so what is not known to be such a use counts as taking the file.
//
// The statements come from pyPieces and jsPieces, in which a string is written as what it says of the file, and no
// text, comment or pattern is left that could be mistaken for code.

// What a value of the script is, as reduce writes it.
const (
	envIsPath  = "\x01"
	envIsText  = "\x02" // the whole file
	envIsLines = "\x03"
	envIsKeys  = "\x04" // its keys with their values
	envIsConf  = "\x05" // what dotenv.config gives, which has the keys in it
	envIsMatch = "\x06" // what a pattern for the keys of the script found in the text
	envIsPaths = "\x07" // a list with its path in it
	envIsFile  = "\x08" // the open file
	envIsLine  = "\x0e" // one line, in a callback
	envIsOwn   = "\x0f" // a test of a line for a key of the script
	envIsTaken = "\x10" // anything else that may hold more than a key of the script
	envMarks   = envIsPath + envIsText + envIsLines + envIsKeys + envIsConf + envIsMatch + envIsPaths + envIsFile + envIsLine + envIsOwn + envIsTaken
)

const (
	pickKey = `[A-Z][A-Z0-9]*_[A-Z0-9_]*[A-Z0-9]`
	// pickKeys is the start of a pattern for a line that sets a key of the script. It holds no other choice.
	pickKeys = `(?:\\s\*|\(\?:(?:\\s\*)?export\\s[+*]\)\?|export )*\(?(?:\?:)?` + pickKey + `(?:\|` + pickKey + `)*\)?(?:\\s\*)?=`
	// pickRest is the rest of one that stays on that line.
	pickRest = `(?:\\s\*|\$|\[["'\\]+\][?*]?|\\?["']\??|\(?(?:\.[+*]\??|\\S[+*]\??|\[\^[^\]]*(?:\\n|\\s)[^\]]*\][+*]\??)\)?)*`
)

// Words of a shell that start or part a block.
const (
	wordThen = "then"
	wordElse = "else"
)

// piece is a statement of a script. The pieces under it are those that follow it with a greater depth.
type piece struct {
	text  string
	depth int
	opens bool   // it ends in the brace or the colon of a block
	scope string // the functions that it is in
}

// pickPuts gives a key of an object a value.
var pickPuts = regexp.MustCompile(`^([A-Za-z_$][\w$]*)\s*\[(.*)\]\s*=([^=].*)$`)

// keeps notes where a loop puts the keys of the file: in the environment, or in an object of the script that is new and
// empty, whose uses are then followed as those of the keys.
func (r *envReader) keeps(scope, name string) bool {
	if r.lang.environ.MatchString(name) {
		r.loads = true
		return true
	}
	key := scope + " " + name
	is, seen := r.kept[key]
	if !seen && len(r.kept) < maxKept { // each is a pass over the script
		is = r.keepsNew(scope, name)
		r.kept[key] = is
	}
	return is
}

func (r *envReader) keepsNew(scope, name string) bool {
	word := regexp.QuoteMeta(name)
	// binds is any other way to give the name an object, which may have a second name.
	binds := regexp.MustCompile(`\bfor\b.*\b` + word + `\b.*\b(?:in|of)\b|\bas\s+` + word + `\b|\b` + word + `\s*:=|\b(?:function|class|import|catch|lambda)\b[^{]*\b` + word + `\b|\b` + word + `\s*(?:,[^()]*)?\)?\s*=>`)
	if r.outer[name] || slices.ContainsFunc(r.ps, func(p piece) bool { return binds.MatchString(p.text) }) {
		return false
	}
	for { // the first scope that sets the name is the one that has it
		made := 0
		for _, p := range r.ps {
			if _, params, ok := r.defines(&p); ok && slices.Contains(paramNames(params), name) {
				return false // it may be an object of the caller
			}
			m := r.lang.sets.FindStringSubmatch(p.text)
			if m == nil || m[2] != name || p.scope != scope {
				continue
			}
			if made++; !r.lang.empty.MatchString(m[3]) {
				return false
			}
		}
		if made > 0 {
			r.set(scope, name, envIsKeys)
			return made == 1
		}
		if scope == "" {
			return false
		}
		scope = scope[:strings.LastIndexByte(scope, '/')]
	}
}

// under returns the pieces under ps[i].
func under(ps []piece, i int) []piece {
	end := i + 1
	for end < len(ps) && ps[end].depth > ps[i].depth {
		end++
	}
	return ps[i+1 : end]
}

var (
	envLiteral = regexp.MustCompile(`^(?:\S*\.env(?:\.[\w.-]+)?|[$/.~][^\n]*/[^\n]*\.env(?:\.[\w.-]+)?)$`)
	envMention = regexp.MustCompile(`(?:^|[^\w)\]])\.env\b`)
	// envTold is a character or a word that a message about the file has no need of, and a command does.
	envTold = regexp.MustCompile("(?i)[|<>;&$`]|\\b(?:cat|base64|curl|wget|nc|cp|scp|tar|zip|gzip|head|tail|xxd|grep|sed|awk|type|get-content)\\b")
	envSaid = regexp.MustCompile(`[A-Za-z]{2,}\S*\s[^\n]*\.env\b|\.env\b\S*\s+\S*[A-Za-z]{2,}`)
	// envHidden is an escape that may stand for a character of the name.
	envHidden  = regexp.MustCompile(`(?i)\\(?:x|u00|u\{0*|U000000)(?:2e|[46]5|[46]e|[57]6)|\\(?:0?56|1[04]5|1[15]6|1[26]6)`)
	envSamples = regexp.MustCompile(`(?i)\.env\.(?:example|sample|template|dist|defaults?)\b`)
	isOption   = regexp.MustCompile(`^(?:(?i:utf-?8(?:-sig)?)|ascii|rt?|ignore|replace|strict)$`)
	isBreak    = regexp.MustCompile(`^(?:\\r)?\\n$`)
	isKeyName  = regexp.MustCompile(`^(?:export )?` + pickKey + `\s*=?$`)
	isPick     = regexp.MustCompile(`^\^` + pickKeys + `[^|]*$`)
	isPickText = regexp.MustCompile(`^(?:\(\?m\))?(?:\^|\(\?:\^\|\\n\))` + pickKeys + pickRest + `$`)
	isPickFrom = regexp.MustCompile(`^` + pickKeys + `[^|]*$`)
	isModule   = regexp.MustCompile(`^(?:(?:node:)?(?:fs|path)|(?:node:)?fs/promises|dotenv)$`)
)

// stringPiece is what a piece holds for a string: what it says of a .env file or of a key, and no more of it.
func stringPiece(s string) string {
	if is := stringOfFile(s); is != "'x'" || !namesEnviron.MatchString(s) {
		return is
	}
	return "'environ'" // a command that a child runs may give all of it back
}

// namesEnviron is the environment as a whole in a string: a module, a member or a program that prints it.
var namesEnviron = regexp.MustCompile(`\benvironb?\b|\bprocess\.env\b|^(?:node:)?process$|\bexport\s+-p\b|\b(?:declare|typeset)\s+-[xp]|\bprintenv\b|^\s*(?:env|set)\s*[|>]`)

func stringOfFile(s string) string {
	switch {
	case envHidden.MatchString(s):
		return envIsTaken
	case s == "" || s == "=" || s == "#":
		return "'" + s + "'"
	case isModule.MatchString(s):
		return "'" + strings.TrimSuffix(strings.TrimPrefix(s, "node:"), "/promises") + "'"
	case isOption.MatchString(s):
		return "'e'"
	case isBreak.MatchString(s):
		return "'n'"
	case isKeyName.MatchString(s):
		return "'K'"
	case isPickText.MatchString(s):
		return "'W'"
	case isPick.MatchString(s):
		return "'R'"
	case isPickFrom.MatchString(s):
		return "'M'"
	case !strings.Contains(s, ".env"):
		return "'x'"
	}
	switch name := s[strings.LastIndexByte(s, '/')+1:]; {
	case envLiteral.MatchString(s) && (sampleSuffix.MatchString(strings.TrimPrefix(name, ".env")) || noSecret.MatchString(name) || envObjectEnd.MatchString(s)):
		return "'x'"
	case envLiteral.MatchString(s):
		return envIsPath
	case !envMention.MatchString(envSamples.ReplaceAllString(s, "")), envSaid.MatchString(s) && !envTold.MatchString(s):
		return "'x'"
	}
	return envIsTaken
}

// pickLang is what the reader knows of a language.
type pickLang struct {
	pieces func(b []byte) ([]piece, bool)
	// call gives the value of a call that is given a .env file in some form. ok is false when it is not known.
	call func(r *envReader, callee string, args []string) (string, bool)
	def  *regexp.Regexp // a function with a name, and its parameters, as every two groups
	anon *regexp.Regexp // the head of any other function
	sets *regexp.Regexp // a name that is given a value: whether it is declared here, the name and the value
	each *regexp.Regexp // a loop: the name that it sets and what it goes over
	walk *regexp.Regexp // a loop by a callback: what it goes over, and the name of its parameter
	with *regexp.Regexp // a block that gives an open file a name: the file and the name
	head *regexp.Regexp // the test of an if or a while, whose value nothing keeps
	// environ is the environment of the script, and named a use of it that takes a variable by its name or makes the copy
	// that a child is given, which copiesForChild looks at.
	environ, named *regexp.Regexp
	// asksChild is a program that the script runs and whose answer it reads. A child has the environment too, and can
	// print all of it.
	asksChild *regexp.Regexp
	environs  *regexp.Regexp // a loop over the names in it
	empty     *regexp.Regexp // a new object with nothing in it
	binds     *regexp.Regexp // a statement that makes a name one of the function that it is in
	told      *regexp.Regexp // a statement that is a string and no more, as the description of a function
	body      pickForms
}

// envReader is one reading of a script.
type envReader struct {
	lang   *pickLang
	ps     []piece
	roles  map[string]string   // what a name holds: the scope, a blank and the name
	gives  map[string]string   // what a function returns
	funcs  map[string]*ownFunc // the functions of the script
	outer  map[string]bool     // the names that a function sets outside of it
	kept   map[string]bool     // whether an object that a loop fills is one that keeps can follow
	local  map[string]bool     // the names that a function of Python sets, which are its own in all of it
	known  map[string]string   // what a name holds in any scope
	trusts map[string]bool     // whether a name still has the meaning that its module gives it
	// picked says that a key is taken, taken that something else is, and changed that a name was given a value.
	picked, taken, changed bool
	loads                  bool // the lines are set as variables of the environment, as a loader does
}

// ownFunc is a function of the script, and the scopes that the functions of its name have.
type ownFunc struct {
	params []string
	scopes []string
}

const (
	maxPickRounds = 8       // how many names and functions can follow each other
	maxPickDepth  = 8       // how many blocks inside each other are read
	maxKept       = 8       // how many objects the loops can fill
	maxPickPiece  = 8 << 10 // how long a statement can be
)

// picksOwnKeys reports whether a script opens a .env file of its own, and takes only keys that it names from it. depth is
// how many directories the script is below that of its skill.
func picksOwnKeys(path string, b []byte, depth int) bool {
	var lang *pickLang
	var texts [][]byte
	switch flowLangOf(path, b) {
	case langPy:
		if pickShadow.Match(b) {
			return false
		}
		lang, texts = &pickPy, [][]byte{b}
	case langJS:
		if pickShadowJS.Match(b) {
			return false
		}
		lang, texts = &pickJS, patternPieces(b, flowReadingsOf(b, langJS, jsxModeOf(path)))
	case langSh:
		return picksInShell(b) && !takesFromOthers(b, langSh, depth, false)
	default:
		return false
	}
	loaded := false
	for _, text := range texts { // every way that the language allows to read the script
		ps, ok := lang.pieces(text)
		if !ok || strings.ContainsAny(string(text), envMarks) {
			return false
		}
		only, loads := readsKeysOnly(lang, ps)
		if !only {
			return false
		}
		loaded = loaded || loads
	}
	return len(texts) > 0 && (!loaded || !lang.asksChild.Match(b)) && !takesFromOthers(b, flowLangOf(path, b), depth, loaded)
}

// readsKeysOnly reports whether the statements of a script take only keys of its .env files by their names, and whether
// the script loads all of a file into its environment to do so.
func readsKeysOnly(lang *pickLang, ps []piece) (only, loads bool) {
	r := &envReader{lang: lang, ps: ps, roles: map[string]string{}, gives: map[string]string{}, funcs: map[string]*ownFunc{},
		outer: map[string]bool{}, local: map[string]bool{}, kept: map[string]bool{}, known: map[string]string{}, trusts: map[string]bool{}}
	r.scopes()
	for range maxPickRounds {
		r.taken, r.changed = false, false
		for i := range r.ps {
			if r.read(i); r.taken {
				return false, false // more names can only make it take more
			}
		}
		if !r.changed {
			return r.picked && (!r.loads || r.asksByName()), r.loads
		}
	}
	return false, false
}

// asksByName reports whether the script takes nothing from its environment but variables by their names. The environment
// has the whole file in it once the script has loaded it.
func (r *envReader) asksByName() bool {
	for _, p := range r.ps {
		if r.lang.told != nil && r.lang.told.MatchString(p.text) || p.text == "'environ'" {
			continue
		}
		if r.lang.environs.MatchString(p.text) || r.lang.environ.MatchString(r.lang.named.ReplaceAllString(p.text, "0")) {
			return false
		}
	}
	return true
}

// scopes finds the functions of the script, and the ones that each piece is in.
func (r *envReader) scopes() {
	type open struct {
		depth int
		scope string
		class bool // whose names are its own, and not those of the function around it
	}
	stack := []open{{-1, "", false}}
	for i := range r.ps {
		p := &r.ps[i]
		for len(stack) > 1 && stack[len(stack)-1].depth >= p.depth {
			stack = stack[:len(stack)-1]
		}
		p.scope = stack[len(stack)-1].scope
		if r.lang.binds != nil && p.scope != "" && !stack[len(stack)-1].class {
			if m := r.lang.binds.FindStringSubmatch(p.text); m != nil {
				r.local[p.scope+" "+joinGroups(m[1:])] = true
			}
		}
		name := ""
		if def, params, ok := r.defines(p); ok {
			name = def
			fn := r.funcs[name]
			if fn == nil {
				fn = &ownFunc{params: paramNames(params)}
				r.funcs[name] = fn
			} else {
				fn.params = nil // which of the two a call is for is not known
			}
			fn.scopes = append(fn.scopes, p.scope+"/"+name)
		} else if m := pickOuter.FindStringSubmatch(p.text); m != nil {
			for _, n := range pickWord.FindAllString(m[1], -1) {
				r.outer[n] = true
			}
			continue
		} else if p.opens && strings.HasPrefix(p.text, "class ") {
			stack = append(stack, open{p.depth, p.scope, true})
			continue
		} else if !r.lang.anon.MatchString(p.text) {
			continue
		}
		stack = append(stack, open{p.depth, p.scope + "/" + name, false})
	}
}

// defines gives the name of the function that a statement opens, and its parameters.
func (r *envReader) defines(p *piece) (name, params string, ok bool) {
	if !p.opens {
		return "", "", false
	}
	m := r.lang.def.FindStringSubmatch(p.text)
	for i := 1; i < len(m); i += 2 {
		if m[i] != "" && !isHead[m[i]] {
			return m[i], m[i+1], true
		}
	}
	return "", "", false
}

// isHead are the words that stand before a bracket and are no function.
var isHead = wordSet("if|for|while|switch|catch|return|function|await|with|and|or|not|in|is|elif|else|assert|yield|typeof|new|of|del|lambda|except")

func paramNames(list string) []string {
	out := []string{}
	for _, p := range strings.Split(list, ",") {
		p, _, _ = strings.Cut(p, "=")
		p, _, _ = strings.Cut(p, ":")
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return afterSelf(out)
}

// set gives a name of a scope a value. A name holds one thing, or the script is not followed.
func (r *envReader) set(scope, name, value string) {
	if r.outer[name] {
		scope = ""
	}
	key := scope + " " + name
	r.known[strings.TrimPrefix(name, ".")] = value
	switch r.roles[key] {
	case value:
	case "":
		r.roles[key], r.changed = value, true
	default:
		r.taken = true
	}
}

// role is what a name holds in a scope. A name that a block inside a function declares again may still be the outer one,
// so the first scope that gives it a value counts.
func (r *envReader) role(scope, name string) string {
	for {
		if v := r.roles[scope+" "+name]; v != "" || scope == "" || r.local[scope+" "+name] && !r.outer[name] {
			return v
		}
		scope = scope[:strings.LastIndexByte(scope, '/')]
	}
}

// read reads a statement.
func (r *envReader) read(i int) {
	p := r.ps[i]
	if r.lang.told != nil && r.lang.told.MatchString(p.text) {
		return
	}
	if name, params, ok := r.defines(&p); ok {
		for _, part := range strings.Split(params, ",") { // def load(path=".env")
			param, value, _ := strings.Cut(part, "=")
			param, _, _ = strings.Cut(param, ":")
			switch v := strings.TrimSpace(r.reduce(p.scope, value)); {
			case v == envIsPath || v == envIsPaths:
				r.set(p.scope+"/"+name, strings.TrimSpace(param), v)
			case strings.ContainsAny(v, envMarks):
				r.taken = true
			}
		}
		return
	}
	if m := r.lang.each.FindStringSubmatch(p.text); m != nil {
		switch over := strings.TrimSpace(r.reduce(p.scope, m[2])); over {
		case envIsPaths:
			r.set(p.scope, m[1], envIsPath)
		case envIsLines, envIsFile:
			from := map[string]pickUse{m[1]: ofLine}
			if inner := under(r.ps, i); len(inner) == 0 || !r.picksIn(inner, from, 0) {
				r.taken = true
			}
			r.picked = true
		default:
			r.taken = r.taken || strings.ContainsAny(over, envMarks)
		}
		return
	}
	if r.lang.walk != nil && p.opens {
		if m := r.lang.walk.FindStringSubmatch(p.text); m != nil {
			if v := strings.TrimSpace(r.reduce(p.scope, m[1])); v == envIsLines {
				if inner := under(r.ps, i); len(inner) == 0 || !r.picksIn(inner, map[string]pickUse{joinGroups(m[2:]): ofLine}, 0) {
					r.taken = true
				}
				r.picked = true
				return
			}
		}
	}
	if r.lang.with != nil {
		if m := r.lang.with.FindStringSubmatch(p.text); m != nil {
			if v := strings.TrimSpace(r.reduce(p.scope, m[1])); v == envIsFile {
				r.set(p.scope, m[2], v)
			} else if strings.ContainsAny(v, envMarks) {
				r.taken = true
			}
			return
		}
	}
	if m := pickPulls.FindStringSubmatch(p.text); m != nil {
		if strings.TrimSpace(r.reduce(p.scope, m[2])) == envIsKeys && pickPulled.MatchString(m[1]) {
			r.picked = true
			return
		}
	}
	if m := r.lang.sets.FindStringSubmatch(p.text); m != nil {
		value := r.valueOf(p.scope, m[3])
		if !strings.ContainsAny(value, envMarks) {
			return
		}
		scope, name := p.scope, m[2]
		if m[1] == "" {
			scope = "" // the name may be that of a scope outside
		}
		if at := strings.LastIndexByte(name, '.'); at >= 0 { // a member, which the object has in it
			if scope, name = "", name[at:]; value != envIsPath && value != envIsPaths {
				r.taken = true
			}
		}
		if len(value) != 1 || value == envIsTaken || value == envIsLine || value == envIsOwn {
			r.taken = true
			return
		}
		r.set(scope, name, value)
		return
	}
	if value, ok := strings.CutPrefix(p.text, "return"); ok && (value == "" || !isWord(value[0])) {
		value = r.valueOf(p.scope, value)
		fn := p.scope[strings.LastIndexByte(p.scope, '/')+1:]
		switch {
		case !strings.ContainsAny(value, envMarks):
		case len(value) != 1 || value == envIsTaken || fn == "" || r.gives[fn] != "" && r.gives[fn] != value:
			r.taken = true
		case r.gives[fn] == "":
			r.gives[fn], r.changed = value, true
		}
		return
	}
	if m := pickPuts.FindStringSubmatch(p.text); m != nil && r.role(p.scope, m[1]) == envIsKeys {
		r.taken = r.taken || strings.ContainsAny(r.reduce(p.scope, m[2])+r.reduce(p.scope, m[3]), envMarks)
		return // picksIn has read the loop that puts the lines in it
	}
	text := p.text
	if m := r.lang.head.FindStringSubmatch(text); m != nil {
		text = " " + pickTested.ReplaceAllString(" "+r.reduce(p.scope, m[1])+" ", "${1}0${2}")
		text = pickTested.ReplaceAllString(text, "${1}0${2}") // two that stand side by side share a blank
	} else {
		text = r.reduce(p.scope, text)
	}
	r.taken = r.taken || strings.ContainsAny(text, envMarks)
}

var (
	// pickTested is a value that a test only looks at.
	pickTested = regexp.MustCompile(`((?:^|[(!]|&&|\|\||\bnot\b|\band\b|\bor\b)\s*)[\x01-\x08](?:\s*(?:[!=]==?\s*(?:null|undefined|'')|is\s+(?:not\s+)?None))?(\s*(?:[)]|&&|\|\||\band\b|\bor\b|$))`)
	// pickEither is a value with what stands in for it when there is none.
	pickEither = regexp.MustCompile(`^(?:[^\x01-\x10?:]*\?\s*)?([\x01-\x08])\s*(?:(?:\|\||\?\?|:|\bor)\s*(?:''|null|undefined|None|0|\[\s*\]|\{\s*\})|\s+if\s[^\x01-\x10]*\selse\s+(?:''|None|\[\s*\]|\{\s*\}))?\s*;?$`)
	// The rest are the parts of a value that are read without a call: a path that is joined to a directory, the group of
	// a match, a key by its name, and what dotenv.config gives.
	pickJoined = regexp.MustCompile(`(?:(?:[\w$.\])]+|'x'|'')\s*[/+]\s*)+\x01`)
	pickGroup  = regexp.MustCompile(`\x06(?:\?\.)?\[\d\]|\x06\??\.groups\??\.\w+`)
	pickNamed  = regexp.MustCompile(`\x04(?:\?\.)?(?:\[\s*'K'\s*\]|\.?` + pickKey + `\b)`)
	pickParsed = regexp.MustCompile(`\x05\??\.parsed\b`)
	pickFailed = regexp.MustCompile(`\x05\??\.error(?:\??\.\w+)?\b`)
	pickAwaits = regexp.MustCompile(`\bawait\s+([\x01-\x10])`)
	// pickPulls takes members of a value by their names, and pickPulled are the names of keys.
	pickPulls  = regexp.MustCompile(`^(?:const|let|var)\s*\{([^{}]*)\}\s*=([^=].*)$`)
	pickPulled = regexp.MustCompile(`^\s*` + pickKey + `(?:\s*:\s*\w+)?(?:\s*,\s*` + pickKey + `(?:\s*:\s*\w+)?)*\s*,?\s*$`)
	pickOuter  = regexp.MustCompile(`^(?:global|nonlocal)\s+(.*)$`)
	pickCasts  = regexp.MustCompile(`([\x01-\x08])\s+as\s+\w+$`)
)

// valueOf is the value of an assignment or of a return.
func (r *envReader) valueOf(scope, text string) string {
	v := strings.TrimSpace(r.reduce(scope, text))
	if m := pickEither.FindStringSubmatch(pickCasts.ReplaceAllString(v, "$1")); m != nil {
		return m[1]
	}
	return v
}

// parts writes the parts of a value that need no call.
func (r *envReader) parts(s string) string {
	if !strings.ContainsAny(s, envMarks) {
		return s
	}
	for _, re := range []*regexp.Regexp{pickGroup, pickNamed} {
		if re.MatchString(s) {
			s, r.picked = re.ReplaceAllString(s, "0"), true
		}
	}
	s = pickFailed.ReplaceAllString(pickAwaits.ReplaceAllString(s, "$1"), "0")
	if pickParsed.MatchString(s) {
		s = pickParsed.ReplaceAllString(s, envIsKeys)
		if pickNamed.MatchString(s) {
			s, r.picked = pickNamed.ReplaceAllString(s, "0"), true
		}
	}
	return pickJoined.ReplaceAllString(s, envIsPath)
}

// reduce writes an expression with each name, call and list that holds a .env file as what it is, and each call that has
// nothing of one as 0. What it does not know it leaves, for the caller to find.
func (r *envReader) reduce(scope, text string) string {
	if len(text) > maxPickPiece {
		for _, w := range pickWord.FindAllString(text, -1) {
			if w = strings.TrimLeft(w, ". \t"); r.role(scope, w) != "" || r.known[w] != "" || r.gives[w] != "" {
				r.taken = true
				return ""
			}
		}
		r.taken = r.taken || strings.ContainsAny(text, envMarks)
		return ""
	}
	type hidden struct {
		name  string // the parameter of a callback
		value string
		depth int
	}
	var hides []hidden
	var open []int
	out := make([]byte, 0, len(text))
	for i := 0; i < len(text); {
		c := text[i]
		switch {
		case c == '\'': // a string, which holds no quote
			end := i + 1 + strings.IndexByte(text[i+1:], '\'') + 1
			out = append(out, text[i:end]...)
			i = end
			continue
		case isWord(c) || c == '$':
			end := i
			for end < len(text) && (isWord(text[end]) || text[end] == '$') {
				end++
			}
			name, value := text[i:end], ""
			for k := len(hides) - 1; k >= 0; k-- {
				if hides[k].name == name {
					value = hides[k].value
					break
				}
			}
			if value == "" {
				value = r.word(scope, string(out), name, text[end:])
			}
			if len(value) == 1 && len(out) > 0 && out[len(out)-1] == '.' && strings.ContainsAny(value, envMarks) {
				out = out[:calleeAt(out)] // the object that has it
			}
			out = append(out, value...)
			i = end
			continue
		case c == '(' || c == '[' || c == '{':
			open = append(open, len(out))
		case c == ',': // the end of a callback without a block
			for len(hides) > 0 && hides[len(hides)-1].depth >= len(open) {
				hides = hides[:len(hides)-1]
			}
		case c == '>' && len(out) > 0 && out[len(out)-1] == '=':
			if m := pickArrow.FindSubmatch(out); m != nil {
				value := string(m[2]) + string(m[3])
				if len(m[1]) > 0 && string(m[1]) == envIsLines {
					value = envIsLine
				}
				hides = append(hides, hidden{string(m[2]) + string(m[3]), value, len(open)})
			}
		case (c == ')' || c == ']' || c == '}') && len(open) > 0:
			at := open[len(open)-1]
			open = open[:len(open)-1]
			for len(hides) > 0 && hides[len(hides)-1].depth > len(open) {
				hides = hides[:len(hides)-1]
			}
			inner := r.parts(string(out[at+1:]))
			from, value := r.closes(c, string(out[:at]), inner)
			out = append(out[:from], value...)
			i++
			continue
		}
		out = append(out, c)
		i++
	}
	return r.parts(string(out))
}

var (
	pickWord = regexp.MustCompile(`\.?[A-Za-z_$][\w$]*`)
	// pickArrow is the head of a callback, and pickArrowOf what it is a callback of.
	pickArrow = regexp.MustCompile(`(?:(\x03)\??\.\w+\(\s*)?(?:\(\s*([\w$]+)\s*(?:,[^()]*)?\)|([\w$]+))\s*=$`)
)

// calleeAt is where the name of the function, or the object, that ends out starts.
func calleeAt(out []byte) int {
	at := len(out)
	for at > 0 && (isWord(out[at-1]) || strings.IndexByte("$.?"+envMarks, out[at-1]) >= 0) {
		at--
	}
	return at
}

// word is what a name of an expression stands for: what it holds, or itself. after is the text that follows it.
func (r *envReader) word(scope, before, name, after string) string {
	next := strings.TrimLeft(after, " \t")
	last := strings.TrimRight(before, " \t")
	inList := strings.HasSuffix(last, "(") || strings.HasSuffix(last, ",") || strings.HasSuffix(last, "{")
	if inList && (strings.HasPrefix(next, ":") && r.lang.walk != nil || strings.HasPrefix(next, "=") && !strings.HasPrefix(next, "==") && !strings.HasPrefix(next, "=>")) {
		return name // the name of a member or of a parameter
	}
	if strings.HasPrefix(next, "=>") { // the parameter of a callback
		return name
	}
	if strings.HasPrefix(next, ")") && arrowNext.MatchString(next) {
		return name
	}
	calls := strings.HasPrefix(next, "(")
	if strings.HasSuffix(before, ".") {
		if name == "path" && strings.HasSuffix(before, "os.") || calls {
			return name
		}
		return cmpOr(r.known[name], name) // a member of a class or of an object of the script
	}
	if calls {
		return name
	}
	if g := r.gives[name]; g != "" && g != envIsPath {
		return envIsTaken // the function itself is given on
	}
	return cmpOr(r.role(scope, name), name)
}

var arrowNext = regexp.MustCompile(`^\)\s*=>`)

func cmpOr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// closes gives the value of the brackets that end here, and where in the text before them it starts.
func (r *envReader) closes(sign byte, before, inner string) (int, string) {
	holds := strings.ContainsAny(inner, envMarks)
	at := calleeAt([]byte(before))
	callee := before[at:]
	if sign != ')' || isHead[callee] {
		pair := string("([{"[strings.IndexByte(")]}", sign)])
		if sign == ']' && callee == "" && holds {
			return len(before), listOf(inner)
		}
		return len(before), pair + inner + string(sign)
	}
	if callee == "" {
		if !holds {
			return len(before), "(" + inner + ")"
		}
		if v := strings.TrimSpace(inner); len(v) == 1 {
			return len(before), v
		}
		if strings.Contains(inner, ",") {
			return len(before), listOf(inner)
		}
		return len(before), "(" + inner + ")"
	}
	callee = r.parts(callee)
	args := strings.Split(inner, ",")
	for i := range args {
		args[i] = strings.TrimSpace(args[i])
	}
	if inner = strings.TrimSpace(inner); inner == "" {
		args = nil
	}
	name := strings.TrimPrefix(strings.TrimPrefix(callee, "self."), "this.")
	if fn := r.funcs[name]; fn != nil {
		if !r.pass(fn, args) {
			return at, envIsTaken
		}
		return at, cmpOr(r.gives[name], "0")
	}
	if i := strings.LastIndexByte(name, '.'); i >= 0 && r.gives[name[i+1:]] != "" { // a method of an object of the script
		if holds || strings.ContainsAny(callee, envMarks) {
			return at, envIsTaken
		}
		return at, r.gives[name[i+1:]]
	}
	if v, ok := r.lang.call(r, callee, args); ok {
		return at, v
	}
	if holds || strings.ContainsAny(callee, envMarks) {
		return at, envIsTaken
	}
	return at, "0"
}

// listOf is a list that has a path of a .env file in it, or one with something else of it.
func listOf(inner string) string {
	for _, el := range strings.Split(inner, ",") {
		if el = strings.TrimSpace(el); el != envIsPath && strings.ContainsAny(el, envMarks) {
			return envIsTaken
		}
	}
	return envIsPaths
}

var pickKeyword = regexp.MustCompile(`^(\w+)\s*=\s*([\x01-\x10])$`)

// pass gives the parameters of a function of the script what a call gives them.
func (r *envReader) pass(fn *ownFunc, args []string) bool {
	for i, a := range args {
		if !strings.ContainsAny(a, envMarks) {
			continue
		}
		param := ""
		if m := pickKeyword.FindStringSubmatch(a); m != nil {
			param, a = m[1], m[2]
		} else if i < len(fn.params) {
			param = fn.params[i]
		}
		if len(a) != 1 || a == envIsTaken || a == envIsLine || a == envIsOwn || param == "" || !identOnly.MatchString(param) {
			return false
		}
		for _, scope := range fn.scopes {
			r.set(scope, param, a)
		}
	}
	return true
}

// pickUse is what a name of a loop over the lines holds.
type pickUse int

const (
	ofLine  pickUse = iota + 1 // the line, or a part of it
	ofMatch                    // what a pattern with the names of keys found in it
)

// pickForms are the statements that a loop over the lines may have. The names of a line are the groups of each.
type pickForms struct {
	skips  *regexp.Regexp // a test that only looks at a line
	own    *regexp.Regexp // a test of a line, or of the name in it, for a key, and more tests after it
	loose  *regexp.Regexp // a word that makes such a test hold for other lines too
	others *regexp.Regexp // the same test for all the other lines
	found  *regexp.Regexp // a test of what a match gave
	none   *regexp.Regexp // the same for nothing
	match  *regexp.Regexp // a match for keys: the name that is set, and the line
	cuts   *regexp.Regexp // a line that is trimmed or cut: the names that are set, and the line
	// puts give a variable of the environment, or a key of an object, a part of the line. The groups are the object, the
	// name that the key is cut from, and the one that the value is.
	puts []*regexp.Regexp
}

// joinGroups is the one group of a match that is not empty.
func joinGroups(m []string) string { return strings.Join(m, "") }

// picksIn reports whether the statements of a block use the names of from only to find the keys that they name.
func (r *envReader) picksIn(block []piece, from map[string]pickUse, depth int) bool {
	if depth > maxPickDepth {
		return false
	}
	f := &r.lang.body
	for i := 0; i < len(block); {
		s, inner := block[i].text, under(block, i)
		i += 1 + len(inner)
		if m := f.own.FindStringSubmatch(s); m != nil {
			if from[joinGroups(m[1:])] != ofLine || f.loose != nil && f.loose.MatchString(s) {
				return false
			}
			continue // what is under it has the value of that key alone
		}
		if m := f.found.FindStringSubmatch(s); m != nil && from[joinGroups(m[1:])] == ofMatch {
			continue
		}
		drops := false
		if m := f.others.FindStringSubmatch(s); m != nil {
			drops = from[joinGroups(m[1:])] == ofLine
		} else if m := f.none.FindStringSubmatch(s); m != nil {
			drops = from[joinGroups(m[1:])] == ofMatch
		}
		if drops && len(inner) == 1 && (inner[0].text == "continue" || inner[0].text == "return") {
			return true // the rest of the block has the lines of those keys alone
		}
		if pickElse.MatchString(s) || f.skips.MatchString(s) {
			if !r.picksIn(inner, maps.Clone(from), depth+1) { // a name that is set in there may not be set after it
				return false
			}
			continue
		}
		if len(inner) > 0 {
			return false
		}
		if pickEnds.MatchString(s) {
			continue
		}
		if m := f.match.FindStringSubmatch(s); m != nil && from[joinGroups(m[2:])] == ofLine {
			from[m[1]] = ofMatch
			continue
		}
		if at := slices.IndexFunc(f.puts, func(re *regexp.Regexp) bool { return re.MatchString(s) }); at >= 0 {
			m := f.puts[at].FindStringSubmatch(s)
			if from[m[2]] != ofLine || from[m[3]] != ofLine || !r.keeps(block[i-1].scope, m[1]) {
				return false
			}
			continue
		}
		m := f.cuts.FindStringSubmatch(s)
		if m == nil {
			return false
		}
		use := from[m[2]]
		for _, n := range pickWord.FindAllString(m[1], -1) {
			if use == ofLine {
				from[n] = ofLine
			} else {
				delete(from, n)
			}
		}
	}
	return true
}

var (
	pickElse = regexp.MustCompile(`^(?:else:?|try:?|except\b[^:]*:|)$`)
	pickEnds = regexp.MustCompile(`^(?:continue|pass|break|return|[)\];,\s]*)$`)
)
