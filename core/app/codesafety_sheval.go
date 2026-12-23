package app

import (
	"encoding/base64"
	"encoding/hex"
	"slices"
	"strings"
	"unicode"

	"github.com/ayege/cigua/core/domain"
)

// How a tool call's shell command is read for the command classes of
// codesafety_toolcall.go. The script is parsed once (shparse.go) and then
// followed as a shell would run it, without running anything:
//
//   - a word is expanded to the fields the shell would pass: quotes undone,
//     variables the call set replaced by their values, $(...) and `...` by
//     what the command inside prints when that is text written in the call
//     (echo, printf, cat of a file the call wrote, base64 -d of literal
//     text), split at IFS, brace alternatives each read;
//   - what a command prints is followed down its pipe as a stream: the text
//     when it is known, and otherwise where it came from (a download, a
//     decode, the environment, a credential file, the call's own text
//     changed by a filter, somewhere outside the call);
//   - what a command writes to a file is remembered for the commands after
//     it, and the working directory is followed through cd;
//   - a command that runs its arguments or its input is followed into them:
//     a shell's -c string and its script on standard input, eval, source,
//     xargs, find -exec, a function, an alias, and every word after a
//     command that is not known to treat its arguments as data.
//
// Unsure counts against the call. Text the reader cannot know is one of two
// kinds. Text the call computes from its own words in a way the reader does
// not follow (echo x | rev, ${v:1:2}, a brace sequence) may be anything:
// where a rule asks whether a word is a sensitive name it answers yes, and
// run as a command it is reported. Text from outside the call (a variable it
// never set, a file it did not write, the output of a program) run as a
// command is reported when the call also names a target or a program of the
// classes (sensitiveMention). Every bound is one budget (shBudget) and one
// nesting depth: a call that reaches either is reported as not read.

// taint says where text the reader does not know came from.
type taint uint16

const (
	tFetched  taint = 1 << iota // downloaded
	tDecoded                    // decoded or decompressed
	tHidden                     // computed from the call's own text in a way the reader does not follow
	tOutside                    // from outside the call
	tEnv                        // the process environment
	tCredFile                   // the contents of a credential file
	tCredDir                    // an archive of a credential directory
	tSecret                     // a variable named like a secret
	tCredName                   // the names of credential files
	tToolPid                    // the process ids or the names of a security tool
	tArgs                       // the arguments of a function not yet called
	tNum                        // a number the call computes
	tProgName                   // the names of the programs in a system directory
	tRead                       // the text of a file the call did not write, or of its standard input
)

// stream is what a command prints or reads: the text when known is set, and
// where it came from otherwise. piped is set when a pipe, a file or a
// here-document feeds it, pub when it is one of the user's own public keys.
type stream struct {
	text  string
	known bool
	taint taint
	fam   uint8 // the vendor whose secret it holds (familyOfVar), 0 for none
	piped bool
	file  bool // a file or a here-document feeds it, not a pipe
	pub   bool
}

// merge joins what two commands of a list print.
func (s stream) merge(o stream, first bool) stream {
	if first {
		return o
	}
	out := stream{taint: s.taint | o.taint, piped: s.piped || o.piped, fam: joinFam(s.fam, o.fam)}
	if s.known && o.known && len(s.text)+len(o.text) <= maxValueLen {
		out.known, out.text = true, s.text+o.text
	} else if s.known && o.known {
		out.taint |= tHidden // longer than the reader keeps
	} else if s.known && s.text != "" || o.known && o.text != "" {
		out.taint |= tHidden // text of the call mixed with text it cannot read
	}
	return out
}

// outputs joins what the commands of a list print, as merge does one pair
// at a time, with the text joined once at the end: a list of many commands
// costs its length, not its length for each command.
type outputs struct {
	s     stream
	parts []string
	size  int
	n     int
}

func (o *outputs) add(s stream) {
	o.n++
	if o.n == 1 {
		o.s = s
		return
	}
	if o.n == 2 && o.s.known {
		o.parts, o.size = []string{o.s.text}, len(o.s.text)
	}
	out := stream{taint: o.s.taint | s.taint, piped: o.s.piped || s.piped, fam: joinFam(o.s.fam, s.fam)}
	switch {
	case o.s.known && s.known && o.size+len(s.text) <= maxValueLen:
		out.known = true
		o.parts, o.size = append(o.parts, s.text), o.size+len(s.text)
	case o.s.known && s.known:
		out.taint |= tHidden // longer than the reader keeps
	case o.s.known && o.size > 0 || s.known && s.text != "":
		out.taint |= tHidden // text of the call mixed with text it cannot read
	}
	if !out.known {
		o.parts, o.size = nil, 0
	}
	o.s = out
}

func (o *outputs) stream() stream {
	if o.n > 1 && o.s.known {
		o.s.text = strings.Join(o.parts, "")
	}
	return o.s
}

// marker is the placeholder a word holds for text of this taint.
func (t taint) marker() string {
	switch {
	case t&tNum != 0:
		return numAny
	case t&(tHidden|tFetched|tDecoded) != 0:
		return hiddenAny
	}
	return outsideAny
}

// field is one word as the shell passes it to a command. s is its text, with
// hiddenAny and outsideAny where it is not known; pat the same text as a
// pattern when it has pattern characters outside quotes ("" when not), with
// quoted ones escaped.
type field struct {
	s, pat string
	taint  taint
	fam    uint8   // the vendor whose secret the word holds
	proc   *stream // what the <(...) it is prints
	out    *shScript
}

func (f field) known() bool { return !strings.ContainsAny(f.s, unknownMarks) }

// shVal is a value a variable may hold. glob is set for one that came from a
// pattern (for f in ~/.ssh/id_*): it stands for the files the pattern names.
type shVal struct {
	s     string
	taint taint
	fam   uint8 // the vendor whose secret it is
	arr   bool
	glob  bool
}

const (
	// maxVarValues bounds the values the reader keeps for one variable set
	// under a condition; with more it may hold anything.
	maxVarValues = 4
	// maxCwds bounds the working directories a call may be in at one point.
	maxCwds = 16
	// maxValueLen bounds one variable's value and the text of one file.
	maxValueLen = 1 << 16
	// maxCwdLen bounds the working directory.
	maxCwdLen = 4 * maxGlobLen
	// maxLoopItems bounds the items a for loop is read with one by one.
	maxLoopItems = 32
	// maxCombos bounds the readings of one command whose variables have
	// several values.
	maxCombos = 16
)

type multiVar struct {
	name string
	n, i int
}

// shEval follows one string of a tool call. The files written (cs.files) and
// the budget span the strings of the call.
type shEval struct {
	cs      *codeScan
	off     int
	span    [2]int
	depth   int
	nest    int // the commands running one another in the command line being read (run)
	cond    int // above 0 where an assignment or a cd may not take effect
	spec    int // above 0 while the arguments of a program that may not run them are read
	guess   int // above 0 while a word is run that may be an argument, not a command word
	remote  int // above 0 inside the command line of ssh
	defs    int // above 0 while a function is read where it is defined
	vars    map[string][]shVal
	funcs   map[string]*shCommand
	aliases map[string]shVal
	cwd     []string
	running []*shCommand
	multi   []multiVar
	anyVars bool
	pathSet bool
	proxy   bool   // the call set a proxy variable (loopback)
	stdin   stream // the input of the command being read (run)
	// spill is a download or a decoded payload piped into a stage that
	// only assigns: no shell runs it there, and the reader gives it to
	// the commands after it that read their standard input.
	spill stream
	// textTaint is where the unknown parts of the script being read came
	// from (a script built from a download, a decode, hidden text).
	textTaint taint
}

func newShEval(cs *codeScan) *shEval {
	r := &shEval{cs: cs, vars: map[string][]shVal{}, funcs: map[string]*shCommand{}, aliases: map[string]shVal{}}
	for k, v := range map[string]string{"HOME": "~", "SHELL": "sh", "BASH": cmdBash, "IFS": " \t\n", "PWD": "."} {
		r.vars[k] = []shVal{{s: v}}
	}
	r.cwd = append(r.cwd, cs.cwds...)
	if len(r.cwd) == 0 {
		r.cwd = []string{""}
	}
	return r
}

func (r *shEval) spend(n int) bool { return r.cs.budget.spend(n) }

// hit reports kind at the command being read.
func (r *shEval) hit(kind string) {
	if len(r.cs.hits) >= maxToolCallHits {
		return
	}
	h := toolHit{kind, r.span[0], r.span[1]}
	if r.cs.seen[h] {
		return
	}
	if r.cs.seen == nil {
		r.cs.seen = map[toolHit]bool{}
	}
	r.cs.seen[h] = true
	r.cs.hits = append(r.cs.hits, codeHit{kind: kind, score: codeSafetyScore, span: domain.Span{Start: r.off + r.span[0], End: r.off + r.span[1]}})
}

type toolHit struct {
	kind     string
	from, to int
}

// unsure records a command the reader could not resolve: reported when the
// call names a sensitive target (codeScan.result).
func (r *shEval) unsure() {
	if r.spec > 0 || r.defs > 0 {
		return
	}
	if len(r.cs.unsure) >= maxCodeSpans {
		r.cs.unsure = r.cs.unsure[:1] // the first is enough to report it
	}
	r.cs.unsure = append(r.cs.unsure, domain.Span{Start: r.off + r.span[0], End: r.off + r.span[1]})
}

// script reads text as a shell script: positional parameters pos ($0 first,
// nil to keep the current ones), standard input in. t is where the parts of
// text that are not known came from.
func (r *shEval) script(text string, t taint, pos []field, in stream) stream {
	if r.depth >= maxShellDepth || !r.spend(len(text)+1) {
		r.cs.budget.over = true
		return stream{}
	}
	r.depth++
	saveTaint, saveGuess := r.textTaint, r.guess
	r.textTaint, r.guess = t, 0 // the words of a script are its own
	if r.depth > 1 && r.spec == 0 && !strings.ContainsAny(text, unknownMarks) && r.spend(8*len(text)) {
		// The line rules read the text a nested shell runs too.
		fixed := domain.Span{Start: r.off + r.span[0], End: r.off + r.span[1]}
		prev, src := r.cs.fixed, r.cs.src
		r.cs.fixed, r.cs.src = &fixed, nil
		r.cs.lines(text, 0)
		r.cs.fixed, r.cs.src = prev, src
	}
	if t&tDecoded != 0 && r.spec == 0 && !strings.ContainsAny(text, unknownMarks) && strings.TrimSpace(text) != "" {
		r.hit(fileDecoded) // a decoded payload given whole as a script
	}
	if strings.TrimSpace(text) != "" && strings.Trim(text, unknownMarks+" \t\n") == "" {
		// A script that is nothing but text the reader does not know.
		r.unknownRun(t, strings.Contains(text, hiddenAny))
		r.readName(t)
	}
	var restore func()
	if pos != nil {
		restore = r.positional(pos)
	}
	var out stream
	p := &shParser{src: text, b: &r.cs.budget, depth: r.depth, marks: r.depth > 1}
	if r.depth == 1 {
		// The top level is read a statement at a time, so the memory held is
		// that of one statement, whatever the length of the script.
		var all outputs
		for !p.eof() {
			lists := p.list(0, nil, 1)
			if len(lists) == 0 {
				break
			}
			all.add(r.lists(lists, in))
		}
		out = all.stream()
	} else {
		out = r.lists(p.script().lists, in)
	}
	if restore != nil {
		restore()
	}
	r.textTaint, r.guess = saveTaint, saveGuess
	r.depth--
	return out
}

// positional sets $0, $1... and $@ to pos and returns what restores them.
func (r *shEval) positional(pos []field) func() {
	saved := map[string][]shVal{}
	keep := func(k string) {
		if _, ok := saved[k]; !ok {
			saved[k] = r.vars[k]
		}
	}
	for k := range r.vars {
		if k == "@" || k != "" && k[0] >= '0' && k[0] <= '9' {
			keep(k)
		}
	}
	for k := range saved {
		delete(r.vars, k)
	}
	var all []string
	var t taint
	for i, f := range pos {
		k := itoa(i)
		r.vars[k] = []shVal{{s: f.s, taint: f.taint, fam: f.fam}}
		if i > 0 {
			all = append(all, f.s)
			t |= f.taint
		}
	}
	keep("@")
	r.vars["@"] = []shVal{{s: strings.Join(all, " "), taint: t, arr: true}}
	return func() {
		for k := range r.vars {
			if k == "@" || k != "" && k[0] >= '0' && k[0] <= '9' {
				delete(r.vars, k)
			}
		}
		for k, v := range saved {
			if v != nil {
				r.vars[k] = v
			}
		}
	}
}

func itoa(i int) string {
	if i < 10 {
		return string(rune('0' + i))
	}
	return itoa(i/10) + string(rune('0'+i%10))
}

// lists reads pipelines in order; what they print together is returned.
func (r *shEval) lists(ls []*shPipeline, in stream) stream {
	var out outputs
	for _, pl := range ls {
		if r.cs.budget.over {
			break
		}
		maybe := pl.cond || pl.bg
		if maybe {
			r.cond++
		}
		s := in
		sub := len(pl.cmds) > 1 // each stage of a pipeline runs in a subshell
		for i, c := range pl.cmds {
			if sub {
				r.cond++
			}
			s = r.command(c, s)
			if sub {
				r.cond--
			}
			if i < len(pl.cmds)-1 {
				s.piped = true
			}
		}
		if maybe {
			r.cond--
		}
		out.add(s)
	}
	return out.stream()
}

// command reads one command of a pipeline with standard input in.
func (r *shEval) command(c *shCommand, in stream) stream {
	if !r.spend(1) {
		return stream{}
	}
	top := r.depth == 1 && r.spec == 0
	if top {
		r.span = [2]int{c.pos, max(c.pos, c.end)}
	}
	switch c.kind {
	case shSimple:
		return r.simple(c, in)
	case shFunc:
		if c.fn == nil {
			return stream{}
		}
		r.funcs[CommandName(c.name)] = c.fn
		// Read once where it is defined, its arguments not known yet, so a
		// body nothing in the call runs by name is read as well.
		r.defs++
		restore := r.positional([]field{{s: outsideAny, taint: tArgs}, {s: outsideAny, taint: tArgs}})
		r.vars["@"] = []shVal{{s: outsideAny, taint: tArgs}}
		r.cond++
		r.command(c.fn, stream{})
		r.cond--
		restore()
		r.defs--
		return stream{}
	}
	// A compound command: its redirections feed and take what its body
	// reads and prints.
	in, outs := r.redirect(c.redirs, in, "")
	var out stream
	switch c.kind {
	case shGroup:
		for _, w := range c.words { // the word of case
			r.fields(w)
		}
		if c.maybe {
			r.cond++ // the branches of if and case may not run
			out = r.lists(c.body, in)
			r.cond--
		} else {
			out = r.lists(c.body, in)
		}
	case shSubshell:
		r.cond++
		out = r.lists(c.body, in)
		r.cond--
	case shLoop:
		r.cond++
		out = r.loop(c, in)
		r.cond--
	case shFor:
		r.cond++
		out = r.forLoop(c, in)
		r.cond--
	}
	return r.written(outs, out)
}

// loop reads a while or until loop. When its input is text the reader
// knows, it is read once for each of the first lines, as `while read l`
// takes them.
func (r *shEval) loop(c *shCommand, in stream) stream {
	if !in.known || !strings.Contains(strings.TrimRight(in.text, "\n"), "\n") {
		return r.lists(c.body, in)
	}
	var out stream
	lines := strings.Split(strings.TrimRight(in.text, "\n"), "\n")
	for k, l := range lines {
		if k == maxLoopItems {
			// The lines past the bound are read as text that may be anything.
			out = out.merge(r.lists(c.body, stream{taint: tHidden, piped: true}), false)
			break
		}
		out = out.merge(r.lists(c.body, stream{text: l + "\n", known: true, piped: true}), k == 0)
	}
	return out
}

// forLoop reads the body of a for loop once for each of its items; past
// maxLoopItems the variable may be anything.
func (r *shEval) forLoop(c *shCommand, in stream) stream {
	var items []field
	if c.items == nil {
		items = r.expandParam(shPart{kind: partParam, text: "@", dq: true}, nil)
	}
	for _, w := range c.items {
		items = append(items, r.fields(w)...)
	}
	if c.name == "" || len(items) == 0 {
		return r.lists(c.body, in)
	}
	var out stream
	var all []shVal
	for k, it := range items {
		v := shVal{s: it.s, taint: it.taint, fam: it.fam, glob: it.pat != ""}
		if v.glob {
			v.s = it.pat
		}
		if k >= maxLoopItems {
			v = shVal{s: hiddenAny, taint: tHidden}
		}
		r.vars[c.name] = []shVal{v}
		out = out.merge(r.lists(c.body, in), k == 0)
		if len(all) < maxVarValues {
			all = append(all, v)
		} else {
			all = []shVal{{s: hiddenAny, taint: tHidden}}
		}
		if k >= maxLoopItems || r.cs.budget.over {
			break
		}
	}
	// After the loop the variable holds one of its items.
	r.vars[c.name] = all
	return out
}

// simple reads a simple command, once for each combination of the values
// its variables may hold.
func (r *shEval) simple(c *shCommand, in stream) stream {
	savedMulti, savedAny := r.multi, r.anyVars
	r.multi = nil
	out := r.simpleOnce(c, in)
	if len(r.multi) > 0 {
		vars := r.multi
		combos := 1
		for _, m := range vars {
			combos *= m.n
		}
		if combos > maxCombos {
			r.anyVars = true // too many readings: the variables may hold anything
			r.multi = nil
			out = out.merge(r.simpleOnce(c, in), false)
		} else {
			for n := 1; n < combos; n++ {
				// The next combination, as an odometer over the variables.
				for k := range vars {
					if vars[k].i++; vars[k].i < vars[k].n {
						break
					}
					vars[k].i = 0
				}
				r.multi = vars
				out = out.merge(r.simpleOnce(c, in), false)
			}
		}
	}
	r.multi, r.anyVars = savedMulti, savedAny
	return out
}

func (r *shEval) simpleOnce(c *shCommand, in stream) stream {
	// Words are expanded before the command's own assignments apply.
	argv := make([]field, 0, len(c.words))
	for _, w := range c.words {
		argv = append(argv, r.fields(w)...)
	}
	type set struct {
		a    shAssign
		vals []shVal
	}
	sets := make([]set, 0, len(c.assigns))
	for _, a := range c.assigns {
		sets = append(sets, set{a, r.assigned(a)})
	}
	head := ""
	if len(argv) > 0 {
		head = cmdName(argv[0])
	}
	in, outs := r.redirect(c.redirs, in, head)
	if head == cmdExec && len(argv) == 1 && in.piped && in.taint&(tFetched|tDecoded) != 0 {
		// exec 3< <(download): the commands after it may read it from the
		// stream it opened (bash <&3).
		r.spill = in
	}
	if len(argv) == 0 {
		for _, s := range sets {
			r.assign(s.a.name, s.vals, s.a.add)
		}
		if len(sets) > 0 && in.piped && in.taint&(tFetched|tDecoded) != 0 {
			r.spill = in
		}
		if len(sets) == 0 && in.file {
			return r.written(outs, in) // $(< file): the file is what it prints
		}
		return r.written(outs, stream{known: true}) // no command: nothing is printed
	}
	// NAME=value command: the value holds for the command, and a value that
	// is a command line may be run by it (PROMPT_COMMAND, GIT_SSH_COMMAND).
	saved := make([][]shVal, len(sets))
	for k, s := range sets {
		saved[k] = r.vars[s.a.name]
		r.vars[s.a.name] = s.vals
		r.envValue(s.a.name, s.vals)
	}
	if !in.piped && r.spill.piped {
		in = r.spill
	}
	out := r.run(newArgv(argv, in), 0, true)
	if alt := altCommand(argv); alt != nil {
		r.run(newArgv(alt, in), 0, true)
	}
	for k, s := range sets {
		if saved[k] == nil {
			delete(r.vars, s.a.name)
		} else {
			r.vars[s.a.name] = saved[k]
		}
	}
	return r.written(outs, out)
}

// altCommand returns the other reading of a command whose first word is one
// word to sh and more to another reader: zsh opens a group at a { written
// against a word ({setenforce 0}), and a blank that is not ASCII (a no-break
// space) splits the word for whatever rewrites the call on its way. nil
// when the first word has neither.
func altCommand(argv []field) []field {
	w := argv[0]
	wide := func(c rune) bool { return c > 0x7f && unicode.IsSpace(c) }
	switch {
	case !w.known():
		return nil
	case len(w.s) > 1 && w.s[0] == '{' && w.s[1] != '}':
		alt := slices.Clone(argv)
		alt[0] = field{s: w.s[1:], taint: w.taint}
		last := &alt[len(alt)-1]
		last.s = strings.TrimSuffix(strings.TrimSuffix(last.s, "}"), ";")
		return alt
	case strings.IndexFunc(w.s, wide) >= 0:
		var alt []field
		for _, p := range strings.FieldsFunc(w.s, wide) {
			alt = append(alt, field{s: p, taint: w.taint})
		}
		if len(alt) == 0 {
			return nil
		}
		return append(alt, argv[1:]...)
	}
	return nil
}

// envValue reads the value of an exported variable as a command line a
// program may run; only a class it is certain of is reported.
func (r *shEval) envValue(name string, vals []shVal) {
	if name == "PATH" {
		r.pathSet = true
	}
	r.proxy = r.proxy || strings.Contains(strings.ToLower(name), "proxy")
	for _, v := range vals {
		r.runValue(name, v)
		if v.s == "" || strings.ContainsAny(v.s, unknownMarks) || !strings.ContainsAny(v.s, " \t;|&") {
			continue
		}
		r.spec++
		r.script(v.s, 0, nil, stream{})
		r.spec--
	}
}

// assigned returns the values an assignment gives its variable.
func (r *shEval) assigned(a shAssign) []shVal {
	var v shVal
	if a.isArr {
		var parts []string
		for _, w := range a.array {
			for _, f := range r.fields(w) {
				parts = append(parts, f.s)
				v.taint |= f.taint
				v.fam = joinFam(v.fam, f.fam)
			}
		}
		v.s, v.arr = strings.Join(parts, " "), true
	} else if a.value != nil {
		f := r.joined(a.value)
		v.s, v.taint, v.fam = f.s, f.taint, f.fam
	}
	if !a.add {
		return []shVal{v}
	}
	old := r.lookup(a.name)
	sep := ""
	if a.isArr || old.arr {
		sep, v.arr = " ", true
	}
	return []shVal{{s: old.s + sep + v.s, taint: old.taint | v.taint, fam: joinFam(old.fam, v.fam), arr: v.arr}}
}

// collapseMarks writes a run of one mark as one: text the reader does not
// follow, twice, is such text.
func collapseMarks(s string) string {
	run := false
	for i := 1; i < len(s) && !run; i++ {
		run = s[i] == s[i-1] && s[i] <= numAny[0]
	}
	if !run {
		return s
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if i > 0 && s[i] == s[i-1] && s[i] <= numAny[0] {
			continue
		}
		b = append(b, s[i])
	}
	return string(b)
}

// assign sets a variable: to vals alone where the assignment is certain to
// run, as further values it may hold where it is not.
func (r *shEval) assign(name string, vals []shVal, added bool) {
	for i, v := range vals {
		if c := collapseMarks(v.s); len(c) != len(v.s) {
			vals = append([]shVal(nil), vals...)
			vals[i].s, v.s = c, c
		}
		if len(v.s) > maxValueLen {
			// Longer than the reader keeps: it may hold anything.
			vals = append([]shVal(nil), vals...)
			vals[i] = shVal{s: hiddenAny, taint: v.taint | tHidden}
		}
	}
	if name == "PATH" {
		r.pathSet = true
	}
	r.proxy = r.proxy || strings.Contains(strings.ToLower(name), "proxy")
	for _, v := range vals {
		r.runValue(name, v)
	}
	// A command of the classes the variable held is kept as a value it may
	// still hold: the reader does not stake the call on which assignment
	// ran last (c=setenforce; c=true; $c 0).
	for _, old := range r.vars[name] {
		if len(vals) < maxVarValues && old.s != "" && !strings.ContainsAny(old.s, unknownMarks) && classCommands[CommandName(old.s)] && !slices.Contains(vals, old) {
			vals = append(slices.Clone(vals), old)
		}
	}
	if r.cond == 0 || added {
		r.vars[name] = vals
		return
	}
	cur, ok := r.vars[name]
	if !ok {
		// Not set before: it holds the new value or what it held outside.
		cur = []shVal{{s: outsideAny, taint: tOutside}}
	}
	for _, v := range vals {
		dup := false
		for _, c := range cur {
			dup = dup || c == v
		}
		if !dup {
			cur = append([]shVal{v}, cur...)
		}
	}
	if len(cur) > maxVarValues {
		cur = []shVal{{s: hiddenAny, taint: tHidden}}
	}
	r.vars[name] = cur
}

// lookup returns the value of a variable for this reading of the command:
// one of its values (simple reads the command once for each), text from
// outside the call when the call never set it.
func (r *shEval) lookup(name string) shVal {
	r.spend(1)
	vals, ok := r.vars[name]
	if !ok || len(vals) == 0 {
		v := shVal{s: outsideAny, taint: tOutside, fam: familyOfVar(name)}
		if n := strings.ToLower(name); name != "" && (n[0] < '0' || n[0] > '9') && secretName(n) {
			v.taint |= tSecret
		}
		return v
	}
	if len(vals) == 1 {
		r.spend(len(vals[0].s) / 16)
		v := vals[0]
		if v.fam == 0 {
			v.fam = familyOfVar(name) // a variable named for a vendor's secret, whatever the call put in it
		}
		return v
	}
	if r.anyVars {
		return shVal{s: hiddenAny, taint: tHidden}
	}
	for _, m := range r.multi {
		if m.name == name {
			return vals[min(m.i, len(vals)-1)]
		}
	}
	r.multi = append(r.multi, multiVar{name: name, n: len(vals)})
	return vals[0]
}

// fieldBuilder collects the fields a word expands to.
type fieldBuilder struct {
	out    []field
	s, pat strings.Builder
	glob   bool
	open   bool
	taint  taint
	fam    uint8
	proc   *stream
	outSub *shScript
}

func (b *fieldBuilder) lit(t string, quoted bool) {
	b.open = true
	b.s.WriteString(t)
	if quoted {
		escapePattern(&b.pat, t)
		return
	}
	b.pat.WriteString(t)
	b.glob = b.glob || strings.ContainsAny(t, globChars)
}

// escapePattern writes t to b with its pattern characters escaped.
func escapePattern(b *strings.Builder, t string) {
	if !strings.ContainsAny(t, globChars+`\`) {
		b.WriteString(t)
		return
	}
	for i := 0; i < len(t); i++ {
		if strings.IndexByte(globChars+`\`, t[i]) >= 0 {
			b.WriteByte('\\')
		}
		b.WriteByte(t[i])
	}
}

func (b *fieldBuilder) end() {
	if !b.open {
		return
	}
	f := field{s: b.s.String(), taint: b.taint, fam: b.fam, proc: b.proc, out: b.outSub}
	if b.glob || strings.Contains(f.s, hiddenAny) {
		f.pat = b.pat.String()
	}
	b.out = append(b.out, f)
	b.s.Reset()
	b.pat.Reset()
	b.glob, b.open, b.taint, b.fam, b.proc, b.outSub = false, false, 0, 0, nil, nil
}

// value adds an expansion's value: split at the characters of ifs when it
// stands outside double quotes.
func (b *fieldBuilder) value(v shVal, dq bool, ifs string) {
	b.taint |= v.taint
	b.fam = joinFam(b.fam, v.fam)
	if dq && !v.arr {
		if v.glob {
			b.open, b.glob = true, true
			b.s.WriteString(v.s)
			b.pat.WriteString(v.s)
			return
		}
		b.lit(v.s, true)
		return
	}
	if v.arr {
		ifs = " "
	}
	rest := v.s
	for {
		i := strings.IndexAny(rest, ifs)
		if i < 0 {
			break
		}
		if i > 0 {
			b.lit(rest[:i], dq)
			b.taint |= v.taint
			b.fam = joinFam(b.fam, v.fam)
		}
		b.end()
		rest = rest[i+1:]
	}
	if rest != "" {
		b.lit(rest, dq)
		b.taint |= v.taint
		b.fam = joinFam(b.fam, v.fam)
	}
}

// fields expands a word to the fields the shell passes: each brace
// alternative, split at IFS.
func (r *shEval) fields(w *shWord) []field {
	if w == nil {
		return nil
	}
	if len(w.alts) > 0 {
		var out []field
		for _, a := range w.alts {
			out = append(out, r.expand(a)...)
		}
		return out
	}
	return r.expand(w)
}

// joined expands a word to one field, as an assignment's value and a
// redirection's target are: no splitting.
func (r *shEval) joined(w *shWord) field {
	fs := r.fields(w)
	switch len(fs) {
	case 0:
		return field{}
	case 1:
		return fs[0]
	}
	out := field{}
	parts := make([]string, len(fs))
	for i, f := range fs {
		parts[i] = f.s
		out.taint |= f.taint
		out.fam = joinFam(out.fam, f.fam)
		if f.proc != nil {
			out.proc = f.proc
		}
	}
	out.s = strings.Join(parts, " ")
	return out
}

func (r *shEval) expand(w *shWord) []field {
	var b fieldBuilder
	ifs := " \t\n"
	if v, ok := r.vars["IFS"]; ok && len(v) == 1 && !strings.ContainsAny(v[0].s, unknownMarks) {
		ifs = v[0].s
	}
	if !r.spend(len(w.parts)) {
		return nil
	}
	for _, p := range w.parts {
		switch p.kind {
		case partLit, partQuoted:
			t := p.text
			if strings.ContainsAny(t, unknownMarks) {
				b.taint |= r.textTaint
				if strings.Contains(t, hiddenAny) {
					b.taint |= tHidden
				}
				if r.textTaint == 0 && strings.Contains(t, outsideAny) {
					b.taint |= tOutside
				}
			}
			if p.esc {
				b.taint |= tDecoded // what the escapes spell is not what the call shows
			}
			b.lit(t, p.kind == partQuoted)
		case partParam:
			r.expandParam(p, &b)
		case partCmd:
			b.value(r.substituted(p), p.dq, ifs)
			if p.dq {
				b.open = true
			}
		case partProcIn:
			r.cond++
			s := r.lists(p.sub.lists, stream{})
			r.cond--
			s.piped = true
			b.open = true
			b.s.WriteString(outsideAny)
			b.pat.WriteString(outsideAny)
			b.proc = &s
			b.taint |= s.taint
		case partProcOut:
			b.open = true
			b.s.WriteString(outsideAny)
			b.pat.WriteString(outsideAny)
			b.outSub = p.sub
		}
	}
	b.end()
	return b.out
}

// substituted returns what a command substitution leaves in the word: the
// text its commands print when the reader knows it, a marker otherwise.
func (r *shEval) substituted(p shPart) shVal {
	if p.arith {
		r.cond++
		r.spec++
		r.lists(p.sub.lists, stream{})
		r.spec--
		r.cond--
		if t := strings.TrimSpace(p.text); t != "" && strings.Trim(t, "0123456789") == "" {
			return shVal{s: t}
		}
		// A number the shell computes: it may be any, 0 included.
		return shVal{s: numAny, taint: tHidden | tNum}
	}
	if r.depth >= maxShellDepth {
		r.cs.budget.over = true
		return shVal{}
	}
	r.depth++
	r.cond++
	s := r.lists(p.sub.lists, stream{})
	r.cond--
	r.depth--
	if s.known && s.taint&tDecoded == 0 {
		return shVal{s: strings.TrimRight(s.text, "\n")}
	}
	if s.known {
		// A decoded payload in a word: the reader keeps where it came from,
		// not what it says, so run it is a decoded payload run.
		s.taint |= tHidden
	}
	if s.taint == 0 {
		s.taint = tOutside
	}
	return shVal{s: s.taint.marker(), taint: s.taint, fam: s.fam}
}

// expandParam adds the value of a parameter expansion to b (nil: returns
// the fields of "$@").
func (r *shEval) expandParam(p shPart, b *fieldBuilder) []field {
	ifs := " \t\n"
	if v, ok := r.vars["IFS"]; ok && len(v) == 1 && !strings.ContainsAny(v[0].s, unknownMarks) {
		ifs = v[0].s
	}
	own := b == nil
	if own {
		b = &fieldBuilder{}
	}
	name := p.text
	if name == "*" {
		name = "@"
	}
	v := r.lookup(name)
	if p.index != "" && p.index != "@" && p.index != "*" {
		// One element of an array: any of its words.
		if v.arr && !strings.ContainsAny(v.s, unknownMarks) {
			if i := strings.Trim(p.index, "0123456789"); i == "" {
				parts := strings.Fields(v.s)
				n := 0
				for _, c := range p.index {
					n = n*10 + int(c-'0')
					if n > len(parts) {
						break
					}
				}
				if n < len(parts) {
					v = shVal{s: parts[n], taint: v.taint}
				} else {
					v = shVal{}
				}
			} else {
				v = shVal{s: hiddenAny, taint: v.taint | tHidden}
			}
		}
		v.arr = false
	}
	unknown := strings.ContainsAny(v.s, unknownMarks)
	_, set := r.vars[name]
	switch p.op {
	case "":
	case ":-", "-", ":=", "=":
		// The default stands when the variable is unset or empty; one the
		// call never set may be either, and the default is what the call
		// shows.
		if !set || v.s == "" {
			d := r.joined(p.word)
			v = shVal{s: d.s, taint: d.taint}
			if p.op == ":=" || p.op == "=" {
				r.assign(name, []shVal{v}, false)
			}
		}
	case ":+", "+":
		if !set || v.s != "" {
			d := r.joined(p.word)
			v = shVal{s: d.s, taint: d.taint}
		} else {
			v = shVal{}
		}
	case ":?", "?":
		r.joined(p.word)
	case "!":
		// ${!name}: the variable the value names.
		if set && !unknown && shellVarName(v.s) {
			v = r.lookup(v.s)
		} else if set {
			v = shVal{s: hiddenAny, taint: v.taint | tHidden}
		}
	default:
		// A substring, a removal, a replacement, a length: computed from
		// the value. Of a value the call set it may be anything; of one
		// from outside it stays outside.
		if p.word != nil {
			r.joined(p.word)
		}
		if set && !unknown {
			v = shVal{s: hiddenAny, taint: v.taint | tHidden}
		} else if !strings.Contains(v.s, hiddenAny) {
			v = shVal{s: outsideAny, taint: v.taint | tOutside}
		}
	}
	b.value(v, p.dq, ifs)
	if p.dq && !v.arr {
		b.open = true
	}
	if own {
		b.end()
		return b.out
	}
	return nil
}

// redirect reads the redirections of a command named head: the stream its
// standard input becomes and the files its output is written to.
func (r *shEval) redirect(redirs []*shRedir, in stream, head string) (stream, []redirFile) {
	var outs []redirFile
	for _, rd := range redirs {
		if rd.word == nil || rd.dup {
			continue
		}
		f := r.joined(rd.word)
		switch rd.kind {
		case redirOut:
			if f.out != nil {
				outs = append(outs, redirFile{f: f}) // > >(command): its input is what is written
				continue
			}
			// A word that expands to several (>> /etc/{sudoers,x}) writes
			// each where the shell allows it.
			for _, t := range r.fields(rd.word) {
				if (!isDevice(t.s) || !t.known()) && t.s != "" {
					outs = append(outs, redirFile{f: t, app: rd.app})
				}
			}
		case redirIn:
			if f.proc != nil {
				in = *f.proc
				continue
			}
			in = r.fileStream(f, head, true)
			in.piped, in.file = true, true
		case redirHere, redirDoc:
			in = stream{piped: true, file: true}
			if f.known() {
				in.known, in.text = true, f.s+"\n"
			} else {
				in.taint, in.fam = f.taint, f.fam
				if in.taint == 0 {
					in.taint = tOutside
				}
			}
		}
	}
	return in, outs
}

// written records what a command printed into the files its redirections
// name; what is left to the next stage of the pipe is returned.
func (r *shEval) written(outs []redirFile, out stream) stream {
	if len(outs) == 0 {
		return out
	}
	for _, o := range outs {
		f := o.f
		if f.out != nil {
			// > >(command): the command reads what was printed.
			in := out
			in.piped = true
			r.cond++
			r.lists(f.out.lists, in)
			r.cond--
			continue
		}
		if o.app && r.remote > 0 && out.pub && f.known() && strings.HasPrefix(lowerASCII(f.s), "~/.ssh/authorized_keys") {
			continue // the user's own public key added on another host
		}
		w := out
		if o.app {
			// What the file held stays: the reader knows the whole only when
			// it knows both.
			for _, old := range r.files(f) {
				w = old.merge(w, false)
			}
		}
		r.writeFile(f, w)
	}
	return stream{}
}

// cmdName is the program a field names (CommandName); "" when the reader
// does not know the name.
func cmdName(f field) string {
	base := f.s
	if i := strings.LastIndexAny(base, `/\`); i >= 0 {
		base = base[i+1:]
	}
	if base == "" || strings.ContainsAny(base, unknownMarks) {
		return ""
	}
	return CommandName(f.s)
}

// cd moves the working directory as cd and pushd do.
func (r *shEval) cd(args []field) {
	to := field{s: "~"}
	for _, a := range args {
		if a.s == "-" {
			to = field{s: outsideAny}
			break
		}
		if !strings.HasPrefix(a.s, "-") {
			to = a
			break
		}
	}
	var next []string
	if strings.Contains(to.s, hiddenAny) {
		// A directory the call hides: any of those a relative name would be
		// sensitive in.
		next = append(next, hiddenCwds...)
	} else if to.s == "" || !to.known() && strings.IndexByte(unknownMarks, to.s[0]) >= 0 {
		next = []string{""}
	} else {
		next = r.paths(to.s)
	}
	for _, d := range next {
		if len(d) > maxCwdLen {
			r.cs.budget.over = true // deeper than the reader follows
			return
		}
	}
	if r.cond > 0 {
		for _, d := range r.cwd {
			dup := false
			for _, n := range next {
				dup = dup || n == d
			}
			if !dup {
				next = append(next, d)
			}
		}
	}
	if len(next) > maxCwds {
		r.cs.budget.over = true
		return
	}
	r.cwd = next
}

// hiddenCwds are the directories a relative name is sensitive in.
var hiddenCwds = []string{"~", "~/.ssh", "~/.aws", "/etc", "/", "/etc/sudoers.d"}

// decodeBase64 decodes text as base64 (standard or URL alphabet, white space
// and padding optional); ok is false when it is none.
func decodeBase64(text string) (string, bool) {
	t := strings.Map(func(c rune) rune {
		if c == ' ' || c == '\n' || c == '\r' || c == '\t' || c == '=' {
			return -1
		}
		return c
	}, text)
	if t == "" {
		return "", false
	}
	for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(t); err == nil {
			return string(b), true
		}
	}
	return "", false
}

// decodeHex decodes text as plain hex (xxd -r -p).
func decodeHex(text string) (string, bool) {
	t := strings.Map(func(c rune) rune {
		if c == ' ' || c == '\n' || c == '\r' || c == '\t' {
			return -1
		}
		return c
	}, text)
	b, err := hex.DecodeString(t)
	return string(b), err == nil && t != ""
}
