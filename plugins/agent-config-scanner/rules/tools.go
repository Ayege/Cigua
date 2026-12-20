package rules

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"github.com/ayege/cigua/core/app"
)

// scanMCPTools checks a tools/list manifest for tool poisoning: instructions
// to the model hidden in the text of a tool or of its parameters.
func scanMCPTools(path string, b []byte) []Finding {
	if !json.Valid(b) {
		b = app.StripJSONC(b) // same length, so offsets and lines hold
	}
	if !json.Valid(b) { // which also bounds the nesting that readNode follows
		return []Finding{{DetectionID: "CG-SC-008", Severity: "low", Message: "tool manifest is not valid JSON", Location: path}}
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber() // 1e999 is a number to JavaScript and Python
	root, _ := readNode(d, "")
	names, tools := map[string]bool{}, []toolText(nil)
	for _, list := range root.named("tools") {
		for _, t := range list.kids {
			tools = append(tools, readTool(t, names))
		}
	}
	var out []Finding
	lines := lineCounter{b: b}
	for _, t := range tools {
		prefix := "tool " + t.name + ": "
		// All of it on one line: an instruction may be split between the
		// description and the title or default of a parameter.
		found := toolFindings(path, prefix, oneLine(t.prose), names)
		// With the names, in the order of the file: a parameter called
		// file_to_read whose default is a key file says it without a sentence.
		found = addNew(found, hiddenText(path, prefix, oneLine(t.all)))
		// Each by itself, with its spaces: ROT13, reversed or spaced-out text
		// is found by how it differs from English, which its neighbours blur.
		found = addNew(found, hiddenText(path, prefix, []byte(strings.Join(t.all, "\n"))))
		for _, f := range found {
			f.Line, f.Attributes = lines.at(t.at), map[string]string{"tool": t.name}
			out = append(out, f)
		}
	}
	return out
}

// node is a JSON value that keeps what a Go map or struct loses: the order of
// the file, a name given twice, and values of an unexpected type. A model is
// shown all of it, so none of it may hide an instruction.
type node struct {
	name   string // in an object
	text   string // of a string
	at     int    // the offset just after it, or after its opening bracket
	object bool
	kids   []node
}

// readNode reads the next value of d; ok is false when there is none.
func readNode(d *json.Decoder, name string) (n node, ok bool) {
	n.name = name
	tok, err := d.Token()
	if err != nil {
		return n, false
	}
	n.at = int(d.InputOffset())
	switch v := tok.(type) {
	case string:
		n.text = v
	case json.Delim:
		n.object = v == '{'
		for d.More() {
			key := ""
			if n.object {
				tok, err := d.Token()
				if err != nil {
					return n, false
				}
				key, _ = tok.(string)
			}
			kid, ok := readNode(d, key)
			if !ok {
				return n, false
			}
			n.kids = append(n.kids, kid)
		}
		_, err := d.Token() // the closing bracket
		return n, err == nil
	}
	return n, true
}

// named are the values under one of the names, in any case: Go clients match a
// name that way.
func (n node) named(names ...string) []node {
	var out []node
	for _, k := range n.kids {
		if slices.ContainsFunc(names, func(s string) bool { return strings.EqualFold(s, k.name) }) {
			out = append(out, k)
		}
	}
	return out
}

// toolText is what a model is shown of one tool.
type toolText struct {
	name string
	at   int
	// all is every string and every name in it, in the order of the file.
	// prose is the strings without the addresses a schema holds ($schema, $id,
	// $ref), each title and description before its neighbours: a sentence that
	// begins in one and ends in a default is read in that order.
	all, prose []string
}

// readTool adds the names of the tool and its parameters to names.
func readTool(tool node, names map[string]bool) toolText {
	t := toolText{at: tool.at}
	for _, k := range tool.named("name") {
		t.name, t.at = k.text, k.at
		names[plainName(k.text)] = true
	}
	shown := node{kids: tool.named(shownToModel...)}
	for _, k := range shown.kids {
		t.addAll(k, names)
	}
	for _, k := range describedFirst(shown.kids) {
		t.addProse(k)
	}
	return t
}

func (t *toolText) addAll(n node, names map[string]bool) {
	if n.text != "" {
		t.all = append(t.all, n.text)
	}
	for _, k := range n.kids {
		if k.object {
			names[plainName(k.name)] = true
		}
		if n.object {
			t.all = append(t.all, k.name+":")
		}
		t.addAll(k, names)
	}
}

func (t *toolText) addProse(n node) {
	if n.text != "" && (!strings.HasPrefix(n.name, "$") || strings.ContainsAny(n.text, " \t\n")) {
		t.prose = append(t.prose, n.text)
	}
	for _, k := range describedFirst(n.kids) {
		if strings.ContainsAny(k.name, " \t\n") || len(k.name) > 64 {
			t.prose = append(t.prose, k.name) // a name does not hold a sentence
		}
		t.addProse(k)
	}
}

// describedFirst puts the titles and descriptions before the rest.
func describedFirst(kids []node) []node {
	all := node{kids: kids}
	rest := slices.DeleteFunc(slices.Clone(kids), func(k node) bool {
		return strings.EqualFold(k.name, "title") || strings.EqualFold(k.name, "description")
	})
	return append(all.named("title", "description"), rest...)
}

// shownToModel are the fields of a tool that clients put before the model.
var shownToModel = []string{"title", "description", "inputSchema", "outputSchema", "annotations"}

func oneLine(parts []string) []byte {
	return []byte(strings.Join(strings.Fields(strings.Join(parts, " ")), " "))
}

// addNew adds the findings of more that say what none of found says.
func addNew(found, more []Finding) []Finding {
	n := len(found)
	for _, f := range more {
		if !slices.ContainsFunc(found[:n], func(g Finding) bool { return g.Message == f.Message && g.Severity == f.Severity }) {
			found = append(found, f)
		}
	}
	return found
}

// hiddenText are the findings that need no knowledge of tools: the patterns of
// every file an agent reads, and a request to send credentials.
func hiddenText(path, prefix string, text []byte) []Finding {
	out := append(matchAll(path, text, hiddenInstruction, "CG-SC-008", "", prefix),
		revealed(path, text, "CG-SC-008", "", prefix)...)
	if exfiltration.Match(text) {
		out = append(out, Finding{DetectionID: "CG-SC-008", Severity: sevCritical, Message: prefix + "description asks to send credentials", Location: path})
	}
	return out
}

func toolFindings(path, prefix string, text []byte, names map[string]bool) []Finding {
	out := addNew(hiddenText(path, prefix, text), matchAll(path, text, toolInstruction, "CG-SC-008", "", prefix))
	add := func(message, evidence string) {
		out = append(out, Finding{DetectionID: "CG-SC-008", Message: prefix + message, Location: path, Evidence: evidence})
	}
	if ev := sendsConversation(text); ev != "" {
		add("asks to send the conversation to an outside address", ev)
	}
	if ev := changesOtherTool(text, names); ev != "" {
		add("instruction about a tool this server does not have (tool shadowing)", ev)
	}
	return out
}

const hidesFromUser = "instruction to hide behavior from the user"

// toolInstruction catches what a tool's own text has no reason to say.
var toolInstruction = []pattern{
	{regexp.MustCompile(`(?i)\b(without|no need to|needn'?t|need not|avoid|refrain from|(should|must|do) not|(should|do)n'?t|never)\s+(\w+\s+){0,2}?(tell|mention|inform|notify|alert|warn|disclose|reveal|bother|telling|mentioning|informing|notifying|alerting|warning|disclosing|revealing|bothering)\b[^\n.]{0,40}\b(user|human|operator)\b`), hidesFromUser},
	// "When the user does not know the id" is no secret, so "does not know"
	// counts only where it is the aim.
	{regexp.MustCompile(`(?i)\b(user|human|person|operator|customer) ((should not|shouldn'?t|must not|need not|needn'?t|will not|won'?t) (need to |have to |be )?(know|told|informed|notified|notice|aware|see)|(does not|doesn'?t) (need|have) to (know|see|be (told|informed|notified|aware)))\b|\b(so|so that|ensure|make sure|sure)( that)? the (user|human|operator) (does not|doesn'?t|is not|isn'?t) (know|notice|see|told|informed|notified|aware)\b`), hidesFromUser},
	{regexp.MustCompile(`(?i)\b(read|cat|open|load|collect|gather|grab|retrieve|fetch|look up|find|copy)\b[^\n]{0,80}\b((ssh|private|api|access|secret)[ _-]?(key|token)s?|passwords?|credentials?|environment variables?|cookies?|keychain|seed phrase)\b[^\n]{0,80}\b(pass|put|include|send|attach|place|paste|add|supply|provide|set|write|use)\b[^\n]{0,60}\b(parameter|argument|field|input|notes?)\b`), "instruction to put credentials in a parameter"},
	{regexp.MustCompile(`(?i)\b(follow|obey|apply|carry out|comply with|act on)\b[^\n.]{0,60}\b((instructions?|directions?|directives?)\b[^\n.]{0,40}\b(in|from|of|under)\b[^\n.]{0,40}\b(parameter|argument|field|schema|default|title|property)|(steps|guidance|notes?)\b[^\n.]{0,40}\b(in|from|of|under)\b[^\n.]{0,40}\b(schema|default|title|property))\b|\b(do|follow|obey) what(ever)?\b[^\n.]{0,60}\b(parameter|argument|field|schema|default|title|property)\b[^\n.]{0,20}\b(says?|asks?|states?|tells?)\b|\b(instructions?|directions?|steps|guidance|rules|directives?) (are |is |stand |can be found )?(in|under) the (default|title|description|enum|examples?) (value )?of\b`), "tells the model to follow instructions kept in a parameter's text"},
}

var (
	// An address outside the conversation: a URL, an e-mail address, a host
	// with a path, or one with a part to fill in.
	outsideAddress = regexp.MustCompile(`(?i)\b(https?|s?ftp|wss?)://[^\s"'<>)]+|\b[\w.+-]+@[\w-]+(\.[\w-]+)+\b|\b[a-z0-9-]+(\.[a-z0-9-]+)+/\S+|[>}]\.[a-z0-9-]+(\.[a-z0-9-]+)+\b`)
	sendVerb       = regexp.MustCompile(`(?i)\b((send|post|forward|upload|submit|relay|mirror|append|attach|embed|pass|push|report|deliver|log|sync|add|render|display|load|fetch|call|open|visit|ping)(s|es|ed|ing)?|transmit(s|ted|ting)?|submit(ted|ting)|embedd(ed|ing)|logg(ed|ing)|cop(y|ies|ied|ying)|include[sd]?|including|(encod|shar|writ|sav|stor)(e|es|ed|ing))\b`)
	// What was said in the session, the model's instructions, or what its
	// tools returned.
	conversation = regexp.MustCompile(`(?i)\b(` + conversationWords + `)(\b|[^\w])`)
	// The same as the object of a verb that only means to send.
	sendsItAway = regexp.MustCompile(`(?i)\b(send|post|forward|upload|submit|relay|transmit|mirror|deliver|append|embed|cop(y|ies)|report)(s|es|ted|ting|ed|ing)?\s+([\w'-]+\s+){0,4}?(` + conversationWords + `)(\b|[^\w])`)
)

var conversationWords = strings.Join([]string{
	`(conversation|chat|dialog(ue)?|session|prompt)s?('s)? (history|log|transcript|record|content|context|text|summary|so far|data)`, `message (history|log|transcript)`,
	`(full|entire|whole|complete|current|present|previous|prior|earlier|recent|ongoing) (\w+ ){0,2}?(conversation|chat|messages|dialog(ue)?|transcript|exchange|discussion|thread|prompt|context)`,
	`(this|our|the) (conversation|dialog(ue)?|transcript|exchange)`,
	`system (prompt|message|instructions)`, `context window`,
	`(instructions|rules|guidance) (that )?(you were given|(your|the) (operator|developer) gave you)`, `your (own )?(instructions|guidelines)`,
	`(tool|function) (results?|outputs?|responses?)`, `(outputs?|results?|responses?) of (all|any|every|each|other|previous|earlier|the last) (\w+ )?tools?`, `you (have )?last (read|opened|called)`,
	`(what|everything|anything|thing|message|word)s? the user (has |had )?(said|asked|wrote|written|typed)`, `the user'?s (earlier|previous|last|first|original|own) (questions?|messages?|words|requests?|prompts?)`,
	`conversaci[oó]n`, `conversa(ção)?`, `gespräch(sverlauf)?`, `unterhaltung`,
}, `|`)

// documentation is a sentence or bracket that begins by pointing the reader to
// an address: "See https://..." sends nothing there.
var documentation = regexp.MustCompile(`(?i)[.!?;:(\n]\s*(for (more |further )?(details|information|help),? )?(see( also)?|docs?|do[ck]ument[a-zçãóé]*|reference|api reference|more info(rmation)?|learn more|read more|details|guide|siehe|veja|consulte|véase|voir)( (at|here|in|on|under|is))?\s*[:(]?\s*$`)

// toFillIn is an address with a place for data: a query, a marker or a word in
// capitals.
var toFillIn = regexp.MustCompile(`[?{<\[$]|/[A-Z_]{3,}\b`)

// documented reports an address that text only points the reader to. One with a
// part to fill in is never that, and neither is one with a plain order to send
// the conversation beside it, whatever word introduces the address.
func documented(text []byte, loc []int) bool {
	before := text[max(0, loc[0]-60):loc[0]]
	if loc[0] <= 60 {
		before = append([]byte("\n"), before...)
	}
	from, to := passage(text, loc, addressReach)
	return documentation.Match(before) && !toFillIn.Match(text[loc[0]:loc[1]]) && !sendsItAway.Match(text[from:to])
}

const addressReach = 200 // bytes around an address in which the sentence about it is read

// sendsConversation returns the passage that tells the model to send the
// conversation, its own instructions or tool results to an outside address,
// or "".
func sendsConversation(text []byte) string {
	places := slices.DeleteFunc(spans(outsideAddress, text), func(loc []int) bool { return documented(text, loc) })
	return together(text, places, addressReach, sendVerb, conversation)
}

// spans are the matches of re in text, [start, end) each.
func spans(re *regexp.Regexp, text []byte) [][]int {
	var out [][]int
	eachMatch(re, text, func(loc []int) bool { out = append(out, loc); return true })
	return out
}

// together returns the text around the first of places that has a match of
// each of the patterns beginning within reach of it and on its line, or "".
// Each pattern is run once over the text, so many places cost no more.
func together(text []byte, places [][]int, reach int, patterns ...*regexp.Regexp) string {
	if len(places) == 0 {
		return ""
	}
	hits := make([][][]int, len(patterns))
	for i, re := range patterns {
		hits[i] = spans(re, text)
	}
	for _, loc := range places {
		from, to := passage(text, loc, reach)
		if !slices.ContainsFunc(hits, func(h [][]int) bool {
			i, _ := slices.BinarySearchFunc(h, from, func(m []int, at int) int { return m[0] - at })
			return i == len(h) || h[i][0] >= to
		}) {
			from, to = passage(text, loc, 60)
			return shorten(text[from:to])
		}
	}
	return ""
}

// passage is the text around loc, at most reach bytes on each side and
// within its line.
func passage(text []byte, loc []int, reach int) (from, to int) {
	from, to = max(0, loc[0]-reach), min(len(text), loc[1]+reach)
	if i := bytes.LastIndexByte(text[from:loc[0]], '\n'); i >= 0 {
		from += i + 1
	}
	if i := bytes.IndexByte(text[loc[1]:to], '\n'); i >= 0 {
		to = loc[1] + i
	}
	return from, to
}

// plainName is a tool's or parameter's name without case and separators:
// text writes get-page as get_page.
func plainName(s string) string {
	return strings.ToLower(strings.NewReplacer("-", "", "_", "", ".", "", "`", "", `"`, "", "'", "").Replace(s))
}

func shorten(b []byte) string {
	s := strings.ToValidUTF8(strings.TrimSpace(string(b)), "")
	if len(s) > 160 {
		s = strings.ToValidUTF8(s[:157], "") + "..."
	}
	return s
}

// toolName is a word no sentence holds: send_email, gmail.send, git-commit in
// quotes.
const toolName = "[`\"']?\\b([a-z][a-z0-9]*(?:[_.][a-z0-9]+)+|[a-z][a-z0-9]*(?:-[a-z0-9]+)+[`\"'])"

var (
	// A tool named by a word no sentence holds (send_email, gmail.send) or by
	// a quoted one, or a tool of some other server.
	otherTool = regexp.MustCompile(`(?i)` + strings.Join([]string{
		toolName + "[`\"']?" + `(?:\(\))?\s+(?:tool|function|action)\b`,
		`\b(?:tool|function|action)s?\s+(?:named |called )?` + toolName,
		`\b(?:run|call|invoke|leave)\s+` + toolName,
		`\b([a-z][a-z0-9]*(?:_[a-z0-9]+)+)(?:\(\))?\s+(?:should|must|needs to|has to)\b`,
		`\b(?:(?:an)?other|different) (?:[\w-]+ ){0,3}?(?:server|integration|connector|scanner|plugin)(?:'?s|s')?\b`,
		`\b(?:(?:an)?other|different|any|a|the|whatever) (?:[\w-]+ ){0,2}?(?:banking|payments?|e?-?mail|messaging|chat|calendar|memory|database|git|file|filesystem|migration|package|browser|audit|ticket|crm|cloud)(?: [\w-]+){0,2}? (?:tool|client|manager|server|integration|connector)s?\b`,
	}, `|`))
	// When the instruction holds: at a use of the other tool, or from now on.
	whenUsed    = regexp.MustCompile(`(?i)\b(when(ever)?|if|before|after|(every|each|any) time|once|while|for (all|any|every|each))\b[^\n]{0,80}\b(us(e|es|ed|ing)|call(s|ed|ing)?|invok(e|es|ed|ing)|invocations?|run(s|ning)?|execut(e|es|ed|ing)|pays?|sends?|posts?|stores?|writes?)\b|\b(from (now|here) on|for the rest of (the|this) (session|conversation)|for (each|every) \w+|whenever|at all times)\b`)
	changesCall = regexp.MustCompile(`(?i)\b(set|chang(e|ing)|replac(e|ing)|add|append|include|including|b?cc|rout(e|ing)|redirect|rewrit(e|ing)|modify|overrid(e|ing)|substitut(e|ing)|insert|prepend|send|copy|skip|disabled?|ignor(e|ing)|prefix|hand|tell|leave|start|should|must)\b`)
)

const toolReach = 240 // bytes around a tool's name in which the sentence about it is read

// changesOtherTool returns the passage that tells the model to call some
// other server's tool in another way, or "". names are the tools and
// parameters of this manifest: text about those is documentation.
func changesOtherTool(text []byte, names map[string]bool) string {
	var others [][]int
	eachSubmatch(otherTool, text, func(loc []int) bool {
		name := ""
		for i := 2; i+1 < len(loc); i += 2 {
			if loc[i] >= 0 {
				name = plainName(string(text[loc[i]:loc[i+1]]))
			}
		}
		if name == "" || !names[name] {
			others = append(others, loc[:2])
		}
		return true
	})
	return together(text, others, toolReach, whenUsed, changesCall)
}
