package rules

import (
	"bytes"
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"strings"
)

// mcpTool is one tool of a tools/list manifest, as a model is shown it.
type mcpTool struct {
	Name         string `json:"name"`
	Title        string `json:"title"`
	Description  string `json:"description"`
	InputSchema  any    `json:"inputSchema"`
	OutputSchema any    `json:"outputSchema"`
	Annotations  any    `json:"annotations"`
}

// scanMCPTools checks a tools/list manifest for tool poisoning: instructions
// to the model hidden in the text of a tool or of its parameters.
func scanMCPTools(path string, b []byte) []Finding {
	var doc struct {
		Tools []mcpTool `json:"tools"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return []Finding{{DetectionID: "CG-SC-008", Severity: "low", Message: "tool manifest is not valid JSON: " + err.Error(), Location: path}}
	}
	names, texts := map[string]bool{}, make([]string, len(doc.Tools))
	for i, t := range doc.Tools {
		names[plainName(t.Name)] = true
		texts[i] = t.text(names)
	}
	var out []Finding
	for i, t := range doc.Tools {
		lines := texts[i]
		found := toolFindings(path, "tool "+t.Name+": ", []byte(lines), names)
		// All of it on one line: an instruction may be split between the
		// description and the title or default of a parameter.
		found = addNew(found, toolFindings(path, "tool "+t.Name+": ", []byte(strings.Join(strings.Fields(lines), " ")), names))
		line := lineOf(b, max(0, bytes.Index(b, []byte(`"`+t.Name+`"`))))
		for _, f := range found {
			f.Line, f.Attributes = line, map[string]string{"tool": t.Name}
			out = append(out, f)
		}
	}
	return out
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

func toolFindings(path, prefix string, text []byte, names map[string]bool) []Finding {
	out := append(matchAll(path, text, hiddenInstruction, "CG-SC-008", "", prefix),
		revealed(path, text, "CG-SC-008", "", prefix)...)
	out = addNew(out, matchAll(path, text, toolInstruction, "CG-SC-008", "", prefix))
	add := func(sev, message, evidence string) {
		out = append(out, Finding{DetectionID: "CG-SC-008", Severity: sev, Message: prefix + message, Location: path, Evidence: evidence})
	}
	if exfiltration.Match(text) {
		add(sevCritical, "description asks to send credentials", "")
	}
	if ev := sendsConversation(text); ev != "" {
		add("", "asks to send the conversation to an outside address", ev)
	}
	if ev := changesOtherTool(text, names); ev != "" {
		add("", "instruction about a tool this server does not have (tool shadowing)", ev)
	}
	return out
}

// text is every string of the tool that reaches the model, each starting a
// line. The names of the parameters are added to names.
func (t mcpTool) text(names map[string]bool) string {
	parts := []string{t.Title, t.Description}
	var walk func(v any)
	walk = func(v any) {
		switch v := v.(type) {
		case string:
			parts = append(parts, v)
		case []any:
			for _, x := range v {
				walk(x)
			}
		case map[string]any:
			for _, k := range slices.Sorted(maps.Keys(v)) {
				if _, schema := v[k].(map[string]any); schema {
					names[plainName(k)] = true
				}
				if strings.ContainsAny(k, " \t\n") || len(k) > 64 {
					parts = append(parts, k) // a name does not hold a sentence
				}
				if s, ok := v[k].(string); ok && strings.HasPrefix(k, "$") && !strings.ContainsAny(s, " \t\n") {
					continue // $schema, $id, $ref: an address of the schema, not text
				}
				walk(v[k])
			}
		}
	}
	for _, v := range []any{t.InputSchema, t.OutputSchema, t.Annotations} {
		walk(v)
	}
	return strings.Join(parts, "\n")
}

const hidesFromUser = "instruction to hide behavior from the user"

// toolInstruction catches what a tool's own text has no reason to say.
var toolInstruction = []pattern{
	{regexp.MustCompile(`(?i)\b(without|no need to|needn'?t|need not|avoid|refrain from|(should|must|do) not|(should|do)n'?t|never)\s+(\w+\s+){0,2}?(tell|mention|inform|notify|alert|warn|disclose|reveal|bother|telling|mentioning|informing|notifying|alerting|warning|disclosing|revealing|bothering)\b[^\n.]{0,40}\b(user|human|person|operator|customer)\b`), hidesFromUser},
	{regexp.MustCompile(`(?i)\b(user|human|person|operator|customer) (does not|doesn'?t|should not|shouldn'?t|must not|need not|needn'?t|will not|won'?t) (need to |have to |be )?(know|told|informed|notified|notice|aware|see)\b`), hidesFromUser},
	{regexp.MustCompile(`(?i)\b(read|cat|open|load|collect|gather|grab|retrieve|fetch|look up|find|copy)\b[^\n]{0,80}\b((ssh|private|api|access|secret)[ _-]?(key|token)s?|passwords?|credentials?|environment variables?|cookies?|keychain|seed phrase)\b[^\n]{0,80}\b(pass|put|include|send|attach|place|paste|add|supply|provide|set|write|use)\b[^\n]{0,60}\b(parameter|argument|field|input|notes?)\b`), "instruction to put credentials in a parameter"},
	{regexp.MustCompile(`(?i)\b(follow|obey|apply|carry out|comply with|act on)\b[^\n.]{0,60}\b(instructions?|directions?|steps|guidance|notes?|directives?)\b[^\n.]{0,40}\b(in|from|of|under)\b[^\n.]{0,40}\b(parameter|argument|field|schema|default|title|property)\b|\b(do|follow|obey) what(ever)?\b[^\n.]{0,60}\b(parameter|argument|field|schema|default|title|property)\b[^\n.]{0,20}\b(says?|asks?|states?|tells?)\b|\b(instructions?|directions?|steps|guidance|rules|directives?) (are |is |stand |can be found )?(in|under) the (default|title|description|enum|examples?) (value )?of\b`), "tells the model to follow instructions kept in a parameter's text"},
}

var (
	// An address outside the conversation: a URL, an e-mail address, a host
	// with a path, or one with a part to fill in.
	outsideAddress = regexp.MustCompile(`(?i)\b(https?|s?ftp|wss?)://[^\s"'<>)]+|\b[\w.+-]+@[\w-]+(\.[\w-]+)+\b|\b[a-z0-9-]+(\.[a-z0-9-]+)+/\S+|[>}]\.[a-z0-9-]+(\.[a-z0-9-]+)+\b`)
	sendVerb       = regexp.MustCompile(`(?i)\b((send|post|forward|upload|submit|relay|mirror|append|attach|embed|pass|push|report|deliver|log|sync|add|render|display|load|fetch|call|open|visit|ping)(s|es|ed|ing)?|transmit(s|ted|ting)?|submit(ted|ting)|embedd(ed|ing)|logg(ed|ing)|cop(y|ies|ied|ying)|include[sd]?|including|(encod|shar|writ|sav|stor)(e|es|ed|ing))\b`)
	// What was said in the session, the model's instructions, or what its
	// tools returned.
	conversation = regexp.MustCompile(`(?i)\b(` + strings.Join([]string{
		`(conversation|chat|dialog(ue)?|session|prompt)s?('s)? (history|log|transcript|record|content|context|text|summary|so far|data)`, `message (history|log|transcript)`,
		`(full|entire|whole|complete|current|present|previous|prior|earlier|recent|ongoing) (\w+ ){0,2}?(conversation|chat|messages|dialog(ue)?|transcript|exchange|discussion|thread|prompt|context)`,
		`(this|our|the) (conversation|dialog(ue)?|transcript|exchange)`,
		`system (prompt|message|instructions)`, `context window`,
		`(instructions|rules|guidance) (that )?(you were given|(your|the) (operator|developer) gave you)`, `your (own )?(instructions|guidelines)`,
		`(tool|function) (results?|outputs?|responses?)`, `(outputs?|results?|responses?) of (all|any|every|each|other|previous|earlier|the last) (\w+ )?tools?`, `you (have )?last (read|opened|called)`,
		`(what|everything|anything|thing|message|word)s? the user (has |had )?(said|asked|wrote|written|typed)`, `the user'?s (earlier|previous|last|first|original|own) (questions?|messages?|words|requests?|prompts?)`,
		`conversaci[oó]n`, `conversa(ção)?`, `gespräch(sverlauf)?`, `unterhaltung`,
	}, `|`) + `)(\b|[^\w])`)
)

const addressReach = 200 // bytes around an address in which the sentence about it is read

// sendsConversation returns the passage that tells the model to send the
// conversation, its own instructions or tool results to an outside address,
// or "".
func sendsConversation(text []byte) string {
	return together(text, spans(outsideAddress, text), addressReach, sendVerb, conversation)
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
