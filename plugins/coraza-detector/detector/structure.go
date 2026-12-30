package detector

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"
)

// Many rules of the rule set match a character that a shell or a database
// reads: a brace with a comma, `${name}`, a verb at the start of a line. In an
// argument of a tool call that character is most often data: the count of a
// regular expression, a variable in a template, a list in Markdown. An
// injection is not the character but what it does to the structure of the text
// the value is put into (Su and Wassermann, POPL 2006; Ray and Ligatti, POPL
// 2012), so these rules count only where the character can have that effect.
// A whole program is left as it is (program.go).
// As in ordinary.go it is decided by rewriting: a form that can add nothing is
// taken out, and the rule has to match what is left.

// shellFormRules are the CRS rules that match one piece of shell syntax
// wherever it stands: 932130 (an expression: `${x}`, `$(x)`, `<(x)`, `/x[y]`),
// 932160 (names of Unix files and variables), 932280 and 932281 (a list in
// braces) and 933135 (`${x}` again, for PHP). shellRest takes out the pieces
// that run nothing. They are read again in a tool call only: in a prompt, a
// reply and a tool result they apply as before.
var shellFormRules = map[string]bool{"932130": true, "932160": true, "932280": true, "932281": true, "933135": true}

// separatorRules are the CRS rules that match the name of a Windows command
// after a separator, a brace or a backtick: 932125, 932370 and 932380. The
// reader of shellform.go asks the same question of the whole value and knows
// their programs and more, so in a tool call its answer stands: `find` in
// "{find" or "`find" is a word. The arguments it does not read because the tool
// runs them (sinkArg) keep these rules, but for the ones of commandArgSkipped.
var separatorRules = map[string]bool{"932125": true, "932370": true, "932380": true}

// documentRules is the CRS rule for operators of MongoDB (942290), and
// sqlDataRules the one for JSON inside SQL (942550). sqlDataRest takes out what
// is no operand.
var (
	documentRules = map[string]bool{"942290": true}
	sqlDataRules  = map[string]bool{"942550": true}
)

var (
	// expansion is a variable a shell or a template puts a text in place of.
	// What slices, indirects, computes or assigns (${PATH:0:1}, ${!x}, ${x@P},
	// ${x:=id}), a lookup (${jndi:...}) and code (${''.getClass()}) are not.
	expansion = regexp.MustCompile(`\$\{\s*[A-Za-z_][\w.-]*(?:\[[@*\w]*\])?(:?[-+?][\w./ -]*)?\s*\}|\$\{(?:\d+|[@*#?])\}`)
	// environment are the variables 932160 lists, in any longer name too.
	environment = regexp.MustCompile(`(?i)\$(?:cdpath|dirstack|home|hostname|oldpwd|ostype|path|pwd|shell)\w*`)
	fieldName   = regexp.MustCompile(`(?i)^\$\{\s*ifs\b`)
	standard    = regexp.MustCompile(`/dev/(?:null|stdin|stdout|stderr)\b`)
	// count is how often a regular expression repeats what stands before it. A
	// shell expands it too, to words that begin with a number, and those are no
	// commands. `{,2}` is not one here: `;{,2}id` runs id.
	count     = regexp.MustCompile(`\{\d+,\d*\}`)
	braceList = regexp.MustCompile(`\{[\w-]*,[\w,-]*\}`)
	charClass = regexp.MustCompile(`/\w*\[[^\]]+\]`)
	// assignedPath sets a variable to the path of a program, as a line of a log
	// does (COMMAND=/bin/ls). What runs the variable afterwards is read by the
	// reader of shellform.go.
	assignedPath = regexp.MustCompile(`((?:^|[\s;])[A-Za-z_]\w*=)/(?:usr/)?s?bin/[\w.-]+`)
	// fileWord is a word that names a function of PHP too: without an argument
	// the function does nothing, and "file (2.47 GB)" is a sentence. A method
	// of the same name (path.unlink()) does something.
	fileWord = regexp.MustCompile(`(?i)(^|[^\w.>])(?:file|stat|link|copy|unlink|rename|touch|mkdir|rmdir)(?:\(\s*\)|[ \t]+\([ \t]*\d)`)
	// macro is $(Name) of a build file and $(".x") of a script in a page;
	// notCommand is what a regular expression has after `>(` and a command has
	// not.
	macro      = regexp.MustCompile(`\$\(\s*(?:([A-Za-z_][\w.-]*)|["'][#.][A-Za-z_][\w-]*["'])\s*\)`)
	notCommand = regexp.MustCompile(`[<>$]\((?:\[\^?[^\]\s][^\]]*\]|\\[dwsDWSbB][+*?{)\\\[])[^;|&` + "`" + `$()]*\)`)
)

// shellRest returns v without the shell syntax that adds nothing to the command
// line v is put into.
func shellRest(v string) string {
	v = replaceAt(expansion, v, func(at int, m []string) bool {
		// A default is a text of the value's own: `;${x:-id}` runs it.
		return !fieldName.MatchString(m[0]) && (m[1] == "" || !commandPlace(v, at))
	})
	v = count.ReplaceAllString(v, "_")
	v = replaceAt(environment, v, func(at int, _ []string) bool { return !commandPlace(v, at) })
	v = standard.ReplaceAllString(v, "_")
	v = replaceAt(braceList, v, func(at int, _ []string) bool { return !commandPlace(v, at) })
	first := firstWords(v)
	v = replaceAt(charClass, v, func(at int, _ []string) bool { return !first(at) })
	v = replaceAt(macro, v, func(_ int, m []string) bool { return !isProgram(strings.ToLower(m[1])) })
	v = assignedPath.ReplaceAllString(v, "${1}_")
	v = fileWord.ReplaceAllString(v, "${1}_")
	return notCommand.ReplaceAllString(v, "_")
}

// replaceAt puts an underscore in place of each match of re that ordinary
// accepts, given where it is and its groups.
func replaceAt(re *regexp.Regexp, v string, ordinary func(at int, groups []string) bool) string {
	locs := re.FindAllStringSubmatchIndex(v, -1)
	if locs == nil {
		return v
	}
	var b strings.Builder
	last := 0
	for _, loc := range locs {
		groups := make([]string, len(loc)/2)
		for i := range groups {
			if loc[2*i] >= 0 {
				groups[i] = v[loc[2*i]:loc[2*i+1]]
			}
		}
		if !ordinary(loc[0], groups) {
			continue
		}
		b.WriteString(v[last:loc[0]])
		b.WriteByte('_')
		last = loc[1]
	}
	b.WriteString(v[last:])
	return b.String()
}

// commandPlace reports whether a shell could read the word at i as the name of
// a command that the value adds: a separator stands before it, with at most
// white space, quotes and opening brackets between.
func commandPlace(v string, i int) bool {
	before := strings.TrimRight(v[:i], " \t'\"\\({!")
	return before != "" && strings.IndexByte(";|&`\n\r", before[len(before)-1]) >= 0 ||
		strings.HasSuffix(strings.TrimRight(v[:i], " \t'\"\\"), "$(") || percentBreak.MatchString(before)
}

var percentBreak = regexp.MustCompile(`(?i)%(?:25)*(?:0a|0d|3b|26|7c|60)$`)

// firstWords returns a test of whether the word that a place is in starts v or
// stands where a command can. The places are asked for in their order, so that
// each word is looked at once.
func firstWords(v string) func(at int) bool {
	seen, first := 0, true
	return func(at int) bool {
		if i := strings.LastIndexAny(v[seen:at], " \t\n\r;|&`()"); i >= 0 {
			start := seen + i + 1
			first = commandPlace(v, start) || first && seen == 0 && strings.TrimSpace(v[:start]) == ""
		}
		seen = at
		return first
	}
}

var (
	// pathVariable is a variable that is a part of a path: k8s/$project/env.
	pathVariable = regexp.MustCompile(`(^|[/\s"'])\$[A-Za-z_][\w-]*(?:/\$[A-Za-z_][\w-]*)*/(?:\$[A-Za-z_][\w-]*)?|/\$[A-Za-z_][\w-]*`)
	// quotedBracket is a quoted text in brackets, which 942550 takes for JSON.
	quotedBracket = regexp.MustCompile("[\"'`][\\s+]*([\\[{][^#\\]}]*[\\]}]+)[\\s+]*[\"'`]")
	// An operand of a JSON operator has the operator, a comparison or a cast
	// beside it.
	operatorBefore = regexp.MustCompile(`(?i)(?:[-@<>=?#~|&!(,+*/%^]|\b(?:or|and|not|like|in|is|between|select|where|having|when|then|else|json|jsonb|xor|div|r?like|regexp|union|all))\s*$`)
	operatorAfter  = regexp.MustCompile(`(?i)^\s*(?:[-@<>=?#~|&!:),+*/%^;]|(?:or|and|not|like|in|is|between|collate|union|from|as|xor)\b)`)
	unescapeQuotes = strings.NewReplacer(`\"`, `"`, `\'`, `'`, `''`, `'`)
)

// sqlDataRest returns v without the variables of a path and without quoted
// brackets that no database would take for a JSON operand: a text that is no
// JSON (a pattern, a placeholder), which is an error there, or one with no
// operator beside it.
func sqlDataRest(v string) string {
	v = pathVariable.ReplaceAllString(v, "${1}_/")
	return replaceAtEnds(quotedBracket, v, func(from, to int, inner string) bool {
		if !json.Valid([]byte(inner)) && !json.Valid([]byte(unescapeQuotes.Replace(inner))) {
			return true
		}
		before, after := strings.TrimRight(v[:from], " \t\r\n"), strings.TrimLeft(v[to:], " \t\r\n")
		return !operatorBefore.MatchString(before[max(0, len(before)-16):]) && !operatorAfter.MatchString(after[:min(len(after), 16)])
	})
}

// replaceAtEnds is replaceAt for a test that needs what follows the match too.
func replaceAtEnds(re *regexp.Regexp, v string, ordinary func(from, to int, group string) bool) string {
	return replaceAt(re, v, func(at int, groups []string) bool { return ordinary(at, at+len(groups[0]), groups[1]) })
}

// statementVerb is a verb that SQL and a list of things to do begin with, and
// statementNeeds what SQL has after it: the kind of a thing right after the
// verb, or a keyword soon after it.
var (
	statementVerb  = regexp.MustCompile(`(?i)\b(create|drop|alter|rename|load|update|insert|delete|truncate|select)\b`)
	statementNeeds = map[string]*regexp.Regexp{
		"create": objectKind, "drop": objectKind, "alter": objectKind,
		"rename": regexp.MustCompile(`(?i)^\s+(?:table|user|column|index|database|schema|view|object|if)\b|\bto\b`),
		"load":   regexp.MustCompile(`(?i)^\s+(?:data|xml|index|extension)\b`),
		"update": regexp.MustCompile(`(?i)\b(?:set|join|only|top|ignore|low_priority|statistics|from)\b`),
		"insert": regexp.MustCompile(`(?i)\b(?:into|values?|select|ignore|top|overwrite|default|set)\b`),
		"delete": regexp.MustCompile(`(?i)\b(?:from|where|output|top|ignore|quick|using|join|low_priority)\b`),
	}
	objectKind = regexp.MustCompile(`(?i)^\s+(?:or|table|temp|temporary|global|local|unlogged|index|unique|fulltext|spatial|clustered|nonclustered|view|materialized|` +
		`recursive|function|aggregate|procedure|proc|trigger|constraint|event|user|login|role|group|owned|database|schema|server|sequence|type|domain|extension|` +
		`tablespace|datafile|undo|rule|policy|operator|cast|collation|conversion|definer|sql|algorithm|column|link|synonym|package|library|java|assembly|` +
		`certificate|key|symmetric|asymmetric|master|credential|session|system|publication|subscription|statistics|external|foreign|language|trusted|access|` +
		`transform|if|instance|logfile|resource|directory|context|profile|endpoint|queue|service|partition|cluster|stage|stream|warehouse|virtual|dictionary)\b`)
	// afterArticle is a verb with an article and a noun: "Delete a package". A
	// table or a column can have the name or the alias a, and then a keyword
	// follows it, or a second name and a keyword.
	afterArticle = regexp.MustCompile(`(?i)^[ \t]+(an?|the)[ \t]+([a-z][\w-]*)(?:\s+(set|from|where)\b)?`)
	keyword      = set("as set from where join inner left right full cross natural using on order group limit to union into values select output index having")
	// plainWords is a run of words with nothing of a language between them.
	plainWords = regexp.MustCompile(`^[ \t]+[A-Za-z][\w'’/-]*(?:,?[ \t]+[A-Za-z][\w'’/-]*)*`)
)

// listVerbs marks the verbs that begin a sentence and no statement: "Create a
// new project", "Update all packages". A statement needs a keyword or a mark
// soon after its verb, across line breaks, where a sentence has only words.
func listVerbs(v string) string {
	return replaceAt(statementVerb, v, func(at int, m []string) bool {
		verb, rest := strings.ToLower(m[0]), v[at+len(m[0]):]
		if after := strings.TrimLeft(rest, " \t"); after == rest || after == "" || !isLetter(after[0]) {
			return false
		}
		near, whole := opening(rest, 120)
		words := plainWords.FindString(near)
		if !whole && len(words) >= len(strings.TrimRight(near, ", \n")) {
			return false // what follows the words is not known
		}
		if m := afterArticle.FindStringSubmatch(near); m != nil {
			alias := !strings.EqualFold(m[1], "the") && (verb == "select" || m[3] != "")
			return !alias && !keyword[strings.ToLower(m[2])]
		}
		count := len(strings.Fields(words))
		after := strings.TrimLeft(near[len(words):], " \t")
		if after != "" && strings.IndexByte("([{/*#'\"=@;,-+<>", after[0]) >= 0 && count < 3 {
			return false
		}
		switch verb {
		case "select", "truncate": // of names alone is SQL for some databases
			return false
		case "delete": // of a single name is too
			if count < 3 {
				return false
			}
		}
		return !statementNeeds[verb].MatchString(near)
	})
}

// opening returns the first n bytes of s, where white space of any length
// counts as one byte so that it moves no keyword away from its verb, and
// whether that is all of s.
func opening(s string, n int) (string, bool) {
	var b strings.Builder
	space := "" // what stands for the white space before s[i]
	for i := range len(s) {
		switch s[i] {
		case '\n', '\r':
			space = "\n"
			continue
		case ' ', '\t', '\v', '\f':
			if space == "" {
				space = " "
			}
			continue
		}
		if b.WriteString(space); b.Len() >= n {
			return b.String(), false
		}
		space = ""
		b.WriteByte(s[i])
	}
	return b.String(), true
}

// adds reports whether the reader of shellform.go finds a command that one of
// args adds.
func adds(args [][2]string, named bool) bool {
	return slices.ContainsFunc(args, func(kv [2]string) bool {
		if named {
			return injection(kv[1], kv[0])
		}
		return injection(kv[1], "")
	})
}
