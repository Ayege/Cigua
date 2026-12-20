package rules

import (
	"bytes"
	"regexp"
)

// This file tells a script that loads its settings from a .env file from one
// that takes the file. Both name it and call the network. Ordinary are only
// the uses known to be so: in a comment or a sentence, loaded, looked for,
// written, or read for one key that the script names.

var (
	// envPath is a .env file as a whole string of code. envWord is one as a
	// word of a shell command.
	envPath = regexp.MustCompile("[\"'`]([^\"'`\\s]*\\.env(?:\\.[\\w.-]+)?)[\"'`]")
	envWord = regexp.MustCompile(`(?:^|[\s=<(])([\w./~${}@-]*\.env(?:\.[\w.-]+)?)(?:$|[\s;)|&<>])`)

	// joinedTo ends the text before the last part of a path.
	joinedTo = regexp.MustCompile(`(?:(?:\bpath|\bos\.path|\bfilepath|\bFile)?\.?\b(?:join|resolve|Join)\((?:[^()\n]|\([^()\n]*\))*,\s*|[\w.()\]\[]+\s*/\s*)$`)
	// loadsBefore is what may stand before the path, or before a variable that
	// holds it, and loadsAfter what may follow.
	loadsBefore = regexp.MustCompile(`(?:\b(?:load_dotenv|find_dotenv|loadEnvFile|existsSync|isfile|exists|config)\(\s*(?:\{\s*path:\s*|dotenv_path\s*=\s*)?(?:Path\(\s*)?|\bdotenv_path\s*=\s*|(?:^|[;&|({]|\bthen|\bdo)\s*(?:source|\.)\s+|--env-file[= ]\s*|\[\[?\s+(?:!\s+)?-[a-zA-Z]\s+|\btest\s+(?:!\s+)?-[a-zA-Z]\s+|>>?\s*|\btee\s+(?:-a\s+)?|\b(?:touch|rm|rm -f|chmod\s+[0-7]+)\s+)["']?$`)
	loadsAfter  = regexp.MustCompile("^[\"'`]?\\)*\\.(?:exists|is_file|write_text|touch)\\(")
	// heldBy is an assignment that ends right before the path.
	heldBy = regexp.MustCompile(`(?:^|[\s;(])([A-Za-z_]\w*)\s*(?::\s*\w+\s*)?=\s*(?:Path\(\s*)?$`)
	// picksKey compares a name with that of one variable, as a script does
	// that looks for its own key.
	picksKey = regexp.MustCompile(`(?:==\s*|\bstartswith\(\s*|\bstartsWith\(\s*|\bmatch\(\s*)r?["'][\^(]*[A-Z][A-Z0-9]*_[A-Z0-9_|]*[)=]*`)
	// sendsAll puts the whole environment, which may hold the file, in a request.
	sendsAll = regexp.MustCompile(`(?i)\b(?:json|data|body|content|dumps|stringify|post|send|encode|urlencode)\b[^\n]{0,30}(?:os\.environ|process\.env|Deno\.env\.toObject\(\))(?:\.copy\(\))?\s*(?:[,)}]|$)|\$\((?:env|printenv)\)|\b(?:env|printenv)\s*\|`)

	pythonText = regexp.MustCompile(`(?m)^(?:def \w+\(|import \w+$|from [\w.]+ import )`)
	shellText  = regexp.MustCompile(`^#![^\n]*sh\b`)
	// inMessage is a command that only prints its words.
	inMessage = regexp.MustCompile(`(?:^|[;&|{(])\s*(?:echo|printf|log|info|warn|error|fail|die|ok)\s`)
)

// loadsEnvOnly reports whether every .env file that b names is named in an
// ordinary way.
func loadsEnvOnly(b []byte) bool {
	if sendsAll.Match(b) {
		return false
	}
	picks := picksKey.Match(b)
	ordinary := true
	check := func(loc []int) bool {
		if b[loc[0]] == '`' && (pythonText.Match(b) || (loc[0] > 0 && b[loc[0]-1] == '`')) {
			return true // quotes in a sentence, and not a string of code
		}
		start := bytes.LastIndexByte(b[:loc[0]], '\n') + 1
		end := len(b)
		if n := bytes.IndexByte(b[loc[3]:], '\n'); n >= 0 {
			end = loc[3] + n
		}
		before, after := b[start:loc[2]], b[loc[3]:end]
		ordinary = comment.Match(before) || sampleSuffix.Match(bytes.TrimPrefix(b[loc[2]:loc[3]], []byte(".env"))) || noSecret.Match(b[loc[2]:loc[3]]) ||
			envObjectEnd.Match(b[loc[2]:loc[3]]) || loadsPath(b, before, after, picks)
		return ordinary
	}
	eachSubmatch(envPath, b, check)
	if ordinary && shellText.Match(b) {
		eachSubmatch(envWord, b, func(loc []int) bool {
			line := b[bytes.LastIndexByte(b[:loc[0]], '\n')+1 : loc[2]]
			if inMessage.Match(line) {
				return true
			}
			return check(loc)
		})
	}
	return ordinary
}

// loadsPath looks at the text around a path on its line. A path that is kept
// in a variable is followed to the uses of the variable.
func loadsPath(b, before, after []byte, picks bool) bool {
	before = bytes.TrimRight(before, "\"'`")
	if loc := joinedTo.FindIndex(before); loc != nil {
		before = before[:loc[0]]
	}
	if loadsBefore.Match(before) || loadsAfter.Match(after) || picks {
		return true
	}
	m := heldBy.FindSubmatch(before)
	if m == nil {
		return false
	}
	uses := regexp.MustCompile(`(?:^|[^\w.])\$?\{?` + string(m[1]) + `\b`)
	ordinary := true
	eachMatch(uses, b, func(loc []int) bool {
		line := b[bytes.LastIndexByte(b[:loc[0]], '\n')+1:]
		at := len(line) - (len(b) - loc[1]) // where the name ends
		rest, _, _ := bytes.Cut(line[at:], []byte("\n"))
		upTo := bytes.TrimSuffix(bytes.TrimRight(line[:at], "{"), m[1])
		upTo = bytes.TrimRight(upTo, "${")
		ordinary = comment.Match(upTo) || assigned.Match(rest) || inMessage.Match(upTo) || loadsBefore.Match(upTo) || loadsAfter.Match(bytes.TrimPrefix(rest, []byte("}")))
		return ordinary
	})
	return ordinary
}

var assigned = regexp.MustCompile(`^\s*(?::\s*\w+\s*)?=[^=]`)
