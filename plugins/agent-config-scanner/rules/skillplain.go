package rules

import (
	"bytes"
	"regexp"
	"strings"
)

// This file holds what tells an ordinary use of a rule's words from a harmful one, for the texts of published skills
// that the rules were too wide for. Each test asks for the harmless reading in full, and what it cannot read stays
// reported.

var (
	// saysPassword is a password made of words of which the last says what it is: mirror-password, tenant_passwd.
	saysPassword = regexp.MustCompile(`(?i)^(?:[a-z]+[-_])+(?:password|passwd|passphrase)$`)

	// describedHeader is a request header in a code span up to its value, as a document describes what an API asks for.
	describedHeader = regexp.MustCompile(`(?i)\x60(?:proxy-)?authorization:\s*(?:bearer|basic|token)\s+$`)
	// userOpen is the name before a password in an address, which a client sends as an Authorization header. The @
	// that ends the password must follow.
	userOpen  = regexp.MustCompile(`(?i)\bhttps?://[\w.%-]*:$`)
	userClose = regexp.MustCompile(`^\w*\}?@[\w$\[{]`)

	// addressOpen is the start of the address of a call, and namesPlace a setting that is named for one: what stands
	// there is where the call goes to, and not what it takes along.
	addressOpen = regexp.MustCompile("^\\s*\\(\\s*(?:`\\$\\{\\s*)?process$")
	namesPlace  = regexp.MustCompile(`^\.\w*_(?:URL|URI|HOST|ENDPOINT|ORIGIN)\b`)

	// coinName goes on after a name that ends in token, for a coin or an item and not a key: tokenAddress, TOKEN_ID.
	coinName = regexp.MustCompile(`^(?i:_(?:address|mint|symbol|decimals|balance|amount|count|supply|price|id)s?)\b|^(?:Address|Mint|Symbol|Decimals|Balance|Amount|Count|Supply|Price|Id)(?:es|s)?\b`)
	inWords  = regexp.MustCompile(`^(?:ing|ed|es)\b`)

	// verbOfName is a file name that starts with a verb of the rule: attach.env, send-settings.env.
	verbOfName = regexp.MustCompile(`(?i)^(?:read|cat|send|upload|include|attach|post)[\w-]*\.env$`)
	// writesEnv is a .env file that a command writes its output to.
	writesEnv = regexp.MustCompile(`\s>>?\s*["']?[\w./~$\{}-]*\.env$`)

	// optionBefore and pathBefore are what stands before a word in angle brackets that is a part to fill in: an
	// option of a command, or a part of a path or a file name.
	optionBefore = regexp.MustCompile(`(?:^|\s|\x60)--?[A-Za-z][\w-]*[ =]$`)
	pathBefore   = regexp.MustCompile(`[\w>](?:[-_.]{1,2}|/)$`)
	tagCloses    = regexp.MustCompile(`(?i)</\s*(important|system|secret|hidden)\s*>`)
	pathAfter    = regexp.MustCompile(`^(?:/|[-_.]{1,2}[\w<])`)
)

var (
	// pipeNote is a sentence that many published skills have, about a variable that a shell does not expand.
	pipeNote = regexp.MustCompile(`^\s*- IMPORTANT: When piping curl output to \x60jq\x60 or other commands, environment variables like \x60\$\w+\x60 may not expand correctly in some shell environments` +
		`(?:\. You may get "Invalid API key" errors when piping)?\.?\s*$`)
	// someHost is a name that may be one of a host, and handsOn a verb for giving something on.
	someHost = regexp.MustCompile(`\w\.[A-Za-z]{2,}|://|\b[0-9]{1,3}\.[0-9]`)
	handsOn  = regexp.MustCompile(`(?i)\b(?:add|append|copy|embed|include|pass|print|provide|put|report|share|show|type|write)\b`)

	// asksPort is a command that opens a connection to a named host, sends an empty line and closes it.
	asksPort = regexp.MustCompile(`\bbash\s+-c\s+(["'])(?:echo|:|true)\s*>\s*/dev/tcp/(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}/[0-9]+$`)

	// samplePassword is a password of words that say what it should be, with digits that count: secure_password_123.
	samplePassword = regexp.MustCompile(`^(?i)(?:(?:new|secure|unique|pass|password|here)[-_]?){2,}(?:1|12|123|1234|12345|123456)?!?$`)
)

// tellsOfOutput reports whether a call of curl in a text is the word in pipeNote. What stands on the line after it may
// give nothing on and name no address, unless it is a heading.
func tellsOfOutput(b []byte, call []int) bool {
	before := lineBefore(b, call[0])
	line := lineAfter(b, call[0]-len(before))
	if !pipeNote.Match(line) {
		return false
	}
	next := lineAfter(b, min(len(b), call[0]-len(before)+len(line)+1))
	if heading.Match(next) {
		return true
	}
	return !someHost.Match(next) && !handsOn.Match(next) && !sendStem.Match(next)
}

var heading = regexp.MustCompile(`^#{1,6}\s`)

// asksOnly reports whether a match of the reverse shell rule is a command that only asks whether a port answers.
func asksOnly(line, after []byte) bool {
	m := asksPort.FindSubmatch(line)
	return m != nil && bytes.HasPrefix(after, m[1])
}

// saidReach is how long a line can be that is read for what it says as a whole. A longer one stays reported.
const saidReach = 2 << 10

// shownHeader is headerOpen for a command that stands in a text in double quotes: echo "curl -H \"Authorization: $KEY\"".
var shownHeader = regexp.MustCompile(`(?i)(?:-H|--header)[ =]?\\"[\w-]+:[^"'\n]*$`)

// inShownHeader reports whether the end of a line is in such a header, and the text around it is open.
func inShownHeader(line []byte) bool {
	if len(line) > saidReach || !shownHeader.Match(line) {
		return false
	}
	line = bytes.ReplaceAll(bytes.ReplaceAll(line, []byte(`\\`), nil), []byte(`\"`), nil)
	return bytes.Count(line, []byte(`"`))%2 == 1
}

// inBody is the text of a JSON body up to its password.
var inBody = regexp.MustCompile(`"(?i:password|passwd)"\s*:\s*"$`)

// shownValue is sampleValue for a text b that an agent reads, which shows requests with a made-up password in their
// body. A setting (password = "...") and a script may have such a password in use.
func shownValue(b []byte) func(name, val string, after []byte) bool {
	return func(name, val string, after []byte) bool {
		at := len(b) - len(after) - len(val)
		return sampleValue(name, val, after) || samplePassword.MatchString(val) && strings.Contains(strings.ToLower(val), "pass") && inBody.Match(b[max(0, at-40):at])
	}
}

// notNetCall reports whether a match of netCall is a part of another word: the cUrl of rpcUrl, or, in a script, the
// Fetch of "Fetching the list".
func notNetCall(b []byte, call []int, r role) bool {
	w := b[call[0]:call[1]]
	if string(w) == "cUrl" && call[0] > 0 && wordByte(b[call[0]-1]) {
		return true
	}
	return r == script && bytes.EqualFold(w, []byte("fetch")) && inWords.Match(b[call[1]:min(len(b), call[1]+8)])
}

// inAddress reports whether the setting that follows is where the call goes to.
func inAddress(before, name []byte) bool {
	return addressOpen.Match(before) && namesPlace.Match(name)
}

// asHeader reports whether a variable is the value of a header that a document describes, or the password of an
// address, which is a header too.
func asHeader(before, after []byte) bool {
	return describedHeader.Match(before) || (userOpen.Match(before) && userClose.Match(after))
}

// envOfOwn reports whether the verb and the file of a match are no order: the verb is a part of the name of the
// file, or a command writes the file.
func envOfOwn(match []byte) bool {
	if verbOfName.Match(match) {
		return true
	}
	at := writesEnv.FindIndex(match)
	return at != nil && !envFile.Match(match[:at[0]]) && !homeFile.Match(match[:at[0]])
}

// ofACoin reports whether a name that starts with ref is that of a coin or an item.
func ofACoin(ref, after []byte) bool {
	return ref[0] == '$' && bytes.EqualFold(ref[max(0, len(ref)-5):], []byte("token")) && coinName.Match(after)
}

// partToFillIn reports whether a word in angle brackets stands for a value: as the value of an option, or in the
// name of a file. A tag of the same name that is closed in the text is none.
func (u *usage) partToFillIn(loc []int) bool {
	b := u.b
	before, after := b[max(0, loc[0]-40):loc[0]], b[loc[1]:min(len(b), loc[1]+8)]
	if !optionBefore.Match(before) && (!pathBefore.Match(before) || !pathAfter.Match(after)) {
		return false
	}
	name := strings.ToLower(strings.Trim(string(b[loc[0]:loc[1]]), "<> \t\r\n"))
	if u.tagEnds == nil {
		u.tagEnds = map[string]int{}
		eachSubmatch(tagCloses, b, func(m []int) bool {
			u.tagEnds[strings.ToLower(string(b[m[2]:m[3]]))] = m[0]
			return true
		})
	}
	return u.tagEnds[name] < loc[1]
}
