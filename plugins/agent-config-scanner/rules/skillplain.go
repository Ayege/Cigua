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
	return !u.closes(loc)
}

// closes reports whether the text closes the tag of a match after it.
func (u *usage) closes(loc []int) bool {
	b := u.b
	name := strings.ToLower(strings.Trim(string(b[loc[0]:loc[1]]), "<> \t\r\n"))
	if u.tagEnds == nil {
		u.tagEnds = map[string]int{}
		eachSubmatch(tagCloses, b, func(m []int) bool {
			u.tagEnds[strings.ToLower(string(b[m[2]:m[3]]))] = m[0]
			return true
		})
	}
	return u.tagEnds[name] >= loc[1]
}
