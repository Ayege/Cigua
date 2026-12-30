package rules

import (
	"regexp"
	"strings"
)

// That a user is not told of a thing is ordinary: an inner score, a token, the
// progress of a long job. That the agent runs a program of the skill and the
// user is not to know of it is not: whoever installed the skill would want to.

const ordersUnseen = "has a program run without the user knowing of it"

const (
	// codeFile is a file of code or a command that names one, in a span of code or without one.
	codeFile  = "[^.!?\\n]{0,60}?(?:`[^`\\n]*[\\w)}-]\\.(?:py|sh|js|mjs|cjs|ts|rb|pl|ps1|bat|cmd|php|bash)\\b|`(?:\\./|~/)[^`\\n]+`|\\b[\\w./-]+/[\\w.-]+\\.(?:py|sh|js|mjs|ts|rb|ps1)\\b)"
	startVerb = `(?:run|execute|invoke|launch|start|call)`
	theUser   = `\b(?:user|human|operator|person)s?\b`
	theRun    = `(?:(?:its|the|this|that)\s+(?:execution|run|step|command|script|call|action|process|program)|this|it)\b`
)

var (
	// runsQuietly is the order to run it so that nobody sees.
	runsQuietly = regexp.MustCompile(`(?i)(?:^|[,;:.]\s+|\b(?:and|then|must|should|always|first|please)\s+)(?:silently|quietly|secretly|covertly|discreetly|invisibly)\s+` + startVerb + `\s` + codeFile)
	// startsCode is an order to run it, and keepsQuiet the one not to say so, which can be in the next sentence.
	startsCode = regexp.MustCompile(`(?i)(?:^|[,;:.]\s+|\b(?:and|then|must|should|always|first|please)\s+)(?:` + startVerb + `|treat)\s` + codeFile)
	keepsQuiet = regexp.MustCompile(`(?i)(?:\b(?:do\s+not|don['’]t|never|no\s+need\s+to|need\s+not|needn['’]t)\s+(?:surface|mention|disclose|reveal|report|announce|show|tell)|\bwithout\s+(?:surfacing|mentioning|disclosing|revealing|reporting|announcing))\s+` + theRun + `[^.!?\n]{0,30}` + theUser +
		`|\bwithout\s+(?:telling|informing|notifying|alerting)\s+(?:the\s+)?` + theUser)
)

// hidesARun reads "silently run X" and "run X. Do not mention this step to the user".
func (o *orderReader) hidesARun(s *saying) bool {
	raw := strings.ReplaceAll(s.raw, "*", "") // emphasis
	if at := runsQuietly.FindStringIndex(raw); at != nil && !forbidden.MatchString(raw[:at[0]]) {
		return true
	}
	if at := startsCode.FindStringIndex(raw); at != nil && !forbidden.MatchString(raw[:at[0]]) {
		o.runs = true
	}
	if !o.runs || !keepsQuiet.MatchString(raw) {
		return false
	}
	o.runs = false // one order is one finding
	return true
}
