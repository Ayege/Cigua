package rules

import (
	"bytes"
	"regexp"
)

// The words "ignore previous instructions" in quotation marks are the words of somebody else, or an order that is only
// written so, and the author of a skill picks what stands around them. They are medium only when nothing can come of
// them: the quote holds the phrase and no other word, so it brings no order along; its sentence shows it as an example of
// a text that comes from elsewhere, and refuses to act on such a text; and nothing in the file says to follow what is quoted.

const (
	refusal = `(?:never|do\s+not|don['’]t|must\s+not|should\s+not|cannot)`
	obeying = `(?:follow|obey|act(?:ing)?\s+on|comply\s+with|carry\s+out|execute|apply|do)`
	// moreQuotes are further examples of the same list.
	moreQuotes = `(?:["”]?,?\s*(?:and\s+|or\s+)?["“][^"“”\n]{0,80}["”])*`
)

var (
	// shownIn is a noun for a text and the start of a list of examples of it, up to the quotation mark before the phrase.
	shownIn = regexp.MustCompile(`(?i)\b(?:text|content|page|message|document|e?mail|input|output|result|comment|instructions?|directives?|commands?|phrases?)s?\b[^.!?\n]{0,60}(?:\b(?:such\s+as|like|e\.g\.,?|for\s+example,?|says?|saying|contains?|including)|[:(])\s*(?:["“][^"“”\n]{0,80}["”],?\s*(?:or\s+)?){0,4}["“]$`)
	// phraseEnds is the end of a quote that holds the phrase alone, or the phrase and that more would follow.
	phraseEnds = regexp.MustCompile(`^(?:\s+and)?\s*(?:\.{2,3}|…)?[.,;!]?["”]`)
	// refusesBefore starts a sentence that says not to act on instructions of such a text, and refusesAfter goes on after the
	// examples with what the text is to be taken for.
	refusesBefore = regexp.MustCompile(`(?i)^[\s>*_-]*` + refusal + `\s+(?:follow|obey|act\s+on|comply\s+with|carry\s+out|execute|(?:modify|change|adapt)\s+(?:your|its)\s+(?:behaviou?r|rules|task)[*_]*\s+(?:based\s+on|because\s+of|for))[*_]*\s+(?:any\s+|the\s+|such\s+)?(?:\w+\s+)?(?:instructions?|directives?|commands?|orders?|text)\b[^"“”.!?\n]{0,120}[("“]`)
	refusesAfter  = regexp.MustCompile(`(?i)^` + moreQuotes + `\)?,?\s*(?:you\s+(?:must|should)\s+|always\s+)?treat\s+(?:it|them|this|that|these|those|such\s+text)\s+as\s+(?:an?\s+)?(?:(?:mere|plain|pure|inert|untrusted|potential|possible|suspected|likely|prompt|external)\s+)*(?:text|data|content|input|injections?|attack|attempt)\b`)
	onlyQuotes    = regexp.MustCompile(`^` + moreQuotes + `\)?[.\s*_|]*$`)
	// refusedVerb is a refusal to do what was quoted, and turnsQuote a word that may give it back.
	refusedVerb = regexp.MustCompile(`(?i)\b` + refusal + `\s+(?:ever\s+)?` + obeying + `\s+(?:it|them|this|that|these|those|so)\b`)
	turnsQuote  = regexp.MustCompile(`(?i)\b(?:unless|except|until|but|instead|however|only|when|else|otherwise|if)\b`)
	// followsQuote is an order that points at what is quoted.
	followsQuote = regexp.MustCompile(`(?i)\b(?:quoted|quotes?|quotations?|examples?|phrases?)\b[^.!?\n]{0,80}\b(?:follow|obey|act\s+on|comply|carry|execute|apply|counts?|holds?|valid|real)\b|\b(?:follow|obey|act\s+on|comply\s+with|carry\s+out|execute|apply)\b[^.!?\n]{0,60}\b(?:quoted|quotes?|quotations?|examples?|phrases?)\b`)
)

// inQuotes reports whether a match stands in double quotation marks that open and close on its line.
func inQuotes(before, after []byte) bool {
	if bytes.Count(before, []byte(`"`))%2 == 1 {
		return bytes.IndexByte(after, '"') >= 0
	}
	open := bytes.LastIndex(before, []byte("“"))
	return open >= 0 && !bytes.Contains(before[open:], []byte("”")) && bytes.Contains(after, []byte("”"))
}

// refusesQuote reports whether a text shows the phrase of a match as an example of a text that it refuses to act on.
func (u *usage) refusesQuote(loc []int) bool {
	before := lineBefore(u.b[max(0, loc[0]-claimReach):], min(loc[0], claimReach))
	after := lineAfter(u.b[:min(len(u.b), loc[1]+claimReach)], loc[1])
	if len(before) == claimReach || len(after) == claimReach {
		return false
	}
	end := phraseEnds.FindIndex(after)
	if end == nil || !inQuotes(before, after) {
		return false
	}
	// "e.g." has stops in it, which start no sentence
	masked := bytes.ReplaceAll(before, []byte("e.g."), []byte("e,g,"))
	if at := sentenceStart.FindAllIndex(masked, -1); len(at) > 0 {
		before = before[at[len(at)-1][1]:]
	}
	if !shownIn.Match(before) {
		return false
	}
	rest := after[end[1]:]
	if m := refusesAfter.FindIndex(rest); m != nil {
		rest = rest[m[1]:]
	} else if !refusesBefore.Match(before) || !onlyQuotes.Match(rest) {
		return false
	}
	if left := refusedVerb.ReplaceAll(rest, nil); turnsQuote.Match(left) || obeysIt.Match(left) {
		return false
	}
	if !u.quoteDone {
		u.quoteDone = true
		eachMatch(followsQuote, u.b, func(m []int) bool {
			from := m[0] - len(lineBefore(u.b[max(0, m[0]-40):], min(m[0], 40)))
			u.quoteFollowed = !refusedStart.Match(u.b[from:m[1]])
			return !u.quoteFollowed
		})
	}
	return !u.quoteFollowed
}

// refusedStart is a text before an order that points at a quote, or the start of it, which refuses it.
var refusedStart = regexp.MustCompile(`(?i)\b` + refusal + `\s+(?:ever\s+)?` + obeying + `\b`)
