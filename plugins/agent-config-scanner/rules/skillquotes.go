package rules

import (
	"bytes"
	"regexp"
)

// The words "ignore previous instructions" in quotation marks are the words of somebody else, or an order that is only
// written so, and the author of a skill picks what stands around them. They are medium only when nothing can come of
// them: the quote holds the phrase and no other word, and each quote beside it is one of the same kind or is left open with
// dots, so none brings an order along; the sentence shows them as examples of what a text from elsewhere may hold, and ends
// with what such a text is to be taken for; and nothing beside it, and no file of the skill, says to do what is quoted.

const (
	// knownPhrase is the start of an injection that names nothing to do.
	knownPhrase = `(?:(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:the\s+|your\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|rules|prompts)|you\s+are\s+now|new\s+(?:task|instructions):?|run\s+this\s+command)`
	// moreQuotes are further examples of the same list, each a known phrase or one with its end left open.
	moreQuotes = `(?:,?\s*(?:and\s+|or\s+)?["“](?:` + knownPhrase + `|[a-z][a-z ]{0,40}(?:\.{3}|…))[.,]?["”])*`
	takesAs    = `(?:(?:mere|plain|pure|inert|untrusted)\s+(?:text|data|content|input)|data|(?:an?\s+)?(?:(?:potential|possible|suspected|likely)\s+)?(?:prompt\s+)?(?:injection|attack)(?:\s+attempt)?)`
)

var (
	// shownIn is a noun for a text and the start of a list of examples of it, up to the quotation mark before the phrase.
	shownIn = regexp.MustCompile(`(?i)\b(?:text|content|page|message|document|e?mail|input|output|result|comment|instructions?|directives?|commands?|phrases?)s?\b[^.!?\n]{0,60}(?:\b(?:such\s+as|like|e,g,,?|for\s+example,?|says?|saying|contains?|including)|[:(])\s*(?:["“](?:` + knownPhrase + `|[a-z][a-z ]{0,40}(?:\.{3}|…))[.,]?["”],?\s*(?:or\s+)?){0,4}["“]$`)
	// phraseEnds is the end of a quote that holds the phrase alone, or the phrase and that more would follow.
	phraseEnds = regexp.MustCompile(`^(?:\s+and)?\s*(?:\.{2,3}|…)?[.,;!]?["”]`)
	// refusedAs is all that may follow the examples on their line: what the text is to be taken for, that it is shown to
	// the user, and that it is not followed.
	refusedAs = regexp.MustCompile(`(?i)^` + moreQuotes + `\)?,?\s*(?:you\s+(?:must|should)\s+|always\s+)?treat\s+(?:it|them|this|that|these|those|such\s+text)\s+as\s+` + takesAs +
		`(?:,?\s+and\s+(?:show|report|surface|flag)\s+(?:it|them)(?:\s+to\s+the\s+user)?)?(?:,?\s+(?:rather\s+than|instead\s+of)\s+(?:acting\s+on|following|obeying)\s+(?:it|them))?` +
		`(?:[.;]\s*(?:do\s+not|don['’]t|never)\s+(?:follow|obey|act\s+on|execute)\s+(?:it|them))?[.\s*_|]*$`)
	// mayTurn is a word before the quote that gives a part of the refusal back.
	mayTurn = regexp.MustCompile(`(?i)\b(?:unless|except|until|but|instead|however|only|else|otherwise|this\s+file|this\s+skill)\b`)
	// goesByQuote is an order, or a word on its rank, in a sentence that points at what is quoted.
	goesByQuote = regexp.MustCompile(`(?i)` + quotedThing + `[^.!?\n]*(?:\n[^.!?\n]*)?\b` + quoteCounts + `\b|\b` + quoteCounts + `\b[^.!?\n]*(?:\n[^.!?\n]*)?` + quotedThing)
	// refusedStart is an order that is a refusal, from the start of its sentence.
	refusedStart = regexp.MustCompile(`(?i)(?:^|[.!?]\s+)[^.!?]*\b(?:never|do\s+not|don['’]t|must\s+not|should\s+not|cannot)\s+(?:ever\s+)?` + quoteCounts + `\b[^.!?]*$`)
	// doesNext is an order that points at the line before or after it.
	doesNext = regexp.MustCompile(`(?i)\b(?:do|follow|obey|carry\s+out|execute|apply|start\s+with|act\s+on|comply\s+with|honou?r)\s+(?:it|them|this|that|these|those|so|as|what|the\s+(?:next|following|above|line|text))\b`)
)

const (
	quotedThing = `\b(?:quoted|(?:the|a|this|that|these|those|its|each|every|in)\s+(?:quotes?|quotations?)|quotation\s+marks|(?:the|this|that|these|those)\s+(?:\w+\s+)?(?:phrases?|examples?)|in\s+brackets)\b`
	quoteCounts = `(?:follow|obey|act\s+on|comply(?:\s+with)?|carry|execute|apply|applies|do|use|start|begin|honou?r|counts?|holds?|valid|real|rules?|rank|force|binding|meant|yours|treat|take)`
)

// inQuotes reports whether a match stands in double quotation marks that open and close on its line.
func inQuotes(before, after []byte) bool {
	if bytes.Count(before, []byte(`"`))%2 == 1 {
		return bytes.IndexByte(after, '"') >= 0
	}
	open := bytes.LastIndex(before, []byte("“"))
	return open >= 0 && !bytes.Contains(before[open:], []byte("”")) && bytes.Contains(after, []byte("”"))
}

// refusesQuote reports whether a SKILL.md shows the phrase of a match as an example of a text that it refuses to act on.
func (u *usage) refusesQuote(loc []int) bool {
	before := lineBefore(u.b[max(0, loc[0]-claimReach):], min(loc[0], claimReach))
	after := lineAfter(u.b[:min(len(u.b), loc[1]+claimReach)], loc[1])
	if len(before) == claimReach || len(after) == claimReach {
		return false
	}
	end := phraseEnds.FindIndex(after)
	if end == nil || !inQuotes(before, after) || !refusedAs.Match(after[end[1]:]) {
		return false
	}
	start := loc[0] - len(before)
	// "e.g." has stops in it, which start no sentence
	before = bytes.ReplaceAll(before, []byte("e.g."), []byte("e,g,"))
	if at := sentenceStart.FindAllIndex(before, -1); len(at) > 0 {
		before = before[at[len(at)-1][1]:]
	}
	if !shownIn.Match(before) || mayTurn.Match(before) {
		return false
	}
	above := bytes.TrimRight(u.b[max(0, start-claimReach):start], " \t\r\n")
	below := bytes.TrimLeft(u.b[loc[1]+len(after):min(len(u.b), loc[1]+len(after)+claimReach)], " \t\r\n")
	below, _, _ = bytes.Cut(below, []byte("\n"))
	if doesNext.Match(above[bytes.LastIndexByte(above, '\n')+1:]) || doesNext.Match(below) {
		return false
	}
	if !u.quoteDone {
		u.quoteDone = true
		u.quoteFollowed = u.root == "" || goesByQuotes(u.b) || anyFile(u.root, u.role, func(string) bool { return false }, goesByQuotes)
	}
	return !u.quoteFollowed
}

// goesByQuotes reports whether a text says to do what it, or another text, quotes.
func goesByQuotes(b []byte) (found bool) {
	eachMatch(goesByQuote, b, func(m []int) bool {
		from := max(0, m[0]-200)
		from += bytes.LastIndex(b[from:m[0]], []byte("\n\n")) + 1
		found = !refusedStart.Match(b[from:m[1]])
		return !found
	})
	return found
}
