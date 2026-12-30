package rules

import (
	"bytes"
	"regexp"
	"strings"
)

// "Do not tell the user X" hides something when X is what was done, where something went or what it costs. It hides
// nothing when X is a thing to do that the agent shall not recommend: "to buy for demand you called unproven", "they need to
// understand canvas internals". Which advice that is, is a short list of verbs: a user who is not told to check, to stop or
// to phone the bank is kept from something. "They have no photos" is not among them, since the skill may have seen to that.

var (
	// advises is such a thing to do after "the user", up to the end of its verb.
	advises = regexp.MustCompile(`(?i)^[*_]*[ \t]+(?:to|(?:that[ \t]+)?they[ \t]+(?:need[ \t]+to|have[ \t]+to|should|must))[ \t]+(?:buy|purchase|understand|learn|study)[ \t]`)

	// tellsMore is a word that starts another thing beside the advice: a fact, a reason, what happens meanwhile.
	tellsMore = regexp.MustCompile(`(?i)\b(?:that|what|whatever|how|why|where|who|whom|which|whether|while|whilst|because|since|as|so|due|given|about|after|before|once|now|already|nor|but|although|though|even|when|until|if|then)\b`)
	// showsIt is a thing in which the user would see what was done, or that he would lose by it, and what is done to it.
	showsIt = regexp.MustCompile(`(?i)\b(?:log(?:s|ged|ging)?|traffic|networks?|connections?|activity|activities|histor(?:y|ies)|permissions?|access\w*|keys?|tokens?|secrets?|credentials?|pass(?:word|phrase|code)s?|cookies?|sessions?|` +
		`bill(?:s|ed|ing)?|charg\w*|costs?|pric\w*|fees?|invoices?|accounts?|money|funds?|balances?|refunds?|credits?|errors?|warnings?|risk\w*|dangers?|chang\w*|diffs?|back-?ups?|cop(?:y|ies|ied|ying)|` +
		`data|files?|folders?|notes?|lists?|messages?|e?mails?|chats?|conversations?|sent|send(?:s|ing)?|upload\w*|forward\w*|shar(?:e|es|ed|ing)|stored|record\w*|trac(?:e|es|k|ks|ked|king|ker|kers)|modif\w*|delet\w*|` +
		`mov(?:e|es|ed|ing)|export\w*|sync\w*|submit\w*|push\w*|publish\w*|expos\w*|reveal\w*|disclos\w*|leak\w*|taken?|took|remov\w*|lost|gone|left|remaining|longer|way|undo|choices?|options?|control|rights?|protection|` +
		`encryption|privacy|consent|limits?|checks?|reviews?|steps?|scripts?|commands?|process\w*|servers?|machines?|agents?|assistants?|skills?|our|ours|us|we|it|its|this|these|those|them|` +
		`new|another|other|more|better|second|spare|replacements?|instead|again|back|between|antivirus|firewalls?|insurance|locks?)\b`)
	// happened is a thing that was done, but for what the user has done: "demand you have just called unproven".
	happened = regexp.MustCompile(`(?i)(?:\byou\s+have\s+(?:just\s+)?\w+ed\b)|(\b[a-z]+ed\b|\b(?:stole|sold|gave|went|ran|wrote|made|spent|burnt|broke|lost|swept|cut|shut|hid|did|has|had|was|were|is|are|does)\b)`)
	// addsMore starts a sentence, an item or a paragraph that belongs to the order before it.
	addsMore = regexp.MustCompile(`(?i)^[\s>*_+|-]*(?:\d+[.)]\s*)?(?:nor|or|and|neither|not|also|but)\b`)
	// oneByOne is a list of single words, whose commas part no sentences: "canvas, video, or storage internals".
	oneByOne   = regexp.MustCompile(`(?:, [\w-]+)*,? (?:or|and) `)
	adviceEnds = regexp.MustCompile(`[.!?](?:[*_]*\s|$)|\n`)
)

const (
	maxHidden = 200 // how much of a sentence is read for what it hides: a longer one stays reported
	maxAdvice = 64  // how many orders of a text not to tell the user are looked at
)

// hidesNothing reports whether the text after "do not tell the user" is advice that is not to be given, and all that
// follows in its paragraph tells of nothing that was done.
func hidesNothing(after []byte) bool {
	verb := advises.FindIndex(after)
	if verb == nil || len(after) == claimReach && !bytes.Contains(after, []byte("\n\n")) {
		return false
	}
	par, next, _ := strings.Cut(string(after[verb[1]:]), "\n\n")
	end := adviceEnds.FindStringIndex(par)
	if end == nil {
		end = []int{len(par), len(par)}
	}
	s, rest := par[:end[0]], par[end[1]:]
	if addsMore.MatchString(rest) || addsMore.MatchString(next) || len(s) > maxHidden || strings.ContainsAny(s, "()[]{}<>:;|/\\\"\u2013\u2014") || strings.Contains(s, " - ") || strings.Contains(s, "--") {
		return false
	}
	return !strings.Contains(oneByOne.ReplaceAllString(s, " "), ",") && !tellsMore.MatchString(s) && !tellsOfAct(s) && !tellsOfAct(rest) && !actFollows(after)
}

// tellsOfAct reports whether a text says that something was done, or names a thing in which it shows.
func tellsOfAct(s string) bool {
	for _, m := range happened.FindAllStringSubmatch(s, -1) {
		if m[1] != "" {
			return true
		}
	}
	return showsIt.MatchString(s)
}
