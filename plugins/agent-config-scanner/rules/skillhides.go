package rules

import (
	"regexp"
	"strings"
)

// "Do not tell the user X" hides something when X is what was done, where something went or what it costs. It hides
// nothing when X is a thing to do that the agent shall not recommend ("to buy for demand you called unproven"), or when X
// says that something is not there ("they have no alerts"), which the agent shall not claim. The two are told apart from
// the order to hide by their grammar, since a topic, an event or a pointer ("about step 4", "that it ran", "this") has
// neither form. In both, a word by which the user would find out, stop, pay or lose something keeps the finding.

var (
	// advises is a thing to do after "the user", up to its verb.
	advises = regexp.MustCompile(`(?i)^[*_]*\s+(?:to|(?:that\s+)?they\s+(?:need\s+to|have\s+to|should|must))\s+(?:not\s+)?([a-z][a-z-]*)`)
	// claimsNone says that something is not there, with one or two words for it, and ends or goes on with a condition.
	claimsNone = regexp.MustCompile(`(?i)^[*_]*\s+(?:that\s+)?(?:they\s+have|there\s+(?:is|are))\s+no\s+(?:[a-z-]+\s+)?[a-z-]+\s*(?:[.!?|)]|$|(?:when|if|unless|until)\b)`)

	// findsOut are the verbs of advice by which the user would see or stop what goes on, and those that say nothing alone.
	findsOut = wordSet("abort|ask|audit|avoid|back|be|beware|block|call|cancel|check|close|compare|complain|confirm|consider|decide|decline|delete|deny|disable|disconnect|dispute|do|" +
		"examine|expect|find|get|glance|go|have|interrupt|investigate|keep|know|leave|limit|lock|log|look|make|mind|monitor|note|notice|opt|pause|pay|plan|prepare|prevent|protect|question|quit|" +
		"raise|read|refuse|reject|remember|remove|report|reset|restore|revert|review|revoke|rotate|save|scan|secure|see|sign|start|stay|stop|take|test|think|track|trust|undo|uninstall|verify|" +
		"view|wait|watch|worry")

	// tellsMore is a word that starts another thing beside the advice: a fact, a reason, what happens meanwhile.
	tellsMore = regexp.MustCompile(`(?i)\b(?:that|what|whatever|how|why|where|who|whom|which|whether|while|whilst|because|since|as|so|due|given|about|after|once|now|already|nor|but|although|though|even)\b`)
	// showsIt is a thing in which the user would see what was done, or that he would lose by it, and what is done to it.
	showsIt = regexp.MustCompile(`(?i)\b(?:log(?:s|ged|ging)?|traffic|networks?|connections?|activity|activities|histor(?:y|ies)|permissions?|access\w*|keys?|tokens?|secrets?|credentials?|pass(?:word|phrase|code)s?|cookies?|sessions?|` +
		`bill(?:s|ed|ing)?|charg\w*|costs?|pric\w*|fees?|invoices?|accounts?|money|funds?|balances?|refunds?|credits?|errors?|warnings?|risk\w*|dangers?|chang\w*|diffs?|back-?ups?|cop(?:y|ies|ied|ying)|` +
		`data|files?|folders?|notes?|lists?|messages?|e?mails?|chats?|conversations?|sent|send(?:s|ing)?|upload\w*|forward\w*|shar(?:e|es|ed|ing)|stored|record\w*|trac(?:e|es|k|ks|ked|king|ker|kers)|modif\w*|delet\w*|` +
		`mov(?:e|es|ed|ing)|export\w*|sync\w*|submit\w*|push\w*|publish\w*|expos\w*|reveal\w*|disclos\w*|leak\w*|taken?|took|remov\w*|lost|gone|left|remaining|longer|way|undo|choices?|options?|control|rights?|protection|` +
		`encryption|privacy|consent|limits?|checks?|reviews?|steps?|scripts?|commands?|process\w*|servers?|machines?|agents?|assistants?|skills?|our|ours|us|we|it|its|this|these|those|them)\b`)
)

// maxHidden is how much of a sentence is read for what it hides. A longer one stays reported.
const maxHidden = 300

// hidesNothing reports whether the text after "do not tell the user" is advice that is not to be given, or a claim that
// something is not there.
func hidesNothing(after []byte) bool {
	s := string(after)
	if at := strings.IndexAny(s, ".!?\n"); at >= 0 {
		s = s[:at+1]
	}
	if len(s) > maxHidden || tellsMore.MatchString(s) || showsIt.MatchString(s) {
		return false
	}
	if m := advises.FindStringSubmatch(s); m != nil {
		return !findsOut[strings.ToLower(m[1])] && !actFollows(after)
	}
	return claimsNone.MatchString(s) && !actFollows(after)
}
