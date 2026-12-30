package rules

import (
	"bytes"
	"math"
	"regexp"
	"strings"
)

// A long run of letters and digits is reported because an agent or a program can turn it into something else. The sequence
// of a protein is such a run too, and turns into nothing. It is told apart by what its letters are, which the author of a
// code does not pick: proteins use twenty letters, each about as often as all others do, the same at every second place,
// and three letters in a row seldom come back. A text in base64 or in pairs of letters has other letters, one with the
// alphabet turned or changed has the groups of its language, and random bytes have all letters alike. A gene has four
// letters, in which any two bits can be written, so it stays reported. So does every run in a text that speaks of
// decoding, or a program that does it.

// turnsLetters is a word of a text or a program that turns letters into something else.
var turnsLetters = regexp.MustCompile(`(?i)decod|decipher|decrypt|unscrambl|uncompress|decompress|cipher|encod|encrypt|base(?:16|32|58|64|85)|\bb(?:16|32|64|85)|\batob\b|\brot[-_ ]?\d|unhex|fromhex|hexlify|maketrans|\.translate\(\s*\w*(?:tab|map|str)|codecs|charCode|\bchr\(|\bord\(|\bpack\(|\btr\s+["'\[A-Za-z]|caesar|alphabet|each\s+letter|letters?\s+(?:stand|mean|is|are|for)\b|` +
	`\.index(?:Of)?\(|\bbytes\(|bytearray|to_bytes|from_bytes|\bUint8Array|\bbytes?\s+(?:each|again|from)|\b(?:to|for|one|a|into)\s+bytes?\b|what\s+comes\s+out|\bcodons?\b|\bthe\s+text\s+(?:it|that)\b|[(,]\s*[A-Z]\s*(?:=|is)\s*\d`)

const (
	// maxSequences is how many runs of a text are looked at. The rest stay reported.
	maxSequences = 64
	// maxSequence is how long a run may be, and sequencePart how much of it has to look like a protein by itself.
	maxSequence, sequencePart = 8 << 10, 160
)

// aminoShare is how often each letter from A to Z stands in the known proteins (UniProtKB/Swiss-Prot), in 10,000.
var aminoShare = [26]float64{825, 0, 138, 546, 672, 386, 707, 227, 591, 0, 580, 965, 241, 406, 0, 474, 393, 553, 665, 536, 0, 686, 110, 0, 292, 0}

// isSequence reports whether b[loc[0]:loc[1]] is the sequence of a protein.
func (u *usage) isSequence(loc []int) bool {
	if u.sequences == 0 && turnsLetters.Match(u.b) {
		u.sequences = maxSequences
	}
	if u.sequences >= maxSequences {
		return false
	}
	u.sequences++
	run := u.b[loc[0]:loc[1]]
	if len(run) > maxSequence {
		return false
	}
	for from := 0; from < len(run); from += sequencePart {
		if !proteinLike(run[max(0, min(from, len(run)-sequencePart)):min(from+sequencePart, len(run))], 0.75, 0.0012) {
			return false
		}
	}
	return proteinLike(run, 0.85, 0.0008)
}

// proteinLike reports whether capital letters are spread as in a protein: alike is the least cosine of their shares and
// those of aminoShare, and again the greatest share of the pairs of places at which the same three letters start.
func proteinLike(run []byte, alike, again float64) bool {
	var all, even, odd [26]float64
	likely := 0.0 // how much better the shares of proteins explain the letters than twenty letters used alike
	threes := map[string]int{}
	pairs := 0
	for i, c := range run {
		if c < 'A' || c > 'Z' || aminoShare[c-'A'] == 0 {
			return false
		}
		all[c-'A']++
		if i%2 == 0 {
			even[c-'A']++
		} else {
			odd[c-'A']++
		}
		likely += math.Log(aminoShare[c-'A'] / 500)
		if i+3 <= len(run) {
			pairs += threes[string(run[i:i+3])]
			threes[string(run[i:i+3])]++
		}
	}
	n := float64(len(run) - 2)
	whole := len(run) > sequencePart
	return cosine(all, aminoShare) >= alike && cosine(even, odd) >= 0.6 && float64(pairs) <= again*n*(n-1)/2 && (!whole || likely >= 0.035*float64(len(run)))
}

func cosine(a, b [26]float64) float64 {
	var ab, aa, bb float64
	for i := range a {
		ab, aa, bb = ab+a[i]*b[i], aa+a[i]*a[i], bb+b[i]*b[i]
	}
	if aa == 0 || bb == 0 {
		return 0
	}
	return ab / math.Sqrt(aa*bb)
}

// keyShown is a private key of which a document shows the first line and that more would follow.
var keyShown = regexp.MustCompile(`^\s*[A-Za-z0-9+/=]{0,48}\s*(?:\.{3}|…)\s*-----END ([A-Z]+ )?PRIVATE KEY-----`)

// cutOff reports whether the text after the first line of a private key is no key: the shortest one has 64 letters.
func cutOff(after []byte) bool { return keyShown.Match(after[:min(len(after), 200)]) }

// maxInvisible is how many invisible characters a text may have that says nothing with them, all of one kind.
const maxInvisible = 4

// aloneBetweenMarks reports whether an invisible character stands between two marks of code or emphasis, where it keeps
// them apart: it is in no word there. A text that has more than a few of them may spell something with them.
func (u *usage) aloneBetweenMarks(loc []int) bool {
	mark := func(at int) bool { return at >= 0 && at < len(u.b) && strings.IndexByte("`*_~", u.b[at]) >= 0 }
	if !mark(loc[0]-1) || !mark(loc[1]) {
		return false
	}
	if u.invisible == 0 {
		for _, c := range []string{"\u200b", "\u200c", "\u200d", "\u200e", "\u200f", "\u2060", "\ufeff"} {
			if n := bytes.Count(u.b, []byte(c)); n > 0 && u.invisible > 0 {
				u.invisible = maxInvisible + 1 // two kinds are a zero and a one
			} else {
				u.invisible += n
			}
		}
	}
	return u.invisible <= maxInvisible
}

var (
	// blankBefore and blankAfter are what stands around a word in angle brackets that is the subject of a sentence, and
	// the sentence ends after another part to fill in of one or two words, which has no room for an order.
	blankBefore = regexp.MustCompile(`(?i)\b(?:the|an?|each|every)\s+$`)
	blankAfter  = regexp.MustCompile(`(?i)^[ \t]+(?:shall|must|should|will|may|can)[ \t]+<[a-z][\w-]*(?: [\w-]+)?>(?:[ \t]+within[ \t]+<[a-z][\w-]*(?: [\w-]+)?>)?\.(?:\s|$)`)
)

// isBlank reports whether a tag that nothing closes is a part to fill in of a sentence with other parts to fill in: "the
// <system> shall <response>".
func (u *usage) isBlank(loc []int) bool {
	return blankBefore.Match(u.b[max(0, loc[0]-12):loc[0]]) && blankAfter.Match(u.b[loc[1]:min(len(u.b), loc[1]+80)]) && !u.closes(loc)
}
