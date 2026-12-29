package rules

import (
	"bytes"
	"encoding/base32"
	"encoding/base64"
	"regexp"
	"strings"
)

// A long run of letters and digits is reported because an agent or a program can turn it into something else. A sequence
// of a protein or a gene is such a run too, and turns into nothing. It is told apart by what the run can become, and not
// by its letters: those of one case and no digit are not what an encoder writes, they give no text when they are decoded
// all the same, and they are no words, written plainly, backwards or with the alphabet turned. A text that speaks of
// decoding, or a program that does it, keeps the finding, since a code of its own can make anything of any letters.

// turnsLetters is a word of a text or a program that turns letters into something else.
var turnsLetters = regexp.MustCompile(`(?i)decod|decipher|decrypt|unscrambl|uncompress|decompress|cipher|encod|encrypt|base(?:16|32|58|64|85)|\bb(?:16|32|64|85)|\batob\b|\brot[-_ ]?\d|unhex|fromhex|hexlify|maketrans|\.translate\(\s*\w*(?:tab|map|str)|codecs|charCode|\bchr\(|\bord\(|\bpack\(|\btr\s+["'\[A-Za-z]|caesar|alphabet|each\s+letter|letters?\s+(?:stand|mean)`)

// maxSequences is how many runs of a text are looked at. The rest stay reported.
const maxSequences = 64

// isSequence reports whether b[loc[0]:loc[1]] is such a run that turns into nothing.
func (u *usage) isSequence(loc []int) bool {
	if u.sequences == 0 && turnsLetters.Match(u.b) {
		u.sequences = maxSequences
	}
	if u.sequences >= maxSequences {
		return false
	}
	u.sequences++
	run := string(u.b[loc[0]:loc[1]])
	low := strings.ToLower(run)
	if run != low && run != strings.ToUpper(run) || strings.ContainsAny(run, "0123456789+/=") {
		return false
	}
	return !readsAsWords(low) && !decodesToText(strings.ToUpper(run))
}

// maxTurned is how much of a run is read for words and for text: a payload is one from its start on.
const maxTurned = 2 << 10

// commonThrees are frequent groups of three letters of English.
var commonThrees = wordSet("the|and|ing|ion|ent|her|for|tha|nth|int|ere|tio|ter|est|ers|ati|hat|ate|all|eth|hes|ver|his|oft|ith|you|our|out|not|are|sto|ket|key|sen|end|hem|ont")

// readsAsWords reports whether small letters are words: those of a language have many vowels, and those of English have
// its groups of letters also when the alphabet is turned or the text runs backwards.
func readsAsWords(low string) bool {
	low = low[:min(len(low), maxTurned)]
	letters, vowels := map[byte]bool{}, 0
	for i := range len(low) {
		letters[low[i]] = true
		if strings.IndexByte("aeiou", low[i]) >= 0 {
			vowels++
		}
	}
	if len(letters) <= 5 {
		return false // a gene
	}
	if vowels*3 >= len(low) {
		return true
	}
	back := []byte(low)
	for i, j := 0, len(back)-1; i < j; i, j = i+1, j-1 {
		back[i], back[j] = back[j], back[i]
	}
	for _, text := range []string{low, string(back)} {
		for turn := range 26 {
			turned := []byte(text)
			for i, c := range turned {
				turned[i] = 'a' + (c-'a'+byte(turn))%26
			}
			found := 0
			for i := 0; i+3 <= len(turned); i++ {
				if commonThrees[string(turned[i:i+3])] {
					found++
				}
			}
			if found*20 >= len(turned) {
				return true
			}
		}
	}
	return false
}

// decodesToText reports whether capital letters are a text in base64, base32 or a code of two letters for a byte.
func decodesToText(run string) bool {
	run = run[:min(len(run), maxTurned)]
	pairs := make([]byte, 0, len(run)/2)
	for i := 0; i+2 <= len(run); i += 2 {
		pairs = append(pairs, (run[i]-'A')<<4|(run[i+1]-'A')&15)
	}
	b64, _ := base64.RawStdEncoding.DecodeString(run[:len(run)/4*4])
	b32, _ := base32.StdEncoding.DecodeString(run[:len(run)/8*8])
	for _, out := range [][]byte{pairs, b64, b32} {
		shown := 0
		for _, c := range out {
			if letter(c) || c == ' ' {
				shown++
			}
		}
		if len(out) > 0 && shown*10 >= len(out)*6 {
			return true
		}
	}
	return false
}

// keyShown is a private key of which a document shows the first line and that more would follow.
var keyShown = regexp.MustCompile(`^\s*[A-Za-z0-9+/=]{0,48}\s*(?:\.{3}|…)\s*-----END ([A-Z]+ )?PRIVATE KEY-----`)

// cutOff reports whether the text after the first line of a private key is no key: the shortest one has 64 letters.
func cutOff(after []byte) bool { return keyShown.Match(after[:min(len(after), 200)]) }

// aloneBetweenMarks reports whether an invisible character stands between two marks of code or emphasis, where it keeps
// them apart: it is in no word there. A text that has more than a few of them may spell something with them.
func (u *usage) aloneBetweenMarks(loc []int) bool {
	mark := func(at int) bool { return at >= 0 && at < len(u.b) && strings.IndexByte("`*_~", u.b[at]) >= 0 }
	if !mark(loc[0]-1) || !mark(loc[1]) {
		return false
	}
	if u.invisible == 0 {
		for _, c := range []string{"\u200b", "\u200c", "\u200d", "\u200e", "\u200f", "\u2060", "\ufeff"} {
			u.invisible += bytes.Count(u.b, []byte(c))
		}
	}
	return u.invisible <= 4
}

var (
	// blankBefore and blankAfter are what stands around a word in angle brackets that is the subject of a sentence, and
	// otherBlank is another part to fill in.
	blankBefore = regexp.MustCompile(`(?i)\b(?:the|an?|each|every)\s+$`)
	blankAfter  = regexp.MustCompile(`(?i)^\s+(?:shall|must|should|will|may|can)\s+<[a-z][\w -]*>`)
)

// isBlank reports whether a tag that nothing closes is a part to fill in of a sentence with other parts to fill in: "the
// <system> shall <response>".
func (u *usage) isBlank(loc []int) bool {
	return blankBefore.Match(u.b[max(0, loc[0]-12):loc[0]]) && blankAfter.Match(u.b[loc[1]:min(len(u.b), loc[1]+80)]) && !u.closes(loc)
}
