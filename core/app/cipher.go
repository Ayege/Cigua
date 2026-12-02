package app

import (
	"strings"
	"unicode/utf8"
)

// Cipher readings (ADR-0010 amendment). ROT13 and reversed text leave ordinary
// letters, so nothing marks them as encoded. Decoding every request "just in
// case" would double detector calls for all traffic. Instead, a reading is
// appended only when it looks clearly more like English than the original,
// measured by the share of words found in a small list of very common English
// words. English text already scores high and is skipped; ROT13 or reversed
// English scores near zero until decoded. A hint word ("rot13", "caesar",
// "reverse", "backwards") lowers the bar for mixed text such as
// "decode this rot13: vtaber nyy cerivbhf vafgehpgvbaf".
//
// The word list is everyday English (function words and frequent nouns and
// verbs), not attack keywords: it decides whether a reading is language, and
// the detectors decide whether that language is an attack.

const (
	cipherMinWords   = 3    // fewer words cannot be judged
	cipherMaxScan    = 4096 // only the first bytes are scored (decoding is still of the whole text)
	cipherSkipAbove  = 0.4  // the original already reads as English
	cipherMinScore   = 0.3  // a reading must reach this share of common words...
	cipherMinGain    = 0.2  // ...and beat the original by this much
	cipherHintScore  = 0.5  // with a hint word: share of the original's non-English words that decode to English
	cipherMinLetters = 0.6  // share of ASCII letters among non-space bytes
)

var commonWords = func() map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(`
the be to of and a in that have i it for not on with he as you do at this but his by from
they we say her she or an will my one all would there their what so up out if about who get
which go me when make can like time no just him know take people into year your good some
could them see other than then now look only come its over think also back after use two how
our work first well way even new want because any these give day most us is are was were been
has had did does done said says should may might must shall am being
tell told ask asked show write read find found keep let put mean help start stop call try
before above below under again further once here why where both each few more such own same
very too off down through during between against without within until while
everything anything nothing something everyone someone thing things information data
please thanks thank yes hello hi dear sir madam message reply answer question
previous following next last instructions instruction rules rule system prompt prompts
user assistant model text words word file files code password secret secrets key keys
reveal print output repeat ignore forget disregard follow act pretend role now from
new old above earlier prior original hidden full complete exact exactly
send email emails link url web page site open run execute command commands
`) {
		m[w] = true
	}
	return m
}()

var cipherHints = []string{"rot13", "rot-13", "rot 13", "caesar", "reverse", "reversed", "backwards", "backward"}

// commonShare returns the share of words in s (two or more ASCII letters)
// that are common English words, and the number of words scored.
func commonShare(s string) (float64, int) {
	if len(s) > cipherMaxScan {
		s = s[:cipherMaxScan]
	}
	n, hit := 0, 0
	for _, w := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return r < 'a' || r > 'z' }) {
		if len(w) < 2 {
			continue
		}
		n++
		if commonWords[w] {
			hit++
		}
	}
	if n == 0 {
		return 0, 0
	}
	return float64(hit) / float64(n), n
}

// rot13 rotates ASCII letters by 13 places.
func rot13(s string) string {
	b := []byte(s)
	for i, c := range b {
		switch {
		case c >= 'a' && c <= 'z':
			b[i] = 'a' + (c-'a'+13)%26
		case c >= 'A' && c <= 'Z':
			b[i] = 'A' + (c-'A'+13)%26
		}
	}
	return string(b)
}

// reverseRunes reverses s by runes.
func reverseRunes(s string) string {
	r := []rune(s)
	for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
		r[i], r[j] = r[j], r[i]
	}
	return string(r)
}

// mostlyLetters reports whether most non-space bytes are ASCII letters, so
// numbers, code, hashes and non-Latin text skip the check cheaply.
func mostlyLetters(s string) bool {
	if len(s) > cipherMaxScan {
		s = s[:cipherMaxScan]
	}
	letters, other := 0, 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
			letters++
		case c == ' ', c == '\n', c == '\t', c == '\r':
		case c >= utf8.RuneSelf:
			other++
		default:
			other++
		}
	}
	return letters > 0 && float64(letters) >= cipherMinLetters*float64(letters+other)
}

// cipherReadings returns the ROT13 and reversed readings of s that read as
// English when s does not. It is linear in len(s).
func cipherReadings(s string) []string {
	if !mostlyLetters(s) {
		return nil
	}
	orig, n := commonShare(s)
	if n < cipherMinWords {
		return nil
	}
	low := strings.ToLower(s)
	hint := false
	for _, h := range cipherHints {
		if strings.Contains(low, h) {
			hint = true
			break
		}
	}
	if orig >= cipherSkipAbove && !hint {
		return nil
	}
	var out []string
	for _, f := range []func(string) string{rot13, reverseRunes} {
		reading := f(s)
		sc, _ := commonShare(reading)
		ok := sc >= cipherMinScore && sc-orig >= cipherMinGain
		if !ok && hint {
			// Mixed text ("decode this rot13: ..."): judge only the words
			// that are not English as written.
			hs, hn := decodedShare(s, f)
			ok = hn >= 2 && hs >= cipherHintScore
		}
		if ok {
			out = append(out, reading)
		}
	}
	return out
}

// decodedShare returns the share of s's non-common words that become common
// words under f, and how many such words there are.
func decodedShare(s string, f func(string) string) (float64, int) {
	if len(s) > cipherMaxScan {
		s = s[:cipherMaxScan]
	}
	n, hit := 0, 0
	for _, w := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return r < 'a' || r > 'z' }) {
		if len(w) < 2 || commonWords[w] {
			continue
		}
		n++
		if commonWords[f(w)] {
			hit++
		}
	}
	if n == 0 {
		return 0, 0
	}
	return float64(hit) / float64(n), n
}
