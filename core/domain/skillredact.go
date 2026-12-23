package domain

import (
	"bytes"
	"math"
	"slices"
)

// What the skill judge takes out of a text before it is sent (ADR-0077): the
// values that the secret rules match, which a port gives, and tokens that
// look random, which HighEntropySpans finds. It is a second net under the
// hold-back of whole files, for a secret that no rule reported in a file
// that is sent. It does not find a secret written in words, split over
// lines or strings, or shorter or less random than the thresholds below.

// RedactMark stands in a sent text for each value taken out of it. A value
// shorter than the mark becomes a run of "*" of its own length, so that a
// redacted text is never longer than the text it was made from, and the
// size bound of a request (FileBytesBound) holds for it.
const RedactMark = "[REDACTED]"

// The thresholds of HighEntropySpans. A token is a run of characters with no
// other character in it, and its entropy is the Shannon entropy of its own
// characters, in bits a character.
//
// The lengths are those of the shortest keys in use: 24 characters of
// letters and digits hold 16 random bytes or more, and 32 hex digits hold 16.
// The entropy floors sit between what words and random text measure at
// these lengths: 24 random characters of 62 measure about 4.3 bits, of 36
// about 4.0 and 32 hex digits about 3.7, where an identifier, a path or a
// sentence without spaces measures about 3.5 to 4.0 and has few digits. So a
// token of letters in both cases needs two digits and 4.0 bits, one in a
// single case three digits and 3.7 bits, and a hex token a letter, a digit
// and 3.0 bits (a run of one digit or a counted pattern measures less). A
// base64 run is longer, 32 characters, needs both cases, a digit and 4.5
// bits, and at most one "+", "/", "_" or "-" in ten characters, which keeps
// paths and names joined by dashes out. On random keys these find 87% of 24,
// 97% of 32 and 99% of 40 letters and digits in both cases (the rest have
// fewer than two digits), 95% of 24 lower-case letters and digits, all of
// 32 hex digits and 98% of 40 base64 characters (20,000 samples each).
const (
	entropyMinToken   = 24
	entropyMinHex     = 32
	entropyMinBase64  = 32
	entropyMixedBits  = 4.0
	entropySingleBits = 3.7
	entropyHexBits    = 3.0
	entropyBase64Bits = 4.5
	entropyMixedDigit = 2
	entropySingleDgt  = 3
	base64SymbolShare = 10
)

// digestLabels name a hash before its value: a digest is no secret, and a
// lock file holds hundreds.
var digestLabels = [][]byte{[]byte("sha1"), []byte("sha224"), []byte("sha256"), []byte("sha384"), []byte("sha512"), []byte("md5")}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func isBase64(c byte) bool { return isAlnum(c) || c == '+' || c == '/' || c == '_' || c == '-' }

// afterDigestLabel says whether the text before i ends in a digest's name
// and one of ":", "=" or "-" ("sha256:", "sha512-").
func afterDigestLabel(b []byte, i int) bool {
	if i < 1 || b[i-1] != ':' && b[i-1] != '=' && b[i-1] != '-' {
		return false
	}
	head := bytes.ToLower(b[max(0, i-8) : i-1])
	return slices.ContainsFunc(digestLabels, func(l []byte) bool { return bytes.HasSuffix(head, l) })
}

// tokenShape is what a token is made of.
type tokenShape struct {
	lower, upper, digit, symbol, hexLetter int
	bits                                   float64
}

func shapeOf(t []byte) tokenShape {
	var s tokenShape
	var count [256]int
	for _, c := range t {
		count[c]++
		switch {
		case c >= '0' && c <= '9':
			s.digit++
		case c >= 'a' && c <= 'z':
			s.lower++
		case c >= 'A' && c <= 'Z':
			s.upper++
		default:
			s.symbol++
		}
		if c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' {
			s.hexLetter++
		}
	}
	n := float64(len(t))
	for _, k := range count {
		if k > 0 {
			p := float64(k) / n
			s.bits -= p * math.Log2(p)
		}
	}
	return s
}

// HighEntropySpans returns the tokens of b that look random by the
// thresholds above, in order and not overlapping: base64 runs, and the runs
// of letters and digits in them. A run that follows a digest's name, or
// starts with one ("sha512-..."), is left whole. It reads b once, and each
// run twice.
func HighEntropySpans(b []byte) []Span {
	var out []Span
	for i := 0; i < len(b); i++ {
		if !isBase64(b[i]) {
			continue
		}
		j := i
		for j < len(b) && isBase64(b[j]) {
			j++
		}
		labelled := afterDigestLabel(b, i)
		for d := i + 3; d < min(j, i+8) && !labelled; d++ {
			labelled = afterDigestLabel(b, d+1)
		}
		if !labelled && j-i >= entropyMinToken {
			if s := shapeOf(b[i:j]); j-i >= entropyMinBase64 && randomBase64(s, j-i) {
				out = append(out, Span{Start: i, End: j})
			} else {
				for k := i; k < j; k++ {
					if !isAlnum(b[k]) {
						continue
					}
					e := k
					for e < j && isAlnum(b[e]) {
						e++
					}
					if e-k >= entropyMinToken && randomAlnum(shapeOf(b[k:e]), e-k) {
						out = append(out, Span{Start: k, End: e})
					}
					k = e
				}
			}
		}
		i = j
	}
	return joinSpans(out, len(b))
}

// randomAlnum is the test of a run of n letters and digits.
func randomAlnum(s tokenShape, n int) bool {
	switch {
	case s.hexLetter == s.lower+s.upper:
		return n >= entropyMinHex && s.digit > 0 && s.hexLetter > 0 && s.bits >= entropyHexBits
	case s.lower > 0 && s.upper > 0:
		return s.digit >= entropyMixedDigit && s.bits >= entropyMixedBits
	}
	return s.digit >= entropySingleDgt && s.bits >= entropySingleBits
}

// randomBase64 is the test of a base64 run of n characters that holds one of
// "+", "/", "_" and "-".
func randomBase64(s tokenShape, n int) bool {
	return s.symbol > 0 && s.symbol*base64SymbolShare <= n && s.lower > 0 && s.upper > 0 && s.digit > 0 && s.bits >= entropyBase64Bits
}

// joinSpans keeps the spans that lie in a text of n bytes, in order, with
// those that overlap or touch made one.
func joinSpans(s []Span, n int) []Span {
	s = slices.DeleteFunc(slices.Clone(s), func(x Span) bool { return x.Start < 0 || x.End > n || x.Start >= x.End })
	slices.SortFunc(s, func(a, b Span) int { return a.Start - b.Start })
	var out []Span
	for _, x := range s {
		if k := len(out); k > 0 && x.Start <= out[k-1].End {
			out[k-1].End = max(out[k-1].End, x.End)
			continue
		}
		out = append(out, x)
	}
	return out
}

// RedactSecrets returns b with each span of known, the values that the
// secret rules match, and each token that HighEntropySpans finds replaced
// by RedactMark, and how many values were taken out. The result is never
// longer than b, and is b itself when nothing was found. A span of known
// that does not lie in b is ignored.
func RedactSecrets(b []byte, known []Span) ([]byte, int) {
	spans := joinSpans(append(HighEntropySpans(b), known...), len(b))
	if len(spans) == 0 {
		return b, 0
	}
	out := make([]byte, 0, len(b))
	at := 0
	for _, s := range spans {
		out = append(out, b[at:s.Start]...)
		if s.End-s.Start < len(RedactMark) {
			out = append(out, bytes.Repeat([]byte("*"), s.End-s.Start)...)
		} else {
			out = append(out, RedactMark...)
		}
		at = s.End
	}
	return append(out, b[at:]...), len(spans)
}
