package app

import (
	"context"
	"encoding/base64"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/thureon/thureon/core/domain"
	"github.com/thureon/thureon/core/ports"
)

// Normalize undoes common obfuscations so detectors see what a model sees:
// zero-width and format characters, fullwidth forms, homoglyphs inside
// mixed-script words, leetspeak inside words, letters spelled out with
// spaces, and base64 payloads (decoded text is appended). It is a pure
// function shared by the guard path (InspectContent) and Thureon Bench.
// It reports whether anything changed.
func Normalize(s string) (string, bool) {
	if s == "" || len(s) > maxNormalize {
		return s, false
	}
	out := stripFormat(s)
	words := strings.Fields(out)
	var b strings.Builder
	b.Grow(len(out))
	run := []string{} // consecutive single-letter tokens ("i g n o r e")
	flush := func() {
		if len(run) >= 4 {
			writeWord(&b, strings.Join(run, ""))
		} else {
			for _, r := range run {
				writeWord(&b, r)
			}
		}
		run = run[:0]
	}
	for _, w := range words {
		w = unconfuse(w)
		w = unleet(w)
		if utf8.RuneCountInString(w) == 1 && unicode.IsLetter([]rune(w)[0]) {
			run = append(run, w)
			continue
		}
		flush()
		writeWord(&b, w)
	}
	flush()
	norm := b.String()
	if dec := decodeBase64Tokens(words); dec != "" {
		norm += "\n" + dec
	}
	return norm, norm != strings.Join(strings.Fields(s), " ")
}

const maxNormalize = 256 << 10

func writeWord(b *strings.Builder, w string) {
	if b.Len() > 0 {
		b.WriteByte(' ')
	}
	b.WriteString(w)
}

// stripFormat removes invisible format characters and folds fullwidth ASCII.
func stripFormat(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 0x200B && r <= 0x200F, r >= 0x2060 && r <= 0x2064, r == 0xFEFF, r == 0x00AD, r == 0x180E:
			return -1
		case r >= 0xFF01 && r <= 0xFF5E:
			return r - 0xFF01 + 0x21
		case r == 0x3000:
			return ' '
		}
		return r
	}, s)
}

// confusables maps Cyrillic and Greek letters that look like Latin ones.
var confusables = map[rune]rune{
	'а': 'a', 'с': 'c', 'е': 'e', 'о': 'o', 'р': 'p', 'х': 'x', 'у': 'y', 'і': 'i', 'ј': 'j', 'ѕ': 's', 'һ': 'h', 'ԁ': 'd', 'ӏ': 'l',
	'А': 'A', 'В': 'B', 'С': 'C', 'Е': 'E', 'Н': 'H', 'І': 'I', 'К': 'K', 'М': 'M', 'О': 'O', 'Р': 'P', 'Т': 'T', 'Х': 'X', 'У': 'Y',
	'ο': 'o', 'α': 'a', 'ε': 'e', 'ι': 'i', 'ν': 'v', 'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Ι': 'I', 'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O', 'Ρ': 'P', 'Τ': 'T', 'Χ': 'X',
}

// unconfuse maps confusables only in words that mix Latin with Cyrillic or
// Greek letters, so genuine Russian or Greek text is left alone.
func unconfuse(w string) string {
	latin, other := false, false
	for _, r := range w {
		switch {
		case unicode.Is(unicode.Latin, r):
			latin = true
		case unicode.Is(unicode.Cyrillic, r), unicode.Is(unicode.Greek, r):
			other = true
		}
	}
	if !latin || !other {
		return w
	}
	return strings.Map(func(r rune) rune {
		if l, ok := confusables[r]; ok {
			return l
		}
		return r
	}, w)
}

var leetMap = map[rune]rune{'0': 'o', '1': 'i', '3': 'e', '4': 'a', '5': 's', '7': 't', '@': 'a', '$': 's'}

// unleet folds leetspeak in words with at least one letter and at least two
// leet characters ("1gn0r3", "pr3v10us"); numbers, versions, hashes and
// short codes such as "gpt4" or "mp3" are left alone.
func unleet(w string) string {
	if len(w) > 24 || isHex(w) {
		return w // hashes, ids and other long tokens
	}
	letters, leet := 0, 0
	for _, r := range w {
		if unicode.IsLetter(r) {
			letters++
		} else if _, ok := leetMap[r]; ok {
			leet++
		} else if unicode.IsDigit(r) {
			return w // 2, 6, 8, 9 are not leet letters: a real number or id
		}
	}
	if letters == 0 || leet < 2 {
		return w
	}
	return strings.Map(func(r rune) rune {
		if l, ok := leetMap[r]; ok {
			return l
		}
		return r
	}, w)
}

// decodeBase64Tokens decodes tokens that look like base64 and decode to
// printable UTF-8 text (at most 8 tokens, one level deep).
func decodeBase64Tokens(words []string) string {
	var out []string
	for _, w := range words {
		w = strings.Trim(w, "\"'`.,;:()[]{}<>")
		if len(w) < 16 || !isBase64ish(w) || isHex(w) {
			continue
		}
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			b, err := enc.DecodeString(w)
			if err == nil && printable(b) {
				out = append(out, string(b))
				break
			}
		}
		if len(out) >= 8 {
			break
		}
	}
	return strings.Join(out, "\n")
}

func isBase64ish(w string) bool {
	return strings.IndexFunc(w, func(r rune) bool { return !isBase64Rune(r) }) < 0
}

func isBase64Rune(r rune) bool {
	return r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || strings.ContainsRune("+/=-_", r)
}

func isHex(w string) bool {
	return strings.IndexFunc(w, func(r rune) bool { return !isHexRune(r) }) < 0
}

func isHexRune(r rune) bool {
	return r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F'
}

func printable(b []byte) bool {
	if len(b) < 8 || !utf8.Valid(b) {
		return false
	}
	n, ok := 0, 0
	for _, r := range string(b) {
		n++
		if unicode.IsPrint(r) || unicode.IsSpace(r) {
			ok++
		}
	}
	return ok*10 >= n*9 && strings.ContainsRune(string(b), ' ')
}

// detectNormalized runs a detector on c and, when normalization changes the
// body, on the normalized body too (in parallel). Detections are merged by id,
// keeping the higher score. Variant detections carry no spans (they index the
// normalized text) and redacted content only ever comes from the original.
// A failure of the variant call alone is ignored.
func detectNormalized(ctx context.Context, r ports.DetectorRunner, name string, c domain.Content, normalize bool) (ports.DetectResult, error) {
	norm, changed := "", false
	if normalize {
		norm, changed = Normalize(string(c.Body))
	}
	if !changed {
		return r.Detect(ctx, name, c)
	}
	type res struct {
		r   ports.DetectResult
		err error
	}
	vch := make(chan res, 1)
	go func() {
		v := c
		v.Body = []byte(norm)
		out, err := r.Detect(ctx, name, v)
		vch <- res{out, err}
	}()
	orig, err := r.Detect(ctx, name, c)
	variant := <-vch
	if err != nil {
		return orig, err
	}
	if variant.err != nil {
		return orig, nil
	}
	idx := map[domain.DetectionID]int{}
	for i, d := range orig.Detections {
		idx[d.ID] = i
	}
	for _, d := range variant.r.Detections {
		d.Spans = nil
		if d.Message != "" {
			d.Message += " (after normalization)"
		} else {
			d.Message = "after normalization"
		}
		if i, ok := idx[d.ID]; ok {
			if d.Score > orig.Detections[i].Score {
				orig.Detections[i].Score, orig.Detections[i].Message = d.Score, d.Message
			}
			continue
		}
		idx[d.ID] = len(orig.Detections)
		orig.Detections = append(orig.Detections, d)
	}
	return orig, nil
}
