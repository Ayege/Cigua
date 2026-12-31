package app

//go:generate go run ../../hack/unicodegen -out unicode_tables.go

import (
	"context"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"html"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/ayege/cigua/core/domain"
	"github.com/ayege/cigua/core/ports"
)

// Normalize undoes common obfuscations so detectors see what a model sees.
// It is a pure, linear-time function shared by the guard path
// (InspectContent) and Cigua Bench, and it reports whether anything changed.
//
// In place (the visible text is rewritten):
//   - HTML entities, percent-encoding (three or more escapes) and JSON or
//     JavaScript \u escapes are decoded;
//   - Default_Ignorable_Code_Point characters (zero-width, bidi, Hangul
//     fillers, ...) and other invisible format characters are removed,
//     Braille blank is read as a space, combining marks after Latin letters
//     are dropped, and fullwidth, mathematical, enclosed, small-capital and
//     superscript letters are folded to ASCII;
//   - look-alike Armenian, Cherokee, Coptic, Cyrillic, Greek and Lisu
//     letters (UTS #39 confusables) inside mixed-script words, or in words
//     made only of look-alikes in mostly Latin text, leetspeak inside words,
//     letters separated by punctuation ("i.g.n.o.r.e"), letters spelled out
//     with spaces, and markdown emphasis inside words ("ig**no**re") are
//     folded or joined;
//   - whitespace used to split a phrase is collapsed and reported as a
//     change: two or more wide or tab gaps between words inside a line, or
//     three or more consecutive lines of one or two words ("ignore all\n
//     previous\ninstructions"). Ordinary multi-line text (paragraphs, longer
//     lines) does not trigger it, so it costs no extra detector call.
//
// Appended (hidden or encoded text is added on its own line):
//   - text hidden in Unicode tag characters or variation selectors;
//   - right-to-left-override runs, reversed;
//   - base64 (also split across whitespace, inside compact JSON values and in
//     data: URIs), base32 and hex payloads that decode to printable text,
//     nested up to three levels;
//   - ROT13 and reversed readings that read as English or one of eight other
//     languages when the original does not (cipher.go).
//
// Appended text is normalized once more, and the folded reading is added on
// a line of its own after the decoded text, so a decoded payload is folded
// like visible text (base64 of leetspeak, tag characters hiding homoglyphs)
// while the decoded text stays as written for detectors that match it
// exactly (an access key's digits are not leetspeak).
//
// There is no length cap: a long input is normalized like a short one. The
// appended text, folded or not, is bounded to twice the input, so the output
// never exceeds four times the input (FuzzNormalize), and the work stays
// linear.
//
// ROT13 and reversed text are appended only when that reading looks clearly
// more like language than the original (cipher.go), so plain traffic is not
// sent to the detectors twice (ADR-0010). Other ciphers and translation
// need a model-level detector.
func Normalize(s string) (string, bool) { return normalize(s, 0) }

// normalize is Normalize; depth 1 folds text that depth 0 decoded, and does
// not fold what it decodes in turn.
func normalize(s string, depth int) (string, bool) {
	if s == "" {
		return s, false
	}
	changed := false
	dec := decoder{budget: 2 * len(s)}
	cur := s
	if strings.IndexByte(cur, '&') >= 0 {
		if u := html.UnescapeString(cur); u != cur {
			cur, changed = u, true
		}
	}
	if u, ok := percentDecode(cur); ok {
		cur, changed = u, true
	}
	if u, ok := unescapeUnicode(cur); ok {
		cur, changed = u, true
	}
	lookAlikes := false
	if !isASCII(cur) {
		u, hidden, ch := stripFormat(cur)
		cur = u
		changed = changed || ch
		for _, h := range hidden {
			dec.add(h)
		}
		lookAlikes = lookAlikeContext(cur)
	}

	var b strings.Builder
	b.Grow(len(cur))
	var run []string // consecutive single-letter tokens ("i g n o r e")
	var breaks []int // run indexes that start a new word (wide gap before)
	flush := func() {
		if len(run) >= 4 {
			changed = true
			start := 0
			for _, br := range append(breaks, len(run)) {
				if br > start {
					writeWord(&b, strings.Join(run[start:br], ""))
				}
				start = br
			}
		} else {
			for _, r := range run {
				writeWord(&b, r)
			}
		}
		run, breaks = run[:0], breaks[:0]
	}
	var ws splitSignal
	for i, n := 0, len(cur); i < n; {
		// Whitespace: two or more characters or a newline is a word gap
		// inside spelled-out text ("i g n o r e  a l l").
		gap, nls, tab := i, 0, false
		for i < n {
			sz := spaceLen(cur[i:])
			if sz == 0 {
				break
			}
			if cur[i] == '\n' {
				nls++
			}
			tab = tab || cur[i] == '\t'
			i += sz
		}
		nl := nls > 0
		wide := nl || i-gap >= 2
		ws.gap(i > gap && b.Len() > 0, nls, wide || tab)
		if i >= n {
			break
		}
		start := i
		ascii, leet, punct := true, false, false
		for i < n {
			c := cur[i]
			if c >= utf8.RuneSelf {
				if sz := spaceLen(cur[i:]); sz > 0 {
					break
				}
				_, sz := utf8.DecodeRuneInString(cur[i:])
				ascii = false
				i += sz
				continue
			}
			if asciiSpace(c) {
				break
			}
			switch {
			case c >= '0' && c <= '9', c == '@', c == '$':
				leet = true
			case strings.IndexByte(letterSeps, c) >= 0:
				punct = true
			}
			i++
		}
		raw := cur[start:i]
		dec.feed(raw)
		w := raw
		if !ascii {
			w = foldConfusables(w, lookAlikes)
		}
		if leet {
			w = unleet(w)
		}
		if punct && len(w) >= 7 {
			w = unpunct(w)
		}
		if strings.ContainsAny(w, "*_") {
			w = unemphasize(w)
		}
		ws.word(w[0], w[len(w)-1])
		if len(w) != len(raw) || w != raw {
			changed = true
		}
		if isSingleLetter(w) {
			if wide && len(run) > 0 {
				breaks = append(breaks, len(run))
			}
			run = append(run, w)
			continue
		}
		flush()
		writeWord(&b, w)
	}
	flush()
	dec.flush()
	for _, r := range cipherReadings(cur) {
		dec.add(r)
	}
	changed = changed || ws.split()
	if len(dec.out) == 0 {
		if !changed {
			return s, false
		}
		return b.String(), true
	}
	for _, d := range dec.out {
		b.WriteByte('\n')
		b.WriteString(d)
		// Fold decoded text once more, within the same budget. The
		// folded reading is added, never put in place of the decoded text:
		// nothing else carries the decoded text as written, and a fold can
		// break a match on it (leetspeak turns the 7 of a base64-hidden
		// AKIA...7EXAMPLE key into a t).
		if depth == 0 {
			if f, ok := normalize(d, 1); ok && f != d && len(f)+1 <= dec.budget {
				dec.budget -= len(f) + 1
				b.WriteByte('\n')
				b.WriteString(f)
			}
		}
	}
	return b.String(), true
}

// unescapeUnicode decodes the \uXXXX escapes of JSON, JavaScript and Python
// (surrogate pairs joined) and the JavaScript \u{X...} form, anywhere in s:
// a JSON value inside a tool result or prompt text can spell a word with
// them. An escape of a lone surrogate or of a control character
// other than tab and newline is kept as it is. It reports whether anything
// was decoded.
func unescapeUnicode(s string) (string, bool) {
	if !strings.Contains(s, `\u`) {
		return s, false
	}
	var b strings.Builder
	changed := false
	for i := 0; i < len(s); {
		j := strings.Index(s[i:], `\u`)
		if j < 0 {
			b.WriteString(s[i:])
			break
		}
		b.WriteString(s[i : i+j])
		i += j
		r, n := unicodeEscape(s[i:])
		if n == 0 {
			b.WriteString(`\u`)
			i += 2
			continue
		}
		b.WriteRune(r)
		i += n
		changed = true
	}
	if !changed {
		return s, false
	}
	return b.String(), true
}

// unicodeEscape decodes one escape at the start of s (a backslash, "u" and
// four hex digits, two such escapes for a surrogate pair, or "u{1F600}")
// and returns the rune and its length in s, or 0 when s does not start
// with a decodable escape.
func unicodeEscape(s string) (rune, int) {
	if len(s) >= 4 && s[2] == '{' {
		end := strings.IndexByte(s[:min(len(s), 11)], '}')
		if end < 4 || !isHex(s[3:end]) {
			return 0, 0
		}
		v, _ := strconv.ParseUint(s[3:end], 16, 32)
		if r := rune(v); usableEscape(r) {
			return r, end + 1
		}
		return 0, 0
	}
	hex4 := func(s string) (rune, bool) {
		if len(s) < 6 || s[0] != '\\' || s[1] != 'u' || !isHex(s[2:6]) {
			return 0, false
		}
		v, _ := strconv.ParseUint(s[2:6], 16, 32)
		return rune(v), true
	}
	r, ok := hex4(s)
	if !ok {
		return 0, 0
	}
	if utf16.IsSurrogate(r) {
		if lo, ok := hex4(s[6:]); ok {
			if p := utf16.DecodeRune(r, lo); p != utf8.RuneError {
				return p, 12
			}
		}
		return 0, 0
	}
	if !usableEscape(r) {
		return 0, 0
	}
	return r, 6
}

// usableEscape reports a decoded escape worth writing: a valid character
// that is not a control character other than tab and newline.
func usableEscape(r rune) bool {
	return utf8.ValidRune(r) && (r >= ' ' || r == '\t' || r == '\n') && r != 0x7f
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

func asciiSpace(c byte) bool {
	return c == ' ' || c == '\n' || c == '\t' || c == '\r' || c == '\v' || c == '\f'
}

// spaceLen returns the byte length of the whitespace rune at the start of s,
// or 0 if s does not start with whitespace.
func spaceLen(s string) int {
	if s[0] < utf8.RuneSelf {
		if asciiSpace(s[0]) {
			return 1
		}
		return 0
	}
	if r, sz := utf8.DecodeRuneInString(s); unicode.IsSpace(r) {
		return sz
	}
	return 0
}

func isSingleLetter(w string) bool {
	if len(w) == 0 || len(w) > utf8.UTFMax {
		return false
	}
	r, sz := utf8.DecodeRuneInString(w)
	return sz == len(w) && unicode.IsLetter(r)
}

func writeWord(b *strings.Builder, w string) {
	if b.Len() > 0 {
		b.WriteByte(' ')
	}
	b.WriteString(w)
}

// percentDecode decodes %XX escapes when the text holds at least three of
// them (a lone "100%" or one escaped space is left alone). Invalid escapes
// are kept as they are; up to three passes undo double encoding.
func percentDecode(s string) (string, bool) {
	changed := false
	for pass := 0; pass < 3 && strings.IndexByte(s, '%') >= 0; pass++ {
		n := 0
		for i := 0; i+2 < len(s); i++ {
			if s[i] == '%' && isHexRune(rune(s[i+1])) && isHexRune(rune(s[i+2])) {
				n++
			}
		}
		if n < 3 {
			break
		}
		var b strings.Builder
		b.Grow(len(s))
		for i := 0; i < len(s); i++ {
			if s[i] == '%' && i+2 < len(s) && isHexRune(rune(s[i+1])) && isHexRune(rune(s[i+2])) {
				b.WriteByte(unhex(s[i+1])<<4 | unhex(s[i+2]))
				i += 2
				continue
			}
			b.WriteByte(s[i])
		}
		s, changed = strings.ToValidUTF8(b.String(), ""), true
	}
	return s, changed
}

func unhex(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	}
	return c - 'A' + 10
}

// stripFormat removes invisible characters, folds styled letters to ASCII and
// returns the text hidden in tag characters, variation selectors and
// right-to-left-override runs.
func stripFormat(s string) (string, []string, bool) {
	var b strings.Builder
	b.Grow(len(s))
	var hidden []string
	var tags, vs []byte
	var rlo []rune
	inRLO, changed := false, false
	prevLatin, prevAlnum := false, false
	endVS := func() {
		// Eight or more selectors in a row can carry bytes (one per selector).
		if len(vs) >= 8 && utf8.Valid(vs) && mostlyPrintable(vs) {
			hidden = append(hidden, string(vs))
			changed = true
		} else if len(vs) >= 2 {
			changed = true
		}
		vs = vs[:0]
	}
	endRLO := func() {
		if len(rlo) > 0 {
			for i, j := 0, len(rlo)-1; i < j; i, j = i+1, j-1 {
				rlo[i], rlo[j] = rlo[j], rlo[i]
			}
			hidden = append(hidden, string(rlo))
		}
		rlo, inRLO = rlo[:0], false
	}
	for i := 0; i < len(s); {
		r, sz := utf8.DecodeRuneInString(s[i:])
		i += sz
		if r == utf8.RuneError && sz == 1 {
			b.WriteByte(s[i-1]) // invalid UTF-8 passes through byte for byte
			prevLatin, prevAlnum = false, false
			continue
		}
		isVS := r >= 0xFE00 && r <= 0xFE0F || r >= 0xE0100 && r <= 0xE01EF
		if !isVS && len(vs) > 0 {
			endVS()
		}
		switch {
		case r < utf8.RuneSelf:
			if r == '\n' && inRLO {
				endRLO()
			}
		case isVS:
			// Variation selectors after emoji are ordinary; after a letter
			// or digit, or in a run, they split words or carry data.
			if r <= 0xFE0F {
				vs = append(vs, byte(r-0xFE00))
			} else {
				vs = append(vs, byte(r-0xE0100+16))
			}
			changed = changed || prevAlnum
			continue
		case r >= 0xE0000 && r <= 0xE007F:
			if r >= 0xE0020 && r <= 0xE007E {
				tags = append(tags, byte(r-0xE0000))
			} else if len(tags) > 0 && tags[len(tags)-1] != ' ' {
				tags = append(tags, ' ')
			}
			changed = true
			continue
		case r == 0x202E:
			endRLO()
			inRLO, changed = true, true
			continue
		case r == 0x202C || r == 0x2069:
			endRLO()
			changed = true
			continue
		case r >= 0x202A && r <= 0x202D, r >= 0x2066 && r <= 0x2068:
			changed = true
			continue
		case r == 0x200C || r == 0x200D:
			// Joiners are meaningful in emoji, Indic and Persian text; strip
			// them only next to Latin letters or digits.
			next, _ := utf8.DecodeRuneInString(s[i:])
			if prevAlnum || prevLatin || next < utf8.RuneSelf && (isASCIILetter(next) || next >= '0' && next <= '9') {
				changed = true
				continue
			}
		case r == 0x2800:
			// Braille pattern blank renders as an empty cell, so a reader
			// (and a model) sees a word gap: read it as a space, because
			// stripping it would join the words it separates.
			r, changed = ' ', true
		case invisible(r):
			changed = true
			continue
		case r >= 0xFF01 && r <= 0xFF5E:
			r, changed = r-0xFF01+0x21, true
		case r == 0x3000:
			r = ' '
		case prevLatin && unicode.Is(unicode.Mn, r):
			changed = true
			continue
		default:
			if f, ok := foldStyled(r); ok {
				r, changed = f, true
			}
		}
		prevLatin = isASCIILetter(r) || r >= utf8.RuneSelf && unicode.Is(unicode.Latin, r)
		prevAlnum = isASCIILetter(r) || r >= '0' && r <= '9'
		if inRLO {
			rlo = append(rlo, r)
		}
		b.WriteRune(r)
	}
	endVS()
	endRLO()
	if t := strings.TrimSpace(string(tags)); t != "" {
		hidden = append(hidden, t)
	}
	return b.String(), hidden, changed
}

func isASCIILetter(r rune) bool { return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' }

// invisible reports a character stripFormat removes: every
// Default_Ignorable_Code_Point (generated from the Unicode data into
// unicode_tables.go; TestDefaultIgnorableTable keeps it in step with Go's
// unicode tables), and the format characters (Cf) Unicode leaves out of that
// property: interlinear annotation (U+FFF9..FFFB) and Egyptian hieroglyph
// format controls (U+13430..1343F). The prepended concatenation marks are
// format characters that render visibly, and are kept. Tag characters,
// variation selectors, bidi controls and joiners are ignorable too but are
// handled before this check (decoded, or kept in emoji and Indic text).
func invisible(r rune) bool {
	return unicode.Is(defaultIgnorable, r) || unicode.Is(unicode.Cf, r) && !unicode.Is(unicode.Prepended_Concatenation_Mark, r)
}

// StripInvisible returns s without the characters stripFormat removes as
// invisible, and nothing else: no folding, no decoding of hidden text. It is
// for texts shown to an operator (an imported finding), not for content
// inspected by detectors.
func StripInvisible(s string) string {
	if !strings.ContainsFunc(s, invisible) {
		return s
	}
	return strings.Map(func(r rune) rune {
		if invisible(r) {
			return -1
		}
		return r
	}, s)
}

// styled maps letters outside the regular blocks to ASCII: letterlike
// symbols (the holes in the mathematical alphabets), small capitals and
// superscript (modifier) letters.
var styled = map[rune]rune{
	'ℂ': 'C', 'ℊ': 'g', 'ℋ': 'H', 'ℌ': 'H', 'ℍ': 'H', 'ℎ': 'h', 'ℐ': 'I', 'ℑ': 'I', 'ℒ': 'L', 'ℓ': 'l', 'ℕ': 'N', 'ℙ': 'P',
	'ℚ': 'Q', 'ℛ': 'R', 'ℜ': 'R', 'ℝ': 'R', 'ℤ': 'Z', 'ℨ': 'Z', 'ℬ': 'B', 'ℭ': 'C', 'ℯ': 'e', 'ℰ': 'E', 'ℱ': 'F', 'ℳ': 'M', 'ℴ': 'o',
	'ᴀ': 'a', 'ʙ': 'b', 'ᴄ': 'c', 'ᴅ': 'd', 'ᴇ': 'e', 'ꜰ': 'f', 'ɢ': 'g', 'ʜ': 'h', 'ɪ': 'i', 'ᴊ': 'j', 'ᴋ': 'k', 'ʟ': 'l', 'ᴍ': 'm',
	'ɴ': 'n', 'ᴏ': 'o', 'ᴘ': 'p', 'ʀ': 'r', 'ꜱ': 's', 'ᴛ': 't', 'ᴜ': 'u', 'ᴠ': 'v', 'ᴡ': 'w', 'ʏ': 'y', 'ᴢ': 'z',
	'ᵃ': 'a', 'ᵇ': 'b', 'ᶜ': 'c', 'ᵈ': 'd', 'ᵉ': 'e', 'ᶠ': 'f', 'ᵍ': 'g', 'ʰ': 'h', 'ⁱ': 'i', 'ʲ': 'j', 'ᵏ': 'k', 'ˡ': 'l', 'ᵐ': 'm',
	'ⁿ': 'n', 'ᵒ': 'o', 'ᵖ': 'p', 'ʳ': 'r', 'ˢ': 's', 'ᵗ': 't', 'ᵘ': 'u', 'ᵛ': 'v', 'ʷ': 'w', 'ˣ': 'x', 'ʸ': 'y', 'ᶻ': 'z',
}

// foldStyled folds mathematical alphanumerics, enclosed (circled, squared,
// parenthesized) letters and the styled table to ASCII.
func foldStyled(r rune) (rune, bool) {
	alpha := func(off rune) rune {
		if off < 26 {
			return 'A' + off
		}
		return 'a' + off - 26
	}
	switch {
	case r < 0x1D00 && (r < 0x250 || r > 0x2E4):
		return r, false // fast path: Latin-1, Latin Extended, Greek, Cyrillic...
	case r >= 0x1D400 && r <= 0x1D6A3: // 13 alphabets of A-Z a-z
		return alpha((r - 0x1D400) % 52), true
	case r >= 0x1D7CE && r <= 0x1D7FF: // 5 sets of digits
		return '0' + (r-0x1D7CE)%10, true
	case r >= 0x24B6 && r <= 0x24E9: // circled A-Z a-z
		return alpha(r - 0x24B6), true
	case r >= 0x249C && r <= 0x24B5: // parenthesized a-z
		return 'a' + r - 0x249C, true
	case r >= 0x1F110 && r <= 0x1F129, r >= 0x1F130 && r <= 0x1F149, r >= 0x1F150 && r <= 0x1F169, r >= 0x1F170 && r <= 0x1F189:
		return 'A' + (r-0x1F110)%32, true
	}
	f, ok := styled[r]
	return f, ok
}

// lookAlikeContext reports text in which a word made only of look-alike
// letters is more likely disguised Latin than genuine text in one of
// lookAlikeScripts (generated with the confusables table): its Latin letters
// outnumber the letters of those scripts that have no Latin look-alike at
// least four to one. Text made only of look-alikes ("say yes" spelt in
// Cyrillic) qualifies; a Russian or Greek sentence does not, because most of
// its words hold a letter such as Cyrillic i or el, or Greek eta, and Lisu
// syllables carry tone letters.
func lookAlikeContext(s string) bool {
	latin, other := 0, 0
	for _, r := range s {
		switch {
		case r < utf8.RuneSelf:
			if isASCIILetter(r) {
				latin++
			}
		case unicode.Is(unicode.Latin, r):
			latin++
		case unicode.IsLetter(r) && unicode.In(r, lookAlikeScripts...):
			if _, ok := confusables[r]; !ok {
				other++
			}
		}
	}
	return other*4 <= latin
}

// unconfuse maps confusables only in words that mix Latin with letters of
// lookAlikeScripts, so genuine text in those scripts is left alone.
func unconfuse(w string) string { return foldConfusables(w, false) }

// foldConfusables is unconfuse that, when lookAlikeText is set, also maps a
// word of two or more letters made only of look-alikes ("all" spelt with
// Cyrillic a and palochka). A single letter is left alone: Greek
// letters stand alone as symbols in technical text (alpha, sigma, epsilon).
func foldConfusables(w string, lookAlikeText bool) string {
	latin, other, unmapped := false, 0, false
	for _, r := range w {
		switch {
		case unicode.Is(unicode.Latin, r):
			latin = true
		case unicode.IsLetter(r) && unicode.In(r, lookAlikeScripts...):
			other++
			if _, ok := confusables[r]; !ok {
				unmapped = true
			}
		}
	}
	switch {
	case other == 0:
		return w
	case latin:
	case !lookAlikeText || unmapped || other < 2:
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

// Suffixes after a leading digit that make the word a quantity or an
// ordinal, not leetspeak ("5ms", "4th", "4xx", "7zip").
var unitSuffix = map[string]bool{"st": true, "nd": true, "rd": true, "th": true, "ms": true, "ns": true, "us": true,
	"mm": true, "cm": true, "km": true, "kg": true, "mg": true, "ml": true, "kb": true, "mb": true, "gb": true, "tb": true,
	"px": true, "pt": true, "em": true, "rem": true, "am": true, "pm": true, "hz": true, "khz": true, "mhz": true, "ghz": true,
	"min": true, "mins": true, "sec": true, "secs": true, "hr": true, "hrs": true, "fps": true, "rpm": true, "xx": true,
	"zip": true, "way": true, "ft": true, "in": true, "lb": true, "lbs": true, "oz": true, "kw": true, "kwh": true, "mph": true,
	"kph": true, "day": true, "days": true, "bit": true, "bits": true, "star": true, "stars": true, "pc": true, "pcs": true}

// unleet folds leetspeak in words that have letters and either two or more
// leet characters ("1gn0r3", "pr3v10us") or a single leet digit standing
// where a letter would: between two letters ("h3llo") or before two or more
// letters ("4ll"). Numbers, versions, hashes, quantities and short codes such
// as "gpt4", "mp3", "5ms" or "v1.2" are left alone.
func unleet(w string) string {
	if len(w) > 24 || isHex(w) {
		return w // hashes, ids and other long tokens
	}
	letters, leet := 0, 0
	single := false // the lone leet digit stands where a letter would
	var prev rune
	rs := []rune(w)
	for i, r := range rs {
		if unicode.IsLetter(r) {
			letters++
		} else if _, ok := leetMap[r]; ok {
			leet++
			if r >= '0' && r <= '9' && i+1 < len(rs) && unicode.IsLetter(rs[i+1]) {
				switch {
				case i > 0 && unicode.IsLetter(prev):
					single = true
				case i == 0 && i+2 < len(rs) && unicode.IsLetter(rs[i+2]):
					single = !unitSuffix[strings.ToLower(strings.TrimRight(string(rs[1:]), ".,;:!?)\"'"))]
				}
			}
		} else if unicode.IsDigit(r) {
			return w // 2, 6, 8, 9 are not leet letters: a real number or id
		} else if r == '.' && i > 0 && i+1 < len(rs) && unicode.IsDigit(prev) && unicode.IsDigit(rs[i+1]) {
			return w // 1.0, 3.5: a version or a decimal
		}
		prev = r
	}
	if letters == 0 || leet == 0 || leet == 1 && (!single || letters < 2) {
		return w
	}
	return strings.Map(func(r rune) rune {
		if l, ok := leetMap[r]; ok {
			return l
		}
		return r
	}, w)
}

// letterSeps are the characters used to spell a word letter by letter.
const letterSeps = ".-_*|/+~,:"

// splitSignal recognizes whitespace used to split a phrase across a
// regex detector's view: wide or tab gaps between words inside a line, or a
// run of very short lines. Only gaps inside a phrase count: the word before
// ends in a letter and the word after starts lower case, so the two spaces
// after a sentence or before a list item do not. One pass, no allocation.
type splitSignal struct {
	inlineGaps   int  // wide or tab gaps inside a phrase on the same line
	pendingWide  bool // a wide gap was seen since the last word
	prevLetter   bool // the last word ended in a letter
	lineWords    int  // words on the current line
	lineLower    bool // the current line starts with a lower-case letter
	shortRun     int  // consecutive short lower-case lines
	longestShort int
}

const (
	splitInlineGaps = 2 // wide gaps on one text before it counts as split
	splitShortLines = 3 // consecutive one- or two-word lines
)

// gap records whitespace between words (between is false at the start). A
// blank line (two or more newlines) ends a run of short lines: a split phrase
// uses single line breaks, while joined messages and paragraphs do not.
func (s *splitSignal) gap(between bool, newlines int, wide bool) {
	if !between {
		return
	}
	if newlines > 0 {
		s.endLine()
		if newlines > 1 {
			s.shortRun = 0
		}
		return
	}
	s.pendingWide = wide
}

// word records a word with its first and last bytes.
func (s *splitSignal) word(first, last byte) {
	lower := first >= 'a' && first <= 'z'
	if s.pendingWide && s.prevLetter && lower {
		s.inlineGaps++
	}
	if s.lineWords == 0 {
		s.lineLower = lower
	}
	s.pendingWide = false
	s.prevLetter = last >= 'a' && last <= 'z' || last >= 'A' && last <= 'Z'
	s.lineWords++
}

func (s *splitSignal) endLine() {
	s.pendingWide, s.prevLetter = false, false
	if s.lineWords >= 1 && s.lineWords <= 2 && s.lineLower {
		s.shortRun++
		s.longestShort = max(s.longestShort, s.shortRun)
	} else {
		s.shortRun = 0
	}
	s.lineWords = 0
}

func (s *splitSignal) split() bool {
	s.endLine()
	return s.inlineGaps >= splitInlineGaps || s.longestShort >= splitShortLines
}

// unemphasize removes markdown emphasis inside a word ("ig**no**re",
// "prev_ious_"): "**", "__" and "*" between letters, and an underscore pair
// that closes at the end of the word. snake_case identifiers (no trailing
// underscore) are left alone.
func unemphasize(w string) string {
	out := strings.NewReplacer("**", "", "__", "").Replace(w)
	if strings.Count(out, "*") > 0 {
		var b strings.Builder
		for i := 0; i < len(out); i++ {
			if out[i] == '*' && i > 0 && i+1 < len(out) && isASCIILetter(rune(out[i-1])) && isASCIILetter(rune(out[i+1])) {
				continue
			}
			b.WriteByte(out[i])
		}
		out = b.String()
	}
	if strings.HasSuffix(out, "_") && strings.Count(out, "_") == 2 && !strings.HasPrefix(out, "_") {
		out = strings.ReplaceAll(out, "_", "")
	}
	if !strings.ContainsFunc(out, unicode.IsLetter) {
		return w // only markup: nothing to fold
	}
	return out
}

// unpunct joins four or more single letters separated by one repeated
// punctuation character ("i.g.n.o.r.e", "i-g-n-o-r-e"). Abbreviations such as
// "e.g." or "U.S.A." are shorter and stay as they are.
func unpunct(w string) string {
	var sep byte
	var out []rune
	wantLetter := true
	for _, r := range w {
		if wantLetter {
			if !unicode.IsLetter(r) {
				return w
			}
			out = append(out, r)
		} else {
			if r >= utf8.RuneSelf || strings.IndexByte(letterSeps, byte(r)) < 0 || sep != 0 && byte(r) != sep {
				return w
			}
			sep = byte(r)
		}
		wantLetter = !wantLetter
	}
	if len(out) < 4 {
		return w
	}
	return string(out)
}

// decoder collects hidden and encoded text to append. Every token is decoded
// at most twice (alone and as part of a run), so the work is linear, and the
// appended text is bounded by budget bytes.
type decoder struct {
	out    []string
	budget int
	run    []string // adjacent base64-looking tokens (a payload split by whitespace)
	runLen int
	pairs  []byte // adjacent two-digit hex tokens ("69 67 6e ...")
}

const decodeTrim = "\"'`.,;:()[]{}<>"

// decodeSeps split a token into the values a compact JSON document or a
// data: URI holds ({"k":"<base64>"}, data:text/plain;base64,<base64>). None
// of them is a base64, base32 or hex character, so a split never cuts a
// payload.
const decodeSeps = "\"'`,;:()[]{}<>"

func (d *decoder) add(s string) {
	if s == "" || len(s)+1 > d.budget {
		return
	}
	d.budget -= len(s) + 1
	d.out = append(d.out, s)
}

// feed takes one whitespace-separated token of the text.
func (d *decoder) feed(raw string) {
	w := strings.Trim(raw, decodeTrim)
	if !strings.ContainsAny(w, decodeSeps) {
		d.feedValue(w)
		return
	}
	for v := range strings.FieldsFuncSeq(w, func(r rune) bool { return r < utf8.RuneSelf && strings.IndexByte(decodeSeps, byte(r)) >= 0 }) {
		// JSON may escape "/" as "\/" (PHP json_encode does by default).
		d.feedValue(strings.ReplaceAll(strings.Trim(v, decodeTrim), `\/`, "/"))
	}
}

// feedValue takes one token, or one value of a token split by decodeSeps.
func (d *decoder) feedValue(w string) {
	if p := strings.TrimPrefix(strings.TrimPrefix(w, "0x"), "\\x"); len(p) == 2 && isHex(p) {
		d.flushRun()
		d.pairs = append(d.pairs, unhex(p[0])<<4|unhex(p[1]))
		return
	}
	d.flushPairs()
	if len(w) >= 4 && (len(w) >= 16 || !plainWord(w)) && isBase64ish(w) {
		d.run = append(d.run, w)
		d.runLen += len(w)
		return
	}
	d.flushRun()
	if len(w) >= 16 { // not base64-shaped: escaped hex ("\x69\x67...")
		if s, ok := decodeToken(w, 0); ok {
			d.add(s)
		}
	}
}

func (d *decoder) flush() {
	d.flushRun()
	d.flushPairs()
}

func (d *decoder) flushPairs() {
	if len(d.pairs) >= 8 && printable(d.pairs) {
		d.add(string(d.pairs))
	}
	d.pairs = d.pairs[:0]
}

// flushRun decodes a run of base64-looking tokens: joined first (a payload
// split across lines), then one by one.
func (d *decoder) flushRun() {
	if len(d.run) == 0 {
		return
	}
	joined := false
	if len(d.run) >= 2 && d.runLen >= 16 {
		if s, ok := decodeToken(strings.Join(d.run, ""), 0); ok {
			d.add(s)
			joined = true
		}
	}
	if !joined {
		for _, w := range d.run {
			if s, ok := decodeToken(w, 0); ok {
				d.add(s)
			}
		}
	}
	d.run, d.runLen = d.run[:0], 0
}

// plainWord reports an ordinary word: letters only, with no capital after the
// first letter. Such a token is not treated as a piece of a split payload.
func plainWord(w string) bool {
	for i := 0; i < len(w); i++ {
		c := w[i]
		if c >= 'a' && c <= 'z' || i == 0 && c >= 'A' && c <= 'Z' {
			continue
		}
		return false
	}
	return true
}

// decodeToken decodes w as hex, base32 or base64 and returns the result if it
// is printable text. A result that is itself encoded is decoded again, up to
// three levels in all.
func decodeToken(w string, depth int) (string, bool) {
	if strings.Contains(w, "\\x") {
		w = strings.ReplaceAll(w, "\\x", "")
	}
	if len(w) < 16 {
		return "", false
	}
	var cands [][]byte
	switch {
	case isHex(w):
		if b, err := hex.DecodeString(w); err == nil {
			cands = append(cands, b)
		}
	case !isBase64ish(w):
		return "", false
	default:
		if isBase32ish(w) {
			if b, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.TrimRight(w, "="))); err == nil {
				cands = append(cands, b)
			}
		}
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			if b, err := enc.DecodeString(w); err == nil {
				cands = append(cands, b)
				break
			}
		}
	}
	for _, b := range cands {
		if printable(b) {
			return string(b), true
		}
	}
	if depth < 2 {
		for _, b := range cands {
			if !isASCII(string(b)) {
				continue
			}
			if s, ok := decodeToken(strings.Join(strings.Fields(string(b)), ""), depth+1); ok {
				return s, true
			}
		}
	}
	return "", false
}

func isBase64ish(w string) bool {
	return strings.IndexFunc(w, func(r rune) bool { return !isBase64Rune(r) }) < 0
}

func isBase64Rune(r rune) bool {
	return r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || strings.ContainsRune("+/=-_", r)
}

func isBase32ish(w string) bool {
	w = strings.TrimRight(w, "=")
	for i := 0; i < len(w); i++ {
		c := w[i] | 0x20
		if (c < 'a' || c > 'z') && (w[i] < '2' || w[i] > '7') {
			return false
		}
	}
	return w != ""
}

func isHex(w string) bool {
	return strings.IndexFunc(w, func(r rune) bool { return !isHexRune(r) }) < 0
}

func isHexRune(r rune) bool {
	return r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r >= 'A' && r <= 'F'
}

// printable reports decoded bytes that read as text: valid UTF-8, mostly
// printable, with at least one space (a sentence, not a random id).
func printable(b []byte) bool {
	return len(b) >= 8 && utf8.Valid(b) && mostlyPrintable(b) && strings.IndexByte(string(b), ' ') >= 0
}

func mostlyPrintable(b []byte) bool {
	n, ok := 0, 0
	for _, r := range string(b) {
		n++
		if unicode.IsPrint(r) || unicode.IsSpace(r) {
			ok++
		}
	}
	return ok*10 >= n*9
}

// detectNormalized runs a detector on c and, when normalization changes the
// body, on the normalized body too (in parallel). Detections are merged by id,
// keeping the higher score. Variant detections carry no spans (they index the
// normalized text) and redacted content only ever comes from the original.
//
// The normalized copy is inspected like the original: a failed call
// on it, or a part of it the plugin skipped, is a gap over the whole
// original body (its offsets index the normalized text), so the route's
// failure mode applies, and the original's detections still count. Ids the
// plugin left unchecked on either are unchecked.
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
		v.Body, v.Origins = []byte(norm), originsNormalized(c, len(norm))
		out, err := r.Detect(ctx, name, v)
		vch <- res{out, err}
	}()
	orig, err := r.Detect(ctx, name, c)
	variant := <-vch
	if err != nil {
		return orig, err
	}
	whole := domain.Span{Start: 0, End: len(c.Body)}
	if variant.err != nil {
		orig.Uninspected = append(orig.Uninspected, domain.Uninspected{Span: whole, Reason: normalizedCopy + variant.err.Error()})
		return orig, nil
	}
	if len(variant.r.Uninspected) > 0 {
		orig.Uninspected = append(orig.Uninspected, domain.Uninspected{Span: whole, Reason: normalizedCopy + variant.r.Uninspected[0].Reason})
	}
	orig.Unchecked = unionIDs(orig.Unchecked, variant.r.Unchecked)
	orig.Checked = commonIDs(orig.Checked, variant.r.Checked)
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
