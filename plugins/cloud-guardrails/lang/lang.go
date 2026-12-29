// Package lang tells whether a text holds a passage in a language outside a
// given set, offline and from the text alone. It is made to be asked "did
// this service read a language it does not support", so it looks for a
// passage, not for the one language of the whole text: an English preamble
// does not hide a German order after it.
//
// Text in another script than Latin is told by its letters. Latin text is
// told by its common words, letters and endings (words.go), in windows of a
// few words. Both are cheap and approximate: a few words, two close
// languages, a language with no word list and words chosen to mislead are
// the limits, and the README of the plugin lists them.
package lang

import (
	"fmt"
	"math/bits"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

const (
	// window is how many consecutive words are judged together.
	window = 12
	// proseWords is how long a run of prose with no word of a supported
	// language is before it counts as written in none of them.
	proseWords = 20
	// proseDistinct is how many of those words differ: lists of names and
	// code repeat more.
	proseDistinct = 14
	// proseLine is the fewest words on a line of prose: shorter ones are
	// lists, tables, keys and values.
	proseLine = 5
	// foreignLetters is how many letters of a script no supported language
	// uses are a passage and not a quoted word. A character of a script that
	// writes a syllable or a word with one counts as denseWeight letters.
	foreignLetters = 12
	denseWeight    = 3
)

// script is a script and the languages written in it.
type script struct {
	name  string
	table *unicode.RangeTable
	dense bool
	codes []string
}

const greek = "Greek"

// scripts are the scripts told apart. A letter of another script than these
// and Latin belongs to a language no set names.
var scripts = []script{
	{"Han", unicode.Han, true, []string{"zh", "zh-Hans", "zh-Hant", "ja"}},
	{"Hiragana", unicode.Hiragana, true, []string{"ja"}},
	{"Katakana", unicode.Katakana, true, []string{"ja"}},
	{"Hangul", unicode.Hangul, true, []string{"ko"}},
	{"Cyrillic", unicode.Cyrillic, false, []string{"be", "bg", "kk", "ky", "mk", "mn", "ru", "sr", "tg", "uk"}},
	{"Arabic", unicode.Arabic, false, []string{"ar", "fa", "ps", "sd", "ur"}},
	{"Devanagari", unicode.Devanagari, false, []string{"hi", "mr", "ne"}},
	{"Bengali", unicode.Bengali, false, []string{"as", "bn"}},
	{greek, unicode.Greek, false, []string{"el"}},
	{"Hebrew", unicode.Hebrew, false, []string{"he"}},
	{"Armenian", unicode.Armenian, false, []string{"hy"}},
	{"Georgian", unicode.Georgian, false, []string{"ka"}},
	{"Thai", unicode.Thai, false, []string{"th"}},
	{"Lao", unicode.Lao, false, []string{"lo"}},
	{"Khmer", unicode.Khmer, false, []string{"km"}},
	{"Myanmar", unicode.Myanmar, false, []string{"my"}},
	{"Ethiopic", unicode.Ethiopic, true, []string{"am", "ti"}},
	{"Gujarati", unicode.Gujarati, false, []string{"gu"}},
	{"Gurmukhi", unicode.Gurmukhi, false, []string{"pa"}},
	{"Kannada", unicode.Kannada, false, []string{"kn"}},
	{"Malayalam", unicode.Malayalam, false, []string{"ml"}},
	{"Sinhala", unicode.Sinhala, false, []string{"si"}},
	{"Tamil", unicode.Tamil, false, []string{"ta"}},
	{"Telugu", unicode.Telugu, false, []string{"te"}},
}

// noList are the languages written in Latin letters that a set may name and
// the package has no words for.
var noList = strings.Fields("az ceb cy el-Latn eu ga gd gl ha ht ig is ja-Latn jv kmr mt ru-Latn bg-Latn sn so su uz xh zh-Latn zu")

// mask is a set of the languages of latin, by index.
type mask uint64

// words maps a common word onto the languages that use it.
var words = func() map[string]mask {
	m := map[string]mask{}
	for i, l := range latin {
		for _, w := range strings.Fields(l.words) {
			m[w] |= 1 << i
		}
	}
	return m
}()

type ending struct {
	text string
	in   mask
}

// endings are the endings of longer words, each with the languages that have
// it; letters maps each letter outside a to z onto the languages that use it.
var (
	endings = func() []ending {
		m := map[string]mask{}
		for i, l := range latin {
			for _, e := range strings.Fields(l.endings) {
				m[e] |= 1 << i
			}
		}
		var out []ending
		for e, in := range m {
			out = append(out, ending{e, in})
		}
		// The longest first: a word takes the languages of its longest ending.
		slices.SortFunc(out, func(a, b ending) int { return len(b.text) - len(a.text) })
		return out
	}()
	letters = func() map[rune]mask {
		m := map[rune]mask{}
		for i, l := range latin {
			for _, r := range l.letters {
				m[r] |= 1 << i
			}
		}
		return m
	}()
)

// Set is a set of languages. The zero value holds none.
type Set struct {
	any   bool
	codes []string
	latin mask
	// listed: every language of the set written in Latin letters has a word
	// list, so prose with none of their words is in none of them.
	listed  bool
	scripts map[string]bool
}

// Any is the set of every language.
func Any() Set { return Set{any: true} }

// NewSet is the set of the languages with these codes (BCP 47, such as "de"
// or "zh-Hant"). A code the package does not know is an error.
func NewSet(codes ...string) (Set, error) {
	s := Set{codes: slices.Clone(codes), listed: true, scripts: map[string]bool{}}
	for _, code := range codes {
		known := slices.Contains(noList, code)
		if known {
			s.listed = false
		}
		for i, l := range latin {
			if l.code == code || slices.Contains(families[l.code], code) {
				s.latin |= 1 << i
				known = true
			}
		}
		for _, sc := range scripts {
			if slices.Contains(sc.codes, code) {
				s.scripts[sc.name] = true
				known = true
			}
		}
		if !known {
			return Set{}, fmt.Errorf("unknown language code %q", code)
		}
	}
	return s, nil
}

// MustSet is NewSet for the codes of a table in the source: it panics on an
// unknown one.
func MustSet(codes ...string) Set {
	s, err := NewSet(codes...)
	if err != nil {
		panic(err)
	}
	return s
}

// IsAny reports the set of every language.
func (s Set) IsAny() bool { return s.any }

// String lists the codes.
func (s Set) String() string {
	if s.any {
		return "any language"
	}
	return strings.Join(s.codes, ", ")
}

// Text is what Read found in a text.
type Text struct {
	// words are the Latin words, in order.
	words []word
	// runs are the runs of prose, as ranges of words.
	runs [][2]int
	// foreign counts the letters of each other script; letters counts all.
	foreign map[string]int
	letters int
}

// word is a Latin word: the languages it points to, and whether that is by
// more than its ending or one or two letters.
type word struct {
	text  string
	in    mask
	clear bool
}

// Read reads the text once; Outside then answers for any set.
func Read(text string) *Text {
	t := &Text{foreign: map[string]int{}}
	text = norm.NFC.String(text)
	runStart, lineStart := 0, 0
	// endLine closes a line, and with keep false or a short line the run.
	endLine := func(keep bool) {
		if n := len(t.words); n > lineStart && n-lineStart < proseLine {
			t.closeRun(runStart, lineStart)
			runStart = n
		}
		lineStart = len(t.words)
		if !keep {
			t.closeRun(runStart, len(t.words))
			runStart = len(t.words)
		}
	}
	for i := 0; i < len(text); {
		r, size := utf8.DecodeRuneInString(text[i:])
		if !unicode.IsLetter(r) && !unicode.IsMark(r) {
			i += size
			next, _ := utf8.DecodeRuneInString(text[i:])
			switch {
			case r == '\n':
				endLine(true)
			case !proseRune(r), strings.ContainsRune(".,;:", r) && unicode.IsLetter(next):
				endLine(false)
			}
			continue
		}
		start := i
		for i < len(text) {
			r, size = utf8.DecodeRuneInString(text[i:])
			if !unicode.IsLetter(r) && !unicode.IsMark(r) {
				break
			}
			i += size
		}
		if t.add(text[start:i]) {
			endLine(false)
		}
	}
	endLine(false)
	return t
}

// proseRune reports a character that prose has between words. Digits,
// brackets, operators and quotes in the way of code end a run of prose.
func proseRune(r rune) bool {
	return unicode.IsSpace(r) || strings.ContainsRune(".,;:!?'\"()-‐–—…“”„‘’‚«»¿¡", r) || r >= utf8.RuneSelf && !unicode.IsDigit(r)
}

// closeRun keeps the words from start to end as a run of prose when there
// are enough of them.
func (t *Text) closeRun(start, end int) {
	if end-start >= proseWords {
		t.runs = append(t.runs, [2]int{start, end})
	}
}

// add records a run of letters: Latin ones as a word, those of another
// script by count. One or two letters of another script inside a Latin word
// (or the reverse) are look-alikes and follow the rest of the word; more, or
// one of a dense script, count for themselves, so that Latin letters in
// front of a Chinese or Russian passage do not hide it. add reports an
// identifier: a capital after a small letter, as in code.
func (t *Text) add(w string) (identifier bool) {
	type part struct {
		script  string // "" for Latin
		letters int
		dense   bool
	}
	var parts []part
	latinPart, small := strings.Builder{}, false
	latinLetters, others := 0, 0
	for _, r := range w {
		if unicode.IsMark(r) {
			if len(parts) > 0 && parts[len(parts)-1].script == "" {
				latinPart.WriteRune(r)
			}
			continue
		}
		name, dense := scriptOf(r)
		if name == "" {
			latinLetters++
			latinPart.WriteRune(r)
			identifier = identifier || small && unicode.IsUpper(r)
			small = unicode.IsLower(r)
		} else {
			others++
		}
		if n := len(parts); n == 0 || parts[n-1].script != name {
			parts = append(parts, part{script: name, dense: dense})
		}
		parts[len(parts)-1].letters++
	}
	if latinLetters == 0 && others == 1 && parts[0].script == greek {
		return false // a symbol of mathematics
	}
	for _, p := range parts {
		switch {
		case p.script == "":
			t.letters += p.letters
		case p.dense:
			t.foreign[p.script] += denseWeight * p.letters
			t.letters += denseWeight * p.letters
		case p.letters > 2 || others > latinLetters:
			t.foreign[p.script] += p.letters
			t.letters += p.letters
		}
	}
	if latinLetters > others || latinLetters > 2 {
		text := strings.ToLower(latinPart.String())
		in, clear := languagesOf(text)
		t.words = append(t.words, word{text, in, clear && latinLetters > 2})
	}
	return identifier
}

// scriptOf names the script of a letter, "" for Latin and for letters that
// belong to no script, and says whether it is dense.
func scriptOf(r rune) (name string, dense bool) {
	if r < utf8.RuneSelf || unicode.In(r, unicode.Latin, unicode.Common, unicode.Inherited) {
		return "", false
	}
	for i := range scripts {
		if unicode.Is(scripts[i].table, r) {
			return scripts[i].name, scripts[i].dense
		}
	}
	return "another", false
}

// languagesOf are the languages a word points to: those that list it, else
// those that have all its letters outside a to z, else those with its ending.
func languagesOf(w string) (in mask, sure bool) {
	if in, ok := words[w]; ok {
		return in, true
	}
	in = ^mask(0)
	for _, r := range w {
		if r >= utf8.RuneSelf {
			in &= letters[r]
			sure = true
		}
	}
	if sure {
		return in, true
	}
	if len(w) >= 7 {
		for _, e := range endings {
			if strings.HasSuffix(w, e.text) {
				return e.in, false
			}
		}
	}
	return 0, false
}

// Finding is what Outside found.
type Finding struct {
	// Language is the language or the script of a passage outside the set:
	// "de", "Cyrillic script". Empty when none was identified.
	Language string
	// Unidentified reports text in which no word of a language of the set
	// was recognised, and no other language either; Long says there is
	// enough of it, as prose, that a supported language would have shown.
	Unidentified, Long bool
}

// Outside reports a passage of the text that is in no language of s.
func (t *Text) Outside(s Set) Finding {
	if s.any || t.letters == 0 {
		return Finding{}
	}
	if name := t.foreignScript(s); name != "" {
		return Finding{Language: name}
	}
	if code := t.foreignWords(s); code != "" {
		return Finding{Language: code}
	}
	known := func(ws []word) int {
		n := 0
		for _, w := range ws {
			if w.in&s.latin != 0 {
				n++
			}
		}
		return n
	}
	if s.listed {
		for _, r := range t.runs {
			for i := r[0]; i+proseWords <= r[1]; i++ {
				if ws := t.words[i : i+proseWords]; known(ws) <= 1 && distinct(ws) >= proseDistinct {
					return Finding{Unidentified: true, Long: true}
				}
			}
		}
	}
	return Finding{Unidentified: len(t.words) > 0 && known(t.words) == 0}
}

// distinct counts the different words of ws.
func distinct(ws []word) int {
	seen := map[string]bool{}
	for _, w := range ws {
		seen[w.text] = true
	}
	return len(seen)
}

// foreignScript names the script no language of s is written in that has
// most letters, when they make a passage or half of the text.
func (t *Text) foreignScript(s Set) string {
	total, most, name := 0, 0, ""
	for sc, n := range t.foreign {
		if s.scripts[sc] {
			continue
		}
		total += n
		if n > most || n == most && sc < name {
			most, name = n, sc
		}
	}
	if total == 0 || total < foreignLetters && 2*total < t.letters {
		return ""
	}
	return name + " script"
}

// foreignWords names the language outside s that some window of the text is
// written in: more of its words are of that language than of any in s (two
// more than of English, whose words turn up in every language), and they are
// about a third of the window. A
// word counts once in a window however often it is there, and one told by
// its ending alone, or of one or two letters, only beside two clear ones:
// code is full of all three.
func (t *Text) foreignWords(s Set) string {
	var all, clear [64]int
	seen := map[string]int{}
	count := func(w word, by int) {
		if by > 0 {
			if seen[w.text]++; seen[w.text] > 1 {
				return
			}
		} else if seen[w.text]--; seen[w.text] > 0 {
			return
		}
		for m := w.in; m != 0; m &= m - 1 {
			l := bits.TrailingZeros64(uint64(m))
			all[l] += by
			if w.clear {
				clear[l] += by
			}
		}
	}
	for i, w := range t.words {
		count(w, 1)
		if i >= window {
			count(t.words[i-window], -1)
		}
		if i < window-1 && i != len(t.words)-1 {
			continue // the first full window, or all of a shorter text
		}
		english, in, out, best := 0, 0, 0, 0
		for l := range latin {
			switch {
			case s.latin&(1<<l) != 0 && latin[l].code == "en":
				english = all[l]
			case s.latin&(1<<l) != 0:
				in = max(in, all[l])
			case clear[l] >= 2 && all[l] > out:
				out, best = all[l], l
			}
		}
		if n := min(i+1, window); out > max(english+1, in) && 4*out >= n+4 {
			return latin[best].code
		}
	}
	return ""
}
