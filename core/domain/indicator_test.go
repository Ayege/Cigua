package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
	"time"
)

const digestText = "# Test data\n\nThis file is a harmless fixture.\n"

func hexSum(s string) string {
	h := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(h[:])
}

// What an editor, git or an archive does to a text keeps its digest, which is
// the plain SHA-256 of a clean file; what an author changes does not.
func TestFileDigestNormalForm(t *testing.T) {
	want := hexSum(digestText)
	utf16le, utf16be := "\xff\xfe", "\xfe\xff"
	for _, r := range digestText {
		utf16le += string([]byte{byte(r), 0})
		utf16be += string([]byte{0, byte(r)})
	}
	for name, raw := range map[string]string{
		"as it is":             digestText,
		"CR LF":                strings.ReplaceAll(digestText, "\n", "\r\n"),
		"lone CR":              strings.ReplaceAll(digestText, "\n", "\r"),
		"byte order mark":      "\ufeff" + digestText,
		"UTF-16 little endian": utf16le,
		"UTF-16 big endian":    utf16be,
		"space at line ends":   strings.ReplaceAll(digestText, "\n", " \t\n"),
		"no last line break":   strings.TrimSuffix(digestText, "\n"),
		"empty lines at end":   digestText + "\n \n\n",
	} {
		if got := FileDigests([]byte(raw)); len(got) == 0 || got[0] != want {
			t.Errorf("%s: %v, want %s first", name, got, want)
		}
	}
	for name, raw := range map[string]string{
		"letter case":       strings.ToUpper(digestText),
		"space in a line":   strings.Replace(digestText, "harmless", " harmless", 1),
		"indentation":       " " + digestText,
		"empty line inside": strings.Replace(digestText, "\n\n", "\n\n\n", 1),
	} {
		for _, got := range FileDigests([]byte(raw)) {
			if got == want {
				t.Errorf("%s: the digest did not change", name)
			}
		}
	}
	// A published list has the digest of the bytes: that one matches too.
	crlf := strings.ReplaceAll(digestText, "\n", "\r\n")
	if got := FileDigests([]byte(crlf)); len(got) != 2 || got[1] != hexSum(crlf) {
		t.Errorf("CR LF: %v, want the digest of the bytes second", got)
	}
}

func TestFileDigestBinaryAndSmall(t *testing.T) {
	bin := "\x7fELF\x00" + strings.Repeat("\r\n \n", 20)
	if got := FileDigests([]byte(bin)); len(got) != 1 || got[0] != hexSum(bin) {
		t.Errorf("a binary file is hashed as it is: %v", got)
	}
	for _, small := range []string{"", "\n", "import os\n", strings.Repeat("a", 31)} {
		if got := FileDigests([]byte(small)); got != nil {
			t.Errorf("%q is in many skills and has the digests %v", small, got)
		}
	}
	if odd := "\xff\xfea" + strings.Repeat("b\x00", 40); FileDigests([]byte(odd))[0] != hexSum(odd) {
		t.Error("UTF-16 cut in the middle of a character is hashed as it is")
	}
}

func TestSkillDigest(t *testing.T) {
	entry := func(p, s string) SkillFileDigest { return DigestSkillFile(p, []byte(s)) }
	a, b := entry("SKILL.md", digestText), entry("scripts/run.sh", "echo ok\n")
	want := SkillDigest([]SkillFileDigest{a, b})
	// The recipe as the documentation gives it.
	if by := hexSum("SKILL.md\x00" + hexSum(digestText) + "\nscripts/run.sh\x00" + hexSum("echo ok\n") + "\n"); want != by {
		t.Errorf("%s, by hand %s", want, by)
	}
	in := []SkillFileDigest{b, a}
	if got := SkillDigest(in); got != want || in[0].Path != b.Path {
		t.Error("the order of the listing counts, or was changed")
	}
	if got := SkillDigest([]SkillFileDigest{entry("SKILL.md", strings.ReplaceAll(digestText, "\n", "\r\n")), b}); got != want {
		t.Error("line endings count")
	}
	for name, files := range map[string][]SkillFileDigest{
		"a file more":    {a, b, entry("x", "")},
		"a file less":    {a},
		"a file renamed": {a, entry("scripts/go.sh", "echo ok\n")},
		"another case":   {entry("skill.md", digestText), b},
		"swapped files":  {entry("SKILL.md", "echo ok\n"), entry("scripts/run.sh", digestText)},
	} {
		if SkillDigest(files) == want {
			t.Errorf("%s: the same digest", name)
		}
	}
}

func words(from, to int) string {
	var b strings.Builder
	for i := from; i < to; i++ {
		fmt.Fprintf(&b, "word%d ", i)
	}
	return b.String()
}

func TestNearSignature(t *testing.T) {
	base := words(0, 400)
	sig, ok := NewNearSignature([]byte(base))
	if !ok {
		t.Fatal("no signature")
	}
	for name, c := range map[string]struct {
		text string
		near bool
	}{
		"the same text":                      {base, true},
		"other case, layout and punctuation": {strings.ReplaceAll(strings.ToUpper(base), " ", ",\r\n"), true},
		"one word of 400 changed":            {strings.Replace(base, "word200 ", "other ", 1), true},
		"a line added":                       {base + "one more line at the end of it", true},
		"half of it other text":              {words(0, 200) + words(1000, 1200), false},
		"other text":                         {words(1000, 1400), false},
		"every tenth word changed":           {strings.ReplaceAll(base, "0 ", "x "), false},
	} {
		got, ok := NewNearSignature([]byte(c.text))
		if !ok || got.Near(sig) != c.near || sig.Near(got) != c.near || got.Near(sig) != (got.Agree(sig) >= NearMatch) {
			t.Errorf("%s: %d of 64 agree, near %v, want %v", name, got.Agree(sig), got.Near(sig), c.near)
		}
	}
	for name, text := range map[string]string{"short": words(0, 40), "empty": "", "binary": base + "\x00"} {
		if _, ok := NewNearSignature([]byte(text)); ok {
			t.Errorf("%s: has a signature", name)
		}
	}
	// 40 shingles of five words are 44 words.
	if _, ok := NewNearSignature([]byte(words(0, 44))); !ok {
		t.Error("a text with MinShingles shingles has no signature")
	}
	if _, ok := NewNearSignature([]byte(strings.Repeat("yes ", 5000))); ok {
		t.Error("one word repeated has one shingle, and a signature")
	}
	back, err := ParseNearSignature(sig.String())
	if err != nil || back != sig {
		t.Errorf("round trip: %v", err)
	}
	for _, bad := range []string{"", "00", strings.ToUpper(sig.String()), sig.String() + "00", strings.Repeat("g", 256)} {
		if _, err := ParseNearSignature(bad); err == nil {
			t.Errorf("%.20q parsed", bad)
		}
	}
	// The scheme is part of the feed's format: published values stay valid.
	if got := sig.String()[:16]; got != nearGolden {
		t.Errorf("the scheme changed: %s, want %s", got, nearGolden)
	}
}

const nearGolden = "ceb63555ef904f50"

func TestIndicatorOrderAndExpiry(t *testing.T) {
	host, file := Indicator{Kind: IndicatorHost, Value: "a"}, Indicator{Kind: IndicatorFileDigest, Value: "z"}
	if file.Compare(host) >= 0 || host.Compare(file) <= 0 || host.Compare(host) != 0 {
		t.Error("indicators are ordered by kind first")
	}
	at := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	f := IndicatorFeed{Expires: at, Indicators: []Indicator{{Campaign: "a"}, {Campaign: "b"}, {Campaign: "a"}}}
	if f.Expired(at.Add(-time.Second)) || !f.Expired(at) || f.Campaigns() != 2 {
		t.Error("expiry or campaigns")
	}
	for _, bad := range []string{"", "sha256:", strings.TrimPrefix(hexSum("x"), "sha256:"), strings.ToUpper(hexSum("x")), hexSum("x") + "0", "sha512:" + strings.Repeat("0", 64)} {
		if ParseDigest(bad) == nil {
			t.Errorf("%q parsed", bad)
		}
	}
	if err := ParseDigest(hexSum("x")); err != nil {
		t.Error(err)
	}
}
