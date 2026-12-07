package main

import (
	"slices"
	"strings"
	"testing"
)

// derivedSample is a cut of DerivedCoreProperties-17.0.0.txt: one other
// property, then Default_Ignorable_Code_Point with adjacent ranges.
const derivedSample = `# DerivedCoreProperties-17.0.0.txt
# Date: 2025-07-30, 23:55:08 GMT
0041..005A    ; Alphabetic # L&  [26] LATIN CAPITAL LETTER A..LATIN CAPITAL LETTER Z
00AD          ; Default_Ignorable_Code_Point # Cf       SOFT HYPHEN
2060..2064    ; Default_Ignorable_Code_Point # Cf   [5] WORD JOINER..INVISIBLE PLUS
2065          ; Default_Ignorable_Code_Point # Cn       <reserved-2065>
2066..206F    ; Default_Ignorable_Code_Point # Cf  [10] LEFT-TO-RIGHT ISOLATE..NOMINAL DIGIT SHAPES
E0000         ; Default_Ignorable_Code_Point # Cn       <reserved-E0000>
`

// confusablesSample is a cut of confusables.txt 17.0.0, with the cases the
// generator must skip.
const confusablesSample = "\xef\xbb\xbf# confusables.txt\n# Date: 2025-07-22, 05:49:37 GMT\n# Version: 17.0.0\n" +
	"03C1 ;\t0070 ;\tMA\t# ( ρ → p ) GREEK SMALL LETTER RHO → LATIN SMALL LETTER P\t# \n" +
	"0399 ;\t006C ;\tMA\t# ( Ι → l ) GREEK CAPITAL LETTER IOTA → LATIN SMALL LETTER L\t# \n" +
	"043A ;\t0138 ;\tMA\t# ( к → ĸ ) CYRILLIC SMALL LETTER KA → LATIN SMALL LETTER KRA\t# \n" +
	"0585 ;\t006F ;\tMA\t# ( օ → o ) ARMENIAN SMALL LETTER OH → LATIN SMALL LETTER O\t# \n" +
	"0431 ;\t0036 ;\tMA\t# ( б → 6 ) CYRILLIC SMALL LETTER BE → DIGIT SIX\t# \n" +
	"037A ;\t0069 ;\tMA\t# ( ͺ → i ) GREEK YPOGEGRAMMENI → LATIN SMALL LETTER I\t# \n" +
	"1D41A ;\t0061 ;\tMA\t# ( \U0001d41a → a ) MATHEMATICAL BOLD SMALL A → LATIN SMALL LETTER A\t# \n" +
	"044B ;\t0185 0069 ;\tMA\t# ( ы → ƅi ) CYRILLIC SMALL LETTER YERU → LATIN SMALL LETTER TONE SIX, LATIN SMALL LETTER I\t# \n"

func TestParseProperty(t *testing.T) {
	got, err := parseProperty([]byte(derivedSample), "Default_Ignorable_Code_Point")
	if err != nil {
		t.Fatal(err)
	}
	want := [][2]rune{{0x00AD, 0x00AD}, {0x2060, 0x206F}, {0xE0000, 0xE0000}}
	if !slices.Equal(got, want) {
		t.Fatalf("ranges = %X, want %X", got, want)
	}
	if _, err := parseProperty([]byte(derivedSample), "Missing_Property"); err == nil {
		t.Fatal("a property with no entries must fail")
	}
}

func TestParseConfusables(t *testing.T) {
	got, err := parseConfusables([]byte(confusablesSample))
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, e := range got {
		lines = append(lines, string([]rune{e.src, ' ', e.dst, ' '})+e.name)
	}
	want := []string{
		"Ι I GREEK CAPITAL LETTER IOTA",  // capital: the prototype l reads as I
		"ε e GREEK SMALL LETTER EPSILON", // extra
		"ρ p GREEK SMALL LETTER RHO",     // direct
		"χ x GREEK SMALL LETTER CHI",     // extra
		"к k CYRILLIC SMALL LETTER KA",   // through the kra prototype
		"օ o ARMENIAN SMALL LETTER OH",   // Armenian
	} // skipped: a digit target, a modifier letter, a Latin source, a two-letter target
	if !slices.Equal(lines, want) {
		t.Fatalf("entries:\n%s\nwant:\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
}

func TestGenerateChecksVersions(t *testing.T) {
	if _, err := generate("16.0.0", []byte(derivedSample), []byte(confusablesSample)); err == nil {
		t.Fatal("a DerivedCoreProperties.txt of another version must fail")
	}
	src, err := generate("17.0.0", []byte(derivedSample), []byte(confusablesSample))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"DO NOT EDIT", `const unicodeDataVersion = "17.0.0"`, "(2025-07-30)", "(2025-07-22)",
		"{Lo: 0x2060, Hi: 0x206F, Stride: 1}", "{Lo: 0xE0000, Hi: 0xE0000, Stride: 1}", "LatinOffset: 1", "0x03C1: 'p'"} {
		if !strings.Contains(string(src), s) {
			t.Errorf("generated source lacks %q", s)
		}
	}
}
