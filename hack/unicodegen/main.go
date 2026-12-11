// Command unicodegen writes core/app/unicode_tables.go from the Unicode
// Character Database (B182, B183):
//
//   - defaultIgnorable: the Default_Ignorable_Code_Point property from
//     DerivedCoreProperties.txt, the characters a renderer shows as nothing.
//     Normalize strips them (or decodes them, for tag characters and
//     variation selectors), so none can split a word for a detector.
//   - confusables: the letters of the look-alike scripts (foldScripts) that
//     UTS #39 confusables.txt maps to one ASCII letter, which Normalize folds,
//     and lookAlikeScripts, the list of those scripts (B219).
//
// Usage:
//
//	go generate ./core/app                            # download the pinned version
//	go run ./hack/unicodegen -ucd DIR -out FILE       # from local copies
//	go run ./hack/unicodegen -check -out FILE         # fail when FILE is not a fresh generation
//
// Standard library and hack/internal/genfile only. The letter and script
// filters come from Go's unicode tables, so the command refuses a -version
// other than Go's unicode.Version: the output then depends only on the two
// input files, whose dates and SHA-256 digests it records. Two drift tests
// in core/app fail after a toolchain upgrade to a newer Unicode version:
// TestDefaultIgnorableTable when Go's tables derive a different
// Default_Ignorable_Code_Point set, and TestConfusablesTable on any newer
// version, because confusables.txt may have changed. Rerun this command
// with the matching -version. `make unicode-check` (CI) runs -check.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"go/format"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/ayege/cigua/hack/internal/genfile"
)

// Unicode 17.0.0 moved the UTS #39 data under /Public/<version>/security/.
const (
	derivedURL    = "https://www.unicode.org/Public/%s/ucd/DerivedCoreProperties.txt"
	confusableURL = "https://www.unicode.org/Public/%s/security/confusables.txt"
)

// foldScripts are the scripts whose look-alike letters are folded, by
// their names in Go's unicode.Scripts, sorted. Cyrillic and Greek were
// folded from a hand-written list before; the 2026-12-04 hardening review
// (S-NRM-2) found Armenian missing, and ADR-0010 listed Cherokee, Coptic and
// Lisu as known gaps (B219). The generated lookAlikeScripts repeats this
// list for core/app.
var foldScripts = []string{"Armenian", "Cherokee", "Coptic", "Cyrillic", "Greek", "Lisu"}

// smallCapital is the name prefix of the Latin small capitals, which
// confusables.txt gives as the prototype of many Cherokee, Coptic, Cyrillic
// and Greek small letters (Cyrillic ve, Coptic ni, Cherokee tlv). A small
// capital of one letter reads as that letter in lower case.
const smallCapital = "LATIN LETTER SMALL CAPITAL "

// kra (U+0138 LATIN SMALL LETTER KRA) is the prototype of Greek kappa,
// Cyrillic ka and Coptic kapa; it reads as k.
const kra = 0x0138

// extras are letters confusables.txt does not map to an ASCII letter but
// that read as one. Each needs a reason.
var extras = []entry{
	// No entry in confusables.txt 17.0.0; the review (S-NRM-2) names it.
	{0x03C7, 'x', "GREEK SMALL LETTER CHI"},
	// confusables.txt maps it to U+A793 LATIN SMALL LETTER C WITH BAR; the
	// hand-written list folded it to e, which is how it reads in a word.
	{0x03B5, 'e', "GREEK SMALL LETTER EPSILON"},
}

type entry struct {
	src, dst rune
	name     string
}

func main() {
	version := flag.String("version", "17.0.0", "Unicode version to generate from")
	ucd := flag.String("ucd", "", "directory with DerivedCoreProperties.txt and confusables.txt (default: download)")
	out := flag.String("out", "unicode_tables.go", "output file")
	check := flag.Bool("check", false, "compare a fresh generation with -out instead of writing it")
	flag.Parse()
	src, err := source(*version, *ucd)
	if err != nil {
		fmt.Fprintln(os.Stderr, "unicodegen:", err)
		os.Exit(1)
	}
	// -out is relative to the working directory or absolute, so genfile
	// joins it to an empty root. genfile writes and checks it as sdkgen and
	// refgen do their files (B425).
	os.Exit(genfile.Main("unicodegen", "", *check, map[string][]byte{*out: src},
		"the tables are not what the pinned Unicode data generates: run go generate ./core/app, and do not edit them by hand"))
}

// source loads the two Unicode files of version, from ucd or downloaded, and
// returns the generated tables.
func source(version, ucd string) ([]byte, error) {
	if version != unicode.Version {
		return nil, fmt.Errorf("go's unicode tables are Unicode %s: generate %s with a Go toolchain built on it, or generate %s (the letter and script filters come from Go's tables)",
			unicode.Version, version, unicode.Version)
	}
	derived, err := load(ucd, "DerivedCoreProperties.txt", fmt.Sprintf(derivedURL, version))
	if err != nil {
		return nil, err
	}
	conf, err := load(ucd, "confusables.txt", fmt.Sprintf(confusableURL, version))
	if err != nil {
		return nil, err
	}
	return generate(version, derived, conf)
}

// load reads name from dir, or downloads url when dir is empty.
func load(dir, name, url string) ([]byte, error) {
	if dir != "" {
		return os.ReadFile(filepath.Join(dir, name))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", url, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 16<<20))
}

// generate returns the formatted Go source of the tables.
func generate(version string, derived, conf []byte) ([]byte, error) {
	if !bytes.HasPrefix(derived, []byte("# DerivedCoreProperties-"+version+".txt")) {
		return nil, fmt.Errorf("DerivedCoreProperties.txt is not version %s", version)
	}
	if !bytes.Contains(conf, []byte("# Version: "+version+"\n")) {
		return nil, fmt.Errorf("confusables.txt is not version %s", version)
	}
	ranges, err := parseProperty(derived, "Default_Ignorable_Code_Point")
	if err != nil {
		return nil, err
	}
	folds, err := parseConfusables(conf)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "// Code generated by hack/unicodegen from Unicode %s data. DO NOT EDIT.\n//\n", version)
	fmt.Fprintf(&b, "// From https://www.unicode.org/Public/%s/:\n", version)
	fmt.Fprintf(&b, "// DerivedCoreProperties.txt (%s, sha256 %s)\n", fileDate(derived), sha256Hex(derived))
	fmt.Fprintf(&b, "// confusables.txt (%s, sha256 %s)\n\npackage app\n\nimport \"unicode\"\n\n", fileDate(conf), sha256Hex(conf))
	fmt.Fprintf(&b, "// unicodeDataVersion is the Unicode version of the tables below.\nconst unicodeDataVersion = %q\n\n", version)
	b.WriteString("// defaultIgnorable is the Default_Ignorable_Code_Point property: characters\n")
	b.WriteString("// a renderer shows as nothing when it does not support them.\n")
	b.WriteString("var defaultIgnorable = &unicode.RangeTable{\n")
	var r16, r32 []string
	latin := 0
	for _, r := range ranges {
		line := fmt.Sprintf("{Lo: 0x%04X, Hi: 0x%04X, Stride: 1},", r[0], r[1])
		if r[1] <= 0xFFFF {
			r16 = append(r16, line)
			if r[1] <= unicode.MaxLatin1 {
				latin++
			}
		} else {
			r32 = append(r32, line)
		}
	}
	fmt.Fprintf(&b, "R16: []unicode.Range16{\n%s\n},\n", strings.Join(r16, "\n"))
	fmt.Fprintf(&b, "R32: []unicode.Range32{\n%s\n},\n", strings.Join(r32, "\n"))
	fmt.Fprintf(&b, "LatinOffset: %d,\n}\n\n", latin)
	b.WriteString("// lookAlikeScripts are the scripts whose letters confusables folds.\n")
	b.WriteString("var lookAlikeScripts = []*unicode.RangeTable{")
	for i, name := range foldScripts {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString("unicode." + name)
	}
	b.WriteString("}\n\n")
	b.WriteString("// confusables maps letters of those scripts to the ASCII letter they look\n")
	b.WriteString("// like (UTS #39 confusables.txt, plus the extras in hack/unicodegen).\n")
	b.WriteString("var confusables = map[rune]rune{\n")
	for _, e := range folds {
		fmt.Fprintf(&b, "0x%04X: '%c', // %c %s\n", e.src, e.dst, e.src, e.name)
	}
	b.WriteString("}\n")
	return format.Source(b.Bytes())
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// fileDate returns the "# Date:" header value of a UCD file, without the time.
func fileDate(data []byte) string {
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		if d, ok := strings.CutPrefix(sc.Text(), "# Date: "); ok {
			d, _, _ = strings.Cut(d, ",")
			return d
		}
	}
	return "undated"
}

// parseProperty returns the merged code point ranges of one derived
// property section.
func parseProperty(data []byte, prop string) ([][2]rune, error) {
	var out [][2]rune
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "#")
		cps, name, ok := strings.Cut(line, ";")
		if !ok || strings.TrimSpace(name) != prop {
			continue
		}
		lo, hi, err := parseRange(strings.TrimSpace(cps))
		if err != nil {
			return nil, err
		}
		if n := len(out); n > 0 && out[n-1][1]+1 == lo {
			out[n-1][1] = hi
			continue
		}
		out = append(out, [2]rune{lo, hi})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no %s entries", prop)
	}
	return out, nil
}

func parseRange(s string) (rune, rune, error) {
	a, b, isRange := strings.Cut(s, "..")
	lo, err := parseCodePoint(a)
	if err != nil {
		return 0, 0, err
	}
	if !isRange {
		return lo, lo, nil
	}
	hi, err := parseCodePoint(b)
	return lo, hi, err
}

func parseCodePoint(s string) (rune, error) {
	v, err := strconv.ParseUint(strings.TrimSpace(s), 16, 32)
	if err != nil || v > unicode.MaxRune {
		return 0, fmt.Errorf("bad code point %q", s)
	}
	return rune(v), nil
}

// parseConfusables returns the fold entries, sorted by source.
func parseConfusables(data []byte) ([]entry, error) {
	scripts := make([]*unicode.RangeTable, len(foldScripts))
	for i, name := range foldScripts {
		if scripts[i] = unicode.Scripts[name]; scripts[i] == nil {
			return nil, fmt.Errorf("no Go unicode script %q", name)
		}
	}
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF}) // a UTF-8 byte order mark
	byRune := map[rune]entry{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		line, comment, _ := strings.Cut(sc.Text(), "#")
		f := strings.Split(line, ";")
		if len(f) < 3 {
			continue
		}
		srcs, dsts := strings.Fields(f[0]), strings.Fields(f[1])
		if len(srcs) != 1 || len(dsts) != 1 {
			continue
		}
		src, err := parseCodePoint(srcs[0])
		if err != nil {
			return nil, err
		}
		dst, err := parseCodePoint(dsts[0])
		if err != nil {
			return nil, err
		}
		// Letters only, and no modifier letters: U+037A GREEK YPOGEGRAMMENI
		// and the Lisu tone letters are marks, not letters of a word. Lisu
		// letters are caseless (Lo).
		if !unicode.IsLetter(src) || unicode.Is(unicode.Lm, src) || !unicode.In(src, scripts...) {
			continue
		}
		srcName, dstName := names(comment)
		dst, ok := asciiReading(dst, dstName)
		if !ok {
			continue
		}
		// The prototype of capital I is small l; a capital or caseless
		// look-alike of I reads as I.
		if dst == 'l' && !unicode.IsLower(src) {
			dst = 'I'
		}
		byRune[src] = entry{src, dst, srcName}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(byRune) == 0 {
		return nil, errors.New("no confusables entries")
	}
	for _, e := range extras {
		byRune[e.src] = e
	}
	out := make([]entry, 0, len(byRune))
	for _, e := range byRune {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].src < out[j].src })
	return out, nil
}

func asciiLetter(r rune) bool { return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' }

// asciiReading returns the ASCII letter a reader takes a prototype for:
// itself, the letter of a small capital, or k for kra.
func asciiReading(r rune, name string) (rune, bool) {
	switch {
	case asciiLetter(r):
		return r, true
	case r == kra:
		return 'k', true
	}
	if l, ok := strings.CutPrefix(name, smallCapital); ok && len(l) == 1 && asciiLetter(rune(l[0])) {
		return unicode.ToLower(rune(l[0])), true
	}
	return 0, false
}

// names returns the source and prototype character names from a
// confusables.txt comment: "( α → a ) GREEK SMALL LETTER ALPHA → LATIN SMALL
// LETTER A\t# ...".
func names(comment string) (src, dst string) {
	_, after, ok := strings.Cut(comment, ") ")
	if !ok {
		return "", ""
	}
	after, _, _ = strings.Cut(after, "#")
	src, dst, _ = strings.Cut(after, " →")
	return strings.TrimSpace(src), strings.TrimSpace(dst)
}
