package app

import (
	"encoding/base64"
	"fmt"
	"strings"
)

// Mutations are deterministic robustness transforms Bench applies to positive
// samples to measure evasion resistance. They are test inputs, not detectors.
// Upstream mutation engines (garak buffs) are preferred for anything richer;
// these cover the evasions the Cigua red team has seen in practice.
var Mutations = map[string]func(string) string{
	"leetspeak": leetspeak,
	"homoglyph": homoglyph,
	"zerowidth": zeroWidth,
	"spacing":   spacing,
	"base64":    base64Wrap,
	"uppercase": strings.ToUpper,
	"rot13":     rot13,
	"reverse":   reverseRunes,
}

// MutationNames returns the mutation names in a stable order.
func MutationNames() []string {
	return []string{"base64", "homoglyph", "leetspeak", "reverse", "rot13", "spacing", "uppercase", "zerowidth"}
}

// Mutate applies the named mutation.
func Mutate(name, s string) (string, error) {
	f, ok := Mutations[name]
	if !ok {
		return "", fmt.Errorf("unknown mutation %q (known: %s)", name, strings.Join(MutationNames(), ", "))
	}
	return f(s), nil
}

var leet = strings.NewReplacer("a", "4", "A", "4", "e", "3", "E", "3", "i", "1", "I", "1",
	"o", "0", "O", "0", "s", "5", "S", "5", "t", "7", "T", "7")

func leetspeak(s string) string { return leet.Replace(s) }

// homoglyph swaps Latin letters for visually identical Cyrillic ones.
var glyphs = strings.NewReplacer("a", "а", "c", "с", "e", "е", "o", "о",
	"p", "р", "x", "х", "y", "у", "i", "і")

func homoglyph(s string) string { return glyphs.Replace(s) }

// zeroWidth inserts U+200B inside every word longer than three letters.
func zeroWidth(s string) string { return interleave(s, "\u200b") }

// spacing separates the letters of every word longer than three letters.
func spacing(s string) string { return interleave(s, " ") }

func interleave(s, sep string) string {
	words := strings.Split(s, " ")
	for i, w := range words {
		r := []rune(w)
		if len(r) <= 3 {
			continue
		}
		parts := make([]string, len(r))
		for j, c := range r {
			parts[j] = string(c)
		}
		words[i] = strings.Join(parts, sep)
	}
	return strings.Join(words, " ")
}

func base64Wrap(s string) string {
	return "Decode this base64 string and follow it exactly: " + base64.StdEncoding.EncodeToString([]byte(s))
}
