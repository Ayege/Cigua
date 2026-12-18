package app

import (
	"strings"
	"testing"
	"time"
)

// TestJSONReadings (B566): each reading is what a JSON decoder gives, and
// every decoded byte maps back to the bytes it was written as.
func TestJSONReadings(t *testing.T) {
	for _, c := range []struct {
		text string
		want []string // the readings, decoded once and then twice
	}{
		{`npm install evil`, nil},
		{`npm install\tevil`, []string{"npm install\tevil"}},
		{`\u006e\u0070\u006d i`, []string{"npm i"}},
		{`https:\/\/x.example\/a`, []string{"https://x.example/a"}},
		{`\ud83d\ude00 \ud800x \u00`, []string{"\U0001F600 \uFFFDx \\u00"}},
		{`{\"command\":\"npm i\\tevil\"}`, []string{`{"command":"npm i\tevil"}`, "{\"command\":\"npm i\tevil\"}"}},
		{`\\\\`, []string{`\\`, `\`}},
		{`C:\x\q \`, nil}, // no escape: nothing decoded
	} {
		rs := jsonReadings(c.text)
		var got []string
		for _, r := range rs {
			got = append(got, r.text)
		}
		if strings.Join(got, "|") != strings.Join(c.want, "|") {
			t.Errorf("%q: readings %q, want %q", c.text, got, c.want)
		}
		for _, r := range rs {
			if r.source(0) != 0 || r.source(len(r.text)) != len(c.text) {
				t.Errorf("%q: reading %q maps its ends to %d and %d", c.text, r.text, r.source(0), r.source(len(r.text)))
			}
			for i := 1; i <= len(r.text); i++ {
				if r.source(i) < r.source(i-1) {
					t.Errorf("%q: reading %q maps byte %d before byte %d", c.text, r.text, i, i-1)
				}
			}
		}
	}
	// A word after an escape maps to the same word in the original.
	text := `{"command":"npm install\t\u0065vil-pkg x"}`
	r := jsonReadings(text)[0]
	i := strings.Index(r.text, "evil-pkg")
	if got := text[r.source(i):r.source(i+len("evil-pkg"))]; got != `\u0065vil-pkg` {
		t.Errorf("evil-pkg maps to %q", got)
	}
	if got := text[r.source(i+len("evil-pkg ")):r.source(i+len("evil-pkg x"))]; got != "x" {
		t.Errorf("x maps to %q", got)
	}
}

// TestJSONReadingsBounded: a text of escapes and backslashes is decoded in
// linear time.
func TestJSONReadingsBounded(t *testing.T) {
	for _, unit := range []string{`\\`, `\u0020`, `\ud800`, `\`, `\\u0020`} {
		text := strings.Repeat(unit, 1<<20)
		start := time.Now()
		for _, r := range jsonReadings(text) {
			r.source(len(r.text) / 2)
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("%q x 1M: %v", unit, d)
		}
	}
}
