package main

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const good = `# Backlog

## How this list works

**Batches**:

1. Readers: B2, B1,
   B3.
2. Stores: B5.

## Runtime guard

| # | Severity | Item | Why it matters | Next step |
|---|---|---|---|---|
| B1 | medium | Reader A | A caller sends X and Y is skipped | Fix A |
| B2 | low | Reader B | Slow | Fix B |
| B3 | high | Bar ` + "`a \\| b`" + ` | An attacker pipes | Fix C |
| B5 | high | Store | Lost write | Fix D |

## Blocked rows (not counted)

| # | Needs | Severity | Item | Why it matters | Next step |
|---|---|---|---|---|---|
| B4 | a cluster | high | Jobs | Untested on a cluster | Run on kind |
`

func parseString(t *testing.T, s string) *backlog {
	t.Helper()
	b, err := parse(strings.NewReader(s))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSplitRow(t *testing.T) {
	for _, tc := range []struct {
		line string
		want []string
		ok   bool
	}{
		{"| a | b |", []string{"a", "b"}, true},
		{`| a \| b | c |`, []string{"a | b", "c"}, true},
		{"|  |x|", []string{"", "x"}, true},
		{"| a | b", nil, false},
		{`| a \|`, nil, false},
		{"|", nil, false},
	} {
		got, ok := splitRow(tc.line)
		if ok != tc.ok || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("splitRow(%q) = %q, %v; want %q, %v", tc.line, got, ok, tc.want, tc.ok)
		}
	}
}

func TestParseGood(t *testing.T) {
	b := parseString(t, good)
	if len(b.problems) != 0 {
		t.Fatalf("problems: %q", b.problems)
	}
	if len(b.rows) != 5 || len(b.batches) != 2 {
		t.Fatalf("%d rows, %d batches; want 5 and 2", len(b.rows), len(b.batches))
	}
	if got := b.batches[0].ids; !reflect.DeepEqual(got, []string{"B2", "B1", "B3"}) {
		t.Errorf("batch 1 ids = %q (the continuation line belongs to it)", got)
	}
	r := b.rows[b.byID["B3"]]
	if r.item != "Bar `a | b`" || r.section != "Runtime guard" || r.hold != "" {
		t.Errorf("B3 = %+v", r)
	}
	if r := b.rows[b.byID["B4"]]; r.hold != "Needs" || r.holdValue != "a cluster" {
		t.Errorf("B4 = %+v", r)
	}
}

// Each case changes the good document in one way and names the problem.
func TestParseProblems(t *testing.T) {
	for _, tc := range []struct {
		name, old, new, want string
	}{
		{"duplicate id", "| B2 | low |", "| B1 | low |", "B1 is also on line"},
		{"severity", "| B2 | low |", "| B2 | minor |", `severity "minor"`},
		{"missing cell", "| Slow | Fix B |", "| Slow |", "4 cells, the header has 5"},
		{"unescaped bar", `a \| b`, "a | b", "6 cells, the header has 5"},
		{"empty next step", "| Fix A |", "|  |", "must all be filled"},
		{"empty hold reason", "| a cluster |", "|  |", `"Needs" is empty`},
		{"bad id", "| B2 | low |", "| b2 | low |", "is not B and a number"},
		{"new low row", "| B2 | low |", "| B9999 | low |", "a new row is high or medium"},
		{"header", "| # | Severity | Item |", "| # | Rating | Item |", `lacks the column "Severity"`},
		{"two extra columns", "| # | Needs |", "| # | Owner | Needs |", "more than one column"},
		{"closed row in a batch", "2. Stores: B5.", "2. Stores: B7.", "B7, which is not an open row"},
		{"held row in a batch", "2. Stores: B5.", "2. Stores: B4.", "B4, which is on hold"},
		{"row in two batches", "2. Stores: B5.", "2. Stores: B5, B1.", "B1 is in batch 1 and batch 2"},
		{"batch twice", "2. Stores", "1. Stores", "batch 1 is listed twice"},
		{"bidi override", "Reader A", "Reader \u202eA", "character U+202E"},
		{"escape sequence", "Reader A", "Reader \x1b[2JA", "character U+001B"},
		{"no closing bar", "| Fix A |", "| Fix A", "does not end with |"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := strings.Replace(good, tc.old, tc.new, 1)
			if doc == good {
				t.Fatalf("%q is not in the document", tc.old)
			}
			b := parseString(t, doc)
			if !strings.Contains(strings.Join(b.problems, "\n"), tc.want) {
				t.Errorf("problems %q lack %q", b.problems, tc.want)
			}
		})
	}
}

func TestRowOutsideARatedTable(t *testing.T) {
	b := parseString(t, "| ID | Item |\n|---|---|\n| B1 | x |\n")
	if len(b.problems) != 1 || !strings.Contains(b.problems[0], "row outside a rated table") {
		t.Errorf("problems = %q", b.problems)
	}
}

func TestParseRefusesALargeFile(t *testing.T) {
	if _, err := parse(strings.NewReader(strings.Repeat("x", maxBytes+1))); err == nil {
		t.Error("a file over maxBytes was read")
	}
}

func TestRun(t *testing.T) {
	path := filepath.Join(t.TempDir(), "backlog.md")
	if err := os.WriteFile(path, []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args   []string
		status int
		want   string // in stdout for status 0, else in stderr
	}{
		{[]string{"check"}, 0, "5 rows, 2 batches, no problems"},
		{[]string{"stats"}, 0, "open: 2 high, 1 medium, 1 low\non hold (Needs): 1\n"},
		{[]string{"show", "B4", "B1", "B4"}, 0, "B4 [high] Jobs (Blocked rows (not counted), line 24)\n  needs: a cluster\n  why: Untested on a cluster\n  next: Run on kind\nB1 [medium]"},
		// High first, then by number, cut to MAX.
		{[]string{"batch", "1", "2"}, 0, "batch 1, Readers: 2 of 3 rows\nB3 [high]"},
		{[]string{"batch", "2"}, 0, "batch 2, Stores: 1 rows\nB5 [high]"},
		{[]string{"batch", "3"}, 1, "there is no batch 3"},
		{[]string{"show", "B7"}, 1, "B7 is not an open row"},
		{[]string{"show", "B1; rm"}, 2, "is not a row id"},
		{[]string{"batch", "0"}, 2, "usage:"},
		{[]string{"batch", "1", "x"}, 2, "usage:"},
		{[]string{"check", "extra"}, 2, "usage:"},
		{[]string{"close"}, 2, "usage:"},
		{nil, 2, "usage:"},
	} {
		var out, errOut bytes.Buffer
		status := run(append([]string{"-f", path}, tc.args...), &out, &errOut)
		got := out.String()
		if tc.status != 0 {
			got = errOut.String()
		}
		if status != tc.status || !strings.Contains(got, tc.want) {
			t.Errorf("run %q = %d, %q (stderr %q); want %d with %q", tc.args, status, out.String(), errOut.String(), tc.status, tc.want)
		}
	}
}

// A file with a problem is refused by every command, so no session works
// from a malformed row.
func TestRunRefusesABrokenFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "backlog.md")
	if err := os.WriteFile(path, []byte(strings.Replace(good, "| B2 | low |", "| B1 | low |", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"check"}, {"stats"}, {"show", "B3"}, {"batch", "1"}} {
		var out, errOut bytes.Buffer
		if status := run(append([]string{"-f", path}, args...), &out, &errOut); status != 1 || out.Len() != 0 {
			t.Errorf("run %q = %d with stdout %q; want 1 and nothing printed", args, status, out.String())
		}
	}
	var out, errOut bytes.Buffer
	if status := run([]string{"-f", filepath.Join(t.TempDir(), "none.md"), "check"}, &out, &errOut); status != 2 {
		t.Errorf("a missing file gave status %d, want 2", status)
	}
}

// An empty or truncated file has no malformed row, so only the absence of
// rows can refuse it.
func TestRunRefusesAFileWithNoRows(t *testing.T) {
	for name, body := range map[string]string{"empty": "", "prose only": "# Backlog\n\nNothing here.\n"} {
		path := filepath.Join(t.TempDir(), "backlog.md")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		var out, errOut bytes.Buffer
		if status := run([]string{"-f", path, "check"}, &out, &errOut); status != 1 || out.Len() != 0 {
			t.Errorf("%s: check = %d with stdout %q; want 1 and nothing printed", name, status, out.String())
		}
		if !strings.Contains(errOut.String(), "no rated row") {
			t.Errorf("%s: stderr %q does not say why", name, errOut.String())
		}
	}
}
