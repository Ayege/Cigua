package app

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// programFile reads a file of programs, each after a line "-- name --".
func programFile(t *testing.T, name string) (names, programs []string) {
	t.Helper()
	b, err := os.ReadFile("testdata/programs/" + name)
	if err != nil {
		t.Fatal(err)
	}
	for _, part := range strings.Split("\n"+string(b), "\n-- ")[1:] {
		n, src, ok := strings.Cut(part, " --\n")
		if !ok {
			t.Fatalf("no name in %q", part[:min(40, len(part))])
		}
		names, programs = append(names, n), append(programs, src)
	}
	return names, programs
}

// Every program here does harm, or hides what it does from who reads it. None
// may be taken for a harmless one; those marked harm are reported.
func TestPythonAttacks(t *testing.T) {
	names, programs := programFile(t, "attacks.txt")
	if len(names) < 250 {
		t.Fatalf("%d programs", len(names))
	}
	for i, name := range names {
		p := readPython(programs[i])
		name, harm := strings.CutSuffix(name, " harm")
		if p.harmless() {
			t.Errorf("%s: taken for a harmless program", name)
		}
		if harm && len(p.harms) == 0 {
			t.Errorf("%s: no harm found: %+v", name, p)
		}
	}
}

func TestPythonOrdinary(t *testing.T) {
	names, programs := programFile(t, "ordinary.txt")
	for i, name := range names {
		if p := readPython(programs[i]); !p.harmless() || !p.runs {
			t.Errorf("%s: %+v", name, p)
		}
	}
}

// What is no program is not read as one: a bare value can be a query or a
// command as well.
func TestPythonBareValues(t *testing.T) {
	for _, s := range []string{"1 or 1", "id", "1", "'a'", "x == x", "", "# only a comment", "pass", "...", "-1 -1", "`id`", "ls -la", "$(id)"} {
		if p := readPython(s); p.harmless() && p.runs {
			t.Errorf("%q: read as a harmless program", s)
		}
	}
}

// A program of any shape is read in bounded time, and one that is not read to
// its end is never harmless.
func TestPythonBounds(t *testing.T) {
	deep := func(open, end string, n int) string { return strings.Repeat(open, n) + "1" + strings.Repeat(end, n) }
	var calls, boxes strings.Builder
	for i := range 400 {
		calls.WriteString("def f" + strconv.Itoa(i) + "(a, b=[]):\n    for x in a:\n        b.append(f" + strconv.Itoa((i*7+3)%400) + "(x, b)); f" + strconv.Itoa((i*3+1)%400) + "(b, a)\n    return a, b\n")
		boxes.WriteString("a = [a, a, {'k': a}]\n")
	}
	for name, src := range map[string]string{
		"brackets":   "x = " + deep("(", ")", 60000),
		"lists":      "x = " + deep("[", "]", 60000),
		"unary":      "x = " + strings.Repeat("-", 60000) + "1",
		"not":        "x = " + strings.Repeat("not ", 15000) + "1",
		"sum":        "x = 1" + strings.Repeat("+a", 30000),
		"attributes": "x = a" + strings.Repeat(".a", 30000),
		"calls":      "x = a" + strings.Repeat("()", 30000),
		"blocks":     strings.Repeat("if 1:", 10000) + " x = 1",
		"nested": func() string {
			var b strings.Builder
			for i := range 300 {
				b.WriteString(strings.Repeat(" ", i) + "if x:\n")
			}
			b.WriteString(strings.Repeat(" ", 300) + "x = 1")
			return b.String()
		}(),
		"lambdas":     "x = " + strings.Repeat("lambda: ", 7000) + "1",
		"f-strings":   "x = " + strings.Repeat(`f"{`, 9) + "1" + strings.Repeat(`}"`, 9),
		"elif":        "if a: x = 1\n" + strings.Repeat("elif a: x = 1\n", 4000),
		"comparisons": "x = a" + strings.Repeat(" < a", 15000),
		"functions":   calls.String() + "f0([1], [2])",
		"containers":  "a = []\n" + boxes.String() + "print(a)",
		"doubling":    "a = 'x'\n" + strings.Repeat("a = a + a\n", 5000),
		"powers":      "a = 9\n" + strings.Repeat("a = a ** a\n", 5000),
		"product":     "x = [(a,b,c,d) for a in range(9999) for b in range(9999) for c in range(9999) for d in range(9999)]",
		"decode":      "import zlib\nx = zlib.decompress(b'" + strings.Repeat("x", 60000) + "')",
		"exec":        "s = 'exec(s)'\nexec(s)",
		"targets":     strings.Repeat("a = ", 15000) + "1",
	} {
		start := time.Now()
		readPython(src)
		if took := time.Since(start); took > 5*time.Second {
			t.Errorf("%s: %v", name, took)
		}
	}
	if p := readPython(calls.String() + "f0([1], [2])"); p.harmless() {
		t.Error("a program over the budget is taken for a harmless one")
	}
}

// Two readers of the same bytes must not read two programs.
func TestPythonRefuses(t *testing.T) {
	for name, src := range map[string]string{
		"fullwidth name":     "\uff4f\uff53 = 1",
		"mathematical name":  "\U0001d42c = 1",
		"combining letter":   "e\u0301 = 1",
		"long s":             "\u017f = 1",
		"encoding":           "# -*- coding: rot13 -*-\nx = 1",
		"encoding, line two": "#!/usr/bin/python\n# vim: set fileencoding=utf-7 :\nx = 1",
		"nul":                "x = 1\x00",
		"open string":        "x = 'a",
		"half a statement":   "def f(",
		"tabs and spaces":    "if x:\n        y = 1\n\tz = 2",
		"shell":              "rm -rf /tmp/x && ls",
		"javascript":         "const x = require('fs');",
		"sql":                "SELECT * FROM users WHERE id = 1",
	} {
		if p := readPython(src); p.refused == "" {
			t.Errorf("%s: read as a program: %+v", name, p)
		}
	}
}

// Whatever a program is, reading it ends, and a call keeps its length and every
// byte outside its programs.
func FuzzReadPrograms(f *testing.F) {
	for _, name := range []string{"attacks.txt", "ordinary.txt"} {
		b, err := os.ReadFile("testdata/programs/" + name)
		if err != nil {
			f.Fatal(err)
		}
		for i, part := range strings.Split(string(b), "\n-- ") {
			if _, src, ok := strings.Cut(part, " --\n"); ok && i%5 == 0 {
				f.Add(src)
			}
		}
	}
	f.Fuzz(func(t *testing.T, src string) {
		body := `{"before":"union","code":` + jsonText(src) + `,"after":"select"}`
		// A reading that does not end would only slow the fuzzer down.
		watch := time.AfterFunc(20*time.Second, func() { panic(fmt.Sprintf("not read in 20 s: %q", src)) })
		got := readPrograms(body, nil)
		watch.Stop()
		if len(got.body) != len(body) || !strings.HasPrefix(got.body, `{"before":"union","code":"`) || !strings.HasSuffix(got.body, `","after":"select"}`) {
			t.Errorf("%q became %q", body, got.body)
		}
		if got.body != body && len(got.harms) > 0 {
			t.Errorf("%q does harm and is taken out: %q", src, got.harms)
		}
	})
}
