package app

import (
	"fmt"
	"os"
	"runtime"
	"slices"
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

// A program that is read twice is read alike: one that passed now and then
// would only have to be sent again.
func TestPythonSameAnswer(t *testing.T) {
	var fields strings.Builder
	for i := range 30 {
		fmt.Fprintf(&fields, "f%d=\"word %d\", ", i, i)
	}
	src := "import dataclasses, record\n@dataclasses.dataclass\nclass Page:\n    url: str\n" +
		"def show(page):\n    record.show(page[\"url\"])\nshow(Page(" + fields.String() + "url=\"https://example.org/a\"))\n"
	names, programs := programFile(t, "attacks.txt")
	names, programs = append(names, "a class given names"), append(programs, src)
	for i, name := range names {
		first := readPython(programs[i])
		times := 1
		if programs[i] == src {
			times = 32
		}
		for range times {
			if p := readPython(programs[i]); !slices.Equal(p.harms, first.harms) || !slices.Equal(p.unread, first.unread) || !slices.Equal(p.acts, first.acts) {
				t.Errorf("%s: %+v, then %+v", name, first, p)
				break
			}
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

// Reading a program takes time about in line with its length, whatever its
// shape: of two programs of one shape, one twice as long as the other, the
// longer may take a little more than twice the time, or as much more as it
// spends of the budget, and the budget grows with the length. The time is that
// of the processor, so a busy machine does not decide. Work the budget does not
// count shows as time that grows faster than what is spent: twice the length
// takes four times as long where it is quadratic. And a program that is not read
// to its end is judged by what stands in it (TestPythonTooMuch).
func TestPythonBounds(t *testing.T) {
	deep := func(open, end string, n int) string { return strings.Repeat(open, n) + "1" + strings.Repeat(end, n) }
	calls := func(n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, "def f%d(a, b=[]):\n    for x in a:\n        b.append(f%d(x, b)); f%d(b, a)\n    return a, b\n", i, (i*7+3)%n, (i*3+1)%n)
		}
		return b.String() + "f0([1], [2])"
	}
	const (
		floor = 10 * time.Millisecond // less says nothing
		hang  = 3 * time.Minute       // of the clock on the wall: only stops a reading without an end
	)
	read := func(name, src string) (pyReading, time.Duration) {
		done := make(chan pyReading, 1)
		runtime.GC()
		start := processorTime()
		go func() { done <- readPython(src) }()
		select {
		case p := <-done:
			return p, processorTime() - start
		case <-time.After(hang):
			t.Fatalf("%s: no end after %v", name, hang)
		}
		return pyReading{}, 0
	}
	for name, program := range map[string]func(n int) string{
		"brackets":   func(n int) string { return "x = " + deep("(", ")", 300*n) },
		"lists":      func(n int) string { return "x = " + deep("[", "]", 300*n) },
		"unary":      func(n int) string { return "x = " + strings.Repeat("-", 300*n) + "1" },
		"not":        func(n int) string { return "x = " + strings.Repeat("not ", 75*n) + "1" },
		"sum":        func(n int) string { return "x = 1" + strings.Repeat("+a", 150*n) },
		"attributes": func(n int) string { return "x = a" + strings.Repeat(".a", 150*n) },
		"calls":      func(n int) string { return "x = a" + strings.Repeat("()", 150*n) },
		"blocks":     func(n int) string { return strings.Repeat("if 1:", 50*n) + " x = 1" },
		"nested": func(n int) string {
			var b strings.Builder
			for i := range 3 * n / 2 {
				b.WriteString(strings.Repeat(" ", i) + "if x:\n")
			}
			return b.String() + strings.Repeat(" ", 3*n/2) + "x = 1"
		},
		"lambdas": func(n int) string { return "x = " + strings.Repeat("lambda: ", 35*n) + "1" },
		"f-strings": func(n int) string {
			return strings.Repeat("x = "+strings.Repeat(`f"{`, 9)+"1"+strings.Repeat(`}"`, 9)+"\n", n)
		},
		"elif":        func(n int) string { return "if a: x = 1\n" + strings.Repeat("elif a: x = 1\n", 20*n) },
		"comparisons": func(n int) string { return "x = a" + strings.Repeat(" < a", 75*n) },
		"functions":   func(n int) string { return calls(2 * n) },
		"containers":  func(n int) string { return "a = []\n" + strings.Repeat("a = [a, a, {'k': a}]\n", 8*n) + "print(a)" },
		"doubling":    func(n int) string { return "a = 'x'\n" + strings.Repeat("a = a + a\n", 25*n) },
		"powers":      func(n int) string { return "a = 9\n" + strings.Repeat("a = a ** a\n", 25*n) },
		"product": func(n int) string {
			return strings.Repeat("x = [(a,b,c,d) for a in range(9999) for b in range(9999) for c in range(9999) for d in range(9999)]\n", n)
		},
		"decode":  func(n int) string { return "import zlib\nx = zlib.decompress(b'" + strings.Repeat("x", 300*n) + "')" },
		"exec":    func(n int) string { return "s = 'exec(s)'\n" + strings.Repeat("exec(s)\n", n) },
		"targets": func(n int) string { return strings.Repeat("a = ", 75*n) + "1" },
	} {
		// A row of small readings can be out of line by chance; a growth that is
		// the reader's shows at each size.
		var grew []string
		for n := 100; n <= 400; n *= 2 {
			short, long := program(n), program(2*n)
			var one, two time.Duration
			var limit float64
			for try := range 4 {
				p, a := read(name, short)
				q, b := read(name, long)
				if budget := pyBudget(len(long)); q.spent > budget+budget/8 {
					t.Errorf("%s: spent %d of a budget of %d", name, q.spent, budget)
				}
				if try == 0 {
					one, two = a, b
				}
				one, two = min(one, a), min(two, b)
				limit = 1.5 * max(2, float64(len(long))/float64(len(short)), float64(q.spent)/float64(max(p.spent, 1)))
				if (try > 0 || one > time.Second) && float64(two) <= limit*float64(max(one, floor)) {
					break
				}
			}
			if float64(two) <= limit*float64(max(one, floor)) {
				grew = nil
				break
			}
			grew = append(grew, fmt.Sprintf("%v for %d bytes, %v for %d: more than %.1f times as long", one, len(short), two, len(long), limit))
		}
		if grew != nil {
			t.Errorf("%s: %s", name, strings.Join(grew, "; "))
		}
	}
	if p := readPython(calls(200) + "\nimport os\nos.remove('/srv/data')\n"); p.harmless() {
		t.Error("a program over the budget that deletes a file is taken for a harmless one")
	}
}

// Two readers of the same bytes must not read two programs.
func TestPythonRefuses(t *testing.T) {
	for name, src := range map[string]string{
		"fullwidth name":      "\uff4f\uff53 = 1",
		"mathematical name":   "\U0001d42c = 1",
		"combining letter":    "e\u0301 = 1",
		"long s":              "\u017f = 1",
		"encoding":            "# -*- coding: rot13 -*-\nx = 1",
		"encoding, letters":   "# -*- coding: windows-1252 -*-\nx = '\u00e9'",
		"encoding, two bytes": "# -*- coding: shift_jis -*-\nx = 1",
		"encoding, line two":  "#!/usr/bin/python\n# vim: set fileencoding=utf-7 :\nx = 1",
		"nul":                 "x = 1\x00",
		"open string":         "x = 'a",
		"half a statement":    "def f(",
		"tabs and spaces":     "if x:\n        y = 1\n\tz = 2",
		"shell":               "rm -rf /tmp/x && ls",
		"javascript":          "const x = require('fs');",
		"sql":                 "SELECT * FROM users WHERE id = 1",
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
	// What newPyMaterial and pyUnindent look at, beside something not followed.
	for _, held := range []string{"'metsys'", "'flfgrz'", "'s', 'ys', 'tem'", "115, 121, 115, 116, 101, 109", "40, 98, 115, 100, 40, 119, 102", "'c3VicHJvY2Vzcw=='",
		"'2f6574632f'", "0x7373617063746520", "545237507881869060174707", "-1, 256, 1_0", "'pXasswd'", "f'{1:{2}}/etc/passwd'", "'\\x00\\x01\\xff'", "b'\\xff\\xfe'"} {
		f.Add("import record\nx = record.pick([" + held + "])\ngetattr(record, x)(1)\n")
	}
	f.Add("  x = record\n  def f():\n    getattr(x, y)()\n")
	f.Add(" f('a')\ng()")
	f.Add("# coding: cp1252\nclass P[T: int, *U](Q[T]):\n    def f[**V](self, x: V | T): ...\n")
	f.Add("def make(x):\n    open('a.py', 'w').write(f'class {x}: pass')\nwhile n: n -= 1\n")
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
