package rules

import (
	"testing"
	"time"
)

// hookShapes are texts of a size in bytes that a hostile hook program can make.
var hookShapes = map[string]struct {
	file string
	make func(size int) string
}{
	"names in one word":           {"a.sh", func(n int) string { return "x=$(cat)\neval \"" + fill("$x", n) + "\"\n" }},
	"commands in one word":        {"a.sh", func(n int) string { return "echo \"" + fill("$(cat)", n) + "\" | sh\n" }},
	"commands inside of commands": {"a.sh", func(n int) string { return "eval \"" + fill("$(echo ", n) + fill(")", n/7) + "\"\n" }},
	"here-documents":              {"a.sh", func(n int) string { return "x=$(cat)\n" + fill("python3 - <<EOF\n$x\nEOF\n", n) }},
	"here-documents with no end":  {"a.sh", func(n int) string { return "x=$(cat)\n" + fill("sh <<A\n$x\n", n) }},
	"strings with no end":         {"a.sh", func(n int) string { return "x=$(cat)\n" + fill("eval \"$x\n", n) }},
	"words after xargs":           {"a.sh", func(n int) string { return "cat | xargs -I{} sh -c 'a {}'" + fill(" b", n) + "\n" }},
	"parses that may fail":        {"a.sh", func(n int) string { return "exit 2\n" + fill("if ! jq .a; then\n", n) }},
	"sinks in one statement": {"a.py", func(n int) string {
		return "import os, sys\nx = sys.stdin.read()\ny = [" + fill("os.system(x),", n) + "]\n"
	}},
	"names in one expression": {"a.py", func(n int) string {
		return "import os, sys\nx = sys.stdin.read()\nos.system(" + fill("x + ", n) + "x)\n"
	}},
	"calls inside of calls": {"a.py", func(n int) string {
		return "import os, sys\nx = " + fill("f(", n) + "sys.stdin.read()" + fill(")", n/2) + "\nos.system(x)\n"
	}},
	"try blocks inside each other": {"a.js", func(n int) string {
		return "process.exit(2);\n" + fill("try { JSON.parse(a); ", n) + fill("} catch (e) { b(); }", n)
	}},
	"except after except": {"a.py", func(n int) string {
		return "import json\ntry:\n    json.loads(a)\n    sys.exit(2)\n" + fill("except ValueError:\n    b()\n", n)
	}},
	"calls of a function in calls": {"a.py", func(n int) string {
		return "import os, sys\ndef f(a):\n    os.system(a)\n" + fill("f(", n) + "sys.stdin.read()" + fill(")", n/2) + "\n"
	}},
	"callbacks in callbacks": {"a.js", func(n int) string { return "process.stdin.on('data', " + fill("a => b(", n) + "\n" }},
	"functions and calls": {"a.js", func(n int) string {
		return numbered("function f%d(a) { eval(a); }\nf%[1]d(process.stdin.read());\n", n)
	}},
}

func TestHookRulesAreLinear(t *testing.T) {
	sizes := linearSizes{first: 4 << 10, floor: 32 << 10, largest: 128 << 10, enough: 20 * time.Millisecond}
	if raceBuild {
		sizes = linearSizes{first: 2 << 10, floor: 8 << 10, largest: 16 << 10, enough: 40 * time.Millisecond}
	}
	timeOf := func(file, text string) time.Duration {
		best := time.Duration(1 << 62)
		for range 2 {
			start := time.Now()
			hookRisks([]byte(text), flowLangOf(file, nil), jsxModeOf(file), true)
			commandPrograms(text)
			best = min(best, time.Since(start))
		}
		return best
	}
	for name, shape := range hookShapes {
		t.Run(name, func(t *testing.T) {
			linearIn(t, sizes, func(size int) time.Duration { return timeOf(shape.file, shape.make(size)) })
		})
	}
}
