package rules

import (
	"strings"
	"testing"
	"time"
)

func init() {
	// A command that is built around a value, and the names that it is built of.
	flowShapes["a long string, many times, in one command"] = struct {
		file string
		make func(size int) string
	}{"a.py", func(n int) string {
		return "import os, requests\nr = \"" + strings.Repeat("a", n) + "\"\nv = requests.get(U).text\n" +
			strings.Repeat("os.system("+strings.Repeat("r + ", 150)+"v + \"x\")\n", 5)
	}}
	flowShapes["commands that are built of commands"] = struct {
		file string
		make func(size int) string
	}{"a.py", func(n int) string {
		terms := max(2, n/120)
		lines := []string{"import os, requests", "n0 = requests.get(U).text"}
		for i := 1; i <= 4; i++ {
			lines = append(lines, "n"+string(rune('0'+i))+" = "+strings.TrimSuffix(strings.Repeat("n"+string(rune('0'+i-1))+" + \"x\" + ", terms), " + "))
		}
		return strings.Join(lines, "\n") + "\nos.system(\"echo \" + n4)\n"
	}}
}

// A name that is set to a string and then to a value that was fetched holds
// the value in a command, and the string is no longer what it holds.
func TestAStringThatANameLosesIsNotInTheCommand(t *testing.T) {
	for name, c := range map[string]struct{ file, text, want string }{
		"python, a string and then a value": {"a.py", "import os, requests\nmsg = \"update\"\nmsg = requests.get(U).json()[\"message\"]\nos.system(\"git commit -m '\" + msg + \"'\")\n", "M4"},
		"python, an f-string":               {"a.py", "import os, requests\nmsg = \"update\"\nmsg = requests.get(U).json()[\"message\"]\nos.system(f\"git commit -m '{msg}'\")\n", "M4"},
		"python, two branches":              {"a.py", "import os, requests, sys\nif len(sys.argv) > 1:\n    name = \"world\"\nelse:\n    name = requests.get(U).text\nos.system(\"echo hello \" + name)\n", "M6"},
		"python, a name that is built":      {"a.py", "import os, requests\nmsg = \"update\"\nmsg = requests.get(U).json()[\"message\"]\ncmd = \"git commit -m '\" + msg + \"'\"\nos.system(cmd)\n", "M5"},
		"javascript, a string and a value":  {"a.js", "const { execSync } = require('child_process');\nasync function main() {\n  let msg = \"update\";\n  msg = await (await fetch(U)).text();\n  execSync(\"git commit -m '\" + msg + \"'\");\n}\nmain();\n", "M5"},
		"javascript, a template":            {"a.js", "const { execSync } = require('child_process');\nasync function main() {\n  let msg = \"update\";\n  msg = await (await fetch(U)).text();\n  execSync(`git commit -m '${msg}'`);\n}\nmain();\n", "M5"},
		// What a name holds is still the interpreter when the name is not fetched.
		"python, an interpreter in a name":   {"a.py", "import os, requests\nr = \"bash -c\"\nv = requests.get(U).text\nos.system(r + \" '\" + v + \"'\")\n", "H4"},
		"python, a name that is the program": {"a.py", "import os, requests\nmsg = \"echo\"\nmsg = requests.get(U).text\nos.system(msg + \" hi\")\n", "H4"},
		"python, a value that is run":        {"a.py", "import os, requests\npayload = \"true\"\npayload = requests.get(U).text\nos.system(\"bash -c '\" + payload + \"'\")\n", "H4"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := flowLines(c.file, c.text); got != c.want {
				t.Errorf("reports %q, want %q", got, c.want)
			}
		})
	}
}

// A string that is long is not written in the command again for each name
// that holds it, and a command that is too long to follow is reported as run.
func TestACommandBuiltOfLongStringsIsFollowedToItsEnd(t *testing.T) {
	long := strings.Repeat("a", 30000)
	for name, c := range map[string]struct{ text, want string }{
		"a long string as the program":     {"import os, requests\nr = \"" + long + "\"\nv = requests.get(U).text\nos.system(r + v)\n", "H4"},
		"a long string and an interpreter": {"import os, requests\nr = \"" + long + " bash -c\"\nv = requests.get(U).text\nos.system(r + \" '\" + v + \"'\")\n", "H4"},
		"a long string and an argument":    {"import os, requests\nr = \"echo " + long + "\"\nv = requests.get(U).text\nos.system(r + \" \" + v)\n", "M4"},
		"commands of commands, the sink":   {"import os, requests\nn0 = requests.get(U).text\nn1 = " + strings.Repeat("n0 + \"x\" + ", 60) + "n0\nn2 = " + strings.Repeat("n1 + \"x\" + ", 60) + "n1\nos.system(\"echo \" + n2)\n", "M5"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := flowLines("a.py", c.text); got != c.want {
				t.Errorf("reports %q, want %q", got, c.want)
			}
		})
	}
}

// A sink that is padded with text is read to its end, or reported: what a
// rule does not read must not let the value that is run pass.
func TestAPaddedSinkIsNotPassed(t *testing.T) {
	pad := func(term string, n int) string { return strings.Repeat(term+" + ", n) }
	head := "import os, subprocess, requests\nr = \"a\"\nv = requests.get(U).text\nw = \"w\"\n"
	kwargs := "bufsize=-1, executable=None, stdin=None, stdout=None, stderr=None, preexec_fn=None, close_fds=True, cwd=None, env=None, universal_newlines=None, startupinfo=None, creationflags=0, restore_signals=True, start_new_session=False, "
	for name, c := range map[string]struct{ text, want string }{
		"a call of 4 KB":                  {head + "os.system(" + pad("r", 1000) + "v)\n", "H5"},
		"a call of 12 KB":                 {head + "os.system(" + pad("r", 3000) + "v)\n", "H5"},
		"a call of 100 KB":                {head + "os.system(" + pad("r", 25000) + "v)\n", "H5"},
		"a call of strings":               {head + "os.system(" + pad("\"a\"", 1500) + "v)\n", "H5"},
		"a shell flag after the padding":  {head + "subprocess.run(" + pad("r", 1000) + "v, shell=True)\n", "H5"},
		"a shell flag after many options": {head + "subprocess.run(v, " + strings.Repeat(kwargs, 5) + "shell=True)\n", "H5"},
		"a second value after padding":    {head + "os.system(\"echo \" + v + " + pad("r", 1000) + "\"; \" + v)\n", "H5"},
		"an exec that is padded":          {head + "exec(" + pad("r", 1000) + "v)\n", "H5"},
		"a call that is not closed":       {head + "os.system(" + pad("r", 1000) + "v\n", "H5"},
		// 3,000 sinks that run nothing use the budget of the windows of a long statement.
		"a statement that spends its budget": {head + "x = [" + strings.Repeat("exec(a),", 3000) + "os.system(" + pad("r", 300) + "v)]\n", "H5"},
		// What is not fetched is not run, however long the call is.
		"padding with no value":        {head + "os.system(" + pad("r", 1000) + "w)\n", ""},
		"a long command with no value": {head + "subprocess.run(" + pad("r", 1000) + "w, shell=True)\n", ""},
		"many options and no value":    {head + "subprocess.run(w, " + strings.Repeat(kwargs, 5) + "shell=True)\n", ""},
		"padding in an argument":       {head + "os.system(\"echo \" + " + pad("r", 1000) + "v)\n", "H5"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := flowLines("a.py", c.text); got != c.want {
				t.Errorf("reports %q, want %q", got, c.want)
			}
		})
	}
}

// A string of 30,000 bytes that a name holds is written in the command for
// each use of the name, in the time of the text and not of the text times its
// uses: the rules read the same text in 7 s when the whole string was written.
func TestALongStringIsNotWrittenForEachUseOfItsName(t *testing.T) {
	text := flowShapes["a long string, many times, in one command"].make(30000)
	limit := time.Second
	if raceBuild {
		limit = 8 * time.Second
	}
	if got := flowTime("a.py", text); got > limit {
		t.Errorf("%d bytes take %v, more than %v", len(text), got, limit)
	}
	if got := flowLines("a.py", text); got != "H4 H5 H6 H7 H8" {
		t.Errorf("reports %q, want a run at each of the 5 lines", got)
	}
}
