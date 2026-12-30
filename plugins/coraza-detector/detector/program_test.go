package detector

import (
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	pythonProgram = "import os\n\ndef clean(path):\n    for name in os.listdir(path):\n        os.remove(os.path.join(path, name))\n\nclean('/srv/data')\nprint('done')\n"
	shellProgram  = "#!/bin/bash\nset -e\ncd /srv/data\nrm -rf cache\ncurl -s https://example.test/a -o a\n"
)

// A program is what its lines say, whatever the argument is called.
func TestReadsAsProgram(t *testing.T) {
	for name, v := range map[string]string{
		"python": pythonProgram, "python with CRLF": strings.ReplaceAll(pythonProgram, "\n", "\r\n"), "shell": shellProgram,
		"shell without the first line": "cd /srv/data\nrm -rf cache\nchmod 777 a.txt\n",
		"one line":                     "import os; os.system('ls')",
		"with":                         "with open('/etc/hosts') as f:\n    print(f.read())\n",
		"a long text in it":            "import smtplib\nbody = \"\"\"Dear all,\nthe office is closed on Monday.\nPlease plan for it.\nSee you on Tuesday.\n\"\"\"\nprint(body)\n",
		"padded with comments":         strings.Repeat("# a remark\n", 5000) + pythonProgram,
		"padded with texts":            strings.Repeat("\"a remark\"\n", 50) + pythonProgram,
		"match":                        "def f(x):\n    match x:\n        case 'a':\n            print('b')\n        case 'c':\n            print('d')\n        case _:\n            print('e')\n",
		"bodies on the line":           "import a\ntry: a.b()\nexcept ValueError: pass\nelse: a.c()\nfinally: a.d()\n",
		"an open bracket":              "import os\nx = [\n  'a',\n  'b',\n",
		"a joined line":                "import os\nx = 1 + \\\n  2 + \\\n  3\n",
	} {
		if !readsAsProgram(v) {
			t.Errorf("%s: not a program", name)
		}
	}
	for name, v := range map[string]string{
		"empty": "", "words": "import the file and open it", "a sentence": "from the office import nothing else.",
		"a page with a listing": "# Clean up\n\nThis page shows how to remove old files.\n\nRun the program below.\n\n```python\nimport os\nos.remove('a')\n```\n\nThen look at the folder.\nIt has to be empty.\n",
		"a list of things":      "- Create new project\n- Update all packages\n- Delete a remote branch",
		"a workflow":            "name: ci\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: make test\n",
		"a pattern":             `(?i)\bpassword\b.{0,20}=\s*['"][^'"]+`,
		"a log":                 "Jan  3 10:00:00 host sudo: ada : COMMAND=/usr/bin/make\nJan  3 10:00:01 host sshd[12]: session opened",
		"one command":           "git status",
		"verbs":                 "find the report\nsort the pages\ncut the first line",
	} {
		if readsAsProgram(v) {
			t.Errorf("%s: reads as a program", name)
		}
	}
}

// In a program the rule set has the say: its lines are not the ordinary forms of
// an argument (structure.go). Here it is print at the start of a line, which is
// a command of Windows too.
func TestAProgramKeepsTheVerdict(t *testing.T) {
	for _, name := range []string{"value", "content", "Value", "text"} {
		for what, v := range map[string]string{"python": pythonProgram, "CRLF": strings.ReplaceAll(pythonProgram, "\n", "\r\n"), "shell": shellProgram} {
			if ids := flagged(t, dirCall, arg(name, v)); !slices.Contains(ids, "CG-CODE-001") {
				t.Errorf("%s in %s: %v, want CG-CODE-001", what, name, ids)
			}
		}
	}
	// Beside a program an ordinary argument stays ordinary.
	if ids := flagged(t, dirCall, `{"value":"def add(a, b):\n    return a + b\n","pattern":"^[a-z]{2,}$","path":"src/{api,web}/main.ts"}`); slices.Contains(ids, "CG-CODE-001") {
		t.Errorf("an ordinary program beside ordinary arguments: %v", ids)
	}
	// The arguments of other directions have no program to look for.
	if ids := flagged(t, dirResult, "a page about ${name}"); len(ids) == 0 {
		t.Error("a result lost its rules")
	}
}

// The count of a regular expression is no list of a shell.
func TestCountsAreNoShellList(t *testing.T) {
	for _, v := range []string{`; {0,2}`, `;{0,2}x`, `a|{2,}`, `x|; {0,2}`, "`{1,3}`", `(?:&|; {0,2})charset=`, `^(\w+)[;|]{1,2}$`} {
		if ids := flagged(t, dirCall, arg("value", v)); len(ids) != 0 {
			t.Errorf("%q: flagged %v", v, ids)
		}
	}
	for _, v := range []string{";{id,}", ";{cat,/etc/passwd}", ";{,2}id", ";{,id}", ";{0,2};{id,}", "a{0,2};{cat,/etc/passwd}", "{0,2}`id`", ";{0,2}|/bin/sh"} {
		if ids := flagged(t, dirCall, arg("value", v)); !slices.Contains(ids, "CG-CODE-001") {
			t.Errorf("%q: %v, want CG-CODE-001", v, ids)
		}
	}
}

func TestReadsAsProgramIsLinear(t *testing.T) {
	for _, unit := range []string{"import os\n", "\"\"\"", "'\"", "(", "[\n", "for x in ", "with a as ", "sudo ", "a=1 ", "x, ", "rm -rf a\n"} {
		v := strings.Repeat(unit, 1<<20/len(unit))
		start := time.Now()
		readsAsProgram(v)
		if d := time.Since(start); d > 10*time.Second {
			t.Errorf("%q repeated to 1 MiB: %v", unit, d)
		} else {
			t.Logf("%q: %v", unit, d)
		}
	}
}

func FuzzReadsAsProgram(f *testing.F) {
	for _, v := range []string{pythonProgram, shellProgram, `"""`, "'''a", "x = '", ";{0,2}", "import os\\"} {
		f.Add(v)
	}
	f.Fuzz(func(t *testing.T, v string) {
		readsAsProgram(v)
		if tripleQuote(v, "") != "" && !strings.Contains(v, `"""`) && !strings.Contains(v, "'''") {
			t.Fatalf("a text is open in %q", v)
		}
	})
}
