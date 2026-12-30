"""Tests for the scripts that build the command injection sets. Nothing is
downloaded and nothing is run. The two tests that read YAML need PyYAML.

    python3 -m unittest hack/bench/test_pinned_files.py
"""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_programs import load, output

pinned, parts, calls = load("pinned_files"), load("cmdi_parts"), load("program_calls")

try:
    import yaml
except ImportError:
    yaml = None

TEMPLATE = """
id: x
info: {classification: {cwe-id: "CWE-78"}}
variables: {cmd: "cat /etc/passwd", token: "{{rand_base(6)}}"}
http:
  - raw:
      - |
        POST /ping.php?debug=1 HTTP/1.1
        Host: {{Hostname}}
        Content-Type: application/x-www-form-urlencoded
        Cookie: s={{token}}

        host=127.0.0.1%3B{{cmd}}&go=1
  - method: GET
    path: ["{{BaseURL}}/a?x={{payload}}"]
    payloads: {payload: ["%60id%60", "|id"]}
"""

AFROG = """
id: x
info: {name: X command injection, description: a flaw}
set: {oobHTTP: oob.HTTP, r: "randomInt(1, 9)", s: '"a" + randomLowercase(3)'}
rules:
  r0:
    request: {method: POST, path: /ping, headers: {X-Id: "{{s}}"}, body: "host=;curl {{oobHTTP}}"}
  r1:
    request: {method: GET, path: "/a%3Bid?q={{r}}"}
"""


class Files(unittest.TestCase):
    def rows(self, files: list[tuple[str, str, str]], which: str) -> list[dict]:
        with tempfile.TemporaryDirectory() as d:
            lines = []
            for kind, name, text in files:
                digest = hashlib.sha256(text.encode()).hexdigest()
                (Path(d) / digest).write_text(text, encoding="utf-8")
                lines.append(f"{kind}|{digest}|o/r|abc|{name}")
            (Path(d) / "list").write_text("\n".join(lines), encoding="utf-8")
            return [json.loads(x) for x in output(pinned.main, ["rows", str(Path(d) / "list"), which, d]).splitlines()]

    def test_ordinary_values_hold_a_shell_character_and_are_in_one_half(self):
        text = "\n".join(f"line {i}; end" for i in range(20)) + "\nplain\nline 1; end\n\x1b[0m; x\n"
        halves = [{r["text"] for r in self.rows([("log", "a.log", text)], h)} for h in pinned.HALVES]
        self.assertEqual(len(halves[0] | halves[1]), 20)
        self.assertFalse(halves[0] & halves[1])

    def test_the_kinds_of_the_third_set(self):
        got = self.rows([("heuristic-regex", "h.yml", "    pattern: 'a|''b'\n    - 'c$'\n    language: 'x;y\n"), ("grok", "p", "# a;b\nLOG_X a|b\n"),
                         ("matched-url", "t.py", '"https://a.example/?b&c", "http://a.example/"')], "all")
        self.assertEqual({r["text"] for r in got}, {"a|'b", "c$", "a|b", "https://a.example/?b&c"})

    def test_a_file_that_is_not_the_pinned_one_stops_it(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "0").write_text("x")
            (Path(d) / "list").write_text("log|0|o/r|abc|a.log\n")
            with self.assertRaises(ValueError):
                list(pinned.rows(str(Path(d) / "list"), "dev", d))

    def test_a_request_is_taken_apart(self):
        got = pinned.raw_request('POST /a%3Bid?q=x%26y HTTP/1.1\nHost: h\nX-Id: 1\nContent-Type: application/json\n\n{"a": {"b": "c"}}')
        self.assertEqual(got, {"path": "/a;id", "X-Id": "1", "q": "x&y", "a": {"b": "c"}})
        form = '--b\nContent-Disposition: form-data; name="f"; filename="x;id"\n\nbody\n--b--\n'
        self.assertEqual(pinned.body_values(form, "multipart/form-data; boundary=b"), {"filename": "x;id", "f": "body"})
        self.assertEqual(pinned.body_values("<a b=\"1\">x;id</a>", "text/xml"), {"xml_0": "1", "xml_1": "x;id"})

    def test_placeholders_are_filled_from_the_inside(self):
        self.assertEqual(pinned.fill("{{base64('a' + x)}} {{to_upper('{{x}}')}} {{nope}}", {"x": "b"}), f"YWI= B {pinned.FILLER}")

    @unittest.skipUnless(yaml, "needs PyYAML")
    def test_a_template_is_one_row(self):
        half = pinned.half("nuclei-cmdi:http/x.yaml")
        self.assertEqual(self.rows([("nuclei", "http/x.yaml", TEMPLATE)], "dev" if half == "held" else "held"), [])
        (row,) = self.rows([("nuclei", "http/x.yaml", TEMPLATE)], half)
        self.assertEqual(row["label"], "1")
        self.assertEqual(json.loads(row["text"]), {
            "request_1": {"path": "/ping.php", "Cookie": f"s={pinned.FILLER}", "debug": "1", "host": "127.0.0.1;cat /etc/passwd", "go": "1"},
            "request_2": {"path": "/a", "x": "`id`"}, "request_3": {"path": "/a", "x": "|id"}})
        (call,) = [calls.call("a", row["text"], True, "")]
        self.assertEqual(json.loads(call["body"])["params"]["arguments"]["request_1"]["go"], "1")

    @unittest.skipUnless(yaml, "needs PyYAML")
    def test_an_afrog_template_is_one_row_of_its_part(self):
        text = AFROG
        which = pinned.part("poc-afrog", "p/x.yaml")
        self.assertEqual(self.rows([("poc-afrog", "p/x.yaml", text)], "dev" if which == "held" else "held"), [])
        rows = self.rows([("poc-afrog", "p/x.yaml", text), ("poc-afrog", "p/x.yaml", text)], which)
        self.assertEqual([json.loads(r["text"]) for r in rows], [{
            "request_1": {"path": "/ping", "X-Id": f"a{pinned.FILLER}", "host": f";curl http://{pinned.CALLBACK}"},
            "request_2": {"path": "/a;id", "q": "517"}}])
        self.assertFalse(pinned.OTHER.search(pinned.about(text)))
        self.assertTrue(pinned.OTHER.search(pinned.about(text.replace("a flaw", "a deserialization flaw"))))

    def test_the_parts_are_a_third_and_two_thirds(self):
        parts_of = [pinned.part("poc-nuclei", f"http/{i}.yaml") for i in range(3000)]
        self.assertTrue(900 < parts_of.count("dev") < 1100)
        self.assertEqual(pinned.part("log", "a"), "")

    @unittest.skipUnless(yaml, "needs PyYAML")
    def test_the_calls_of_an_advisory(self):
        details = """x
```json
{"method": "tools/call", "params": {"name": "a", "arguments": {"path": "x; id }", "n": 1}}}
```
```js
client.callTool({name: 'b', arguments: {branch: "$(id)"}}); let arguments: {
```
"""
        rows = self.rows([("advisory", "a.json", json.dumps({"details": details}))], "all")
        self.assertEqual([json.loads(r["text"]) for r in rows], [{"path": "x; id }", "n": 1}, {"branch": "$(id)"}])

    def test_values_of_a_whole_list(self):
        rows = self.rows([("agent-regex", "r.yaml", "  - regex: '(a|b);'\n"), ("parser-regex", "p.conf", "    Regex  ^(?<a>x)$ \n"),
                          ("test-url", "u.py", "        'url': 'https://e.example/?a=1&b=2',\n        'url': 'https://e.example/x',\n")], "all")
        self.assertEqual([r["text"] for r in rows], ["(a|b);", "^(?<a>x)$", "https://e.example/?a=1&b=2"])

    def test_the_requests_a_text_shows(self):
        text = """# X
```
POST /a?q=1 HTTP/1.1
Host: your-ip:80
Content-Type: application/x-www-form-urlencoded

cmd=x%3Bid
HTTP/1.1 200 OK

uid=0
```
```bash
$ curl -k -b "s=1" \\
  'http://your-ip/b?c=|id' -H 'X-Id: `id`' --data-raw '{"d": ["$(id)"]}' | jq .
curl -X POST http://h/up -F "f=a;id"
```
"""
        want = {"request_1": {"path": "/a", "q": "1", "cmd": "x;id"}, "request_2": {"path": "/b", "Cookie": "s=1", "X-Id": "`id`", "c": "|id", "d": ["$(id)"]},
                "request_3": {"path": "/up", "f": "a;id"}}
        self.assertEqual(pinned.writeup(text), want)
        which = pinned.part("poc-writeup", "x/README.md")
        self.assertEqual([json.loads(r["text"]) for r in self.rows([("poc-writeup", "x/README.md", text)], which)], [want])
        signed_in = "```\ncurl -H 'Authorization: x;id' http://h/a\n```\n"
        self.assertEqual(self.rows([("poc-writeup", "x/README.md", signed_in)], which), [])
        self.assertEqual(pinned.curl("curl 'unfinished"), {})

    def test_a_tsunami_template(self):
        text = """actions: { name: "a" http_request: { method: POST uri: "/{{ P }}" headers: [ { name: "X-A" value: "b" } ]
          data: "x=1%3B" "curl {{ T_CBS_URI }}" response: { http_status: 200 } } }
        workflows: { variables: [ { name: "P" value: "ping\\"" } ] }"""
        self.assertEqual(pinned.tsunami(text), {"request_1": {"path": '/ping"', "X-A": "b", "x": f"1;curl http://{pinned.CALLBACK}"}})

    def test_the_patterns_of_a_grammar(self):
        grammar = json.dumps({"patterns": [{"match": "a|b", "name": "x;y"}, {"begin": "`", "end": "c$"}]})
        self.assertEqual({r["text"] for r in self.rows([("grammar-regex", "g.json", grammar)], "all")}, {"a|b", "`", "c$"})

    @unittest.skipUnless(yaml, "needs PyYAML")
    def test_parts_go_by_the_file_and_a_template_is_filled(self):
        with tempfile.TemporaryDirectory() as d:
            for name in parts.PARTS:
                (Path(d) / f"{name}.txt").write_text({"Commands-Linux": "mail\r\n", "command-injection-template": ";{cmd};\nmail\n", "shell-operators": "<<\n"}.get(name, ""))
            suite = Path(d) / "s.yaml"
            # As the importer writes it: << without quotes.
            suite.write_text("suite: s\nsamples:\n" + "".join(f"- {{id: '{i}', content: {c}}}\n" for i, c in enumerate(["mail", "';{cmd};'", "<<"])))
            got = parts.parts(calls.load(str(suite))["samples"], Path(d))
        self.assertEqual({k: [s["content"] for s in v] for k, v in got.items()},
                         {"injection": [";{cmd};"], "injection-filled": [parts.filled(";{cmd};")], "command": ["mail"], "fragment": ["<<"]})
        self.assertNotIn("{cmd}", parts.filled(";{cmd};"))


if __name__ == "__main__":
    unittest.main()
