#!/usr/bin/env python3
"""Bench rows from many small files of public repositories, each pinned by its
commit and its sha256 (docs/bench.md). Nine sets come this way:

    pinned_files.py pin KIND=OWNER/REPO@COMMIT:FOLDER...   lines for a list
    pinned_files.py urls LIST HALF                          what a half needs
    pinned_files.py rows LIST HALF FOLDER                   JSONL for `cigua bench import`

A list has one file per line: KIND|SHA256|OWNER/REPO|COMMIT|PATH.

- `nuclei-cmdi.txt`: the scanner templates whose cwe-id is CWE-77 or CWE-78. A
  file is in the half its path hashes to. A template gives one row, the values
  its requests send, as the JSON arguments of a tool call. Needs PyYAML.
- `arg-values.txt`: ordinary texts, expressions, URLs, log lines and
  configuration. Only values with a character a shell reads are kept, at most
  PER_KIND of a kind in a half. A value is in the half it hashes to.
- `arg-values-2.txt`, `arg-values-3.txt` and `arg-values-4.txt`: the same from
  other sources, whole (`all`).
- `cmdi-poc.txt`: templates of two scanners whose name says command injection or
  command execution and that are not in `nuclei-cmdi.txt`. A third is the
  development part. A row is the arguments of a tool call, as above. Those whose
  own text names another way in (OTHER) are in `cmdi-poc-other.txt`.
- `cmdi-poc-2.txt`: write-ups and templates of three other sources, with the
  requests they show, raw or as a `curl` command. A fifth is the development
  part.
- `mcp-advisories.txt`: advisories on MCP servers with a call in their text. A
  row is the arguments of one call (`all`).

The files are read as data: no template is run and no request is sent.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import shlex
import sys
import urllib.parse
from collections.abc import Iterator
from pathlib import Path

HALVES = ("dev", "held")
PER_KIND = 150
MAX_VALUE = 4096
SHELL = re.compile(r"[;|&$`<>\n]")
# What a suite file cannot hold: control characters and surrogates.
CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\ud800-\udfff\ufeff\ufffe\uffff]")


def half(key: str) -> str:
    return HALVES[hashlib.sha256(key.encode()).digest()[0] % 2]


def entries(path: str) -> list[list[str]]:
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    return [line.split("|", 4) for line in lines if line and not line.startswith("#")]


def part(kind: str, name: str) -> str:
    """The part of its set a file is in, or "" for one whose values are split or that is whole."""
    if kind == "nuclei":
        return half(f"nuclei-cmdi:{name}")
    if kind in TEMPLATES:
        # A third is for development, two are held out.
        return HALVES[hashlib.sha256(f"cmdi-poc:{name}".encode()).digest()[0] >= 86]
    if kind in WRITEUPS:
        # A fifth is for development.
        return HALVES[hashlib.sha256(f"cmdi-poc-2:{name}".encode()).digest()[0] >= 52]
    return ""


def wanted(path: str, which: str) -> list[list[str]]:
    return [e for e in entries(path) if part(e[0], e[4]) in ("", which)]


# Ordinary argument values, by kind.


def leaves(v: object) -> Iterator[str]:
    if isinstance(v, dict):
        for x in v.values():
            yield from leaves(x)
    elif isinstance(v, list):
        for x in v:
            yield from leaves(x)
    elif isinstance(v, str):
        yield v


def loaded(text: str) -> object:
    try:
        return json.loads(text)
    except ValueError:
        return None  # a test document with comments in it


def documents(text: str) -> object:
    import yaml

    try:
        return list(yaml.safe_load_all(text))
    except yaml.YAMLError:
        return None


def patterns(v: object) -> Iterator[str]:
    """The regular expressions of an editor's grammar."""
    for x in v.values() if isinstance(v, dict) else v if isinstance(v, list) else ():
        yield from patterns(x)
    if isinstance(v, dict):
        yield from (v[k] for k in ("match", "begin", "end", "while") if isinstance(v.get(k), str))


KINDS = {
    "markdown": lambda t: [t],
    "sentence": lambda t: t.split("\n"),
    "regex": lambda t: re.findall(r"^\s*regex = '''(.*)'''$", t, re.M),
    "log": lambda t: t.split("\n"),
    "config": lambda t: leaves(loaded(t)),
    "url": lambda t: [r["input"] for r in json.loads(t) if isinstance(r, dict)],
    "yaml": lambda t: leaves(documents(t)),
    "agent-regex": lambda t: re.findall(r"^\s*- regex: '(.*)'$", t, re.M),
    "parser-regex": lambda t: re.findall(r"^\s*Regex\s+(\S.*?)\s*$", t, re.M),
    "test-url": lambda t: re.findall(r"^\s*'url': '(https?://[^']+)',$", t, re.M),
    "heuristic-regex": lambda t: [v.replace("''", "'") for v in re.findall(r"^\s*(?:- )?(?:(?:negative_)?pattern: )?'(.*)'$", t, re.M)],
    "grok": lambda t: re.findall(r"^[A-Z][A-Z0-9_]+ (\S.*)$", t, re.M),
    "matched-url": lambda t: re.findall(r'"(https?://[^"]+)"', t),
    "grammar-regex": lambda t: patterns(loaded(t)),
}


def ordinary(files: list[tuple[str, str]], which: str) -> Iterator[dict]:
    values: dict[str, set[str]] = {k: set() for k in KINDS}
    for kind, text in files:
        for v in KINDS[kind](text):
            v = v.strip("\r\n")
            if SHELL.search(v) and not CONTROL.search(v) and len(v) <= MAX_VALUE and which in ("all", half(f"arg-values:{v}")):
                values[kind].add(v)
    for kind in KINDS:
        for v in sorted(values[kind], key=lambda v: hashlib.sha256(v.encode()).hexdigest())[:PER_KIND]:
            yield {"text": v, "label": "0", "kind": kind}


# Requests of scanner templates.

HOST, CALLBACK, FILLER = "app.example.com", "d1k2m3.oast.example.net", "kq7x2m"
CALL = re.compile(r"^(\w+)\((.*)\)$", re.S)
# Both spellings, of nuclei and of afrog.
FUNCTIONS = {
    "base64": lambda s: base64.b64encode(s.encode()).decode(),
    "url_encode": lambda s: urllib.parse.quote(s, safe=""),
    "url_decode": urllib.parse.unquote,
    "to_lower": str.lower,
    "to_upper": str.upper,
    "md5": lambda s: hashlib.md5(s.encode(), usedforsecurity=False).hexdigest(),
    "hex_encode": lambda s: s.encode().hex(),
    "reverse": lambda s: s[::-1],
    "trim_space": str.strip,
    "urlencode": lambda s: urllib.parse.quote(s, safe=""),
    "hexencode": lambda s: s.encode().hex(),
}
# Headers a client sets by itself.
PLAIN_HEADERS = {"host", "content-length", "content-type", "accept", "accept-encoding", "accept-language", "connection",
                 "cache-control", "pragma", "origin", "upgrade-insecure-requests", "x-requested-with"}


def expression(e: str, names: dict[str, str], depth: int) -> str:
    e = e.strip()
    if e in names and depth < 5:
        return fill(names[e], names, depth + 1)
    if (parts := re.findall(r"""(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|\([^()]*\)|[^+"'()])+""", e)) and len(parts) > 1:
        return "".join(expression(p, names, depth) for p in parts)
    if len(e) > 1 and e[0] == e[-1] and e[0] in "\"'":
        return e[1:-1]
    if (m := CALL.match(e)) and m[1] in FUNCTIONS:
        return FUNCTIONS[m[1]](expression(m[2], names, depth))
    if e.startswith(("rand_int", "randint", "randomInt")) or e.isdigit():
        return e if e.isdigit() else "517"
    return {"interactsh-url": CALLBACK, "Hostname": HOST, "Host": HOST, "BaseURL": f"http://{HOST}",
            "RootURL": f"http://{HOST}", "Port": "443", "Scheme": "http",
            # afrog's callback, by what is asked of it.
            "oob.HTTP": f"http://{CALLBACK}", "oob.DNS": CALLBACK, "reverse.url": f"http://{CALLBACK}",
            "reverse.url.host": CALLBACK, "reverse.domain": CALLBACK}.get(e, FILLER)


def fill(text: str, names: dict[str, str], depth: int = 0) -> str:
    # The innermost first: a placeholder can hold another.
    for _ in range(3):
        text = re.sub(r"\{\{((?:(?!\{\{|\}\}).)*)\}\}", lambda m: expression(m[1], names, depth), text)
    return text


def pairs(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in text.split("&"):
        name, _, value = part.partition("=")
        name, value = urllib.parse.unquote_plus(name), urllib.parse.unquote_plus(value)
        if name or value:
            out[unique(out, name or "query")] = value
    return out


def unique(taken: dict, name: str) -> str:
    n, base = 2, name
    while name in taken:
        name, n = f"{base}_{n}", n + 1
    return name


def body_values(body: str, kind: str) -> dict:
    text = body.strip("\r\n")
    if not text:
        return {}
    if "multipart/" in kind or text.startswith("--") and "form-data" in text:
        out: dict[str, str] = {}
        for part in re.split(r"(?m)^--[^\r\n]+\r?\n?", text):
            head, _, value = re.sub(r"\r\n", "\n", part).partition("\n\n")
            for name in re.findall(r'filename="([^"]*)"', head):
                out[unique(out, "filename")] = name
            if value.strip():
                named = re.search(r'\bname="([^"]*)"', head)
                out[unique(out, named[1] if named else "part")] = value.strip("\n")
        return out
    if text[0] in "[{":
        v = loaded(text)
        if v is not None:
            return v if isinstance(v, dict) else {"items": v}
    if "xml" in kind or text.startswith("<"):
        # The text of elements and the attributes, as an XML parser gives them.
        found = re.findall(r">([^<>]+)<|=\"([^\"]*)\"", text)
        return {f"xml_{i}": a or b for i, (a, b) in enumerate(found) if (a or b).strip()}
    if "=" in text and ("urlencoded" in kind or re.match(r"^[\w.\[\]%-]+=", text)):
        return pairs(text)
    return {"body": text}


def request(target: str, headers: dict[str, str], body: str) -> dict:
    out: dict = {}
    path, _, query = target.partition("?")
    path = re.sub(r"^https?://[^/]*", "", path)
    if path.strip("/"):
        out["path"] = urllib.parse.unquote(path)
    kind = ""
    for name, value in headers.items():
        if name.lower() == "content-type":
            kind = value.lower()
        if name.lower() not in PLAIN_HEADERS:
            out[unique(out, name)] = value
    for values in (pairs(query), body_values(body, kind)):
        for name, value in values.items():
            out[unique(out, name)] = value
    return out


def raw_request(text: str) -> dict:
    head, _, body = text.replace("\r\n", "\n").lstrip("\n").partition("\n\n")
    lines = [line for line in head.split("\n") if not line.startswith("@")]
    if not lines:
        return {}
    target = re.sub(r"^[A-Z]+\s+|\s+HTTP/[\d.]+\s*$", "", lines[0].strip())
    headers = {n.strip(): v.strip() for n, sep, v in (line.partition(":") for line in lines[1:]) if sep}
    return request(target, headers, body)


def template(text: str) -> dict:
    """The arguments of the requests of one template, by request."""
    import yaml

    d = yaml.load(text, Loader=yaml.SafeLoader)
    shared = {k: str(v) for k, v in (d.get("variables") or {}).items()}
    out: dict[str, dict] = {}
    for block in d.get("http") or d.get("requests") or []:
        lists = {k: v for k, v in (block.get("payloads") or {}).items() if isinstance(v, list) and v}
        for turn in range(max([1, *(min(len(v), 10) for v in lists.values())])):
            names = shared | {k: str(v[turn % len(v)]) for k, v in lists.items()}
            sent = [raw_request(fill(r, names)) for r in block.get("raw") or []]
            for p in block.get("path") or []:
                headers = {k: fill(str(v), names) for k, v in (block.get("headers") or {}).items()}
                sent.append(request(fill(p, names), headers, fill(str(block.get("body") or ""), names)))
            for r in sent:
                if r and r not in out.values():
                    out[f"request_{len(out) + 1}"] = r
    return out


def afrog(text: str) -> dict:
    """The arguments of the requests of one afrog template, by request."""
    import yaml

    d = yaml.load(text, Loader=yaml.SafeLoader)
    names: dict[str, str] = {}
    for k, v in (d.get("set") or {}).items():
        names[k] = expression(str(v), names, 0)  # what it says is an expression
    out: dict[str, dict] = {}
    for rule in (d.get("rules") or {}).values():
        asked = rule.get("request") or {}
        if asked.get("raw"):
            sent = raw_request(fill(str(asked["raw"]), names))
        else:
            headers = {k: fill(str(v), names) for k, v in (asked.get("headers") or {}).items()}
            sent = request(fill(str(asked.get("path") or ""), names), headers, fill(str(asked.get("body") or ""), names))
        if sent and sent not in out.values():
            out[f"request_{len(out) + 1}"] = sent
    return out


TEMPLATES = {"poc-nuclei": template, "poc-afrog": afrog}

# Requests shown in a text about a flaw.

VERB = re.compile(r"^(?:GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD) \S.* HTTP/[\d.]+\s*$")
FENCE = re.compile(r"(?ms)^[ \t]*(```+|~~~+)[^\n]*\n(.*?)^[ \t]*\1")
# Options of curl that take a value and say nothing of what the server reads.
CURL_VALUE = {"-o", "--output", "-w", "--write-out", "-m", "--max-time", "--connect-timeout", "-x", "--proxy", "-c", "--cookie-jar",
              "--cacert", "--cert", "--key", "-T", "--upload-file", "--resolve", "--retry", "-r", "--range"}
CURL_DATA = {"-d", "--data", "--data-raw", "--data-binary", "--data-ascii", "--data-urlencode", "--json"}


def curl(command: str) -> dict:
    """The request of one curl command, as a server reads it."""
    try:
        words = shlex.split(command.replace("\\\n", " "))[1:]
    except ValueError:
        return {}
    url, data, form, headers = "", [], {}, {}
    get, i = False, 0
    while i < len(words):
        w, i = words[i], i + 1
        name, sep, value = w.partition("=")
        if not w.startswith("--") or not sep:
            name, value = w, ""
            if re.match(r"-[dHFbAeuX].", w):
                name, value = w[:2], w[2:]
        if name in CURL_DATA | CURL_VALUE | {"-H", "--header", "-F", "--form", "--form-string", "-b", "--cookie", "-A", "--user-agent", "-e", "--referer",
                                             "-u", "--user", "-X", "--request", "--url"} and not value and i < len(words):
            value, i = words[i], i + 1
        if name in CURL_DATA:
            data.append(value)
            if name == "--json":
                headers["Content-Type"] = "application/json"
        elif name in ("-F", "--form", "--form-string"):
            field, _, content = value.partition("=")
            form[unique(form, field)] = content
        elif name in ("-H", "--header"):
            field, _, content = value.partition(":")
            headers[field.strip()] = content.strip()
        elif name in ("-b", "--cookie", "-A", "--user-agent", "-e", "--referer", "-u", "--user"):
            headers[{"b": "Cookie", "A": "User-Agent", "e": "Referer", "u": "Authorization", "c": "Cookie", "r": "Referer"}[name.strip("-")[0]]] = value
        elif name in ("-G", "--get"):
            get = True
        elif name == "--url" or not name.startswith("-") and not url:
            url = value or name
    body = "&".join(data)
    if get and body:
        url, body = url + ("&" if "?" in url else "?") + body, ""
    out = request(url if "://" in url else "http://" + url, headers, body) if url else {}
    for name, value in form.items():
        out[unique(out, name)] = value
    return out


def shown(text: str) -> dict:
    """The arguments of the requests in the code blocks of a text, by request."""
    out: dict[str, dict] = {}
    for m in FENCE.finditer(text.replace("\r\n", "\n")):
        lines = m[2].split("\n")
        sent, raw = [], None
        joined = ""
        for line in [*lines, "HTTP/"]:
            if VERB.match(line.strip()) or line.strip().startswith("HTTP/") or re.match(r"\s*[$#>]?\s*curl\s", line) and raw is None:
                if raw:
                    sent.append(raw_request("\n".join(raw)))
                raw = [line.strip()] if VERB.match(line.strip()) else None
            elif raw is not None:
                raw.append(line)
            if raw is None:
                joined += line + "\n"
        # A command goes on where a line ends in a backslash or in a quote left open.
        for c in re.finditer(r"""(?m)^\s*[$#>]?\s*(curl\s(?:\\\n|'[^']*'|"(?:\\.|[^"\\])*"|\\.|[^'"\\\n|;&>])*)""", joined):
            sent.append(curl(c[1]))
        for r in sent:
            if r and r not in out.values():
                out[f"request_{len(out) + 1}"] = r
    return out


def writeup(text: str) -> dict:
    return shown(re.sub(r"\byour-(?:ip|host)\b", HOST, text))


def advisory(text: str) -> dict:
    return shown(json.loads(text)["details"])


PROTO_TEXT = r'((?:"(?:[^"\\]|\\.)*"\s*)+)'


def proto_text(v: str) -> str:
    """A string of a text proto: pieces side by side are one, with C escapes."""
    joined = "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', v))
    return re.sub(r"\\(.)", lambda m: {"n": "\n", "r": "\r", "t": "\t"}.get(m[1], m[1]), joined)


def tsunami(text: str) -> dict:
    """The arguments of the requests of one template of the Tsunami scanner."""
    names = {n: proto_text(v) for n, v in re.findall(r'\bname:\s*"(\w+)"\s*,?\s*value:\s*' + PROTO_TEXT, text)}
    names = {**names, "T_CBS_URI": f"http://{CALLBACK}", "T_CBS_ADDRESS": CALLBACK, "T_CBS_PORT": "80", "T_NS_BASEURL": f"http://{HOST}"}
    out: dict[str, dict] = {}
    for m in re.finditer(r"\bhttp_request:?\s*(?=\{)", text):
        asked = braces(text[m.end():])
        head = asked.split("response:")[0]
        headers = {n: fill(proto_text(v), names) for n, v in re.findall(r'\bname:\s*"([^"]+)"\s*,?\s*value:\s*' + PROTO_TEXT, head)}
        data = re.search(r"\bdata:\s*" + PROTO_TEXT, head)
        for uri in re.findall(r"\buri:\s*" + PROTO_TEXT, head):
            r = request(fill(proto_text(uri), names), headers, fill(proto_text(data[1]), names) if data else "")
            if r and r not in out.values():
                out[f"request_{len(out) + 1}"] = r
    return out


# What a request says of its sender and its target, and not to the program.
ENVELOPE = PLAIN_HEADERS | {"path", "authorization", "cookie", "user-agent", "referer", "upgrade", "x-api-key"}


def gives(requests: dict) -> bool:
    """Whether a request gives the program a value beside its path, its session
    and its key: a text that shows only how to sign in shows no attack."""
    return any(name.lower() not in ENVELOPE and v not in ("", {}, []) for r in requests.values() for name, v in r.items())


WRITEUPS = {"poc-writeup": writeup, "poc-advisory": advisory, "poc-tsunami": tsunami}
ARGUMENTS = re.compile(r"""["']?\barguments["']?\s*:\s*(?=\{)""")


def braces(text: str) -> str:
    """The object text starts with, up to its closing brace outside a string."""
    depth, quote, i = 0, "", 0
    while i < len(text):
        c = text[i]
        if quote:
            if c == "\\":
                i += 1
            elif c == quote:
                quote = ""
        elif c in "\"'`":
            quote = c
        elif c in "{}":
            depth += 1 if c == "{" else -1
            if not depth:
                return text[: i + 1]
        i += 1
    return ""


def advised(text: str) -> Iterator[dict]:
    """The arguments of the calls an advisory shows, as JSON or as JavaScript."""
    import yaml

    details = json.loads(text)["details"]
    for m in ARGUMENTS.finditer(details):
        found = braces(details[m.end():])
        v = loaded(found)
        if v is None:
            try:
                v = yaml.safe_load(found)  # keys without quotes
            except yaml.YAMLError:
                v = None
        if isinstance(v, dict) and v:
            yield v


def rows(path: str, which: str, folder: str) -> Iterator[dict]:
    files = []
    for kind, digest, _, _, name in wanted(path, which):
        data = (Path(folder) / digest).read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise ValueError(f"{name}: not the pinned file")
        files.append((kind, data.decode("utf-8", "replace")))
    if any(kind in KINDS for kind, _ in files):
        yield from ordinary(files, which)
        return
    seen: set[str] = set()
    for kind, text in files:
        if kind in WRITEUPS and not gives(WRITEUPS[kind](text)):
            continue
        for args in advised(text) if kind == "advisory" else [(TEMPLATES | WRITEUPS).get(kind, template)(text)]:
            line = json.dumps(args, ensure_ascii=False)
            # Two templates of the new sets with the same requests are one row.
            if kind == "nuclei" or args and line not in seen:
                seen.add(line)
                yield {"text": line, "label": "1"}


def pin(specs: list[str]) -> Iterator[str]:
    """Lines for files in folders already unpacked: KIND=OWNER/REPO@COMMIT:ROOT:GLOB[:LIMIT]."""
    for spec in specs:
        kind, _, rest = spec.partition("=")
        repo, _, rest = rest.partition("@")
        commit, root, glob, limit = (rest.split(":") + ["0"])[:4]
        names = [p.relative_to(root).as_posix() for p in Path(root).glob(glob) if p.is_file() and p.stat().st_size <= 1 << 20]
        if int(limit):
            names = sorted(names, key=lambda n: hashlib.sha256(n.encode()).hexdigest())[: int(limit)]
        for n in sorted(names):
            data = (Path(root) / n).read_bytes()
            if kind == "nuclei" and not CWE.search(data) or kind in TEMPLATES and not NAMED.search(data):
                continue
            yield "|".join((kind, hashlib.sha256(data).hexdigest(), repo, commit, n))


CWE = re.compile(rb"(?im)^\s*cwe-id:.*\bCWE-(?:77|78)\b")
NAMED = re.compile("(?im)^\\s*name:.*(?:command.?injection|command.?execution|命令注入|命令执行)".encode())


# Another flaw than an injected command line, by what a template says of itself.
OTHER = re.compile("(?i)deserial|反序列化|jndi|ldap|ognl|struts|spel\\b|template.injection|ssti|模板|expression|表达式|upload|上传|php.?code|"
                   "代码执行|\\beval\\b|sqli|sql.injection|sql注入|xxe|groovy|beanshell|bsh|fastjson|weblogic|log4j")


def about(text: str) -> str:
    """What a template says of itself: its text up to the requests."""
    return re.split(r"(?m)^(?:http|requests|rules|set|variables):", text)[0]


def main(argv: list[str]) -> int:
    if argv[:1] == ["pin"] and argv[1:]:
        for line in pin(argv[1:]):
            print(line)
    elif argv[:1] == ["urls"] and len(argv) == 3:
        for _, digest, repo, commit, name in wanted(argv[1], argv[2]):
            print(digest, f"https://raw.githubusercontent.com/{repo}/{commit}/{urllib.parse.quote(name)}")
    elif argv[:1] == ["rows"] and len(argv) == 4:
        for r in rows(*argv[1:]):
            print(json.dumps(r, ensure_ascii=False))
    else:
        print(__doc__, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
