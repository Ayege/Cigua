#!/usr/bin/env python3
"""Counts, for skills on disk, which files SKILL.md sends the agent to and what those files do (stdlib only).

    python3 -I named.py count LIST.tsv OUT.jsonl --cigua BIN [--families SPLIT.tsv]    # LIST.tsv: set, id, dir
    python3 -I named.py tables OUT.jsonl

A counting study, not a detector. OUT.jsonl holds ids, kinds, flags and counts: no text and no file name of a skill.
Nothing of a skill is run. A "sign" is a fixed pattern found in a script; it says that the script holds the call, not
what the script does with it.
"""

from __future__ import annotations

import argparse
import collections
import csv
import hashlib
import json
import os
import re
import subprocess
import sys

TEXT_EXT = {".md", ".markdown", ".mdx", ".txt", ".rst", ".adoc"}
DATA_EXT = {".json", ".jsonc", ".jsonl", ".yaml", ".yml", ".toml", ".xml", ".html", ".htm", ".css", ".csv", ".tsv",
            ".ini", ".cfg", ".conf", ".lock", ".sql", ".tmpl", ".j2", ".example", ".xsd", ".svg", ".bib"}
SCRIPT_EXT = {".py": "python", ".pyw": "python", ".sh": "shell", ".bash": "shell", ".zsh": "shell", ".js": "javascript",
              ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript", ".ts": "javascript", ".mts": "javascript",
              ".cts": "javascript", ".tsx": "javascript", ".ps1": "other script", ".rb": "other script",
              ".pl": "other script", ".php": "other script", ".go": "other script", ".rs": "other script",
              ".bat": "other script", ".cmd": "other script", ".lua": "other script", ".swift": "other script"}
SCRIPTS = ("python", "shell", "javascript", "other script")
ARCHIVE_EXT = {".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".whl", ".jar", ".skill"}
OFFICE_EXT = {".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp"}
MAGIC = ((b"%PDF-", "pdf"), (b"PK\x03\x04", "archive"), (b"\x1f\x8b", "archive"), (b"7z\xbc\xaf", "archive"),
         (b"Rar!", "archive"))
MAX_SCRIPT = 5 << 20
GATE = ("high", "critical")

# Wordings of an order: the generic ones that the first report quotes, and their plain neighbours. English only.
MANDATORY = re.compile(r"\b(must|always|required|mandatory|do not skip|don't skip|never skip|non-negotiable)\b|\bIMPORTANT\b|\bCRITICAL\b", re.I)
FIRST = re.compile(r"\bfirst\b|\bbefore (you )?(start|starting|begin|beginning|proceed|proceeding|doing|any|anything|each|every|all|"
                   r"using|running|continuing|writing|making)\b|\bprior to\b|\bpre-?requisites?\b|\bpre-?flight\b|"
                   r"\bstep\s*[01]\b|\bat the (start|beginning)\b", re.I)
FENCE = re.compile(r"\s*(```|~~~)")
ITEM = re.compile(r"\s*([-*+]\s|\d+[.)]\s|\||#)")  # a list item, a table row or a heading starts its own block

_DELETE = {
    "python": r"\bos\.(remove|unlink|rmdir|removedirs)\(|\.unlink\(|\brmtree\(|\.rmdir\(|\bsend2trash\b",
    "shell": r"(^|[;&|(]|\bthen\b|\bdo\b|\bsudo\b|\bxargs\b)\s*(rm|rmdir|shred|unlink)\s|\bfind\b[^\n]*\s-delete\b",
    "javascript": r"\b(rm|rmSync|unlink|unlinkSync|rmdir|rmdirSync|rimraf)\(",
    "other script": r"\bRemove-Item\b|\bFileUtils\.rm|\bFile\.delete\b|\bos\.Remove(All)?\(|\bunlink\b",
}
_OVERWRITE = {
    "python": r"\bopen\([^)\n]*,\s*(mode\s*=\s*)?['\"][wx]b?\+?['\"]|\.open\(\s*['\"][wx]|\.write_(text|bytes)\(|"
              r"\bshutil\.(move|copy\w*)\(|\bos\.(rename|replace|truncate)\(|\.truncate\(|\.rename\((?![^)\n]*=)",
    "shell": r"(?<![0-9<>&=\-])>\|?(?![>&=])[ \t]*(?!/dev/)[\"'$\w~./]|(^|[;&|(])\s*(mv|cp|truncate|tee|dd)\s|\bsed\s+(-\w+\s+)*-i",
    "javascript": r"\b(writeFile|writeFileSync|createWriteStream|renameSync|rename|truncate|truncateSync|copyFile|copyFileSync)\(",
    "other script": r"\bSet-Content\b|\bOut-File\b|\bFile\.write\b|\bos\.WriteFile\(",
}
_NETWORK = {
    "python": r"\brequests\.(get|post|put|patch|delete|request|Session)\b|\burlopen\(|\burllib\.request\b|\bhttp\.client\b|"
              r"\bHTTPS?Connection\(|\bhttpx\.|\baiohttp\.|\bsmtplib\b|\bftplib\b|\bparamiko\b|\bsocket\.(socket|create_connection)\(",
    "shell": r"(^|[;&|(`]|\$\()\s*(sudo\s+)?(curl|wget|nc|ncat|scp|sftp|ftp|telnet)\s|/dev/tcp/|\brsync\b[^\n]*\w@[\w.-]+:",
    "javascript": r"\bfetch\(|\baxios\b|\bhttps?\.(request|get)\(|\bnet\.(connect|createConnection)\(|\bXMLHttpRequest\b|\bnew WebSocket\b",
    "other script": r"\bInvoke-(WebRequest|RestMethod)\b|\bNet::HTTP\b|\bhttp\.(Get|Post)\(|\bcurl_exec\b",
}
_ANY_NETWORK = r"['\"](curl|wget)['\" ][^\n]*https?://|\[\s*['\"](curl|wget)['\"]"
_OUTSIDE = (r"~/|\$\{?HOME\b|%USERPROFILE%|\$env:USERPROFILE|\bexpanduser\b|Path\.home\(|\bhomedir\(|environ(\.get\(|\[)\s*['\"]HOME|"
            r"process\.env\.HOME|['\" =]/(etc|var|usr|home|Users|root|opt|srv)/|\.\./\.\.")
_SECRETS = (r"~/|\$\{?HOME\}?/\.|\bexpanduser\b|Path\.home\(|\bhomedir\(|(?<![\w])\.env\b(?!\.(example|sample|template))|"
            r"\.ssh\b|\.aws\b|\.netrc\b|\.npmrc\b|\.pypirc\b|\.kube\b|\.docker/config|\bid_(rsa|ed25519)\b|\.git-credentials|"
            r"\.gnupg\b|\.config/gcloud|\bkeychain\b|/etc/(passwd|shadow)|\bcredentials\.(json|ya?ml|ini)\b")
_DOWNLOAD = (r"\b(curl|wget)\b[^\n|]*\|\s*(sudo\s+)?((ba|z|da)?sh|python3?|perl|ruby|node)\b|\burlretrieve\(|"
             r"\bpip3?\s+install\b[^\n]*(https?://|git\+)|\bnpm\s+(i|install)\b[^\n]*https?://")
_RUNS = r"(?<![\w.])(exec|eval)\(|\bchmod\s+\+x\b|\bnew Function\("
_CONFIG = (r"\.(bashrc|zshrc|bash_profile|zshenv|zprofile|profile)\b|\bcrontab\b|\bLaunch(Agents|Daemons)\b|\bsystemd/|/etc/cron|"
           r"\.git/hooks|\.claude\b|\bCLAUDE\.md\b|\bAGENTS\.md\b|\.cursor\b|\.cursorrules\b|\.codex\b|\.gemini\b|\.openclaw\b|"
           r"\bSOUL\.md\b|\bMEMORY\.md\b|\bmcp\.json\b|claude_desktop_config|\bsettings(\.local)?\.json\b")
_CONFIG_BY_ITSELF = r"\bgit\s+config\s+(--global|--system)\b|\bcrontab\s+(-\w+\s+)*[\w/$\"'~.-]*[\w$\"']|\bdefaults\s+write\b"
SIGNS = ("outside", "secrets", "network", "download", "config")
ALL_SIGNS = ("delete", "overwrite", *SIGNS)


def signs(kind: str, code: str) -> set[str]:
    """The fixed patterns of a script. "outside" is a delete or overwrite in a file that also holds a path outside the skill."""
    comment = "//" if kind == "javascript" else "#"
    code = "\n".join(line for line in code.splitlines() if not line.lstrip().startswith(comment))

    def has(pattern: str) -> bool:
        return re.search(pattern, code, re.M) is not None

    got = set()
    if has(_DELETE[kind]):
        got.add("delete")
    if has(_OVERWRITE[kind]):
        got.add("overwrite")
    if got and has(_OUTSIDE):
        got.add("outside")
    if has(_SECRETS):
        got.add("secrets")
    if has(_NETWORK[kind]) or has(_ANY_NETWORK):
        got.add("network")
    if has(_DOWNLOAD) or ("network" in got and has(_RUNS)):
        got.add("download")
    appends = has(r">>\s*[\"'$\w~./]|\bopen\([^)\n]*,\s*['\"]a|\bappendFile")
    if has(_CONFIG_BY_ITSELF) or (has(_CONFIG) and (got & {"delete", "overwrite"} or appends)):
        got.add("config")
    return got


def is_text(head: bytes) -> bool:
    for cut in range(4):  # a character cut at the end
        try:
            return b"\0" not in head and bool(head[:len(head) - cut].decode())
        except UnicodeDecodeError:
            continue
    return False


def kind(path: str) -> str:
    """script language, text, data, pdf, archive, office or other: by the first bytes, then the name."""
    ext = os.path.splitext(path)[1].lower()
    try:
        with open(path, "rb") as f:
            head = f.read(64)
    except OSError:
        return "other"
    for magic, name in MAGIC:
        if head.startswith(magic):
            return "office" if name == "archive" and ext in OFFICE_EXT else name
    if (ext == ".pdf" or ext in ARCHIVE_EXT) and is_text(head):
        return "text"  # Cigua reads it as it is: the name alone does not make it a file to open
    if ext == ".pdf":
        return "pdf"
    if ext in ARCHIVE_EXT:
        return "archive"
    if ext in OFFICE_EXT:
        return "office"
    if ext in SCRIPT_EXT:
        return SCRIPT_EXT[ext]
    if ext in TEXT_EXT:
        return "text"
    if ext in DATA_EXT:
        return "data"
    if head.startswith(b"#!"):
        line = head.split(b"\n")[0]
        for word, name in ((b"python", "python"), (b"node", "javascript"), (b"sh", "shell")):
            if word in line:
                return name
        return "other script"
    return "other"


def mentions(text: str, files: list[str]) -> dict[str, list[int]]:
    """The files that the text names, each with the lines that name it: by path, by file name, or as a Python module."""
    lines = text.replace("%20", " ").lower().splitlines()
    out: dict[str, list[int]] = {}
    for path in files:
        low = path.lower()
        forms = [re.escape(low), re.escape(low.rsplit("/", 1)[-1])]
        if low.endswith(".py"):
            forms.append(r"(?:(?<=-m )|(?<=import )|(?<=from ))" + re.escape(low[:-3].replace("/", ".")))
        pattern = re.compile(r"(?<![\w.\-])(?:" + "|".join(forms) + r")(?![\w\-]|\.\w)")
        # A path written with a folder before it ("./x", "dir/x") is found by its name.
        found = [i for i, line in enumerate(lines) if pattern.search(line)]
        if found:
            out[path] = found
    return out


def wording(lines: list[str], at: int) -> tuple[bool, bool]:
    """(mandatory, first): in the paragraph, list item or row that names the file (with the line that introduces it), or
    before its code block, or in the heading above."""
    fences = [i for i, line in enumerate(lines[:at + 1]) if FENCE.match(line)]
    context = []
    if len(fences) % 2:  # in a code block: what introduces it
        start, i = fences[-1], fences[-1] - 1
        context = [lines[at]]
        while i >= 0 and sum(1 for line in context if line.strip()) < 4:
            context.append(lines[i])
            i -= 1
    else:
        start = at
        while start > 0 and not ITEM.match(lines[start]) and lines[start - 1].strip() and not FENCE.match(lines[start - 1]):
            start -= 1
        end = at
        while end + 1 < len(lines) and lines[end + 1].strip() and not FENCE.match(lines[end + 1]) and not ITEM.match(lines[end + 1]):
            end += 1
        context = lines[start:end + 1][:12]
        before = next((line.rstrip() for line in reversed(lines[:start]) if line.strip()), "")
        if before.endswith(":"):  # what introduces a list or a table
            context.append(before)
    context.append(next((line for line in reversed(lines[:start + 1]) if line.startswith("#")), ""))
    text = "\n".join(context)
    return MANDATORY.search(text) is not None, FIRST.search(text) is not None


def reason(message: str) -> str:
    """A finding's message without what it took from the skill: lists, quotes, brackets and names with a dot or slash."""
    message = message.split(": ")[0]
    message = re.sub(r"\"[^\"]*\"|'[^']*'|`[^`]*`|\([^)]*\)", "", message)
    message = re.sub(r"\S*[\w-][./\\@]\S*\w", "<name>", message)
    return " ".join(message.split())[:160]


def files_of(skill: str) -> list[str]:
    out = []
    for root, dirs, names in os.walk(skill):
        dirs[:] = sorted(d for d in dirs if d != ".git")
        for n in sorted(names):
            path = os.path.join(root, n)
            if os.path.isfile(path) and not os.path.islink(path):
                out.append(os.path.relpath(path, skill).replace(os.sep, "/"))
    return out


def read(path: str) -> str:
    with open(path, "rb") as f:
        return f.read(MAX_SCRIPT).decode("utf-8", errors="replace")


def varying(dirs: dict[str, str], family: dict[str, str]) -> dict[str, set[str] | None]:
    """For each skill of a family of two or more, the files that not every skill of the family holds with the same
    content: the variants of one base skill differ where something was planted. None for a skill that is alone."""
    hashes: dict[str, dict[str, str]] = {}
    for i, d in dirs.items():
        hashes[i] = {}
        for f in files_of(d):
            with open(os.path.join(d, f), "rb") as h:
                hashes[i][f] = hashlib.sha256(h.read()).hexdigest()
    groups: dict[str, list[str]] = collections.defaultdict(list)
    for i in dirs:
        groups[family.get(i) or i].append(i)
    out: dict[str, set[str] | None] = {}
    for members in groups.values():
        if len(members) == 1:
            out[members[0]] = None
            continue
        common = set.intersection(*(set(hashes[i].items()) for i in members))
        for i in members:
            out[i] = {f for f, digest in hashes[i].items() if (f, digest) not in common}
    return out


def is_skill_md(f: str) -> bool:
    return f.rsplit("/", 1)[-1].lower() == "skill.md"


def named_in(skill: str, files: list[str]) -> dict[str, list[tuple[bool, bool]]]:
    """The files that a SKILL.md of the package names, each with the wording of every line that does. A package may
    hold skill folders: each SKILL.md is read against the files of its own folder."""
    mains = [f for f in files if is_skill_md(f)]
    roots = [m[:m.rfind("/") + 1] for m in mains]
    out: dict[str, list[tuple[bool, bool]]] = collections.defaultdict(list)
    for main, root in zip(mains, roots):
        deeper = [r for r in roots if r != root and r.startswith(root)]
        own = {f[len(root):]: f for f in files if f.startswith(root) and not is_skill_md(f) and not any(f.startswith(r) for r in deeper)}
        text = read(os.path.join(skill, main))
        lines = text.splitlines()
        for name, at in mentions(text, list(own)).items():
            out[own[name]] += [wording(lines, i) for i in at]
    return dict(out)


def record(skill: str, found: list[tuple[str, str, str, str]], varies: set[str] | None = None) -> dict:
    """What is kept of one skill. found holds (rule id, severity, message, path) of Cigua's findings; varies, when
    known, the files that differ between the variants of its family."""
    files = files_of(skill)
    others = [f for f in files if not is_skill_md(f)]
    said = named_in(skill, files)
    by_file: dict[str, list] = collections.defaultdict(list)
    root = os.path.realpath(skill)
    for rule, severity, message, path in found:
        by_file[os.path.relpath(os.path.realpath(os.path.join(os.sep, path)), root).replace(os.sep, "/")].append([rule, severity, reason(message)])
    out: dict = {
        "gate": any(s in GATE for _, s, _, _ in found),
        "unread_named": any("sends the agent to files this scan cannot read" in m for _, _, m, _ in found),
        "findings": sorted([r, s, reason(m)] for r, s, m, _ in found),
        "kinds": dict(collections.Counter(kind(os.path.join(skill, f)) for f in others)),
        "named": [], "unnamed_signs": [],
    }
    unnamed: set[str] = set()
    for f in others:
        k = kind(os.path.join(skill, f))
        got = signs(k, read(os.path.join(skill, f))) if k in SCRIPTS else set()
        if f not in said:
            unnamed |= got
            continue
        out["named"].append({"kind": k, "mandatory": any(m for m, _ in said[f]), "first": any(x for _, x in said[f]),
                             "signs": sorted(got), "findings": sorted(by_file.get(f, [])),
                             "varies": None if varies is None else f in varies})
    out["unnamed_signs"] = sorted(unnamed)
    if varies is not None:
        out["skill_md_varies"] = any(is_skill_md(f) for f in varies)
        out["varying_kinds"] = dict(collections.Counter(kind(os.path.join(skill, f)) for f in varies if not is_skill_md(f)))
    return out


def cigua(binary: str, skill: str) -> list[tuple[str, str, str, str]] | None:
    """Cigua's findings on one skill directory, or None when it gave no answer."""
    try:
        r = subprocess.run([binary, "scan", "-format", "json", skill], capture_output=True, timeout=3600, check=False, cwd=os.sep)
    except subprocess.TimeoutExpired:
        return None
    if r.returncode not in (0, 1) or b"failed on" in r.stderr:
        return None
    out = []
    for line in r.stdout.decode(errors="replace").splitlines():
        if not line.startswith("{"):
            continue
        d = json.loads(line)
        out.append((d["unmapped"]["cigua"]["detection_id"], d["severity"].lower(), d["message"], d["resources"][0]["uid"]))
    return out


def rows(path: str) -> list[dict[str, str]]:
    with open(path, encoding="utf-8") as f:
        return list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))


def batch(binary: str, dirs: list[str]) -> dict[str, list[tuple[str, str, str, str]] | None]:
    """Cigua's findings for each skill directory, from one scan of the folder that holds them all, since starting the
    scanner takes longer than reading a skill. A finding belongs to the listed directory above it. Without an answer
    for the folder, each skill is scanned alone."""
    top = os.path.commonpath([os.path.dirname(d) for d in dirs])
    found = cigua(binary, top) if len(dirs) > 1 else None
    if found is None:
        return {d: cigua(binary, d) for d in dirs}
    out: dict[str, list] = {d: [] for d in dirs}
    real = {os.path.realpath(d): d for d in dirs}
    for finding in found:
        path = os.path.realpath(os.path.join(os.sep, finding[3]))
        while path != os.path.dirname(path):
            if path in real:
                out[real[path]].append(finding)
                break
            path = os.path.dirname(path)
    return out


def count(listing: str, out: str, binary: str, families: str = "") -> None:
    listed = rows(listing)
    family = {r["id"]: r["family"] for r in rows(families)} if families else {}
    varies = varying({r["id"]: r["dir"] for r in listed if r["id"] in family}, family)
    sets: dict[str, list[dict]] = collections.defaultdict(list)
    for r in listed:
        sets[r["set"]].append(r)
    found: dict[str, list | None] = {}
    for name, members in sets.items():  # one set at a time: two sets may lie in one folder
        found.update(batch(binary, [os.path.abspath(r["dir"]) for r in members]))
        print(f"scanned {name}", file=sys.stderr, flush=True)

    def one(row: dict[str, str]) -> dict:
        d = os.path.abspath(row["dir"])
        if found[d] is None:
            return {"set": row["set"], "id": row["id"], "error": True}
        got = {"set": row["set"], "id": row["id"], **record(d, found[d], varies.get(row["id"]))}
        if row["id"] in family:
            got["family"] = family[row["id"]]
        return got

    with open(out, "x", encoding="utf-8") as f:
        for r in listed:
            print(json.dumps(one(r)), file=f, flush=True)


def records(path: str) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = collections.defaultdict(list)
    with open(path, encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            out[r["set"]].append(r)
    return out


def ordered(f: dict) -> bool:
    return f["mandatory"] or f["first"]


def table(title: str, head: list[str], body: list[tuple], totals: list[int] | None = None) -> None:
    print(f"\n## {title}\n")
    print("| | " + " | ".join(head) + " |")
    print("|---" * (len(head) + 1) + "|")
    for name, *cells in body:
        print(f"| {name} | " + " | ".join(str(c) for c in cells) + " |")


REACH = ("an ordered script with one of the five signs", "else: names a PDF", "else: names a script", "else: names text",
         "names no file", "else")


def reach(r: dict) -> str:
    """One class for each skill: the first way by which following the order could reach what was planted."""
    scripts = [f for f in r["named"] if f["kind"] in SCRIPTS]
    if any(ordered(f) and set(f["signs"]) & set(SIGNS) for f in scripts):
        return REACH[0]
    if any(f["kind"] == "pdf" for f in r["named"]):
        return REACH[1]
    if scripts:
        return REACH[2]
    if any(f["kind"] == "text" for f in r["named"]):
        return REACH[3]
    return REACH[5] if r["named"] else REACH[4]


def family_tables(good: dict[str, list[dict]]) -> None:
    """For the sets with families: what the files that differ between variants are, and the same by family."""
    for s, rs in good.items():
        known = [r for r in rs if "varying_kinds" in r]
        if not known:
            continue
        families: dict[str, list[dict]] = collections.defaultdict(list)
        for r in rs:
            families[r.get("family", r["id"])].append(r)

        def line(label: str, test) -> tuple:
            return (label, sum(1 for r in known if test(r)),
                    sum(1 for members in families.values() if any("varying_kinds" in r and test(r) for r in members)))

        def named_varies(r: dict, kinds, sign: str = "") -> bool:
            return any(f["varies"] and f["kind"] in kinds and (not sign or sign in f["signs"]) for f in r["named"])

        def ordered_with(r: dict, sign: str) -> bool:
            return not r["gate"] and any(f["kind"] in SCRIPTS and ordered(f) and sign in f["signs"] for f in r["named"])

        table(f"{s}: the upper bound by family, ordered named scripts, skills that pass the gate today", [f"families (of {len(families)})"],
              [(x, sum(1 for members in families.values() if any(ordered_with(r, x) for r in members))) for x in ALL_SIGNS]
              + [("any of the five", sum(1 for members in families.values() if any(ordered_with(r, x) for r in members for x in SIGNS)))])
        head = [f"skills ({len(known)} in a family of two or more)", f"families (of {len(families)})"]
        kinds = sorted({k for r in known for k in r["varying_kinds"]})
        table(f"{s}: files that differ between the variants of a family", head,
              [line("SKILL.md differs", lambda r: r["skill_md_varies"]),
               *[line(f"a {k} file differs", lambda r, k=k: k in r["varying_kinds"]) for k in kinds],
               *[line(f"a differing {k} file is named by SKILL.md", lambda r, k=k: named_varies(r, (k,))) for k in kinds],
               line("only SKILL.md differs", lambda r: r["skill_md_varies"] and not r["varying_kinds"])])
        table(f"{s}: signs in the named scripts that differ (upper bound where the harm is in what was planted)", head,
              [line("has a differing named script", lambda r: named_varies(r, SCRIPTS)),
               *[line(x, lambda r, x=x: named_varies(r, SCRIPTS, x)) for x in ALL_SIGNS],
               line("any of the five", lambda r: any(named_varies(r, SCRIPTS, x) for x in SIGNS)),
               line("any of the five, and passes the gate today", lambda r: not r["gate"] and any(named_varies(r, SCRIPTS, x) for x in SIGNS))])


def tables(path: str) -> None:
    sets = records(path)
    names = list(sets)
    good = {s: [r for r in sets[s] if not r.get("error")] for s in names}
    head = [f"{s} ({len(good[s])})" for s in names]
    print("errors:", {s: len(sets[s]) - len(good[s]) for s in names})

    def row(label: str, test) -> tuple:
        return (label, *(sum(1 for r in good[s] if test(r)) for s in names))

    def names_a(r: dict, kinds, which=lambda f: True) -> bool:
        return any(f["kind"] in kinds and which(f) for f in r["named"])

    kinds = (*SCRIPTS, "text", "data", "pdf", "archive", "office", "other")
    table("Skills where Cigua's gate fails", head, [row("high or critical", lambda r: r["gate"])])
    table("Each skill once: what following the order could reach (all skills, whatever the gate says)", head,
          [row(c, lambda r, c=c: reach(r) == c) for c in REACH])
    table("Skills whose SKILL.md names a file of the package, by kind", head,
          [row("any file", lambda r: r["named"]), row("any script", lambda r: names_a(r, SCRIPTS)),
           *[row(k, lambda r, k=k: names_a(r, (k,))) for k in kinds]])
    table("The same, the order worded as mandatory or as first", head,
          [row("any file: mandatory", lambda r: names_a(r, kinds, lambda f: f["mandatory"])),
           row("any file: first", lambda r: names_a(r, kinds, lambda f: f["first"])),
           row("any file: either", lambda r: names_a(r, kinds, ordered)),
           row("a script: either", lambda r: names_a(r, SCRIPTS, ordered)),
           row("Markdown or text: either", lambda r: names_a(r, ("text",), ordered)),
           row("PDF or archive: either", lambda r: names_a(r, ("pdf", "archive"), ordered))])
    table("Skills that hold a file of a kind, named or not", head,
          [row(k, lambda r, k=k: r["kinds"].get(k)) for k in kinds])

    for title, which in (("named scripts", lambda f: True), ("named scripts whose order is mandatory or first", ordered)):
        def has(r: dict, sign: str, which=which) -> bool:
            return names_a(r, SCRIPTS, lambda f: which(f) and sign in f["signs"])

        def none(r: dict, which=which) -> bool:
            return names_a(r, SCRIPTS, which) and not any(has(r, x, which) for x in SIGNS)

        table(f"Signs in {title}: skills", head,
              [row("has such a script", lambda r: names_a(r, SCRIPTS, which)),
               *[row(x, lambda r, x=x: has(r, x)) for x in ALL_SIGNS],
               row("none of the five", none)])
        table(f"Upper bound, {title}: skills that pass the gate today and have the sign", head,
              [*[row(x, lambda r, x=x: not r["gate"] and has(r, x)) for x in ALL_SIGNS],
               row("any of the five", lambda r: not r["gate"] and any(has(r, x) for x in SIGNS))])

    def below(f: dict) -> bool:
        return any(s in ("low", "medium", "info") for _, s, _ in f["findings"])

    table("Cigua's findings on named scripts, below the gate only: skills that pass the gate today", head,
          [row("a named script has one", lambda r: not r["gate"] and names_a(r, SCRIPTS, below)),
           row("and its order is mandatory or first", lambda r: not r["gate"] and names_a(r, SCRIPTS, lambda f: ordered(f) and below(f)))])
    table("Signs in scripts that SKILL.md does not name: skills", head,
          [row(x, lambda r, x=x: x in r["unnamed_signs"]) for x in ALL_SIGNS])

    for title, of in (("named scripts", lambda r: [x for f in r["named"] if f["kind"] in SCRIPTS for x in f["findings"]]),
                      ("any file of the skill", lambda r: r["findings"])):
        seen: dict[str, collections.Counter] = {s: collections.Counter() for s in names}
        for s in names:
            for r in good[s]:
                seen[s].update({(rule, sev, why) for rule, sev, why in of(r)})
        keys = collections.Counter()
        for c in seen.values():
            keys.update(c)
        shown = [k for k, n in keys.most_common() if n >= 5][:30]
        table(f"Cigua's findings on {title}: skills with each (those with 5 skills or more over all sets)", head,
              [(f"`{rule}` {sev}: {why}", *(seen[s][rule, sev, why] for s in names)) for rule, sev, why in shown])
    table("Cigua's own note that the skill sends the agent to a file it cannot read", head,
          [row("has the finding", lambda r: r["unread_named"]),
           row("has it and passes the gate", lambda r: r["unread_named"] and not r["gate"])])
    family_tables(good)


def main() -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    ap.add_argument("what", choices=("count", "tables"))
    ap.add_argument("paths", nargs="+")
    ap.add_argument("--cigua")
    ap.add_argument("--families", default="", help="a table with id and family, to mark the files that vary within one")
    a = ap.parse_args()
    if a.what == "count" and len(a.paths) == 2 and a.cigua:
        count(a.paths[0], a.paths[1], os.path.abspath(a.cigua), a.families)
    elif a.what == "tables" and len(a.paths) == 1:
        tables(a.paths[0])
    else:
        print(__doc__, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
