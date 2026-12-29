#!/usr/bin/env python3
"""The fourth round of the fresh-file test: safe files only, with a quota for each kind of file (ROUND-4.md; stdlib and curl only).

    python3 -I round4.py run OUT seen-templates.sha256 SEEN... -- SCORE...   # SEEN: tables and lists of files used before
    python3 -I round4.py run OUT seen-templates.sha256 SEEN... --resume -- SCORE...   # the same SEEN as before
    python3 -I round4.py tables TABLE SEEN... [--against BEFORE SEEN...]
    python3 -I round4.py skipped FILE...    # each TorchScript archive: the members the scanner skips, and any with two names

run takes the files of ROUND-4.md in the order of the rule, as round3.py does: batches, scoring, deletion of every
file that no scanner flagged, --resume. What differs is the kinds. A file is counted as the kind its bytes show, never
loaded: a TorchScript archive, a joblib file, a Keras file, a chat template that looks up a table it defines. The
kinds that are rare among the models of any rank are also drawn from the models that carry their tag on the Hub.
SEEN holds tables (a column "source") and lists of repositories, and also the SHA-256 values of files used before:
a file with the same bytes as one of them is left out when it is fetched. tables is round3.py's.
"""

from __future__ import annotations

import ast
import collections
import hashlib
import io
import itertools
import json
import os
import pickletools
import re
import sys
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "plugins", "pickle-scanner"))
import fetch  # noqa: E402
import scanner  # noqa: E402  (member_name only: what "two names" means is the scanner's, shared and not copied)
import round2  # noqa: E402
import round3  # noqa: E402

START = 40_000         # the ranges of round 3: the files are those of the models it did not try, and of no model it used
PAGES = 160          # of 1,000 models each: up to rank 160,000
GGUF_START = 10_000    # round 3 took the GGUF models ranked 5,001 to 10,000
GGUF_PAGES = 15
TAG_PAGES = 10         # of 1,000 models each, for each tag
TRAINING_ARGS = 150
QUOTAS = {"pickle": 350, "torchscript": 40, "joblib": 100, "keras": 100, "format": 50, "template": 150, "lookup": 80, "gguf": 150}
# The kinds a job listed as one kind can count as, so that it is fetched while any of them has room.
FAMILIES = {"pickle": ("pickle", "torchscript", "joblib", "keras"), "format": ("format", "keras"), "template": ("template", "lookup")}
TAGS = {"torchscript": ("torchscript",), "joblib": ("joblib", "sklearn"), "keras": ("keras", "tf-keras")}
SET = re.compile(r"\{%-?\s*set\s+(\w+)\s*=\s*(?:\{|dict\s*\()")
FIELD = re.compile(r"\{%-?\s*set\s+(\w+)\.(\w+)\s*=\s*(?:\{|dict\s*\()")  # {% set ns.defs = {...} %}
SPACE = re.compile(r"\{%-?\s*set\s+(\w+)\s*=\s*namespace\s*\(")          # namespace(defs={...}): round 3's REFS.defs[_k]


def torchscript(data: bytes) -> bool:
    """Whether the bytes are a TorchScript archive (`torch.jit.save`): a zip with, under one directory, source members
    in `code/` and a `constants.pkl`. A `torch.save` archive has neither."""
    return scripted(fetch.members(data))


def scripted(members: list[str]) -> bool:
    """The same, from the names of a zip's members."""
    names = [n.split("/") for n in members]
    roots = {n[0] for n in names if len(n) == 2 and n[1] == "constants.pkl"}
    return any(len(n) >= 3 and n[0] in roots and n[1] == "code" and n[-1].endswith(".py") for n in names)


def lookup(text: str) -> bool:
    """Whether a template defines a dict (`{% set T = {...} %}`) and later takes a subscript of it (`T[`), or keeps one
    in a namespace (`namespace(T={...})`, `{% set N.T = {...} %}`) and later takes `N.T[`."""
    def looked(name: str, after: int) -> bool:
        return re.search(rf"\b{name}\s*\[", text[after:]) is not None

    if any(looked(re.escape(m.group(1)), m.end()) for m in SET.finditer(text)):
        return True
    if any(looked(re.escape(m.group(1)) + r"\s*\.\s*" + re.escape(m.group(2)), m.end()) for m in FIELD.finditer(text)):
        return True
    for m in SPACE.finditer(text):
        end = text.find("%}", m.end())
        for field in re.finditer(r"(\w+)\s*=\s*(?:\{|dict\s*\()", text[m.end():end if end >= 0 else len(text)]):
            if looked(re.escape(m.group(1)) + r"\s*\.\s*" + re.escape(field.group(1)), m.end()):
                return True
    return False


def skipped(data: bytes) -> dict:
    """What the frozen scanner may leave unwalked in a TorchScript archive, listed without the scanner's rules, from the
    names PyTorch reads (scanner.member_name: the bytes of the central directory, not zipfile's own name, which a 0x7075
    field replaces, and not a difference of spelling or decoding alone). A superset: a member over the scanner's size
    limits is listed, and it is walked. The members under
    D/code/ that end in .py, whatever their case, in a directory D with a constants.pkl and a data.pkl; of each whether it is
    UTF-8 that Python's parser accepts and no pickle (genops finds no STOP); and each member that has two names, which
    the scanner reports and never skips. Nothing is loaded."""
    out: dict = {"skipped": [], "not_source": [], "two_names": []}
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
        infos = z.infolist()
    except (zipfile.BadZipFile, ValueError, NotImplementedError):
        return out
    named = [(i, *scanner.member_name(i)) for i in infos]
    out["two_names"] = [(i.orig_filename, i.filename) for i, _, split in named if split]
    names = {n for _, n, _ in named}
    roots = {n.split("/")[0] for n in names if n.count("/") == 1 and n.endswith("/data.pkl")}
    roots &= {n.split("/")[0] for n in names if n.count("/") == 1 and n.endswith("/constants.pkl")}
    for i, name, _ in named:
        parts = name.split("/")
        if len(parts) < 3 or parts[0] not in roots or parts[1].lower() != "code" or not parts[-1].lower().endswith(".py"):
            continue
        out["skipped"].append(name)
        if not source_not_pickle(z.read(i)):
            out["not_source"].append(name)
    return out


def source_not_pickle(body: bytes) -> bool:
    """Whether the bytes are UTF-8 that Python's parser accepts and are no pickle: genops, which runs nothing, reaches no
    STOP (it raises on text, whose first letter, c, is the opcode GLOBAL)."""
    try:
        ast.parse(body.decode("utf-8"))
    except Exception:  # noqa: BLE001 - not UTF-8, a syntax error, a null byte, nesting too deep
        return False
    try:
        return not any(op.name == "STOP" for op, _, _ in pickletools.genops(body))
    except Exception:  # noqa: BLE001 - text is no pickle
        return True


def keras(path: str, data: bytes) -> bool:
    """A Keras file by its extension, or a pickle (not a zip, which would hide the word) that names Keras."""
    return path.lower().endswith((".h5", ".keras")) or data[:4] != b"PK\x03\x04" and b"keras" in data


def classify(kind: str, path: str, data: bytes) -> str:
    """The kind of a fetched file, read from its bytes. Nothing is loaded."""
    if kind == "template":
        return "lookup" if any(lookup(t) for t in round2.templates(path, data)) else "template"
    if kind == "format":
        return "keras" if keras(path, b"") else "format"
    if kind == "pickle":
        return "torchscript" if torchscript(data) else "joblib" if path.lower().endswith(".joblib") else "keras" if keras(path, data) else "pickle"
    return kind


def known(files: list[str]) -> set[str]:
    """The SHA-256 values in files."""
    out: set[str] = set()
    for p in files:
        with open(p, encoding="utf-8") as f:
            out |= set(re.findall(r"\b[0-9a-f]{64}\b", f.read()))
    return out


class Batches(round3.Batches):
    TABLE = "round4.tsv"


def run(out: str, seen_file: str, used_files: list[str], score: round3.Score, resume: bool = False) -> None:
    with open(seen_file, encoding="utf-8") as f:
        seen = set(f.read().split())
    if resume:
        store = Batches(out, score, resume=True)
        with open(os.path.join(out, "jobs.json"), encoding="utf-8") as f:
            lists = {k: [tuple(j) for j in js] for k, js in json.load(f).items()}
        seen |= set().union(*store.digests.values())
    else:
        used = round2.repositories(used_files)
        lists = {"general": round2.picks(itertools.islice(fetch.listing(PAGES), START, None), used),
                 "gguf": round2.gguf_picks(itertools.islice(fetch.listing(GGUF_PAGES, "&filter=gguf"), GGUF_START, None), used)}
        for kind, tags in TAGS.items():
            lists[kind] = [j for t in tags for j in round2.picks(fetch.listing(TAG_PAGES, f"&filter={t}"), used) if j[0] in ("pickle", "format")]
        store = Batches(out, score)
        with open(os.path.join(out, "jobs.json"), "w", encoding="utf-8") as f:
            json.dump(lists, f)
        with open(os.path.join(out, "candidates.tsv"), "w", encoding="utf-8") as f:
            print("list", "kind", "repository", "revision", "path", sep="\t", file=f)
            for name, js in lists.items():
                for j in js:
                    print(name, *j[:3], fetch.plain(j[3]), sep="\t", file=f)
    hashes = known(used_files)

    def classed(kind: str, path: str, data: bytes) -> str:
        return "seen" if hashlib.sha256(data).hexdigest() in hashes else classify(kind, path, data)

    tried = {(r[2], r[4]) for r in store.rows} | {(s[0], s[1]) for s in store.skipped}
    have = collections.Counter(r[0] for r in store.rows)
    have["args"] = sum(os.path.basename(r[4]) == "training_args.bin" for r in store.rows)
    left = {k: [j for j in js if (j[1], fetch.plain(j[3])) not in tried] for k, js in lists.items()}
    drawn = {k: q for k, q in QUOTAS.items() if k != "gguf"}
    options = {"classify": classed, "families": FAMILIES, "args_max": TRAINING_ARGS}
    round2.collect(store, left["general"], seen, drawn, have, **options)
    for kind in TAGS:  # what the general draw found too few of, from the models that carry the tag
        round2.collect(store, left[kind], seen, {kind: QUOTAS[kind]}, have, **options)
    round2.collect(store, left["gguf"], seen, {"gguf": QUOTAS["gguf"]}, have, **options)
    store.close()


def main() -> int:
    args = sys.argv[1:]
    if args[:1] == ["run"] and "--" in args and args.index("--") >= 3:
        at = args.index("--")
        mine, options = args[1:at], args[at + 1:]
        resume = "--resume" in mine
        mine = [a for a in mine if a != "--resume"]
        if len(mine) < 2 or not resume and len(mine) < 3:
            print(__doc__, file=sys.stderr)
            return 2
        run(mine[0], mine[1], mine[2:], round3.scorer(mine[0], options), resume)
    elif args[:1] == ["tables"] and len(args) > 2:
        at = args.index("--against") if "--against" in args else len(args)
        round3.report(args[1], args[2:at], args[at + 1:])
    elif args[:1] == ["skipped"] and len(args) > 1:  # for each TorchScript archive: what the scanner may not have walked
        bad = 0
        for path in args[1:]:
            with open(path, "rb") as f:
                got = skipped(f.read())
            print(json.dumps({"file": path, **got}))
            bad += bool(got["not_source"] or got["two_names"])
        return 1 if bad else 0
    else:
        print(__doc__, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
