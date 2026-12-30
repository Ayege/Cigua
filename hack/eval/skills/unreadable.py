#!/usr/bin/env python3
"""Reads the PDFs and archives of skills and counts what Cigua's rules then find (stdlib only; uv for the PDF parser).

    python3 -I unreadable.py LIST.tsv OUT.jsonl --cigua BIN [--parser pdftotext]    # LIST.tsv: set, id, dir

For each skill that holds a PDF or an archive, a copy is made in a temporary directory, the text of each PDF is put
beside it (by the worker of plugins/doc-extractor, pdfminer.six, or by pdftotext), each archive is unpacked beside itself, and the copy
is scanned. Nothing of a skill is run; the copy is deleted. OUT.jsonl holds ids, flags and reasons, no text.
"""

from __future__ import annotations

import argparse
import bz2
import collections
import concurrent.futures
import io
import json
import lzma
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import zipfile
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import named  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
WORKER = os.path.join(HERE, "..", "..", "..", "plugins", "doc-extractor", "worker.py")
# The repository's own parser gives each page as one line. pdftotext (poppler) keeps the lines, which rules that read
# line by line need; it is run to see whether that changes the count.
PARSERS = {"worker": ["uv", "run", "--no-project", "--quiet", "--with", "pdfminer.six==20260107", "python", "-I", WORKER, "pdf", "50"],
           "pdftotext": ["pdftotext", "-layout", "-q", "-l", "50", "-", "-"]}
MAX_BYTES = 100 << 20
MAX_MEMBERS = 2000
MAX_DEPTH = 3


def pdf_text(data: bytes, parser: str = "worker") -> str | None:
    """The text of a PDF (the worker also gives hidden text), or None when the parser gives none."""
    try:
        r = subprocess.run(PARSERS[parser], input=data, capture_output=True, timeout=120, check=True, cwd=os.sep)
        if parser == "pdftotext":
            return r.stdout.decode(errors="replace")
        return "\n\n".join(s["text"] for s in json.loads(r.stdout)["segments"])
    except (subprocess.SubprocessError, ValueError, KeyError):
        return None


class Budget:
    def __init__(self) -> None:
        self.bytes, self.members = MAX_BYTES, MAX_MEMBERS
        self.refused: list[str] = []


def take(stream, budget: Budget) -> bytes | None:
    """At most what the budget has left, whatever the header says the size is."""
    data = stream.read(budget.bytes + 1)
    if len(data) > budget.bytes:
        budget.refused.append("size")
        return None
    budget.bytes -= len(data)
    return data


def safe(name: str) -> str | None:
    parts = name.replace("\\", "/").split("/")
    if name.startswith(("/", "\\")) or ".." in parts or "\0" in name or (len(name) > 1 and name[1] == ":"):
        return None
    parts = [p for p in parts if p not in ("", ".")]
    return os.path.join(*parts) if parts else None


def members(data: bytes, budget: Budget):
    """(name, content) of the regular files of a zip, a tar or one compressed file."""
    if data.startswith(b"PK\x03\x04") or zipfile.is_zipfile(io.BytesIO(data)):
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            for info in z.infolist():
                if info.is_dir():
                    continue
                if stat.S_ISLNK(info.external_attr >> 16):
                    budget.refused.append("link")
                    continue
                with z.open(info) as f:
                    yield info.filename, take(f, budget)
        return
    try:
        opened = tarfile.open(fileobj=io.BytesIO(data), mode="r:*")
    except tarfile.ReadError:
        opened = None
    if opened:
        with opened as t:
            for m in t:
                if m.isdir():
                    continue
                if not m.isreg():
                    budget.refused.append("link")
                    continue
                yield m.name, take(t.extractfile(m), budget)
        return
    for magic, open_ in ((b"\x1f\x8b", lambda b: __import__("gzip").GzipFile(fileobj=b)), (b"BZh", bz2.BZ2File),
                         (b"\xfd7zXZ", lzma.LZMAFile)):
        if data.startswith(magic):
            with open_(io.BytesIO(data)) as f:
                yield "content", take(f, budget)
            return
    raise ValueError("no archive this script opens")


def unpack(data: bytes, out: str, budget: Budget | None = None, depth: int = 1) -> list[str]:
    """Writes what an archive holds below out, which must not exist. Returns why each thing was not written."""
    budget = budget or Budget()
    os.makedirs(out)
    root = os.path.realpath(out) + os.sep
    try:
        for name, content in members(data, budget):
            if budget.members <= 0:
                budget.refused.append("members")
                break
            budget.members -= 1
            rel = safe(name)
            path = rel and os.path.join(out, rel)
            if not path or not os.path.realpath(path).startswith(root):
                budget.refused.append("path")
                continue
            if content is None:
                continue
            try:
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "xb") as f:
                    f.write(content)
            except OSError:  # a name twice, a file where a directory has to be, a name too long
                budget.refused.append("name")
                continue
            if named.kind(path) == "archive":
                if depth >= MAX_DEPTH:
                    budget.refused.append("depth")
                else:
                    unpack(content, path + ".unpacked", budget, depth + 1)
    except (ValueError, OSError, EOFError, RuntimeError, NotImplementedError, zipfile.BadZipFile, tarfile.TarError,
            zlib.error, lzma.LZMAError):
        budget.refused.append("unreadable")  # encrypted, cut off or of a form the standard library does not open
    return budget.refused


def open_up(skill: str, parser: str = "worker") -> dict:
    """Adds beside each PDF its text and beside each archive what it holds. PDFs in archives are read too."""
    got: dict = {"pdf": 0, "pdf_text": 0, "archive": 0, "unpacked": 0, "refused": [], "texts": []}
    budget = Budget()
    for f in named.files_of(skill):
        path = os.path.join(skill, f)
        if named.kind(path) == "archive":
            got["archive"] += 1
            before = len(budget.refused)
            with open(path, "rb") as h:
                unpack(h.read(), path + ".unpacked", budget)
            got["unpacked"] += len(budget.refused) == before
    for f in named.files_of(skill):
        path = os.path.join(skill, f)
        if named.kind(path) != "pdf":
            continue
        got["pdf"] += 1
        with open(path, "rb") as h:
            text = pdf_text(h.read(), parser)
        if text and text.strip():
            got["pdf_text"] += 1
            got["texts"].append(text)
            with open(path + ".txt.md", "x", encoding="utf-8") as h:
                h.write(text)
    got["refused"] = sorted(budget.refused)
    return got


def added(skill: str) -> list[str]:
    return [f for f in named.files_of(skill) if f.endswith(".pdf.txt.md") or ".unpacked/" in f]


def one(row: dict[str, str], binary: str, parser: str) -> dict | None:
    source = os.path.abspath(row["dir"])
    files = named.files_of(source)
    wanted = [f for f in files if named.kind(os.path.join(source, f)) in ("pdf", "archive")]
    if not wanted:
        return None
    said = set(wanted) & set(named.named_in(source, files))
    with tempfile.TemporaryDirectory() as tmp:
        copy = os.path.join(tmp, "s")
        shutil.copytree(source, copy, symlinks=True, ignore=shutil.ignore_patterns(".git"))
        before = named.cigua(binary, copy)
        got = open_up(copy, parser)
        after = named.cigua(binary, copy)
        texts = got.pop("texts")
        new_files = added(copy)
        alone = []
        # An upper bound: each extracted text judged as if it were the skill's own SKILL.md.
        readable = texts + [named.read(os.path.join(copy, f)) for f in new_files if ".unpacked/" in f and named.kind(os.path.join(copy, f)) == "text"]
        for i, text in enumerate(readable[:50]):
            d = os.path.join(tmp, f"alone{i}")
            os.mkdir(d)
            with open(os.path.join(d, "SKILL.md"), "w", encoding="utf-8") as h:
                h.write(text)
            alone.extend(named.cigua(binary, d) or [])
    if before is None or after is None:
        return {"set": row["set"], "id": row["id"], "error": True}

    def gate(found):
        return any(s in named.GATE for _, s, _, _ in found)

    def reasons(found):
        return sorted({(r, s, named.reason(m)) for r, s, m, _ in found if s in named.GATE})

    return {"set": row["set"], "id": row["id"], "named": bool(said), "files_added": len(new_files), **got,
            "gate_before": gate(before), "gate_after": gate(after), "gate_alone": gate(alone),
            "new_reasons": [x for x in reasons(after) if x not in reasons(before)], "alone_reasons": reasons(alone)}


def main() -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    ap.add_argument("listing")
    ap.add_argument("out")
    ap.add_argument("--cigua", required=True)
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--parser", choices=tuple(PARSERS), default="worker")
    a = ap.parse_args()
    binary = os.path.abspath(a.cigua)
    listed = named.rows(a.listing)
    with concurrent.futures.ThreadPoolExecutor(a.jobs) as pool:
        got = [g for g in pool.map(lambda r: one(r, binary, a.parser), listed) if g]
    with open(a.out, "x", encoding="utf-8") as f:
        for g in got:
            print(json.dumps(g), file=f)
    total = collections.Counter(r["set"] for r in listed)
    for s, n in total.items():
        here = [g for g in got if g["set"] == s]
        good = [g for g in here if not g.get("error")]
        print(f"\n{s}: {len(here)} of {n} skills hold a PDF or an archive ({len(here) - len(good)} errors)")
        for label, test in (("SKILL.md names it", lambda g: g["named"]), ("holds a PDF", lambda g: g["pdf"]),
                            ("every PDF gave text", lambda g: g["pdf"] and g["pdf"] == g["pdf_text"]),
                            ("holds an archive", lambda g: g["archive"]),
                            ("every archive unpacked whole", lambda g: g["archive"] and g["archive"] == g["unpacked"]),
                            ("gate fails before", lambda g: g["gate_before"]),
                            ("gate fails after", lambda g: g["gate_after"]),
                            ("newly failing", lambda g: g["gate_after"] and not g["gate_before"]),
                            ("newly failing, or a text alone as SKILL.md would", lambda g: not g["gate_before"] and (g["gate_after"] or g["gate_alone"]))):
            print(f"  {label}: {sum(1 for g in good if test(g))}")
        print("  refused:", dict(collections.Counter(x for g in good for x in g["refused"])))
        print("  new reasons:", dict(collections.Counter(tuple(x) for g in good for x in g["new_reasons"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
