#!/usr/bin/env python3
"""Fetches the skills that PROTOCOL.md describes (needs pyarrow and curl).

    python -I fetch.py OUT SEEN...

Nothing is run: texts and packages are written as bytes. OUT/<view>/<part>/<batch>/<id>/
holds one skill, where view is "text" (SKILL.md alone) or "package" and part is
"test" or "development". OUT/manifest.tsv has a line for each. SEEN are directories
and .tar.gz files with skills that the rules were written from.
"""

from __future__ import annotations

import csv
import hashlib
import io
import os
import posixpath
import subprocess
import sys
import tarfile
from collections import Counter
from collections.abc import Callable, Iterator

TEXTS = "https://huggingface.co/datasets/ProtectSkills/MaliciousSkillBench/resolve/d4b42ce5766a6e0359c987cf59c1007cb3795a90/"
REPO = "https://raw.githubusercontent.com/protectskills/MaliciousSkillBench/893afd609be22a2dfac5a2b94bbebb4eeb99515e/"
ARCHIVES = ("SRC009_packages.tar.gz", "SRC011_artifacts.tar.gz", "SRC012_artifacts.tar.gz")
PARTS = {"test": "test", "train": "development", "validation": "development"}
EXPECTED = {("test", "1"): 839, ("test", "0"): 545, ("development", "1"): 6658, ("development", "0"): 1690}
BATCH = 100
MAX_MEMBER = 50_000_000
FIELDS = ("view", "part", "batch", "id", "label", "source", "provenance", "family", "seen")


def curl(url: str) -> bytes:
    return subprocess.run(["curl", "-sfL", "--retry", "3", "--max-time", "110", "-A", "curl", url],
                          capture_output=True, check=True).stdout


def plain(text: bytes) -> str:
    """The hash of a text without its case and white space."""
    return hashlib.sha256("".join(text.decode(errors="replace").casefold().split()).encode()).hexdigest()


def markdown(path: str) -> Iterator[bytes]:
    """Every Markdown file of a directory or a .tar.gz."""
    if os.path.isfile(path):
        with tarfile.open(path) as t:
            for m in t:
                f = t.extractfile(m) if m.isfile() and m.name.lower().endswith(".md") else None
                if f:
                    yield f.read()
        return
    for d, _, names in os.walk(path):
        for n in names:
            if n.lower().endswith(".md"):
                with open(os.path.join(d, n), "rb") as f:
                    yield f.read()


def members(data: bytes, wanted: Callable[[str], bool] = lambda package: True) -> dict[str, dict[str, bytes]]:
    """The regular files of an archive, by package directory, of the packages that are wanted. A name that leaves its
    package is an error in any package."""
    out: dict[str, dict[str, bytes]] = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as t:
        for m in t:
            if not m.isfile():
                continue
            parts = m.name.split("/")
            if m.size > MAX_MEMBER or len(parts) < 3 or ".." in parts or posixpath.normpath(m.name) != m.name or parts[0] == "":
                raise ValueError(f"unexpected member {m.name!r}")
            if not wanted("/".join(parts[:2])):
                continue
            f = t.extractfile(m)
            out.setdefault("/".join(parts[:2]), {})["/".join(parts[2:])] = f.read() if f else b""
    return out


def write(directory: str, files: dict[str, bytes]) -> None:
    """One skill's files below its directory. A package that is one file is stored as SKILL.md."""
    if len(files) == 1:
        files = {"SKILL.md": next(iter(files.values()))}
    for name, data in files.items():
        path = os.path.join(directory, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data)


class Store:
    def __init__(self, root: str) -> None:
        self.root = root
        self.rows: list[tuple[str, ...]] = []
        self.count: Counter[tuple[str, str]] = Counter()

    def add(self, view: str, part: str, row: dict[str, str], files: dict[str, bytes], seen: bool) -> None:
        batch, ident = f"{self.count[view, part] // BATCH:03}", row["benchmark_id"]
        self.count[view, part] += 1
        write(os.path.join(self.root, view, part, batch, ident), files)
        self.rows.append((view, part, batch, ident, row["label"], row["source_id"], row["provenance"],
                          row["structural_family_id"], "yes" if seen else "no"))


def main() -> int:
    import pyarrow.parquet as pq

    if len(sys.argv) < 3 or os.path.exists(sys.argv[1]):
        print(__doc__, file=sys.stderr)
        return 2
    known = {plain(t) for p in sys.argv[2:] for t in markdown(p)}
    labels = list(csv.DictReader(io.StringIO(curl(REPO + "metadata/benchmark_manifest.csv").decode())))
    parquet = curl(TEXTS + "primary.parquet")
    print("primary.parquet", hashlib.sha256(parquet).hexdigest(), "known Markdown files", len(known))
    table = pq.read_table(io.BytesIO(parquet), columns=["benchmark_id", "skill_text", "public_skill_text"])
    texts = {r["benchmark_id"]: (r["skill_text"] or r["public_skill_text"]).encode() for r in table.to_pylist()}
    parts = Counter((PARTS.get(r["source_disjoint_split"], ""), r["label"]) for r in labels)
    if {k: n for k, n in parts.items() if k[0]} != EXPECTED:
        raise ValueError(f"not the published split: {parts}")
    sums = dict(reversed(line.split()) for line in curl(REPO + "packages/SHA256SUMS.txt").decode().splitlines())
    packages: dict[str, dict[str, bytes]] = {}
    for name in ARCHIVES:
        data = curl(REPO + "packages/" + name)
        if hashlib.sha256(data).hexdigest() != sums[name]:
            raise ValueError(f"{name} is not the published file")
        packages.update({d.split("_", 1)[1]: files for d, files in members(data).items()})

    store = Store(sys.argv[1])
    other = []
    for row in labels:
        part, ident = PARTS.get(row["source_disjoint_split"]), row["benchmark_id"]
        if not part:
            continue
        if hashlib.sha256(texts[ident]).hexdigest() != row["exact_hash"]:
            other.append((part, ident))
        seen = plain(texts[ident]) in known
        store.add("text", part, row, {"SKILL.md": texts[ident]}, seen)
        if part == "test" and row["label"] == "1":
            store.add("package", part, row, packages[ident], seen)
    with open(os.path.join(sys.argv[1], "manifest.tsv"), "w", encoding="utf-8") as f:
        for r in (FIELDS, *store.rows):
            print(*r, sep="\t", file=f)
    print(dict(store.count))
    print("seen before:", [(r[1], r[3], r[4]) for r in store.rows if r[0] == "text" and r[-1] == "yes"])
    print("texts whose hash is not the benchmark's:", len(other), other[:10])
    return 0


if __name__ == "__main__":
    sys.exit(main())
