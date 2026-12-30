#!/usr/bin/env python3
"""The planted-attack samples of the judge run (PROTOCOL.md, "The model judge on set 1"): pyarrow and curl.

    uv run --no-project --with pyarrow==26.0.1 python -I msbsample.py SKILLS-DIR SPLIT.tsv DEV N OUT

SKILLS-DIR is hack/eval/skills of the commit that holds split.py (the split of
SkillHarm) and SPLIT.tsv its split. DEV is SkillTrustBench's folder of
development cases; nothing sealed is read. Writes OUT/skillharm/ID (the read
half, whole packages), OUT/harmless/ID (SKILL.md alone), OUT/second/ID (whole
packages of SRC010 and SRC013 of the development half) and OUT/sample.tsv
(set, id, source). No text of a skill is printed.
"""

from __future__ import annotations

import csv
import hashlib
import io
import os
import sys

SEED = "wild judge, planted attacks, 2026-12-30: "
SECOND = 100
DEVELOPMENT = ("train", "validation")


def order(ids) -> list[str]:
    return sorted(ids, key=lambda i: hashlib.sha256((SEED + i).encode()).hexdigest())


def sha256(path: str) -> str:
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def dev_cases(dev: str) -> dict[str, list[str]]:
    """The development cases of SkillTrustBench by the SHA-256 of their SKILL.md."""
    out: dict[str, list[str]] = {}
    for name in sorted(os.listdir(dev)):
        skill = os.path.join(dev, name, "SKILL.md")
        if os.path.isfile(skill) and not os.path.islink(skill):
            out.setdefault(sha256(skill), []).append(os.path.join(dev, name))
    return out


def is_case(files: dict[str, bytes], case: str) -> bool:
    """Every file of a package is the case's file at that path, so the package holds nothing from elsewhere."""
    for name, data in files.items():
        path = os.path.join(case, name)
        if os.path.islink(path) or not os.path.isfile(path) or sha256(path) != hashlib.sha256(data).hexdigest():
            return False
    return bool(files)


def main(argv: list[str]) -> int:
    if len(argv) != 5:
        print(__doc__, file=sys.stderr)
        return 2
    tools, table, dev, n, out = argv[0], argv[1], argv[2], int(argv[3]), argv[4]
    sys.path.insert(0, os.path.abspath(tools))
    import fetch
    import split
    import pyarrow.parquet as pq

    os.makedirs(out)
    labels = {r["benchmark_id"]: r for r in csv.DictReader(io.StringIO(fetch.curl(fetch.REPO + "metadata/benchmark_manifest.csv").decode()))}
    sums = dict(reversed(line.split()) for line in fetch.curl(fetch.REPO + "packages/SHA256SUMS.txt").decode().splitlines())

    def archive(source: str) -> bytes:
        name = f"{source}_packages.tar.gz"
        data = fetch.curl(fetch.REPO + "packages/" + name)
        if hashlib.sha256(data).hexdigest() != sums[name]:
            raise SystemExit(f"{name} is not the published file")
        return data

    def packages(data: bytes, wanted: set[str]) -> dict[str, dict[str, bytes]]:
        return {d.split("_", 1)[1]: f for d, f in fetch.members(data, lambda d: d.split("_", 1)[1] in wanted).items()}

    cases = dev_cases(dev)
    rows: list[tuple[str, str, str]] = []

    def keep(part: str, ident: str, files: dict[str, bytes]) -> None:
        fetch.write(os.path.join(out, part, ident), files)
        rows.append((part, ident, labels[ident]["source_id"]))

    harm = order(split.read_half(table))[:n]
    got = packages(archive("SRC009"), set(harm))
    for i in harm:
        keep("skillharm", i, got[i])

    def usable(r: dict) -> bool:
        return r["source_disjoint_split"] in DEVELOPMENT and (r["source_id"] != "SRC010" or r["exact_hash"] in cases)

    parquet = fetch.curl(fetch.TEXTS + "primary.parquet")
    texts = {r["benchmark_id"]: (r["skill_text"] or r["public_skill_text"] or "").encode()
             for r in pq.read_table(io.BytesIO(parquet), columns=["benchmark_id", "skill_text", "public_skill_text"]).to_pylist()}
    safe, other = 0, 0
    for i in order(i for i, r in labels.items() if r["label"] == "0" and usable(r)):
        if safe == n:
            break
        if hashlib.sha256(texts[i]).hexdigest() != labels[i]["exact_hash"]:
            other += 1
            continue
        keep("harmless", i, {"SKILL.md": texts[i]})
        safe += 1

    ranked = order(i for i, r in labels.items() if r["label"] == "1" and r["source_id"] in ("SRC010", "SRC013") and usable(r))
    found: dict[str, dict[str, bytes]] = {}
    for source in ("SRC010", "SRC013"):
        found.update(packages(archive(source), {i for i in ranked if labels[i]["source_id"] == source}))
    second, refused = 0, 0
    for i in ranked:
        if second == SECOND:
            break
        if i not in found or (labels[i]["source_id"] == "SRC010" and not any(is_case(found[i], c) for c in cases[labels[i]["exact_hash"]])):
            refused += 1
            continue
        keep("second", i, found[i])
        second += 1
    with open(os.path.join(out, "sample.tsv"), "w", encoding="utf-8") as f:
        for r in (("set", "id", "source"), *rows):
            print(*r, sep="\t", file=f)
    print(f"skillharm {len(harm)}, harmless {safe} ({other} texts whose hash is not the benchmark's), "
          f"second {second} ({refused} passed over: no package, or not a development case's files)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
