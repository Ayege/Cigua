#!/usr/bin/env python3
"""Lists the skills that named.py and unreadable.py count, and fetches those that are not on disk (stdlib only).

    python3 -I sets.py dev MANIFEST.csv STB-DEV SRC013.tar.gz WORK LIST.tsv
    python3 -I sets.py skillharm UNPACKED LIST.tsv          # UNPACKED: what split.py unpack wrote, the read half
    python3 -I sets.py published SCORES.tsv REPOSITORIES.tsv WORK LIST.tsv

LIST.tsv gets the columns set, id, dir, and is added to. No row of the benchmark's test split is listed by "dev".

"dev": the planted attacks (provenance "injected") and the harmless skills of the training and validation parts. Of
SkillTrustBench (SRC010) only the skills whose SKILL.md is that of an open development case in STB-DEV are taken, with
that case's files: the leaderboard's sealed cases are not in STB-DEV, so none is read. SkillSafetyBench (SRC013) comes
from the benchmark's archive of it.

"published": the new skills of a fix round's published set, fetched again at the commits it was scored at.
"""

from __future__ import annotations

import csv
import hashlib
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import fetch  # noqa: E402

PARTS = ("train", "validation")
ARCHIVE_SHA256 = "6e6f769319d5f6d0d0add1588690e2fcd12ca9e3d2364d2acf580225cff98230"  # SRC013_packages.tar.gz


def rows(path: str, delimiter: str = "\t") -> list[dict[str, str]]:
    with open(path, encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f, delimiter=delimiter, **({"quoting": csv.QUOTE_NONE} if delimiter == "\t" else {})))


def development(manifest: list[dict[str, str]], source: str) -> list[tuple[str, dict[str, str]]]:
    """(planted or harmless, row) of one collection's development part."""
    out = []
    for r in manifest:
        if r["source_disjoint_split"] not in PARTS or r["source_id"] != source:
            continue
        if r["label"] == "0":
            out.append(("harmless", r))
        elif r["provenance"] == "injected":
            out.append(("planted", r))
    return out


def matched(manifest: list[dict[str, str]], cases: str) -> list[tuple[str, str, str]]:
    """(set, id, directory) of the SkillTrustBench skills that are open development cases, by the text of SKILL.md."""
    by_hash: dict[str, str] = {}
    for name in sorted(os.listdir(cases)):
        path = os.path.join(cases, name, "SKILL.md")
        if os.path.isfile(path) and not os.path.islink(path):
            with open(path, "rb") as f:
                by_hash.setdefault(hashlib.sha256(f.read()).hexdigest(), os.path.join(cases, name))
    return [(f"trustbench {what}", r["benchmark_id"], by_hash[r["exact_hash"]])
            for what, r in development(manifest, "SRC010") if r["exact_hash"] in by_hash]


def safetybench(manifest: list[dict[str, str]], archive: str, work: str) -> list[tuple[str, str, str]]:
    with open(archive, "rb") as f:
        data = f.read()
    if hashlib.sha256(data).hexdigest() != ARCHIVE_SHA256:
        raise ValueError(f"{archive} is not the published file")
    wanted = {r["benchmark_id"]: what for what, r in development(manifest, "SRC013")}
    packages = fetch.members(data, lambda d: d.split("_", 1)[1] in wanted)
    out = []
    for name, files in packages.items():
        ident = name.split("_", 1)[1]
        directory = os.path.join(work, ident)
        fetch.write(directory, files)
        out.append((f"safetybench {wanted[ident]}", ident, directory))
    return sorted(out)


def chosen(scores: list[dict[str, str]], repositories: list[dict[str, str]]) -> dict[tuple[str, str], list[tuple[str, str]]]:
    """(repository, commit) -> (directory, digest) of its new skills, each content once over all repositories."""
    commits = {r["repo"]: r["commit"] for r in repositories if r["outcome"] == "taken"}
    out: dict[tuple[str, str], list[tuple[str, str]]] = {}
    seen: set[str] = set()
    for r in scores:
        if r["half"] != "new" or r["content"] in seen:
            continue
        seen.add(r["content"])
        owner, repo, directory = r["name"].split("/", 2)
        name = f"{owner}/{repo}"
        out.setdefault((name, commits[name]), []).append((directory, r["content"]))
    return out


def published(scores: str, repositories: str, work: str) -> tuple[list[tuple[str, str, str]], int]:
    """Fetches each skill at its commit. Returns the list, and how many are not the files that were scored."""
    sys.path.insert(0, os.path.join(HERE, "..", "malskillbench"))
    import skills  # git without hooks, filters or links

    out: list[tuple[str, str, str]] = []
    other = 0
    for (name, commit), wanted in chosen(rows(scores), rows(repositories)).items():
        clone = os.path.join(work, "clone")
        os.makedirs(clone)
        skills.git("init", "-q", cwd=clone)
        skills.git("config", "core.symlinks", "false", cwd=clone)
        skills.git("remote", "add", "origin", f"https://github.com/{name}", cwd=clone)
        skills.git("fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", commit, cwd=clone)
        directories = [d for d, _ in wanted]
        skills.prefetch(clone, commit, directories)
        for i in range(0, len(directories), 200):
            skills.git("--literal-pathspecs", "checkout", "-q", commit, "--", *[d or "." for d in directories[i:i + 200]], cwd=clone)
        for d, digest in wanted:
            target = os.path.join(work, f"{len(out):05d}", os.path.basename(d) or name.split("/")[1])
            shutil.copytree(os.path.join(clone, d), target, symlinks=True, ignore=shutil.ignore_patterns(".git"))
            other += skills.content(target)[0] != digest
            out.append(("published harmless", f"{len(out):05d}", target))
        shutil.rmtree(clone)
    return out, other


def main(argv: list[str]) -> int:
    if len(argv) == 6 and argv[0] == "dev":
        manifest = rows(argv[1], ",")
        got = matched(manifest, os.path.abspath(argv[2])) + safetybench(manifest, argv[3], os.path.abspath(argv[4]))
    elif len(argv) == 3 and argv[0] == "skillharm":
        got = [("skillharm read", i, os.path.abspath(os.path.join(argv[1], i))) for i in sorted(os.listdir(argv[1]))]
    elif len(argv) == 5 and argv[0] == "published":
        got, other = published(argv[1], argv[2], os.path.abspath(argv[3]))
        print(f"{other} skills whose files are not those that were scored")
    else:
        print(__doc__, file=sys.stderr)
        return 2
    new = not os.path.exists(argv[-1])
    with open(argv[-1], "a", encoding="utf-8") as f:
        if new:
            print("set", "id", "dir", sep="\t", file=f)
        for r in got:
            print(*r, sep="\t", file=f)
    for name in dict.fromkeys(r[0] for r in got):
        print(f"{name}: {sum(r[0] == name for r in got)} skills")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
