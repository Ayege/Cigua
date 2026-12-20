#!/usr/bin/env python3
"""Counts the false alarms of Cigua on published skills, whole packages (stdlib only).

    python3 -I published.py first|second|third REPOS OUT --cigua BIN [--seen DIR...]

Fetches a set of repositories of published.tsv at their commits into REPOS, scans each with
`cigua scan`, and writes the worst severity of every skill to OUT/<set>.tsv. A skill is
the directory of a SKILL.md; a finding belongs to the closest one above it. Skills with the
same SKILL.md count once. --seen names directories of skills the rules were changed on, the one
fetch.py wrote and the earlier sets: a skill whose text is there is counted apart.
"""

from __future__ import annotations

import argparse
import collections
import concurrent.futures
import csv
import json
import os
import subprocess
import sys

LEVELS = ("none", "info", "low", "medium", "high", "critical")
GATE = LEVELS.index("high")
HERE = os.path.dirname(os.path.abspath(__file__))


def plain(path: str) -> str:
    with open(path, "rb") as f:
        return " ".join(f.read().decode(errors="replace").lower().split())


def skill_files(root: str) -> list[str]:
    return sorted(os.path.join(d, n) for d, _, names in os.walk(root) for n in names
                  if n.lower() == "skill.md" and not os.path.islink(os.path.join(d, n)))


def fetch(root: str, repo: str, commit: str) -> str:
    """The checkout of a repository. Links stay links and nothing in it is run."""
    dst = os.path.join(root, repo.replace("/", "__"))
    git = ["git", "-c", "core.hooksPath=/dev/null", "-C", dst]
    if not os.path.isdir(os.path.join(dst, ".git")):
        os.makedirs(dst)
        for args in (["init", "-q"], ["fetch", "-q", "--depth", "1", f"https://github.com/{repo}", commit], ["checkout", "-q", "FETCH_HEAD"]):
            subprocess.run([*git, *args], check=True)
    have = subprocess.run([*git, "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()
    if have != commit:
        raise ValueError(f"{dst} is at {have}, not {commit}")
    return dst


def owner(path: str, dirs: set[str]) -> str:
    """The closest skill directory that holds path, or ""."""
    d = path
    while d not in dirs:
        up = os.path.dirname(d)
        if up == d:
            return ""
        d = up
    return d


def scan(cigua: str, root: str) -> tuple[dict[str, list[dict[str, str]]], int]:
    """The findings of each skill directory, and how many skills' findings lie elsewhere."""
    r = subprocess.run([cigua, "scan", "-format", "json", root], capture_output=True, text=True, timeout=900, check=False, cwd=os.sep)
    if r.returncode not in (0, 1) or "failed on" in r.stderr:
        raise RuntimeError(f"{root}: exit {r.returncode}: {r.stderr[-400:]}")
    dirs = {os.path.dirname(p) for p in skill_files(root)}
    found: dict[str, list[dict[str, str]]] = {d: [] for d in dirs}
    elsewhere = 0
    for line in r.stdout.splitlines():
        if not line.startswith("{"):
            continue
        f = json.loads(line)
        sev = f["severity"].lower()
        if sev == "informational":
            sev = "info"
        for res in f["resources"]:
            at = os.path.realpath(os.path.join(os.sep, res["uid"]))
            if not at.startswith(root + os.sep):
                raise ValueError(f"a finding for {at}, outside {root}")
            d = owner(at, dirs)
            if d:
                found[d].append({"severity": sev, "title": f.get("title") or f.get("message") or "", "at": at})
            elif LEVELS.index(sev) >= GATE:
                elsewhere += 1
    return found, elsewhere


def main() -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    ap.add_argument("set", choices=("first", "second", "third"))
    ap.add_argument("repos")
    ap.add_argument("out")
    ap.add_argument("--cigua", required=True)
    ap.add_argument("--seen", nargs="*", default=[])
    a = ap.parse_args()
    with open(os.path.join(HERE, "published.tsv"), encoding="utf-8") as f:
        pins = [(r["repo"], r["commit"]) for r in csv.DictReader(f, delimiter="\t") if r["set"] == a.set]
    root = os.path.realpath(a.repos)
    seen = {plain(p) for d in a.seen for p in skill_files(d)}
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        dirs = list(pool.map(lambda p: fetch(root, *p), pins))
        answers = list(pool.map(lambda d: scan(a.cigua, d), dirs))
    skills: dict[str, dict[str, str]] = {}  # text of SKILL.md -> row
    files, elsewhere = 0, collections.Counter()
    for (repo, _), d, (found, n) in zip(pins, dirs, answers):
        elsewhere[repo] = n
        for at in sorted(found):
            files += 1
            text = plain(next(p for p in skill_files(at) if os.path.dirname(p) == at))
            worst = max((f["severity"] for f in found[at]), key=LEVELS.index, default="none")
            row = skills.setdefault(text, {"repo": repo, "skill": os.path.relpath(at, d), "seen": "yes" if text in seen else "no", "severity": worst})
            row["severity"] = max(row["severity"], worst, key=LEVELS.index)
            for f in found[at]:
                if LEVELS.index(f["severity"]) >= GATE:
                    print(repo, f["severity"], f["title"], os.path.relpath(f["at"], d), sep="\t")
    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, a.set + ".tsv"), "w", encoding="utf-8") as f:
        print("repo", "skill", "seen", "severity", sep="\t", file=f)
        for r in skills.values():
            print(*r.values(), sep="\t", file=f)
    for name in ("no", "yes"):
        rows = [r for r in skills.values() if r["seen"] == name]
        flagged = [r for r in rows if LEVELS.index(r["severity"]) >= GATE]
        print(f"seen before: {name}: {len(flagged)} of {len(rows)} skills flagged, in {len({r['repo'] for r in flagged})} of "
              f"{len({r['repo'] for r in rows})} repositories; {dict(collections.Counter(r['severity'] for r in rows))}")
    print(f"{files} skills in {len(pins)} repositories, {len(skills)} with a text of their own; findings outside a skill: {dict(+elsewhere)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
