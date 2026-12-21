#!/usr/bin/env python3
"""Counts the false alarms of a skill scanner on published skills, whole packages (stdlib only).

    python3 -I published.py first|second|third REPOS OUT (--cigua BIN | --cisco CMD | --audit CMD)
                            [--seen DIR... | --seen-tsv TSV]

Fetches a set of repositories of published.tsv at their commits into REPOS, scans each with
`cigua scan`, Cisco's skill-scanner or agent-audit, and writes the worst severity of every
skill to OUT/<set>.tsv: none to critical, or error for a skill the scanner gave no answer for.
A skill is the directory of a SKILL.md; a finding belongs to the closest one above it. Skills
with the same SKILL.md count once. --seen names directories of skills the rules were changed
on, the one fetch.py wrote and the earlier sets: a skill whose text is there is counted apart.
--seen-tsv takes that from the column `seen` of an earlier result of the same set instead.
"""

from __future__ import annotations

import argparse
import collections
import concurrent.futures
import csv
import json
import os
import shlex
import subprocess
import sys

LEVELS = ("none", "info", "low", "medium", "high", "critical")
OTHER_NAMES = {"informational": "info", "safe": "none"}
GATE = LEVELS.index("high")
HERE = os.path.dirname(os.path.abspath(__file__))
TIMEOUT = 1800


def level(name: str) -> str:
    name = OTHER_NAMES.get(name.lower(), name.lower())
    if name not in LEVELS:
        raise ValueError(f"unknown severity {name!r}")
    return name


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


def cigua_findings(out: str) -> list[tuple[str, str, str]]:
    found = [json.loads(line) for line in out.splitlines() if line.startswith("{")]
    return [(r["uid"], level(f["severity"]), f.get("title") or f.get("message") or "") for f in found for r in f["resources"]]


def cisco_findings(out: str) -> list[tuple[str, str, str]]:
    """Cisco names every skill it read: one with no finding is answered as safe."""
    d = json.loads(out[out.index("{"):])
    return [(r["skill_path"], level(f["severity"]), f.get("title") or f.get("rule_id") or "")
            for r in d["results"] for f in r["findings"] or [{"severity": "safe"}]]


def audit_findings(out: str) -> list[tuple[str, str, str]]:
    return [(f["location"]["file_path"], level(f["severity"]), f.get("title") or f.get("rule_id") or "")
            for f in json.loads(out[out.index("{"):])["findings"] if f["tier"] != "SUPPRESSED"]


READ = {"cigua": cigua_findings, "cisco": cisco_findings, "audit": audit_findings}
NAMES_EVERY_SKILL = ("cisco",)  # the others say nothing about a clean skill


def command(tool: str, program: str) -> list[str]:
    """The scanner's command, with DIR for the directory, as PROTOCOL.md gives it."""
    if tool == "cigua":
        return [program, "scan", "-format", "json", "DIR"]
    if tool == "cisco":
        return [*shlex.split(program), "scan-all", "DIR", "--recursive", "--format", "json", "--compact"]
    return [*shlex.split(program), "scan", "DIR", "--min-tier", "info", "-f", "json"]


def answer(tool: str, cmd: list[str], target: str) -> list[tuple[str, str, str]] | None:
    """The findings of one run, or None when the scanner gave no answer that can be read."""
    r = subprocess.run([c.replace("DIR", target) for c in cmd], capture_output=True, text=True, timeout=TIMEOUT, check=False, cwd=os.sep)
    if tool == "cigua":
        if r.returncode not in (0, 1) or "failed on" in r.stderr:
            raise RuntimeError(f"{target}: exit {r.returncode}: {r.stderr[-400:]}")
        return READ[tool](r.stdout)
    try:
        return READ[tool](r.stdout)
    except (ValueError, KeyError, TypeError) as e:
        print(f"{tool} on {target}: no answer: {e!r}", file=sys.stderr)
        return None


def scan(tool: str, cmd: list[str], root: str) -> tuple[dict[str, list[dict[str, str]]], int, set[str]]:
    """The findings of each skill directory, how many skills' findings lie elsewhere, and the
    skills the scanner gave no answer for, even when each was scanned again alone."""
    dirs = {os.path.dirname(p) for p in skill_files(root)}
    found: dict[str, list[dict[str, str]]] = {d: [] for d in dirs}
    answered: set[str] = set() if tool in NAMES_EVERY_SKILL else set(dirs)
    elsewhere = 0

    def take(findings: list[tuple[str, str, str]], only: str = "") -> None:
        nonlocal elsewhere
        for path, sev, title in findings:
            at = os.path.realpath(os.path.join(os.sep, path))
            if at != root and not at.startswith(root + os.sep):
                raise ValueError(f"a finding for {at}, outside {root}")
            d = owner(at, dirs)
            if only and d != only:
                continue
            if d:
                answered.add(d)
                if sev != "none":
                    found[d].append({"severity": sev, "title": title, "at": at})
            elif LEVELS.index(sev) >= GATE:
                elsewhere += 1

    first = answer(tool, cmd, root)
    if first is None:
        answered.clear()  # a run with no answer says nothing about any skill
    else:
        take(first)
    for d in sorted(dirs - answered):
        alone = answer(tool, cmd, d)
        if alone is not None:
            if tool not in NAMES_EVERY_SKILL:
                answered.add(d)
            take(alone, only=d)
    return found, elsewhere, dirs - answered


def main() -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    ap.add_argument("set", choices=("first", "second", "third"))
    ap.add_argument("repos")
    ap.add_argument("out")
    tool = ap.add_mutually_exclusive_group(required=True)
    tool.add_argument("--cigua")
    tool.add_argument("--cisco")
    tool.add_argument("--audit")
    seen_from = ap.add_mutually_exclusive_group()
    seen_from.add_argument("--seen", nargs="*", default=[])
    seen_from.add_argument("--seen-tsv")
    a = ap.parse_args()
    name, program = next((t, getattr(a, t)) for t in ("cigua", "cisco", "audit") if getattr(a, t))
    cmd = command(name, program)
    with open(os.path.join(HERE, "published.tsv"), encoding="utf-8") as f:
        pins = [(r["repo"], r["commit"]) for r in csv.DictReader(f, delimiter="\t") if r["set"] == a.set]
    root = os.path.realpath(a.repos)
    seen = {plain(p) for d in a.seen for p in skill_files(d)}
    seen_rows: dict[tuple[str, str], str] = {}
    if a.seen_tsv:
        with open(a.seen_tsv, encoding="utf-8") as f:
            seen_rows = {(r["repo"], r["skill"]): r["seen"] for r in csv.DictReader(f, delimiter="\t")}
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        dirs = list(pool.map(lambda p: fetch(root, *p), pins))
        answers = list(pool.map(lambda d: scan(name, cmd, d), dirs))
    skills: dict[str, dict[str, str]] = {}  # text of SKILL.md -> row
    files, elsewhere, unanswered = 0, collections.Counter(), 0
    for (repo, _), d, (found, n, missing) in zip(pins, dirs, answers):
        elsewhere[repo] = n
        unanswered += len(missing)
        for at in sorted(found):
            files += 1
            text = plain(next(p for p in skill_files(at) if os.path.dirname(p) == at))
            worst = "error" if at in missing else max((f["severity"] for f in found[at]), key=LEVELS.index, default="none")
            skill = os.path.relpath(at, d)
            was = ("yes" if text in seen else "no") if not a.seen_tsv else seen_rows.get((repo, skill), "")
            row = skills.setdefault(text, {"repo": repo, "skill": skill, "seen": was, "severity": worst})
            if row["severity"] == "error":  # a copy with an answer stands for one without
                row["severity"] = worst
            elif worst != "error":
                row["severity"] = max(row["severity"], worst, key=LEVELS.index)
    if a.seen_tsv and any(r["seen"] == "" for r in skills.values()):
        raise ValueError(f"skills that {a.seen_tsv} does not list: {[r['skill'] for r in skills.values() if r['seen'] == ''][:5]}")
    for (repo, _), d, (found, _, _) in zip(pins, dirs, answers):
        for at in sorted(found):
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
        flagged = [r for r in rows if r["severity"] != "error" and LEVELS.index(r["severity"]) >= GATE]
        print(f"seen before: {name}: {len(flagged)} of {len(rows)} skills flagged, in {len({r['repo'] for r in flagged})} of "
              f"{len({r['repo'] for r in rows})} repositories; {dict(collections.Counter(r['severity'] for r in rows))}")
    print(f"{files} skills in {len(pins)} repositories, {len(skills)} with a text of their own; findings outside a skill: {dict(+elsewhere)}; "
          f"skills with no answer: {unanswered}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
