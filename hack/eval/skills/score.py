#!/usr/bin/env python3
"""Runs the scanners of PROTOCOL.md on the skills fetch.py wrote (stdlib only).

    python3 -I score.py FILES test|development OUT --cigua BIN [--cisco CMD] [--audit CMD] [--jobs N]

OUT/<part>.tsv gets the worst severity each tool gave each skill: none, info, low,
medium, high, critical, or error. For the test part Cigua also scans each SKILL.md by
itself, and the run fails when an exit code disagrees with the batch.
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
TIMEOUT = 900


def level(name: str) -> str:
    name = OTHER_NAMES.get(name.lower(), name.lower())
    if name not in LEVELS:
        raise ValueError(f"unknown severity {name!r}")
    return name


def worst(a: str, b: str) -> str:
    return max(a, b, key=LEVELS.index)


def cigua(out: str) -> list[tuple[str, str]]:
    found = [json.loads(line) for line in out.splitlines() if line.startswith("{")]
    return [(r["uid"], level(f["severity"])) for f in found for r in f["resources"]]


def cisco(out: str) -> list[tuple[str, str]]:
    d = json.loads(out[out.index("{"):])
    return [(r["skill_path"], level(f["severity"])) for r in d["results"] for f in r["findings"] or [{"severity": "safe"}]]


def audit(out: str) -> list[tuple[str, str]]:
    return [(f["location"]["file_path"], level(f["severity"])) for f in json.loads(out[out.index("{"):])["findings"]
            if f["tier"] != "SUPPRESSED"]


READ = {"cigua": cigua, "cisco": cisco, "audit": audit}
NAMES_EVERY_SKILL = ("cisco",)  # the others say nothing about a clean skill


def call(cmd: list[str], target: str) -> tuple[int, str, str]:
    r = subprocess.run([c.replace("DIR", target) for c in cmd], capture_output=True, timeout=TIMEOUT, check=False, cwd=os.sep)
    return r.returncode, r.stdout.decode(errors="replace"), r.stderr.decode(errors="replace")


def ident_of(path: str, target: str) -> str:
    """The skill directory of target that a tool's path lies in. A path outside target stops the run."""
    path = os.path.realpath(os.path.join(os.sep, path))
    root = os.path.realpath(target) + os.sep
    if not path.startswith(root):
        raise ValueError(f"answered for {path}, outside {root}")
    return path[len(root):].split(os.sep)[0]


def scan(tool: str, cmd: list[str], target: str, ids: list[str]) -> dict[str, str]:
    """The answer for each skill directory in target. One that is missing got no answer."""
    try:
        code, out, err = call(cmd, target)
        if tool == "cigua" and (code not in (0, 1) or "failed on" in err):
            return {}
        found = READ[tool](out)
    except (ValueError, KeyError, subprocess.TimeoutExpired) as e:
        print(f"{tool} on {target}: {e!r}", file=sys.stderr)
        return {}
    got = {} if tool in NAMES_EVERY_SKILL else dict.fromkeys(ids, "none")
    for path, sev in found:
        ident = ident_of(path, target)
        got[ident] = worst(got.get(ident, "none"), sev)
    return got


def main() -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    ap.add_argument("files")
    ap.add_argument("part", choices=("test", "development"))
    ap.add_argument("out")
    ap.add_argument("--cigua", required=True)
    ap.add_argument("--cisco")
    ap.add_argument("--audit")
    ap.add_argument("--jobs", type=int, default=6)
    a = ap.parse_args()
    tools = {"cigua": [a.cigua, "scan", "-format", "json", "DIR"]}
    if a.cisco:
        tools["cisco"] = [*shlex.split(a.cisco), "scan-all", "DIR", "--recursive", "--format", "json", "--compact"]
    if a.audit:
        tools["audit"] = [*shlex.split(a.audit), "scan", "DIR", "--min-tier", "info", "-f", "json"]
    files = os.path.abspath(a.files)
    with open(os.path.join(files, "manifest.tsv"), encoding="utf-8") as f:
        rows = [r for r in csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE) if r["part"] == a.part]
    batches: dict[str, list[str]] = {}
    for r in rows:
        batches.setdefault(os.path.join(files, r["view"], a.part, r["batch"]), []).append(r["id"])

    def one(job: tuple[str, str]) -> tuple[dict[str, str], int]:
        tool, target = job
        got = scan(tool, tools[tool], target, batches[target])
        again = [i for i in batches[target] if i not in got]
        for i in again:
            # The command gets the skill's own directory, the path rule the batch, so the id is found the same way.
            alone = scan(tool, [c.replace("DIR", os.path.join(target, i)) for c in tools[tool]], target, [i])
            got[i] = alone.get(i, "error")
        return got, len(again)

    jobs = [(t, b) for t in tools for b in batches]
    with concurrent.futures.ThreadPoolExecutor(a.jobs) as pool:
        answers = {}
        for job, (got, again) in zip(jobs, pool.map(one, jobs)):
            answers[job] = got
            if again:
                print(f"{job}: {again} skills scanned again alone")
        for r in rows:
            for t in tools:
                r[t] = answers[t, os.path.join(files, r["view"], a.part, r["batch"])][r["id"]]
        texts = [r for r in rows if r["view"] == "text" and a.part == "test"]
        dirs = [os.path.join(files, "text", a.part, r["batch"], r["id"]) for r in texts]
        codes = list(pool.map(lambda d: call(tools["cigua"], d)[0], dirs))
    wrong = [r["id"] for r, code in zip(texts, codes) if code != (1 if r["cigua"] in ("high", "critical") else 0)]
    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, a.part + ".tsv"), "w", encoding="utf-8") as f:
        print(*rows[0], sep="\t", file=f)
        for r in rows:
            print(*r.values(), sep="\t", file=f)
    for view in dict.fromkeys(r["view"] for r in rows):
        for t in tools:
            print(view, t, dict(collections.Counter(r[t] for r in rows if r["view"] == view)))
    if texts:
        print(f"cigua alone on {len(texts)} skills: {len(wrong)} exit codes disagree with the batch {wrong[:10]}")
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
