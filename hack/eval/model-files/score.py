#!/usr/bin/env python3
"""Runs the scanners of PROTOCOL.md on every file fetch.py kept, each file alone in its directory.

    python3 -I score.py FILES OUT.tsv --cigua BIN [--cigua-r2 BIN] [--cigua-r3 BIN] [--cigua-r4 BIN] [--cigua-r5 BIN]
                        [--cigua-r6 BIN] [--cigua-r7 BIN] [--cigua-r8 BIN]
                        [--picklescan CMD] [--modelscan CMD] [--fickling CMD] [--modelaudit CMD] [--jobs N] [--manifest LIST]

One answer for each tool and file goes to OUT.tsv:

    flagged        the tool reports an attack (cigua: the default gate fails on a finding)
    unread         cigua only: the gate fails, and only because the file could not be read; counted as flagged
    clean          the tool read the file and reports nothing that fails its check
    error          the tool failed, or says it could not read the file; not counted as flagged
    not supported  the tool says it did not look at the file (cigua has no such answer: it says clean)

picklescan has two columns: "picklescan" is given the directory, where it looks
only at the extensions it knows, and "picklescan-file" is given the file itself.
"fickling" (`fickling --check-safety`, given the file) is flagged on exit 1, its answer that the pickle is not likely
safe, and error on exit 2 and on any other; "modelaudit" (`modelaudit scan --no-cache --no-triage -f json`, given the
file) is flagged on exit 1 (warning or critical findings) and error on exit 2 (a scan error, even with findings, or an
empty or incomplete scan) and on any other (ROUND-4.md). Both run under `sandbox-exec` with the network denied, and
modelaudit with its telemetry off (`offline`, `TELEMETRY_OFF`).
"cigua-r2" is a second build of Cigua, answered as cigua is (ROUND-3.md: the
scanner of round 2), and "cigua-r3" and
"cigua-r4" to "cigua-r8" others (ROUND-4.md to ROUND-9.md: the scanners of rounds 3 to 8). The files are those of FILES/manifest.tsv, or of LIST, a
file in the same layout that names some of them (a batch of round3.py).
The exit code and the whole output of every run go to OUT.tsv.raw.jsonl.
"""

from __future__ import annotations

import argparse
import collections
import concurrent.futures
import csv
import json
import os
import re
import shlex
import shutil
import subprocess
import sys

TIMEOUT = 1800  # longer than cigua gives one of its scanners, so its own answer is recorded


def cigua(code: int, out: str, err: str) -> str:
    findings = [json.loads(line) for line in out.splitlines() if line.startswith("{")]
    if code != 1:
        broken = code != 0 or "failed on" in err or any("could not be fully parsed" in f["message"] for f in findings)
        return "error" if broken else "clean"
    said = [f["message"] for f in findings if f["severity"] in ("High", "Critical")]
    if not said:
        return "error"  # a scanner failed, which also fails the gate
    return "unread" if all(m.startswith("not scanned:") for m in said) else "flagged"


def picklescan(code: int, out: str, err: str) -> str:
    text = out + err
    if code == 1 or re.search(r"dangerous import '", text):
        return "flagged"
    if code != 0 or re.search(r"(?i)\berror\b.*(parsing|reading)|could not parse|Invalid file", text):
        return "error"
    return "not supported" if re.search(r"Scanned files: 0\b", text) else "clean"


def modelscan(code: int, out: str, err: str) -> str:
    text = out + err
    if code == 1 or re.search(r"Total Issues: [1-9]", text):
        return "flagged"
    if code not in (0, 3) or re.search(r"--- Errors ---", text):
        return "error"
    return "clean" if code == 0 else "not supported"


def crashed(err: str) -> bool:
    """A Python tool that dies on an exception exits 1, which is also the code of its verdict "unsafe": the traceback tells them apart."""
    return "Traceback (most recent call last)" in err


def fickling(code: int, out: str, err: str) -> str:
    """fickling's exit codes (its constants.py): 0 clean, 1 unsafe, 2 a scan error, which includes a file it cannot parse as
    a pickle (a zip, a text file): that is no verdict on the file. Exit 1 with a traceback is a crash (it has no support for
    the opcode PERSID of an old PyTorch pickle, and stops), not its verdict."""
    return "error" if crashed(err) else {0: "clean", 1: "flagged"}.get(code, "error")


def modelaudit(code: int, out: str, err: str) -> str:
    """modelaudit's exit codes (`modelaudit scan --help`): 0 no warning or critical finding, 1 such a finding, 2 a scan error
    (even with findings) or an empty or incomplete scan: no verdict on the file. A crash is no finding either."""
    return "error" if crashed(err) else {0: "clean", 1: "flagged"}.get(code, "error")


ANSWER = {"cigua": cigua, "cigua-r2": cigua, "cigua-r3": cigua, "cigua-r4": cigua, "cigua-r5": cigua, "cigua-r6": cigua,
          "cigua-r7": cigua, "cigua-r8": cigua,
          "picklescan": picklescan, "picklescan-file": picklescan,
          "modelscan": modelscan, "fickling": fickling, "modelaudit": modelaudit}
FILE_TOOLS = ("picklescan-file", "fickling", "modelaudit")  # given the file, not its directory
NO_NETWORK = ["sandbox-exec", "-p", "(version 1)(allow default)(deny network*)"]
TELEMETRY_OFF = {"PROMPTFOO_DISABLE_TELEMETRY": "1", "NO_ANALYTICS": "1"}  # modelaudit reports its usage to PostHog otherwise


def offline(cmd: list[str]) -> list[str]:
    """cmd under a sandbox that denies the network, with modelaudit's telemetry off. A tool that cannot be put under it does
    not run: a scanner of files from the Hub is not given a way out."""
    if not shutil.which(NO_NETWORK[0]):
        raise SystemExit(f"{NO_NETWORK[0]} is not here: fickling and modelaudit are not run without a way to deny the network")
    return [*NO_NETWORK, "env", *(f"{k}={v}" for k, v in TELEMETRY_OFF.items()), *cmd]


def run(tool: str, cmd: list[str], d: str) -> dict:
    target = os.path.join(d, os.listdir(d)[0]) if tool in FILE_TOOLS else d
    try:
        r = subprocess.run([*cmd, target], capture_output=True, timeout=TIMEOUT, check=False, cwd=os.sep)
    except subprocess.TimeoutExpired:
        return {"code": None, "out": "", "err": "timeout", "answer": "error"}
    out, err = r.stdout.decode(errors="replace"), r.stderr.decode(errors="replace")
    return {"code": r.returncode, "out": out, "err": err, "answer": ANSWER[tool](r.returncode, out, err)}


def main() -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    ap.add_argument("files")
    ap.add_argument("out")
    ap.add_argument("--cigua", required=True)
    ap.add_argument("--cigua-r2")
    ap.add_argument("--cigua-r3")
    ap.add_argument("--cigua-r4")
    ap.add_argument("--cigua-r5")
    ap.add_argument("--cigua-r6")
    ap.add_argument("--cigua-r7")
    ap.add_argument("--cigua-r8")
    ap.add_argument("--picklescan")
    ap.add_argument("--modelscan")
    ap.add_argument("--fickling")
    ap.add_argument("--modelaudit")
    ap.add_argument("--jobs", type=int, default=6)
    ap.add_argument("--manifest")
    a = ap.parse_args()
    a.files = os.path.abspath(a.files)  # the tools run in the root directory
    tools = {"cigua": [a.cigua, "scan", "-format", "json"]}
    if a.cigua_r2:
        tools["cigua-r2"] = [a.cigua_r2, "scan", "-format", "json"]
    if a.cigua_r3:
        tools["cigua-r3"] = [a.cigua_r3, "scan", "-format", "json"]
    if a.cigua_r4:
        tools["cigua-r4"] = [a.cigua_r4, "scan", "-format", "json"]
    if a.cigua_r5:
        tools["cigua-r5"] = [a.cigua_r5, "scan", "-format", "json"]
    if a.cigua_r6:
        tools["cigua-r6"] = [a.cigua_r6, "scan", "-format", "json"]
    if a.cigua_r7:
        tools["cigua-r7"] = [a.cigua_r7, "scan", "-format", "json"]
    if a.cigua_r8:
        tools["cigua-r8"] = [a.cigua_r8, "scan", "-format", "json"]
    if a.picklescan:
        tools["picklescan"] = tools["picklescan-file"] = [*shlex.split(a.picklescan), "-p"]
    if a.modelscan:
        tools["modelscan"] = [*shlex.split(a.modelscan), "-p"]
    if a.fickling:
        tools["fickling"] = offline([*shlex.split(a.fickling), "--check-safety"])
    if a.modelaudit:
        tools["modelaudit"] = offline([*shlex.split(a.modelaudit), "scan", "--no-cache", "--no-triage", "-f", "json"])
    with open(a.manifest or os.path.join(a.files, "manifest.tsv"), encoding="utf-8") as f:
        rows = list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))
    jobs = [(t, i) for t in tools for i in range(len(rows))]

    def one(job: tuple[str, int]) -> dict:
        t, i = job
        return run(t, tools[t], os.path.join(a.files, rows[i]["group"], rows[i]["dir"]))

    root = os.path.join(os.path.abspath(a.files), "")
    with concurrent.futures.ThreadPoolExecutor(a.jobs) as pool, open(a.out + ".raw.jsonl", "w", encoding="utf-8") as raw:
        for (t, i), got in zip(jobs, pool.map(one, jobs)):
            rows[i][t] = got["answer"]
            text = json.dumps({"tool": t, "group": rows[i]["group"], "dir": rows[i]["dir"], **got})
            print(text.replace(root, ""), file=raw)
    with open(a.out, "w", encoding="utf-8") as f:
        print(*rows[0], sep="\t", file=f)
        for r in rows:
            print(*r.values(), sep="\t", file=f)
    for g in dict.fromkeys(r["group"] for r in rows):
        group = [r for r in rows if r["group"] == g]
        print(g, len(group), "files,", len({r["source"] for r in group}), "sources")
        for t in tools:
            print("  ", t, dict(collections.Counter(r[t] for r in group)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
