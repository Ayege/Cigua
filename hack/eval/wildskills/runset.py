#!/usr/bin/env python3
"""Scores a set of PROTOCOL.md on the lab (stdlib and the scanners only).

    python3 -I runset.py unpack DATASET/samples/ai-skills/malicious_intent OUT     # plain files, never executable
    python3 -I runset.py layout UNPACKED GATHERED.tsv OUT         # the scored skills, as skills.py lays them out
    python3 -I runset.py nodes UNPACKED GATHERED.tsv MSB-OUT NODES.tsv   # the input of campaigns/
    python3 -I runset.py tables MEMBERS.tsv TABLE...             # by campaign, unseen apart from seen
    python3 -I runset.py run OUT TABLE --cigua DIR [--cisco BIN [--agent-audit BIN] --reuse OLD.raw.jsonl] [--jobs N]   # in a container with no network
    python3 -I runset.py nodes UNPACKED GATHERED.tsv MSB-OUT NODES.tsv   # the input of campaigns/
    python3 -I runset.py tables MEMBERS.tsv TABLE...             # by campaign, unseen apart from seen
    python3 -I runset.py run OUT TABLE --skillspector BIN                            # the same
    python3 -I runset.py findings TABLE.raw.jsonl OUT/manifest.tsv FINDINGS.tsv

unpack writes each entry's archive (ZIP, password "infected", as the dataset
documents) into OUT/ID as plain files of mode 600; a link is kept as a plain
file holding its target, and a name that leaves the folder stops the run.

nodes names every entry that no name leaves out (repeats too, since they link
campaigns), MalSkillBench's malicious development half and its harmless skills.
An entry's publisher is read from its name: the account after "openclaw-" in
the dataset's copies of that archive, else what is before the first "-".
tables prints, for each scanner of each TABLE, the skills that fail its gate:
of all scored skills, and the share of each campaign averaged over campaigns,
each with a Wilson 95% interval (of an average, the sum of the shares stands
for the count, so it is approximate).

run is skills.py's scoring, with one job unless told otherwise, Cigua without the indicator feed,
and no sandbox of its own: it refuses to start when an interface
besides the loopback is up. findings keeps of Cigua's answers the entry,
rule, severity, path inside the skill and line. Messages and evidence are text of the samples
and are not written.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import shutil
import subprocess
import sys
import zipfile
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "malskillbench")]
import gather  # noqa: E402
import skills  # noqa: E402
import tables as model_tables  # noqa: E402  (on the path skills.py adds)

NET = "/sys/class/net"


def unpack(source: str, out: str) -> None:
    os.makedirs(out, mode=0o700)
    for archive in sorted(glob.glob(os.path.join(source, "*", "*.zip"))):
        base = os.path.join(out, os.path.basename(os.path.dirname(archive)))
        os.mkdir(base, 0o700)  # two archives of one entry stop the run
        with zipfile.ZipFile(archive) as z:
            for i in z.infolist():
                parts = [p for p in i.filename.split("/") if p not in ("", ".")]
                if not parts or i.filename.startswith("/") or ".." in parts or "\\" in i.filename or "\0" in i.filename:
                    raise SystemExit(f"unsafe name in {skills.plain(base)}")
                dest = os.path.join(base, *parts)
                if i.is_dir():
                    os.makedirs(dest, mode=0o700, exist_ok=True)
                    continue
                os.makedirs(os.path.dirname(dest), mode=0o700, exist_ok=True)
                fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                with os.fdopen(fd, "wb") as h:
                    h.write(z.read(i, pwd=b"infected"))


def layout(unpacked: str, gathered: str, out: str) -> None:
    os.makedirs(os.path.join(out, "skills"))  # a new directory: an earlier run is never mixed in
    rows = []
    for g in skills.read(gathered):
        if not gather.scored(g):
            continue
        n = len(rows)
        rel = os.path.join(f"b{n // skills.BATCH:03d}", f"{n:05d}", g["id"])
        shutil.copytree(os.path.join(unpacked, g["dir"]), os.path.join(out, "skills", rel), symlinks=True)
        rows.append((n, "wild", "set1", g["id"], "", "", g["id"], g["content"], g["files"], g["bytes"], rel))
    with open(os.path.join(out, "manifest.tsv"), "w", encoding="utf-8") as f:
        print(*skills.FIELDS, sep="\t", file=f)
        for r in rows:
            print(*r, sep="\t", file=f)
    print(len(rows), "skills")


def publisher(ident: str) -> str:
    part = ident.lower().split("-")
    return part[1] if part[0] == "openclaw" and len(part) > 2 else part[0]


def nodes(unpacked: str, gathered: str, msb: str, out: str) -> None:
    rows = [(g["id"], "set1", publisher(g["id"]), os.path.join(unpacked, g["dir"]))
            for g in skills.read(gathered) if g["content"] and not g["left_out"]]
    for r in skills.read(os.path.join(msb, "manifest.tsv")):
        where = os.path.join(msb, "skills", r["dir"])
        if r["set"] == "benign":
            rows.append(("msb:" + r["row"], "harmless", "", where))
        elif r["half"] == "dev":
            rows.append(("msb:" + r["row"], "msb-dev", r["group"].lower() if r["set"] == "wild" else "", where))
    with open(out, "w", encoding="utf-8") as f:
        print("id", "set", "publisher", "dir", sep="\t", file=f)
        for r in rows:
            print(*r, sep="\t", file=f)
    print(len(rows), "nodes")


def summary(members: str, table: str) -> list[str]:
    campaign = {m["id"]: (m["campaign"], m["seen"] == "true") for m in skills.read(members)}
    rows = skills.read(table)
    tools = [t for t in rows[0] if t not in skills.FIELDS]
    out = []
    for tool in tools:
        for name, seen in (("unseen", False), ("seen", True)):
            groups: dict[str, list[str]] = defaultdict(list)
            for r in rows:
                key, was = campaign[r["name"]]
                if was == seen:
                    groups[key].append(r[tool])
            answers = [a for g in groups.values() for a in g]
            caught, errors = answers.count("flagged"), answers.count("error")
            shares = sum(g.count("flagged") / len(g) for g in groups.values())
            out.append(f"{tool}\t{name}\tskills {model_tables.wilson(caught, len(answers))}\t"
                       f"campaigns: {model_tables.wilson(round(shares, 2), len(groups))}\terrors {errors}")
            out += [f"{tool}\t{name}\tcampaign {k}\t{g.count('flagged')}/{len(g)}" for k, g in sorted(groups.items())]
    return out


def isolated(interfaces: str = NET) -> bool:
    """No interface but the loopback is up: a kernel may give an empty namespace tunnel devices that are down."""
    try:
        for name in os.listdir(interfaces):
            with open(os.path.join(interfaces, name, "flags"), encoding="ascii") as f:
                if name != "lo" and int(f.read(), 16) & 1:
                    return False
    except (OSError, ValueError):
        return False
    return True


def plain_run(cmd: list[str], timeout: int) -> tuple[int, str, str]:
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout, check=False, cwd=os.sep)
        return r.returncode, r.stdout.decode(errors="replace"), r.stderr.decode(errors="replace")
    except subprocess.TimeoutExpired:
        return -1, "", "timeout"


def findings(raw: str, manifest: str) -> list[tuple]:
    ids = {r["row"]: r["name"] for r in skills.read(manifest)}
    rows = []
    for run in skills.saved(raw):
        if run["tool"] != "cigua":
            continue
        for line in run["stdout"].splitlines():
            if not line.startswith("{"):
                continue
            f = json.loads(line)
            own = f.get("unmapped", {}).get("cigua", {})
            ident = ids[run["unit"]]
            where = next((r.get("uid", "") for r in f.get("resources", [])), "")
            rows.append((ident, f["finding_info"]["analytic"]["uid"], f["severity"], skills.plain(where.split(f"/{ident}/", 1)[-1]),
                         int(own.get("line", 0))))
    return sorted(rows)


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, args in (("unpack", ("source", "out")), ("layout", ("unpacked", "gathered", "out")), ("findings", ("raw", "manifest", "out"))):
        p = sub.add_parser(name)
        for a in args:
            p.add_argument(a)
    p = sub.add_parser("run")
    p.add_argument("out")
    p.add_argument("table")
    for a in ("--cigua", "--cisco", "--agent-audit", "--skillspector", "--reuse"):
        p.add_argument(a, default="")
    p.add_argument("--jobs", type=int, default=1)
    p = sub.add_parser("nodes")
    for a in ("unpacked", "gathered", "msb", "out"):
        p.add_argument(a)
    p = sub.add_parser("tables")
    p.add_argument("members")
    p.add_argument("table", nargs="+")
    a = ap.parse_args(argv)
    if a.cmd == "unpack":
        unpack(a.source, a.out)
    elif a.cmd == "nodes":
        nodes(a.unpacked, a.gathered, a.msb, a.out)
    elif a.cmd == "tables":
        for table in a.table:
            print(*summary(a.members, table), sep="\n")
    elif a.cmd == "layout":
        layout(a.unpacked, a.gathered, a.out)
    elif a.cmd == "findings":
        with open(a.out, "w", encoding="utf-8") as f:
            print("id", "rule", "severity", "path", "line", sep="\t", file=f)
            for r in findings(a.raw, a.manifest):
                print(*r, sep="\t", file=f)
    else:
        if not isolated():
            raise SystemExit("this machine has a network: run in a container with --network none")
        skills.run = plain_run
        if not a.agent_audit:
            skills.TOOLS = tuple(t for t in skills.TOOLS if t != "agent-audit")
        skills.scoring(a.out, a.table, a.cigua, a.cisco, a.agent_audit, a.jobs, only_cigua=not (a.cisco or a.skillspector),
                       ss_bin=a.skillspector, no_indicators=True, reuse=a.reuse)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
