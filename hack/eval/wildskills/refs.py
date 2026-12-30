#!/usr/bin/env python3
"""The skills that set 2 is compared with (PROTOCOL-SET-2.md, "Seen skills"), as the REFS.tsv of set2.py (stdlib, git and curl).

    python3 -I refs.py WORK MSB MALICIOUSSKILLBENCH REFS.tsv

MSB is what malskillbench/skills.py fetch made, MALICIOUSSKILLBENCH what skills/fetch.py made. The rest is fetched into WORK at
the pinned commits. Of SkillTrustBench only the SKILL.md files of the development cases are taken out of the archive: the
identifiers of the sealed cases are read to leave them out, and the rest must have the recorded digest. Nothing is run or printed
but counts.
"""

from __future__ import annotations

import concurrent.futures
import glob
import hashlib
import json
import os
import re
import subprocess
import sys
import urllib.parse
import zipfile
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "malskillbench")]
import runset  # noqa: E402
import skills  # noqa: E402

REPORTS = os.path.join(HERE, "..", "..", "..", "bench", "reports")
DATADOG = "https://github.com/DataDog/malicious-software-packages-dataset"
DATADOG_PIN = "c8768edd47d395b07d04abf00476b2850aabe661"
STB = "https://huggingface.co/datasets/cuhk-zhuque/SkillTrustBench/resolve/ef338a55117c6039de7f408c24b3f05eedf0a6e3/"
STB_ZIP = "e1d8950ef01c3b24fa80e32101844abc8c5ab3a0a38525427e8b16f00a414ae4"
STB_DEV = "f1c2a56aefff0f82aab82823fe86607efdbdbadef4da918b04ac2344bdbabbf5"
LATEST = "2026-12-29-malskillbench-round-5"
SKILLHUB = "2026-12-29-malskillbench-round-4/skillhub"
EARLIER = ("2026-12-22-malskillbench-b669/published", "2026-12-28-published-skills", "2026-12-29-malskillbench-round-3/published",
           "2026-12-29-malskillbench-round-4/published")

Ref = tuple[str, str, str, str]


def checkout(url: str, pin: str, work: str, where: str) -> str:
    os.makedirs(work)
    skills.git("init", "-q", cwd=work)
    skills.git("config", "core.symlinks", "false", cwd=work)
    skills.git("remote", "add", "origin", url, cwd=work)
    skills.git("fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", pin, cwd=work)
    skills.git("sparse-checkout", "set", where, cwd=work)
    skills.git("checkout", "-q", pin, cwd=work)
    return os.path.join(work, where)


def curl(url: str, dest: str) -> bool:
    return subprocess.run(["curl", "-sfL", "--retry", "3", "--max-time", "600", "-o", dest, url], check=False).returncode == 0


def base(name: str) -> str:
    return name.rstrip("/").rsplit("/", 1)[-1]


def datadog(work: str) -> list[Ref]:
    where = checkout(DATADOG, DATADOG_PIN, os.path.join(work, "datadog"), "samples/ai-skills/malicious_intent")
    out = os.path.join(work, "datadog-files")
    runset.unpack(where, out)
    return [("set1", base(g["dir"]), g["content"], os.path.join(out, g["dir"], "SKILL.md"))
            for g in skills.read(os.path.join(HERE, "set1", "gathered.tsv")) if g["content"]]


def malskillbench(msb: str) -> list[Ref]:
    rows = []
    for r in skills.read(os.path.join(msb, "manifest.tsv")):
        md = os.path.join(msb, "skills", r["dir"], "SKILL.md")
        name = r["group"] if r["set"] == "generated" else base(r["dir"])
        rows.append((f"malskillbench-{r['set']}", name, r["content"], md if os.path.isfile(md) else ""))
    return rows


def development(names: list[str], sealed: set[str], want: str = STB_DEV) -> dict[str, str]:
    """The SKILL.md members of the development cases, each with its case, when their identifiers have the recorded digest."""
    member = re.compile(r"(?:.*/)?(case_[^/]+)/(?:.*/)?SKILL\.md")
    cases = {m[1] for n in names if (m := re.match(r"(?:.*/)?(case_[^/]+)/", n))} - sealed
    if hashlib.sha256("".join(f"{c}\n" for c in sorted(cases)).encode()).hexdigest() != want:
        raise SystemExit(f"{len(cases)} cases are not the development cases")
    return {n: m[1] for n in names if (m := member.fullmatch(n)) and m[1] in cases}


def skilltrustbench(work: str) -> list[Ref]:
    archive, ids, out = (os.path.join(work, n) for n in ("stb.zip", "sealed.jsonl", "stb"))
    if not (curl(STB + "benchmark_full_v1.0.zip", archive) and curl(STB + "data/evaluation_subset_556_v1_1.jsonl", ids)):
        raise SystemExit("SkillTrustBench is not fetched")
    with open(archive, "rb") as h:
        if hashlib.file_digest(h, "sha256").hexdigest() != STB_ZIP:
            raise SystemExit("not the pinned archive")
    with open(ids, encoding="utf-8") as f:
        sealed = {v for line in f if line.strip() for v in json.loads(line).values() if isinstance(v, str) and v.startswith("case_")}
    os.makedirs(out)
    rows = []
    with zipfile.ZipFile(archive) as z:
        for n, member in enumerate(development(z.namelist(), sealed)):
            path = os.path.join(out, f"{n}.md")
            with open(path, "wb") as h:
                h.write(z.read(member))
            rows.append(("skilltrustbench-dev", "", "", path))
    return rows


def skillhub(work: str) -> list[Ref]:
    where = checkout(skills.HUB, skills.HUB_PIN, os.path.join(work, "skillhub"), "SkillHub/skills")
    known = {r["name"]: r["content"] for r in skills.read(os.path.join(REPORTS, SKILLHUB, "scores.tsv"))}
    return [("skillhub", base(d), known.get(f"SkillHub/skills/{os.path.relpath(d, where)}", ""), md)
            for md in glob.glob(os.path.join(where, "**", "SKILL.md"), recursive=True) for d in (os.path.dirname(md),)]


def published(work: str) -> list[Ref]:
    out = os.path.join(work, "published")
    os.makedirs(out)
    commit = {r["repo"]: r["commit"] for r in skills.read(os.path.join(REPORTS, LATEST, "repositories.tsv"))}

    def one(item: tuple[int, dict[str, str]]) -> Ref:
        n, r = item
        path = os.path.join(out, f"{n}.md")
        inside = r["name"][len(r["group"]):].strip("/")
        url = f"https://raw.githubusercontent.com/{r['group']}/{commit[r['group']]}/" + urllib.parse.quote(f"{inside}/SKILL.md".lstrip("/"))
        return "published-round-5", base(r["name"]), r["content"], path if curl(url, path) else ""

    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        return list(pool.map(one, enumerate(skills.read(os.path.join(REPORTS, LATEST, "scores.tsv")))))


def earlier() -> list[Ref]:
    rows = [("published-earlier", base(r["name"]), r["content"], "")
            for t in EARLIER for r in skills.read(os.path.join(REPORTS, t, "scores.tsv"))]
    for t in sorted(glob.glob(os.path.join(REPORTS, "2026-12-20-malicious-skill-bench", "published-*.tsv"))):
        rows += [("published-earlier", base(r["skill"]), "", "") for r in skills.read(t)]
    return rows


def main(argv: list[str]) -> int:
    if len(argv) != 4:
        print(__doc__, file=sys.stderr)
        return 2
    work, msb, malicious, out = argv
    os.makedirs(work, mode=0o700)
    rows = [*datadog(work), *malskillbench(msb), *skilltrustbench(work), *skillhub(work), *published(work), *earlier()]
    rows += [("maliciousskillbench", "", "", p) for p in glob.glob(os.path.join(malicious, "text", "**", "SKILL.md"), recursive=True)]
    with open(out, "w", encoding="utf-8") as f:
        for r in rows:
            print(*(skills.plain(x) for x in r), sep="\t", file=f)
    for name, n in sorted(Counter(r[0] for r in rows).items()):
        here = [r for r in rows if r[0] == name]
        print(f"{name}: {n} skills, {sum(bool(r[2]) for r in here)} with a digest, {sum(bool(r[3]) for r in here)} with a text")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
