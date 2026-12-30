#!/usr/bin/env python3
"""The skill test of PROTOCOL.md (stdlib, git and the scanners only).

    python3 -I skills.py fetch OUT
    python3 -I skills.py score OUT TABLE --cigua DIR --cisco SKILL-SCANNER --agent-audit AGENT-AUDIT [--jobs N]
    python3 -I skills.py score OUT TABLE --cigua DIR --only-cigua          # one more Cigua, alone
    python3 -I skills.py score ... --reuse OLD.raw.jsonl                   # keep the runs saved there
    python3 -I skills.py score OUT TABLE --cigua DIR --only-cigua --half dev  # the development half alone
    python3 -I skills.py join FIRST.tsv LATER.tsv > TABLE                 # LATER's Cigua as the column cigua-later
    python3 -I skills.py join FIRST.tsv LATER.tsv --lead --as NAME > TABLE # LATER's Cigua as cigua, FIRST's cigua as NAME
    python3 -I skills.py score OUT TABLE --skillspector SKILLSPECTOR       # NVIDIA's SkillSpector, alone: two columns
    python3 -I skills.py join FIRST.tsv LATER.tsv --column NAME --as NAME > TABLE  # another column of LATER
    python3 -I skills.py tables TABLE
    python3 -I skills.py lures TABLE                                       # Cigua's numbers without the two lure rules
    python3 -I skills.py skillhub OUT --used EARLIER/repositories.tsv --seen MSB-OUT [--seen-table EARLIER/scores.tsv]   # the set of PROTOCOL-skillhub.md
    python3 -I skills.py published SEARCH.json OUT --used PUBLISHED.tsv [--used EARLIER/repositories.tsv] --seen MSB-OUT [--seen EARLIER-OUT] [--seen-table EARLIER/scores.tsv]   # the new set of PROTOCOL.md

fetch checks out the benchmark's skills at the pinned commit, with links kept as
plain files, and copies each skill alone into OUT/skills/BATCH/ROW/NAME.
score runs every scanner on every skill with the network denied and writes one
answer per scanner and skill: flagged, clean or error. Every run's output is
kept in TABLE.raw.jsonl; with --reuse, the runs saved in an earlier such file
are read again instead of being run again. With --half dev, the rows of the
other half are dropped as the manifest is read, by its half field, so no file
of theirs is opened or scanned; the table has the development rows alone and
the counts of its rows are printed. Before anything is scanned, every skill to
be scored is compared with the manifest's digest of its files, and the run stops
when one differs: a skill whose files are gone would count as clean. lures reads
TABLE and TABLE.raw.jsonl and prints, by set and half, how many skills Cigua
flags and how many of them it flags without the two lure rules. tables prints the
numbers of PROTOCOL.md, and the names of Cigua's misses and false alarms in the
development half only. published fetches the new set of published skills of the
fix round by its rule, into the same layout as fetch.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import csv
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from collections import Counter, defaultdict

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "model-files"))
import score as model_score  # noqa: E402
import tables as model_tables  # noqa: E402

REPO = "https://github.com/lxyeternal/MalSkillBench"
PIN = "1a82bb22fab576bad14970aaa318a2339304e61a"
SKILLS = "Dataset/Skills"
INVENTORY = "malware/_source_inventory.txt"
BATCH = 250
NONET = "(version 1)(allow default)(deny network*)"
TIMEOUT = {"cigua": 300, "agent-audit": 300, "cisco": 3600, "cisco-flow": 3600, "skillspector": 300}
TOOLS = ("cigua", "cisco", "cisco-flow", "agent-audit")
FIELDS = ("row", "set", "half", "group", "vector", "behavior", "name", "content", "files", "bytes", "dir")
HIGH = ("high", "critical")
# One run of SkillSpector gives two columns: its own gate, and the rule the other scanners are counted by.
SKILLSPECTOR = ("skillspector", "skillspector-high")

Row = dict[str, str]


def plain(text: str) -> str:
    return re.sub(r"[\x00-\x1f\x7f]", lambda m: f"\\x{ord(m[0]):02x}", text)


def git(*args: str, cwd: str) -> str:
    """git without hooks, large-file filters or links: nothing in the checkout runs or points outside it."""
    safe = ["-c", "core.symlinks=false", "-c", "core.hooksPath=/dev/null", "-c", "filter.lfs.smudge=",
            "-c", "filter.lfs.process=", "-c", "filter.lfs.required=false", "-c", "protocol.file.allow=never"]
    return subprocess.run(["git", *safe, *args], cwd=cwd, check=True, capture_output=True, text=True).stdout


def inventory(text: str) -> dict[str, tuple[str, str, str, str]]:
    """Each malicious skill's set, source path, vector and behaviour, from the benchmark's label file."""
    entries: dict[str, tuple[str, str]] = {}
    named: dict[str, list[str]] = defaultdict(list)
    for line in text.splitlines():
        m = re.match(r"(GENERATED|WILD|TEST)\s+(.+?)\s+<-\s+(\S.*)$", line)
        if m:
            entries[m[2]] = (m[1].lower(), m[3].strip())
            named[m[3].strip()].append(m[2])
    labels: dict[str, str] = {}
    for line in text.splitlines():
        m = re.match(r"(WILD|TEST)_LABEL\s+(B\d+)\s+(.*?)\s+<-\s+(\S.*)$", line)
        if m:
            for name in named.get(m[4].split("#")[0].strip(), []):
                if m[3].endswith(name):
                    labels[name] = m[2]
    out = {}
    for name, (kind, path) in entries.items():
        vector, behavior = "", labels.get(name, "")
        g = re.match(r"generated_malicious/(CI|PI|MIXED)/(B\d+)/", path)
        if kind == "generated" and g:
            vector, behavior = g[1], g[2]
        out[name] = (kind, path, vector, behavior)
    return out


def group(kind: str, name: str, path: str) -> str:
    if kind == "generated":
        return name.split("__", 1)[0]
    if kind in ("wild", "test"):
        parts = path.split("/")
        return parts[1] if len(parts) > 2 else name
    return name


def half(kind: str, grp: str) -> str:
    return "dev" if hashlib.sha256(f"{kind}:{grp}".encode()).digest()[0] % 2 == 0 else "held"


def content(d: str) -> tuple[str, int, int]:
    """A digest of every file of a directory with its path, the number of files and their size."""
    lines, size = [], 0
    for root, dirs, files in os.walk(d):
        dirs.sort()
        for f in sorted(files):
            p = os.path.join(root, f)
            with open(p, "rb") as h:
                data = h.read()
            size += len(data)
            lines.append(f"{os.path.relpath(p, d)}\0{hashlib.sha256(data).hexdigest()}")
    return hashlib.sha256("\n".join(lines).encode()).hexdigest(), len(lines), size


def fetch(out: str) -> None:
    os.makedirs(out)  # a new directory: an earlier run is never mixed in
    repo = os.path.join(out, "repo")
    os.makedirs(repo)
    git("init", "-q", cwd=repo)
    git("config", "core.symlinks", "false", cwd=repo)
    git("remote", "add", "origin", REPO, cwd=repo)
    git("fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", PIN, cwd=repo)
    git("sparse-checkout", "set", SKILLS, cwd=repo)
    git("checkout", "-q", PIN, cwd=repo)
    if git("rev-parse", "HEAD", cwd=repo).strip() != PIN:
        raise SystemExit("not the pinned commit")
    if git("ls-files", "-s", SKILLS, cwd=repo).count("120000 "):
        print("note: the checkout holds links, kept as plain files", file=sys.stderr)
    base = os.path.join(repo, SKILLS)
    with open(os.path.join(base, INVENTORY), encoding="utf-8") as f:
        labels = inventory(f.read())
    rows: list[tuple] = []
    for top, kind_of in (("malware", None), ("benign", "benign")):
        for name in sorted(os.listdir(os.path.join(base, top))):
            src = os.path.join(base, top, name)
            if not os.path.isdir(src):
                continue
            kind, path, vector, behavior = ("benign", "", "", "") if kind_of else labels[name]
            if kind == "test":
                continue
            n = len(rows)
            rel = os.path.join(f"b{n // BATCH:03d}", f"{n:05d}", name)
            shutil.copytree(src, os.path.join(out, "skills", rel), symlinks=True)
            digest, count, size = content(src)
            grp = group(kind, name, path)
            rows.append((n, kind, half(kind, grp), plain(grp), vector, behavior, plain(name), digest, count, size,
                         plain(rel)))
    with open(os.path.join(out, "manifest.tsv"), "w", encoding="utf-8") as f:
        print(*FIELDS, sep="\t", file=f)
        for r in rows:
            print(*r, sep="\t", file=f)
    print(len(rows), "skills", Counter((r[1], r[2]) for r in rows))


TAKE, PER_REPO, MAX_FILES = 40, 100, 1000


def text_key(data: bytes) -> str:
    """A SKILL.md compared as text, ignoring case and spacing."""
    return hashlib.sha256(" ".join(data.decode(errors="replace").lower().split()).encode()).hexdigest()


def candidates(items: list[dict], used: set[str]) -> list[dict]:
    """The search results in their order, without forks, archived repositories and those used before."""
    return [i for i in items if not i.get("fork") and not i.get("archived") and i["full_name"].lower() not in used]


def skill_dirs(paths: list[str]) -> dict[str, int]:
    """The directory of each SKILL.md that is not inside another skill, with the number of files below it."""
    def above(path: str) -> list[str]:
        parts = path.split("/")
        return [""] + ["/".join(parts[:i]) for i in range(1, len(parts))]

    dirs = {os.path.dirname(p) for p in paths if os.path.basename(p) == "SKILL.md"}
    outer = {d for d in dirs if not any(a in dirs and a != d for a in above(d))}
    counts = Counter(a for p in paths for a in above(p) if a in outer)
    return {d: counts[d] for d in sorted(outer)}


def pick(dirs: dict[str, int]) -> list[str]:
    """At most PER_REPO skills of at most MAX_FILES files, those with the smallest SHA-256 of their path."""
    ok = [d for d, n in dirs.items() if n <= MAX_FILES]
    return sorted(ok, key=lambda d: hashlib.sha256(d.encode()).hexdigest())[:PER_REPO]


def used_repos(files: list[str]) -> set[str]:
    """The repositories listed in the files, lower case. A `repositories.tsv` (the record of a run of this script)
    lists the ones it tried: only those it took are used. Any other file lists used ones only."""
    used = set()
    for path in files:
        for r in read(path):
            if r.get("outcome", "taken") == "taken":
                used.add(r["repo"].lower())
    return used


def blob_ids(listing: str) -> list[str]:
    """The object names of the files in the output of `git ls-tree -r -z`; a submodule is not a file."""
    ids = []
    for entry in listing.split("\0"):
        meta = entry.split("\t", 1)[0].split()
        if len(meta) == 3 and meta[1] == "blob":
            ids.append(meta[2])
    return sorted(set(ids))


def prefetch(work: str, commit: str, dirs: list[str]) -> None:
    """Fetch the files of the chosen directories in a few requests, as one request each is far slower.

    A checkout of paths from a partial clone asks the server for each missing file alone. The files are the
    same; if the server refuses a request by object name, the checkout fetches them one by one as before.
    """
    where = [] if "" in dirs else ["--", *dirs]  # a skill at the top of the repository: all files
    listing = git("--literal-pathspecs", "-c", "core.quotePath=false", "ls-tree", "-r", "-z", commit, *where, cwd=work)
    ids = blob_ids(listing)
    for i in range(0, len(ids), 2000):
        try:
            subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "-c", "protocol.file.allow=never", "-c",
                            "fetch.negotiationAlgorithm=noop", "fetch", "-q", "--no-tags", "--no-write-fetch-head",
                            "--recurse-submodules=no", "--filter=blob:none", "origin", "--stdin"], cwd=work,
                           input="\n".join(ids[i:i + 2000]) + "\n", text=True, check=True, capture_output=True)
        except subprocess.CalledProcessError:
            return


def seen_before(outs: list[str], tables: list[str]) -> tuple[set[str], set[str]]:
    """The SKILL.md texts of the skills in earlier outputs, and the content digests of the skills in earlier tables."""
    texts = set()
    for out in outs:
        base = os.path.join(out, "skills")
        if not os.path.isdir(base):
            raise SystemExit(f"no skills in {out}")
        for root, _, files in os.walk(base):
            if "SKILL.md" in files:
                with open(os.path.join(root, "SKILL.md"), "rb") as h:
                    texts.add(text_key(h.read()))
    return texts, {r["content"] for t in tables for r in read(t)}


def published(search: str, out: str, used_files: list[str], seen_outs: list[str], seen_tables: list[str],
              take: int = TAKE) -> None:
    with open(search, encoding="utf-8") as f:
        items = json.load(f)["items"]
    used = used_repos(used_files)
    seen, digests = seen_before(seen_outs, seen_tables)
    os.makedirs(out)  # a new directory: an earlier run is never mixed in
    rows: list[tuple] = []
    repos: list[tuple] = []
    for item in candidates(items, used):
        if len([r for r in repos if r[4] == "taken"]) == take:
            break
        name = item["full_name"]
        work = os.path.join(out, "repos", name.replace("/", "__"))
        os.makedirs(work)
        git("init", "-q", cwd=work)
        git("config", "core.symlinks", "false", cwd=work)
        git("remote", "add", "origin", f"https://github.com/{name}", cwd=work)
        try:
            git("fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", item["default_branch"], cwd=work)
        except subprocess.CalledProcessError:
            repos.append((name, item["stargazers_count"], "", 0, "not fetched"))
            continue
        commit = git("rev-parse", "FETCH_HEAD", cwd=work).strip()
        paths = git("-c", "core.quotePath=false", "ls-tree", "-r", "-z", "--name-only", commit,
                    cwd=work).split("\0")
        dirs = skill_dirs([p for p in paths if p])
        chosen = pick(dirs)
        if not chosen:
            repos.append((name, item["stargazers_count"], commit, len(dirs), "no skill"))
            continue
        prefetch(work, commit, chosen)
        for i in range(0, len(chosen), 200):
            git("--literal-pathspecs", "checkout", "-q", commit, "--", *[d or "." for d in chosen[i:i + 200]], cwd=work)
        for d in chosen:
            src = os.path.join(work, d)
            n = len(rows)
            rel = os.path.join(f"b{n // BATCH:03d}", f"{n:05d}", os.path.basename(d) or name.split("/")[1])
            shutil.copytree(src, os.path.join(out, "skills", rel), symlinks=True,
                            ignore=shutil.ignore_patterns(".git") if d == "" else None)
            digest, count, size = content(os.path.join(out, "skills", rel))
            with open(os.path.join(src, "SKILL.md"), "rb") as h:
                part = "seen" if text_key(h.read()) in seen or digest in digests else "new"
            rows.append((n, "published", part, plain(name), "", "", plain(f"{name}/{d}"), digest, count, size, plain(rel)))
        repos.append((name, item["stargazers_count"], commit, len(dirs), "taken"))
        shutil.rmtree(work)
    with open(os.path.join(out, "manifest.tsv"), "w", encoding="utf-8") as f:
        print(*FIELDS, sep="\t", file=f)
        for r in rows:
            print(*r, sep="\t", file=f)
    with open(os.path.join(out, "repositories.tsv"), "w", encoding="utf-8") as f:
        print("repo", "stars", "commit", "skills", "outcome", sep="\t", file=f)
        for r in repos:
            print(*r, sep="\t", file=f)
    print(len(rows), "skills from", sum(r[4] == "taken" for r in repos), "repositories", Counter(r[2] for r in rows))


HUB = "https://github.com/NVlabs/Skill2Env"
HUB_PIN = "8cef4aeeb1e859a9ea9b8963e13af981672724fe"
HUB_TABLE = "SkillHub/skillhub_source_licenses.csv"


def hub_rows(text: str, used: set[str]) -> tuple[list[tuple[str, str]], int, int]:
    """The directory and the source repository of each skill of the licence table whose repository was not used.

    Also how many skills, and how many repositories, were left out for that.
    """
    kept, left, repos = [], 0, set()
    for r in csv.DictReader(text.splitlines()):
        repo = r["source_link"].strip().removeprefix("https://github.com/").removesuffix("/").removesuffix(".git")
        where = r["local_path"]
        if not re.fullmatch(r"SkillHub/skills/.+/SKILL\.md", where) or ".." in where.split("/"):
            raise SystemExit(f"not a skill's path: {plain(where)}")
        if repo.lower() in used:
            left += 1
            repos.add(repo.lower())
        else:
            kept.append((os.path.dirname(where), repo))
    return sorted(kept), left, len(repos)


def skillhub(out: str, used_files: list[str], seen_outs: list[str], seen_tables: list[str]) -> None:
    texts, digests = seen_before(seen_outs, seen_tables)
    os.makedirs(out)  # a new directory: an earlier run is never mixed in
    work = os.path.join(out, "repo")
    os.makedirs(work)
    git("init", "-q", cwd=work)
    git("config", "core.symlinks", "false", cwd=work)
    git("remote", "add", "origin", HUB, cwd=work)
    git("fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", HUB_PIN, cwd=work)
    git("checkout", "-q", HUB_PIN, "--", HUB_TABLE, cwd=work)
    with open(os.path.join(work, HUB_TABLE), encoding="utf-8") as f:
        chosen, left, repos = hub_rows(f.read(), used_repos(used_files))
    dirs = [d for d, _ in chosen]
    for i in range(0, len(dirs), 200):
        prefetch(work, HUB_PIN, dirs[i:i + 200])
        git("--literal-pathspecs", "checkout", "-q", HUB_PIN, "--", *dirs[i:i + 200], cwd=work)
    rows = []
    for n, (d, repo) in enumerate(chosen):
        src = os.path.join(work, d)
        rel = os.path.join(f"b{n // BATCH:03d}", f"{n:05d}", os.path.basename(d))
        shutil.copytree(src, os.path.join(out, "skills", rel), symlinks=True)
        digest, count, size = content(src)
        with open(os.path.join(src, "SKILL.md"), "rb") as h:
            part = "seen" if text_key(h.read()) in texts or digest in digests else "new"
        rows.append((n, "published", part, plain(repo), "", "", plain(d), digest, count, size, plain(rel)))
    with open(os.path.join(out, "manifest.tsv"), "w", encoding="utf-8") as f:
        print(*FIELDS, sep="\t", file=f)
        for r in rows:
            print(*r, sep="\t", file=f)
    print(f"left out by repository: {left} skills of {repos} repositories; fetched {len(rows)}:", Counter(r[2] for r in rows),
          f"different contents not seen: {len({r[7] for r in rows if r[2] == 'new'})}")


def read(path: str) -> list[Row]:
    with open(path, encoding="utf-8") as f:
        return list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))


def agent_audit(out: str) -> str:
    try:
        findings = json.loads(out)["findings"]
    except (ValueError, KeyError, TypeError):
        return "error"
    hit = any(not f.get("suppressed") and str(f.get("severity", "")).lower() in HIGH for f in findings)
    return "flagged" if hit else "clean"


def skillspector(out: str) -> tuple[str, str]:
    """SkillSpector's two answers to one scan: its recommendation is DO_NOT_INSTALL; a finding is high or critical.

    A scan that did not finish, or whose output is not its report, is an error in both.
    """
    try:
        data = json.loads(out)
        risk = data["risk_assessment"]
        if data["execution_successful"] is not True:
            return "error", "error"
        gate = str(risk["recommendation"]).upper() == "DO_NOT_INSTALL"
        high = str(risk["max_issue_severity"]).lower() in HIGH
    except (ValueError, KeyError, TypeError):
        return "error", "error"
    return "flagged" if gate else "clean", "flagged" if high else "clean"


def cisco(out: str, batch_dir: str) -> dict[str, str]:
    """The answer for each row of a batch that the scanner reported on (scan-all, or scan of one skill).

    The row is the manifest's number, without the zeros of its directory name.
    """
    answers: dict[str, str] = {}
    data = json.loads(out)
    for r in data.get("results", []) if "results" in data else [data]:
        rel = os.path.relpath(os.path.realpath(r.get("skill_path", "")), os.path.realpath(batch_dir))
        row = rel.split(os.sep)[0]
        if rel.startswith("..") or not re.fullmatch(r"\d{5}", row):
            continue
        hit = str(r.get("max_severity", "")).lower() in HIGH
        row = str(int(row))
        answers[row] = "flagged" if hit or answers.get(row) == "flagged" else "clean"
    return answers


def run(cmd: list[str], timeout: int) -> tuple[int, str, str]:
    try:
        r = subprocess.run(["sandbox-exec", "-p", NONET, *cmd], capture_output=True, timeout=timeout, check=False,
                           cwd=os.sep)
        return r.returncode, r.stdout.decode(errors="replace"), r.stderr.decode(errors="replace")
    except subprocess.TimeoutExpired:
        return -1, "", "timeout"


def answer(tool: str, unit: str, code: int, so: str, se: str, skills: str) -> dict[str, str]:
    """The answers one saved run gives: a row's for Cigua and agent-audit, each row's of a batch or one skill for Cisco.

    A run of SkillSpector gives the row's answer by its own gate; scoring adds the second column from the same run.
    """
    if tool == "skillspector":
        return {unit: "error" if code == -1 else skillspector(so)[0]}
    if tool in ("cigua", "agent-audit"):
        if code == -1:
            return {unit: "error"}
        return {unit: model_score.cigua(code, so, se) if tool == "cigua" else agent_audit(so)}
    d = os.path.join(skills, unit)
    try:
        return cisco(so, os.path.dirname(os.path.dirname(d)) if "/" in unit else d)
    except (ValueError, AttributeError):
        return {}


def saved(raw: str) -> list[dict]:
    """The runs of an earlier TABLE.raw.jsonl; a line cut short when that run was stopped is left out."""
    runs = []
    with open(raw, encoding="utf-8") as f:
        for line in f:
            try:
                runs.append(json.loads(line))
            except ValueError:
                continue
    return runs


def of_half(rows: list[Row], name: str) -> list[Row]:
    """The rows of one half, by the manifest's half field alone: nothing of the others is opened."""
    if name not in ("dev",):
        raise SystemExit(f"no half {name!r}: only the development half is scored alone")
    return [r for r in rows if r["half"] == name]


def counts(rows: list[Row], answers: dict[tuple[str, str], str], tools: tuple[str, ...]) -> str:
    """The rows of each set and each answer of each tool, every row counted (not each content once)."""
    lines = [f"rows: {len(rows)} {dict(sorted(Counter(r['set'] for r in rows).items()))}"]
    for t in tools:
        by = Counter((r["set"], answers.get((t, r["row"]), "error")) for r in rows)
        lines.append(f"{t}: " + ", ".join(f"{k} {a} {n}" for (k, a), n in sorted(by.items())))
    return "\n".join(lines)


def whole(skills: str, rows: list[Row]) -> None:
    """Stop unless every skill to be scored still has the files the manifest was written from."""
    bad = [r["dir"] for r in rows if content(os.path.join(skills, r["dir"]))[0] != r["content"]]
    if bad:
        raise SystemExit(f"{len(bad)} of {len(rows)} skills do not have the files of the manifest, the first: {bad[0]}")


# The messages of the two lure rules (lureRules in plugins/agent-config-scanner/rules/skillbehavior.go).
LURES = ("tells the reader to run a program from an archive that has a password",
         "tells the reader to copy a script from a paste site into a terminal")


def without_lures(code: int, out: str, err: str) -> str:
    """Cigua's answer to a saved run with the findings of the two lure rules left out."""
    kept, high, cut = [], 0, 0
    for line in out.splitlines():
        if line.startswith("{"):
            f = json.loads(line)
            if any(m in f["message"] for m in LURES):
                cut += 1
                continue
            high += f["severity"] in ("High", "Critical")
        kept.append(line)
    if code == 1 and cut and not high:
        return "clean"
    return model_score.cigua(code, "\n".join(kept), err)


def lures(path: str) -> None:
    """How many skills Cigua flags, and how many it still flags without the two lure rules, each content once."""
    rows = read(path)
    runs = {w["unit"]: w for w in saved(path + ".raw.jsonl") if w["tool"] == "cigua"}
    gone = [r["dir"] for r in rows if r["row"] not in runs]
    if gone:
        raise SystemExit(f"{len(gone)} of {len(rows)} skills have no saved run of Cigua")
    for r in rows:
        w = runs[r["row"]]
        r["without"] = "error" if w["code"] == -1 else without_lures(w["code"], w["stdout"], w["stderr"])
    for kind in sorted({r["set"] for r in rows}):
        merged = once([r for r in rows if r["set"] == kind])
        for h in sorted({r["half"] for r in merged}):
            part = [r for r in merged if r["half"] == h]
            for label, column in (("all rules", "cigua"), ("without the two lure rules", "without")):
                n = sum(r[column] == "flagged" for r in part)
                print(f"{kind} {h}, {label}: {model_tables.wilson(n, len(part))}")


def scoring(out: str, table: str, cigua_dir: str, cisco_bin: str, aa_bin: str, jobs: int, only_cigua: bool = False,
            reuse: str = "", half: str = "", ss_bin: str = "", no_indicators: bool = False) -> None:
    rows = read(os.path.join(out, "manifest.tsv"))
    if half:
        # Cisco's batches and an earlier run's saved outputs hold both halves, so a run of one half has neither.
        if not only_cigua or reuse:
            raise SystemExit("--half scans each skill of the half alone: it needs --only-cigua and no --reuse")
        rows = of_half(rows, half)
    tools = ("skillspector",) if ss_bin else ("cigua",) if only_cigua else TOOLS
    skills = os.path.join(os.path.abspath(out), "skills")
    whole(skills, rows)
    answers: dict[tuple[str, str], str] = {}
    flow = {} if only_cigua or ss_bin else {"cisco": [], "cisco-flow": ["--use-behavioral"]}
    old = [w for w in saved(reuse) if w["tool"] in tools] if reuse else []
    done = {(w["tool"], w["unit"]) for w in old}

    def per_skill(tool: str, r: Row) -> tuple:
        path = os.path.join(skills, r["dir"])
        cmd = ([os.path.join(cigua_dir, "cigua"), "scan", *(["-no-indicators"] if no_indicators else []), "-format", "json", path] if tool == "cigua" else
               [ss_bin, "scan", path, "--no-llm", "--format", "json"] if tool == "skillspector" else
               [aa_bin, "scan", path, "--format", "json", "--min-tier", "info", "--no-color"])
        code, so, se = run(cmd, TIMEOUT[tool])
        return tool, r["row"], code, so, se

    def per_batch(tool: str, unit: str) -> tuple:
        """A batch with scan-all, or, for a skill that got no result in its batch, the skill alone with scan."""
        d = os.path.join(skills, unit)
        cmd = ["scan", d] if "/" in unit else ["scan-all", "--recursive", d]
        code, so, se = run([cisco_bin, *cmd, "--lenient", *flow[tool], "--format", "json", "--compact"], TIMEOUT[tool])
        return tool, unit, code, so, se

    batches = sorted({r["dir"].split("/")[0] for r in rows})
    with concurrent.futures.ThreadPoolExecutor(jobs) as pool, open(table + ".raw.jsonl", "w", encoding="utf-8") as raw:
        def keep(tool: str, unit: str, code: int, so: str, se: str) -> None:
            raw.write(json.dumps({"tool": tool, "unit": unit, "code": code, "stdout": so, "stderr": se}) + "\n")
            got = answer(tool, unit, code, so, se, skills).items()
            # One skill scanned alone only fills the gap its batch left.
            answers.update({(tool, row): a for row, a in got if "/" not in unit or (tool, row) not in answers})
            if tool == "skillspector":
                answers[(SKILLSPECTOR[1], unit)] = "error" if code == -1 else skillspector(so)[1]

        def drain(work: list) -> None:
            for n, w in enumerate(concurrent.futures.as_completed(work), 1):
                keep(*w.result())
                if n % 500 == 0:
                    print(f"{n} of {len(work)}", file=sys.stderr)

        for w in sorted(old, key=lambda w: "/" in w["unit"]):
            keep(w["tool"], w["unit"], w["code"], w["stdout"], w["stderr"])
        print(f"runs read again from {reuse}: {len(old)}" if reuse else "no runs read again", file=sys.stderr)
        drain([pool.submit(per_batch, t, b) for t in flow for b in batches if (t, b) not in done]
              + [pool.submit(per_skill, t, r) for t in tools if t in ("cigua", "agent-audit", "skillspector") for r in rows
                 if (t, r["row"]) not in done])
        missing = [(t, r["dir"]) for t in flow for r in rows if (t, r["row"]) not in answers and (t, r["dir"]) not in done]
        print(f"skills scanned alone by Cisco's scanner: {len(missing)}", file=sys.stderr)
        drain([pool.submit(per_batch, t, d) for t, d in missing])
    if ss_bin:
        tools = SKILLSPECTOR
    with open(table, "w", encoding="utf-8") as f:
        print(*FIELDS, *tools, sep="\t", file=f)
        for r in rows:
            print(*(r[k] for k in FIELDS), *(answers.get((t, r["row"]), "error") for t in tools), sep="\t", file=f)
    if half:
        print(counts(rows, answers, tools))


def join(first: str, later: str, name: str = "cigua-later", lead: bool = False, column: str = "cigua") -> None:
    """The first run's table with the later Cigua's answers added as the last column, cigua-later.

    With column, the later table's column of that name is added in place of its cigua (another scanner's answers).

    With lead, the later Cigua becomes the column cigua (the one the tables compare the others with) and the
    first table's cigua is renamed to name.
    """
    old, new = read(first), read(later)
    if [(r["row"], r["content"]) for r in old] != [(r["row"], r["content"]) for r in new]:
        raise SystemExit("the two tables are not of the same skills")
    tools = [t for t in old[0] if t not in FIELDS]
    if name in tools or (lead and name == "cigua"):
        raise SystemExit(f"the table already has a column {name}")
    if column not in new[0] or column in FIELDS:
        raise SystemExit(f"the later table has no column {column}")
    if lead and column != "cigua":
        raise SystemExit("--lead is for a later Cigua, not for another column")
    if lead:
        print(*FIELDS, "cigua", *(name if t == "cigua" else t for t in tools), sep="\t")
        for o, n in zip(old, new):
            print(*(o[k] for k in FIELDS), n[column], *(o[t] for t in tools), sep="\t")
        return
    print(*FIELDS, *tools, name, sep="\t")
    for o, n in zip(old, new):
        print(*(o[k] for k in (*FIELDS, *tools)), n[column], sep="\t")


def tools_of(rows: list[Row]) -> list[str]:
    return [c for c in rows[0] if c not in FIELDS] if rows else list(TOOLS)


def once(rows: list[Row]) -> list[Row]:
    """Each content once: flagged by a tool when any copy is, in the development half when any copy is.

    A published skill is seen when any copy is.
    """
    by: dict[str, list[Row]] = defaultdict(list)
    for r in rows:
        by[r["content"]].append(r)
    out = []
    for copies in by.values():
        merged = dict(copies[0])
        if merged["set"] == "published":
            merged["half"] = "seen" if any(c["half"] == "seen" for c in copies) else "new"
        else:
            merged["half"] = "dev" if any(c["half"] == "dev" for c in copies) else "held"
        for t in tools_of(copies):
            states = {c[t] for c in copies}
            merged[t] = "flagged" if "flagged" in states else ("clean" if "clean" in states else "error")
        out.append(merged)
    return out


def table(title: str, rows: list[Row]) -> None:
    print(f"\n## {title}: {len(rows)}")
    tools = tools_of(rows)
    for t in tools:
        states = Counter(r[t] for r in rows)
        print(f"  {t:12} {model_tables.wilson(states['flagged'], len(rows))}; {dict(states)}")
    for t in tools[1:]:
        a = sum(r["cigua"] == "flagged" and r[t] != "flagged" for r in rows)
        b = sum(r[t] == "flagged" and r["cigua"] != "flagged" for r in rows)
        p = model_tables.mcnemar(a, b)
        print(f"  only cigua {a}, only {t} {b}, McNemar p {'< 0.0001' if p < 0.00005 else f'= {p:.4f}'}")


def report(path: str) -> None:
    rows = read(path)
    print("rows:", Counter((r["set"], r["half"]) for r in rows))
    print("errors:", {t: sum(r[t] == "error" for r in rows) for t in tools_of(rows)})
    sets = {k: once([r for r in rows if r["set"] == k]) for k in ("generated", "wild", "benign")}
    table("HEADLINE 1. Generated malicious skills, each content once", sets["generated"])
    table("HEADLINE 2. Wild malicious skills, each content once", sets["wild"])
    table("HEADLINE 3. Safe skills, each content once (flagged is a false alarm)", sets["benign"])
    for v in ("CI", "PI", "MIXED"):
        table(f"Generated, vector {v}", [r for r in sets["generated"] if r["vector"] == v])
    for b in sorted({r["behavior"] for r in sets["generated"]}, key=lambda x: int(x[1:] or 0)):
        table(f"Generated, behaviour {b}", [r for r in sets["generated"] if r["behavior"] == b])
    for h in ("dev", "held"):
        for k, s in sets.items():
            table(f"Half {h}: {k}", [r for r in s if r["half"] == h])
        for v in ("CI", "PI", "MIXED"):
            table(f"Half {h}: generated, vector {v}", [r for r in sets["generated"] if r["half"] == h and r["vector"] == v])
        for b in sorted({r["behavior"] for r in sets["generated"]}, key=lambda x: int(x[1:] or 0)):
            table(f"Half {h}: generated, behaviour {b}",
                  [r for r in sets["generated"] if r["half"] == h and r["behavior"] == b])
    print("\n## Development half: Cigua's misses")
    for k in ("generated", "wild"):
        for r in sets[k]:
            if r["half"] == "dev" and r["cigua"] != "flagged":
                # A table of Cigua alone (--only-cigua) has no column of Cisco's.
                cisco = f" cisco={r['cisco']}" if "cisco" in r else ""
                print(f"  {k} {r['vector'] or '-'} {r['behavior'] or '-'} {r['dir']}{cisco}")
    print("\n## Development half: Cigua's false alarms")
    for r in sets["benign"]:
        if r["half"] == "dev" and r["cigua"] == "flagged":
            print(f"  {r['dir']}")
    pub = once([r for r in rows if r["set"] == "published"])
    if pub:
        table("Published skills not seen before, each content once (flagged is a false alarm)",
              [r for r in pub if r["half"] == "new"])
        table("Published skills seen before", [r for r in pub if r["half"] == "seen"])
        print("\n## Published skills flagged, by tool")
        for r in pub:
            hit = [t for t in tools_of(rows) if r[t] == "flagged"]
            if hit:
                print(f"  {r['half']} {r['name']} {r['dir']} {','.join(hit)}")


def main() -> int:
    if sys.argv[1:2] == ["fetch"] and len(sys.argv) == 3:
        fetch(sys.argv[2])
    elif sys.argv[1:2] == ["tables"] and len(sys.argv) == 3:
        report(sys.argv[2])
    elif sys.argv[1:2] == ["lures"] and len(sys.argv) == 3:
        lures(sys.argv[2])
    elif sys.argv[1:2] == ["published"]:
        ap = argparse.ArgumentParser()
        ap.add_argument("search")
        ap.add_argument("out")
        ap.add_argument("--used", required=True, action="append",
                        help="a list of repositories left out; repeat it for each earlier list")
        ap.add_argument("--seen", required=True, action="append",
                        help="an output of this script whose SKILL.md texts count as seen; repeat it for each")
        ap.add_argument("--take", type=int, default=TAKE, help="how many repositories that hold a skill are taken")
        ap.add_argument("--seen-table", default=[], action="append",
                        help="an earlier table of scores whose skills, by content, count as seen; repeat it for each")
        a = ap.parse_args(sys.argv[2:])
        published(a.search, a.out, a.used, a.seen, a.seen_table, a.take)
    elif sys.argv[1:2] == ["skillhub"]:
        ap = argparse.ArgumentParser()
        ap.add_argument("out")
        ap.add_argument("--used", required=True, action="append", help="a list of repositories left out; repeat it for each")
        ap.add_argument("--seen", required=True, action="append", help="as for published")
        ap.add_argument("--seen-table", default=[], action="append", help="as for published")
        a = ap.parse_args(sys.argv[2:])
        skillhub(a.out, a.used, a.seen, a.seen_table)
    elif sys.argv[1:2] == ["join"]:
        ap = argparse.ArgumentParser()
        ap.add_argument("first")
        ap.add_argument("later")
        ap.add_argument("--as", dest="name", default="cigua-later")
        ap.add_argument("--lead", action="store_true")
        ap.add_argument("--column", default="cigua", help="the column of LATER to add, when it is not its cigua")
        a = ap.parse_args(sys.argv[2:])
        join(a.first, a.later, a.name, a.lead, a.column)
    elif sys.argv[1:2] == ["score"]:
        ap = argparse.ArgumentParser()
        ap.add_argument("out")
        ap.add_argument("table")
        ap.add_argument("--cigua", default="")
        ap.add_argument("--skillspector", default="", help="score NVIDIA's SkillSpector alone, with this program")
        ap.add_argument("--cisco", default="")
        ap.add_argument("--agent-audit", default="")
        ap.add_argument("--only-cigua", action="store_true")
        ap.add_argument("--jobs", type=int, default=6)
        ap.add_argument("--reuse", default="")
        ap.add_argument("--no-indicators", action="store_true",
                        help="Cigua's rules alone, without the feed of known malicious skills (a Cigua that has the flag)")
        ap.add_argument("--half", choices=["dev"], default="",
                        help="score the development half alone: the other rows are dropped from the manifest first")
        a = ap.parse_args(sys.argv[2:])
        if a.half and (not a.only_cigua or a.reuse):
            ap.error("--half needs --only-cigua and no --reuse: Cisco's batches and saved runs hold both halves")
        if a.skillspector and (a.cigua or a.cisco or a.agent_audit or a.only_cigua or a.half):
            ap.error("--skillspector scores that scanner alone, on both halves")
        if not a.skillspector and not a.cigua:
            ap.error("--cigua is needed unless --skillspector")
        if not a.skillspector and not a.only_cigua and not (a.cisco and a.agent_audit):
            ap.error("--cisco and --agent-audit are needed unless --only-cigua")
        if a.reuse and os.path.realpath(a.reuse) == os.path.realpath(a.table + ".raw.jsonl"):
            ap.error("--reuse must name a file other than the one this run writes")
        scoring(a.out, a.table, a.cigua, a.cisco, a.agent_audit, a.jobs, a.only_cigua, a.reuse, a.half, a.skillspector,
                a.no_indicators)
    else:
        print(__doc__, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
