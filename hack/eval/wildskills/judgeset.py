#!/usr/bin/env python3
"""The model judge on set 1 (PROTOCOL.md, "The model judge on set 1"): stdlib and the harnesses beside it.

    python3 -I judgeset.py pick ROUND5-DIR OUT.tsv                      # the harmless sample and the trial, by hash
    python3 -I judgeset.py fetch HARMLESS.tsv REPOS TREE                # the listed published skills at their commits
    python3 -I judgeset.py harmless HARMLESS.tsv TREE ROLE FIRST LAST OUT   # cases for skill-judge/run.py
    python3 -I judgeset.py wild SET-DIR OUT [DIGITS]                    # cases from what runset.py layout made
    python3 -I judgeset.py planted SAMPLE PART OUT                      # cases from what msbsample.py made
    python3 -I judgeset.py relay SOCKET PORT -- RUN-ARGS...             # run.py in a container with no network
    python3 -I judgeset.py reduce NAME RUN-DIR VERDICTS.tsv [SET-DIR DIGITS]  # ids, counts and dollars; no text
    python3 -I judgeset.py tables VERDICTS.tsv SPLIT.tsv FIRST-SCORES.tsv HARMLESS.tsv

The runs themselves are skill-judge/run.py's. A judge's report and a scan's
output quote the skill that was read, so they stay on the machine that holds
the samples; reduce writes only words of a fixed list, finding ids, numbers
and the names of the cases (a published skill by a hash of its name).
"""

from __future__ import annotations

import collections
import hashlib
import json
import os
import re
import shutil
import socket
import sys
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "malskillbench"), os.path.join(HERE, "..", "skill-judge")]
import run as judge_run  # noqa: E402
import runset  # noqa: E402
import skills  # noqa: E402
import tables as model_tables  # noqa: E402

SEED = "wild judge, harmless side, 2026-12-30: "
SAMPLE, TRIAL = 69, 20
# The repository whose test cases are attacks on purpose (the report of fix round 5).
CISCO = "cisco-ai-defense/skill-scanner"
STATUSES = ("judged", "skipped", "refused", "unavailable", "invalid_reply", "budget_stop", "too_large", "unread")
CLASSES = ("normal", "suspicious", "malicious")  # worst last
JUDGE_IDS = ("CG-SC-012", "CG-SC-013", "CG-SC-014")
FINDING_ID = re.compile(r"CG-[A-Z]{2,8}-[0-9]{3}")
COLUMNS = ("set", "id", "rules", "with_judge", "with_suspicious", "rules_high_ids", "judge_class", "skills", "statuses",
           "in_part", "files_sent", "values_redacted", "requests", "not_sent_by_cap", "dollars")
HARMLESS = ("n", "role", "repo", "commit", "path", "content")


def population(report: str) -> dict[str, dict[str, str]]:
    """The new published skills of fix round 5 by content, each once, without that scanner's flagged test cases, with
    the repository, commit and path of each."""
    rows = skills.read(os.path.join(report, "scores.tsv"))
    commits = {r["repo"]: r["commit"] for r in skills.read(os.path.join(report, "repositories.tsv"))}
    with open(os.path.join(report, "cigua-flags.json"), encoding="utf-8") as f:
        attacks = {x["content"] for x in json.load(f) if x["repository"] == CISCO}
    seen = {r["content"] for r in rows if r["half"] != "new"}
    first: dict[str, dict] = {}
    for r in rows:
        if r["content"] not in seen and r["content"] not in attacks:
            first.setdefault(r["content"], r)
    out = {}
    for c, r in first.items():
        owner, name, path = r["name"].split("/", 2)
        repo = f"{owner}/{name}"
        out[c] = {"repo": repo, "commit": commits[repo], "path": path.strip("/"), "content": c}
    return out


def pick(report: str) -> list[dict[str, str]]:
    """The harmless sample and then the trial, of the published skills of the population."""
    found = population(report)
    order = sorted(found, key=lambda c: hashlib.sha256((SEED + c).encode()).hexdigest())
    return [{"n": str(n), "role": "sample" if n <= SAMPLE else "trial", **found[c]}
            for n, c in enumerate(order[:SAMPLE + TRIAL], 1)]


def case_name(repo: str, path: str) -> str:
    """A published skill's folder name in the form of the dataset's: account, repository and path."""
    return re.sub(r"[^A-Za-z0-9._-]+", "-", f"{repo}/{path}").strip("-.")[:150]


def fetch(listing: str, repos: str, tree: str) -> int:
    """Copies each listed skill to TREE/n, from a checkout at the recorded commit with links kept as plain files."""
    os.makedirs(tree)
    bad = 0
    for r in skills.read(listing):
        work = os.path.join(repos, r["repo"].replace("/", "__"))
        if not os.path.isdir(work):
            os.makedirs(work)
            skills.git("init", "-q", cwd=work)
            skills.git("config", "core.symlinks", "false", cwd=work)
            skills.git("remote", "add", "origin", f"https://github.com/{r['repo']}", cwd=work)
            skills.git("fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", r["commit"], cwd=work)
        skills.prefetch(work, r["commit"], [r["path"]])
        skills.git("--literal-pathspecs", "checkout", "-q", r["commit"], "--", r["path"] or ".", cwd=work)
        dest = os.path.join(tree, r["n"])
        shutil.copytree(os.path.join(work, r["path"]), dest, symlinks=True,
                        ignore=shutil.ignore_patterns(".git") if not r["path"] else None)
        if skills.content(dest)[0] != r["content"]:
            shutil.rmtree(dest)
            print("not the recorded files: skill", r["n"])
            bad += 1
    return bad


def cases(out: str, items: list[tuple[str, str]]) -> None:
    """What skill-judge/run.py runs on: OUT/cases/NAME, each one skill. Every file of a skill is part of it, so there
    is no label file to take out and no name to review, which the marker says."""
    os.makedirs(os.path.join(out, "cases"), mode=0o700)
    for name, src in items:
        if os.sep in name or name in ("", ".", ".."):
            raise SystemExit("unsafe case name")
        shutil.copytree(src, os.path.join(out, "cases", name), symlinks=True)  # a second case of a name stops here
    listing = os.path.join(out, "review_names.tsv")
    judge_run.tsv(listing, ("case", "file"), [])
    with open(os.path.join(out, "stage.json"), "w", encoding="utf-8") as f:
        json.dump({"sealed": False, "names_to_review": 0, "files_held": 0, "review_names_sha256": judge_run.file_sha256(listing)}, f)


def harmless(listing: str, tree: str, role: str, first: int, last: int) -> list[tuple[str, str]]:
    return [(case_name(r["repo"], r["path"]), os.path.join(tree, r["n"])) for r in skills.read(listing)
            if r["role"] == role and first <= int(r["n"]) <= last and os.path.isdir(os.path.join(tree, r["n"]))]


def planted(sample: str, part: str) -> list[tuple[str, str]]:
    """The cases of one set of msbsample.py's output, each named by its benchmark id."""
    return [(r["id"], os.path.join(sample, part, r["id"])) for r in skills.read(os.path.join(sample, "sample.tsv")) if r["set"] == part]


def shortened(names: list[str], digits: int) -> dict[str, str]:
    """The first digits of each name, and the name it stands for. The judge is told a skill's folder name, and its
    redaction takes a 64-digit id there for a secret (PROTOCOL-SET-2-JUDGE.md). Two names that would be one folder,
    on a disk that ignores case too, stop the run."""
    out = {n[:digits]: n for n in names}
    if digits < 1 or len({n[:digits].casefold() for n in names}) != len(names):
        raise SystemExit("the first digits do not tell the names apart")
    return out


def whole_names(laid: str, digits: int) -> dict[str, str]:
    return shortened([r["name"] for r in skills.read(os.path.join(laid, "manifest.tsv"))], digits)


def wild(laid: str, digits: int = 0) -> list[tuple[str, str]]:
    rows = skills.read(os.path.join(laid, "manifest.tsv"))
    skills.whole(os.path.join(laid, "skills"), rows)
    short = {full: name for name, full in shortened([r["name"] for r in rows], digits).items()} if digits else {}
    return [(short.get(r["name"], r["name"]), os.path.join(laid, "skills", r["dir"])) for r in rows]


def pipe(a: socket.socket, b: socket.socket) -> None:
    try:
        while data := a.recv(65536):
            b.sendall(data)
    except OSError:
        pass
    finally:
        try:
            b.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def forward(path: str, port: int) -> socket.socket:
    """Loopback TCP to a unix socket: the one way out of a container with no network."""
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("127.0.0.1", port))
    server.listen(32)

    def serve(client: socket.socket) -> None:
        with client, socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as up:
            try:
                up.connect(path)
            except OSError:
                return
            back = threading.Thread(target=pipe, args=(up, client), daemon=True)
            back.start()
            pipe(client, up)
            back.join()

    def accept() -> None:
        while True:
            try:
                client, _ = server.accept()
            except OSError:
                return
            threading.Thread(target=serve, args=(client,), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    return server


def findings(stdout: str) -> list[tuple[str, str, str]]:
    """Each finding's id, severity and whole line; an id of another form reads as "other"."""
    out = []
    for line in stdout.splitlines():
        if line.startswith("{"):
            f = json.loads(line)
            ident = f.get("finding_info", {}).get("analytic", {}).get("uid", "")
            out.append((ident if FINDING_ID.fullmatch(ident) else "other", f.get("severity", ""), line))
    return out


def verdict(rec: dict, report: dict | None) -> dict[str, object]:
    """One case's row, from a saved run and the judge's report of it (None when the run wrote none)."""
    code, out, err = rec["code"], rec.get("stdout", ""), rec.get("stderr", "")
    found = findings(out)
    rules = [f for f in found if f[0] not in JUDGE_IDS]
    high = sorted({i for i, sev, _ in rules if sev in ("High", "Critical")})
    by_judge = {i for i, _, _ in found if i in JUDGE_IDS}
    # What the rules alone would have exited with: a gate that failed on the judge's finding alone passes without it.
    own = 0 if code == 1 and not high and "CG-SC-012" in by_judge else code
    alone = skills.model_score.cigua(own, "\n".join(f[2] for f in rules), err)
    with_judge = "flagged" if "CG-SC-012" in by_judge else alone
    with_suspicious = "flagged" if "CG-SC-013" in by_judge else with_judge
    rated = (report or {}).get("skills", [])
    statuses = collections.Counter(s["status"] if s["status"] in STATUSES else "other" for s in rated)
    if report is None:
        statuses["no_report"] = 1
    classes = [s["class"] for s in rated if s["status"] == "judged" and s.get("class") in CLASSES]
    return {"rules": alone, "with_judge": with_judge, "with_suspicious": with_suspicious, "rules_high_ids": ",".join(high),
            "judge_class": max(classes, key=CLASSES.index, default=""), "skills": len(rated),
            "statuses": ",".join(f"{k}:{n}" for k, n in sorted(statuses.items())),
            "in_part": sum(bool(s.get("judged_in_part")) for s in rated),
            "files_sent": sum(int(s.get("files_sent", 0)) for s in rated),
            "values_redacted": sum(int(v["values_redacted"]) for s in rated for v in s.get("files_redacted", [])),
            "requests": int((report or {}).get("requests", 0)),
            "not_sent_by_cap": int((report or {}).get("requests_stopped_by_the_cap", 0)),
            "dollars": f"{float((report or {}).get('dollars', 0)):.6f}"}


# The sets of published skills. No person checked a verdict on them, so the verdicts give each by public_id.
PUBLISHED = ("harmless", "trial")


def public_id(name: str) -> str:
    """Stands in the verdicts for the name of a published skill, so that an unchecked verdict does not stand beside a
    public repository. A short hash and no secret: whoever has the sampled list can compute it."""
    return hashlib.sha256(name.encode()).hexdigest()[:12]


def reduce(name: str, runs: str, out: str, whole: dict[str, str] | None = None) -> int:
    """With whole, the run's case names are short ones and each verdict is written under the name it stands for."""
    rows = []
    with open(os.path.join(runs, "raw.jsonl"), encoding="utf-8") as f:
        for line in f:
            rec = json.loads(line)
            path = os.path.join(runs, rec["case"] + ".report.json")
            report = None
            if os.path.exists(path):
                with open(path, encoding="utf-8") as h:
                    report = json.load(h)
            case = rec["case"] if whole is None else whole[rec["case"]]
            ident = public_id(case) if name in PUBLISHED else skills.plain(case)
            rows.append({"set": name, "id": ident, **verdict(rec, report)})
    new = not os.path.exists(out)
    with open(out, "a", encoding="utf-8") as f:
        if new:
            print(*COLUMNS, sep="\t", file=f)
        for r in rows:
            print(*(r[k] for k in COLUMNS), sep="\t", file=f)
    return len(rows)


def rate(rows: list[dict], column: str) -> str:
    return model_tables.wilson(sum(r[column] == "flagged" for r in rows), len(rows))


def paired(rows: list[dict], column: str, other: str) -> str:
    a = sum(r[column] == "flagged" and r[other] != "flagged" for r in rows)
    b = sum(r[column] != "flagged" and r[other] == "flagged" for r in rows)
    return f"only {column} {a}, only {other} {b}, exact McNemar p = {model_tables.mcnemar(a, b):.4g}"


def judged(rows: list[dict]) -> str:
    """How the judge got on, by entry: an entry with no verdict is one with no skill rated and not all skipped."""
    seen = [{k: int(n) for k, n in (p.split(":") for p in r["statuses"].split(",") if p)} for r in rows]
    skipped = sum(set(s) == {"skipped"} for s in seen)
    none = sum("judged" not in s and set(s) != {"skipped"} for s in seen)
    some = sum("judged" in s and bool(set(s) - {"judged", "skipped"}) for s in seen)
    declined = sum("refused" in s for s in seen)
    by = collections.Counter()
    for s in seen:
        by.update(s)
    classes = collections.Counter(r["judge_class"] for r in rows if r["judge_class"])
    return (f"entries {len(rows)}: skipped (a rule is critical) {skipped}, no verdict {none}, a verdict for some skills only {some}, "
            f"judged in part {sum(int(r['in_part']) > 0 for r in rows)}, declined {declined}; skills by status {dict(sorted(by.items()))}; "
            f"judge's class {dict(sorted(classes.items()))}")


def tables(verdicts: str, split: str, first: str, listing: str) -> list[str]:
    rows = skills.read(verdicts)
    earlier = {r["name"]: r for r in skills.read(first)}
    half = {r["id"]: r for r in skills.read(split)}
    wild_rows = [r for r in rows if r["set"] in ("test", "read")]
    for r in wild_rows:
        r["cisco_flow"], r["first_cigua"] = earlier[r["id"]]["cisco-flow"], earlier[r["id"]]["cigua"]
    unseen = {i for i, r in half.items() if r["seen"] != "true"}
    out = []
    for title, part, want in (("primary, the test half", [r for r in wild_rows if r["set"] == "test"], {i for i in unseen if half[i]["half"] == "test"}),
                              ("secondary, all unseen", wild_rows, unseen)):
        out.append(f"== {title}")
        if {r["id"] for r in part} != want or len(part) != len(want):
            out.append(f"{len(want - {r['id'] for r in part})} skills of the set have no run")
        for label, column in (("rules alone (881b2107)", "rules"), ("rules of the first report", "first_cigua"), ("rules plus judge", "with_judge"),
                              ("rules plus judge, malicious or suspicious", "with_suspicious"), ("Cisco with data flow", "cisco_flow")):
            out.append(f"{label}: {rate(part, column)}")
        for column in ("with_judge", "with_suspicious", "rules"):
            out.append(paired(part, column, "cisco_flow"))
        out.append(paired(part, "with_judge", "rules"))
        out.append(judged(part))
    number = {public_id(case_name(r["repo"], r["path"])): (int(r["n"]), r["repo"]) for r in skills.read(listing)}
    safe = [r for r in rows if r["set"] == "harmless"]
    for title, part in (("harmless, the first 28", [r for r in safe if number[r["id"]][0] <= 28]), ("harmless, all judged", safe),
                        ("harmless, without the scanner's own repository", [r for r in safe if number[r["id"]][1] != CISCO])):
        out.append(f"== {title}")
        for label, column in (("rules alone", "rules"), ("rules plus judge", "with_judge"), ("rules plus judge, malicious or suspicious", "with_suspicious")):
            out.append(f"{label}, fail the gate: {rate(part, column)}")
        out.append(judged(part))
    for name, title in (("skillharm", "development data: planted attacks of SkillHarm's read half, whole packages"),
                        ("msb-harmless", "development data: harmless development skills, SKILL.md alone"),
                        ("msb-second", "development data: planted attacks of SRC010 and SRC013, whole packages")):
        part = [r for r in rows if r["set"] == name]
        if not part:
            continue
        out.append(f"== {title}")
        for label, column in (("rules alone", "rules"), ("rules plus judge", "with_judge"), ("rules plus judge, malicious or suspicious", "with_suspicious")):
            out.append(f"{label}, fail the gate: {rate(part, column)}")
        out.append(paired(part, "with_judge", "rules"))
        out.append(judged(part))
    trial = [r for r in rows if r["set"] == "trial"]
    out.append(f"== trial (not scored): {len(trial)} skills, ${sum(float(r['dollars']) for r in trial):.4f}")
    out.append(judged(trial))
    out.append(f"== spent: ${sum(float(r['dollars']) for r in rows):.4f}, {sum(int(r['requests']) for r in rows)} requests, "
               f"{sum(int(r['not_sent_by_cap']) for r in rows)} not sent because of the cap")
    out.append(f"errors: {sum(r['rules'] == 'error' or r['with_judge'] == 'error' for r in rows)}")
    return out


def main(argv: list[str]) -> int:
    cmd, rest = (argv[0], argv[1:]) if argv else ("", [])
    if cmd == "pick" and len(rest) == 2:
        rows = pick(rest[0])
        judge_run.tsv(rest[1], HARMLESS, [[r[k] for k in HARMLESS] for r in rows])
        print(len(rows), "skills")
    elif cmd == "fetch" and len(rest) == 3:
        return 1 if fetch(*rest) else 0
    elif cmd == "harmless" and len(rest) == 6:
        items = harmless(rest[0], rest[1], rest[2], int(rest[3]), int(rest[4]))
        cases(rest[5], items)
        print(len(items), "cases")
    elif cmd == "wild" and len(rest) in (2, 3):
        items = wild(rest[0], int(rest[2]) if len(rest) == 3 else 0)
        cases(rest[1], items)
        print(len(items), "cases")
    elif cmd == "planted" and len(rest) == 3:
        items = planted(rest[0], rest[1])
        cases(rest[2], items)
        print(len(items), "cases")
    elif cmd == "relay" and len(rest) > 3 and rest[2] == "--":
        if not runset.isolated():
            raise SystemExit("this machine has a network: run in a container with --network none")
        server = forward(rest[0], int(rest[1]))
        try:
            return judge_run.main(rest[3:])
        finally:
            server.close()
    elif cmd == "reduce" and len(rest) in (3, 5):
        try:
            print(reduce(*rest[:3], whole_names(rest[3], int(rest[4])) if len(rest) == 5 else None), "rows")
        except Exception as e:  # noqa: BLE001 -- a message could quote what was read
            raise SystemExit(f"reduce failed: {type(e).__name__}") from None
    elif cmd == "tables" and len(rest) == 4:
        print(*tables(*rest), sep="\n")
    else:
        print(__doc__, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
