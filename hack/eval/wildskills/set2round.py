#!/usr/bin/env python3
"""A round on set 2's half to test (PROTOCOL-SET-2.md, "The round on the half to test"): stdlib and the scripts beside it.

    python3 -I set2round.py prepare DATA REFS.tsv NEAR FIRST-SCORES.tsv WORK    # WORK/set, the skills to score; prints the counts
    python3 -I set2round.py round SET OUT --head DIR --baseline DIR --cisco BIN --first FIRST-SCORES.tsv [--judge VERDICTS.tsv]
    python3 -I set2round.py tables SCORES.tsv [--judge VERDICTS.tsv]            # the same tables, when the judge ran later

DATA holds the four files of the data set, REFS.tsv is what refs.py wrote, NEAR the program built from near/ and FIRST-SCORES.tsv
the first look's table. DIR holds a built cigua with its scanner plugins, VERDICTS.tsv is what judgeset.py reduce wrote for the
set named set2.

round is the whole scoring, in a container with no network. It stops before any scan when the head is not the commit that the
protocol names, and before the head is scanned when the baseline programs do not repeat the first look's answers. It scores into
OUT once: with OUT/scores.tsv there it stops. The files in OUT hold ids, digests, labels, counts, rule ids and answers. OUT/worker-only quotes the skills and is never copied from the machine.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "malskillbench"), os.path.join(HERE, "..", "skill-judge")]
import run as judge_run  # noqa: E402
import runset  # noqa: E402
import set2  # noqa: E402
import skills  # noqa: E402

Row = dict[str, str]

PROTOCOL = os.path.join(HERE, "PROTOCOL-SET-2.md")
FROZEN = re.compile(r"^\| Frozen head \| `([0-9a-f]{40})` \|$", re.MULTILINE)
BASELINE = "881b2107df39a9076a69e7246ecf38becd3b145c"
SEED, SAFE = "wild set 2, half to test, safe sample: ", 500
LABELS = (*set2.SCORED, "near_read")
PEERS = ("cisco", "cisco-flow")
RUN = ("cigua", "cigua-base", *PEERS)
SHIPPED = set2.TOOLS[4:]
JUDGE = ("judge", "judge-suspicious")
JUDGE_SET = "set2"
ANSWERS = ("flagged", "clean", "error", "unread")


def scored_before(first: str) -> tuple[list[Row], set[str]]:
    """The first look's malicious skills of the half to test, and every content it scored."""
    rows = skills.read(first)
    return [r for r in rows if r["set"] == "malicious" and r["half"] == "test"], {r["content"] for r in rows}


def near(program: str, references: str, texts: str, out: str) -> str:
    """Runs near/ on two lists. What it says of a failure can name a skill's folder, so it is not shown."""
    if subprocess.run([os.path.abspath(program), references, texts, out], capture_output=True, check=False).returncode != 0:
        raise SystemExit("the near-copy program failed")
    return out


def close_contents(cand: str, program: str, scored: list[Row], lists: str) -> set[str]:
    """The contents of the skills to score that have a near copy among all other malicious rows, which rules may be written from."""
    own = {r["content"] for r in scored}
    rows = [r for r in skills.read(os.path.join(cand, "rows.tsv")) if r["set"] == "malicious"]
    paths = [os.path.join(lists, n) for n in ("others.tsv", "scored.tsv", "close.tsv")]
    for path, mine in zip(paths, (False, True)):
        with open(path, "w", encoding="utf-8") as f:
            f.writelines(f"{r['id']}\t{os.path.join(cand, 'skills', r['dir'], 'SKILL.md')}\n" for r in rows if (r["content"] in own) == mine)
    with open(near(program, *paths), encoding="utf-8") as f:
        found = {line.split("\t")[0] for line in f}
    return {r["content"] for r in rows if r["id"] in found}


def layout(cand: str, seen_table: str, close: set[str], first: str, out: str, most: int = SAFE) -> str:
    """The first look's malicious skills of the half, and the first safe ones that are unseen and that it did not score."""
    scored, before = scored_before(first)
    rows = skills.read(os.path.join(cand, "rows.tsv"))
    here = {r["id"]: r for r in rows}
    if any(r["id"] not in here or here[r["id"]]["content"] != r["content"] for r in scored):
        raise SystemExit("a malicious skill of the first look is missing or has other files")
    chosen = [here[r["id"]] | {k: r[k] for k in set2.SCORED} | {"near_read": "yes" if r["content"] in close else ""} for r in scored]
    why = {r["id"]: r["seen"] for r in skills.read(seen_table)}
    bad = {r["content"] for r in rows if r["set"] == "malicious"}
    groups: dict[str, list[Row]] = {}
    for r in rows:
        if r["set"] == "safe" and r["content"] not in bad:
            groups.setdefault(r["content"], []).append(r | {"seen": why[r["id"]]})
    every = [set2.merged(g) for g in groups.values()]
    unseen = [r for r in every if not r["seen"]]
    fresh = [r for r in unseen if r["content"] not in before]
    if len(fresh) < most:
        raise SystemExit(f"{len(fresh)} safe skills are left, not {most}")
    chosen += [r | {"half": "test", "near_read": ""} for r in fresh[:most]]
    set2.lay(cand, chosen, out)
    set2.save(os.path.join(out, "labels.tsv"), LABELS, chosen)
    return "\n".join([
        f"safe rows of the half's owners: {sum(r['set'] == 'safe' for r in rows)}", f"safe contents, none of them malicious: {len(every)}",
        f"safe and unseen: {len(unseen)}", f"safe, unseen and not in the first look: {len(fresh)}", f"safe, to score: {most}",
        f"malicious, to score: {len(scored)}", f"malicious, VirusTotal-positive: {sum(bool(r['vt_positive']) for r in scored)}",
        f"malicious with a near copy outside the half: {sum(bool(r['near_read']) for r in chosen)}"])


def prepare(data: str, refs: str, program: str, first: str, work: str) -> str:
    cand, lists = os.path.join(work, "cand"), os.path.join(work, "lists")
    told = [set2.gather(data, cand, half="test", seed=SEED)]
    set2.lists(cand, refs, lists)
    known = near(program, *(os.path.join(lists, n) for n in ("refs.tsv", "texts.tsv", "near.tsv")))
    seen = os.path.join(work, "seen.tsv")
    told.append(set2.seen(cand, refs, known, seen))
    close = close_contents(cand, program, scored_before(first)[0], lists)
    told.append(layout(cand, seen, close, first, os.path.join(work, "set")))
    return "\n".join(told)


def programs(head: str, baseline: str, protocol: str) -> list[tuple[str, str, str]]:
    """What the two folders hold, once each is known to be the program it is taken for."""
    with open(protocol, encoding="utf-8") as f:
        frozen = FROZEN.findall(f.read())
    if len(frozen) != 1:
        raise SystemExit("the protocol does not name one frozen head")
    out = []
    for name, folder, want in (("head", head, frozen[0]), ("baseline", baseline, BASELINE)):
        facts = judge_run.binary_facts(os.path.join(folder, "cigua"))
        if not re.fullmatch(r"[0-9a-f]{7,40}", facts["cigua_commit"]) or not want.startswith(facts["cigua_commit"]) or "missing" in facts.values():
            raise SystemExit(f"the {name} is not a whole build of {want}")
        out += [(name, k, v) for k, v in facts.items() if k != "cigua_version"]
    return out


def answers(table: str, labels: list[Row]) -> dict[str, Row]:
    rows = skills.read(table)
    if [(r["name"], r["content"]) for r in rows] != [(r["id"], r["content"]) for r in labels]:
        raise SystemExit("a table is not of the skills of the set")
    return {r["name"]: r for r in rows}


def whole_round(laid: str, out: str, head: str, baseline: str, cisco: str, first: str, jobs: int, accepted: int, judge: str = "") -> None:
    """Scores the set, the baseline programs first."""
    done = os.path.join(out, "scores.tsv")
    if os.path.exists(done):
        raise SystemExit("this round is scored: tables prints it again")
    if not runset.isolated():
        raise SystemExit("this machine has a network: run in a container with --network none")
    facts = programs(head, baseline, PROTOCOL)
    raw = os.path.join(out, "worker-only")
    os.makedirs(raw, mode=0o700, exist_ok=True)
    record, lines = os.path.join(out, "programs.tsv"), [dict(zip(("program", "what", "value"), f)) for f in facts]
    if os.path.exists(record) and skills.read(record) != lines:
        raise SystemExit("an earlier run into this folder was of other programs")
    set2.save(record, ("program", "what", "value"), lines)
    labels = skills.read(os.path.join(laid, "labels.tsv"))
    if judge:
        judged(labels, judge)  # a table of other skills stops the round here and not after the scans
    tables = {name: os.path.join(raw, name + ".tsv") for name in ("baseline", "head")}
    if not os.path.exists(tables["baseline"]):
        runset.main(["run", laid, tables["baseline"], "--cigua", baseline, "--cisco", cisco, "--jobs", str(jobs)])
    old, earlier = answers(tables["baseline"], labels), {r["id"]: r for r in scored_before(first)[0]}
    if set(earlier) != {r["id"] for r in labels if r["set"] == "malicious"}:
        raise SystemExit("the set does not hold the first look's malicious skills of the half")
    differ = [f"{i} {t}" for i, r in earlier.items() for t in ("cigua", *PEERS) if old[i][t] != r[t]]
    if len(differ) != accepted:
        raise SystemExit("\n".join([f"{len(differ)} answers are not those of the first look, and the head is not scanned:", *differ]))
    if not os.path.exists(tables["head"]):
        runset.main(["run", laid, tables["head"], "--cigua", head, "--jobs", str(jobs)])
    new, rows = answers(tables["head"], labels), []
    for r in labels:
        was = earlier.get(r["id"], old[r["id"]])
        rows.append(r | {"cigua": new[r["id"]]["cigua"], "cigua-base": was["cigua"], **{t: was[t] for t in PEERS}} | set2.shipped(r))
    with open(os.path.join(out, "rules.txt"), "w", encoding="utf-8") as f:
        print(f"answers of the baseline programs unlike the first look's: {len(differ)}", *set2.rules(rows, tables["head"] + ".raw.jsonl"), sep="\n", file=f)
    set2.save(done, (*LABELS, *RUN, *SHIPPED), rows)


def judged(rows: list[Row], verdicts: str) -> list[Row]:
    """The rows with the judge's two answers. A skill that the judge's table lacks has an error, so it is never dropped."""
    by: dict[str, Row] = {}
    for v in skills.read(verdicts):
        if v["set"] != JUDGE_SET:
            continue
        if v["id"] in by:
            raise SystemExit("the judge's table has a skill twice")
        if any(v[k] not in ANSWERS for k in ("rules", "with_judge", "with_suspicious")):
            raise SystemExit("the judge's table has an answer that is none")
        by[v["id"]] = v
    if not by or set(by) - {r["id"] for r in rows}:
        raise SystemExit("the judge's table is not of the skills of the set")
    none = {"with_judge": "error", "with_suspicious": "error", "rules": "", "statuses": "no_run:1", "in_part": "0", "dollars": "0"}
    return [r | {"judge": v["with_judge"], "judge-suspicious": v["with_suspicious"], "judge-rules": v["rules"],
                 "statuses": v["statuses"], "in_part": v["in_part"], "dollars": v["dollars"]}
            for r in rows for v in [by.get(r["id"], none)]]


def coverage(title: str, rows: list[Row]) -> str:
    """How far the judge got: every skill is judged or in one of the counts."""
    seen = [{p.split(":")[0] for p in r["statuses"].split(",") if p} for r in rows]
    return (f"{title}: {len(rows)} skills, judged {sum('judged' in s for s in seen)}, not sent (a rule is critical) {sum(s == {'skipped'} for s in seen)}, "
            f"no run {sum('no_run' in s for s in seen)}, no verdict {sum(not s & {'judged', 'no_run'} and s != {'skipped'} for s in seen)}, "
            f"declined {sum('refused' in s for s in seen)}, judged in part {sum(int(r['in_part']) > 0 for r in rows)}, "
            f"rules unlike the head's {sum(r['judge-rules'] not in ('', r['cigua']) for r in rows)}, ${sum(float(r['dollars']) for r in rows):.4f}")


def passes(rows: list[Row], column: str) -> str:
    """The pass rule. A safe skill with no answer counts against a column, so failing to scan cannot pass."""
    bad, safe = [r for r in rows if r["vt_positive"]], [r for r in rows if r["set"] == "safe"]
    caught, base = (sum(r[c] == "flagged" for r in bad) for c in (column, "cigua-base"))
    best = max(sum(r[t] == "flagged" for r in bad) for t in PEERS)
    loud, before = sum(r[column] != "clean" for r in safe), sum(r["cigua-base"] == "flagged" for r in safe)
    passed = bool(bad and safe) and caught >= best and loud <= before
    return (f"{column}: {'PASS' if passed else 'MISS'}; catches {caught} of {len(bad)} and the best other scanner {best}; "
            f"safe skills not clean {loud} of {len(safe)} and flagged by the baseline {before}; "
            f"beside the rule, the baseline catches {base}, so it catches {'fewer than' if caught < base else 'at least as many as'} the baseline")


def report(rows: list[Row]) -> list[str]:
    with_judge = "judge" in rows[0]
    run = (*RUN, *JUDGE) if with_judge else RUN
    bad, safe = [r for r in rows if r["set"] == "malicious"], [r for r in rows if r["set"] == "safe"]
    quote = [r for r in bad if r["vt_positive"]]
    far = [r for r in rows if not r["near_read"]]
    out = ["## Pass rule, on the VirusTotal-positive skills"]
    out += [passes(rows, c) for c in ("cigua", *(JUDGE[:1] if with_judge else ()))]
    out += ["without the skills that have a near copy outside the half, not the pass rule:"]
    out += [passes(far, c) for c in ("cigua", *(JUDGE[:1] if with_judge else ()))]
    groups = [("Malicious, VirusTotal-positive (the figure to quote)", quote), ("the same without near copies", [r for r in quote if not r["near_read"]]),
              ("Malicious, looser", bad), ("the same without near copies", [r for r in bad if not r["near_read"]]),
              ("Malicious, primary", [r for r in bad if r["primary"]]), ("Safe (flagged is a false alarm)", safe)]
    groups += [(f"{name}, {what}", [r for r in part if (r["files"] == "1") == alone]) for name, part in (("Malicious, VirusTotal-positive", quote), ("Safe", safe))
               for what, alone in (("SKILL.md alone", True), ("with other files", False))]
    for title, part in groups:
        out += set2.block(title, part, (*run, *SHIPPED), run)
        if with_judge:
            out += set2.versus(part, "judge", ("cigua-base", *PEERS))
    if with_judge:
        out += ["\n## The judge", *(coverage(t, p) for t, p in (("VirusTotal-positive", quote), ("looser", bad), ("safe", safe)))]
    return out


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("prepare")
    for a in ("data", "refs", "near", "first", "work"):
        p.add_argument(a)
    p = sub.add_parser("round")
    p.add_argument("set")
    p.add_argument("out")
    for a in ("--head", "--baseline", "--cisco", "--first"):
        p.add_argument(a, required=True)
    p.add_argument("--judge", default="")
    p.add_argument("--jobs", type=int, default=1)
    p.add_argument("--accept-differences", type=int, default=0, help="how many answers unlike the first look's the protocol explains")
    p = sub.add_parser("tables")
    p.add_argument("scores")
    p.add_argument("--judge", default="")
    a = ap.parse_args(argv)
    if a.cmd == "prepare":
        print(prepare(a.data, a.refs, a.near, a.first, a.work))
        return 0
    if a.cmd == "round":
        whole_round(a.set, a.out, a.head, a.baseline, a.cisco, a.first, a.jobs, a.accept_differences, a.judge)
    rows = skills.read(os.path.join(a.out, "scores.tsv") if a.cmd == "round" else a.scores)
    lines = report(judged(rows, a.judge) if a.judge else rows)
    if a.cmd == "round":
        with open(os.path.join(a.out, "tables.txt"), "w", encoding="utf-8") as f:
            print(*lines, sep="\n", file=f)
    print(*lines, sep="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
