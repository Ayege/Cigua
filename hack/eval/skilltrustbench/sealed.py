#!/usr/bin/env python3
"""The one sealed run of ../malskillbench/PROTOCOL.md, "The sealed run", and its dry run on the development cases (stdlib only).

    python3 -I sealed.py sealed OUT --cigua BIN --preregistered BIN0 --judge-frozen COMMIT --source ARCHIVE.zip
                         --ids IDS --truth TRUTH.json --official EVAL.py [--names-reviewed SHA256] [--content-reviewed SHA256] [--jobs N]
    python3 -I sealed.py dev OUT --cigua BIN --source DEV-DIR --ids IDS --truth TRUTH.json --official EVAL.py
                         --commit ID [--expect MACRO-F1] [--preregistered BIN0 --expect-preregistered MACRO-F1]
                         [--judge-frozen COMMIT] [the same options]

It writes no scoring of its own: the cases are staged and scanned by ../skill-judge/run.py (stage, release and
the rules mode of run), the label-file list is labelfiles.py's, and the classes and metrics are score.py's. OUT is
then a staged set that the judge's run reads as it is.

`sealed` stops before it touches the archive, the IDs or the labels unless the protocol's frozen line names the
commit that BIN was built from with a clean tree and the SHA-256 of the rules of this checkout, the judge is frozen
for the same files (the FROZEN.md of the commit --judge-frozen names that commit and the hashes of BIN and of the two
plugins beside it), BIN0 and its plugins are the files of the protocol's preregistered line, no result is committed, no scoring was started, and the process has no network. Both modes list the file names first
(OUT/labelfiles, OUT/listing.json) and stop with exit code 3 when a list waits for a person: the same command goes
on from the staged set once it is given the SHA-256 of the lists that were read. The scan starts once: a run that
was cut off is refused afterwards, and reported as cut off. Both programs scan every case before a label is read or
a class is counted, so the result of neither can decide whether the other is run.
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import importlib.util
import json
import os
import random
import re
import socket
import subprocess
import sys
import tempfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
PROTOCOL = os.path.join(HERE, "..", "malskillbench", "PROTOCOL.md")
RESULTS = os.path.join(REPO, "bench", "reports", "*skilltrustbench-sealed*")
RULES = os.path.join(REPO, "plugins", "agent-config-scanner", "rules")

sys.path.insert(0, HERE)
import labelfiles  # noqa: E402
import score  # noqa: E402


def load(name: str, *path: str):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, "..", *path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


judge = load("skill_judge_run", "skill-judge", "run.py")
tables = load("model_files_tables", "model-files", "tables.py")

# The archive of the v1.1 subset (amendment 1), how many cases it has, and its label file
# subsets/skilltrustbench_556_v1_1/ground_truth.json at the same dataset commit, by its git blob.
ARCHIVE_SHA256 = "077f4c1b24bcbf9192e05265ea85c31d15335e0386cea4733fb43f3e5774cea9"
CASES = 556
TRUTH_BLOB = "ffa8c08ef88b071dc58286acc3e49d6f86d7c323"
SECTION = "## The sealed run"
# The commit and the hash stand in one quoted note, so an unfilled note never takes a hash from the text below it.
FROZEN = re.compile(r"^> Frozen: commit `([0-9a-f]{40})`(?:[^\n]|\n> )*?SHA-256 `([0-9a-f]{64})`", re.M)
# The scanner that amendment 1 meant for these cases: its commit, and the files built from it, in the order of FILE_KEYS.
PREREGISTERED = re.compile(r"^> Preregistered: commit `([0-9a-f]{40})`((?:[^\n]|\n> )*)", re.M)
FILE_KEYS = ("cigua_sha256", "plugin_agent_config_scanner_sha256", "plugin_pickle_scanner_sha256")
# The columns, each with the name of its run folder and what its files' names end in.
RULES_RUN, PREREGISTERED_RUN = "rules", "rules-preregistered"
WAITS = 3
JUDGE_FROZEN = "hack/eval/skill-judge/FROZEN.md"


def note(protocol: str, form: re.Pattern, what: str) -> tuple[str, str]:
    """The two groups of the one note of this form in the protocol's section on the sealed run."""
    with open(protocol, encoding="utf-8") as f:
        parts = re.split(r"^(?=## )", f.read(), flags=re.M)
    found = [m for p in parts if p.startswith(SECTION) for m in form.findall(p)]
    if len(found) != 1:
        raise SystemExit(f"the section \"{SECTION[3:]}\" of {protocol} holds {len(found)} filled {what} lines and needs one: nothing was opened")
    return found[0]


def frozen_line(protocol: str) -> tuple[str, str]:
    """(commit, SHA-256 of the rules) of the frozen line."""
    return note(protocol, FROZEN, "frozen")


def preregistered(protocol: str, facts: dict[str, str]) -> None:
    """Stops unless these are the files that the preregistered line names."""
    commit, rest = note(protocol, PREREGISTERED, "preregistered")
    hashes = re.findall(r"`([0-9a-f]{64})`", rest)
    if len(hashes) != len(FILE_KEYS):
        raise SystemExit(f"the preregistered line names {len(hashes)} hashes and needs {len(FILE_KEYS)}: nothing was opened")
    want = {"cigua_commit": commit, **dict(zip(FILE_KEYS, hashes))}
    if (bad := judge.frozen_mismatches(want, facts, tuple(want))):
        raise SystemExit("--preregistered is not the scanner of the preregistered line, so nothing was opened:\n  " + "\n  ".join(bad))


def rules_sha256(rules: str) -> str:
    """The SHA-256 of the skill check's rules: rules/*.go without tests, sorted by name and joined."""
    h = hashlib.sha256()
    for name in sorted(n for n in os.listdir(rules) if n.endswith(".go") and not n.endswith("_test.go")):
        with open(os.path.join(rules, name), "rb") as f:
            h.update(f.read())
    return h.hexdigest()


def git_blob(path: str) -> str:
    with open(path, "rb") as f:
        data = f.read()
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def interfaces() -> list[str]:
    return [name for _, name in socket.if_nameindex() if name != "lo"]


def started(out: str, source: str) -> list[str]:
    """The marks of a scoring that was started: in the output folder, and beside the source for another output folder."""
    return [os.path.join(out, "scoring-started.json"), source.rstrip("/") + ".scoring-started"]


def judge_frozen(commit: str, facts: dict[str, str]) -> None:
    """Stops unless the judge's FROZEN.md, as committed at commit, names the program and the plugins of this run."""
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise SystemExit("--judge-frozen takes the 40-character ID of the commit that holds FROZEN.md: nothing was opened")
    p = subprocess.run(["git", "-C", REPO, "show", f"{commit}:{JUDGE_FROZEN}"], capture_output=True, text=True)
    if p.returncode != 0:
        raise SystemExit(f"{commit} holds no {JUDGE_FROZEN}: the judge is not frozen, and nothing was opened")
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "FROZEN.md")
        with open(path, "w", encoding="utf-8") as f:
            f.write(p.stdout)
        want = judge.parse_frozen(path)
    if (bad := judge.frozen_mismatches(want, facts, judge.BINARY_KEYS)):
        raise SystemExit(f"the judge's FROZEN.md at {commit} names other files, so nothing was opened:\n  " + "\n  ".join(bad))


def guard(cigua: str, first: str, judge_commit: str) -> None:
    """Every refusal of the sealed run that needs nothing of the sealed set."""
    commit, rules = frozen_line(PROTOCOL)
    facts = judge.binary_facts(cigua)
    built = facts["cigua_commit"]
    if built != commit:
        raise SystemExit(f"{cigua} was built from {built} and the protocol froze {commit}: nothing was opened")
    if (have := rules_sha256(RULES)) != rules:
        raise SystemExit(f"the rules of this checkout have SHA-256 {have} and the protocol froze {rules}: nothing was opened")
    judge_frozen(judge_commit, facts)
    preregistered(PROTOCOL, judge.binary_facts(first))
    if (done := glob.glob(RESULTS)):
        raise SystemExit(f"a result of the sealed run is committed ({os.path.basename(done[0])}): it is scored once")
    if (nets := interfaces()):
        raise SystemExit(f"the sealed run has no network, and this process has {', '.join(nets)}: nothing was opened")


def cases_root(top: str) -> str:
    """The one folder of an unpacked archive that holds case_* folders."""
    roots = []
    for here, dirs, _ in os.walk(top):
        if any(d.startswith("case_") for d in dirs):
            roots.append(here)
            dirs[:] = []
    if len(roots) != 1:
        raise SystemExit(f"the archive has {len(roots)} folders with cases and one was expected: nothing was scored")
    return roots[0]


def rows(path: str) -> list[list[str]]:
    with open(path, encoding="utf-8") as f:
        return [line.rstrip("\n").split("\t") for line in f][1:]


def stage(out: str, source: str, sealed: bool) -> dict:
    """Lists the file names (amendment 3), then stages the cases as the judge's protocol does."""
    if os.path.exists(out):
        raise SystemExit(f"{out} exists and holds no staged set: an opening that was cut off is not repeated here, and nothing was scored")
    os.makedirs(out)
    if sealed:
        if judge.file_sha256(source) != ARCHIVE_SHA256:
            raise SystemExit(f"{source} is not the archive of amendment 1: it was not unpacked")
        unpacked = out + ".unpacked"  # beside OUT: a staged set never holds its source
        with zipfile.ZipFile(source) as z:
            z.extractall(unpacked)
        source = cases_root(unpacked)
    lists = os.path.join(out, "labelfiles")
    listing = {"labelfiles": labelfiles.check(source, lists), "stage": judge.stage(source, out, allow_sealed=sealed)}
    # The two protocols name the same label files; what only one of them takes out (a link, a folder) is for a person.
    ours = {(c, p) for c, p in rows(os.path.join(lists, "removed_files.tsv"))}
    theirs = {(r[0], r[1].encode("unicode_escape").decode("ascii")) for r in rows(os.path.join(out, "removed_files.tsv"))}
    listing["taken_out_by_one_protocol_only"] = len(ours ^ theirs)
    with open(os.path.join(out, "listing.json"), "w", encoding="utf-8") as f:
        json.dump(listing, f, indent=2)
    return listing


def waits(out: str, names_reviewed: str | None, content_reviewed: str | None) -> list[str]:
    """What a person has to read before the scan; releases the files held back once their list was read."""
    marker = judge.stage_marker(out)
    with open(os.path.join(out, "listing.json"), encoding="utf-8") as f:
        differ = json.load(f)["taken_out_by_one_protocol_only"]
    if differ:
        raise SystemExit(f"{differ} names are taken out by one of the two protocols and not by the other "
                         f"({out}/removed_files.tsv, {out}/labelfiles/removed_files.tsv): the maintainer decides, and nothing was scored")
    wait = []
    if marker["names_to_review"] and names_reviewed != marker["review_names_sha256"]:
        wait.append(f"{marker['names_to_review']} names in {out}/review_names.tsv: --names-reviewed {marker['review_names_sha256']}")
    if marker["files_held"] and not os.path.exists(os.path.join(out, "released.json")):
        if content_reviewed == marker["review_content_sha256"]:
            judge.release(out, content_reviewed)
        else:
            wait.append(f"{marker['files_held']} files in {out}/review_content.tsv: --content-reviewed {marker['review_content_sha256']}")
    return wait


def findings(raw: str, out: str) -> None:
    """The scan's output as score.py's findings file: exit 0 and 1 are answers and anything else is none."""
    with open(raw, encoding="utf-8") as f, open(out, "w", encoding="utf-8") as g:
        for r in map(json.loads, f):
            found = [x for x in map(score.finding_of, r.get("stdout", "").splitlines()) if x]
            print(json.dumps({"id": r["case"], "code": r["code"], "findings": found if r["code"] in (0, 1) else None}), file=g)


def official(script: str, truth: str, predictions: str, ids: str, mine: dict) -> None:
    """Stops unless the dataset's own script gives the same numbers."""
    p = subprocess.run([sys.executable, "-I", script, "--ground-truth", truth, "--predictions", predictions, "--targets", ids],
                       capture_output=True, text=True)
    if p.returncode != 0:
        raise SystemExit(f"the dataset's script failed ({p.returncode}): {p.stderr.strip()[:300]}")
    theirs = json.loads(p.stdout)
    if theirs["confusion"] != mine["confusion"] or any(abs(theirs[k] - mine[k]) > 1e-9 for k in ("macro_f1", "accuracy", "malicious_recall")):
        raise SystemExit(f"the dataset's script gives other numbers than score.py: {json.dumps(theirs)}")


def intervals(truth: dict[str, str], preds: dict[str, str], samples: int = 2000) -> dict:
    """Wilson 95% intervals of the accuracy and of each class's recall, and a percentile bootstrap over cases of the macro F1."""
    pairs = [(t, preds[i]) for i, t in truth.items() if preds.get(i) in score.LABELS]
    rng = random.Random(1)
    f1 = sorted(score.metrics(dict(enumerate(t for t, _ in s)), dict(enumerate(p for _, p in s)))["macro_f1"]
                for s in (rng.choices(pairs, k=len(pairs)) for _ in range(samples))) if pairs else [0.0]
    recall = {c: tables.wilson(sum(t == p == c for t, p in pairs), sum(t == c for t, _ in pairs)) for c in score.LABELS}
    return {"accuracy": tables.wilson(sum(t == p for t, p in pairs), len(pairs)), "recall": recall,
            "macro_f1": [f1[int(0.025 * len(f1))], f1[min(len(f1) - 1, int(0.975 * len(f1)))]]}


def scan(out: str, cigua: str, name: str, jobs: int, names_reviewed: str | None) -> dict:
    """One column's scan of the staged set; the facts of the program that made it."""
    os.environ["XDG_CACHE_HOME"] = os.path.join(out, "cache", name)  # no feed or plug-in that this machine or the other program cached
    return judge.run_cases(cigua, out, "rules", [], jobs=jobs, name=name, names_reviewed=names_reviewed)["cigua"]


def scored(out: str, name: str, ids: list[str], truth: dict[str, str]) -> tuple[dict, dict[str, str], str]:
    """(numbers, predictions, their file) of one column."""
    end = name.removeprefix(RULES_RUN) + ".jsonl"
    found, path = os.path.join(out, "findings" + end), os.path.join(out, "predictions" + end)
    findings(os.path.join(out, "runs", name, "raw.jsonl"), found)
    counts = score.predict(found, path, ids)
    preds = score.load_predictions(path)
    return {"predicted": counts, "metrics": score.metrics(truth, preds), "intervals": intervals(truth, preds)}, preds, path


def paired(truth: dict[str, str], new: dict[str, str], old: dict[str, str]) -> dict:
    """On the same cases: how many only one of the two scanners puts in the right class, with an exact McNemar test."""
    a = sum(new.get(i) == t != old.get(i) for i, t in truth.items())
    b = sum(old.get(i) == t != new.get(i) for i, t in truth.items())
    return {"right_by_rules_only": a, "right_by_preregistered_only": b, "mcnemar_p": tables.mcnemar(a, b)}


def run(a: argparse.Namespace) -> int:
    sealed = a.mode == "sealed"
    a.out, a.cigua, a.source, a.ids, a.truth, a.official = map(os.path.abspath, (a.out, a.cigua, a.source, a.ids, a.truth, a.official))
    a.preregistered = a.preregistered and os.path.abspath(a.preregistered)
    marks = started(a.out, a.source) if sealed else started(a.out, a.source)[:1]
    if any(map(os.path.exists, marks)):
        raise SystemExit("a scoring was started before: it is not repeated, and one that was cut off is reported as cut off")
    if sealed:
        guard(a.cigua, a.preregistered, a.judge_frozen)
    else:
        facts = judge.binary_facts(a.cigua)
        if facts["cigua_commit"] != a.commit:
            raise SystemExit(f"{a.cigua} was built from {facts['cigua_commit']}, not from {a.commit}")
        if a.judge_frozen:
            judge_frozen(a.judge_frozen, facts)
    with open(a.official, "rb") as f:
        if not score.official_ok(f.read()):
            raise SystemExit(f"{a.official} is not the pinned evaluate_predictions.py")
    ids = score.read_ids(a.ids)
    if sealed and len(set(ids)) != CASES:
        raise SystemExit(f"{a.ids} has {len(set(ids))} IDs, not {CASES}")
    if not sealed and score.ids_hash(ids) != score.DEV_IDS_SHA256:
        raise SystemExit(f"{a.ids} does not hold the development IDs")
    if sealed and git_blob(a.truth) != TRUTH_BLOB:
        raise SystemExit(f"{a.truth} is not the label file of the pinned commit")
    if not os.path.exists(os.path.join(a.out, "stage.json")):
        print(json.dumps(stage(a.out, a.source, sealed)))
    if [os.path.basename(c) for c in judge.case_dirs(a.out)] != sorted(ids):
        raise SystemExit("the staged cases are not those of the ID file: nothing was scored")
    if (wait := waits(a.out, a.names_reviewed, a.content_reviewed)):
        print("a person reads these lists first; then the same command with:\n  " + "\n  ".join(wait))
        return WAITS

    os.chdir(a.out)  # no .cigua folder of the working directory
    for mark in marks:
        with open(mark, "x", encoding="utf-8") as f:
            json.dump(judge.binary_facts(a.cigua), f, indent=2)
    programs = {RULES_RUN: a.cigua} | ({PREREGISTERED_RUN: a.preregistered} if a.preregistered else {})
    facts = {name: scan(a.out, program, name, a.jobs, a.names_reviewed) for name, program in programs.items()}
    keep = set(ids)
    truth = {i: c for i, c in score.load_truth(a.truth).items() if i in keep}
    columns = {name: scored(a.out, name, ids, truth) for name in programs}
    result = {"mode": a.mode, "columns": {name: {"cigua": facts[name], **numbers} for name, (numbers, _, _) in columns.items()}}
    if a.preregistered:
        result["paired"] = paired(truth, columns[RULES_RUN][1], columns[PREREGISTERED_RUN][1])
    with open(os.path.join(a.out, "result.json"), "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2)
    print(json.dumps(result, indent=2))
    for numbers, _, path in columns.values():
        official(a.official, a.truth, path, a.ids, numbers["metrics"])
    if sealed:
        return 0
    code = 0
    for name, want in ((RULES_RUN, a.expect), (PREREGISTERED_RUN, a.expect_preregistered)):
        if name in columns and want is not None and round(f1 := columns[name][0]["metrics"]["macro_f1"], 3) != want:
            print(f"{name}: macro F1 {f1:.4f} is not the recorded {want}")
            code = 1
    return code


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="mode", required=True)
    for mode in ("sealed", "dev"):
        s = sub.add_parser(mode)
        s.add_argument("out")
        for flag in ("--cigua", "--source", "--ids", "--truth", "--official"):
            s.add_argument(flag, required=True)
        s.add_argument("--preregistered", metavar="BIN0", required=mode == "sealed", help="the scanner that amendment 1 meant for these cases")
        s.add_argument("--judge-frozen", metavar="COMMIT", required=mode == "sealed", help="the commit that holds the judge's FROZEN.md")
        s.add_argument("--names-reviewed", metavar="SHA256", help="the SHA-256 of review_names.tsv, once a person has read it")
        s.add_argument("--content-reviewed", metavar="SHA256", help="the SHA-256 of review_content.tsv, once a person has read it")
        s.add_argument("--jobs", type=int, default=2)
        if mode == "dev":
            s.add_argument("--commit", required=True, help="the commit that BIN has to be built from")
            s.add_argument("--expect", type=float, help="that macro F1, to three places; without it the number is new and is not compared")
            s.add_argument("--expect-preregistered", type=float, help="the macro F1 recorded for BIN0")
    return run(ap.parse_args(argv))


if __name__ == "__main__":
    sys.exit(main())
