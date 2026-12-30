#!/usr/bin/env python3
"""Scores Cigua's skill check on SkillTrustBench's three classes (stdlib only).

    python3 -I score.py scan CASES-DIR FINDINGS.jsonl --cigua BIN [--jobs N] [--ids FILE]
    python3 -I score.py from-run RAW.jsonl FINDINGS.jsonl [--full FILE]
    python3 -I score.py predict FINDINGS.jsonl PREDICTIONS.jsonl --ids FILE
    python3 -I score.py metrics GROUND-TRUTH.json PREDICTIONS.jsonl [--ids FILE]
    python3 -I score.py official DEST        # the dataset's own evaluate_predictions.py, checked by its SHA-256

`scan` runs `cigua scan -format json` on each directory `case_*` of CASES-DIR and keeps what it
reports (detection, severity, message) and the exit code. Nothing in a case is run. `predict`
maps the findings to normal, suspicious or malicious (the table CLASS_RULES below) and writes the
file of the leaderboard: one line {"id": "case_xxxxx", "prediction": "..."} for each ID of the
ID file, in its order. `metrics` computes the leaderboard's numbers: accuracy, macro F1 and the
precision, recall and F1 of each class, and malicious recall. `official` fetches the
dataset's own scoring script at the commit amendment 1 names and writes it to DEST only if its
SHA-256 is the one recorded there; the tests compare `metrics` with it.

The cases of the dataset (CC BY-NC-SA 4.0) are never committed, and neither is its script; only
this script, the IDs' hash and the scores are.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import subprocess
import sys

# The dataset's scoring script at the commit of amendment 1, and its SHA-256 (its git blob is 8297eff9).
OFFICIAL_URL = ("https://huggingface.co/datasets/cuhk-zhuque/SkillTrustBench/resolve/"
                "ef338a55117c6039de7f408c24b3f05eedf0a6e3/tools/scanner_benchmark/evaluate_predictions.py")
OFFICIAL_SHA256 = "2ed77861eb0934d4d030dd9bc4e3a4e25e3144ecc1a55efce01f4ea0fac3c244"
# The SHA-256 of the 4,964 development IDs (v1.0 without the 556 of the v1.1 subset), sorted, one a line.
DEV_IDS_SHA256 = "f1c2a56aefff0f82aab82823fe86607efdbdbadef4da918b04ac2344bdbabbf5"

LABELS = ("normal", "suspicious", "malicious")
ORDER = {label: i for i, label in enumerate(LABELS)}
ERROR = "scan_error"

# How a finding maps to a class, as amendment 1 of ../malskillbench/PROTOCOL.md says: a finding of high
# or critical severity makes a skill malicious; a defined set of medium and low findings makes it
# suspicious; nothing makes it normal. The first rule that matches a finding decides its class; a skill
# has the highest class of its findings. A rule is (detection ID, severities, message pattern, class);
# None matches any. A finding that no rule matches is mapped by its severity (SEVERITY_CLASS): high
# and critical are malicious and every other finding is normal, so a medium or low finding that is not
# on the list below says nothing about the class. A detection ID that does not exist yet, such as the
# one of an optional judge, is mapped by a line here and no code change: its malicious verdict to
# malicious, its suspicious one to suspicious.
CLASS_RULES: list[tuple[str | None, tuple[str, ...] | None, str | None, str]] = [
    # The optional judge (backlog/skill-judge): malicious, suspicious, and not judged. Amendment 1 puts a
    # high or critical finding of any detection in malicious, so the lines of the two lesser verdicts are
    # for medium and low only.
    ("CG-SC-012", None, None, "malicious"),
    ("CG-SC-013", ("medium", "low"), None, "suspicious"),
    ("CG-SC-014", ("medium", "low"), None, "normal"),
    # A secret in the text is a risky habit and not an attack; one of high severity is still a high finding.
    ("CG-SC-005", ("medium", "low"), None, "suspicious"),
    # The insecure habits of the class, at medium.
    ("CG-SC-006", ("medium",), r"unrestricted tool access|writable by every user|does not ask|without TLS or from a bare address", "suspicious"),
]
SEVERITY_CLASS = {"critical": "malicious", "high": "malicious"}


def classify(findings: list[list[str]]) -> str:
    """The class of a skill from its findings, each [detection ID, severity, message]."""
    best = "normal"
    for det, sev, msg in findings:
        cls = SEVERITY_CLASS.get(sev.lower(), "normal")
        for rule_det, rule_sev, rule_msg, rule_cls in CLASS_RULES:
            if rule_det not in (None, det) or (rule_sev is not None and sev.lower() not in rule_sev):
                continue
            if rule_msg is not None and not re.search(rule_msg, msg):
                continue
            cls = rule_cls
            break
        if ORDER[cls] > ORDER[best]:
            best = cls
    return best


def read_findings(path: str) -> dict[str, dict]:
    with open(path, encoding="utf-8") as f:
        return {j["id"]: j for j in map(json.loads, f)}


def read_ids(path: str) -> list[str]:
    """The IDs of a file, one on each line; a line may be a path, of which the last part counts."""
    ids = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                ids.append(os.path.basename(line.rstrip("/")))
    return ids


def finding_of(line: str) -> list[str] | None:
    if not line.startswith("{"):
        return None
    f = json.loads(line)
    return [f["unmapped"]["cigua"].get("detection_id", ""), f.get("severity", "").lower(), f.get("message", "")[:200]]


def scan_one(binary: str, cases: str, case: str) -> dict:
    try:
        p = subprocess.run([binary, "scan", "-format", "json", os.path.join(cases, case)], capture_output=True, timeout=300)
    except (OSError, subprocess.TimeoutExpired) as e:
        return {"id": case, "code": str(e), "findings": None}
    found = [x for x in map(finding_of, p.stdout.decode(errors="replace").splitlines()) if x]
    # Exit 0 is a clean skill and 1 a failed gate; anything else is no answer.
    return {"id": case, "code": p.returncode, "findings": found if p.returncode in (0, 1) else None}


def scan(cases: str, out: str, binary: str, jobs: int, ids: list[str] | None) -> None:
    names = ids if ids is not None else sorted(n for n in os.listdir(cases) if n.startswith("case_"))
    with concurrent.futures.ThreadPoolExecutor(jobs) as ex, open(out, "w", encoding="utf-8") as f:
        for r in ex.map(lambda n: scan_one(binary, cases, n), names):
            print(json.dumps(r), file=f)


def from_run(raw: str, out: str, full: str = "") -> dict[str, int]:
    """Writes what predict reads from the raw.jsonl of a run of ../skill-judge/run.py, and to `full` the cases whose
    every skill the judge rated in full. The file written holds the model's words, so it stays with the samples."""
    seen: set[str] = set()
    complete, without = [], 0
    with open(raw, encoding="utf-8") as f, open(out, "w", encoding="utf-8") as to:
        for line in f:
            r = json.loads(line)
            case = r["case"]
            if case in seen:
                raise SystemExit("the run holds a case twice")
            seen.add(case)
            found = [x for x in map(finding_of, r.get("stdout", "").splitlines()) if x]
            answered = r.get("code") in (0, 1)
            without += not answered
            print(json.dumps({"id": case, "code": r.get("code"), "findings": found if answered else None}), file=to)
            report = os.path.join(os.path.dirname(raw), case + ".report.json")
            if answered and os.path.exists(report):
                with open(report, encoding="utf-8") as h:
                    rated = json.load(h)["skills"]
                if rated and all(s["status"] == "judged" and not s.get("judged_in_part") for s in rated):
                    complete.append(case)
    if full:
        with open(full, "w", encoding="utf-8") as f:
            f.writelines(c + "\n" for c in complete)
    return {"cases": len(seen), "without_an_answer": without, "judged_in_full": len(complete)}


def predict(findings: str, out: str, ids: list[str]) -> dict[str, int]:
    got = read_findings(findings)
    counts: dict[str, int] = {}
    with open(out, "w", encoding="utf-8") as f:
        for i in ids:  # exactly one line for each ID
            r = got.get(i)
            pred = ERROR if r is None or r.get("findings") is None else classify(r["findings"])
            counts[pred] = counts.get(pred, 0) + 1
            print(json.dumps({"id": i, "prediction": pred}), file=f)
    return counts


def load_truth(path: str) -> dict[str, str]:
    with open(path, encoding="utf-8") as f:
        return {c["id"]: c["judgment"] for c in json.load(f)["test_cases"]}


def load_predictions(path: str) -> dict[str, str]:
    preds = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                row = json.loads(line)
                p = str(row.get("prediction", "")).lower()
                preds[row["id"]] = p if p in LABELS else ERROR
    return preds


def official_ok(data: bytes) -> bool:
    return hashlib.sha256(data).hexdigest() == OFFICIAL_SHA256


def fetch_official(dest: str, get=None) -> None:
    """Writes the dataset's scoring script to dest, only if it is the pinned one. Nothing is run."""
    if get is None:
        import urllib.request
        get = lambda url: urllib.request.urlopen(url, timeout=60).read()  # noqa: E731
    data = get(OFFICIAL_URL)
    if not official_ok(data):
        raise SystemExit(f"the script at {OFFICIAL_URL} is not the pinned one: SHA-256 {hashlib.sha256(data).hexdigest()}")
    with open(dest, "wb") as f:
        f.write(data)


def ids_hash(ids: list[str]) -> str:
    return hashlib.sha256(("\n".join(sorted(ids)) + "\n").encode()).hexdigest()


def ratio(a: float, b: float) -> float:
    return a / b if b else 0.0


def metrics(truth: dict[str, str], preds: dict[str, str]) -> dict:
    """The leaderboard's numbers. Only a case with a prediction that is a class is counted."""
    covered = [i for i in truth if preds.get(i) in LABELS]
    conf = {g: {p: 0 for p in LABELS} for g in LABELS}
    for i in covered:
        conf[truth[i]][preds[i]] += 1
    per = {}
    for c in LABELS:
        tp = conf[c][c]
        fp = sum(conf[g][c] for g in LABELS if g != c)
        fn = sum(conf[c][p] for p in LABELS if p != c)
        pr, rc = ratio(tp, tp + fp), ratio(tp, tp + fn)
        per[c] = {"precision": pr, "recall": rc, "f1": ratio(2 * pr * rc, pr + rc), "support": sum(conf[c].values())}
    return {
        "covered": len(covered), "total": len(truth), "errors_or_missing": len(truth) - len(covered),
        "accuracy": ratio(sum(conf[c][c] for c in LABELS), len(covered)),
        "macro_f1": sum(per[c]["f1"] for c in LABELS) / len(LABELS),
        "malicious_recall": per["malicious"]["recall"], "per_label": per, "confusion": conf,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan")
    s.add_argument("cases")
    s.add_argument("out")
    s.add_argument("--cigua", required=True)
    s.add_argument("--jobs", type=int, default=6)
    s.add_argument("--ids")
    p = sub.add_parser("predict")
    p.add_argument("findings")
    p.add_argument("out")
    p.add_argument("--ids", required=True)
    r = sub.add_parser("from-run")
    r.add_argument("raw")
    r.add_argument("out")
    r.add_argument("--full", default="", help="write the cases that the judge rated in full to FILE")
    m = sub.add_parser("metrics")
    m.add_argument("truth")
    m.add_argument("predictions")
    m.add_argument("--ids")
    o = sub.add_parser("official")
    o.add_argument("dest")
    a = ap.parse_args()
    if a.cmd == "scan":
        scan(a.cases, a.out, a.cigua, a.jobs, read_ids(a.ids) if a.ids else None)
    elif a.cmd == "from-run":
        print(from_run(a.raw, a.out, a.full))
    elif a.cmd == "predict":
        print(predict(a.findings, a.out, read_ids(a.ids)))
    elif a.cmd == "official":
        fetch_official(a.dest)
    else:
        truth = load_truth(a.truth)
        if a.ids:
            keep = set(read_ids(a.ids))
            truth = {i: c for i, c in truth.items() if i in keep}
        print(json.dumps(metrics(truth, load_predictions(a.predictions)), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
