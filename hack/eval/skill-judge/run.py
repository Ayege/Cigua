#!/usr/bin/env python3
"""The harness of PROTOCOL.md: runs the built cigua binary over case folders, with and without the LLM judge.

    python3 -I run.py stage SRC OUT [--limit N]
    python3 -I run.py estimate --cigua BIN OUT [--rules-run OUT/runs/rules/raw.jsonl] [-- EXTRA...]
    python3 -I run.py run --cigua BIN OUT --mode rules|judge [--dry-run] [--budget-usd X --ledger FILE] [--frozen FROZEN.md] [--jobs N] [-- EXTRA...]

stage copies each case folder of SRC (one folder per case) into OUT/cases/CASE,
leaving out every label-like file and every link, lists the file names of each
case (OUT/file_names.tsv, names and sizes only) and the files it left out
(OUT/removed_files.tsv). cigua is run on those copies and nothing else: a path
that is not a real folder inside OUT/cases is refused, so a file beside the
cases (the dataset's ground_truth_dev.json) cannot reach a prompt.

estimate prices the worst case from file sizes alone (cigua skill
judge-estimate: no key, no request); with --rules-run it also leaves out the
skills that the rules already flag at critical severity, which the judge skips.

run runs `cigua scan -format json` on every staged case. Mode judge adds
--judge claude with a spending cap and a ledger shared by all the runs;
--dry-run points it at a fake server on this machine with a made-up key, so
nothing leaves it. EXTRA arguments are passed to cigua as they are.

No metrics are computed here: predictions and Macro F1 come from the script of
the skills-r2 branch, which reads OUT/runs/MODE/raw.jsonl (README.md).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import http.server
import json
import os
import re
import shutil
import subprocess
import sys
import threading

# A file whose name looks like a label. Compared in lower case on the file's
# own name; ANSWER is only at the top of a case folder. PROTOCOL.md, Amendment 1.
LABEL_PREFIX = ("_verdict",)
LABEL_PARTS = ("ground_truth", "groundtruth", "label")
ANSWER_STEMS = ("verdict", "answer", "expected", "result")
DUMMY_KEY = "sk-ant-dry-run-not-a-key"
FROZEN_LINE = re.compile(r"prompt_sha256:\s*`?([0-9a-f]{64})`?")


def label_name(name: str) -> str:
    """Why a file or folder of this name is taken out of a case's copy, or "" if it stays."""
    name = name.lower()
    if name.startswith(LABEL_PREFIX):
        return "_VERDICT*"
    if any(p in name for p in LABEL_PARTS):
        return "*GROUND_TRUTH* or *label*"
    return ""


def label_like(rel: str) -> str:
    """Why a file of a case folder is taken out of its copy, or "" if it stays. rel uses slashes."""
    name = rel.rsplit("/", 1)[-1]
    if "/" not in rel and name.lower().split(".", 1)[0] in ANSWER_STEMS:
        return "top-level answer file"
    return label_name(name)


def inside(path: str, root: str) -> bool:
    path, root = os.path.realpath(path), os.path.realpath(root)
    return path == root or path.startswith(root + os.sep)


def stage(src: str, out: str, limit: int | None = None, allow_sealed: bool = False) -> dict:
    """Copy the case folders of src into out/cases, without label-like files or links."""
    src, out = os.path.abspath(src), os.path.abspath(out)
    if not allow_sealed and "sealed" in os.path.realpath(src).split(os.sep):
        raise SystemExit("refusing a source inside a folder named sealed: the sealed set is scored once, on purpose (PROTOCOL.md); pass --sealed then")
    if inside(out, src) or inside(src, out):
        raise SystemExit("the output folder and the source must not hold one another")
    cases = sorted(d for d in os.listdir(src) if os.path.isdir(os.path.join(src, d)) and not os.path.islink(os.path.join(src, d)))
    if limit is not None:
        cases = cases[:limit]
    dest = os.path.join(out, "cases")
    if os.path.exists(dest):
        raise SystemExit(f"{dest} exists: a staged set is never reused or mixed")
    os.makedirs(dest)
    names, removed = [], []
    for case in cases:
        base = os.path.join(src, case)
        for here, dirs, files in os.walk(base, followlinks=False):
            dirs.sort()
            rel_dir = os.path.relpath(here, base).replace(os.sep, "/")
            for d in list(dirs):
                why = "link" if os.path.islink(os.path.join(here, d)) else label_name(d)
                if why:
                    dirs.remove(d)
                    removed.append((case, (d if rel_dir == "." else rel_dir + "/" + d), why + " (folder)"))
            os.makedirs(os.path.join(dest, case, "" if rel_dir == "." else rel_dir), exist_ok=True)
            for f in sorted(files):
                rel = f if rel_dir == "." else rel_dir + "/" + f
                p = os.path.join(here, f)
                why = "link" if os.path.islink(p) else label_like(rel)
                if why or not os.path.isfile(p):
                    removed.append((case, rel, why or "not a regular file"))
                    continue
                names.append((case, rel, os.path.getsize(p)))
                shutil.copyfile(p, os.path.join(dest, case, rel.replace("/", os.sep)))
    tsv(os.path.join(out, "file_names.tsv"), ("case", "file", "bytes"), names)
    tsv(os.path.join(out, "removed_files.tsv"), ("case", "file", "why"), removed)
    return {"cases": len(cases), "files": len(names), "removed": len(removed), "dir": dest}


def read_text(path: str) -> str:
    with open(path, encoding="utf-8") as f:
        return f.read()


def tsv(path: str, head: tuple, rows: list) -> None:
    with open(path, "w", encoding="utf-8", newline="") as f:
        f.write("\t".join(head) + "\n")
        for r in rows:
            f.write("\t".join(re.sub(r"[\t\r\n]", " ", str(c)) for c in r) + "\n")


def case_dirs(out: str) -> list[str]:
    """The staged case folders, each a real folder inside out/cases; anything else is refused."""
    root = os.path.join(os.path.abspath(out), "cases")
    found = []
    for name in sorted(os.listdir(root)):
        p = os.path.join(root, name)
        if os.path.islink(p) or not os.path.isdir(p) or not inside(p, root):
            raise SystemExit(f"{p} is not a case folder inside {root}: refused")
        found.append(p)
    return found


def env_for(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ)
    env.update(extra or {})
    return env


def redact(text: str, *secrets: str) -> str:
    for s in secrets:
        if s:
            text = text.replace(s, "[redacted]")
    return text


def estimate(cigua: str, out: str, rules_run: str | None, extra: list[str]) -> dict:
    cases = case_dirs(out)
    code, so, se = run_cigua([cigua, "skill", "judge-estimate", "-format", "json", *extra, *cases], env_for())
    if code != 0:
        raise SystemExit(f"judge-estimate failed ({code}): {se.strip()[:500]}")
    rep = json.loads(so)
    skills = rep["skills"]
    total = sum(s["worst_dollars"] for s in skills)
    result = {"skills": len(skills), "in_part": sum(s["judged_in_part"] for s in skills), "too_large": sum(s["too_large"] for s in skills),
              "worst_dollars_no_skip": round(total, 4), "prices": rep["prices"], "max_tokens": rep["max_tokens"], "max_input_tokens": rep["max_input_tokens"]}
    if rules_run:
        crit = critical_locations(rules_run)
        kept = [s for s in skills if not any(loc.startswith(s["dir"].rstrip("/") + "/") for loc in crit.get(s["path"], ()))]
        result.update(skills_skipped=len(skills) - len(kept), skills_judged=len(kept), worst_dollars_with_skip=round(sum(s["worst_dollars"] for s in kept), 4))
    return result


def ocsf_findings(stdout: str) -> list[dict]:
    """The OCSF finding lines of a scan's output; other lines (the gate's text) are not findings."""
    out = []
    for line in stdout.splitlines():
        if line.startswith("{"):
            try:
                out.append(json.loads(line))
            except ValueError:
                pass
    return out


def critical_locations(raw: str) -> dict[str, list[str]]:
    """Per scanned case folder, where the rules found a critical finding, from a rules run's raw.jsonl."""
    found: dict[str, list[str]] = {}
    with open(raw, encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            for fd in ocsf_findings(r["stdout"]):
                if fd.get("severity") == "Critical":
                    found.setdefault(r["path"], []).extend(x.get("uid", "").replace(os.sep, "/") for x in fd.get("resources", []))
    return found


def run_cigua(cmd: list[str], env: dict[str, str], timeout: int = 3600) -> tuple[int, str, str]:
    bin_dir = os.path.dirname(os.path.abspath(cmd[0]))
    env = dict(env, PATH=bin_dir + os.pathsep + env.get("PATH", ""))  # the scanner plugins sit beside the binary
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env, stdin=subprocess.DEVNULL, errors="replace")
    except subprocess.TimeoutExpired:
        return 124, "", f"timeout after {timeout}s"
    return p.returncode, p.stdout, p.stderr


class FakeServer:
    """A Messages API stand-in on this machine, for --dry-run: it keeps what it was sent and answers a fixed class."""

    def __init__(self, cls: str = "normal"):
        self.bodies: list[str] = []
        self.headers: list[dict] = []
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                n = int(self.headers.get("Content-Length", 0))
                outer.bodies.append(self.rfile.read(n).decode("utf-8", "replace"))
                outer.headers.append({k.lower(): v for k, v in self.headers.items()})
                verdict = json.dumps({"class": cls, "reasons": [] if cls == "normal" else ["dry run"], "files": []})
                body = json.dumps({"content": [{"type": "text", "text": verdict}], "stop_reason": "end_turn",
                                   "usage": {"input_tokens": 1000, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0, "output_tokens": 100}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):  # silence
                pass

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def frozen_sha(path: str) -> str:
    m = FROZEN_LINE.search(read_text(path))
    if not m:
        raise SystemExit(f"{path} holds no 'prompt_sha256: <64 hex>' line")
    return m.group(1)


def run_cases(cigua: str, out: str, mode: str, extra: list[str], jobs: int = 4, budget: float | None = None, ledger: str | None = None,
              dry_run: bool = False, frozen: str | None = None, dry_class: str = "normal", name: str | None = None,
              fake: "FakeServer | None" = None) -> dict:
    cases = case_dirs(out)
    name = name or ("dry-run" if dry_run else mode)
    runs = os.path.join(os.path.abspath(out), "runs", name)
    os.makedirs(runs, exist_ok=False)
    cmd_base = [cigua, "scan", "-format", "json"]
    env: dict[str, str] = {}
    own_fake = False
    secrets = [os.environ.get("ANTHROPIC_API_KEY", ""), os.environ.get("ANTHROPIC_AUTH_TOKEN", "")]
    if mode == "judge":
        if not budget or budget <= 0:
            raise SystemExit("mode judge needs --budget-usd above 0")
        ledger = ledger or os.path.join(runs, "ledger.jsonl")
        cmd_base += ["-judge", "claude", "-judge-budget-usd", str(budget), "-judge-ledger", ledger]
        if dry_run:
            own_fake = fake is None
            fake = fake or FakeServer(dry_class)
            cmd_base += ["-judge-url", fake.url]
            env = {"ANTHROPIC_API_KEY": DUMMY_KEY, "ANTHROPIC_AUTH_TOKEN": ""}
            secrets = [DUMMY_KEY]
        elif not (os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN")):
            raise SystemExit("no ANTHROPIC_API_KEY or ANTHROPIC_AUTH_TOKEN in the environment (read there only, never printed)")
    want = frozen_sha(frozen) if frozen else None
    stop = threading.Event()
    mismatch: list[str] = []

    def one(case: str) -> dict:
        if stop.is_set():
            return {"case": os.path.basename(case), "path": case, "code": None, "skipped": "run stopped"}
        report = os.path.join(runs, os.path.basename(case) + ".report.json")
        cmd = cmd_base + (["-judge-report", report] if mode == "judge" else []) + extra + [case]
        code, so, se = run_cigua(cmd, env_for(env))
        rec = {"case": os.path.basename(case), "path": case, "code": code, "stdout": redact(so, *secrets), "stderr": redact(se, *secrets)}
        if mode == "judge" and os.path.exists(report):
            sha = json.loads(read_text(report)).get("prompt_sha256")
            rec["prompt_sha256"] = sha
            if want and sha != want:
                mismatch.append(sha or "")
                stop.set()
        return rec

    try:
        with concurrent.futures.ThreadPoolExecutor(max(1, jobs)) as pool, open(os.path.join(runs, "raw.jsonl"), "w", encoding="utf-8") as raw:
            for rec in pool.map(one, cases):
                raw.write(json.dumps(rec) + "\n")
    finally:
        if fake and own_fake:
            fake.close()
    summary = summarize(runs, len(cases))
    summary.update(mode=mode, dry_run=dry_run, scored=not dry_run and not mismatch, requests_seen_by_fake=len(fake.bodies) if fake else None)
    if mismatch:
        summary["error"] = f"the system prompt's SHA-256 ({mismatch[0]}) differs from {frozen}: this run is not scored"
    elif frozen:
        summary["prompt_sha256"] = want
    with open(os.path.join(runs, "summary.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    return summary


def summarize(runs: str, n: int) -> dict:
    status: dict[str, int] = {}
    classes: dict[str, int] = {}
    total = {"requests": 0, "input": 0, "cache_write": 0, "cache_read": 0, "output": 0, "dollars": 0.0, "stopped_by_the_cap": 0}
    committed = 0.0
    for fn in sorted(os.listdir(runs)):
        if not fn.endswith(".report.json"):
            continue
        r = json.loads(read_text(os.path.join(runs, fn)))
        total["requests"] += r["requests"]
        total["dollars"] += r["dollars"]
        total["stopped_by_the_cap"] += r["requests_stopped_by_the_cap"]
        for k in ("input", "cache_write", "cache_read", "output"):
            total[k] += r["tokens"][k]
        committed = max(committed, r["ledger_committed_dollars"])
        for s in r["skills"]:
            status[s["status"]] = status.get(s["status"], 0) + 1
            if s["status"] == "judged":
                key = s["class"] + (" (in part)" if s["judged_in_part"] else "")
                classes[key] = classes.get(key, 0) + 1
    total["dollars"] = round(total["dollars"], 6)
    return {"cases": n, "skills_by_status": status, "judged_by_class": classes, "spent": total, "ledger_committed_dollars": committed}


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    extra: list[str] = []
    if "--" in argv:
        i = argv.index("--")
        argv, extra = argv[:i], argv[i + 1:]
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("stage")
    s.add_argument("src")
    s.add_argument("out")
    s.add_argument("--limit", type=int)
    s.add_argument("--sealed", action="store_true", help="allow a source inside a folder named sealed (the one scored run only)")
    e = sub.add_parser("estimate")
    e.add_argument("out")
    e.add_argument("--cigua", required=True)
    e.add_argument("--rules-run", help="raw.jsonl of a rules run: leave out the skills that the judge would skip")
    r = sub.add_parser("run")
    r.add_argument("out")
    r.add_argument("--cigua", required=True)
    r.add_argument("--mode", choices=("rules", "judge"), required=True)
    r.add_argument("--jobs", type=int, default=4)
    r.add_argument("--budget-usd", type=float)
    r.add_argument("--ledger")
    r.add_argument("--dry-run", action="store_true")
    r.add_argument("--dry-class", default="normal", choices=("normal", "suspicious", "malicious"))
    r.add_argument("--frozen", help="FROZEN.md: stop and mark the run unscored if the system prompt's SHA-256 differs")
    r.add_argument("--name", help="name of the run folder under OUT/runs (default: the mode, or dry-run)")
    a = ap.parse_args(argv)
    if a.cmd == "stage":
        print(json.dumps(stage(a.src, a.out, a.limit, a.sealed)))
    elif a.cmd == "estimate":
        print(json.dumps(estimate(a.cigua, a.out, a.rules_run, extra), indent=2))
    else:
        res = run_cases(a.cigua, a.out, a.mode, extra, a.jobs, a.budget_usd, a.ledger, a.dry_run, a.frozen, a.dry_class, a.name)
        print(json.dumps(res, indent=2))
        return 1 if res.get("error") else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
