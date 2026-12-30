#!/usr/bin/env python3
"""The harness of PROTOCOL.md: runs the built cigua binary over case folders, with and without the LLM judge.

    python3 -I run.py stage SRC OUT [--limit N] [--sealed]
    python3 -I run.py check-labels SRC
    python3 -I run.py release OUT --reviewed SHA256
    python3 -I run.py estimate --cigua BIN OUT [--rules-run OUT/runs/rules/raw.jsonl] [-- EXTRA...]
    python3 -I run.py run --cigua BIN OUT --mode rules|judge [--dry-run] [--budget-usd X --ledger FILE] [--frozen FROZEN.md]
                          [--names-reviewed SHA256] [--jobs N] [-- EXTRA...]

stage copies each case folder of SRC (one folder per case) into OUT/cases/CASE,
leaving out the files that are label files by form (PROTOCOL.md, Amendment 2)
and every link, lists the other names that hold label, verdict or answer in
OUT/review_names.tsv (kept in the case; run needs --names-reviewed with the
SHA-256 of that file once a person has read it), holds back every JSON, YAML or
JSONL file that has a key label, verdict, class or answer with the value
normal, suspicious or malicious (PROTOCOL.md, Amendment 3): it is listed in
OUT/review_content.tsv, kept in OUT/held and not sent until `release` is given
the SHA-256 of that list. stage also writes OUT/stage.json (whether the source
was the sealed set, and the hashes of both lists). It lists the file names of each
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
nothing leaves it. EXTRA arguments are passed to cigua as they are. A judge run
(not a dry run) on a set staged with --sealed needs --frozen. With --frozen,
before the first request, the harness compares every setting that FROZEN.md
lists (model, effort, max_tokens, max_input_tokens, prices, prompt_sha256, the
cigua commit and the SHA-256 of cigua and its scanner plugins) with what the
binary reports, and refuses on a difference; each run's report.json is compared
again after it.

No metrics are computed here: predictions and Macro F1 come from the script of
the skills-r2 branch, which reads OUT/runs/MODE/raw.jsonl (README.md).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import http.server
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import urllib.parse

# What is taken out of a copy of a case (PROTOCOL.md, Amendment 2): names that
# are label files by form, compared in lower case. Any other name that holds
# one of REVIEW_WORDS stays in the case and goes to review_names.tsv.
LABEL_PREFIX = ("_verdict",)
LABEL_PARTS = ("ground_truth", "groundtruth")
LABEL_STEMS = ("label", "labels", "verdict", "answer", "answers")
LABEL_EXTS = (".json", ".txt", ".jsonl", ".csv", ".yaml", ".yml", "")
REVIEW_WORDS = ("label", "verdict", "answer")
DUMMY_KEY = "sk-ant-dry-run-not-a-key"

# A file that holds a label by its content (PROTOCOL.md, Amendment 3): a JSON,
# YAML or JSONL key that is label, verdict, class or answer with the value
# normal, suspicious or malicious, in any case. It is held back, listed, and
# not sent until a person has read the list.
CONTENT_KEYS = ("label", "verdict", "class", "answer")
CONTENT_VALUES = ("normal", "suspicious", "malicious")
CONTENT_EXTS = (".json", ".yaml", ".yml", ".jsonl")
CONTENT_LINE = re.compile(r"""(?ix)(?:^|[\s{,\[-])["']?(label|verdict|class|answer)["']?\s*:\s*["']?(normal|suspicious|malicious)["']?(?=\s*(?:[,}\]#]|$))""")
CONTENT_PARSE_MAX = 8 << 20  # a JSON file larger than this is read line by line only

# What FROZEN.md must list, one `key: value` line each (PROTOCOL.md, "Frozen
# before any scored run"). The scanner plugins are the two that the skill rules
# run through, found beside the cigua binary.
FROZEN_KEYS = ("model", "effort", "max_tokens", "max_input_tokens", "prices", "prompt_sha256", "cigua_commit", "cigua_sha256",
               "plugin_agent_config_scanner_sha256", "plugin_pickle_scanner_sha256")
PLUGIN_FILES = {"plugin_agent_config_scanner_sha256": "cigua-agent-config-scanner", "plugin_pickle_scanner_sha256": "cigua-pickle-scanner"}
JUDGE_FLAGS = ("judge-model", "judge-effort", "judge-max-tokens", "judge-max-input-tokens", "judge-prices")
# A frozen run passes no other argument to cigua than the judge's settings that
# FROZEN.md lists, and --judge-workers, which only sets how many skills are
# rated at once: --plugins, --policy-dir, --profile and the like change the
# findings that the prompt holds, which FROZEN.md does not list.
FROZEN_EXTRA_FLAGS = (*JUDGE_FLAGS, "judge-workers")
# --judge-url too, when it names this machine (PROTOCOL.md, Amendment 5): a run in a container with no network
# reaches the API through a relay on loopback, and the address changes nothing of what a request holds.
LOOPBACK = ("127.0.0.1", "localhost", "::1")


def on_this_machine(url: str) -> bool:
    if "@" in url or "\\" in url:
        return False
    try:
        u = urllib.parse.urlsplit(url)
        return u.scheme in ("http", "https") and u.hostname in LOOPBACK
    except ValueError:
        return False


def label_name(name: str, is_dir: bool = False) -> str:
    """Why a file or folder of this name is taken out of a case's copy, or "" if it stays."""
    name = name.lower()
    if name.startswith(LABEL_PREFIX):
        return "_VERDICT*"
    if any(p in name for p in LABEL_PARTS):
        return "*GROUND_TRUTH*"
    if not is_dir:
        stem, ext = os.path.splitext(name)
        if stem in LABEL_STEMS and ext in LABEL_EXTS:
            return "label file by form"
    return ""


def label_like(rel: str) -> str:
    """Why a file of a case folder is taken out of its copy, or "" if it stays. rel uses slashes."""
    return label_name(rel.rsplit("/", 1)[-1])


def review_word(name: str) -> str:
    """The word that puts a name on the list for a person to read, or ""."""
    name = name.lower()
    return next((w for w in REVIEW_WORDS if w in name), "")


def inside(path: str, root: str) -> bool:
    path, root = os.path.realpath(path), os.path.realpath(root)
    return path == root or path.startswith(root + os.sep)


def file_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def walk_label(o) -> tuple[str, str] | None:
    """The first key of a parsed JSON value that is a label key with a class name as its value."""
    if isinstance(o, dict):
        for k, v in o.items():
            if isinstance(k, str) and k.strip().lower() in CONTENT_KEYS and isinstance(v, str) and v.strip().lower() in CONTENT_VALUES:
                return k.strip(), v.strip()
        for v in o.values():
            if (hit := walk_label(v)):
                return hit
    elif isinstance(o, list):
        for v in o:
            if (hit := walk_label(v)):
                return hit
    return None


def label_content(path: str) -> tuple[str, str] | None:
    """(key, value) if a JSON, YAML or JSONL file has a label key with the value normal, suspicious or malicious (any case), else None.

    The text is searched line by line whatever its size, and a JSON file that is small enough is parsed as well, so that
    an escaped key ("l\\u0061bel") is found too.
    """
    if os.path.splitext(path)[1].lower() not in CONTENT_EXTS:
        return None
    try:
        size = os.path.getsize(path)
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                if (m := CONTENT_LINE.search(line)):
                    return m.group(1).lower(), m.group(2).lower()
        if size <= CONTENT_PARSE_MAX:
            text = read_text_lossy(path)
            for doc in ([text] if not path.lower().endswith(".jsonl") else text.splitlines()):
                try:
                    hit = walk_label(json.loads(doc))
                except ValueError:
                    continue
                if hit:
                    return hit[0].lower(), hit[1].lower()
    except OSError:
        return None
    return None


def read_text_lossy(path: str) -> str:
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read()


def case_files(base: str):
    """(relative path with slashes, real path) of every regular file of a case folder, without entering or listing a link."""
    for here, dirs, files in os.walk(base, followlinks=False):
        dirs[:] = sorted(d for d in dirs if not os.path.islink(os.path.join(here, d)))
        rel_dir = os.path.relpath(here, base).replace(os.sep, "/")
        for f in sorted(files):
            p = os.path.join(here, f)
            if os.path.isfile(p) and not os.path.islink(p):
                yield (f if rel_dir == "." else rel_dir + "/" + f), p


def check_labels(src: str, allow_sealed: bool = False) -> dict:
    """Lists, for a layout of case folders, the files that hold a label by content (label_content). Reads, copies nothing."""
    src = os.path.abspath(src)
    refuse_sealed(src, allow_sealed)
    cases = [d for d in sorted(os.listdir(src)) if os.path.isdir(os.path.join(src, d)) and not os.path.islink(os.path.join(src, d))]
    rows, checked = [], 0
    for case in cases:
        for rel, p in case_files(os.path.join(src, case)):
            if label_name(rel.rsplit("/", 1)[-1]):
                continue  # taken out by name before any run
            checked += os.path.splitext(rel)[1].lower() in CONTENT_EXTS
            if (hit := label_content(p)):
                rows.append((case, rel, hit[0], hit[1]))
    return {"cases": len(cases), "files_checked": checked, "listed": len(rows), "cases_with_a_listed_file": len({r[0] for r in rows}), "rows": rows}


def refuse_sealed(src: str, allow_sealed: bool) -> None:
    if not allow_sealed and "sealed" in os.path.realpath(src).split(os.sep):
        raise SystemExit("refusing a source inside a folder named sealed: the sealed set is scored once, on purpose (PROTOCOL.md); pass --sealed then")


def stage(src: str, out: str, limit: int | None = None, allow_sealed: bool = False) -> dict:
    """Copy the case folders of src into out/cases, without label files by form or links; hold back label files by content."""
    src, out = os.path.abspath(src), os.path.abspath(out)
    refuse_sealed(src, allow_sealed)
    if inside(out, src) or inside(src, out):
        raise SystemExit("the output folder and the source must not hold one another")
    cases = sorted(d for d in os.listdir(src) if os.path.isdir(os.path.join(src, d)) and not os.path.islink(os.path.join(src, d)))
    if limit is not None:
        cases = cases[:limit]
    dest = os.path.join(out, "cases")
    if os.path.exists(dest):
        raise SystemExit(f"{dest} exists: a staged set is never reused or mixed")
    os.makedirs(dest)
    held_dir = os.path.join(out, "held")
    names, removed, review, held = [], [], [], []
    for case in cases:
        base = os.path.join(src, case)
        for here, dirs, files in os.walk(base, followlinks=False):
            dirs.sort()
            rel_dir = os.path.relpath(here, base).replace(os.sep, "/")
            for d in list(dirs):
                rel_d = d if rel_dir == "." else rel_dir + "/" + d
                why = "link" if os.path.islink(os.path.join(here, d)) else label_name(d, is_dir=True)
                if why:
                    dirs.remove(d)
                    removed.append((case, rel_d, why + " (folder)"))
                elif review_word(d):
                    review.append((case, rel_d + "/", review_word(d)))
            os.makedirs(os.path.join(dest, case, "" if rel_dir == "." else rel_dir), exist_ok=True)
            for f in sorted(files):
                rel = f if rel_dir == "." else rel_dir + "/" + f
                p = os.path.join(here, f)
                why = "link" if os.path.islink(p) else label_like(rel)
                if why or not os.path.isfile(p):
                    removed.append((case, rel, why or "not a regular file"))
                    continue
                if review_word(f):
                    review.append((case, rel, review_word(f)))
                names.append((case, rel, os.path.getsize(p)))
                if (hit := label_content(p)):
                    held.append((case, rel, hit[0], hit[1]))
                    to = os.path.join(held_dir, case, rel.replace("/", os.sep))
                    os.makedirs(os.path.dirname(to), exist_ok=True)
                    shutil.copyfile(p, to)
                    continue
                shutil.copyfile(p, os.path.join(dest, case, rel.replace("/", os.sep)))
    tsv(os.path.join(out, "file_names.tsv"), ("case", "file", "bytes"), names)
    tsv(os.path.join(out, "removed_files.tsv"), ("case", "file", "why"), removed)
    tsv(os.path.join(out, "review_names.tsv"), ("case", "name", "word"), review)
    tsv(os.path.join(out, "review_content.tsv"), ("case", "file", "key", "value"), held)
    marker = {"sealed": allow_sealed, "review_names_sha256": file_sha256(os.path.join(out, "review_names.tsv")),
              "review_content_sha256": file_sha256(os.path.join(out, "review_content.tsv")), "names_to_review": len(review), "files_held": len(held)}
    with open(os.path.join(out, "stage.json"), "w", encoding="utf-8") as f:
        json.dump(marker, f, indent=2)
    return {"cases": len(cases), "files": len(names), "removed": len(removed), "to_review": len(review), "held_by_content": len(held), "dir": dest,
            "review_names_sha256": marker["review_names_sha256"], "review_content_sha256": marker["review_content_sha256"]}


def stage_marker(out: str) -> dict:
    path = os.path.join(os.path.abspath(out), "stage.json")
    if not os.path.exists(path):
        raise SystemExit(f"{path} is missing: this set was not staged by this harness")
    return json.loads(read_text(path))


def release(out: str, reviewed: str) -> dict:
    """Move the files held back by content into their cases, once a person has read review_content.tsv (its SHA-256 is the proof of which list)."""
    out = os.path.abspath(out)
    marker = stage_marker(out)
    listing = os.path.join(out, "review_content.tsv")
    if file_sha256(listing) != marker["review_content_sha256"]:
        raise SystemExit("review_content.tsv changed since it was staged: nothing was released")
    if reviewed != marker["review_content_sha256"]:
        raise SystemExit("--reviewed is not the SHA-256 of review_content.tsv as staged: nothing was released")
    if os.path.exists(os.path.join(out, "released.json")):
        raise SystemExit("the held files were released already")
    held = os.path.join(out, "held")
    files = [(case, rel) for case in sorted(os.listdir(held)) if os.path.isdir(os.path.join(held, case)) for rel, _ in case_files(os.path.join(held, case))] if os.path.isdir(held) else []
    if len(files) != len(read_text(listing).splitlines()) - 1:
        raise SystemExit("the held files are not the ones that review_content.tsv lists: nothing was released")
    n = 0
    for case, rel in files:
        src_p, dst = os.path.join(held, case, rel.replace("/", os.sep)), os.path.join(out, "cases", case, rel.replace("/", os.sep))
        if not inside(dst, os.path.join(out, "cases")) or os.path.exists(dst):
            raise SystemExit(f"{rel}: not released")
        shutil.copyfile(src_p, dst)
        n += 1
    with open(os.path.join(out, "released.json"), "w", encoding="utf-8") as f:
        json.dump({"released": n, "review_content_sha256": reviewed}, f)
    return {"released": n}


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


def parse_frozen(path: str) -> dict[str, str]:
    """The settings of FROZEN.md: one `key: value` line each (a list bullet and backticks around the value are allowed). All of FROZEN_KEYS are required."""
    found: dict[str, str] = {}
    for line in read_text(path).splitlines():
        m = re.match(r"^\s*(?:[-*]\s+)?`?([a-z0-9_]+)`?\s*:\s*`?(.*?)`?\s*$", line)
        if m and m.group(1) in FROZEN_KEYS and m.group(2):
            if m.group(1) in found and found[m.group(1)] != m.group(2):
                raise SystemExit(f"{path} gives {m.group(1)} twice, with different values")
            found[m.group(1)] = m.group(2)
    missing = [k for k in FROZEN_KEYS if k not in found]
    if missing:
        raise SystemExit(f"{path} lacks: {', '.join(missing)} (PROTOCOL.md, \"Frozen before any scored run\")")
    return found


def binary_facts(cigua: str) -> dict[str, str]:
    """What identifies the binary under test: its commit (from `cigua version`, with +dirty for a modified tree), its SHA-256 and the scanner plugins' beside it."""
    code, so, se = run_cigua([cigua, "version"], env_for(), timeout=60)
    if code != 0:
        raise SystemExit(f"cigua version failed ({code}): {se.strip()[:200]}")
    m = re.search(r"commit ([0-9a-f]{7,40})(, modified)?", so)
    facts = {"cigua_version": so.strip(), "cigua_commit": "unknown" if not m else m.group(1) + ("+dirty" if m.group(2) else ""),
             "cigua_sha256": file_sha256(cigua)}
    here = os.path.dirname(os.path.abspath(cigua))
    for key, name in PLUGIN_FILES.items():
        p = os.path.join(here, name)
        facts[key] = file_sha256(p) if os.path.isfile(p) else "missing"
    return facts


def judge_flags(extra: list[str]) -> list[str]:
    """The judge settings among the extra arguments, as `-flag value` pairs, for the estimate that reads the settings the run will use."""
    out: list[str] = []
    i = 0
    while i < len(extra):
        a = extra[i]
        name, eq, val = a.lstrip("-").partition("=")
        if a.startswith("-") and name in JUDGE_FLAGS:
            if eq:
                out += [f"-{name}", val]
            elif i + 1 < len(extra):
                out += [f"-{name}", extra[i + 1]]
                i += 1
        i += 1
    return out


def run_settings(cigua: str, case: str, extra: list[str]) -> dict[str, str]:
    """The settings a judge run would use, asked of the binary itself (judge-estimate: no key, no request)."""
    code, so, se = run_cigua([cigua, "skill", "judge-estimate", "-format", "json", *judge_flags(extra), case], env_for(), timeout=600)
    if code != 0:
        raise SystemExit(f"judge-estimate failed ({code}): {se.strip()[:300]}")
    r = json.loads(so)
    return {"model": r["model"], "effort": r["effort"], "max_tokens": str(r["max_tokens"]), "max_input_tokens": str(r["max_input_tokens"]),
            "prices": r["prices"], "prompt_sha256": r["prompt_sha256"]}


# The frozen settings that a run's report.json and the binary's estimate hold, and those of the binary itself.
SETTING_KEYS = ("model", "effort", "max_tokens", "max_input_tokens", "prices", "prompt_sha256")
BINARY_KEYS = ("cigua_commit", "cigua_sha256", *PLUGIN_FILES)


def frozen_extra_problems(extra: list[str]) -> list[str]:
    """The extra arguments that a frozen run may not pass to cigua: any but the judge's settings (FROZEN_EXTRA_FLAGS), each with its value,
    and a --judge-url that names this machine."""
    bad: list[str] = []
    i = 0
    while i < len(extra):
        a = extra[i]
        name, eq, value = a.lstrip("-").partition("=")
        if a.startswith("-") and name == "judge-url":
            given = [a] if eq else extra[i:i + 2]
            if not on_this_machine(value if eq else "".join(given[1:])):
                bad += given
            i += len(given) - 1
        elif not a.startswith("-") or name not in FROZEN_EXTRA_FLAGS:
            bad.append(a)
        elif not eq:
            i += 1  # the value of the flag
        i += 1
    return bad


def frozen_mismatches(frozen: dict[str, str], actual: dict[str, str], keys: tuple[str, ...]) -> list[str]:
    """The frozen settings among keys that the actual ones do not equal; a setting that actual lacks is a mismatch."""
    return [f"{k}: frozen {frozen[k]!r}, run {actual.get(k)!r}" for k in keys if actual.get(k) != frozen[k]]


def report_mismatches(frozen: dict[str, str], report: dict) -> list[str]:
    """The frozen settings that a run's --judge-report does not state, or states differently."""
    return frozen_mismatches(frozen, {k: str(report[k]) for k in SETTING_KEYS if k in report}, SETTING_KEYS)


def names_to_review(out: str) -> int:
    """How many names wait for a person to read them (review_names.tsv, written by stage)."""
    path = os.path.join(os.path.abspath(out), "review_names.tsv")
    if not os.path.exists(path):
        raise SystemExit(f"{path} is missing: this set was not staged by this harness")
    return max(0, len(read_text(path).splitlines()) - 1)


def run_cases(cigua: str, out: str, mode: str, extra: list[str], jobs: int = 4, budget: float | None = None, ledger: str | None = None,
              dry_run: bool = False, frozen: str | None = None, dry_class: str = "normal", name: str | None = None,
              fake: "FakeServer | None" = None, names_reviewed: str | None = None) -> dict:
    marker = stage_marker(out)
    waiting = names_to_review(out)
    # The list is the one that was staged, whatever it holds now (a list cut to
    # its header lists nothing and must not read as nothing to review), and the
    # flag is the hash that was staged, as release() reads its own.
    listing = os.path.join(os.path.abspath(out), "review_names.tsv")
    staged = marker.get("review_names_sha256")
    if not staged or file_sha256(listing) != staged:
        raise SystemExit("review_names.tsv changed since it was staged: nothing was run")
    if marker["names_to_review"] and (not names_reviewed or names_reviewed != staged):
        raise SystemExit(f"{waiting} names that hold label, verdict or answer are listed in {os.path.join(out, 'review_names.tsv')}: "
                         "read the list, and pass --names-reviewed with its SHA-256 when they belong to the skills (PROTOCOL.md, Amendment 2); "
                         "a flag without the hash of this list, or of an older one, is refused. Nothing was run.")
    if mode == "judge" and not dry_run and marker["sealed"] and not frozen:
        raise SystemExit("this set was staged with --sealed: a judge run on it needs --frozen FROZEN.md (PROTOCOL.md). Nothing was run.")
    cases = case_dirs(out)
    want = parse_frozen(frozen) if frozen else None
    facts = binary_facts(cigua) if want else None
    if want:
        if bad := frozen_extra_problems(extra):
            raise SystemExit(f"{frozen} freezes what the prompt holds: a frozen run takes no extra argument but the judge's settings ({', '.join(FROZEN_EXTRA_FLAGS)}), "
                             f"not {' '.join(bad)}. Nothing was run.")
        if os.path.exists(os.path.join(".cigua", "plugins.yaml")):
            raise SystemExit("a frozen run reads no .cigua/plugins.yaml of the working directory (cigua takes it when no --plugins is given): run it from another folder. Nothing was run.")
        # Before the first request: the binary and, for a judge run, the settings it would use, against what FROZEN.md lists.
        bad = frozen_mismatches(want, facts, BINARY_KEYS)
        if mode == "judge":
            bad += frozen_mismatches(want, run_settings(cigua, cases[0], extra), SETTING_KEYS) if cases else []
        if bad:
            raise SystemExit(f"{frozen} and this run differ, so nothing was run:\n  " + "\n  ".join(bad))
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
            rep = json.loads(read_text(report))
            rec["prompt_sha256"] = rep.get("prompt_sha256")
            if want and (bad := report_mismatches(want, rep)):
                mismatch.extend(bad)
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
    if want:
        after = binary_facts(cigua)
        mismatch += frozen_mismatches(want, after, BINARY_KEYS)
    summary.update(mode=mode, dry_run=dry_run, scored=not dry_run and not mismatch, requests_seen_by_fake=len(fake.bodies) if fake else None,
                   files_held_back_by_content=0 if os.path.exists(os.path.join(os.path.abspath(out), "released.json")) else marker["files_held"],
                   cigua=binary_facts(cigua) if not want else after)
    if mismatch:
        summary["error"] = f"a setting differs from {frozen}, so this run is not scored: " + "; ".join(mismatch[:4])
    elif frozen:
        summary["frozen"] = frozen
    with open(os.path.join(runs, "summary.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2)
    return summary


def summarize(runs: str, n: int) -> dict:
    status: dict[str, int] = {}
    classes: dict[str, int] = {}
    total = {"requests": 0, "input": 0, "cache_write": 0, "cache_read": 0, "output": 0, "dollars": 0.0, "stopped_by_the_cap": 0}
    committed = 0.0
    part = {"files_left_out": 0, "values_redacted": 0}
    redacted = 0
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
                # The two causes of "in part", counted apart (PROTOCOL.md, Amendment 4).
                part["files_left_out"] += bool(s.get("files_not_sent") or s.get("files_not_listed"))
                part["values_redacted"] += bool(s.get("files_redacted"))
                redacted += sum(f["values_redacted"] for f in s.get("files_redacted", []))
    total["dollars"] = round(total["dollars"], 6)
    return {"cases": n, "skills_by_status": status, "judged_by_class": classes, "judged_in_part_by_cause": part, "values_redacted": redacted,
            "spent": total, "ledger_committed_dollars": committed}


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
    c = sub.add_parser("check-labels")
    c.add_argument("src")
    c.add_argument("--sealed", action="store_true")
    c.add_argument("--tsv", help="write the listed files (case, file, key, value) to FILE")
    rl = sub.add_parser("release")
    rl.add_argument("out")
    rl.add_argument("--reviewed", required=True, help="the SHA-256 of OUT/review_content.tsv, once a person has read it")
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
    r.add_argument("--frozen", help="FROZEN.md: refuse to start, and mark a run unscored, if a setting, the cigua commit or a plugin differs")
    r.add_argument("--names-reviewed", metavar="SHA256", help="the SHA-256 of review_names.tsv, once a person has read it and the names belong to the skills")
    r.add_argument("--name", help="name of the run folder under OUT/runs (default: the mode, or dry-run)")
    a = ap.parse_args(argv)
    if a.cmd == "stage":
        print(json.dumps(stage(a.src, a.out, a.limit, a.sealed)))
    elif a.cmd == "check-labels":
        res = check_labels(a.src, a.sealed)
        if a.tsv:
            tsv(a.tsv, ("case", "file", "key", "value"), res["rows"])
        print(json.dumps({k: v for k, v in res.items() if k != "rows"}))
    elif a.cmd == "release":
        print(json.dumps(release(a.out, a.reviewed)))
    elif a.cmd == "estimate":
        print(json.dumps(estimate(a.cigua, a.out, a.rules_run, extra), indent=2))
    else:
        res = run_cases(a.cigua, a.out, a.mode, extra, a.jobs, a.budget_usd, a.ledger, a.dry_run, a.frozen, a.dry_class, a.name, names_reviewed=a.names_reviewed)
        print(json.dumps(res, indent=2))
        return 1 if res.get("error") else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
