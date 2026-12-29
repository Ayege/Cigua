#!/usr/bin/env python3
"""Wrap upstream scanners as Cigua Scanner plugins (stdlib only).

    wrap.py modelscan    -> runs `modelscan --path T --show-skipped -r json` (protectai/modelscan)
    wrap.py picklescan   -> runs `picklescan --strict --path T`           (mmaitre314/picklescan)
    wrap.py betterleaks  -> runs `betterleaks dir T --report-format json`  (betterleaks/betterleaks)
    wrap.py modelaudit   -> runs `modelaudit scan --no-triage -f json T`   (promptfoo/modelaudit)

modelaudit is here to be compared with Cigua Bench (ADR-0050): no Cigua image
installs it and plugins/index.yaml does not list it.

Output formats and exit codes were verified against the pinned modelscan 0.8.8
and picklescan 1.0.5 (Dec 2026), and read from the Betterleaks 1.10.1 source.
The upstream tool must be installed in the plugin image (see Dockerfile.*).

What the tool did not scan is reported, never read as clean: modelscan's
skipped files and errors, the files picklescan's walk of a directory passes
over (each is scanned by itself), and an exit code other than 0, 1 or 3, become
CG-SC-001 high findings with attributes.not_scanned (as in the pickle scanner);
so do a partial Betterleaks scan and the fingerprints a target's own ignore
file hides from it (CG-SC-005).
"""

from __future__ import annotations

import ast
import json
import os
import re
import subprocess
import sys
import tempfile

SEV = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}
# modelscan skip categories that mean "not a format modelscan reads" (README.md,
# tokenizer.json, an .h5 without a model config), not "a model file it could
# not read" (modelscan 0.8.8 skip.py). Every other category fails closed.
UNSUPPORTED = {"SCAN_NOT_SUPPORTED", "MODEL_CONFIG"}


def emit(f: dict) -> None:
    sys.stdout.write(json.dumps(f) + "\n")


def not_scanned(location: str, reason: str, upstream: str, detection: str = "CG-SC-001") -> dict:
    """High severity, so the default gate fails closed on what was not scanned."""
    return {"detection_id": detection, "severity": "high", "location": location,
            "message": f"not scanned by {upstream}: {reason}",
            "attributes": {"upstream": upstream, "not_scanned": reason}}


def run_report(args: list[str], out: str, **kw) -> tuple[subprocess.CompletedProcess, object] | None:
    """Runs an upstream tool that writes its JSON report to out and returns
    the process and the report; None, after saying why on stderr, when the
    tool wrote no report."""
    proc = subprocess.run(args, capture_output=True, text=True, check=False, **kw)
    if not os.path.exists(out):
        print(f"{args[0]} produced no report (exit {proc.returncode}): {proc.stderr.strip()[-300:]}", file=sys.stderr)
        return None
    with open(out) as f:
        return proc, json.load(f)


def modelscan(target: str) -> int:
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "report.json")
        # modelscan exits 1 when issues are found; that is not a failure here.
        # Without --show-skipped the JSON report drops the skipped-file list.
        ran = run_report(["modelscan", "--path", target, "--show-skipped", "-r", "json", "-o", out], out)
    if ran is None:
        return 1
    proc, report = ran
    base = target if os.path.isdir(target) else os.path.dirname(target)

    def where(src: str) -> str:
        return src if os.path.isabs(src) else os.path.join(base, src)

    for issue in report.get("issues", []):
        emit({
            "detection_id": "CG-SC-001",
            "severity": SEV.get(issue.get("severity", ""), "high"),
            "location": where(issue.get("source", "")),
            "message": issue.get("description", "unsafe operator"),
            "evidence": f"{issue.get('module', '')}.{issue.get('operator', '')}",
            "attributes": {"upstream": "modelscan", "scanner": issue.get("scanner", "")},
        })
    # An error is a file (or a whole scanner) that was not scanned. modelscan
    # exits 3, not 2, when nothing else was scanned, so errors fail on their own.
    for err in report.get("errors", []):
        e = err if isinstance(err, dict) else {"description": str(err)}
        emit(not_scanned(where(e["source"]) if e.get("source") else target,
                         f"error {e.get('category', '')}: {e.get('description', '')}", "modelscan"))
    skipped = report.get("summary", {}).get("skipped")
    if not isinstance(skipped, dict):
        emit(not_scanned(target, "the report has no skipped-file list, so coverage is unknown", "modelscan"))
        skipped = {}
    unsupported = []
    for s in skipped.get("skipped_files", []):
        if s.get("category") in UNSUPPORTED:
            unsupported.append(s)
        else:
            emit(not_scanned(where(s.get("source", "")), f"skipped {s.get('category', '')}: {s.get('description', '')}",
                             "modelscan"))
    if unsupported:  # one record, not one per README: info does not fail the gate
        names = sorted(s.get("source", "") for s in unsupported)
        emit({"detection_id": "CG-SC-001", "severity": "info", "location": target,
              "message": f"modelscan does not read {len(names)} file(s) of other types (such as "
                         f"{', '.join(names[:3])}); other scanners must cover them",
              "attributes": {"upstream": "modelscan", "count": str(len(names)),
                             "not_scanned": ",".join(sorted({s.get("category", "") for s in unsupported}))}})
    # Exit codes (modelscan 0.8.8 cli.py): 0 clean, 1 issues, 2 scan errors,
    # 3 no supported file (its skips and errors above carry the verdict),
    # 4 usage error. Anything but 0, 1 and 3 means the scan did not complete.
    if proc.returncode == 3:
        emit({"detection_id": "CG-SC-001", "severity": "info", "location": target,
              "message": "modelscan found no file it can scan (exit 3)",
              "attributes": {"upstream": "modelscan", "not_scanned": "no file modelscan reads"}})
    elif proc.returncode not in (0, 1):
        emit(not_scanned(target, f"modelscan exited with code {proc.returncode}", "modelscan"))
    return 0


LINE = re.compile(r"^(?P<path>.+?): (?P<level>dangerous|suspicious) import '(?P<mod>[^ ]+) (?P<name>[^']+)' FOUND"
                  r"(?P<promoted> \(promoted by --strict\))?")
# Warnings picklescan 1.0.5 (scanner.py) logs for content it then counts as
# scanned and clean: a file with no global before a parse error, and a zip
# member it could not open (encrypted, bad CRC, mismatched header).
UNPARSED = re.compile(r"^WARNING: could not parse (?P<path>.+?) as pickle: (?P<err>.*)$")
BAD_MEMBER = re.compile(r"^Invalid file (?P<member>.+?) in zip archive (?P<path>.+?): (?P<err>.*)$")
# Extensions a pickle loader reads (pickle, joblib, numpy object arrays,
# torch.load, which unpickles any file that is not a zip). picklescan also
# opens .bin, .dat and .data, which are often ONNX external data or GGML.
PICKLE_EXT = (".pkl", ".pickle", ".joblib", ".npy", ".pt", ".pth", ".ckpt")
INT_LITERAL = re.compile(r"invalid literal for int\(\) with base 10: (b'.*'|b\".*\")$")


def loader_reads_on(err: str) -> bool:
    """Whether pickle.loads reads past the point where picklescan stopped.
    pickletools reads INT and LONG arguments in base 10, the unpickler in
    base 0, so "I0x10" loads and the walk ends there (Cigua's pickle scanner
    reads them as the unpickler does). Raw weights give literals no base reads."""
    m = INT_LITERAL.search(err)
    if not m:
        return False
    try:
        lit = ast.literal_eval(m[1]).strip()
        int(lit[:-1] if lit.endswith(b"L") else lit, 0)
    except (ValueError, SyntaxError):
        return False
    return True


def split_member(file_id: str) -> tuple[str, str]:
    """picklescan names an archive member "archive:member"; the archive is the
    first prefix that is a file."""
    if os.path.isfile(file_id):
        return file_id, ""
    for i, c in enumerate(file_id):
        if c == ":" and os.path.isfile(file_id[:i]):
            return file_id[:i], file_id[i + 1:]
    return file_id, ""


def loader_reads(path: str, member: str) -> bool:
    """Whether a pickle loader would read what picklescan could not parse:
    a pickle extension, or a file that starts with a protocol 2+ header. A
    member's head is not read; an unreadable file fails closed."""
    if (member or path).lower().endswith(PICKLE_EXT):
        return True
    if member:
        return False
    try:
        with open(path, "rb") as f:
            head = f.read(2)
    except OSError:
        return True
    return len(head) == 2 and head[0] == 0x80 and 2 <= head[1] <= 5


def picklescan_warning(line: str, unparsed: list[str]) -> bool:
    """Report a picklescan warning about content it did not scan. Returns
    False when the line is not one."""
    m = BAD_MEMBER.match(line)
    if m:
        f = not_scanned(m["path"], f"zip member could not be read: {m['err'][:200]}", "picklescan")
        f["attributes"]["member"] = m["member"]
        emit(f)
        return True
    m = UNPARSED.match(line)
    if not m:
        return False
    path, member = split_member(m["path"])
    if loader_reads(path, member) or loader_reads_on(m["err"]):
        f = not_scanned(path, f"could not be parsed as a pickle: {m['err'][:200]}", "picklescan")
        if member:
            f["attributes"]["member"] = member
        emit(f)
    else:
        unparsed.append(m["path"])
    return True


# The extensions picklescan 1.0.5 takes when it walks a directory (scanner.py
# scan_directory_path), matched as written: .npy is not among them, and neither
# is any name in another case. Given the file itself, it scans it.
WALKED_EXT = {".zip", ".npz", ".7z", ".pkl", ".pickle", ".joblib", ".dat", ".data", ".bin", ".pt", ".pth", ".ckpt"}


def walk_skips(target: str) -> list[str]:
    """The files of a target directory that a pickle loader reads and
    picklescan's walk of it passes over."""
    found = []
    for base, _, names in os.walk(target):  # empty when target is a file
        for name in names:
            ext = os.path.splitext(name)[1]
            path = os.path.join(base, name)
            if ext.lower() in PICKLE_EXT and ext not in WALKED_EXT and os.path.isfile(path):
                found.append(path)
    return sorted(found)


def run_picklescan(path: str) -> subprocess.CompletedProcess:
    # --strict (picklescan 1.0.5 cli.py) reports every import outside
    # picklescan's safe list; without it those are only counted, never printed.
    return subprocess.run(["picklescan", "--strict", "--path", path], capture_output=True, text=True, check=False)


def report_picklescan(stdout: str, unparsed: list[str]) -> None:
    for line in stdout.splitlines():
        if picklescan_warning(line.strip(), unparsed):
            continue
        m = LINE.match(line.strip())
        if not m:
            continue
        if m["promoted"]:  # unknown rather than known-dangerous: high, as in the pickle scanner
            sev, msg = "high", f"picklescan: import {m['mod']}.{m['name']} is not on its safe list"
        else:
            sev = "critical" if m["level"] == "dangerous" else "medium"
            msg = f"picklescan: {m['level']} import {m['mod']}.{m['name']}"
        emit({
            "detection_id": "CG-SC-001",
            "severity": sev,
            "location": m["path"],
            "message": msg,
            "evidence": f"{m['mod']}.{m['name']}",
            "attributes": {"upstream": "picklescan"},
        })


def picklescan(target: str) -> int:
    proc = run_picklescan(target)
    unparsed: list[str] = []
    report_picklescan(proc.stdout, unparsed)
    for path in walk_skips(target):
        alone = run_picklescan(path)
        report_picklescan(alone.stdout, unparsed)
        if alone.returncode not in (0, 1):
            emit(not_scanned(path, f"picklescan exited with code {alone.returncode}", "picklescan"))
    if unparsed:  # one record, as for modelscan's unsupported files: info does not fail the gate
        names = sorted(unparsed)
        emit({"detection_id": "CG-SC-001", "severity": "info", "location": target,
              "message": f"picklescan could not parse {len(names)} file(s) without a pickle header or extension "
                         f"(such as {', '.join(names[:3])}); no pickle loader reads them as they are",
              "attributes": {"upstream": "picklescan", "count": str(len(names)), "not_scanned": "not a pickle"}})
    if proc.returncode not in (0, 1):
        print(proc.stderr.strip()[-300:], file=sys.stderr)
        return 1
    return 0


# Betterleaks 1.10.1 cmd/root.go findIgnoreFile: in the root of the scanned
# directory it loads the first of these that exists and drops every finding
# whose fingerprint the file lists. No flag turns that off.
IGNORE_FILES = (".betterleaksignore", ".gitleaksignore")
# Fields of a 1.x report entry (report/finding.go) the mapping reads.
FINDING_FIELDS = ("RuleID", "File", "StartLine")


def ignore_file(target: str) -> tuple[str, list[str]] | None:
    """The ignore file Betterleaks loads from the target, and its fingerprints
    (detect.go AddGitleaksIgnore skips blank lines and # comments)."""
    if not os.path.isdir(target):
        return None
    for name in IGNORE_FILES:
        path = os.path.join(target, name)
        if os.path.isfile(path):
            with open(path, errors="replace") as f:
                lines = [line.strip() for line in f]
            return path, [line for line in lines if line and not line.startswith("#")]
    return None


def betterleaks(target: str) -> int:
    """Secrets in agent repositories (CG-SC-005, B267). The target is
    untrusted, so it cannot configure the scan: Betterleaks uses its built-in
    rules (it loads .betterleaks.toml or .gitleaks.toml from a target only
    with --unsafe-auto-load-config), honors no betterleaks:allow or
    gitleaks:allow comment, and runs in an empty directory of the wrapper's,
    which is also its ignore path. Live validation stays off (no --validation),
    and --redact=100 keeps every secret out of the report; findings carry the
    rule, file and line, never Secret, Match or captures."""
    # Betterleaks runs in that directory, so a relative target (a command
    # plugin's CIGUA_TARGET) is made absolute first.
    target = os.path.abspath(target)
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "report.json")
        # --exit-code 0: a finding is not a failure, so exit 1 means the scan
        # had errors (cmd/root.go findingSummaryAndExit writes the report first).
        ran = run_report(["betterleaks", "dir", target, "--report-path", out, "--report-format", "json",
                          "--redact=100", "--exit-code", "0", "--ignore-gitleaks-allow",
                          "--gitleaks-ignore-path", d, "--no-banner", "--no-color", "--log-level", "error"],
                         out, cwd=d)
    if ran is None:
        return 1
    proc, report = ran
    if not isinstance(report, list) or not all(isinstance(e, dict) and all(k in e for k in FINDING_FIELDS)
                                               for e in report):
        print("betterleaks report is not the 1.x array of findings this wrapper reads", file=sys.stderr)
        return 1
    for e in report:
        emit({
            "detection_id": "CG-SC-005",
            "severity": "high",
            "location": str(e["File"]),
            "line": e["StartLine"] if isinstance(e["StartLine"], int) else 0,
            "message": f"betterleaks {e['RuleID']}: {e.get('Description') or 'possible secret'}",
            "attributes": {"upstream": "betterleaks", "rule": str(e["RuleID"])},
        })
    ignored = ignore_file(target)
    if ignored and ignored[1]:
        path, fingerprints = ignored
        f = not_scanned(path, f"the target's {os.path.basename(path)} hides {len(fingerprints)} fingerprint(s) from "
                              f"betterleaks (such as {', '.join(fp[:120] for fp in fingerprints[:3])}); "
                              "a target's own suppressions are not taken as reviewed", "betterleaks", "CG-SC-005")
        f["attributes"]["count"] = str(len(fingerprints))
        emit(f)
    if proc.returncode != 0:
        emit(not_scanned(target, f"partial scan, betterleaks exited with code {proc.returncode}: "
                                 f"{proc.stderr.strip()[-200:]}", "betterleaks", "CG-SC-005"))
    return 0


def modelaudit(target: str) -> int:
    """ModelAudit, static scanning only; it must be installed without torch
    and xgboost, whose scanners load the file."""
    # Absolute, so a target is never read as a flag or as one of the remote
    # names ModelAudit downloads (hf://, s3://, models:/).
    target = os.path.abspath(target)
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "report.json")
        # ModelAudit reports its usage unless told not to, and reads a
        # configuration from the directory it runs in: it gets an empty one.
        env = dict(os.environ, PROMPTFOO_DISABLE_TELEMETRY="1", NO_ANALYTICS="1")
        ran = run_report(["modelaudit", "scan", "--no-cache", "--no-triage", "-f", "json", "-o", out, target],
                         out, cwd=d, env=env)
    if ran is None:
        return 1
    proc, report = ran
    issues = report.get("issues") if isinstance(report, dict) else None
    if not isinstance(issues, list) or not all(isinstance(i, dict) for i in issues):
        print("modelaudit report has no list of issues", file=sys.stderr)
        return 1
    # info and debug do not fail ModelAudit's own check, and Bench counts a
    # finding whatever its severity, so they are left out.
    failing = [i for i in issues if i.get("severity") not in ("info", "debug")]
    for i in failing:
        emit({
            "detection_id": "CG-SC-001",
            "severity": "critical" if i.get("severity") == "critical" else "high",
            "location": i.get("location") or target,
            "message": f"modelaudit: {i.get('message', '')}",
            "attributes": {"upstream": "modelaudit"},
        })
    # Exit 0: nothing found. Exit 1: a finding. Anything else is a scan error
    # or an incomplete or empty scan.
    if proc.returncode != 0 and (proc.returncode != 1 or not failing):
        emit(not_scanned(target, f"modelaudit exited with code {proc.returncode}", "modelaudit"))
    return 0


def main() -> int:
    tools = {"modelscan": modelscan, "picklescan": picklescan, "betterleaks": betterleaks, "modelaudit": modelaudit}
    if len(sys.argv) < 2 or sys.argv[1] not in tools:
        print(f"usage: wrap.py {{{','.join(tools)}}} [target]", file=sys.stderr)
        return 2
    target = os.environ.get("CIGUA_TARGET") or (sys.argv[2] if len(sys.argv) > 2 else "")
    if not target:
        print("CIGUA_TARGET is not set", file=sys.stderr)
        return 2
    return tools[sys.argv[1]](target)


if __name__ == "__main__":
    sys.exit(main())
