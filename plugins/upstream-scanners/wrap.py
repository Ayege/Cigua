#!/usr/bin/env python3
"""Wrap upstream model scanners as Thureon Scanner plugins (stdlib only).

    wrap.py modelscan   -> runs `modelscan --path T -r json` (protectai/modelscan)
    wrap.py picklescan  -> runs `picklescan --path T`       (mmaitre314/picklescan)

Output formats were verified against modelscan 0.8.8 and picklescan (Dec 2026).
The upstream tool must be installed in the plugin image (see Dockerfile.*).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile

SEV = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}


def emit(f: dict) -> None:
    sys.stdout.write(json.dumps(f) + "\n")


def modelscan(target: str) -> int:
    with tempfile.TemporaryDirectory() as d:
        out = os.path.join(d, "report.json")
        # modelscan exits 1 when issues are found; that is not a failure here.
        proc = subprocess.run(["modelscan", "--path", target, "-r", "json", "-o", out],
                              capture_output=True, text=True, check=False)
        if not os.path.exists(out):
            print(f"modelscan produced no report: {proc.stderr.strip()[-300:]}", file=sys.stderr)
            return 1
        report = json.load(open(out))
    base = target if os.path.isdir(target) else os.path.dirname(target)
    for issue in report.get("issues", []):
        src = issue.get("source", "")
        emit({
            "detection_id": "TH-SC-001",
            "severity": SEV.get(issue.get("severity", ""), "high"),
            "location": src if os.path.isabs(src) else os.path.join(base, src),
            "message": issue.get("description", "unsafe operator"),
            "evidence": f"{issue.get('module', '')}.{issue.get('operator', '')}",
            "attributes": {"upstream": "modelscan", "scanner": issue.get("scanner", "")},
        })
    for err in report.get("errors", []):
        emit({"detection_id": "TH-SC-001", "severity": "medium", "location": target,
              "message": f"modelscan error: {err}", "attributes": {"upstream": "modelscan"}})
    return 0


LINE = re.compile(r"^(?P<path>.+?): (?P<level>dangerous|suspicious) import '(?P<mod>[^ ]+) (?P<name>[^']+)' FOUND")


def picklescan(target: str) -> int:
    proc = subprocess.run(["picklescan", "--path", target], capture_output=True, text=True, check=False)
    for line in proc.stdout.splitlines():
        m = LINE.match(line.strip())
        if not m:
            continue
        emit({
            "detection_id": "TH-SC-001",
            "severity": "critical" if m["level"] == "dangerous" else "medium",
            "location": m["path"],
            "message": f"picklescan: {m['level']} import {m['mod']}.{m['name']}",
            "evidence": f"{m['mod']}.{m['name']}",
            "attributes": {"upstream": "picklescan"},
        })
    if proc.returncode not in (0, 1):
        print(proc.stderr.strip()[-300:], file=sys.stderr)
        return 1
    return 0


def main() -> int:
    tools = {"modelscan": modelscan, "picklescan": picklescan}
    if len(sys.argv) < 2 or sys.argv[1] not in tools:
        print(f"usage: wrap.py {{{','.join(tools)}}} [target]", file=sys.stderr)
        return 2
    target = os.environ.get("THUREON_TARGET") or (sys.argv[2] if len(sys.argv) > 2 else "")
    if not target:
        print("THUREON_TARGET is not set", file=sys.stderr)
        return 2
    return tools[sys.argv[1]](target)


if __name__ == "__main__":
    sys.exit(main())
