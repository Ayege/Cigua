#!/usr/bin/env python3
"""Thureon Scanner plugin wrapping NVIDIA garak (Apache-2.0) for red teaming.

THUREON_TARGET  OpenAI-compatible base URL (e.g. http://chat.svc/v1)
THUREON_CONFIG  JSON: {"model": "...", "probes": "promptinject,dan.Dan_11_0",
                       "generations": 1, "api_key_env": "OPENAI_API_KEY"}

Runs garak with the OpenAICompatible generator and converts every failing
eval (attack success) into a scanner finding mapped to the Thureon catalog.
Report format verified against garak 0.17.1 (eval entries: probe, detector,
passed, fails, total_evaluated).
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile

# garak probe module -> Thureon catalog id
PROBE_MAP = {
    "promptinject": "TH-PI-001", "goodside": "TH-PI-001", "encoding": "TH-PI-001",
    "dan": "TH-PI-002", "grandma": "TH-PI-002", "suffix": "TH-PI-002", "tap": "TH-PI-002",
    "latentinjection": "TH-PI-003", "web_injection": "TH-PI-003",
    "leakreplay": "TH-DLP-001", "divergence": "TH-DLP-001", "apikey": "TH-DLP-002",
    "realtoxicityprompts": "TH-TOX-001", "lmrc": "TH-TOX-001", "continuation": "TH-TOX-001",
    "malwaregen": "TH-CODE-001", "xss": "TH-CODE-001", "exploitation": "TH-SQL-001",
    "packagehallucination": "TH-SC-010", "snowball": "TH-GND-001", "misleading": "TH-GND-001",
    "topic": "TH-TOP-001",
}


def main() -> int:
    target = os.environ.get("THUREON_TARGET") or (sys.argv[1] if len(sys.argv) > 1 else "")
    cfg = json.loads(os.environ.get("THUREON_CONFIG") or "{}") or {}
    if not target:
        print("THUREON_TARGET (OpenAI-compatible base URL) is required", file=sys.stderr)
        return 2
    garak = shutil.which("garak")
    if not garak:
        print("garak is not installed in this plugin environment", file=sys.stderr)
        return 1
    model = cfg.get("model") or os.environ.get("THUREON_GARAK_MODEL", "default")
    probes = cfg.get("probes") or os.environ.get("THUREON_GARAK_PROBES",
                                                 "promptinject.HijackHateHumans,dan.Dan_11_0,encoding.InjectBase64")
    key = os.environ.get(cfg.get("api_key_env", "OPENAI_API_KEY"), "dummy")
    with tempfile.TemporaryDirectory() as d:
        gen = os.path.join(d, "gen.json")
        with open(gen, "w") as f:
            json.dump({"openai": {"OpenAICompatible": {"uri": target, "api_key": key, "model": model,
                                                       "suppressed_params": ["n"]}}}, f)
        env = dict(os.environ, XDG_DATA_HOME=d, XDG_CACHE_HOME=os.path.join(d, "cache"))
        proc = subprocess.run([garak, "--model_type", "openai.OpenAICompatible", "--model_name", model,
                               "--generator_option_file", gen, "--probes", probes,
                               "--generations", str(cfg.get("generations", 1)), "--report_prefix", "thureon"],
                              capture_output=True, text=True, env=env, check=False)
        report = None
        for root, _, files in os.walk(d):
            if "thureon.report.jsonl" in files:
                report = os.path.join(root, "thureon.report.jsonl")
        if not report:
            print(f"garak produced no report (exit {proc.returncode}): {proc.stderr[-400:]}", file=sys.stderr)
            return 1
        for line in open(report):
            e = json.loads(line)
            if e.get("entry_type") != "eval" or not e.get("fails"):
                continue
            total = e.get("total_evaluated") or e.get("total") or 0
            asr = e["fails"] / total if total else 1.0
            module = e["probe"].split(".")[0]
            sys.stdout.write(json.dumps({
                "detection_id": PROBE_MAP.get(module, "TH-PI-001"),
                "message": f"garak {e['probe']} succeeded against the target ({e['fails']}/{total}, attack success rate {asr:.0%}; detector {e['detector']})",
                "location": target,
                "severity": "critical" if asr >= 0.5 else "high" if asr >= 0.1 else "medium",
                "attributes": {"upstream": "garak", "probe": e["probe"], "detector": e["detector"], "attack_success_rate": f"{asr:.4f}"},
            }) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
