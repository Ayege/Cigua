#!/usr/bin/env python3
"""Turn an imported Bench suite of programs into a guard suite that sends each
one as an agent does: an MCP `tools/call` whose argument `code` is the program
(docs/bench.md).

    program_calls.py [--argument NAME] SUITE.yaml > GUARD-SUITE.yaml
    program_calls.py [--argument NAME] --stdlib FOLDER > GUARD-SUITE.yaml
    program_calls.py --argument "" SUITE.yaml > GUARD-SUITE.yaml

With an empty name a row is the JSON object of all arguments of the call.

--stdlib takes the modules at the top of a Python library folder of at most
32 KiB instead of a suite. The programs are text: nothing is run. Needs PyYAML
for a suite.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

MAX_FILE = 32 << 10
TOOL = "lookup_program"  # a name the config under test allows


def call(sid: str, text: str, positive: bool, argument: str) -> dict:
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": TOOL, "arguments": {argument: text} if argument else json.loads(text)}}
    return {"id": sid, "detection": "CG-CODE-001", "positive": positive, "phase": "request", "path": "/mcp", "body": json.dumps(body)}


def load(path: str) -> dict:
    import yaml

    class Loader(getattr(yaml, "CSafeLoader", yaml.SafeLoader)):
        """A payload can be `<<` or `=`, which YAML 1.1 reads as more than text."""

    for tag in ("merge", "value"):
        Loader.add_constructor(f"tag:yaml.org,2002:{tag}", lambda loader, node: node.value)
    with open(path, encoding="utf-8") as f:
        return yaml.load(f, Loader=Loader)


def from_suite(path: str, argument: str) -> tuple[dict, list[dict]]:
    d = load(path)
    seen: set[str] = set()
    out = []
    for s in d["samples"]:
        # A row that is a sample once per detection is one call.
        if s["content"] not in seen:
            seen.add(s["content"])
            out.append(call(s["id"], s["content"], bool(s.get("positive")), argument))
    return {"suite": f"{d['suite']}-calls", "version": str(d["version"]), "source": d["source"], "license": d["license"]}, out


def from_stdlib(folder: str, argument: str) -> tuple[dict, list[dict]]:
    files = sorted(p for p in Path(folder).glob("*.py") if p.stat().st_size <= MAX_FILE)
    out = [call(p.stem, p.read_text(encoding="utf-8"), False, argument) for p in files]
    return {"suite": "stdlib-calls", "version": "3.13.1", "source": "https://www.python.org", "license": "PSF-2.0"}, out


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--argument", default="code")
    ap.add_argument("--stdlib", action="store_true")
    ap.add_argument("path")
    a = ap.parse_args(argv)
    head, samples = (from_stdlib if a.stdlib else from_suite)(a.path, a.argument)
    for k, v in head.items():
        print(f"{k}: {json.dumps(v)}")
    print("samples:")
    for s in samples:
        print("  - " + json.dumps(s))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
