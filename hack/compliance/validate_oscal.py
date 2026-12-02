#!/usr/bin/env python3
"""Validate OSCAL assessment-results JSON against the vendored NIST schema.

Usage: uv run --with jsonschema==4.23.0 python3 -I hack/compliance/validate_oscal.py FILE...

The schema is vendored in contracts/oscal/ and its SHA-256 is pinned in
contracts/oscal/README.md (checked here), so validation never fetches anything.

OSCAL schemas use Unicode property escapes (\\p{L}, \\p{N}) that Python's `re`
does not support. They are translated to equivalent classes before
validation: \\p{L} -> [^\\W\\d_] (letters), \\p{N} -> \\d (decimal digits; a
subset of \\p{N}, so the check is at least as strict).
"""
import hashlib
import json
import pathlib
import sys

import jsonschema

ROOT = pathlib.Path(__file__).resolve().parents[2]
SCHEMA = ROOT / "contracts" / "oscal" / "oscal_assessment-results_schema.json"
PINNED_SHA256 = "d9e34757f0c12aff61f52b821f0b8f83ba0ba75b3a149a202b08ba82f82bc4c3"


def translate(node):
    if isinstance(node, dict):
        return {k: (v.replace("\\p{L}", "[^\\W\\d_]").replace("\\p{N}", "\\d") if k == "pattern" and isinstance(v, str) else translate(v))
                for k, v in node.items()}
    if isinstance(node, list):
        return [translate(x) for x in node]
    return node


def main(paths):
    raw = SCHEMA.read_bytes()
    got = hashlib.sha256(raw).hexdigest()
    if got != PINNED_SHA256:
        print(f"schema digest {got} does not match the pinned {PINNED_SHA256}", file=sys.stderr)
        return 2
    schema = translate(json.loads(raw))
    validator = jsonschema.Draft7Validator(schema, format_checker=jsonschema.Draft7Validator.FORMAT_CHECKER)
    failed = 0
    for p in paths:
        doc = json.loads(pathlib.Path(p).read_text())
        errors = sorted(validator.iter_errors(doc), key=lambda e: list(e.path))
        if errors:
            failed += 1
            print(f"INVALID {p}: {len(errors)} error(s)")
            for e in errors[:20]:
                print("  -", "/".join(map(str, e.path)) or "<root>", ":", e.message[:300])
        else:
            print(f"VALID {p} (OSCAL 1.1.3 assessment-results)")
    return 1 if failed else 0


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(2)
    sys.exit(main(sys.argv[1:]))
