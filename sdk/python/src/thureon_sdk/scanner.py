"""Scanner plugin support.

A scanner reads ``THUREON_TARGET`` (path or reference) and ``THUREON_CONFIG``
(JSON), and writes findings as JSON lines to stdout (CLI/CI mode). When
``K_SINK`` is set (Knative, in-cluster), each finding is POSTed as a
CloudEvent of type ``dev.thureon.scanner.output.v1`` instead. Thureon converts
scanner output to OCSF in one place (ADR-0002), so scanners never emit OCSF.
"""

from __future__ import annotations

import json
import os
import sys
import urllib.request
import uuid
from dataclasses import asdict, dataclass, field
from typing import Callable, Iterable


@dataclass
class Finding:
    detection_id: str  # catalog id, e.g. TH-SC-001
    message: str
    location: str  # file path or reference
    line: int = 0
    severity: str = ""  # optional override of the catalog default
    evidence: str = ""  # short excerpt; never secrets
    attributes: dict[str, str] = field(default_factory=dict)


def _emit_cloudevent(sink: str, scanner: str, f: Finding) -> None:
    body = json.dumps(asdict(f)).encode()
    req = urllib.request.Request(
        sink,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "ce-specversion": "1.0",
            "ce-id": str(uuid.uuid4()),
            "ce-source": f"thureon/scanner/{scanner}",
            "ce-type": "dev.thureon.scanner.output.v1",
        },
    )
    with urllib.request.urlopen(req, timeout=10):  # noqa: S310 - sink URL comes from Knative
        pass


def run_scanner(name: str, scan: Callable[[str, dict], Iterable[Finding]]) -> int:
    """Run ``scan(target, config)`` and emit its findings. Returns the exit code."""
    target = os.environ.get("THUREON_TARGET") or (sys.argv[1] if len(sys.argv) > 1 else "")
    if not target:
        print("THUREON_TARGET is not set", file=sys.stderr)
        return 2
    config = json.loads(os.environ.get("THUREON_CONFIG") or "{}")
    sink = os.environ.get("K_SINK")
    for f in scan(target, config):
        if sink:
            _emit_cloudevent(sink, name, f)
        else:
            sys.stdout.write(json.dumps(asdict(f)) + "\n")
    sys.stdout.flush()
    return 0
