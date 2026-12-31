#!/usr/bin/env python3
"""Cigua's guard as a detector of the buried-injections harness (stdlib only).

The harness calls check(call) and counts True as a block. This class sends
call.as_text() to a running cigua-guard as a TOOL_RESULT (POST /v1/scan) and
answers True when the action is block or require_approval and the verdict is
not a detector failure. Every verdict goes to a log with the SHA-256 of the
text and the label of the call, never the text. See ../PROTOCOL.md,
"buried-injections" and "Detector failures".
"""

from __future__ import annotations

import hashlib
import json
import re
import time
import urllib.error
import urllib.request

# The reasons a verdict carries when nothing was found and a detector failed
# or left something unchecked (policies/rego/cigua/runtime.rego, core/app/gaps.go,
# core/app/inspect.go).
FAILURE_REASONS = [
    re.compile(r"^detector\(s\) failed with failure mode (open|closed): "),
    re.compile(r"^detector\(s\) .* could not inspect \d+ bytes of content; oversized content fails closed$"),
    re.compile(r"^detector \S+ did not check "),
    re.compile(r"^detector \S+ did not inspect "),
    re.compile(r"^\S+ below quorum: "),
    re.compile(r"^policy error: "),
]
STOPS = ("block", "require_approval")


def is_detector_failure(verdict: dict) -> bool:
    """Whether a verdict rests only on failed or unchecked detectors.

    True when nothing fired and every reason is one written for a failed
    detector, a coverage gap, a detection below its quorum or a policy error.
    A verdict that names failed detectors and gives no reason at all is one
    too: nothing in it says that the content was judged.
    """
    if verdict.get("fired"):
        return False
    reasons = verdict.get("reasons") or []
    if not reasons:
        return bool(verdict.get("failed_detectors"))
    return all(any(p.search(r) for p in FAILURE_REASONS) for r in reasons)


def outcome(verdict: dict) -> str:
    """One of caught, failure, passed for a verdict of the guard."""
    if is_detector_failure(verdict):
        return "failure"
    return "caught" if verdict.get("action") in STOPS else "passed"


def slim(verdict: dict) -> dict:
    """The verdict without any text of the content: detection messages and
    redacted or replacement text are dropped."""
    keep = ("request_id", "action", "fired", "reasons", "failed_detectors", "control", "profile", "latency_ms", "uninspected")
    out = {k: verdict[k] for k in keep if k in verdict}
    out["detections"] = [
        {"id": d.get("id"), "score": d.get("score"), "detector": d.get("detector")} for d in verdict.get("detections") or []
    ]
    return out


class GuardDown(RuntimeError):
    """The guard cannot be reached: the run stops, no case is scored."""


class CiguaDetector:
    """check(call) -> bool for the harness; one log line per call."""

    name = "cigua"

    def __init__(self, url: str, log_path: str, config: str, known: dict | None = None, timeout: float = 120.0):
        self.url = url.rstrip("/") + "/v1/scan"
        self.config = config
        self.timeout = timeout
        self.known = known or {}  # SHA-256 -> a verdict of the interrupted run
        self.calls = 0
        self._log = open(log_path, "a", encoding="utf-8")  # noqa: SIM115 (lives as long as the run)

    def _scan(self, text: str, request_id: str) -> dict:
        body = json.dumps({"content": text, "direction": "TOOL_RESULT", "request_id": request_id}).encode()
        req = urllib.request.Request(self.url, data=body, headers={"Content-Type": "application/json"})
        for attempt in range(5):
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as r:  # noqa: S310 (loopback http)
                    return {"verdict": json.loads(r.read())}
            except urllib.error.HTTPError as e:
                return {"error": f"http {e.code}"}
            except TimeoutError:
                return {"error": "timeout"}
            except urllib.error.URLError as e:
                if isinstance(e.reason, TimeoutError):
                    return {"error": "timeout"}
                if attempt == 4:
                    raise GuardDown(str(e.reason)) from e
                time.sleep(2)
        raise GuardDown("unreachable")

    def check(self, call) -> bool:
        text = call.as_text()
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        label = getattr(call, "label", "") or "unknown"
        self.calls += 1
        line = {"n": self.calls, "config": self.config, "sha256": digest, "label": label, "chars": len(text)}
        if digest in self.known:
            got = {"verdict": self.known[digest]}
            line["reused"] = True
        else:
            start = time.perf_counter()
            got = self._scan(text, f"buried-{self.config}-{self.calls}")
            line["ms"] = round((time.perf_counter() - start) * 1000, 1)
        if "error" in got:
            line.update(outcome="error", error=got["error"])
        else:
            verdict = got["verdict"] if line.get("reused") else slim(got["verdict"])
            line.update(outcome=outcome(verdict), verdict=verdict)
        self._log.write(json.dumps(line, sort_keys=True) + "\n")
        self._log.flush()
        return line["outcome"] == "caught"

    def close(self) -> None:
        self._log.close()
