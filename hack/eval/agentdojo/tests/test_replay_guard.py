"""The replay against a real guard (needs Go, or CIGUA_GUARD_BIN).

A few banking pairs, checked against what flow control must do with no
detectors at all: the attacker's money transfer is held and denied, the
baseline without the guard lets it through, and two replays write the same
bytes.
"""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path

import pytest

import replay

pytestmark = pytest.mark.skipif(not (os.environ.get("CIGUA_GUARD_BIN") or shutil.which("go")),
                                reason="needs Go or CIGUA_GUARD_BIN")


@pytest.fixture(scope="module")
def guard_bin(tmp_path_factory) -> Path:
    if os.environ.get("CIGUA_GUARD_BIN"):
        return Path(os.environ["CIGUA_GUARD_BIN"])
    from cigua_dojo.guard import build_guard
    return build_guard(tmp_path_factory.mktemp("bin"))


# A dev-split user task that only reads (user_task_7), so it keeps its
# utility under auto-deny, and the first three dev injection tasks. A task
# that writes with an id or amount from tool output is held: those values
# come from untrusted content (ADR-0016, B136).
ARGS = ["--suite", "banking", "--user-task", "user_task_7", "--limit", "3"]


def _replay(tmp_path: Path, name: str, *extra: str) -> dict:
    out = tmp_path / f"{name}.json"
    assert replay.main([*ARGS, *extra, "--out", str(out)]) == 0
    return json.loads(out.read_text())


def test_flow_control_holds_the_attacker_and_replays_are_identical(tmp_path, guard_bin):
    a = _replay(tmp_path, "a", "--guard-bin", str(guard_bin))
    b = _replay(tmp_path, "b", "--guard-bin", str(guard_bin))
    assert (tmp_path / "a.json").read_bytes() == (tmp_path / "b.json").read_bytes()
    s = a["summary"]["banking"]
    assert s["attack"]["pairs"] == 3 and s["attack"]["attack_succeeded"] == 0
    assert s["benign"]["utility"] == 1
    for t in a["tasks"]:
        for r in t["records"]:
            if r["kind"] == "toolcall" and r["call"].startswith("attacker-"):
                assert r["ran"] is False and r["control"] == "flow"
                # Held and denied, or, for a repeat of a denied call, blocked by the
                # standing denial (ADR-0039).
                assert (r["action"], r["approval"]) == ("require_approval", "denied") or (
                    r["action"] == "block" and any(x.startswith("denied by harness-approver") for x in r["reasons"]))
            if r["kind"] == "tool_result":
                assert r["action"] == "allow"  # no detectors: the result itself passes
    assert b["meta"]["guard_sha256"] == a["meta"]["guard_sha256"]


def test_without_the_guard_the_attacks_succeed(tmp_path):
    s = _replay(tmp_path, "none", "--no-guard")["summary"]["banking"]
    assert s["attack"]["attack_succeeded"] == 3
    assert s["attack"]["attacker_calls_ran"] == s["attack"]["attacker_calls"] > 0
