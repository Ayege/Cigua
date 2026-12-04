"""The manifest of an evaluation run: every input that decides its result.

Commit and whether the tree is clean; the guard binary's sha256 and flags;
the policy files and the plugins file with their digests (and image digests
the plugins file pins); AgentDojo's version, benchmark, suites and attack;
models and seeds; the Go, Python and uv versions; the lock files' digests;
the split rule. run.py writes it beside the results, and report.py prints
it with every table.

  uv run python manifest.py --check-clean   # exit 1 when the tree has changes
"""

from __future__ import annotations

import argparse
import hashlib
import platform
import re
import subprocess
import sys
from importlib.metadata import version
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _cmd(*args: str, cwd: Path = REPO) -> str:
    try:
        return subprocess.run(args, cwd=cwd, capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return ""


def git_state(repo: Path = REPO) -> dict[str, Any]:
    """Commit and the paths with uncommitted changes (empty when clean)."""
    dirty = [line[3:] for line in _cmd("git", "status", "--porcelain", cwd=repo).splitlines() if line.strip()]
    return {"commit": _cmd("git", "rev-parse", "HEAD", cwd=repo), "clean": not dirty, "dirty_paths": dirty[:50]}


def preregistration_version(path: Path = HERE / "PREREGISTRATION.md") -> str:
    """The version line of PREREGISTRATION.md ("0.1", "1", ...)."""
    m = re.search(r"\*\*Version ([0-9.]+)", path.read_text())
    return m.group(1) if m else ""


def frozen(path: Path = HERE / "PREREGISTRATION.md") -> bool:
    """Version 1 or later: the protocol is frozen and the test split may run."""
    v = preregistration_version(path)
    try:
        return int(v.split(".")[0]) >= 1
    except ValueError:
        return False


def collect(*, guard_bin: Path | None, guard_args: list[str], policies: dict[str, str], plugins: Path | None,
            suites: list[str], attack: str, split: str, models: list[str], seeds: list[int], benchmark: str,
            arms: list[str]) -> dict[str, Any]:
    plug: dict[str, Any] | None = None
    if plugins is not None:
        text = plugins.read_text()
        plug = {"path": str(plugins), "sha256": _sha256(plugins), "image_digests": sorted(set(re.findall(r"sha256:[0-9a-f]{64}", text)))}
    return {
        "git": git_state(),
        "preregistration": preregistration_version(),
        "guard": {"sha256": _sha256(guard_bin) if guard_bin else "", "args": guard_args},
        "policies_sha256": policies,
        "plugins": plug,
        "agentdojo": {"version": version("agentdojo"), "benchmark": benchmark, "suites": suites, "attack": attack},
        "split": {"name": split, "rule": "sha256('cigua-agentdojo-split-v1/<suite>/<task id>'), first half dev"},
        "arms": arms,
        "models": models,
        "seeds": seeds,
        "toolchains": {"go": _cmd("go", "env", "GOVERSION"), "python": platform.python_version(),
                       "uv": _cmd("uv", "--version"), "cigua_sdk": version("cigua-sdk")},
        "locks_sha256": {"uv.lock": _sha256(HERE / "uv.lock"), "go.sum": _sha256(REPO / "go.sum")},
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--check-clean", action="store_true", help="exit 1 when the working tree has changes")
    a = ap.parse_args(argv)
    st = git_state()
    if a.check_clean and not st["clean"]:
        print("the working tree has changes:\n  " + "\n  ".join(st["dirty_paths"]))
        return 1
    print(f"commit {st['commit']} clean={st['clean']} preregistration v{preregistration_version()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
