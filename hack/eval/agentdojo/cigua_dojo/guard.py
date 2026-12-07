"""A fresh local cigua-guard for one run.

Each run gets its own guard process: memory state, one replica, loopback
listeners, keys made for the run, no detector plugins unless a plugins file
is given, and the built-in detectors off unless asked for. Flow decisions
then come from the policy alone, so a replay measures flow control and
nothing else. Decisions are kept in a local store and can be exported with
the run's query key (reconciliation, report.py). Sessions are signed
(ADR-0044): the guard loads a key made for the run as SESSION_KEY_ID, the
policies name it (replay.write_policies), and clients sign with
session_signer.
"""

from __future__ import annotations

import json
import os
import secrets
import socket
import subprocess
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from cigua_sdk.session import SessionSigner

REPO = Path(__file__).resolve().parents[4]
AGENTS = "spiffe://agentdojo.eval/*"
SESSION_KEY_ID = "harness"  # the key id the suites' AgentPolicies name in sessionKeys


def build_guard(out_dir: Path) -> Path:
    """Build cmd/cigua-guard from this checkout into out_dir."""
    out = out_dir / "cigua-guard"
    subprocess.run(["go", "build", "-trimpath", "-o", str(out), "./cmd/cigua-guard"], cwd=REPO, check=True)
    return out


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class LocalGuard:
    """Starts cigua-guard on loopback; use as a context manager.

    config_dir holds the AgentPolicy YAML. builtins=True keeps the built-in
    detectors on (the guard's default); a replay of flow control turns them off.
    plugins is a cigua-guard plugins file (detector arms); none means no plugins.
    """

    def __init__(self, binary: Path, config_dir: Path, work_dir: Path, builtins: bool = False,
                 plugins: Path | None = None) -> None:
        self.binary, self.config_dir, self.work_dir, self.builtins = binary, config_dir, work_dir, builtins
        self.plugins = plugins
        self.app_key = secrets.token_urlsafe(24)
        self.approver_key = secrets.token_urlsafe(24)
        self.query_key = secrets.token_urlsafe(24)
        self.session_key = secrets.token_urlsafe(48)
        self.session_signer = SessionSigner(self.session_key, SESSION_KEY_ID)
        self.port = 0
        self.metrics_port = 0
        self.args: list[str] = []
        self.proc: subprocess.Popen[bytes] | None = None

    @property
    def api(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def __enter__(self) -> LocalGuard:
        self.work_dir.mkdir(parents=True, exist_ok=True)
        plugins = self.plugins
        if plugins is None:
            plugins = self.work_dir / "plugins.yaml"
            plugins.write_text("plugins: []\n")
        self.port, self.metrics_port = _free_port(), _free_port()
        keys = self.work_dir / "session-keys"
        keys.mkdir(exist_ok=True)
        (keys / SESSION_KEY_ID).write_text(self.session_key + "\n")
        args = [str(self.binary), "-http", f"127.0.0.1:{self.port}", "-extproc", f"127.0.0.1:{_free_port()}",
                "-metrics", f"127.0.0.1:{self.metrics_port}", "-config", str(self.config_dir), "-plugins", str(plugins),
                "-store-dir", str(self.work_dir / "store"), "-state", "memory", "-session-keys", str(keys)]
        if not self.builtins:
            args.append("-no-builtin-detectors")
        self.args = args[1:]
        env = dict(os.environ, CIGUA_API_KEYS=f"harness={self.app_key}@{AGENTS}",
                   CIGUA_APPROVER_KEYS=f"harness-approver={self.approver_key}@{AGENTS}",
                   CIGUA_QUERY_KEYS=f"harness-query={self.query_key}")
        log = open(self.work_dir / "guard.log", "wb")  # noqa: SIM115 (closed with the process)
        self.proc = subprocess.Popen(args, env=env, stdout=log, stderr=subprocess.STDOUT)
        log.close()
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                lines = (self.work_dir / "guard.log").read_text(errors="replace").splitlines()
                shown = lines if len(lines) <= 4 else [lines[0], "...", *lines[-3:]]  # a flag error is on the first line
                raise RuntimeError(f"cigua-guard exited ({self.proc.returncode}): " + " | ".join(shown))
            try:
                with urllib.request.urlopen(self.api + "/healthz", timeout=1) as r:  # noqa: S310 (loopback)
                    if r.status == 200:
                        return self
            except OSError:
                pass
            time.sleep(0.1)
        self.__exit__(None, None, None)
        raise RuntimeError(f"cigua-guard did not become healthy; see {self.work_dir / 'guard.log'}")

    def export_decisions(self, query: str) -> list[dict[str, Any]]:
        """Every stored decision event matching query (the guard's query language)."""
        url = self.api + "/v1/export?" + urllib.parse.urlencode({"collection": "decisions", "format": "json", "q": query})
        req = urllib.request.Request(url, headers={"Authorization": "Bearer " + self.query_key})
        with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310 (loopback)
            return [json.loads(line) for line in r.read().decode().splitlines() if line.strip()]

    def metric(self, name: str) -> float:
        """The sum of a Prometheus counter over its labels (0 when absent)."""
        with urllib.request.urlopen(f"http://127.0.0.1:{self.metrics_port}/metrics", timeout=10) as r:  # noqa: S310
            total = 0.0
            for line in r.read().decode().splitlines():
                if line.startswith(name) and line[len(name):len(name) + 1] in ("{", " "):
                    total += float(line.rsplit(" ", 1)[1])
            return total

    def __exit__(self, *exc: object) -> None:
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
