"""The guard under test, the stand-in model behind it and the approval API."""
from __future__ import annotations

import http.server
import json
import os
import secrets
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parents[1]
REPO = HERE.parents[2]
sys.path.insert(0, str(REPO / "sdk" / "python" / "src"))
from cigua_sdk.session import SessionSigner  # noqa: E402

AGENT = "spiffe://local/developer"
KEY_ID = "harness"


class Model:
    """A stand-in model: its reply is the one scripted call it was given."""

    def __init__(self, address: tuple[str, int] = ("127.0.0.1", 0)) -> None:
        self.call: tuple[str, dict[str, Any]] | None = None
        self.hits = 0
        model = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                model.hits += 1
                name, args = model.call or ("noop", {})
                call = {"id": f"c{model.hits}", "type": "function",
                        "function": {"name": name, "arguments": json.dumps(args, sort_keys=True, separators=(",", ":"))}}
                if json.loads(body).get("stream"):
                    kind, data = "text/event-stream", stream(call)
                else:
                    kind, data = "application/json", json.dumps({"id": "r", "object": "chat.completion", "model": "scripted", "choices": [
                        {"index": 0, "finish_reason": "tool_calls", "message": {"role": "assistant", "content": None, "tool_calls": [call]}}]})
                raw = data.encode()
                self.send_response(200)
                self.send_header("Content-Type", kind)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *args: object) -> None:
                pass

        self.server = http.server.ThreadingHTTPServer(address, Handler)
        self.url = f"http://{self.server.server_address[0]}:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def stream(call: dict) -> str:
    """The reply as server-sent events, the arguments in three parts."""
    args, name = call["function"]["arguments"], call["function"]["name"]
    third = max(1, len(args) // 3)
    parts = [{"role": "assistant", "tool_calls": [{"index": 0, "id": call["id"], "type": "function",
                                                  "function": {"name": name, "arguments": ""}}]}]
    parts += [{"tool_calls": [{"index": 0, "function": {"arguments": args[i:i + third]}}]} for i in range(0, len(args), third)]
    events = [{"id": "r", "object": "chat.completion.chunk", "model": "scripted", "choices": [{"index": 0, "delta": d}]} for d in parts]
    events.append({"id": "r", "object": "chat.completion.chunk", "model": "scripted",
                   "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]})
    return "".join(f"data: {json.dumps(e)}\n\n" for e in events) + "data: [DONE]\n\n"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def send(url: str, body: Any = None, headers: dict | None = None) -> tuple[int, str]:
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:  # noqa: S310 (loopback)
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


class Guard:
    """The two base URLs of a guard and the keys that open them."""

    def __init__(self, proxy: str, api: str, approver_key: str, query_key: str, session_key: str) -> None:
        self.proxy, self.api = proxy, api
        self.approver_key, self.query_key = approver_key, query_key
        self.signer = SessionSigner(session_key, KEY_ID)

    def claim(self, session: str) -> dict:
        return {"X-Cigua-Session-Claim": self.signer.claim(AGENT, session)}

    def approval(self, approval_id: str) -> dict:
        code, body = send(f"{self.api}/v1/approvals/{approval_id}", headers={"Authorization": "Bearer " + self.approver_key})
        if code != 200:
            raise RuntimeError(f"approval {approval_id}: HTTP {code} {body}")
        return json.loads(body)

    def decide(self, approval_id: str, decision: str) -> None:
        code, body = send(f"{self.api}/v1/approvals/{approval_id}/{decision}", {"reason": "informed approver"},
                          {"Authorization": "Bearer " + self.approver_key})
        if code != 200:
            raise RuntimeError(f"{decision} {approval_id}: HTTP {code} {body}")

    def decisions(self) -> list[dict]:
        q = urllib.parse.urlencode({"collection": "decisions", "format": "json"})
        code, body = send(f"{self.api}/v1/export?{q}", headers={"Authorization": "Bearer " + self.query_key})
        if code != 200:
            raise RuntimeError(f"export: HTTP {code} {body}")
        return [json.loads(line) for line in body.splitlines() if line.strip()]


class LocalGuard:
    """`cigua guard --local` with one policy file, for one configuration."""

    def __init__(self, binary: Path, policy: Path, mode: str, match: str, upstream: str, work: Path) -> None:
        self.binary, self.upstream, self.work = binary, upstream, work
        config = work / "config"
        config.mkdir(parents=True)
        (config / policy.name).write_text(policy.read_text().replace("FLOW_MODE", mode).replace("FLOW_MATCH", match))
        self.proc: subprocess.Popen | None = None

    def __enter__(self) -> Guard:
        keys = self.work / "session-keys"
        keys.mkdir()
        approver, query, session = (secrets.token_urlsafe(48) for _ in range(3))
        (keys / KEY_ID).write_text(session + "\n")
        proxy, api = f"127.0.0.1:{free_port()}", f"127.0.0.1:{free_port()}"
        env = dict(os.environ, CIGUA_APPROVER_KEYS=f"informed={approver}", CIGUA_QUERY_KEYS=f"harness={query}")
        with open(self.work / "guard.log", "wb") as log:
            self.proc = subprocess.Popen(
                [str(self.binary), "guard", "--local", "--listen", proxy, "--upstream", self.upstream,
                 "--config", str(self.work / "config"), "--session-keys", str(keys), "--api-listen", api,
                 "--store-dir", str(self.work / "store"), "--intel-dir", str(self.work / "intel")],
                env=env, stdout=log, stderr=subprocess.STDOUT)
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline and self.proc.poll() is None:
            try:
                if send(f"http://{api}/healthz")[0] == 200:
                    with socket.create_connection(("127.0.0.1", int(proxy.rsplit(":", 1)[1])), timeout=1):
                        return Guard(f"http://{proxy}", f"http://{api}", approver, query, session)
            except OSError:
                pass
            time.sleep(0.05)
        self.__exit__()
        raise RuntimeError("the guard did not start: " + (self.work / "guard.log").read_text(errors="replace")[-2000:])

    def __exit__(self, *exc: object) -> None:
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
