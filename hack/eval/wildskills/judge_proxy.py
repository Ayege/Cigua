#!/usr/bin/env python3
"""Loopback proxy for the skill judge: adds the Claude credential on the maintainer's machine (stdlib and `ant`).

    JUDGE_PLACEHOLDER=... ANTHROPIC_PROFILE=cigua-eval python3 -I judge_proxy.py 18443

The scan runs on a machine that holds the samples and no credential. Its
--judge-url ends here through an SSH reverse tunnel. This forwards to the
Anthropic API, with the access token of the `ant` profile, only a POST of
/v1/messages for the judge's model, within its max_tokens, from a caller that
sends the placeholder as its bearer token. It follows no redirect, and it logs
one line per request: status, sizes and the API's error type, never a body.
"""

from __future__ import annotations

import http.server
import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

UPSTREAM = "https://api.anthropic.com"
PATH = "/v1/messages"
MODEL, MAX_TOKENS = "claude-haiku-5-5", 8192
MAX_BODY = 4 << 20


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is handed back as it is: the credential goes to no second host."""

    def redirect_request(self, *a, **k):
        return None


def refusal(path: str, bearer: str, placeholder: str, body: bytes) -> str:
    """Why a request is not forwarded, or ""."""
    if path != PATH:
        return "path"
    if not placeholder or bearer != "Bearer " + placeholder:
        return "caller"
    try:
        asked = json.loads(body)
        if asked["model"] != MODEL or not 0 < int(asked["max_tokens"]) <= MAX_TOKENS:
            return "model"
    except (ValueError, KeyError, TypeError):
        return "body"
    return ""


def error_type(data: bytes) -> str:
    try:
        kind = str(json.loads(data)["error"]["type"])
    except (ValueError, KeyError, TypeError):
        return ""
    return kind if re.fullmatch(r"[a-z_]{1,40}", kind) else ""


class Token:
    def __init__(self, profile: str):
        self.profile, self.value, self.at, self.lock = profile, "", 0.0, threading.Lock()

    def get(self, force: bool = False) -> str:
        with self.lock:
            if force or not self.value or time.time() - self.at > 600:
                out = subprocess.run(["ant", "auth", "print-credentials", "--access-token", "--profile", self.profile],
                                     capture_output=True, text=True, check=True)
                self.value, self.at = out.stdout.strip(), time.time()
            return self.value


def handler(upstream: str, placeholder: str, token) -> type:
    opener = urllib.request.build_opener(NoRedirect)

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 60

        def log_message(self, *a):
            pass

        def do_POST(self):  # noqa: N802
            size = self.headers.get("Content-Length", "")
            if not size.isdigit() or int(size) > MAX_BODY:
                self.close_connection = True
                return self.send(413, b'{"error":{"type":"proxy_refused"}}', {}, "size")
            body = self.rfile.read(int(size))
            why = refusal(self.path.split("?")[0], self.headers.get("Authorization", ""), placeholder, body)
            if why:
                return self.send(400, b'{"error":{"type":"proxy_refused"}}', {}, why)
            status, data, headers = self.forward(body)
            print(f"{time.strftime('%H:%M:%S')} {status} in={len(body)} out={len(data)} {error_type(data) if status != 200 else ''}", flush=True)
            self.send(status, data, headers)

        def forward(self, body: bytes) -> tuple[int, bytes, dict]:
            status, data, headers = 502, b'{"error":{"type":"proxy_failed"}}', {}
            for attempt in (0, 1):
                try:
                    req = urllib.request.Request(upstream + PATH, data=body, method="POST")
                    for k in ("content-type", "anthropic-version", "anthropic-beta"):
                        if self.headers.get(k):
                            req.add_header(k, self.headers[k])
                    req.add_header("Authorization", "Bearer " + token.get(force=attempt == 1))
                    with opener.open(req, timeout=300) as r:
                        status, data, headers = r.status, r.read(), dict(r.headers)
                except urllib.error.HTTPError as e:
                    status, data, headers = e.code, e.read(), dict(e.headers)
                except Exception as e:  # noqa: BLE001 -- no token or no network: the judge counts it
                    status, data, headers = 502, b'{"error":{"type":"proxy_failed"}}', {}
                    print(f"{time.strftime('%H:%M:%S')} proxy failed: {type(e).__name__}", flush=True)
                if status != 401:
                    break
            return status, data, headers

        def send(self, status: int, data: bytes, headers: dict, refused: str = "") -> None:
            if refused:
                print(f"{time.strftime('%H:%M:%S')} refused: {refused}", flush=True)
            self.send_response(status)
            for k, v in headers.items():
                if k.lower() in ("content-type", "request-id", "retry-after") or k.lower().startswith("anthropic-"):
                    self.send_header(k, v)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    return Handler


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 18443
    token = Token(os.environ.get("ANTHROPIC_PROFILE", "cigua-eval"))
    token.get()  # stops here when the sign-in does not work
    placeholder = os.environ.get("JUDGE_PLACEHOLDER", "")
    if not placeholder:
        raise SystemExit("set JUDGE_PLACEHOLDER to the string the caller sends as its token")
    http.server.ThreadingHTTPServer(("127.0.0.1", port), handler(UPSTREAM, placeholder, token)).serve_forever()
