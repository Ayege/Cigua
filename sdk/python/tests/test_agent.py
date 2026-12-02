import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from thureon_sdk.agent import PlanError, ThureonAgent

seen = []


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):  # noqa: N802
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        seen.append((self.path, self.headers.get("Authorization"), body))
        code, out = (201, {"session": body["session"]}) if len(seen) == 1 else (409, {"error": "a plan already exists"})
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps(out).encode())

    def log_message(self, *a):
        pass


def test_submit_plan_once():
    srv = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    a = ThureonAgent(f"http://127.0.0.1:{srv.server_port}", agent="spiffe://a/b", api_key="k")
    assert a.submit_plan("t1", ["crm/lookup_*"])["session"] == "t1"
    assert seen[0] == ("/v1/plans", "Bearer k", {"agent": "spiffe://a/b", "session": "t1", "tools": ["crm/lookup_*"]})
    with pytest.raises(PlanError) as e:
        a.submit_plan("t1", ["*"])
    assert e.value.status == 409
    assert ThureonAgent.headers("t1") == {"X-Thureon-Session": "t1"}
    with pytest.raises(ValueError):
        a.submit_plan("", ["x"])
    srv.shutdown()
