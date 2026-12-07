"""Session claims (ADR-0044): the session id the guard verifies.

The expected claim was built with openssl, not with this SDK (header and
payload are compact JSON with sorted keys, base64url without padding, HMAC-
SHA256 over "header.payload"); core/app/sessionid_test.go verifies the same
string in the guard.
"""

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from cigua_sdk.agent import CiguaAgent
from cigua_sdk.scan import CiguaScan
from cigua_sdk.session import CLAIM_HEADER, SessionSigner

KEY = "0123456789abcdef0123456789abcdef"
AGENT = "spiffe://acme.dev/ns/support/sa/bot"
ISSUED = 1796731200  # 2026-12-08T12:00:00Z
VECTOR = (
    "eyJhbGciOiJIUzI1NiIsImtpZCI6ImsxIiwidHlwIjoiY2lndWEtc2Vzc2lvbitqd3QifQ."
    "eyJleHAiOjE3OTY3MzE1MDAsImlhdCI6MTc5NjczMTIwMCwic2lkIjoidGFzay00MiIsInN1YiI6InNwaWZmZTovL2FjbWUuZGV2L25zL3N1cHBvcnQvc2EvYm90In0."
    "veFXwS4glJ31W-2l9ZYb1INgvsyFZoNx9o89ZTXvmig"
)


def test_claim_matches_the_openssl_vector():
    s = SessionSigner(KEY, "k1", ttl=300)
    assert s.claim(AGENT, "task-42", now=ISSUED) == VECTOR
    # The key may be bytes, and is used without surrounding white space,
    # as the guard reads a key file.
    assert SessionSigner(("  " + KEY + "\n").encode(), "k1").claim(AGENT, "task-42", now=ISSUED + 0.9) == VECTOR


@pytest.mark.parametrize("kwargs", [
    {"key": "x" * 31, "key_id": "k1"},  # shorter than the hash output (RFC 2104 §3)
    {"key": KEY, "key_id": ""},
    {"key": KEY, "key_id": "../k1"},  # not a key name (a file in the guard's key directory)
    {"key": KEY, "key_id": "k1", "ttl": 0},
    {"key": KEY, "key_id": "k1", "ttl": 86401},  # beyond the guard's 24h bound
])
def test_signer_refuses_what_the_guard_would(kwargs):
    with pytest.raises(ValueError):
        SessionSigner(**kwargs)


@pytest.mark.parametrize("agent,session", [("", "s"), (AGENT, ""), (AGENT, "a\tb"), (AGENT, "x" * 1025)])
def test_claim_refuses_ids_the_guard_would(agent, session):
    with pytest.raises(ValueError):
        SessionSigner(KEY, "k1").claim(agent, session, now=ISSUED)


def test_from_env():
    assert SessionSigner.from_env({}) is None
    s = SessionSigner.from_env({"CIGUA_SESSION_KEY": KEY + "\n", "CIGUA_SESSION_KEY_ID": "k1"})
    assert s is not None and s.claim(AGENT, "task-42", now=ISSUED) == VECTOR
    with pytest.raises(ValueError):  # half configured is a mistake, not "no claims"
        SessionSigner.from_env({"CIGUA_SESSION_KEY": KEY})


SEEN: list[dict[str, str]] = []


class Server(BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        SEEN.append(dict(self.headers))
        body = b'{"action": "allow"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


@pytest.fixture(scope="module")
def base():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Server)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


def test_scan_client_sends_a_claim_for_its_session(base):
    signer = SessionSigner(KEY, "k1")
    signer._now = lambda: ISSUED  # type: ignore[method-assign]
    SEEN.clear()
    with CiguaScan(base, agent=AGENT, session="task-42", session_signer=signer) as c:
        c.scan("hello")
        c.toolcall("lookup", {}, server="crm")
    with CiguaScan(base, agent=AGENT, session_signer=signer) as c:  # no session: nothing to sign
        c.scan("hello")
    assert [h.get(CLAIM_HEADER) for h in SEEN] == [VECTOR, VECTOR, None]
    assert SEEN[0].get("X-Cigua-Session") == "task-42"
    with pytest.raises(ValueError):  # a claim names the agent
        CiguaScan(base, session="task-42", session_signer=signer)


def test_agent_session_headers():
    assert CiguaAgent.headers("t1") == {"X-Cigua-Session": "t1"}
    signer = SessionSigner(KEY, "k1")
    signer._now = lambda: ISSUED  # type: ignore[method-assign]
    a = CiguaAgent("http://guard", agent=AGENT, session_signer=signer)
    assert a.session_headers("task-42") == {"X-Cigua-Session": "task-42", CLAIM_HEADER: VECTOR}
    assert CiguaAgent("http://guard", agent=AGENT).session_headers("t1") == {"X-Cigua-Session": "t1"}
