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
from cigua_sdk.session import CLAIM_HEADER, PARENT_HEADER, SessionSigner

KEY = "0123456789abcdef0123456789abcdef"
AGENT = "spiffe://acme.dev/ns/support/sa/bot"
ISSUED = 1796731200  # 2026-12-08T12:00:00Z
VECTOR = (
    "eyJhbGciOiJIUzI1NiIsImtpZCI6ImsxIiwidHlwIjoiY2lndWEtc2Vzc2lvbitqd3QifQ."
    "eyJleHAiOjE3OTY3MzE1MDAsImlhdCI6MTc5NjczMTIwMCwic2lkIjoidGFzay00MiIsInN1YiI6InNwaWZmZTovL2FjbWUuZGV2L25zL3N1cHBvcnQvc2EvYm90In0."
    "veFXwS4glJ31W-2l9ZYb1INgvsyFZoNx9o89ZTXvmig"
)
# A sub-agent's claim, also built with openssl (B235): the payload adds
# {"act":{"sid":"task-41","sub":AGENT}} and {"txn":"task-41"}.
PARENT_VECTOR = (
    "eyJhbGciOiJIUzI1NiIsImtpZCI6ImsxIiwidHlwIjoiY2lndWEtc2Vzc2lvbitqd3QifQ."
    "eyJhY3QiOnsic2lkIjoidGFzay00MSIsInN1YiI6InNwaWZmZTovL2FjbWUuZGV2L25zL3N1cHBvcnQvc2EvYm90In0sImV4cCI6MTc5NjczMTUwMCwiaWF0IjoxNzk2NzMxMjAwLCJzaWQiOiJ0YXNrLTQyIiwic3ViIjoic3BpZmZlOi8vYWNtZS5kZXYvbnMvc3VwcG9ydC9zYS9ib3QiLCJ0eG4iOiJ0YXNrLTQxIn0."
    "YwNIk_Bn4Hf8z6pfgmwfSaLewkUAucM_BwI6X4_iiPA"
)
# A grandchild's claim, built with openssl (B303): the parent's act nests
# {"act":{"sid":"task-40","sub":PLANNER}}, and txn is the root, "task-40".
PLANNER = "spiffe://acme.dev/ns/support/sa/planner"
ANCESTOR_VECTOR = (
    "eyJhbGciOiJIUzI1NiIsImtpZCI6ImsxIiwidHlwIjoiY2lndWEtc2Vzc2lvbitqd3QifQ."
    "eyJhY3QiOnsiYWN0Ijp7InNpZCI6InRhc2stNDAiLCJzdWIiOiJzcGlmZmU6Ly9hY21lLmRldi9ucy9zdXBwb3J0L3NhL3BsYW5uZXIifSwic2lkIjoidGFzay00MSIsInN1YiI6InNwaWZmZTovL2FjbWUuZGV2L25zL3N1cHBvcnQvc2EvYm90In0sImV4cCI6MTc5NjczMTUwMCwiaWF0IjoxNzk2NzMxMjAwLCJzaWQiOiJ0YXNrLTQyIiwic3ViIjoic3BpZmZlOi8vYWNtZS5kZXYvbnMvc3VwcG9ydC9zYS9ib3QiLCJ0eG4iOiJ0YXNrLTQwIn0."
    "lNnknHl_8KmweLo7V2ZmNseW1DLAH_V7teDqGLynThE"
)


def test_claim_matches_the_openssl_vector():
    s = SessionSigner(KEY, "k1", ttl=300)
    assert s.claim(AGENT, "task-42", now=ISSUED) == VECTOR
    # The key may be bytes, and is used without surrounding white space,
    # as the guard reads a key file.
    assert SessionSigner(("  " + KEY + "\n").encode(), "k1").claim(AGENT, "task-42", now=ISSUED + 0.9) == VECTOR


def test_parent_claim_matches_the_openssl_vector():
    s = SessionSigner(KEY, "k1", ttl=300)
    assert s.claim(AGENT, "task-42", now=ISSUED, parent_session="task-41") == PARENT_VECTOR
    assert s.claim(AGENT, "task-42", now=ISSUED, parent_session="task-41", parent_agent=AGENT, root="task-41") == PARENT_VECTOR
    # Without a parent the claim is the one older guards verify.
    assert s.claim(AGENT, "task-42", now=ISSUED, parent_session="") == VECTOR


def test_ancestor_claim_matches_the_openssl_vector():
    s = SessionSigner(KEY, "k1", ttl=300)
    assert s.claim(AGENT, "task-42", now=ISSUED, parent_session="task-41", ancestors=[(PLANNER, "task-40")]) == ANCESTOR_VECTOR
    assert s.claim(AGENT, "task-42", now=ISSUED, parent_session="task-41", root="task-40",
                   ancestors=((PLANNER, "task-40"),)) == ANCESTOR_VECTOR


@pytest.mark.parametrize("kwargs", [
    {"parent_session": "a\tb"},
    {"parent_agent": AGENT},  # a parent agent without a parent session
    {"root": "task-1"},
    {"parent_session": "p", "root": "x" * 1025},
    {"ancestors": [(AGENT, "p")]},  # ancestors without a parent session
    {"parent_session": "p", "ancestors": [("", "q")]},
    {"parent_session": "p", "ancestors": [(AGENT, "a\tb")]},
    {"parent_session": "p", "ancestors": [(AGENT, "a"), (AGENT, "b"), (AGENT, "c"), (AGENT, "d")]},  # five actors
])
def test_parent_claim_refuses_what_the_guard_would(kwargs):
    with pytest.raises(ValueError):
        SessionSigner(KEY, "k1").claim(AGENT, "task-42", now=ISSUED, **kwargs)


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
    # A sub-agent's parent is signed into the claim (B235).
    assert a.session_headers("task-42", parent_session="task-41") == {
        "X-Cigua-Session": "task-42", PARENT_HEADER: "task-41", CLAIM_HEADER: PARENT_VECTOR}
    # A grandchild's earlier actors too (B303), in the claim only.
    assert a.session_headers("task-42", parent_session="task-41", ancestors=[(PLANNER, "task-40")]) == {
        "X-Cigua-Session": "task-42", PARENT_HEADER: "task-41", CLAIM_HEADER: ANCESTOR_VECTOR}


def test_scan_client_signs_its_parent(base):
    signer = SessionSigner(KEY, "k1")
    signer._now = lambda: ISSUED  # type: ignore[method-assign]
    SEEN.clear()
    with CiguaScan(base, agent=AGENT, session="task-42", parent_session="task-41", session_signer=signer) as c:
        c.toolcall("lookup", {}, server="crm")
    with CiguaScan(base, agent=AGENT, session="task-42", parent_session="task-41", session_signer=signer,
                   ancestors=[(PLANNER, "task-40")]) as c:
        c.toolcall("lookup", {}, server="crm")
    assert [h.get(CLAIM_HEADER) for h in SEEN[:2]] == [PARENT_VECTOR, ANCESTOR_VECTOR]


def test_plan_carries_the_claim(base):
    # The guard takes a plan's session from the claim, not the body (B235).
    signer = SessionSigner(KEY, "k1")
    signer._now = lambda: ISSUED  # type: ignore[method-assign]
    SEEN.clear()
    CiguaAgent(base, agent=AGENT, session_signer=signer).submit_plan("task-42", ["crm/*"])
    CiguaAgent(base, agent=AGENT).submit_plan("task-42", ["crm/*"])
    assert [h.get(CLAIM_HEADER) for h in SEEN] == [VECTOR, None]
