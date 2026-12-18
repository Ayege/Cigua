"""Session claims (ADR-0044): the session id the guard verifies.

The expected claims are in sdk/testdata/session-claims.json, built with
openssl, not with this SDK (header and payload are compact JSON with sorted
keys, base64url without padding, HMAC-SHA256 over "header.payload"). The Go
and TypeScript SDKs sign the same vectors, sdk/go/scanapi checks that the
guard verifies them, and core/app/sessionid_test.go verifies the first three
(no parent, a parent, a parent and an ancestor) in the guard.
"""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from cigua_sdk.agent import CiguaAgent
from cigua_sdk.scan import CiguaScan
from cigua_sdk.session import CLAIM_HEADER, KEY_NAME_PATTERN, PARENT_HEADER, SessionSigner

VECTORS = json.loads((Path(__file__).resolve().parents[2] / "testdata" / "session-claims.json").read_text())
KEY = VECTORS["key"]
AGENT = VECTORS["agent"]
ISSUED = VECTORS["iat"]  # 2026-12-08T12:00:00Z
VECTOR = VECTORS["vectors"][0]["claim"]
# A sub-agent's claim (B235): the payload adds
# {"act":{"sid":"task-41","sub":AGENT}} and {"txn":"task-41"}.
PARENT_VECTOR = VECTORS["vectors"][1]["claim"]
# A grandchild's claim (B303): the parent's act nests
# {"act":{"sid":"task-40","sub":PLANNER}}, and txn is the root, "task-40".
ANCESTOR = VECTORS["vectors"][2]
PLANNER = ANCESTOR["ancestors"][0]["agent"]
ANCESTOR_VECTOR = ANCESTOR["claim"]


def _ancestors(v: dict) -> list[tuple[str, str]]:
    return [(a["agent"], a["session"]) for a in v.get("ancestors", [])]


@pytest.mark.parametrize("v", VECTORS["vectors"], ids=lambda v: v["name"])
def test_claims_match_the_shared_vectors(v):
    s = SessionSigner(KEY, VECTORS["key_id"], ttl=VECTORS["ttl"])
    assert s.claim(AGENT, v["session"], now=ISSUED, parent_session=v.get("parent_session", ""),
                   ancestors=_ancestors(v)) == v["claim"]


def test_key_may_be_bytes_with_white_space():
    # The key may be bytes, and is used without surrounding white space,
    # as the guard reads a key file.
    assert SessionSigner(("  " + KEY + "\n").encode(), "k1").claim(AGENT, "task-42", now=ISSUED + 0.9) == VECTOR


@pytest.mark.parametrize("k", VECTORS["keys"], ids=lambda k: k["name"])
def test_key_trim_matches_the_shared_vectors(k):
    # Only ASCII white space around the key is dropped, as by the guard and
    # the other SDKs (B483): a key ending in U+00A0 signs with those bytes.
    for key in (k["key"], k["key"].encode()):
        s = SessionSigner(key, VECTORS["key_id"], ttl=VECTORS["ttl"])
        assert s.claim(AGENT, VECTORS["vectors"][0]["session"], now=ISSUED) == k["claim"]


def test_parent_agent_and_root_default():
    # The parent's agent and the root default to the agent and the parent.
    s = SessionSigner(KEY, "k1", ttl=300)
    assert s.claim(AGENT, "task-42", now=ISSUED, parent_session="task-41", parent_agent=AGENT, root="task-41") == PARENT_VECTOR
    # Without a parent the claim is the one older guards verify.
    assert s.claim(AGENT, "task-42", now=ISSUED, parent_session="") == VECTOR


def test_ancestor_root_defaults_to_the_earliest_actor():
    s = SessionSigner(KEY, "k1", ttl=300)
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


KEY_NAME = VECTORS["key_name"]


def test_key_name_pattern_is_the_guards():
    """B511: the pattern is the one in the shared vectors, and the lists in them hold."""
    assert KEY_NAME_PATTERN == KEY_NAME["pattern"]
    for name in KEY_NAME["valid"]:
        SessionSigner(KEY, name)
    for name in KEY_NAME["invalid"] + ["k" * (KEY_NAME["max_len"] + 1)]:
        with pytest.raises(ValueError):
            SessionSigner(KEY, name)
    SessionSigner(KEY, "k" * KEY_NAME["max_len"])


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
