"""Scan API client against replies that are not a verdict.

The fake server answers by path prefix, so each test picks a reply with the
client's base URL.
"""

import threading
import urllib.request
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import pytest

from cigua_sdk.scan import CiguaConfigError, CiguaScan, CiguaUnavailable, Verdict

# prefix -> (status, body bytes)
REPLIES: dict[str, tuple[int, bytes]] = {
    "empty": (200, b""),
    "no-action": (200, b'{"fired": []}'),
    "unknown-action": (200, b'{"action": "permit"}'),
    "list": (200, b'[{"action": "allow"}]'),
    "html": (200, b"<html>login</html>"),
    "bad-redacted": (200, b'{"action": "redact", "redacted": 7}'),
    "flag": (200, b'{"action": "flag", "fired": ["CG-PI-001"]}'),
    "bad-body": (200, b'{"action": "redact", "body": 7}'),
    "bad-verdicts": (200, b'{"action": "allow", "verdicts": "allow"}'),
    "401": (401, b'{"error": "invalid or missing API key"}'),
}
for _code in (400, 403, 404, 405, 408, 413, 429, 500, 501, 502, 503, 504):
    REPLIES[str(_code)] = (_code, b'{"error": "status %d"}' % _code)


# prefix -> raw bytes sent before the connection is closed
BROKEN = {
    "disconnect": b"",
    "truncated": b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 50\r\n\r\n{"action"',
    "not-http": b"not http\r\n\r\n",
}


# prefix -> Retry-After of its 429; "busy-once" is busy for its first request only
BUSY = {"busy": "1", "busy-once": "1", "busy-long": "60", "busy-date": "Wed, 21 Oct 2026 07:28:00 GMT", "busy-nan": "nan"}
HITS: Counter = Counter()
PORTS: list[int] = []  # client port of each request: one per connection
LINES: list[str] = []  # request targets as sent


class Server(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"  # keep-alive, as the guard serves it

    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        kind = urlsplit(self.path).path.split("/")[1]
        HITS[kind] += 1
        PORTS.append(self.client_address[1])
        LINES.append(self.path)
        if kind in BROKEN:
            self.close_connection = True
            self.wfile.write(BROKEN[kind])
            return
        if kind in BUSY and not (kind == "busy-once" and HITS[kind] > 1):
            status, body = 429, b'{"error": "slow down"}'
        else:
            status, body = REPLIES["flag" if kind in ("hangup", "busy-once") else kind]
        self.close_connection = kind == "hangup"  # closed without saying so, as an idle timeout does
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if status == 429 and kind in BUSY:
            self.send_header("Retry-After", BUSY[kind])
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


@pytest.fixture(scope="module")
def base():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Server)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


@pytest.mark.parametrize("reply", ["empty", "no-action", "unknown-action", "list", "html", "bad-redacted"])
def test_reply_without_a_verdict_is_not_allow(base, reply):
    with pytest.raises(CiguaUnavailable):
        CiguaScan(f"{base}/{reply}").scan("x")
    with pytest.raises(CiguaUnavailable):
        CiguaScan(f"{base}/{reply}").toolcall("lookup")
    v = CiguaScan(f"{base}/{reply}", fail_open=True).scan("x")
    assert v.action == "allow" and "fail open" in v.reasons[0]


@pytest.mark.parametrize("reply", ["empty", "no-action", "unknown-action", "list", "html", "bad-body", "bad-verdicts"])
def test_message_reply_without_a_verdict_is_not_allow(base, reply):
    with pytest.raises(CiguaUnavailable):
        CiguaScan(f"{base}/{reply}").scan_message({"messages": []})
    v = CiguaScan(f"{base}/{reply}", fail_open=True).scan_message({"messages": []})
    assert v.action == "allow" and "fail open" in v.reasons[0]


def test_message_outcome_is_one_verdict_for_the_message():
    parts = [{"action": "allow", "fired": []}, {"action": "require_approval", "fired": ["CG-AG-002"], "approval_id": "ap1"},
             {"action": "redact", "fired": ["CG-DLP-001", "CG-AG-002"]}]
    v = Verdict.from_outcome({"action": "require_approval", "reasons": ["needs a human"], "verdicts": parts,
                              "body": '{"error": "approval"}', "request_id": "r1"})
    assert v.blocked and v.fired == ["CG-AG-002", "CG-DLP-001"] and v.approval_id == "ap1" and v.request_id == "r1"
    assert v.redacted is None  # the body of a block is the guard's error reply, never the content to forward
    v = Verdict.from_outcome({"action": "redact", "verdicts": None, "body": '{"a": "x"}'})
    assert v.apply("ignored") == '{"a": "x"}' and v.fired == []
    with pytest.raises(ValueError):
        Verdict.from_outcome({"action": "allow", "body": {"not": "a string"}})


@pytest.mark.parametrize("doc", [{}, {"action": None}, {"action": "ALLOW "}, {"action": ["allow"]}, [], "allow", None])
def test_verdict_needs_a_known_action(doc):
    with pytest.raises(ValueError):
        Verdict.from_json(doc)


def test_flag_is_not_blocked(base):
    v = CiguaScan(f"{base}/flag").scan("x")
    assert v.action == "flag" and not v.blocked and v.fired == ["CG-PI-001"]


@pytest.mark.parametrize("status", [400, 401, 403, 404, 405, 413, 501])
def test_fail_open_does_not_cover_a_misconfigured_client(base, status):
    for fail_open in (False, True):
        with pytest.raises(CiguaConfigError) as e:
            CiguaScan(f"{base}/{status}", fail_open=fail_open).scan("x")
        assert e.value.status == status and str(status) in str(e.value)
        with pytest.raises(CiguaConfigError):
            CiguaScan(f"{base}/{status}", fail_open=fail_open).toolcall("lookup")


def test_configuration_error_carries_the_guard_message(base):
    with pytest.raises(CiguaUnavailable) as e:  # existing handlers still catch it
        CiguaScan(f"{base}/401", api_key="wrong").scan("x")
    assert isinstance(e.value, CiguaConfigError) and "invalid or missing API key" in str(e.value)


@pytest.mark.parametrize("status", [408, 429, 500, 502, 503, 504])
def test_fail_open_covers_availability_failures(base, status):
    with pytest.raises(CiguaUnavailable) as e:
        CiguaScan(f"{base}/{status}").scan("x")
    assert not isinstance(e.value, CiguaConfigError)
    v = CiguaScan(f"{base}/{status}", fail_open=True).scan("x")
    assert v.action == "allow" and "fail open" in v.reasons[0]


@pytest.mark.parametrize("kind", sorted(BROKEN))
def test_broken_connection_follows_fail_open(base, kind):
    with pytest.raises(CiguaUnavailable) as e:
        CiguaScan(f"{base}/{kind}").scan("x")
    assert not isinstance(e.value, CiguaConfigError)
    with pytest.raises(CiguaUnavailable):
        CiguaScan(f"{base}/{kind}").toolcall("lookup")
    v = CiguaScan(f"{base}/{kind}", fail_open=True).scan("x")
    assert v.action == "allow" and "fail open" in v.reasons[0]


def test_scans_on_a_thread_share_one_connection(base, monkeypatch):
    monkeypatch.setenv("no_proxy", "*")
    c = CiguaScan(f"{base}/flag")
    del PORTS[:]
    for _ in range(3):
        assert c.scan("x").action == "flag"
    assert c.toolcall("lookup").action == "flag"
    assert len(set(PORTS)) == 1
    t = threading.Thread(target=c.scan, args=("x",))
    t.start()
    t.join()
    assert len(set(PORTS)) == 2  # a connection is never shared between threads


def test_close_releases_every_threads_connection(base, monkeypatch):
    monkeypatch.setenv("no_proxy", "*")
    with CiguaScan(f"{base}/flag") as c:
        assert c.scan("x").action == "flag"
        t = threading.Thread(target=c.scan, args=("x",))
        t.start()
        t.join()
        conns = list(c._conns)
        assert len(conns) == 2 and all(conn.sock is not None for conn in conns)
    assert all(conn.sock is None for conn in conns)  # the with block closed both
    assert not c._conns
    del PORTS[:]
    assert c.scan("x").action == "flag"  # still usable: a new connection
    assert len(PORTS) == 1
    c.close()
    assert all(conn.sock is None for conn in conns + list(c._conns))


def test_connection_the_guard_closed_while_idle_is_replaced(base, monkeypatch):
    monkeypatch.setenv("no_proxy", "*")
    c = CiguaScan(f"{base}/hangup")
    for _ in range(3):
        assert c.scan("x").action == "flag"
    c.api = f"{base}/flag"
    assert c.scan("x").action == "flag"
    # Only once, and only on a connection that was reused: a guard that hangs up on every request is unavailable.
    c.api, before = f"{base}/disconnect", HITS["disconnect"]
    with pytest.raises(CiguaUnavailable):
        c.scan("x")
    assert HITS["disconnect"] == before + 2
    with pytest.raises(CiguaUnavailable):
        c.scan("x")
    assert HITS["disconnect"] == before + 3


def waits(client):
    slept: list[float] = []
    client._sleep = slept.append
    return slept


def test_retry_after_is_honoured_once(base):
    c = CiguaScan(f"{base}/busy-once")
    slept = waits(c)
    assert c.scan("x").action == "flag" and slept == [1.0]

    c, before = CiguaScan(f"{base}/busy"), HITS["busy"]
    slept = waits(c)
    with pytest.raises(CiguaUnavailable) as e:
        c.scan("x")
    assert slept == [1.0] and HITS["busy"] == before + 2 and not isinstance(e.value, CiguaConfigError)
    c = CiguaScan(f"{base}/busy", fail_open=True)
    slept = waits(c)
    assert c.scan("x").action == "allow" and slept == [1.0]


@pytest.mark.parametrize("kind", ["busy-long", "busy-date", "busy-nan", "429"])
def test_retry_after_beyond_the_timeout_or_unreadable_is_not_waited_for(base, kind):
    c, before = CiguaScan(f"{base}/{kind}", timeout=5), HITS[kind]
    slept = waits(c)
    with pytest.raises(CiguaUnavailable):
        c.scan("x")
    assert slept == [] and HITS[kind] == before + 1


def test_configured_proxy_is_still_used(base, monkeypatch):
    for name in ("HTTP_PROXY", "no_proxy", "NO_PROXY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("http_proxy", base)
    monkeypatch.setattr(urllib.request, "_opener", None)  # urllib reads the proxy settings once
    assert CiguaScan("http://guard.invalid:8080/flag").scan("x").action == "flag"
    assert LINES[-1] == "http://guard.invalid:8080/flag/v1/scan"
