"""The client sends what information-flow control needs (ADR-0016)."""

import pytest

from cigua_sdk.scan import CiguaScan, Verdict


def capture(client: CiguaScan) -> list[tuple[str, dict]]:
    sent: list[tuple[str, dict]] = []

    def post(path, body):
        sent.append((path, body))
        return Verdict(action="allow")

    client._post = post  # type: ignore[method-assign]
    return sent


def test_scan_marks_untrusted_text():
    c = CiguaScan("http://guard", agent="spiffe://x/a", session="s1")
    sent = capture(c)
    c.scan("retrieved page", provenance="untrusted")
    c.scan("user text")
    (_, first), (_, second) = sent
    assert first["attributes"] == {"provenance": "untrusted", "spiffe_id": "spiffe://x/a", "session": "s1"}
    assert "provenance" not in second["attributes"]


def test_scan_refuses_to_raise_trust():
    c = CiguaScan("http://guard")
    capture(c)
    with pytest.raises(ValueError):
        c.scan("x", provenance="trusted")


def test_toolcall_names_the_parent_session():
    c = CiguaScan("http://guard", agent="spiffe://x/sub", session="child", parent_session="parent", parent_agent="spiffe://x/main")
    sent = capture(c)
    c.toolcall("send_email", {"to": "a@b.example"})
    _, body = sent[0]
    assert body["session"] == "child" and body["parent_session"] == "parent" and body["parent_agent"] == "spiffe://x/main"
    plain = CiguaScan("http://guard", agent="spiffe://x/a", session="s")
    sent = capture(plain)
    plain.toolcall("t")
    assert "parent_session" not in sent[0][1]
