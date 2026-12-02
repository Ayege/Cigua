import json

from thureon_sdk import Finding, run_scanner


def test_scanner_stdout(monkeypatch, capsys):
    monkeypatch.setenv("THUREON_TARGET", "/tmp/x")
    monkeypatch.delenv("K_SINK", raising=False)
    code = run_scanner("t", lambda target, cfg: [Finding("TH-SC-001", "bad", target, line=3)])
    out = capsys.readouterr().out.strip().splitlines()
    assert code == 0 and json.loads(out[0])["location"] == "/tmp/x" and json.loads(out[0])["line"] == 3


def test_scanner_requires_target(monkeypatch):
    monkeypatch.delenv("THUREON_TARGET", raising=False)
    monkeypatch.setattr("sys.argv", ["scanner"])
    assert run_scanner("t", lambda t, c: []) == 2
