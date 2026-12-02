import sys

import grpc
import pytest

from thureon.plugin.v1 import plugin_pb2 as pb
from thureon.plugin.v1 import plugin_pb2_grpc as pbg
from thureon_sdk import ExtractError, Extractor, ExtractResult, Segment, run_isolated
from thureon_sdk.extractor import build_extractor_server, cap_text


class Upper(Extractor):
    name = "upper"
    version = "1.0"
    media_types = ["text/plain", "image/*"]

    def extract(self, req):
        if req.data == b"boom":
            raise RuntimeError("parser bug")
        if req.data == b"bad":
            raise ExtractError("not a valid file")
        return ExtractResult([Segment(req.data.decode().upper(), "text"), Segment("secret", "metadata:x", True)])


@pytest.fixture()
def stub():
    server, port = build_extractor_server(Upper(), "127.0.0.1:0")
    server.start()
    ch = grpc.insecure_channel(f"127.0.0.1:{port}")
    yield pbg.ExtractorStub(ch)
    ch.close()
    server.stop(0)


def test_roundtrip_and_hidden_flag(stub):
    d = stub.Describe(pb.DescribeRequest())
    assert d.kind == pb.PLUGIN_KIND_EXTRACTOR and list(d.media_types) == ["text/plain", "image/*"]
    r = stub.Extract(pb.ExtractRequest(media_type="text/plain; charset=utf-8", data=b"hello"))
    assert [(s.text, s.locator, s.hidden) for s in r.segments] == [("HELLO", "text", False), ("secret", "metadata:x", True)]
    assert stub.Extract(pb.ExtractRequest(media_type="image/png", data=b"x")).segments


def test_limits(stub):
    r = stub.Extract(pb.ExtractRequest(media_type="text/plain", data=b"hello world", limits=pb.ExtractLimits(max_text_bytes=8)))
    assert r.truncated and sum(len(s.text.encode()) for s in r.segments) <= 8
    with pytest.raises(grpc.RpcError) as e:
        stub.Extract(pb.ExtractRequest(media_type="text/plain", data=b"hello", limits=pb.ExtractLimits(max_bytes=4)))
    assert e.value.code() == grpc.StatusCode.RESOURCE_EXHAUSTED


@pytest.mark.parametrize("mt,data,code", [
    ("text/plain", b"", grpc.StatusCode.INVALID_ARGUMENT),
    ("application/zip", b"x", grpc.StatusCode.INVALID_ARGUMENT),
    ("text/plain", b"bad", grpc.StatusCode.INVALID_ARGUMENT),
    ("text/plain", b"boom", grpc.StatusCode.INTERNAL),
])
def test_errors_do_not_crash_the_server(stub, mt, data, code):
    with pytest.raises(grpc.RpcError) as e:
        stub.Extract(pb.ExtractRequest(media_type=mt, data=data))
    assert e.value.code() == code
    assert stub.Describe(pb.DescribeRequest()).name == "upper"


def test_cap_text_never_splits_a_rune():
    out = cap_text(ExtractResult([Segment("ééé")]), 3)
    assert out.truncated and out.segments[0].text == "é"


def test_run_isolated_timeout_and_failure():
    with pytest.raises(ExtractError) as e:
        run_isolated([sys.executable, "-c", "import time; time.sleep(5)"], b"", timeout=0.5)
    assert e.value.code == grpc.StatusCode.DEADLINE_EXCEEDED
    with pytest.raises(ExtractError):
        run_isolated([sys.executable, "-c", "raise SystemExit(3)"], b"", timeout=5)
    assert run_isolated([sys.executable, "-c", "import sys; sys.stdout.write(sys.stdin.read().upper())"], b"ok", timeout=5) == b"OK"
