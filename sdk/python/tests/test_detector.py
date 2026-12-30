import contextlib
import threading
import time

import grpc
import pytest

from cigua.plugin.v1 import plugin_pb2 as pb
from cigua.plugin.v1 import plugin_pb2_grpc as pbg
from cigua_sdk import Detection, Detector, Request, Result, Span, Uninspected, check_caller, time_left
from cigua_sdk.detector import GROUNDING_TRUNCATED, MAX_RECEIVE_BYTES, build_server


class Echo(Detector):
    name = "echo"
    version = "1.0"
    detection_ids = ["CG-PI-001"]
    directions = ["PROMPT"]

    def detect(self, request):
        if "attack" in request.text:
            i = request.text.index("attack")
            return Result([Detection("CG-PI-001", 1.7, [Span(i, i + 6)], "found")], b"[x]")
        return Result()


class Mail(Detector):
    """Finds an address in request.text and converts its str indexes."""

    name = "mail"
    detection_ids = ["CG-DLP-001"]

    def detect(self, request):
        i = request.text.find("bob@x.io")
        if i < 0:
            return Result()
        return Result([Detection("CG-DLP-001", 0.9, request.text_spans([Span(i, i + 8)]), "e-mail")])


class MailBytes(Detector):
    """Finds an address in request.content: its spans are already bytes."""

    name = "mail-bytes"
    detection_ids = ["CG-DLP-001"]

    def detect(self, request):
        i = request.content.find(b"bob@x.io")
        if i < 0:
            return Result()
        spans = [Span(i, i + 8)] + ([Span(0, len(request.content) + 1)] if b"past-end" in request.content else [])
        return Result([Detection("CG-DLP-001", 0.9, spans, "e-mail")])


def test_spans_are_utf8_byte_offsets():
    # Spans on the wire are UTF-8 byte offsets into DetectRequest.content
    # (the guard masks bytes, ADR-0046). A detector that indexes
    # request.text converts with text_spans; one that matches the bytes
    # sends them as they are. Text before the address has 2-, 3- and 4-byte
    # characters, and an invalid byte, which request.text reads as one U+FFFD.
    contents = ("Grüße — 日本 🙂 mail bob@x.io now".encode(), b"\xff\xe2\x82 caf\xc3\xa9 bob@x.io")
    for det in (Mail(), MailBytes()):
        server, port = build_server(det, "127.0.0.1:0")
        server.start()
        try:
            with grpc.insecure_channel(f"127.0.0.1:{port}") as ch:
                stub = pbg.DetectorStub(ch)
                for content in contents:
                    s = stub.Detect(pb.DetectRequest(content=content)).detections[0].spans[0]
                    assert content[s.start : s.end] == b"bob@x.io", (det.name, content, s.start, s.end)
                if isinstance(det, MailBytes):
                    # A span past the end of the content is refused, not sent.
                    try:
                        stub.Detect(pb.DetectRequest(content="é past-end bob@x.io".encode()))
                    except grpc.RpcError:
                        pass
                    else:
                        raise AssertionError("a span outside the content was sent")
        finally:
            server.stop(0)


def test_text_spans_refuses_spans_outside_the_text():
    req = Request("r", "PROMPT", "LLM_CHAT", "é".encode(), b"", {})
    assert req.text_spans([Span(0, 1)]) == [Span(0, 2)]
    for bad in (Span(0, 2), Span(1, 0), Span(-1, 1)):
        try:
            req.text_spans([bad])
        except ValueError:
            continue
        raise AssertionError(f"{bad} was converted")


class Grounded(Detector):
    """Reports what it received, to check the request arrives whole."""

    name = "grounded"
    detection_ids = ["CG-GND-001"]
    directions = ["RESPONSE"]

    def detect(self, request):
        seen = f"{len(request.content)} {len(request.grounding_context)} {request.attributes.get(GROUNDING_TRUNCATED, '')}"
        if request.query:
            seen += " " + request.query.decode()
        return Result([Detection("CG-GND-001", 0.1, [], seen)])


def test_receives_the_largest_request_the_guard_sends():
    # The guard sends a window of at most 64 KiB, up to four times that
    # once normalized, and at most 64 KiB of grounding, the head of a longer
    # context; the server must take all of it, with room for attributes.
    window, grounding = 4 * 64 * 1024, 64 * 1024
    assert MAX_RECEIVE_BYTES > 2 * (window + grounding)
    with served(Grounded()) as stub:
        r = stub.Detect(pb.DetectRequest(content=b"a" * window, grounding_context=b"g" * grounding,
                                         direction=pb.DIRECTION_RESPONSE, reads_coverage=True,
                                         attributes={GROUNDING_TRUNCATED: "33554432", "topics": "x" * window}))
        assert r.detections[0].message == f"{window} {grounding} 33554432"
        # Past the limit the server refuses the call, and the guard applies the failure mode.
        with pytest.raises(grpc.RpcError) as e:
            stub.Detect(pb.DetectRequest(content=b"a" * MAX_RECEIVE_BYTES))
        assert e.value.code() == grpc.StatusCode.RESOURCE_EXHAUSTED


def test_passes_the_query_of_a_response():
    with served(Grounded()) as stub:
        r = stub.Detect(pb.DetectRequest(content=b"Paris.", query=b"capital of France?", direction=pb.DIRECTION_RESPONSE))
        assert r.detections[0].message == "6 0  capital of France?"


def test_roundtrip():
    server, port = build_server(Echo(), "127.0.0.1:0")
    server.start()
    try:
        with grpc.insecure_channel(f"127.0.0.1:{port}") as ch:
            stub = pbg.DetectorStub(ch)
            d = stub.Describe(pb.DescribeRequest())
            assert d.name == "echo" and list(d.detection_ids) == ["CG-PI-001"]
            assert list(d.directions) == [pb.DIRECTION_PROMPT]
            r = stub.Detect(pb.DetectRequest(content=b"an attack here", direction=pb.DIRECTION_PROMPT))
            assert r.detections[0].score == 1.0  # clamped to 0..1
            assert r.detections[0].spans[0].start == 3
            assert r.redacted_content == b"[x]"
            assert not stub.Detect(pb.DetectRequest(content=b"hello")).detections
    finally:
        server.stop(0)


class Partial(Detector):
    """Checks CG-PI-001 only, and cannot read some content (ADR-0046 decision 4)."""

    name = "partial"
    detection_ids = ["CG-PI-001", "CG-TOX-001"]
    max_input_bytes = 4096

    def detect(self, request):
        if request.content.startswith(b"long"):
            return Result(uninspected=Uninspected("too long", [Span(5, len(request.content))]))
        if request.content == b"whole":
            return Result(uninspected=Uninspected("model unavailable"))
        if request.content == b"bad-id":
            return Result(checked_ids=["CG-XYZ-001"])
        if request.content == b"bad-span":
            return Result(uninspected=Uninspected("x", [Span(0, 99)]))
        hits = [Detection("CG-PI-001", 0.9)] if b"attack" in request.content else []
        return Result(hits, checked_ids=["CG-PI-001"])


@contextlib.contextmanager
def served(det):
    server, port = build_server(det, "127.0.0.1:0")
    server.start()
    try:
        with grpc.insecure_channel(f"127.0.0.1:{port}") as ch:
            yield pbg.DetectorStub(ch)
    finally:
        server.stop(0)


def test_coverage_reaches_a_guard_that_reads_it():
    with served(Partial()) as stub:
        assert stub.Describe(pb.DescribeRequest()).max_input_bytes == 4096
        # "long text here" is 14 bytes: bytes 5 to 14 were not inspected.
        r = stub.Detect(pb.DetectRequest(content=b"long text here", reads_coverage=True))
        assert r.uninspected.reason == "too long"
        assert [(s.start, s.end) for s in r.uninspected.spans] == [(5, 14)]
        assert not r.detections and not r.checked_ids
        # No spans: none of the content was inspected.
        r = stub.Detect(pb.DetectRequest(content=b"whole", reads_coverage=True))
        assert r.HasField("uninspected") and not r.uninspected.spans
        r = stub.Detect(pb.DetectRequest(content=b"an attack", reads_coverage=True))
        assert list(r.checked_ids) == ["CG-PI-001"] and [d.detection_id for d in r.detections] == ["CG-PI-001"]
        assert not r.HasField("uninspected")


def test_an_older_guard_gets_an_error_for_what_was_not_covered():
    # A guard that does not set reads_coverage reads neither field: content
    # that was not inspected, or ids not checked with nothing found, must
    # reach it as an error, so it applies the failure mode.
    with served(Partial()) as stub:
        for content, code, text in ((b"long text here", grpc.StatusCode.RESOURCE_EXHAUSTED, "not inspected: too long"),
                                    (b"whole", grpc.StatusCode.RESOURCE_EXHAUSTED, "not inspected: model unavailable"),
                                    (b"hello", grpc.StatusCode.INTERNAL, "not checked: CG-TOX-001")):
            with pytest.raises(grpc.RpcError) as e:
                stub.Detect(pb.DetectRequest(content=content))
            assert e.value.code() == code and text in e.value.details(), (content, e.value)
        # What was found is still returned.
        r = stub.Detect(pb.DetectRequest(content=b"an attack"))
        assert [d.detection_id for d in r.detections] == ["CG-PI-001"] and not r.checked_ids


def test_coverage_outside_the_declaration_is_refused():
    with served(Partial()) as stub:
        for content in (b"bad-id", b"bad-span"):
            with pytest.raises(grpc.RpcError):
                stub.Detect(pb.DetectRequest(content=content, reads_coverage=True))


class Steps(Detector):
    """Works in short steps, as a detector that reads a long text in windows does."""

    name = "steps"
    detection_ids = ["CG-PI-001"]

    def __init__(self):
        self.steps = 0
        self.ended = threading.Event()

    def detect(self, request):
        try:
            for _ in range(int(request.text)):
                check_caller()
                self.steps += 1
                time.sleep(0.02)
        finally:
            self.ended.set()
        return Result()


def test_a_call_nobody_waits_for_stops():
    det = Steps()
    server, port = build_server(det, "127.0.0.1:0", workers=1)
    server.start()
    try:
        with grpc.insecure_channel(f"127.0.0.1:{port}") as ch:
            stub = pbg.DetectorStub(ch)
            stub.Detect(pb.DetectRequest(content=b"3"), timeout=10)
            assert det.steps == 3  # a call in time is not touched
            det.ended.clear()
            with pytest.raises(grpc.RpcError) as e:
                stub.Detect(pb.DetectRequest(content=b"1500"), timeout=0.2)  # 30 s of work
            assert e.value.code() == grpc.StatusCode.DEADLINE_EXCEEDED
            # The only worker is free again for the next call, long before 30 s.
            stub.Detect(pb.DetectRequest(content=b"1"), timeout=10)
            assert det.ended.is_set() and det.steps < 1000
    finally:
        server.stop(None)


def test_check_caller_outside_a_call_does_nothing():
    check_caller()


class Left(Detector):
    name = "left"
    detection_ids = ["CG-PI-001"]

    def detect(self, request):
        self.left = time_left()
        return Result()


def test_time_left_is_what_the_caller_still_waits():
    det = Left()
    server, port = build_server(det, "127.0.0.1:0", workers=1)
    server.start()
    try:
        with grpc.insecure_channel(f"127.0.0.1:{port}") as ch:
            stub = pbg.DetectorStub(ch)
            stub.Detect(pb.DetectRequest(content=b"x"), timeout=10)
            assert 9 < det.left <= 10 * 1.01  # gRPC rounds a timeout up by at most 1% on the wire
            stub.Detect(pb.DetectRequest(content=b"x"))
            assert det.left is None  # no deadline
    finally:
        server.stop(None)
    assert time_left() is None
