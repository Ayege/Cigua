import grpc

from cigua.plugin.v1 import plugin_pb2 as pb
from cigua.plugin.v1 import plugin_pb2_grpc as pbg
from cigua_sdk import Detection, Detector, Request, Result, Span
from cigua_sdk.detector import build_server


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
