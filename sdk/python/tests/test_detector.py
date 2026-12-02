import grpc

from thureon.plugin.v1 import plugin_pb2 as pb
from thureon.plugin.v1 import plugin_pb2_grpc as pbg
from thureon_sdk import Detection, Detector, Result, Span
from thureon_sdk.detector import build_server


class Echo(Detector):
    name = "echo"
    version = "1.0"
    detection_ids = ["TH-PI-001"]
    directions = ["PROMPT"]

    def detect(self, request):
        if "attack" in request.text:
            i = request.text.index("attack")
            return Result([Detection("TH-PI-001", 1.7, [Span(i, i + 6)], "found")], b"[x]")
        return Result()


def test_roundtrip():
    server, port = build_server(Echo(), "127.0.0.1:0")
    server.start()
    try:
        with grpc.insecure_channel(f"127.0.0.1:{port}") as ch:
            stub = pbg.DetectorStub(ch)
            d = stub.Describe(pb.DescribeRequest())
            assert d.name == "echo" and list(d.detection_ids) == ["TH-PI-001"]
            assert list(d.directions) == [pb.DIRECTION_PROMPT]
            r = stub.Detect(pb.DetectRequest(content=b"an attack here", direction=pb.DIRECTION_PROMPT))
            assert r.detections[0].score == 1.0  # clamped to 0..1
            assert r.detections[0].spans[0].start == 3
            assert r.redacted_content == b"[x]"
            assert not stub.Detect(pb.DetectRequest(content=b"hello")).detections
    finally:
        server.stop(0)
