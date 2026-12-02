"""Detector plugin support: implement ``detect`` and call ``serve``."""

from __future__ import annotations

import logging
from concurrent import futures
from dataclasses import dataclass, field

import grpc

from thureon.plugin.v1 import plugin_pb2 as pb
from thureon.plugin.v1 import plugin_pb2_grpc as pbg

log = logging.getLogger("thureon_sdk")

DIRECTIONS = {
    pb.DIRECTION_PROMPT: "PROMPT",
    pb.DIRECTION_RESPONSE: "RESPONSE",
    pb.DIRECTION_TOOL_CALL: "TOOL_CALL",
    pb.DIRECTION_TOOL_RESULT: "TOOL_RESULT",
}
_DIRECTION_ENUM = {v: k for k, v in DIRECTIONS.items()}
PROTOCOLS = {pb.PROTOCOL_LLM_CHAT: "LLM_CHAT", pb.PROTOCOL_MCP: "MCP", pb.PROTOCOL_A2A: "A2A"}


@dataclass
class Span:
    start: int
    end: int


@dataclass
class Detection:
    detection_id: str
    score: float
    spans: list[Span] = field(default_factory=list)
    message: str = ""


@dataclass
class Request:
    request_id: str
    direction: str  # PROMPT | RESPONSE | TOOL_CALL | TOOL_RESULT
    protocol: str  # LLM_CHAT | MCP | A2A
    content: bytes
    grounding_context: bytes
    attributes: dict[str, str]

    @property
    def text(self) -> str:
        return self.content.decode("utf-8", errors="replace")


@dataclass
class Result:
    detections: list[Detection] = field(default_factory=list)
    redacted_content: bytes | None = None


class Detector:
    """Base class for inline detectors.

    Subclasses set ``name``, ``version``, ``detection_ids`` (catalog ids) and
    optionally ``directions``, ``languages`` and ``upstream``, then implement
    :meth:`detect`. Keep ``detect`` within the 50 ms p95 budget.
    """

    name: str = ""
    version: str = "0.0.0"
    detection_ids: list[str] = []
    directions: list[str] = []
    languages: list[str] = []
    upstream: str = ""

    def detect(self, request: Request) -> Result:  # pragma: no cover - abstract
        raise NotImplementedError

    def descriptor(self) -> pb.PluginDescriptor:
        return pb.PluginDescriptor(
            name=self.name,
            version=self.version,
            kind=pb.PLUGIN_KIND_DETECTOR,
            detection_ids=list(self.detection_ids),
            directions=[_DIRECTION_ENUM[d] for d in self.directions],
            languages=list(self.languages),
            upstream=self.upstream,
        )


class _Servicer(pbg.DetectorServicer):
    def __init__(self, detector: Detector) -> None:
        self._d = detector

    def Describe(self, request, context):  # noqa: N802 - gRPC naming
        return self._d.descriptor()

    def Detect(self, request, context):  # noqa: N802 - gRPC naming
        req = Request(
            request_id=request.request_id,
            direction=DIRECTIONS.get(request.direction, ""),
            protocol=PROTOCOLS.get(request.protocol, ""),
            content=request.content,
            grounding_context=request.grounding_context,
            attributes=dict(request.attributes),
        )
        try:
            res = self._d.detect(req)
        except Exception as exc:  # report as a gRPC error; the guard applies the failure mode
            log.exception("detect failed")
            context.abort(grpc.StatusCode.INTERNAL, f"detector error: {exc}")
        allowed = set(self._d.detection_ids)
        out = pb.DetectResponse()
        for d in res.detections:
            if d.detection_id not in allowed:
                raise ValueError(f"{d.detection_id} not declared in detection_ids")
            out.detections.append(
                pb.Detection(
                    detection_id=d.detection_id,
                    score=max(0.0, min(1.0, float(d.score))),
                    message=d.message,
                    spans=[pb.Span(start=s.start, end=s.end) for s in d.spans],
                )
            )
        if res.redacted_content is not None:
            out.redacted_content = res.redacted_content
        return out


def build_server(detector: Detector, address: str = "127.0.0.1:50051", workers: int = 8) -> tuple[grpc.Server, int]:
    """Create (but do not start) a gRPC server. Returns the server and bound port."""
    server = grpc.server(
        futures.ThreadPoolExecutor(max_workers=workers),
        options=[("grpc.max_receive_message_length", 8 * 1024 * 1024)],
    )
    pbg.add_DetectorServicer_to_server(_Servicer(detector), server)
    port = server.add_insecure_port(address)
    return server, port


def serve(detector: Detector, address: str = "127.0.0.1:50051", workers: int = 8) -> None:
    """Serve the detector until interrupted. In-cluster, mTLS is provided by the mesh."""
    server, port = build_server(detector, address, workers)
    server.start()
    log.info("%s listening on port %d", detector.name, port)
    server.wait_for_termination()
