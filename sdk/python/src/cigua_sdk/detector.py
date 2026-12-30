"""Detector plugin support: implement ``detect`` and call ``serve``."""

from __future__ import annotations

import codecs
import contextvars
import logging
import os
import threading
from collections.abc import Mapping
from concurrent import futures
from dataclasses import dataclass, field

import grpc

from cigua.plugin.v1 import plugin_pb2 as pb
from cigua.plugin.v1 import plugin_pb2_grpc as pbg

from . import _drain, _tls

log = logging.getLogger("cigua_sdk")

DIRECTIONS = {
    pb.DIRECTION_PROMPT: "PROMPT",
    pb.DIRECTION_RESPONSE: "RESPONSE",
    pb.DIRECTION_TOOL_CALL: "TOOL_CALL",
    pb.DIRECTION_TOOL_RESULT: "TOOL_RESULT",
}
_DIRECTION_ENUM = {v: k for k, v in DIRECTIONS.items()}
PROTOCOLS = {pb.PROTOCOL_LLM_CHAT: "LLM_CHAT", pb.PROTOCOL_MCP: "MCP", pb.PROTOCOL_A2A: "A2A"}

# The guard sends at most a 64 KiB window of content per call (up to four
# times that in the normalized copy) and at most 64 KiB of grounding context:
# the head of a longer context, with ``attributes[GROUNDING_TRUNCATED]`` set
# to its full length in bytes. A detector that cannot judge a
# response against part of the context reports its grounding id unchecked
# (``Result.checked_ids``), and the guard applies the failure mode.
GROUNDING_TRUNCATED = "grounding_truncated"
# The largest Detect request the server accepts: far above what the guard
# sends, so attributes a profile adds fit too.
MAX_RECEIVE_BYTES = 8 * 1024 * 1024


class CallerGone(Exception):
    """The guard gave up on this call: its deadline passed or it was cancelled."""


# The gRPC context of the Detect call this thread serves.
_call: contextvars.ContextVar[grpc.ServicerContext | None] = contextvars.ContextVar("cigua_detect_call", default=None)


def check_caller() -> None:
    """Raise :class:`CallerGone` when nobody waits for this ``detect`` call any more.

    gRPC does not stop a Python handler at the deadline. A detector that works
    in steps (windows of a long text, several models) calls this before each
    one, so that a text it could not finish in time does not keep the machine
    busy while the calls behind it run into their own deadline: a prompt that
    is not checked in time passes under the usual failure mode. Outside a
    ``detect`` call, and in a thread the detector started itself, it does
    nothing.
    """
    call = _call.get()
    if call is not None and not call.is_active():
        raise CallerGone("the caller no longer waits for this answer")


def time_left() -> float | None:
    """Seconds until the caller of this ``detect`` stops waiting, or None when it set no deadline.

    For optional work that takes long: a detector that skips it when it does
    not fit still answers in time. None outside a ``detect`` call too.
    gRPC rounds the time up by at most 1%, so do not plan to use the last of it.
    """
    call = _call.get()
    left = None if call is None else call.time_remaining()
    # gRPC reports "no deadline" as a time thousands of years away.
    return None if left is None or left > threading.TIMEOUT_MAX else left


@dataclass
class Span:
    """Where a match is: ``[start, end)`` as UTF-8 byte offsets into
    ``Request.content``, the unit of the plugin contract (ADR-0046).

    A bytes regex on ``req.content`` gives these offsets directly. A match
    on ``req.text`` gives str indexes: convert them with
    :meth:`Request.text_spans`, or the guard masks the wrong bytes after
    non-ASCII text. A span outside the content fails the call.
    """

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
    query: bytes = b""  # on a RESPONSE, the question it answers: at most 8 KiB

    @property
    def text(self) -> str:
        return self.content.decode("utf-8", errors="replace")

    def text_spans(self, spans: list[Span]) -> list[Span]:
        """Convert spans given as str indexes into :attr:`text` to UTF-8 byte
        offsets into :attr:`content`, the unit a :class:`Span` has on the wire.

        Raises ``ValueError`` for a span outside the text.
        """
        to_bytes = _byte_offsets(self.content, {i for s in spans for i in (s.start, s.end)})
        out = []
        for s in spans:
            if s.start > s.end or s.start not in to_bytes or s.end not in to_bytes:
                raise ValueError(f"span {s.start}-{s.end} is outside the text")
            out.append(Span(to_bytes[s.start], to_bytes[s.end]))
        return out


@dataclass
class Uninspected:
    """Content the detector could not inspect (ADR-0046 decision 4): too
    long for its model, a part that failed. ``spans`` are UTF-8 byte offsets
    into ``Request.content`` (convert str indexes with
    :meth:`Request.text_spans`); no spans means all of it. Not inspected is
    never clean: the guard applies the route's failure mode, and does not
    count it against the plugin's health.
    """

    reason: str
    spans: list[Span] = field(default_factory=list)


@dataclass
class Result:
    """A detector's answer.

    ``checked_ids``: the declared ids this call evaluated, when some could
    not be (a backend that failed); empty means all of them. List an id you
    report a detection for too, when its check read the content: the guard goes
    by the list. ``uninspected``: content the call could not read. The guard
    applies the failure mode to both, unless other detectors checked the same
    ids. A guard that predates them (it does not set
    ``DetectRequest.reads_coverage``) gets an error instead: RESOURCE_EXHAUSTED
    for content not inspected, INTERNAL for ids not checked when nothing was
    found.
    """

    detections: list[Detection] = field(default_factory=list)
    redacted_content: bytes | None = None
    checked_ids: list[str] = field(default_factory=list)
    uninspected: Uninspected | None = None


class Detector:
    """Base class for inline detectors.

    Subclasses set ``name``, ``version``, ``detection_ids`` (catalog ids) and
    optionally ``directions``, ``languages``, ``upstream`` and
    ``max_input_bytes``, then implement :meth:`detect`. Keep ``detect``
    within the 50 ms p95 budget.

    A ``detect`` that works in steps calls :func:`check_caller` before each.

    ``max_input_bytes`` is the largest content the detector answers within
    its deadline (B226; 0: the guard's window). A timeout on larger content
    is the input's doing and does not degrade the plugin's health.
    """

    name: str = ""
    version: str = "0.0.0"
    detection_ids: list[str] = []
    directions: list[str] = []
    languages: list[str] = []
    upstream: str = ""
    max_input_bytes: int = 0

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
            max_input_bytes=max(0, int(self.max_input_bytes)),
        )


def _byte_offsets(content: bytes, indexes: set[int]) -> dict[int, int]:
    """Map str indexes into ``Request.text`` to UTF-8 byte offsets into ``content``.

    ``Request.text`` reads each invalid byte sequence as one U+FFFD, so the
    content is walked run by run: valid text is measured by encoding it
    again, and a replaced sequence is one index that stands for its own
    bytes. Indexes below 0 or past the end of the text are left out.
    """
    want = sorted(i for i in indexes if i >= 0)
    out: dict[int, int] = {}
    view = memoryview(content)
    k = index = pos = 0  # next index to map; index and byte offset where the run starts
    while k < len(want):
        try:
            run, _ = codecs.utf_8_decode(view[pos:], "strict", True)
            bad_end = None
        except UnicodeDecodeError as e:
            run, _ = codecs.utf_8_decode(view[pos : pos + e.start], "strict", True)
            bad_end = pos + e.end
        at, at_pos = 0, pos
        while k < len(want) and want[k] - index <= len(run):
            i = want[k] - index
            at_pos += len(run[at:i].encode("utf-8"))
            at = i
            out[want[k]] = at_pos
            k += 1
        if bad_end is None:
            break
        index, pos = index + len(run) + 1, bad_end
    return out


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
            query=request.query,
        )
        token = _call.set(context)
        try:
            check_caller()  # it may have waited for a worker past its deadline
            res = self._d.detect(req)
        except CallerGone as exc:
            context.abort(grpc.StatusCode.CANCELLED, str(exc))
        except Exception as exc:  # report as a gRPC error; the guard applies the failure mode
            log.exception("detect failed")
            context.abort(grpc.StatusCode.INTERNAL, f"detector error: {exc}")
        finally:
            _call.reset(token)
        allowed = set(self._d.detection_ids)
        out = pb.DetectResponse()
        size = len(request.content)
        for d in res.detections:
            if d.detection_id not in allowed:
                raise ValueError(f"{d.detection_id} not declared in detection_ids")
            for s in d.spans:
                if not 0 <= s.start <= s.end <= size:
                    raise ValueError(f"span {s.start}-{s.end} of {d.detection_id} is outside the {size}-byte content")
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
        for i in res.checked_ids:
            if i not in allowed:
                raise ValueError(f"checked id {i} not declared in detection_ids")
        u = res.uninspected
        if u is not None:
            for s in u.spans:
                if not 0 <= s.start <= s.end <= size:
                    raise ValueError(f"uninspected span {s.start}-{s.end} is outside the {size}-byte content")
        if not request.reads_coverage:
            return self._legacy(out, res, context)
        out.checked_ids.extend(sorted(set(res.checked_ids)))
        if u is not None:
            out.uninspected.CopyFrom(pb.Uninspected(reason=u.reason, spans=[pb.Span(start=s.start, end=s.end) for s in u.spans]))
        return out

    def _legacy(self, out: pb.DetectResponse, res: Result, context) -> pb.DetectResponse:
        """A guard that predates checked_ids and uninspected reads neither,
        so what was not covered reaches it as an error and it applies the
        failure mode. RESOURCE_EXHAUSTED is the input's doing (the guard
        does not count it against the plugin's health)."""
        if res.uninspected is not None:
            context.abort(grpc.StatusCode.RESOURCE_EXHAUSTED, f"not inspected: {res.uninspected.reason}")
        unchecked = sorted(set(self._d.detection_ids) - set(res.checked_ids)) if res.checked_ids else []
        if unchecked and not out.detections:
            context.abort(grpc.StatusCode.INTERNAL, "not checked: " + ", ".join(unchecked))
        return out  # what was found is still returned


def build_server(detector: Detector, address: str = "127.0.0.1:50051", workers: int = 8,
                 env: Mapping[str, str] | None = None) -> tuple[grpc.Server, int]:
    """Create (but do not start) a gRPC server. Returns the server and bound port.

    It serves mTLS when ``CIGUA_TLS_CERT`` is set in env (default
    ``os.environ``), plaintext otherwise; see :mod:`cigua_sdk._tls`.
    """
    tls = _tls.from_env(os.environ if env is None else env)
    pool = futures.ThreadPoolExecutor(max_workers=workers)
    server = grpc.server(
        pool,
        options=[("grpc.max_receive_message_length", MAX_RECEIVE_BYTES)],
        interceptors=tls.interceptors,
    )
    pbg.add_DetectorServicer_to_server(_Servicer(detector), server)
    _drain.track(server, pool)
    return server, tls.bind(server, address)


def serve(detector: Detector, address: str = "127.0.0.1:50051", workers: int = 8,
          env: Mapping[str, str] | None = None,
          drain_delay: float = _drain.DRAIN_DELAY, grace: float = _drain.GRACE) -> None:
    """Serve the detector until SIGTERM or SIGINT, then drain it (B555): it keeps
    answering for ``drain_delay`` seconds, then refuses new calls and lets
    those in flight finish for up to ``grace`` seconds; a call still running
    then ends the process (exit 0) instead of holding it. mTLS from the CIGUA_TLS_* files
    (ADR-0046 decision 1), or plaintext, which the guard accepts on loopback
    and Unix sockets only."""
    env = os.environ if env is None else env
    server, port = build_server(detector, address, workers, env)
    server.start()
    log.info("%s listening on port %d (%s)", detector.name, port, "mTLS" if env.get(_tls.ENV_CERT) else "plaintext")
    _drain.run(server, detector.name, drain_delay, grace)
    _drain.end(server, detector.name)
