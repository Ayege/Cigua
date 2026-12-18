"""Extractor plugin support (ADR-0014): implement ``extract`` and call ``serve_extractor``.

Extractors turn images, audio and documents into text once per request,
before detection. They parse hostile bytes, so the SDK enforces the request
limits around the plugin code:

* input larger than ``limits.max_bytes`` is refused before ``extract`` runs;
* empty input is refused;
* the returned text is capped at ``limits.max_text_bytes`` (UTF-8 bytes) and
  the response is marked ``truncated`` when anything was cut;
* exceptions become gRPC errors, so the guard applies its unresolved-part
  policy instead of seeing a crash.

Plugins should still run their parsers in a separate process with a timeout
(see :func:`run_isolated`): a parser bug must not take the gRPC server down.
"""

from __future__ import annotations

import json
import logging
import os
import subprocess
import sys
from collections.abc import Mapping
from concurrent import futures
from dataclasses import dataclass, field

import grpc

from cigua.plugin.v1 import plugin_pb2 as pb
from cigua.plugin.v1 import plugin_pb2_grpc as pbg

from . import _drain, _tls

log = logging.getLogger("cigua_sdk")

# Defaults mirror domain.MultimodalLimits.WithDefaults (core/domain/part.go).
DEFAULT_MAX_BYTES = 10 << 20
DEFAULT_MAX_PAGES = 50
DEFAULT_MAX_FRAMES = 10
DEFAULT_MAX_SECONDS = 120
DEFAULT_MAX_TEXT_BYTES = 256 << 10


class ExtractError(Exception):
    """An input the plugin cannot or will not extract (bad format, over a limit)."""

    def __init__(self, message: str, code: grpc.StatusCode = grpc.StatusCode.INVALID_ARGUMENT) -> None:
        super().__init__(message)
        self.code = code


@dataclass
class Limits:
    max_bytes: int = DEFAULT_MAX_BYTES
    max_pages: int = DEFAULT_MAX_PAGES
    max_frames: int = DEFAULT_MAX_FRAMES
    max_seconds: int = DEFAULT_MAX_SECONDS
    max_text_bytes: int = DEFAULT_MAX_TEXT_BYTES

    @classmethod
    def from_proto(cls, lim: pb.ExtractLimits | None) -> "Limits":
        out = cls()
        if lim is None:
            return out
        for name in ("max_bytes", "max_pages", "max_frames", "max_seconds", "max_text_bytes"):
            v = getattr(lim, name)
            if v > 0:
                setattr(out, name, int(v))
        return out


@dataclass
class ExtractRequest:
    request_id: str
    media_type: str
    data: bytes
    name: str
    limits: Limits
    attributes: dict[str, str]
    # Seconds left before the caller's deadline (None: no deadline).
    time_remaining: float | None = None

    def timeout(self, default: float = 10.0) -> float:
        """A parser timeout that ends before the caller gives up."""
        if self.time_remaining is None:
            return default
        return max(0.5, min(default, self.time_remaining - 0.25))


@dataclass
class Segment:
    text: str
    locator: str = ""
    hidden: bool = False


@dataclass
class ExtractResult:
    segments: list[Segment] = field(default_factory=list)
    truncated: bool = False


class Extractor:
    """Base class for extractors.

    Subclasses set ``name``, ``version``, ``media_types`` (exact types such as
    ``application/pdf`` or wildcards such as ``image/*``) and ``upstream``,
    then implement :meth:`extract`.
    """

    name: str = ""
    version: str = "0.0.0"
    media_types: list[str] = []
    upstream: str = ""

    def extract(self, request: ExtractRequest) -> ExtractResult:  # pragma: no cover - abstract
        raise NotImplementedError

    def descriptor(self) -> pb.PluginDescriptor:
        return pb.PluginDescriptor(
            name=self.name,
            version=self.version,
            kind=pb.PLUGIN_KIND_EXTRACTOR,
            media_types=list(self.media_types),
            upstream=self.upstream,
        )

    def handles(self, media_type: str) -> bool:
        base = media_type.split(";", 1)[0].strip().lower()
        for m in self.media_types:
            m = m.lower()
            if m == base or (m.endswith("/*") and base.startswith(m[:-1])):
                return True
        return False


def cap_text(result: ExtractResult, max_text_bytes: int) -> pb.ExtractResponse:
    """Convert a result to the wire form, capping the total text in UTF-8 bytes."""
    out = pb.ExtractResponse(truncated=result.truncated)
    total = 0
    for s in result.segments:
        text = s.text.strip()
        if not text:
            continue
        b = text.encode("utf-8")
        if max_text_bytes > 0 and total + len(b) > max_text_bytes:
            keep = max_text_bytes - total
            if keep > 0:
                cut = b[:keep].decode("utf-8", errors="ignore")
                if cut:
                    out.segments.append(pb.Segment(text=cut, locator=s.locator, hidden=s.hidden))
            out.truncated = True
            return out
        total += len(b)
        out.segments.append(pb.Segment(text=text, locator=s.locator, hidden=s.hidden))
    return out


class _Servicer(pbg.ExtractorServicer):
    def __init__(self, extractor: Extractor) -> None:
        self._e = extractor

    def Describe(self, request, context):  # noqa: N802 - gRPC naming
        return self._e.descriptor()

    def Extract(self, request, context):  # noqa: N802 - gRPC naming
        lim = Limits.from_proto(request.limits if request.HasField("limits") else None)
        if len(request.data) > lim.max_bytes:
            context.abort(grpc.StatusCode.RESOURCE_EXHAUSTED,
                          f"input of {len(request.data)} bytes exceeds max_bytes {lim.max_bytes}")
        if not request.data:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "empty input")
        if not self._e.handles(request.media_type):
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, f"unsupported media type {request.media_type!r}")
        req = ExtractRequest(
            request_id=request.request_id,
            media_type=request.media_type.split(";", 1)[0].strip().lower(),
            data=request.data,
            name=request.name,
            limits=lim,
            attributes=dict(request.attributes),
            time_remaining=context.time_remaining(),
        )
        try:
            res = self._e.extract(req)
        except ExtractError as exc:
            context.abort(exc.code, str(exc))
        except Exception as exc:  # never crash the server on hostile input
            log.exception("extract failed")
            context.abort(grpc.StatusCode.INTERNAL, f"extractor error: {type(exc).__name__}")
        return cap_text(res, lim.max_text_bytes)


def build_extractor_server(extractor: Extractor, address: str = "127.0.0.1:50071", workers: int = 4,
                           env: Mapping[str, str] | None = None) -> tuple[grpc.Server, int]:
    """Create (but do not start) a gRPC server. Returns the server and bound port.

    It serves mTLS when ``CIGUA_TLS_CERT`` is set in env (default
    ``os.environ``), plaintext otherwise; see :mod:`cigua_sdk._tls`.
    """
    tls = _tls.from_env(os.environ if env is None else env)
    pool = futures.ThreadPoolExecutor(max_workers=workers)
    server = grpc.server(
        pool,
        options=[
            # The guard's per-part byte budget is 10 MiB by default; allow headroom.
            ("grpc.max_receive_message_length", 32 * 1024 * 1024),
            ("grpc.max_send_message_length", 8 * 1024 * 1024),
        ],
        interceptors=tls.interceptors,
    )
    pbg.add_ExtractorServicer_to_server(_Servicer(extractor), server)
    _drain.track(server, pool)
    return server, tls.bind(server, address)


def serve_extractor(extractor: Extractor, address: str = "127.0.0.1:50071", workers: int = 4,
                    env: Mapping[str, str] | None = None,
                    drain_delay: float = _drain.DRAIN_DELAY, grace: float = _drain.GRACE) -> None:
    """Serve the extractor until SIGTERM or SIGINT, then drain it (B555): it keeps
    answering for ``drain_delay`` seconds, then refuses new calls and lets
    those in flight finish for up to ``grace`` seconds; a call still running
    then ends the process (exit 0) instead of holding it. mTLS from the CIGUA_TLS_*
    files (ADR-0046 decision 1), or plaintext, which the guard accepts on
    loopback and Unix sockets only."""
    env = os.environ if env is None else env
    server, port = build_extractor_server(extractor, address, workers, env)
    server.start()
    log.info("%s listening on port %d (%s)", extractor.name, port, "mTLS" if env.get(_tls.ENV_CERT) else "plaintext")
    _drain.run(server, extractor.name, drain_delay, grace)
    _drain.end(server, extractor.name)


# --- process isolation ------------------------------------------------------


_LIMITER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "_limits.py")


def run_isolated(args: list[str], data: bytes, timeout: float, memory_bytes: int = 1 << 30,
                 cpu_seconds: int | None = None, env: dict[str, str] | None = None) -> bytes:
    """Run a parser in a child process with a timeout and resource limits.

    The child reads ``data`` on stdin and returns stdout. A timeout, a crash or
    a non-zero exit raises :class:`ExtractError`; the gRPC server survives.
    """
    cpu = cpu_seconds if cpu_seconds is not None else max(1, int(timeout) + 1)
    child_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"}
    if env:
        child_env.update(env)
    try:
        proc = subprocess.run([sys.executable, "-I", "-S", _LIMITER, str(memory_bytes), str(cpu), "--", *args],
                              input=data, capture_output=True, timeout=timeout, env=child_env, check=False)
    except subprocess.TimeoutExpired as exc:
        raise ExtractError(f"{os.path.basename(args[0])} timed out after {timeout:.1f}s",
                           grpc.StatusCode.DEADLINE_EXCEEDED) from exc
    if proc.returncode != 0:
        msg = proc.stderr.decode("utf-8", errors="replace").strip().splitlines()
        raise ExtractError(f"{os.path.basename(args[0])} failed (exit {proc.returncode}): {msg[-1] if msg else ''}"[:300])
    return proc.stdout


def run_python_worker(script: str, data: bytes, timeout: float, argv: list[str] | None = None,
                      memory_bytes: int = 1 << 30) -> dict:
    """Run ``script`` with the current interpreter in isolated mode (-I) and parse its JSON stdout."""
    out = run_isolated([sys.executable, "-I", script, *(argv or [])], data, timeout, memory_bytes=memory_bytes)
    try:
        return json.loads(out)
    except json.JSONDecodeError as exc:
        raise ExtractError("worker returned invalid output") from exc
