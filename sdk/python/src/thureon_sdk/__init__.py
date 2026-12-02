"""Thureon plugin SDK.

Write a Detector by subclassing :class:`Detector` and calling :func:`serve`;
write a Scanner with :func:`run_scanner`; write an Extractor by subclassing
:class:`Extractor` and calling :func:`serve_extractor`. The SDK speaks the
``thureon.plugin.v1`` gRPC contract and the scanner output format so plugin
authors only implement detection logic (usually by wrapping an upstream
project such as Presidio, LLM Guard or LlamaFirewall).
"""

from .detector import Detection, Detector, Request, Result, Span, serve
from .extractor import (
    ExtractError,
    ExtractRequest,
    ExtractResult,
    Extractor,
    Limits,
    Segment,
    run_isolated,
    run_python_worker,
    serve_extractor,
)
from .scanner import Finding, run_scanner

__all__ = [
    "Detection", "Detector", "ExtractError", "ExtractRequest", "ExtractResult", "Extractor", "Finding",
    "Limits", "Request", "Result", "Segment", "Span", "run_isolated", "run_python_worker", "run_scanner",
    "serve", "serve_extractor",
]
__version__ = "0.1.0"
