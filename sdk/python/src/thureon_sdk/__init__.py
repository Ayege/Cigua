"""Thureon plugin SDK.

Write a Detector by subclassing :class:`Detector` and calling :func:`serve`;
write a Scanner with :func:`run_scanner`. The SDK speaks the
``thureon.plugin.v1`` gRPC contract and the scanner output format so plugin
authors only implement detection logic (usually by wrapping an upstream
project such as Presidio, LLM Guard or LlamaFirewall).
"""

from .detector import Detection, Detector, Request, Result, Span, serve
from .scanner import Finding, run_scanner

__all__ = ["Detection", "Detector", "Finding", "Request", "Result", "Span", "run_scanner", "serve"]
__version__ = "0.1.0"
