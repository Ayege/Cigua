"""Cigua plugin SDK.

Write a Detector by subclassing :class:`Detector` and calling :func:`serve`;
write a Scanner with :func:`run_scanner`; write an Extractor by subclassing
:class:`Extractor` and calling :func:`serve_extractor`. The SDK speaks the
``cigua.plugin.v1`` gRPC contract and the scanner output format so plugin
authors only implement detection logic (usually by wrapping an upstream
project such as Presidio, LLM Guard or LlamaFirewall).

The names below are imported on first use (PEP 562), so the Scan API client
(``cigua_sdk.scan``) and the framework hooks import without gRPC.
"""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

_EXPORTS = {
    "Detection": ".detector", "Detector": ".detector", "Request": ".detector", "Result": ".detector",
    "Span": ".detector", "Uninspected": ".detector", "serve": ".detector",
    "CallerGone": ".detector", "check_caller": ".detector", "time_left": ".detector",
    "ExtractError": ".extractor", "ExtractRequest": ".extractor", "ExtractResult": ".extractor",
    "Extractor": ".extractor", "Limits": ".extractor", "Segment": ".extractor", "run_isolated": ".extractor",
    "run_python_worker": ".extractor", "serve_extractor": ".extractor",
    "Finding": ".scanner", "run_scanner": ".scanner",
}

__all__ = sorted(_EXPORTS)
__version__ = "0.1.0"

if TYPE_CHECKING:
    from .detector import CallerGone, Detection, Detector, Request, Result, Span, Uninspected, check_caller, serve, time_left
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


def __getattr__(name: str) -> Any:
    module = _EXPORTS.get(name)
    if module is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    value = getattr(importlib.import_module(module, __name__), name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(_EXPORTS))
