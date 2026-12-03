"""Text extraction shared by the hooks."""

from __future__ import annotations

from typing import Any


def texts(obj: Any) -> list[str]:
    """Every string under text/content/input/output keys (or obj itself)."""
    out: list[str] = []

    def walk(v: Any, key: str = "") -> None:
        if isinstance(v, str):
            if key in ("", "text", "content", "input", "output", "prompt") and v.strip():
                out.append(v)
        elif isinstance(v, dict):
            for k, x in v.items():
                walk(x, k)
        elif isinstance(v, (list, tuple)):
            for x in v:
                walk(x, key)
        elif hasattr(v, "content"):
            walk(getattr(v, "content"), "content")

    walk(obj)
    return out


def joined(obj: Any) -> str:
    return "\n\n".join(texts(obj))
