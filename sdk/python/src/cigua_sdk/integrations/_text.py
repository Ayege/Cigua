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


def slots(obj: Any, every: bool = False) -> list[tuple[Any, Any]]:
    """(container, key) of every string under text/content/input/output keys held in a dict or list: container[key] replaces it.

    With every, the strings under any key.
    """
    out: list[tuple[Any, Any]] = []

    def walk(v: Any, key: str, box: Any, at: Any) -> None:
        if isinstance(v, str):
            if (every or key in ("", "text", "content", "input", "output", "prompt")) and v.strip() and box is not None:
                out.append((box, at))
        elif isinstance(v, dict):
            for k, x in v.items():
                walk(x, k, v, k)
        elif isinstance(v, list):
            for i, x in enumerate(v):
                walk(x, key, v, i)

    walk(obj, "", None, None)
    return out


def joined(obj: Any) -> str:
    return "\n\n".join(texts(obj))
