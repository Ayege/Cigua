"""Scans shared by the hooks: several texts in one call, tool outputs in their own shape, tool calls, whole messages.

The decision is always the guard's. What is here is how a verdict is put in
place: a redacted text replaces the original, anything else that does not
pass is withheld, and no verdict is never read as allow.
"""

from __future__ import annotations

import copy
import json
import re
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Sequence

from ..scan import TOOL_RESULT, CiguaBlocked, CiguaScan, CiguaUnavailable, Verdict
from ._text import slots


# Request paths that name a message format for /v1/scan/message (catalog/providers.yaml).
CHAT, RESPONSES, MESSAGES = "/v1/chat/completions", "/v1/responses", "/v1/messages"


def scan_each(client: CiguaScan, items: Sequence[tuple[Any, ...]], limit: int = 8) -> list[Verdict]:
    """Scan each item (the arguments of CiguaScan.scan), in threads at most limit at a time; verdicts come back in order."""
    if len(items) < 2:
        return [client.scan(*a) for a in items]
    with ThreadPoolExecutor(max_workers=max(1, min(limit, len(items)))) as pool:
        return list(pool.map(lambda a: client.scan(*a), items))


class Attr:
    """An object's attributes as a container, so (Attr(obj), "text") is a slot like those of _text.slots."""

    def __init__(self, obj: Any):
        self.obj = obj

    def __getitem__(self, name: str) -> Any:
        return getattr(self.obj, name, None)

    def __setitem__(self, name: str, value: Any) -> None:
        setattr(self.obj, name, value)


def redact(client: CiguaScan, items: Sequence[tuple[Any, Any]], direction: str, limit: int = 8) -> None:
    """Scan the text in every (container, key) slot as direction; put each redacted text in place.

    Raises CiguaBlocked when the guard blocks one, or redacts it without a replacement.
    """
    items = [(box, key) for box, key in items if isinstance(box[key], str) and box[key].strip()]
    verdicts = scan_each(client, [(box[key], direction) for box, key in items], limit)
    for v in verdicts:  # nothing is replaced when one of them blocks
        if not v.passes and (v.action != "redact" or v.redacted is None):
            raise CiguaBlocked(v)
    for (box, key), v in zip(items, verdicts):
        if not v.passes:
            box[key] = v.redacted


def reason(v: Verdict) -> str:
    return "Blocked by Cigua security policy (" + (", ".join(v.fired) or "; ".join(v.reasons) or "policy") + ")"


def no_verdict(e: Exception) -> str:
    return f"Blocked: Cigua gave no verdict ({e})"


def replaced(v: Verdict) -> str:
    return v.redacted if v.action == "redact" and v.redacted is not None else reason(v) + ": tool output withheld"


# The token is the guard's constant (protocol.go isConstant: at most 64 of these characters). The keys are not the
# guard's structural keys but those a tool output's shape depends on: one whose last word (type, cell_type, edit_mode,
# mimeType) names a kind, mode or state.
_CONSTANT = re.compile(r"[A-Za-z0-9_\-.:/]{1,64}")
_WORDS = re.compile(r"_|(?<=[a-z0-9])(?=[A-Z])")
_SHAPE_WORDS = ("type", "mode", "status", "kind")


def _shape(key: Any, value: str, keys: Sequence[str]) -> bool:
    """value is part of the output's shape (Read's type, Grep's mode, cell_type, one of keys): never content."""
    if not isinstance(key, str) or not _CONSTANT.fullmatch(value):
        return False
    return key in keys or _WORDS.split(key)[-1].lower() in _SHAPE_WORDS


def withheld(out: Any, why: str, keys: Sequence[str] = ()) -> Any:
    """out with every string replaced by why, except the constants its shape depends on.

    A framework that checks a replacement against the tool's output schema
    refuses one whose type or mode is not the tool's own and keeps the
    original (the Claude Agent SDK, B117), so those stay as they are. keys
    names further keys of this output that hold such a constant.
    """
    if not isinstance(out, (dict, list)) or _opaque(out):
        return why
    new = copy.deepcopy(out)
    for box, key in slots(new, every=True):
        if not _shape(key, box[key], keys):
            box[key] = why
    return new


def _opaque(out: Any) -> bool:
    """out holds something other than JSON values, so its strings cannot all be replaced in place."""
    if isinstance(out, dict):
        return any(not isinstance(k, str) or _opaque(x) for k, x in out.items())
    if isinstance(out, list):
        return any(_opaque(x) for x in out)
    return not (out is None or isinstance(out, (str, int, float, bool)))


def _dump(obj: Any) -> Any:
    dump = getattr(obj, "model_dump", None)  # pydantic
    if callable(dump):
        return dump()
    if isinstance(obj, (tuple, set, frozenset)):
        return list(obj)
    return vars(obj) if hasattr(obj, "__dict__") and not isinstance(obj, type) else repr(obj)


def as_text(out: Any) -> str:
    """Every value under out as one text, for an object that can only be inspected whole."""
    try:
        return json.dumps(out, default=_dump, ensure_ascii=False)
    except (TypeError, ValueError, RecursionError):
        return repr(out)


def inspected(client: CiguaScan, out: Any, direction: str = TOOL_RESULT,
              keys: Sequence[str] = ()) -> tuple[Any, Verdict | None]:
    """What may be read of a tool output, in the output's own shape; out itself when the guard passes it.

    Every string is inspected, in one request: the strings joined, with the
    strings themselves as parts, so the guard records the output once and
    singles out what does not pass (ADR-0072, B118). A string the guard
    redacts is replaced by the redacted text, one it blocks by a notice, and
    the fields the shape depends on stay as they are. When no string can be
    singled out, every string but those constants is withheld (withheld,
    which keys is for) and the verdict is returned as well (None otherwise).
    An output that is not made of JSON values cannot be changed in place: it
    is inspected whole and CiguaBlocked is raised unless it passes.
    """
    if isinstance(out, str):
        v = client.scan(out, direction) if out.strip() else None
        return (out if v is None or v.passes else replaced(v)), None
    if _opaque(out):
        v = client.scan(as_text(out), direction)
        if not v.passes:
            raise CiguaBlocked(v)
        return out, None
    new = copy.deepcopy(out)
    found = slots(new, every=True)
    if not found:
        return out, None
    texts = [box[key] for box, key in found]
    v = client.scan("\n\n".join(texts), direction, parts=texts)
    if v.passes:
        return out, None
    parts = v.raw.get("parts")  # absent from an older guard's verdict: nothing is singled out
    if isinstance(parts, list) and len(parts) == len(found) and all(isinstance(p, str) for p in parts):
        for (box, key), text in zip(found, parts):
            box[key] = text
        return new, None
    return withheld(out, reason(v) + ": tool output withheld", keys), v


def safe_output(client: CiguaScan, out: Any) -> Any:
    """inspected() for a hook that answers with the output: what cannot be inspected or passed is withheld, never raised."""
    try:
        return inspected(client, out, TOOL_RESULT)[0]
    except CiguaBlocked as e:
        return reason(e.verdict) + ": tool output withheld"
    except CiguaUnavailable as e:
        return withheld(out, no_verdict(e))


def document(obj: Any) -> Any:
    """obj as JSON values, as a provider would send it: models and objects are dumped."""
    return json.loads(json.dumps(obj, default=_dump))


def media(ref: str, image: bool, key: str = "file_data") -> dict[str, Any]:
    """Media as a chat content part: an image_url for an image, else a file part whose key is file_data (a data
    URI), file_url or file_id."""
    return {"type": "image_url", "image_url": {"url": ref}} if image else {"type": "file", "file": {key: ref}}


def _changes(before: Any, after: Any) -> list[tuple[tuple[Any, ...], str]]:
    """(path, text) for each string of before that after changes; ValueError when anything else differs.

    The guard only rewrites strings when it redacts, so a new key, a dropped
    item or a changed number means the message cannot be redacted in place.
    """
    out: list[tuple[tuple[Any, ...], str]] = []

    def walk(b: Any, a: Any, at: tuple[Any, ...]) -> None:
        if isinstance(b, dict) and isinstance(a, dict) and b.keys() == a.keys():
            pairs: Any = ((k, b[k], a[k]) for k in b)
        elif isinstance(b, list) and isinstance(a, list) and len(b) == len(a):
            pairs = ((i, x, y) for i, (x, y) in enumerate(zip(b, a)))
        else:
            raise ValueError("the guard changed the shape of the message")
        for key, x, y in pairs:
            if x == y:
                continue
            if isinstance(x, str) and isinstance(y, str):
                out.append((at + (key,), y))
            else:
                walk(x, y, at + (key,))

    if before != after:
        walk(before, after, ())
    return out


def _box(obj: Any) -> Any:
    return obj if isinstance(obj, (dict, list)) else Attr(obj)


def _at(target: Any, path: tuple[Any, ...]) -> tuple[Any, Any]:
    """The (container, key) that path names in target; objects are read by attribute."""
    for key in path[:-1]:
        target = _box(target)[key]
    return _box(target), path[-1]


def _inspect(client: CiguaScan, before: Any, where: Callable[[tuple[Any, ...]], tuple[Any, Any]], direction: str,
             path: str, **kw: str) -> Verdict:
    """Inspect before (JSON values) as a message; put each string the guard redacts at where(its path)."""
    v = client.scan_message(before, direction, path, **kw)
    if v.passes:
        return v
    if v.action != "redact" or v.redacted is None:
        raise CiguaBlocked(v)
    try:
        edits = [(where(at), text) for at, text in _changes(before, json.loads(v.redacted))]
        for (box, key), text in edits:
            box[key] = text
    except (ValueError, TypeError, AttributeError, KeyError, IndexError):  # cannot be put in place: never forwarded
        raise CiguaBlocked(v) from None
    return v


def message(client: CiguaScan, target: Any, direction: str, path: str, keys: Sequence[str] = (), **kw: str) -> Verdict:
    """Inspect target whole as the message of the format path names (/v1/scan/message); redact it in place.

    The guard reads it as the gateway does: text, images, audio and files,
    and the tool calls of a reply (their arguments, and the agent's
    AgentPolicy for each call). keys limits a dict target to those keys, the
    content of a request without the framework's own fields. kw are the
    other arguments of CiguaScan.scan_message (system, model). Each string
    the guard redacts is replaced in target. Raises CiguaBlocked unless the
    guard passes the message or redacts only its strings.
    """
    before = document({k: target[k] for k in keys if k in target} if keys else target)
    return _inspect(client, before, lambda at: _at(target, at), direction, path, **kw)


class Slot:
    """A string of a framework's object placed in a provider document (converted): box[key] holds it."""

    def __init__(self, box: Any, key: Any):
        self.box, self.key = box, key


def slot(box: Any, key: Any) -> Any:
    """box[key] as it goes into a provider document: a Slot when it is a string, its JSON values otherwise."""
    value = box[key]
    return Slot(box, key) if isinstance(value, str) else slotted(value)


def slotted(obj: Any) -> Any:
    """obj as JSON values, each string of its dicts and lists a Slot: a redacted text goes back into obj."""
    if isinstance(obj, dict):
        return {k: slot(obj, k) for k in obj}
    if isinstance(obj, list):
        return [slot(obj, i) for i in range(len(obj))]
    return document(obj)


def converted(client: CiguaScan, doc: Any, direction: str, path: str, **kw: str) -> Verdict:
    """message() for a provider document a hook built from its framework's objects (slot, slotted).

    Each string taken from them is a Slot in doc, and a string the guard
    redacts goes back to its slot. A change anywhere else (a string the hook
    made, such as an image's data URI) cannot be put back: CiguaBlocked.
    """
    placed: dict[tuple[Any, ...], Slot] = {}

    def fill(v: Any, at: tuple[Any, ...]) -> Any:
        if isinstance(v, Slot):
            placed[at] = v
            return v.box[v.key]
        if isinstance(v, dict):
            return {k: fill(x, at + (k,)) for k, x in v.items()}
        if isinstance(v, (list, tuple)):
            return [fill(x, at + (i,)) for i, x in enumerate(v)]
        return v

    before = document(fill(doc, ()))
    return _inspect(client, before, lambda at: (placed[at].box, placed[at].key), direction, path, **kw)


def arguments(args: Any) -> dict[str, Any]:
    """Tool arguments as the JSON object /v1/toolcall takes."""
    if isinstance(args, str):
        try:
            args = json.loads(args)
        except ValueError:
            pass
    if not isinstance(args, dict):
        args = {"input": args}
    try:
        return json.loads(json.dumps(args, default=_dump, skipkeys=True))
    except (TypeError, ValueError, RecursionError):
        return {str(k): repr(v) for k, v in args.items()}


def denied(client: CiguaScan, tool: str, args: Any, server: str = "") -> str:
    """Why the tool call may not run, "" when it may. No verdict denies it."""
    try:
        v = client.toolcall(tool, arguments(args), server)
    except CiguaUnavailable as e:
        return no_verdict(e)
    return "" if v.passes else reason(v)


def subclassed(obj: Any, **methods: Any) -> Any:
    """A shallow copy of obj with methods overridden: still an instance of obj's class, for frameworks that check."""
    new = copy.copy(obj)
    object.__setattr__(new, "__class__", type(type(obj).__name__, (type(obj),), methods))
    return new
