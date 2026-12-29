"""Claude Agent SDK hooks.

    from claude_agent_sdk import ClaudeAgentOptions, HookMatcher
    from cigua_sdk.integrations.claude_agent_sdk import cigua_hooks
    options = ClaudeAgentOptions(hooks={
        k: [HookMatcher(hooks=[h], on_failure="block")] for k, h in cigua_hooks(cigua).items()})

The hooks answer for themselves when the guard gives no verdict (the prompt
is blocked, the tool call denied, the tool output withheld), so they fail
closed on any SDK version. on_failure="block" (Python Agent SDK 0.2.177 or
later) covers what is left: without it, a hook that raises for another reason
lets the action go ahead.

- UserPromptSubmit: the prompt is inspected; a block stops it. The hook
  cannot rewrite a prompt, so a redact verdict stops it too. The hook is
  given the prompt's text only: to have images and documents inspected,
  stream the prompt through guarded_prompts (below).
- PreToolUse: the agent's AgentPolicy decides; a block denies the call.
- PostToolUse: images, PDFs and audio in a tool output are inspected as media
  (/v1/scan/message), and every other string of it as TOOL_RESULT
  (indirect injection). What the guard does not pass is replaced before the
  model reads it (updatedToolOutput). The SDK refuses a replacement that is
  not in the tool's own output shape and hands the model the original, so
  the replacement is the output itself with only the strings the guard
  blocks withheld, or redacted, each as the guard says in its one verdict
  for the output (ADR-0072). When no string can be singled
  out, or there is no verdict, every string is withheld except the
  constants the shape depends on (a type, mode, status or kind such as
  Read's "text" or Grep's "files_with_matches"), and the run stops
  (continue_ False). Some tools take one of their own words under another
  key too (ExitWorktree's action, LSP's operation, Bash's hiddenRunFailure);
  those are kept for that tool only. Checked in real runs of Claude Code
  2.1.337 (claude-agent-sdk 0.2.190) for Agent, AskUserQuestion, Bash,
  CronCreate, CronDelete, CronList, Edit, EnterPlanMode, EnterWorktree,
  ExitPlanMode, ExitWorktree, Glob, Grep, ListAgents, ListMcpResourcesTool,
  LSP, Monitor, NotebookEdit, PowerShell, Read, ReadMcpResourceTool,
  RefreshMcpTools, ReportFindings, ScheduleWakeup, SendMessage,
  SendUserMessage, Skill, StructuredOutput, TaskCreate, TaskGet, TaskList,
  TaskStop, TaskUpdate, TodoWrite, ToolSearch, WaitForMcpServers, WebFetch,
  WebSearch, Workflow, Write, the self_hosted_runner_read_health,
  read_metrics and tail_log tools and an MCP server's tool: the replacement
  is taken, the model reads the notice and the transcript keeps it, not the
  original.
- Media the guard inspected and does not pass is replaced by a short text that
  says it was withheld, and why; the run goes on. A redact verdict withholds it
  too, since media cannot be redacted. A Read of one gives way to a text output
  naming the file. With no verdict, the run stops.
- Media the guard cannot inspect (no extractor, a type none reads, over the
  size budget, a failed extraction) PASSES, with a warning logged
  (logging "cigua_sdk") and the guard's decision record saying "not inspected"
  (that record shows the guard's own answer, block). With no extractor plugin,
  the default install, that is every image and PDF: an injection hidden in one
  is not seen. cigua_hooks(cigua, uninspected_media="withhold") withholds it
  instead. The mark that says "uninspected" comes from the guard: with an
  older guard such media is withheld.
- PostToolUseFailure and PostToolBatch: a tool call that fails (a command
  that exits non-zero, an MCP tool error) runs no PostToolUse hook, and
  Claude Code takes no replacement or stop from PostToolUseFailure. Its error
  text is inspected there as TOOL_RESULT, so the finding is logged and flow
  control records that the session read it; when it does not pass,
  PostToolBatch stops the run (continue_ False) before the next model call.
  The text stays in the transcript: a resumed or continued session sends it
  to the model.
- A background task's report (a sub-agent's, a Monitor's) that arrives after
  the turn has ended is a new prompt, which UserPromptSubmit inspects as
  untrusted content (it holds "<task-notification>"), not as the user's words.

What these hooks do not cover (seen with Claude Code 2.1.337):

- A background task's report that arrives while the turn is still running is
  added to the next request, and no hook sees it. Timing decides which.
- A skill's instructions reach the model as a message of their own, not as
  the Skill tool's output, and are not inspected.
- WebFetch has a small model read the page before the hook runs; the hook
  inspects that model's answer.

A gateway in front of the model API (ANTHROPIC_BASE_URL) reads each request
whole, tool results included.

A streamed prompt (query(prompt=...) or ClaudeSDKClient.query with an async
iterable of user messages) can go through guarded_prompts:

    async for m in query(prompt=guarded_prompts(cigua, messages()), options=options): ...

Each user message is inspected whole before the SDK sends it, as a Messages
API request: its text, images and documents (B116). A redacted text is put
in place; a block, or no verdict, raises in the stream, and the SDK then
closes the CLI's input, so neither that message nor a later one is sent.
The UserPromptSubmit hook still sees each prompt's text.

No import of the SDK is needed: hooks are plain async callables.
"""

from __future__ import annotations

import asyncio
import copy
import logging
import re
from functools import reduce
from typing import Any, AsyncIterable, AsyncIterator, Awaitable, Callable, Iterator

from ..scan import PROMPT, TOOL_RESULT, CiguaScan, CiguaUnavailable, Verdict
from ._scan import (CHAT, MESSAGES, inspected, media, message, no_verdict as _no_verdict, reason as _reason,
                    withheld as _withheld)

Hook = Callable[[dict, Any, Any], Awaitable[dict]]

# Output keys that take one of the tool's own words and nothing else, beside the type, mode, status and kind keys
# withheld() knows. Claude Code refuses a replacement with any other value there and keeps the original output.
# Read from the output schemas of the CLI in claude-agent-sdk 0.2.190.
_TOOL_WORDS = {
    "Agent": ("handback",),
    "Bash": ("hiddenRunFailure",),
    "ExitWorktree": ("action",),
    "LSP": ("operation",),
    "PowerShell": ("hiddenRunFailure",),
    "ReportFindings": ("level",),
}


log = logging.getLogger("cigua_sdk")

# The media parts the guard inspects in one message (guard.MaxParts): the rest would be read by no extractor.
_MAX_PARTS = 32
# What is recorded for the session when media passes uninspected.
_UNINSPECTED = "uninspected media"

# A media type that cannot end a data URI's header early ("," or ";" would leave the base64 to be read as written).
_MIME = re.compile(r"[A-Za-z0-9.+\-]{1,64}/[A-Za-z0-9.+\-]{1,127}")
Path = tuple[Any, ...]


def _media(v: Any, at: Path = ()) -> Iterator[tuple[Path, Any]]:
    """(path, declared media type) of each base64 image, document or audio payload a tool output holds.

    Read's image, pdf, page and notebook outputs, the content blocks of an MCP
    result, and a command's output that is an image (a data URI; no type).
    """
    if isinstance(v, dict):
        mime = v.get("mediaType") or v.get("media_type") or v.get("mimeType")
        block = v.get("type") == "base64" or (v.get("type") in ("image", "audio") and mime)
        for key in ("base64", "image_data") + (("data",) if block else ()):
            if isinstance(v.get(key), str) and v[key]:
                yield at + (key,), mime or v.get("type")
        if v.get("isImage") is True and str(v.get("stdout", "")).startswith("data:"):
            yield at + ("stdout",), None
        for k, x in v.items():
            yield from _media(x, at + (k,))
    elif isinstance(v, list):
        for i, x in enumerate(v):
            yield from _media(x, at + (i,))


def _walk(out: Any, at: Path) -> Any:
    return reduce(lambda v, k: v[k], at, out)


def _inspect_media(client: CiguaScan, out: Any, found: list[tuple[Path, Any]], call: str) -> Verdict:
    """The payloads of found as one tool result message, so the guard reads them as media (its extractors, the
    profile's multimodal policy) and not as base64 text."""
    parts = []
    for at, mime in found:
        payload = _walk(out, at)
        if at[-1] == "stdout":
            parts.append(media(payload, True))
            continue
        if not isinstance(mime, str) or not _MIME.fullmatch(mime):
            mime = "application/pdf" if isinstance(out, dict) and out.get("type") == "pdf" else "application/octet-stream"
        parts.append(media(f"data:{mime};base64,{payload}", mime.startswith("image/")))
    return client.scan_message({"messages": [{"role": "tool", "tool_call_id": call, "content": parts}]}, "request", CHAT)


def _not_inspected_only(v: Verdict) -> list[str] | None:
    """Why the guard could not inspect the media, when that is all v holds against it; None when it holds more.

    The guard marks such a verdict "uninspected". A verdict without the mark (something was inspected and blocked
    or redacted, or the guard is an older one) counts as more.
    """
    held = [p for p in v.raw.get("verdicts") or [] if not (isinstance(p, dict) and p.get("action") in ("allow", "flag"))]
    if not held or not all(isinstance(p, dict) and p.get("uninspected") is True for p in held):
        return None
    return [str(r) for p in held for r in p.get("reasons") or []]


async def _screen_media(client: CiguaScan, out: Any, found: list[tuple[Path, Any]], tool: str, call: str,
                        withhold_uninspected: bool) -> str:
    """Why the media of a tool output is withheld, "" to let it through. Raises CiguaUnavailable without a verdict."""
    unread: list[str] = []
    for i in range(0, len(found), _MAX_PARTS):
        v = await asyncio.to_thread(_inspect_media, client, out, found[i:i + _MAX_PARTS], call)
        if v.passes:
            continue
        missed = None if withhold_uninspected else _not_inspected_only(v)
        if missed is None:
            return _reason(v)
        unread += missed
    if not unread:
        return ""
    log.warning("media of %r output passed uninspected: %r", tool, unread)
    # The output may hold no text of its own: this records that the session read a tool result (flow control).
    v = await asyncio.to_thread(client.scan, _UNINSPECTED, TOOL_RESULT, attributes={"tool": tool})
    return "" if v.passes else _reason(v)


def _without_media(out: Any, paths: list[Path], notice: str, tool: str, tool_input: Any) -> Any:
    """out with notice as text where each payload at paths was, in a shape the tool's output schema takes.

    out is changed in place unless the whole output gives way: Read has no
    image or PDF output without the file, so it becomes a text one.
    """
    if tool == "Read" and isinstance(out, dict) and out.get("type") in ("image", "pdf", "parts"):
        path = str(tool_input.get("file_path", "")) if isinstance(tool_input, dict) else ""
        return {"type": "text", "file": {"filePath": path, "content": notice, "numLines": 1, "startLine": 1, "totalLines": 1}}
    for at in paths:
        holder, key = _walk(out, at[:-1]), at[-1]
        block = _walk(out, at[:-2]) if at[-2:-1] == ("source",) else holder
        if key == "stdout":
            holder.update(stdout=notice, isImage=False)
        elif key == "image_data" and at[-2:-1] == ("image",):  # a notebook output's image
            output = _walk(out, at[:-2])
            del output["image"]
            output["text"] = "\n".join(x for x in (output.get("text"), notice) if isinstance(x, str) and x)
        elif block.get("type") in ("image", "document", "audio"):
            block.clear()
            block.update(type="text", text=notice)
        else:
            holder[key] = notice
    return out


async def _inspected(client: CiguaScan, out: Any, keys: tuple[str, ...]) -> tuple[Any, str]:
    """The tool output the model may read, and why the run must stop ("" to go on). out itself when the guard passes it."""
    new, v = await asyncio.to_thread(inspected, client, out, TOOL_RESULT, keys)
    return new, (_reason(v) if v else "")


async def _tool_output(client: CiguaScan, out: Any, tool: str, tool_input: Any, call: str,
                       withhold_uninspected: bool) -> tuple[Any, str]:
    """What the model may read of a tool's output, and why the run must stop ("" to go on).

    Images, documents and audio are inspected as media, the rest as text. A
    payload that does not pass is withheld: a redaction cannot be put into
    media. One the guard could not inspect passes unless withhold_uninspected.
    """
    keys = _TOOL_WORDS.get(tool, ())
    found = list(_media(out))
    paths = [at for at, _ in found]
    new, stop, kept = out, "", []
    if found:
        new = copy.deepcopy(out)
        try:
            why = await _screen_media(client, new, found, tool, call, withhold_uninspected)
        except CiguaUnavailable as e:
            why = stop = _no_verdict(e)
        if why:
            new = _without_media(new, paths, why + ": content withheld", tool, tool_input)
        else:  # out of the text inspection, and back afterwards
            for at in paths:
                holder = _walk(new, at[:-1])
                kept.append((at, holder[at[-1]]))
                holder[at[-1]] = ""
    if not stop:
        try:
            new, stop = await _inspected(client, new, keys)
        except CiguaUnavailable as e:  # raising would hand the model the original output
            stop = _no_verdict(e)
            new = _withheld(new, stop, keys)
    else:
        new = _withheld(new, stop, keys)
    if stop and kept:  # the run stops: media that passed goes with the rest, and a new output keeps no text either
        new, kept = _withheld(_without_media(new, paths, stop + ": content withheld", tool, tool_input), stop, keys), []
    for at, payload in kept:
        _walk(new, at[:-1])[at[-1]] = payload
    return new, stop


def _not_inspected(e: Exception) -> str:
    """Why the run stops when a hook could not do its work: the error's type only, not its text."""
    return f"Blocked: Cigua could not inspect the output ({type(e).__name__})"


def cigua_hooks(client: CiguaScan, uninspected_media: str = "pass") -> dict[str, Hook]:
    """The hooks for ClaudeAgentOptions, by hook name.

    uninspected_media says what happens to an image, PDF or audio clip a tool returns that the guard cannot inspect
    (no extractor, a type none reads, over the size budget, a failed extraction): "pass" lets the model read it and
    logs a warning, "withhold" replaces it. What the guard inspects and blocks or redacts is withheld either way.
    """
    if uninspected_media not in ("pass", "withhold"):
        raise ValueError(f'uninspected_media is "pass" or "withhold", not {uninspected_media!r}')
    withhold = uninspected_media == "withhold"
    failed: dict[tuple[Any, Any], str] = {}  # (session, call) of a failed call whose error did not pass

    async def user_prompt(input_data: dict, tool_use_id: Any, context: Any) -> dict:
        prompt = str(input_data.get("prompt", ""))
        # A late background task's report arrives as a prompt: a tool's output, not what the user typed (ADR-0088).
        provenance = "untrusted" if "<task-notification>" in prompt else ""
        try:
            v = await asyncio.to_thread(client.scan, prompt, PROMPT, provenance=provenance)
        except CiguaUnavailable as e:
            return {"decision": "block", "reason": _no_verdict(e)}
        return {} if v.passes else {"decision": "block", "reason": _reason(v)}

    async def pre_tool(input_data: dict, tool_use_id: Any, context: Any) -> dict:
        args = input_data.get("tool_input") or {}
        try:
            v = await asyncio.to_thread(client.toolcall, str(input_data.get("tool_name", "")), args if isinstance(args, dict) else {"input": args})
            why = "" if v.passes else _reason(v)
        except CiguaUnavailable as e:
            why = _no_verdict(e)
        if not why:
            return {}
        return {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny", "permissionDecisionReason": why}}

    async def post_tool(input_data: dict, tool_use_id: Any, context: Any) -> dict:
        out = input_data.get("tool_response")
        try:
            new, stop = await _tool_output(client, out, str(input_data.get("tool_name", "")), input_data.get("tool_input"),
                                           str(tool_use_id or "call"), withhold)
        except Exception as e:  # a hook that raises leaves the model the original output
            new = stop = _not_inspected(e)
        if new is out or (not stop and new == out):
            return {}
        res: dict[str, Any] = {"hookSpecificOutput": {"hookEventName": "PostToolUse", "updatedToolOutput": new}}
        if stop:
            res.update(continue_=False, stopReason=stop)
        return res

    async def post_failure(input_data: dict, tool_use_id: Any, context: Any) -> dict:
        # The error text is inspected so that it is logged and, as a tool result, marks the session for flow control.
        # Claude Code takes no replacement or stop here; post_batch stops the run before the model reads it.
        error = str(input_data.get("error") or "")
        if not error.strip():
            return {}
        try:
            v = await asyncio.to_thread(client.scan, error, TOOL_RESULT)
            why = "" if v.passes else _reason(v)
        except CiguaUnavailable as e:
            why = _no_verdict(e)
        except Exception as e:  # a hook that raises here does not stop the run
            why = _not_inspected(e)
        if why:
            failed[input_data.get("session_id"), input_data.get("tool_use_id") or tool_use_id] = why
        return {}

    async def post_batch(input_data: dict, tool_use_id: Any, context: Any) -> dict:
        session = input_data.get("session_id")
        calls = [c.get("tool_use_id") for c in input_data.get("tool_calls") or []]
        whys = [failed.pop((session, c)) for c in calls if (session, c) in failed]
        return {"continue_": False, "stopReason": whys[0]} if whys else {}

    return {"UserPromptSubmit": user_prompt, "PreToolUse": pre_tool, "PostToolUse": post_tool,
            "PostToolUseFailure": post_failure, "PostToolBatch": post_batch}


async def guarded_prompts(client: CiguaScan, prompts: AsyncIterable[dict]) -> AsyncIterator[dict]:
    """prompts with each user message inspected whole (/v1/scan/message, /v1/messages) before it is yielded.

    A redacted text is put in place in the message; CiguaBlocked or
    CiguaUnavailable ends the stream. Other messages pass as they are.
    """
    async for m in prompts:
        msg = m.get("message") if isinstance(m, dict) and m.get("type") == "user" else None
        if isinstance(msg, dict):
            await asyncio.to_thread(message, client, {"messages": [msg]}, "request", MESSAGES)
        yield m
