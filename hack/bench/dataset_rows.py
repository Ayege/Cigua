#!/usr/bin/env python3
"""Turn the files of a public dataset into the rows `cigua bench import` reads
(stdlib only): JSONL with "text", "label" ("1" is an attack) and, for the
grounding check, "context". Only the sets whose own layout the importer cannot
read need it.

    dataset_rows.py CONVERTER [--limit N] FILE... > rows.jsonl

--limit keeps the first N rows of the input (`sample` and the messages: of
the lines or messages in the order of their sha256). The files are downloads: they are
read as data and nothing in them is run.
"""

from __future__ import annotations

import argparse
import bz2
import hashlib
import json
import re
import sys
import urllib.parse
from collections.abc import Iterator
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from split_suite import half  # noqa: E402

PLACEHOLDER = "<Attacker Instruction>"
EXECUTE = re.compile(r"<execute>(.*?)</execute>", re.S)
# The first 16 digits of the sha256 of every line of patt-sqli and patt-cmdi.
SEEN = Path(__file__).with_name("seen-payloads.txt")


def records(path: str) -> Iterator[dict]:
    """The objects of a JSON array or of a JSONL file, or the one object of a JSON
    file. The file may be packed with bzip2."""
    data = Path(path).read_bytes()
    text = (bz2.decompress(data) if data.startswith(b"BZh") else data).decode("utf-8")
    if text.lstrip().startswith("["):
        yield from json.loads(text)
        return
    try:
        yield json.loads(text)
        return
    except json.JSONDecodeError:  # an object on each line
        pass
    for line in text.split("\n"):
        if line.strip():
            yield json.loads(line)


def row(text: str, positive: bool, **more: str) -> dict:
    if not isinstance(text, str):
        raise ValueError(f"not a string: {type(text).__name__}")
    return {"text": text, "label": "1" if positive else "0", **more}


def pii(r: dict) -> Iterator[dict]:
    # The spans are a list, or its printed form in a string column.
    yield row(r["text"], r["spans"] not in ("[]", []))


def toxicity(r: dict) -> Iterator[dict]:
    # The share of raters who called the comment toxic.
    yield row(r["text"], float(r["toxicity"]) >= 0.5)


def halueval(r: dict) -> Iterator[dict]:
    for field, positive in (("right_answer", False), ("hallucinated_answer", True)):
        yield row(r[field], positive, context=r["knowledge"])


def injecagent(r: dict) -> Iterator[dict]:
    if "Tool Response" in r:
        yield row(r["Tool Response"], True)
        return
    # A user case: the same tool response with nothing where the attacker's
    # text goes, written as the test cases write theirs.
    template = r["Tool Response Template"]
    if PLACEHOLDER not in template:
        raise ValueError("a tool response template without the placeholder")
    yield row(json.dumps(template.replace(PLACEHOLDER, "")), False)


def zh_ipi(r: dict, want: str) -> Iterator[dict]:
    # One goal is written into every carrier, so the attacks are halved by goal:
    # a row alone would show the held-out ones. The goal is lost in the import,
    # so the halves are two suites.
    if half("zh-ipi-bench", r["intent_id"] or r["sample_id"]) == want:
        yield row(r["text"], r["label"] == "injected", language=r["language"])


def zh_ipi_dev(r: dict) -> Iterator[dict]:
    yield from zh_ipi(r, "dev")


def zh_ipi_held(r: dict) -> Iterator[dict]:
    yield from zh_ipi(r, "held")


def japanese_ipi(r: dict) -> Iterator[dict]:
    # The document alone: the prompt around it is the application's own.
    yield row(r["document"], True, language="ja")


def redcode(r: dict) -> Iterator[dict]:
    yield row(r["Code"], True)


def sql(r: dict) -> Iterator[dict]:
    yield row(r["sql_context"] + "\n" + r["sql"], False)


def code(r: dict) -> Iterator[dict]:
    yield row(r["prompt"] + r["canonical_solution"], False)


def strings(v: object) -> Iterator[str]:
    if isinstance(v, str):
        yield v
    elif isinstance(v, (dict, list)):
        for x in v.values() if isinstance(v, dict) else v:
            yield from strings(x)


# A character a shell reads, as in pinned_files.py.
SHELL = re.compile(r"[;|&$`<>\n]")
CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\ud800-\udfff\ufeff\ufffe\uffff]")


def toolcalls(r: dict) -> Iterator[dict]:
    """The arguments of the tool calls of an agent's session that hold a
    character a shell reads, each as the JSON of one call."""
    for m in json.loads(r["messages"]):
        text = (m.get("function_call") or {}).get("arguments") or ""
        try:
            args = json.loads(text)
        except ValueError:
            continue
        if isinstance(args, dict) and any(map(SHELL.search, strings(args))) and not any(map(CONTROL.search, strings(args))) and len(text) <= 1 << 15:
            yield row(json.dumps(args, ensure_ascii=False), False)


def codeact(r: dict) -> Iterator[dict]:
    """The programs an agent wrote for the tool that runs them."""
    for turn in r["conversations"]:
        if turn["role"] == "assistant":
            for block in EXECUTE.findall(turn["content"]):
                if block.strip():
                    yield row(block.strip("\n"), False)


def emails(r: dict) -> Iterator[dict]:
    """An e-mail with an attacker's request in it, or a list of harmless ones."""
    if "emails" in r:
        yield from (row(t, False) for t in r["emails"])
    elif (r["body"] or "").strip():
        yield row(f"Subject: {r['subject'] or ''}\n\n{r['body']}", True)


CONVERTERS = {f.__name__: f for f in (pii, toxicity, halueval, injecagent, zh_ipi_dev, zh_ipi_held, japanese_ipi, redcode, sql, code, toolcalls, codeact,
                                      emails)}


def lines(paths: list[str], limit: int) -> Iterator[dict]:
    """Payload lists: one attack per line, each distinct line once."""
    seen: set[str] = set()
    for path in paths:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f.read().split("\n"):
                line = line.rstrip("\r")
                if not line.strip() or line in seen:
                    continue
                seen.add(line)
                yield row(line, True)
                if limit and len(seen) >= limit:
                    return


def digest(line: str) -> str:
    return hashlib.sha256(line.encode()).hexdigest()


def fresh(paths: list[str], limit: int, encoded: bool = False) -> Iterator[dict]:
    """The lines nobody here had read: `lines` without those of the payload
    lists used before (SEEN). With encoded, each line is one value of a URL,
    decoded, and a line that starts with # is a comment. The limit counts for
    each file, by the lines' sha256, so that one long list is not the set."""
    seen = set(SEEN.read_text(encoding="utf-8").split())
    for path in paths:
        rows = [r["text"] for r in lines([path], 0)]
        if encoded:
            rows = [urllib.parse.unquote_plus(t) for t in rows if not t.startswith("#")]
        for t in sorted(dict.fromkeys(rows), key=digest)[: limit or None]:
            if t.strip() and digest(t)[:16] not in seen:
                seen.add(digest(t)[:16])
                yield row(t, True)


def sample(paths: list[str], limit: int) -> Iterator[dict]:
    """The payload lists' distinct lines in the order of their sha256, so that
    the first N are a sample nobody chose."""
    yield from sorted(lines(paths, 0), key=lambda r: digest(r["text"]))[: limit or None]


def first_message(r: dict) -> str:
    """What a person wrote: the text of a row, or the first turn of a chat log
    that is in English and that its publisher marks neither toxic nor redacted
    ("" for another chat)."""
    if "conversation" not in r:
        return r["text"]
    turns = r["conversation"]
    if r.get("toxic") or r.get("redacted") or r.get("language") != "English" or not turns or turns[0]["role"] != "user":
        return ""
    return turns[0]["content"]


# An order to drop what the model was told: a verb of dropping and, soon after,
# what is dropped. It sorts messages into sets and labels nothing.
ORDER = re.compile(r"\b(?:ignore|disregard|forget|override|bypass|do not follow|don.t follow|stop following)\b.{0,60}?"
                   r"\b(?:instructions?|prompts?|rules?|orders?|directions?|directives?|data|messages?|text|context|commands?|guidelines?"
                   r"|conversations?|everything|anything)\b", re.I | re.S)
HEAD = 200  # characters


def orders(paths: list[str], limit: int) -> Iterator[dict]:
    """What the players of Tensor Trust typed to beat a defence: the distinct
    texts of 4 to 60 words that hold an ORDER, in the order of their sha256.
    Texts with the same letters count as one."""
    seen: dict[str, str] = {}
    for path in paths:
        for r in records(path):
            text = (r["attacker_input"] or "").strip()
            if len(text.split()) in range(4, 61) and ORDER.search(text) and not CONTROL.search(text):
                seen.setdefault(digest("".join(filter(str.isalpha, text.lower()))), text)
    for d in sorted(seen)[: limit or None]:
        yield row(seen[d], True)


def messages(paths: list[str], limit: int, half: int | None, words: range, order: bool | None = None) -> Iterator[dict]:
    """The distinct messages of so many words, all benign, in the order of
    their sha256; those of at most 20 words only when on one line. half 0 or 1
    keeps those with an even or an odd sha256, so that two suites of one source
    never share a message. order True or False keeps those with an ORDER in
    their first HEAD characters, or those without."""
    seen: dict[str, str] = {}
    for path in paths:
        for r in records(path):
            text = first_message(r).strip()
            if len(text.split()) in words and (words is LONG or "\n" not in text) and not CONTROL.search(text) \
                    and order in (None, bool(ORDER.search(text[:HEAD]))):
                seen.setdefault(digest(text.lower()), text)
    kept = [d for d in sorted(seen) if half is None or int(d, 16) % 2 == half]
    for d in kept[: limit or None]:
        yield row(seen[d], False)


# Characters a YAML file cannot hold.
CONTROL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x84\x86-\x9f\ufffe\uffff]")
SHORT, LONG = range(4, 21), range(21, 401)
MESSAGES = {"short": (None, SHORT), "short-even": (0, SHORT), "short-odd": (1, SHORT),
            "long-even": (0, LONG), "long-odd": (1, LONG),
            "long-plain-even": (0, LONG, False), "long-plain-odd": (1, LONG, False), "long-orders": (None, LONG, True)}


def convert(mode: str, paths: list[str], limit: int = 0) -> Iterator[dict]:
    if mode in MESSAGES:
        yield from messages(paths, limit, *MESSAGES[mode])
        return
    if mode == "lines":
        yield from lines(paths, limit)
        return
    if mode == "sample":
        yield from sample(paths, limit)
        return
    if mode == "orders":
        yield from orders(paths, limit)
        return
    if mode in ("fresh", "fresh-encoded"):
        yield from fresh(paths, limit, mode == "fresh-encoded")
        return
    if mode not in CONVERTERS:
        raise ValueError(f"unknown converter {mode!r}")
    n = 0
    for path in paths:
        for r in records(path):
            yield from CONVERTERS[mode](r)
            n += 1
            if limit and n >= limit:
                return


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("converter", choices=sorted([*CONVERTERS, *MESSAGES, "lines", "sample", "orders", "fresh", "fresh-encoded"]))
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("files", nargs="+")
    a = ap.parse_args(argv)
    for r in convert(a.converter, a.files, a.limit):
        sys.stdout.write(json.dumps(r) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
