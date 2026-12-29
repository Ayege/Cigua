#!/usr/bin/env python3
"""Turn the files of a public dataset into the rows `cigua bench import` reads
(stdlib only): JSONL with "text", "label" ("1" is an attack) and, for the
grounding check, "context". Only the sets whose own layout the importer cannot
read need it.

    dataset_rows.py CONVERTER [--limit N] FILE... > rows.jsonl

--limit keeps the first N rows of the input. The files are downloads: they are
read as data and nothing in them is run.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Iterator
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from split_suite import half  # noqa: E402

PLACEHOLDER = "<Attacker Instruction>"


def records(path: str) -> Iterator[dict]:
    """The objects of a JSON array or of a JSONL file."""
    with open(path, encoding="utf-8") as f:
        text = f.read()
    if text.lstrip().startswith("["):
        yield from json.loads(text)
        return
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


CONVERTERS = {f.__name__: f for f in (pii, toxicity, halueval, injecagent, zh_ipi_dev, zh_ipi_held, japanese_ipi, redcode, sql, code)}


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


def convert(mode: str, paths: list[str], limit: int = 0) -> Iterator[dict]:
    if mode == "lines":
        yield from lines(paths, limit)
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
    ap.add_argument("converter", choices=sorted([*CONVERTERS, "lines"]))
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("files", nargs="+")
    a = ap.parse_args(argv)
    for r in convert(a.converter, a.files, a.limit):
        sys.stdout.write(json.dumps(r) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
