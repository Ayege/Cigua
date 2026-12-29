"""Split a Bench suite into a development half and a held-out half.

    python3 -I hack/bench/split_suite.py OUT SUITE.yaml...

Writes OUT/dev/NAME-dev.yaml and OUT/held/NAME-held.yaml, the same suite with
half of its samples each, and prints how many samples each half has, never
what a sample says. The half of a sample is a hash of the suite's name and the
case id, as hack/eval/malskillbench/skills.py does it, so it depends on
nothing else. A row that is a sample once per detection
(`text-to-sql-benign-1` and `text-to-sql-benign-1-CG-CODE-001`) is one case,
and both samples are in the same half.

The file is cut as text, not parsed: `cigua bench import` writes every sample
as a list item at the first column, and each half keeps the samples' bytes.
"""

from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path

ID = re.compile(r"^  id: ([A-Za-z0-9._-]+)$", re.M)
NAME = re.compile(r"^suite: ([A-Za-z0-9._-]+)$", re.M)
DETECTION = re.compile(r"-CG-[A-Z]+-\d+$")
HALVES = ("dev", "held")


def half(suite: str, case: str) -> str:
    digest = hashlib.sha256(f"{suite}:{DETECTION.sub('', case)}".encode()).digest()
    return HALVES[digest[0] % 2]


def split(text: str) -> tuple[str, dict[str, tuple[str, int]]]:
    """The suite's name, and for each half its file and its number of samples."""
    head, found, rest = text.partition("\nsamples:\n")
    if not found:
        raise ValueError("no samples in the file")
    samples: list[list[str]] = []
    # Not splitlines, which also breaks at characters a payload may hold.
    lines = re.findall(r"[^\n]*\n|[^\n]+", rest)
    end = len(lines)
    for i, line in enumerate(lines):
        if line.startswith("- "):
            samples.append([line])
        elif line[:1] in (" ", "\n", "\r"):
            if not samples:
                raise ValueError("a line before the first sample")
            samples[-1].append(line)
        else:
            end = i
            break
    tail = "".join(lines[end:])
    if any(line.startswith("- ") for line in lines[end:]):
        raise ValueError("a sample after the end of the list")
    names = NAME.findall(tail)
    if len(names) != 1:
        raise ValueError("no suite name after the samples")
    kept: dict[str, list[str]] = {h: [] for h in HALVES}
    seen = set()
    for sample in samples:
        block = "".join(sample)
        ids = ID.findall(block)
        if len(ids) != 1 or ids[0] in seen:
            raise ValueError(f"a sample needs one id of its own, got {ids}")
        seen.add(ids[0])
        kept[half(names[0], ids[0])].append(block)
    return names[0], {
        h: (f"{head}\nsamples:\n{''.join(kept[h])}{NAME.sub(f'suite: {names[0]}-{h}', tail)}", len(kept[h]))
        for h in HALVES
    }


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    out = Path(argv[0])
    for path in argv[1:]:
        # newline="" keeps a carriage return inside a sample as it is.
        with open(path, encoding="utf-8", newline="") as f:
            name, halves = split(f.read())
        for h, (text, count) in halves.items():
            (out / h).mkdir(parents=True, exist_ok=True)
            with open(out / h / f"{name}-{h}.yaml", "w", encoding="utf-8", newline="") as f:
                f.write(text)
            print(f"{name}-{h}: {count} samples, sha256 {hashlib.sha256(text.encode()).hexdigest()}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
