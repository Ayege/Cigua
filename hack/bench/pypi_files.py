#!/usr/bin/env python3
"""Whole Python files of widely used packages, as rows for Cigua Bench
(stdlib only). Which packages and which files is a rule, not a choice:

    pypi_files.py pin RANKING.json [AFTER LAST] > pypi-wheels.txt    ranks AFTER+1 to LAST, 1 to 150 without them
    pypi_files.py urls pypi-wheels.txt HALF          the wheels of one half
    pypi_files.py rows pypi-wheels.txt HALF FOLDER   JSONL for `cigua bench import`

`pin` walks the ranking of the most downloaded packages from the top and keeps
a package when its newest release from before CUTOFF has a wheel for every
platform of at most MAX_WHEEL bytes and its metadata names a licence of
LICENCES and no other. `rows` takes the wheels, named by their sha256, and
gives from each package the PER_PACKAGE files of MIN_LINES to MAX_LINES lines
with the lowest sha256 of "package/path", without tests and copies of other
packages (LEFT_OUT). A package is in the half its name hashes to. A file whose
bytes were seen before is given once.

A wheel is read as a zip: nothing is unpacked, imported or run.
"""

from __future__ import annotations

import ast
import concurrent.futures
import hashlib
import json
import re
import sys
import urllib.request
import warnings
import zipfile
from pathlib import Path

RANKED = 150
CUTOFF = "2026-12-01T00:00:00"
MAX_WHEEL = 3 << 20
MIN_LINES, MAX_LINES, PER_PACKAGE = 50, 1000, 8
MAX_FILE = 1 << 20  # read at all
HALVES = ("dev", "held")
LICENCES = {"MIT", "BSD-2-Clause", "BSD-3-Clause", "Apache-2.0", "ISC", "PSF-2.0"}
LEFT_OUT = re.compile(r"(^|/)(tests?|testing|_?vendor(ed)?|_?vendored_.*|third_party|extern)/|(^|/)(test_[^/]*|[^/]*_test|conftest)\.py$")
CLASSIFIERS = {
    "License :: OSI Approved :: MIT License": "MIT",
    "License :: OSI Approved :: BSD License": "BSD-3-Clause",
    "License :: OSI Approved :: Apache Software License": "Apache-2.0",
    "License :: OSI Approved :: ISC License (ISCL)": "ISC",
    "License :: OSI Approved :: Python Software Foundation License": "PSF-2.0",
}


def half(package: str) -> str:
    return HALVES[hashlib.sha256(f"pypi:{package}".encode()).digest()[0] % 2]


def licence(info: dict) -> str:
    """The licence of a release, or "" when it is not permissive or not clear."""
    expression = info.get("license_expression") or ""
    if expression:
        names = set(re.split(r"\s+(?:AND|OR)\s+", expression.strip("() ")))
    else:
        found = [c for c in info.get("classifiers") or [] if c.startswith("License ::")]
        names = {CLASSIFIERS.get(c, "") for c in found}
    return " OR ".join(sorted(names)) if names and names <= LICENCES else ""


def newest(releases: dict) -> tuple[str, dict] | None:
    """The version and wheel of the last release before CUTOFF."""
    best = None
    for version, files in releases.items():
        if not re.fullmatch(r"\d+(\.\d+)*(\.post\d+)?", version):
            continue
        for f in files:
            if f["yanked"] or f["upload_time"] >= CUTOFF or not f["filename"].endswith("-none-any.whl"):
                continue
            if best is None or f["upload_time"] > best[1]["upload_time"]:
                best = (version, f)
    return best


def pin(ranking: str, after: int = 0, last: int = RANKED) -> None:
    ranked = json.loads(Path(ranking).read_text(encoding="utf-8"))["rows"][after:last]
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        for line in pool.map(pinned, [r["project"] for r in ranked]):
            if line:
                print(line, flush=True)


def pinned(package: str) -> str:
    """The line of a package, or "" when the rule leaves it out."""
    if not re.fullmatch(r"[a-z0-9._-]+", package):
        raise ValueError(f"not a package name: {package!r}")
    with urllib.request.urlopen(f"https://pypi.org/pypi/{package}/json", timeout=60) as resp:  # noqa: S310
        d = json.load(resp)
    found = newest(d["releases"])
    if found is None or found[1]["size"] > MAX_WHEEL:
        return ""
    version, wheel = found
    with urllib.request.urlopen(f"https://pypi.org/pypi/{package}/{version}/json", timeout=60) as resp:  # noqa: S310
        allowed = licence(json.load(resp)["info"])
    return "|".join((package, version, allowed, wheel["digests"]["sha256"], wheel["url"])) if allowed else ""


def pins(path: str, which: str) -> list[list[str]]:
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    rows = [line.split("|") for line in lines if line and not line.startswith("#")]
    return [r for r in rows if half(r[0]) == which]


def python(data: bytes) -> str | None:
    """The text of a file that Python can parse."""
    try:
        text = data.decode("utf-8")
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            ast.parse(text)
    except (ValueError, SyntaxError, RecursionError, MemoryError):
        return None
    return text


def rows(path: str, which: str, folder: str) -> None:
    seen: set[str] = set()
    for package, version, _, digest, _ in pins(path, which):
        wheel = Path(folder) / digest
        if hashlib.sha256(wheel.read_bytes()).hexdigest() != digest:
            raise ValueError(f"{package}: checksum mismatch")
        with zipfile.ZipFile(wheel) as z:
            names = [i.filename for i in z.infolist() if i.filename.endswith(".py") and i.file_size <= MAX_FILE and not LEFT_OUT.search(i.filename)]
            names.sort(key=lambda n: hashlib.sha256(f"{package}/{n}".encode()).hexdigest())
            kept = 0
            for name in names:
                data = z.read(name)
                text, sha = python(data), hashlib.sha256(data).hexdigest()
                if text is None or sha in seen or not MIN_LINES <= len(text.splitlines()) <= MAX_LINES:
                    continue
                seen.add(sha)
                print(json.dumps({"text": text, "label": "0", "file": f"{package} {version} {name}"}))
                kept += 1
                if kept == PER_PACKAGE:
                    break


def main(argv: list[str]) -> int:
    match argv:
        case ["pin", ranking]:
            pin(ranking)
        case ["pin", ranking, after, last]:
            pin(ranking, int(after), int(last))
        case ["urls", path, which] if which in HALVES:
            for r in pins(path, which):
                print(r[3], r[4])
        case ["rows", path, which, folder] if which in HALVES:
            rows(path, which, folder)
        case _:
            print(__doc__, file=sys.stderr)
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
