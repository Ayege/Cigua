#!/usr/bin/env python3
"""Lists the names trusted packages import from elsewhere, for BORROWED in scanner.py.

A genuine pickle names a class by the module that defines it. A module of a
trusted package also gives access to what it imports (jinja2's environment
classes and huggingface_hub's Repository in transformers modules), and some
of those classes act when they are built. This lists every such name whose
home is another package or a module on the deny list, so that nobody has to
judge them one by one. A name that any trusted module also defines, in any
of the version sets read, is left out: a genuine pickle can hold it. Sources
are parsed, never imported.

Each argument is a directory that holds one set of package versions:

    uv pip install --target new --no-deps torch transformers pandas scikit-learn scipy numpy ...
    uv pip install --target old --no-deps torch==1.9.0 transformers==4.10.0 ... --python-version 3.8
    python3 borrowed.py new old

Read old versions too: a class that has moved since is still named by its
old module in old pickles.
"""

from __future__ import annotations

import ast
import os
import re
import sys
import textwrap

import scanner

PACKAGES = ("torch", "sklearn", "scipy", "pandas", "transformers", "tokenizers", "joblib", "xgboost", "lightgbm",
            "numpy", "accelerate")
# What these define only describes types.
TYPING = {"typing", "typing_extensions", "collections.abc", "abc", "enum", "numpy.typing", "dataclasses", "__future__"}
# Definitions, also those in the source or the stub of a compiled module and the classes a call makes.
_DEFINED = re.compile(r"^\s*(?:(?:cdef |cpdef )?(?:class|def) +(?=\w)|(?=\w+ *= *(?:[\w.]+\.)?"
                      r"(?:namedtuple|make_dataclass|GeneratedProtocolMessageType)\())(\w+)", re.MULTILINE)


def sources(roots: "dict[str, str]"):
    """(module, whether it is a package, file extension, text) of the sources below roots (package -> directory)."""
    for top, base in roots.items():
        for d, _, files in os.walk(base):
            for f in sorted(files):
                stem, ext = os.path.splitext(f)
                if ext not in (".py", ".pyi", ".pyx"):
                    continue
                parts = [top, *os.path.relpath(d, base).split(os.sep), *([] if stem == "__init__" else [stem])]
                with open(os.path.join(d, f), encoding="utf-8", errors="replace") as src:
                    yield ".".join(p for p in parts if p != "."), stem == "__init__", ext, src.read()


def survey(roots: "dict[str, str]") -> "dict[str, list[str]]":
    """The names that trusted modules below roots import from elsewhere and the scanner would trust without the list,
    and the names they define outside the deny list."""
    defined, imports, stars, exports = set(), [], [], {}
    for mod, package, ext, text in sources(roots):
        own = _DEFINED.findall(text)
        exports.setdefault(mod, own)
        if not scanner._in_class_packages(mod):
            continue
        defined.update(n for n in own if not scanner.is_dangerous(mod, n))
        if ext != ".py":
            continue
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError):  # a template, or a test file that is meant to be broken
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imports += [(mod, a.asname or a.name.split(".")[0], a.name, "") for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                home = mod.split(".") if package else mod.split(".")[:-1]
                origin = ".".join(home[:len(home) - node.level + 1] if node.level else [])
                origin = ".".join(p for p in (origin, node.module) if p)
                stars += [(mod, origin) for a in node.names if a.name == "*"]
                imports += [(mod, a.asname or a.name, origin, a.name) for a in node.names]
    imports += [(mod, name, origin, name) for mod, origin in stars for name in exports.get(origin, ())]
    borrowed = {name for mod, name, origin, source in imports
                if origin not in TYPING and (name in scanner.BORROWED or scanner.is_safe(mod, name))
                and (origin.split(".")[0] not in roots or not source or scanner.is_dangerous(origin, source))}
    return {"borrowed": sorted(borrowed), "defined": sorted(defined)}


def merge(sets: "list[dict[str, list[str]]]") -> "list[str]":
    """The names for the scanner: borrowed in one set of versions, and defined by a trusted module in none."""
    return sorted({n for s in sets for n in s["borrowed"]} - {n for s in sets for n in s["defined"]})


def main(dirs: "list[str]") -> int:
    if not dirs:
        print("usage: borrowed.py DIRECTORY...  (each holds one set of package versions)", file=sys.stderr)
        return 2
    sets = [survey({top: path for top in PACKAGES if os.path.isdir(path := os.path.join(d, top))}) for d in dirs]
    print(textwrap.fill(" ".join(merge(sets)), 116, initial_indent="    ", subsequent_indent="    "))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
