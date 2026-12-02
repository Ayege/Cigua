#!/usr/bin/env python3
"""Thureon reference pickle scanner (Scanner plugin, stdlib only).

Walks pickle opcodes with ``pickletools.genops`` and NEVER unpickles. Finds
imports (GLOBAL / STACK_GLOBAL / INST) in .pkl/.pt/.pth/.bin/.ckpt/.joblib
files, including the data.pkl members of PyTorch zip archives.

Output: scanner findings as JSON lines (contracts/schemas/scanner-finding.schema.json).
  TH-SC-001 critical  dangerous import (code execution on load)
  TH-SC-001 medium    import outside the known-safe list, or unparseable pickle
  TH-SC-009 info      every import found (input for custom Rego rules)

This is a reference implementation. Production deployments should add the
upstream ModelScan, picklescan and Fickling plugins (see plugins/index.yaml).
"""

from __future__ import annotations

import io
import json
import os
import pickletools
import sys
import zipfile

EXTENSIONS = {".pkl", ".pickle", ".pt", ".pth", ".bin", ".ckpt", ".joblib", ".dill", ".pkl.gz"}
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__"}
MAX_BYTES = 2 * 1024**3

# module -> names ("*" = every name). Mirrors the dangerous sets used by picklescan/ModelScan.
DANGEROUS = {
    # Checked before SAFE_PREFIXES: code-executing callables under safe-listed
    # packages, and stdlib modules that run code (published denylist bypasses,
    # found by Thureon Bench).
    "numpy.testing": "*", "numpy.f2py": "*", "numpy.distutils": "*", "numpy": {"load"},
    "torch.serialization": {"load"}, "torch._inductor": "*", "torch.jit": {"load"},
    "cProfile": "*", "profile": "*", "timeit": "*", "pip": "*", "bdb": "*", "trace": "*",
    "doctest": "*", "pydoc": "*", "idlelib": "*", "lib2to3": "*", "venv": "*", "ensurepip": "*",
    "distutils": "*", "setuptools": "*", "zipimport": "*", "imp": "*", "pkgutil": "*",
    "os": "*", "posix": "*", "nt": "*", "subprocess": "*", "sys": "*", "socket": "*",
    "shutil": "*", "runpy": "*", "pty": "*", "commands": "*", "webbrowser": "*",
    "ctypes": "*", "importlib": "*", "marshal": "*", "code": "*", "pdb": "*",
    "requests": "*", "urllib": "*", "urllib.request": "*", "http.client": "*", "httplib": "*",
    "aiohttp": "*", "asyncio": "*", "multiprocessing": "*", "signal": "*", "tempfile": "*",
    "pickle": {"loads", "load"}, "_pickle": {"loads", "load"}, "dill": "*", "torch.hub": "*",
    "builtins": {"eval", "exec", "compile", "open", "__import__", "getattr", "setattr", "globals",
                 "locals", "breakpoint", "input", "delattr", "vars"},
    "__builtin__": {"eval", "exec", "compile", "open", "__import__", "getattr", "setattr", "globals",
                    "execfile", "file", "input"},
    "operator": {"attrgetter", "methodcaller"},
    "functools": {"partial"},
}

SAFE_PREFIXES = (
    "torch.", "numpy.", "collections.OrderedDict", "collections.defaultdict", "_codecs.encode",
    "sklearn.", "scipy.", "pandas.", "transformers.", "tokenizers.", "joblib.numpy_pickle",
    "builtins.set", "builtins.frozenset", "builtins.slice", "builtins.complex", "builtins.bytearray",
    "builtins.range", "builtins.dict", "builtins.list", "builtins.tuple", "builtins.bytes",
    "builtins.int", "builtins.float", "builtins.str", "builtins.bool", "__builtin__.set",
    "datetime.", "decimal.Decimal", "copy_reg._reconstructor", "copyreg._reconstructor", "re._compile",
)

STRING_OPS = {"SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8", "UNICODE", "STRING", "BINSTRING", "SHORT_BINSTRING"}


def is_dangerous(module: str, name: str) -> bool:
    for mod, names in DANGEROUS.items():
        if module == mod or module.startswith(mod + "."):
            return names == "*" or name in names
    return False


def is_safe(module: str, name: str) -> bool:
    full = f"{module}.{name}"
    return any(full == p or full.startswith(p) for p in SAFE_PREFIXES)


def pickle_globals(data: bytes) -> tuple[list[str], str | None]:
    """Return (imports, error). Handles concatenated pickles (multiple STOPs)."""
    found: list[str] = []
    stream = io.BytesIO(data)
    while stream.tell() < len(data):
        strings: list[str] = []
        memo: dict[int, str] = {}
        memo_next = 0
        try:
            for op, arg, _pos in pickletools.genops(stream):
                name = op.name
                if name in STRING_OPS and isinstance(arg, (str, bytes)):
                    strings.append(arg.decode("latin-1") if isinstance(arg, bytes) else arg)
                elif name == "MEMOIZE" and strings:
                    memo[memo_next] = strings[-1]
                    memo_next += 1
                elif name in ("PUT", "BINPUT", "LONG_BINPUT") and strings:
                    memo[int(arg)] = strings[-1]
                elif name in ("GET", "BINGET", "LONG_BINGET") and int(arg) in memo:
                    strings.append(memo[int(arg)])
                elif name in ("GLOBAL", "INST"):
                    mod, _, attr = str(arg).partition(" ")
                    found.append(f"{mod}.{attr}")
                elif name == "STACK_GLOBAL":
                    if len(strings) >= 2:
                        found.append(f"{strings[-2]}.{strings[-1]}")
                    else:
                        found.append("<unknown>.<unknown>")
                if name == "STOP":
                    break
        except Exception as exc:  # malformed or truncated: suspicious by itself
            return found, f"{type(exc).__name__}: {exc}"
        # Skip padding between concatenated pickles.
        rest = stream.read(1)
        if not rest:
            break
        stream.seek(-1, io.SEEK_CUR)
    return found, None


def split(full: str) -> tuple[str, str]:
    mod, _, name = full.rpartition(".")
    return mod, name


def findings_for(location: str, data: bytes) -> list[dict]:
    imports, err = pickle_globals(data)
    out = []
    for imp in sorted(set(imports)):
        mod, name = split(imp)
        if is_dangerous(mod, name):
            out.append({"detection_id": "TH-SC-001", "severity": "critical", "location": location,
                        "message": f"pickle imports {imp}: arbitrary code execution when loaded", "evidence": imp})
        elif not is_safe(mod, name):
            out.append({"detection_id": "TH-SC-001", "severity": "medium", "location": location,
                        "message": f"pickle imports {imp}, which is not on the known-safe list", "evidence": imp})
    if err:
        out.append({"detection_id": "TH-SC-001", "severity": "medium", "location": location,
                    "message": f"pickle could not be fully parsed ({err}); possibly obfuscated"})
    if imports:
        out.append({"detection_id": "TH-SC-009", "severity": "info", "location": location,
                    "message": f"{len(set(imports))} import(s) in pickle",
                    "attributes": {"globals": ",".join(sorted(set(imports)))}})
    return out


def scan_file(path: str) -> list[dict]:
    if os.path.getsize(path) > MAX_BYTES:
        return []
    if zipfile.is_zipfile(path):
        out = []
        with zipfile.ZipFile(path) as z:
            for info in z.infolist():
                if info.filename.endswith((".pkl", "data.pkl")) and info.file_size < MAX_BYTES:
                    out += findings_for(f"{path}", z.read(info))
        return out
    with open(path, "rb") as f:
        data = f.read()
    if not data[:1] in (b"\x80", b"(", b"c", b"]", b"}", b"I", b"S", b"V", b"\x8c", b"N"):
        return []  # not a pickle (e.g. safetensors or GGUF with a .bin name)
    return findings_for(path, data)


def scan(target: str) -> list[dict]:
    if os.path.isfile(target):
        return scan_file(target)
    out = []
    for root, dirs, files in os.walk(target):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fn in sorted(files):
            if os.path.splitext(fn)[1].lower() in EXTENSIONS or fn.endswith(".pkl.gz"):
                out += scan_file(os.path.join(root, fn))
    return out


def main() -> int:
    target = os.environ.get("THUREON_TARGET") or (sys.argv[1] if len(sys.argv) > 1 else "")
    if not target:
        print("THUREON_TARGET is not set", file=sys.stderr)
        return 2
    for f in scan(target):
        sys.stdout.write(json.dumps(f) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
