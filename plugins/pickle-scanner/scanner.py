#!/usr/bin/env python3
"""Thureon reference model-file scanner (Scanner plugin, stdlib only).

Walks pickle opcodes with ``pickletools.genops`` and NEVER unpickles or loads
a model. Files are selected by content, not by name:

* every regular file is sniffed for a protocol 2+ pickle header; protocol 0/1
  heuristics apply only to model extensions (text files look like protocol 0)
* gzip, zlib, bz2 and xz/lzma streams are unwrapped (bounded) and sniffed again
* every member of zip archives (PyTorch, Keras) and tar archives (legacy
  ``torch.save``) is scanned the same way
* NumPy ``.npy`` object arrays (a pickle after the header)
* structural checks: Keras Lambda layers (``.keras`` config.json, HDF5),
  GGUF chat templates with Jinja sandbox escapes, ONNX external data that
  points outside the model directory

Output: scanner findings as JSON lines (contracts/schemas/scanner-finding.schema.json).
  TH-SC-001 critical  dangerous import (code execution on load), Keras Lambda,
                      GGUF template escape
  TH-SC-001 high      import outside the known-safe list; ONNX path traversal
  TH-SC-001 medium    unparseable pickle
  TH-SC-009 info      every import found (input for custom Rego rules)

This is a reference implementation. Production deployments should add the
upstream ModelScan, picklescan and Fickling plugins (see plugins/index.yaml).
"""

from __future__ import annotations

import bz2
import fnmatch
import io
import json
import lzma
import mmap
import os
import pickletools
import re
import stat
import sys
import tarfile
import zipfile
import zlib

EXTENSIONS = {".pkl", ".pickle", ".pt", ".pth", ".bin", ".ckpt", ".joblib", ".dill", ".npy", ".npz",
              ".model", ".sav", ".p", ".pck", ".pb", ".dat", ".data", ".weights"}
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__"}
MAX_BYTES = 2 * 1024**3
MAX_DECOMPRESSED = 512 * 1024**2  # per compressed stream or archive member
MAX_DEPTH = 3                     # nested containers (gz in zip in tar ...)
MAX_MEMBERS = 10000

# module -> names ("*" = every name; names may be fnmatch globs). An entry
# covers the module and its submodules. Checked before the safe list. Mirrors
# the dangerous sets used by picklescan/ModelScan plus published bypasses.
DANGEROUS = {
    "numpy.testing": "*", "numpy.f2py": "*", "numpy.distutils": "*", "numpy.ctypeslib": "*",
    "numpy": {"load", "loadtxt", "genfromtxt", "fromfile", "fromregex", "memmap", "save", "savez",
              "savez_compressed", "savetxt", "tofile"},
    "torch": {"load", "save", "compile"},
    "torch.serialization": "*", "torch._inductor": "*", "torch.jit": {"load", "save"},
    "torch.storage": {"_load_from_bytes"}, "torch.hub": "*", "torch.distributed": "*",
    "torch.utils.collect_env": "*", "torch.utils.bottleneck": "*", "torch.utils.cpp_extension": "*",
    "torch.utils.data.datapipes": "*", "torch.utils._zip": "*", "torch._dynamo": "*", "torch.fx": "*",
    "torch.package": "*", "torch.multiprocessing": "*", "torch.onnx": "*",
    "pandas": {"read_*", "eval"}, "pandas.io": "*", "pandas.core.computation": "*",
    "sklearn.datasets": "*", "sklearn.externals": "*", "scipy.io": "*", "scipy.weave": "*",
    "transformers.utils.hub": "*", "transformers.dynamic_module_utils": "*",
    "joblib": {"load", "dump"}, "joblib.externals": "*", "joblib.parallel": "*",
    "cProfile": "*", "profile": "*", "timeit": "*", "pip": "*", "bdb": "*", "trace": "*",
    "doctest": "*", "pydoc": "*", "idlelib": "*", "lib2to3": "*", "venv": "*", "ensurepip": "*",
    "distutils": "*", "setuptools": "*", "zipimport": "*", "imp": "*", "pkgutil": "*",
    "os": "*", "posix": "*", "nt": "*", "subprocess": "*", "sys": "*", "socket": "*",
    "shutil": "*", "runpy": "*", "pty": "*", "commands": "*", "webbrowser": "*",
    "ctypes": "*", "_ctypes": "*", "importlib": "*", "marshal": "*", "code": "*", "codeop": "*", "pdb": "*",
    "requests": "*", "urllib": "*", "urllib2": "*", "http": "*", "httplib": "*", "httpx": "*",
    "aiohttp": "*", "asyncio": "*", "multiprocessing": "*", "signal": "*", "tempfile": "*",
    "smtplib": "*", "ftplib": "*", "telnetlib": "*", "poplib": "*", "imaplib": "*", "nntplib": "*",
    "xmlrpc": "*", "socketserver": "*", "ssl": "*", "sqlite3": "*", "shelve": "*", "dbm": "*",
    "threading": "*", "_thread": "*", "concurrent": "*", "pathlib": "*", "fileinput": "*",
    "zipfile": "*", "tarfile": "*", "glob": "*", "logging.config": "*", "platform": "*", "getpass": "*",
    "types": "*", "codecs": {"open"}, "io": {"open", "FileIO", "open_code"}, "_io": {"open", "FileIO", "open_code"},
    "pickle": "*", "_pickle": "*", "cPickle": "*", "dill": "*", "cloudpickle": "*",
    "builtins": {"eval", "exec", "compile", "open", "__import__", "getattr", "setattr", "globals",
                 "locals", "breakpoint", "input", "delattr", "vars"},
    "__builtin__": {"eval", "exec", "compile", "open", "__import__", "getattr", "setattr", "globals",
                    "execfile", "file", "input", "apply"},
    "operator": {"attrgetter", "methodcaller", "itemgetter"},
    "functools": {"partial", "reduce"},
}

# Exact callables that genuinely appear in data and tensor pickles.
SAFE_EXACT = {
    "collections.OrderedDict", "collections.defaultdict", "collections.Counter", "collections.deque",
    "_codecs.encode", "copy_reg._reconstructor", "copyreg._reconstructor", "re._compile",
    "decimal.Decimal", "fractions.Fraction", "uuid.UUID",
    "datetime.datetime", "datetime.date", "datetime.time", "datetime.timedelta", "datetime.timezone",
    "io.BytesIO", "_io.BytesIO", "io.StringIO", "_io.StringIO",
    "numpy.core.multiarray._reconstruct", "numpy._core.multiarray._reconstruct",
    "numpy.core.multiarray.scalar", "numpy._core.multiarray.scalar",
    "numpy.core.numeric._frombuffer", "numpy._core.numeric._frombuffer",
    "numpy.ndarray", "numpy.dtype", "numpy.ma.core.MaskedArray", "numpy.ma.core._mareconstruct",
    "numpy.matrix", "numpy.random._pickle.__randomstate_ctor", "numpy.random._pickle.__generator_ctor",
    "numpy.random._pickle.__bit_generator_ctor", "numpy.random.__RandomState_ctor",
    "torch.Tensor", "torch.Size", "torch.device", "torch.dtype", "torch._tensor._rebuild_from_type_v2",
    "torch.nn.parameter.Parameter", "torch.nn.parameter.UninitializedParameter",
    "torch.torch_version.TorchVersion",
}
for _b in ("set", "frozenset", "slice", "complex", "bytearray", "range", "dict", "list", "tuple", "bytes",
           "int", "float", "str", "bool", "object", "long", "unicode"):
    SAFE_EXACT.add("builtins." + _b)
    SAFE_EXACT.add("__builtin__." + _b)

_CLASS = re.compile(r"^[A-Z][A-Za-z0-9]*$")                 # CamelCase class name
_REBUILD = re.compile(r"^(_rebuild_|_reconstruct|__pyx_unpickle|_unpickle_|_new_|__reduce)")
_NP_SCALAR = re.compile(r"^(bool_?|u?int(8|16|32|64|c|p)?|u?long(long)?|float(16|32|64|128)?|"
                        r"complex(64|128|256)?|str_|bytes_|object_|datetime64|timedelta64|void|generic|number)$")
# Packages whose pickles are made of classes and rebuild helpers: a name is
# safe only when it looks like one of those (never a lowercase function).
_CLASS_PACKAGES = ("torch.nn.", "torch.optim.", "torch.distributions.", "torch.ao.nn.", "torch.quantization.",
                   "sklearn.", "scipy.sparse.", "scipy.stats.", "pandas.core.", "pandas._libs.",
                   "transformers.", "tokenizers.", "joblib.numpy_pickle", "xgboost.", "lightgbm.",
                   "numpy.random.", "numpy.dtypes")

STRING_OPS = {"SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8", "UNICODE", "STRING", "BINSTRING", "SHORT_BINSTRING"}


def is_dangerous(module: str, name: str) -> bool:
    for mod, names in DANGEROUS.items():
        if module == mod or module.startswith(mod + "."):
            if names == "*" or any(fnmatch.fnmatchcase(name, n) for n in names):
                return True
    return False


def is_safe(module: str, name: str) -> bool:
    full = f"{module}.{name}"
    if full in SAFE_EXACT:
        return True
    if module == "numpy" and _NP_SCALAR.match(name):
        return True
    if module == "torch" and (name.endswith("Storage") or name.endswith("Tensor")):
        return True
    if module in ("torch._utils", "torch._tensor") and name.startswith("_rebuild_"):
        return True
    if module == "torch.jit._pickle" and (name.startswith("build_") or name.startswith("restore_")):
        return True
    if any((module + ".").startswith(p) or module == p for p in _CLASS_PACKAGES):
        if _CLASS.match(name) or _REBUILD.match(name):
            return True
        if module.startswith("scipy.sparse") and name.endswith(("_matrix", "_array")):
            return True
    return False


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


def findings_for(location: str, data: bytes, strict: bool = True, member: str = "") -> list[dict]:
    """Findings for one pickle stream. With strict=False (a file selected by
    sniffing only) a stream that does not parse and imports nothing is ignored."""
    imports, err = pickle_globals(data)
    if not strict and err and not imports:
        return []
    where = f" (in {member})" if member else ""
    out = []

    def add(sev: str, msg: str, **kw):
        f = {"detection_id": "TH-SC-001", "severity": sev, "location": location, "message": msg + where, **kw}
        if member:
            f["attributes"] = {"member": member}
        out.append(f)

    for imp in sorted(set(imports)):
        mod, name = split(imp)
        if is_dangerous(mod, name):
            add("critical", f"pickle imports {imp}: arbitrary code execution when loaded", evidence=imp)
        elif not is_safe(mod, name):
            add("high", f"pickle imports {imp}, which is not on the known-safe list", evidence=imp)
    if err:
        add("medium", f"pickle could not be fully parsed ({err}); possibly obfuscated")
    if imports:
        attrs = {"globals": ",".join(sorted(set(imports)))}
        if member:
            attrs["member"] = member
        out.append({"detection_id": "TH-SC-009", "severity": "info", "location": location,
                    "message": f"{len(set(imports))} import(s) in pickle" + where, "attributes": attrs})
    return out


# --- content sniffing -------------------------------------------------------

LEGACY_FIRST = (b"(", b"c", b"]", b"}", b"I", b"S", b"V", b"N")
LAMBDA = re.compile(rb'"class_name"\s*:\s*"Lambda"|__lambda__')
GGUF_TEMPLATE = re.compile(rb"chat_template")
GGUF_ESCAPE = re.compile(rb"__class__|__globals__|__subclasses__|__builtins__|__import__|__mro__|"
                         rb"os\.popen|cycler\.__init__|joiner\.__init__|namespace\.__init__|lipsum\.__globals__")
ONNX_LOCATION = re.compile(rb"location\x12([\x01-\x7f])")


def model_ext(name: str) -> bool:
    low = name.lower()
    for comp in (".gz", ".bz2", ".xz", ".lzma", ".zst", ".z"):
        if low.endswith(comp):
            low = low[: -len(comp)]
    base = os.path.basename(low)
    return os.path.splitext(base)[1] in EXTENSIONS or base in ("pickle", "data.pkl", "storages", "tensors")


def core_ext(name: str) -> bool:
    """Extensions that are always pickles: an unparseable one is reported."""
    low = name.lower()
    return low.endswith((".pkl", ".pickle", ".pt", ".pth", ".ckpt", ".joblib", ".dill")) or os.path.basename(low) == "data.pkl"


def looks_like_pickle(head: bytes, legacy_ok: bool) -> bool:
    if len(head) >= 2 and head[0] == 0x80 and 2 <= head[1] <= 5:
        return True
    return legacy_ok and head[:1] in LEGACY_FIRST


def bounded(decomp, data: bytes):
    """Decompress at most MAX_DECOMPRESSED bytes; None when it is not a valid stream."""
    try:
        out = decomp.decompress(data, MAX_DECOMPRESSED)
    except Exception:
        return None
    return out or None


def unwrap(data) -> bytes | None:
    """One layer of gzip/zlib/bz2/xz/lzma, or None."""
    head = bytes(data[:6])
    if head[:2] == b"\x1f\x8b":
        return bounded(zlib.decompressobj(wbits=31), data)
    if head[:1] == b"\x78" and len(head) > 1 and (head[0] * 256 + head[1]) % 31 == 0:
        return bounded(zlib.decompressobj(), data)
    if head[:3] == b"BZh":
        return bounded(bz2.BZ2Decompressor(), data)
    if head == b"\xfd7zXZ\x00":
        return bounded(lzma.LZMADecompressor(), data)
    if head[:3] == b"\x5d\x00\x00":
        return bounded(lzma.LZMADecompressor(format=lzma.FORMAT_ALONE), data)
    return None


def structural(location: str, name: str, data, member: str = "") -> list[dict]:
    """Checks on non-pickle model formats; data is bytes or an mmap."""
    out = []
    where = f" (in {member})" if member else ""
    head = bytes(data[:8])
    low = name.lower()

    def add(sev: str, msg: str, evidence: str = ""):
        f = {"detection_id": "TH-SC-001", "severity": sev, "location": location, "message": msg + where}
        if evidence:
            f["evidence"] = evidence[:120]
        if member:
            f["attributes"] = {"member": member}
        out.append(f)

    is_keras_json = low.endswith(".json") and head[:1] in (b"{", b"[") and re.search(rb'"class_name"', data)
    if head == b"\x89HDF\r\n\x1a\n" or is_keras_json:
        if LAMBDA.search(data):
            add("critical", "Keras model contains a Lambda layer: arbitrary code execution when loaded", "Lambda")
    elif head[:4] == b"GGUF":
        for m in GGUF_TEMPLATE.finditer(data):
            window = bytes(data[m.start(): m.start() + 65536])
            esc = GGUF_ESCAPE.search(window)
            if esc:
                add("critical", "GGUF chat template contains a Jinja sandbox escape: code execution when rendered",
                    esc.group().decode("latin-1"))
                break
    elif low.endswith(".onnx"):
        for m in ONNX_LOCATION.finditer(data):
            n = m.group(1)[0]
            val = bytes(data[m.end(): m.end() + n]).decode("utf-8", "replace")
            norm = val.replace("\\", "/")
            if norm.startswith("/") or re.match(r"^[A-Za-z]:/", norm) or ".." in norm.split("/"):
                add("high", "ONNX external data points outside the model directory (arbitrary file read)", val)
                break
    return out


def scan_bytes(location: str, name: str, data: bytes, legacy_ok: bool, depth: int = 0, member: str = "") -> list[dict]:
    """Scan one blob: a file, an archive member or a decompressed stream."""
    if not data:
        return []
    head = data[:8]
    if depth < MAX_DEPTH:
        if head[:4] in (b"PK\x03\x04", b"PK\x05\x06") or (name.lower().endswith((".zip", ".pt", ".pth", ".keras", ".npz", ".ckpt"))
                                                             and zipfile.is_zipfile(io.BytesIO(data))):
            try:
                with zipfile.ZipFile(io.BytesIO(data)) as z:
                    return scan_zip(location, name, z, depth, member)
            except Exception:
                pass
        if len(data) > 262 and data[257:262] == b"ustar":
            try:
                with tarfile.open(fileobj=io.BytesIO(data)) as t:
                    return scan_tar(location, name, t, depth, member)
            except Exception:
                pass
        inner = unwrap(data)
        if inner is not None:
            return scan_bytes(location, name.rsplit(".", 1)[0] if model_ext(name) and not core_ext(name) else name,
                              inner, legacy_ok or model_ext(name), depth + 1, member)
    if head[:6] == b"\x93NUMPY" and len(data) > 12:
        major = data[6]
        hlen = int.from_bytes(data[8:10], "little") if major == 1 else int.from_bytes(data[8:12], "little")
        body = data[(10 if major == 1 else 12) + hlen:]
        if looks_like_pickle(body[:2], True):
            return findings_for(location, body, strict=True, member=member)
        return []
    if looks_like_pickle(head, legacy_ok):
        return findings_for(location, data, strict=core_ext(name), member=member)
    return structural(location, name, data, member)


def scan_zip(location: str, name: str, z: zipfile.ZipFile, depth: int, member: str) -> list[dict]:
    out = []
    legacy = model_ext(name)
    for info in z.infolist()[:MAX_MEMBERS]:
        if info.is_dir() or info.file_size > MAX_DECOMPRESSED:
            continue
        try:
            data = z.read(info)
        except Exception:
            continue
        inner = f"{member}/{info.filename}" if member else info.filename
        out += scan_bytes(location, info.filename, data, legacy or model_ext(info.filename), depth + 1, inner)
    return out


def scan_tar(location: str, name: str, t: tarfile.TarFile, depth: int, member: str) -> list[dict]:
    out = []
    legacy = model_ext(name)
    for i, info in enumerate(t):
        if i >= MAX_MEMBERS:
            break
        if not info.isfile() or info.size > MAX_DECOMPRESSED:
            continue
        f = t.extractfile(info)  # reads bytes only; nothing is written to disk
        if f is None:
            continue
        inner = f"{member}/{info.name}" if member else info.name
        out += scan_bytes(location, info.name, f.read(), legacy or model_ext(info.name), depth + 1, inner)
    return out


def scan_file(path: str) -> list[dict]:
    try:
        st = os.lstat(path)
    except OSError:
        return []
    if not stat.S_ISREG(st.st_mode) or st.st_size == 0 or st.st_size > MAX_BYTES:
        return []
    legacy_ok = model_ext(path)
    try:
        with open(path, "rb") as f:
            head = f.read(512)
            # Containers and compressed streams are opened from disk.
            if head[:4] in (b"PK\x03\x04", b"PK\x05\x06") or (legacy_ok and zipfile.is_zipfile(path)):
                try:
                    with zipfile.ZipFile(path) as z:
                        return scan_zip(path, path, z, 0, "")
                except Exception:
                    return []
            if len(head) > 262 and head[257:262] == b"ustar":
                try:
                    with tarfile.open(path) as t:
                        return scan_tar(path, path, t, 0, "")
                except Exception:
                    return []
            is_stream = unwrap(head) is not None or head[:2] == b"\x1f\x8b" or head[:3] == b"BZh" or head[:6] == b"\xfd7zXZ\x00"
            if is_stream or head[:6] == b"\x93NUMPY" or looks_like_pickle(head, legacy_ok):
                f.seek(0)
                return scan_bytes(path, path, f.read(), legacy_ok)
            if head[:8] == b"\x89HDF\r\n\x1a\n" or head[:4] == b"GGUF" or path.lower().endswith((".onnx", ".json")):
                if path.lower().endswith(".json") and st.st_size > 16 * 1024**2:
                    return []
                with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
                    return structural(path, path, m)
    except OSError:
        return []
    return []


def scan(target: str) -> list[dict]:
    if os.path.isfile(target):
        return scan_file(target)
    out = []
    for root, dirs, files in os.walk(target):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fn in sorted(files):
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
