#!/usr/bin/env python3
"""Cigua reference model-file scanner (Scanner plugin, stdlib only).

Walks pickle opcodes with ``pickletools``' opcode table (INT and LONG read in
base 0, as the unpickler reads them) and NEVER unpickles or loads a model.
The unpickler's stack and memo are modelled from the opcodes' stack
effects, so STACK_GLOBAL names what is really on the stack; a global it cannot
resolve is recorded as ``<unknown>``. Files are selected by content, not by name:

* every regular file is sniffed for a protocol 2+ pickle header; protocol 0/1
  heuristics apply only to model extensions (text files look like protocol 0),
  and a model file whose first byte is any opcode that can start a pickle is
  walked too, counting only named globals
* gzip, zlib, bz2 and xz/lzma streams are unwrapped (bounded) and sniffed
  again, every concatenated stream included (as gzip.open and joblib read them)
* every member of zip archives (PyTorch, Keras) and tar archives (legacy
  ``torch.save``) is scanned the same way
* NumPy ``.npy`` object arrays (a pickle after the header)
* structural checks: Keras Lambda layers (``.keras`` config.json, HDF5),
  chat templates with Jinja sandbox escapes (GGUF metadata, the
  ``chat_template`` field of tokenizer JSON such as tokenizer_config.json, and
  ``.jinja`` files in a model directory), read as written and with names built
  from string parts joined (``'__glo' ~ 'bals__'``, ``|attr``, subscripts),
  string filters and methods, ``%``, ``*``, slices and indexes, and
  ``{% set %}`` and ``{% with %}`` values, ``{% raw %}`` text skipped (B376),
  and the bounded set of literal values each name may hold: loop targets
  over literal lists, macro arguments and defaults, ``namespace()`` and
  ``dict()`` keywords, dict literals, both branches of ``{% if %}`` and of a
  conditional expression (B565),
  ONNX external data that points outside the model directory
* safetensors headers (any ``.safetensors`` file, or a file whose head reads
  as one): the length, JSON, dtypes, shapes and offsets the loader checks,
  every byte after the header in exactly one tensor, and ``__metadata__``

Output: scanner findings as JSON lines (contracts/schemas/scanner-finding.schema.json).
  CG-SC-001 critical  dangerous import (code execution on load), Keras Lambda,
                      chat template escape (GGUF, tokenizer JSON or .jinja)
  CG-SC-001 high      import outside the known-safe list (including <unknown>);
                      ONNX path traversal; invalid safetensors header; not
                      scanned (attributes.not_scanned: too large, encrypted,
                      unreadable, nested too deep): an unscanned file fails the
                      gate, it is never read as clean
  CG-SC-001 medium    unparseable pickle; safetensors metadata holding a pickle
                      or a Jinja sandbox escape
  CG-SC-009 info      every import found (input for custom Rego rules)

This is a reference implementation. Production deployments should add the
upstream ModelScan, picklescan and Fickling plugins (see plugins/index.yaml).
"""

from __future__ import annotations

import base64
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
MODELLED_PROTOCOL = 5   # opcodes added by a later protocol are not modelled: fail closed
UNKNOWN = "<unknown>"
_MARK = object()        # a MARK on the modelled stack; None is any value that is not a str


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


def _top(stack: list):
    return stack[-1] if stack and stack[-1] is not _MARK else None


def _pop(stack: list):
    # Real unpicklers never pop through a MARK for a value; underflow (which
    # they reject) yields an unknown value so the walk goes on looking.
    return stack.pop() if stack and stack[-1] is not _MARK else None


def _effect(op) -> tuple[bool, int, tuple]:
    """(pops to a MARK, values popped below it or in all, values pushed) from
    the opcode's documented stack effect (pickletools stack_before/after)."""
    before, mark = op.stack_before, pickletools.markobject
    return (mark in before, before.index(mark) if mark in before else len(before),
            tuple(_MARK if s is mark else None for s in op.stack_after))


_EFFECTS = {op.name: _effect(op) for op in pickletools.opcodes}


def _stack_effect(stack: list, op) -> None:
    to_mark, values, pushed = _EFFECTS.get(op.name) or _effect(op)
    if to_mark:
        while stack and stack.pop() is not _MARK:  # everything above the topmost MARK, and the MARK
            pass
    for _ in range(values):  # with a MARK: the items below it (APPENDS, SETITEMS)
        _pop(stack)
    stack.extend(pushed)


def _read_number_line(f, long: bool = False):
    """An INT or LONG argument as the unpickler reads it. pickle.loads parses
    base 0 (0x10, 0o17, 0b1); pickletools parses base 10 and raises, so a walk
    on pickletools alone stopped where loading goes on (ParserParityTest)."""
    s = pickletools.read_stringnl(f, decode=False, stripquotes=False)
    if long and s.endswith(b"L"):
        s = s[:-1]
    if not long and s in (b"00", b"01"):
        return s == b"01"
    try:
        return int(s)
    except ValueError:
        return int(s, 0)


_READERS = {"decimalnl_short": _read_number_line, "decimalnl_long": lambda f: _read_number_line(f, True)}


def genops(stream):
    """pickletools.genops, with the unpickler's reading of INT and LONG."""
    while True:
        pos = stream.tell()
        code = stream.read(1)
        op = pickletools.code2op.get(code.decode("latin-1"))
        if op is None:
            raise ValueError(f"at position {pos}, opcode {code!r} unknown" if code
                             else "pickle exhausted before seeing STOP")
        arg = None if op.arg is None else _READERS.get(op.arg.name, op.arg.reader)(stream)
        yield op, arg, pos
        if code == b".":
            return


def pickle_globals(data) -> tuple[list[str], str | None]:
    """Return (imports, error) for bytes or an mmap (walked in place, any
    size). Handles concatenated pickles (multiple STOPs).

    The unpickler's stack and memo are modelled, so STACK_GLOBAL names the two
    values really on the stack. An operand that is not a known str (computed at
    load time, say) is recorded as <unknown>, which is never on the safe list."""
    found: list[str] = []
    stream = data if isinstance(data, mmap.mmap) else io.BytesIO(data)
    stream.seek(0)
    while stream.tell() < len(data):
        stack: list = []
        memo: dict[int, object] = {}
        try:
            for op, arg, _pos in genops(stream):
                name = op.name
                if op.proto > MODELLED_PROTOCOL:
                    found.append(f"{UNKNOWN}.{UNKNOWN}")
                    _stack_effect(stack, op)
                elif name in STRING_OPS and isinstance(arg, (str, bytes)):
                    stack.append(arg.decode("latin-1") if isinstance(arg, bytes) else arg)
                elif name == "MEMOIZE":  # the index always advances, whatever is on top
                    memo[len(memo)] = _top(stack)
                elif name in ("PUT", "BINPUT", "LONG_BINPUT"):
                    memo[int(arg)] = _top(stack)
                elif name in ("GET", "BINGET", "LONG_BINGET"):
                    stack.append(memo.get(int(arg)))
                elif name == "DUP":
                    stack.append(_top(stack))
                elif name == "POP":  # pops a MARK too, as both unpicklers do
                    if stack:
                        stack.pop()
                elif name in ("GLOBAL", "INST"):
                    mod, _, attr = str(arg).partition(" ")
                    found.append(f"{mod}.{attr}")
                    _stack_effect(stack, op)
                elif name == "STACK_GLOBAL":
                    attr, mod = _pop(stack), _pop(stack)
                    found.append(f"{mod if isinstance(mod, str) else UNKNOWN}.{attr if isinstance(attr, str) else UNKNOWN}")
                    stack.append(None)
                elif name in ("EXT1", "EXT2", "EXT4"):  # a global from the copyreg extension registry
                    found.append(f"<extension>.{arg}")
                    stack.append(None)
                else:
                    _stack_effect(stack, op)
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


def findings_for(location: str, data, strict: bool = True, member: str = "", named_only: bool = False) -> list[dict]:
    """Findings for one pickle stream. With strict=False (a file selected by
    sniffing only) a stream that does not parse and imports nothing is ignored.
    With named_only (a model file whose first byte merely could start a
    pickle), only globals named by known strings count: an extension code or a
    computed operand fails at load time unless a named global ran first, and
    raw weights produce them by chance."""
    imports, err = pickle_globals(data)
    if named_only:
        imports = [i for i in imports if "<" not in i]
        if not imports:
            return []
    if not strict and err and not imports:
        return []
    where = f" (in {member})" if member else ""
    out = []

    def add(sev: str, msg: str, **kw):
        f = {"detection_id": "CG-SC-001", "severity": sev, "location": location, "message": msg + where, **kw}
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
        out.append({"detection_id": "CG-SC-009", "severity": "info", "location": location,
                    "message": f"{len(set(imports))} import(s) in pickle" + where, "attributes": attrs})
    return out


def not_scanned(location: str, reason: str, member: str = "") -> dict:
    """Content the scanner could not read in full. An unscanned file is not a
    clean one: high severity fails the default gate (fail closed)."""
    attrs = {"not_scanned": reason}
    if member:
        attrs["member"] = member
    return {"detection_id": "CG-SC-001", "severity": "high", "location": location,
            "message": f"not scanned: {reason}" + (f" (in {member})" if member else ""), "attributes": attrs}


# --- content sniffing -------------------------------------------------------

LEGACY_FIRST = (b"(", b"c", b"]", b"}", b"I", b"S", b"V", b"N")
# Every opcode the unpickler accepts first (it takes nothing from the stack),
# protocol 2+ opcodes without a PROTO header included.
START_OPS = frozenset(op.code.encode("latin-1") for op in pickletools.opcodes if not op.stack_before and op.code != ".")
LAMBDA = re.compile(rb'"class_name"\s*:\s*"Lambda"|__lambda__')
CHAT_TEMPLATE = re.compile(rb"chat_template")
TEMPLATE_ESCAPE = re.compile(r"__class__|__globals__|__subclasses__|__builtins__|__import__|__mro__|"
                             r"os\.popen|cycler\.__init__|joiner\.__init__|namespace\.__init__|lipsum\.__globals__")
TEMPLATE_WINDOW = 65536             # bytes read after each "chat_template" in raw metadata
MAX_TEMPLATE = 16 * 1024**2         # template text read whole: tokenizer JSON, or a .jinja file
TEMPLATE_ESCAPED = "contains a Jinja sandbox escape: code execution when rendered"
# Names built from parts are read in at most this many tokens of template
# code per file (B376): about 3 s at worst, some fifty times a large
# real template. Past it the file fails closed (high), as past MAX_TEMPLATE.
MAX_TEMPLATE_TOKENS = 1_000_000
# A name holds at most this many literal values (the items of a literal
# loop, the arguments of a macro's calls, the branches of an {% if %} or a
# conditional expression), and one block is read at most this many times
# over the values it reads (B565); statements nest at most
# MAX_TEMPLATE_DEPTH deep. Past either the file fails closed, as past the
# token budget.
MAX_TEMPLATE_VALUES = 16
MAX_TEMPLATE_DEPTH = 100
TEMPLATE_UNREAD = f"has more than {MAX_TEMPLATE_TOKENS} tokens of code: names built from parts were not read to the end"
ONNX_LOCATION = re.compile(rb"location\x12([\x01-\x7f])")
# Files that make a directory a model directory, where a .jinja file is a
# chat template (B329); elsewhere .jinja is a web or config template.
MODEL_DIR_FILES = {"tokenizer_config.json", "tokenizer.json", "generation_config.json", "special_tokens_map.json",
                   "chat_template.json"}
MODEL_DIR_EXTENSIONS = (".safetensors", ".gguf")
# safetensors (B265): the reference loader's header bound, and each dtype's
# size in bits.
SAFETENSORS_MAX_HEADER = 100_000_000
SAFETENSORS_DTYPES = {"BOOL": 8, "U8": 8, "I8": 8, "F8_E5M2": 8, "F8_E4M3": 8, "F8_E8M0": 8, "F4": 4, "F6_E2M3": 6,
                      "F6_E3M2": 6, "I16": 16, "U16": 16, "F16": 16, "BF16": 16, "I32": 32, "U32": 32, "F32": 32,
                      "I64": 64, "U64": 64, "F64": 64, "C64": 64}
SAFETENSORS_KEYS = re.compile(rb'"(?:dtype|data_offsets|__metadata__)"')
SAFETENSORS_MESSAGES = {
    "high": "safetensors header is invalid: the loader refuses the file, "
            "and bytes outside its tensors can carry another format",
    "medium": "safetensors metadata is unusual for weights: a tool that reads the metadata may run what it holds",
}
B64_URLSAFE = str.maketrans("-_", "+/")


def uncompressed_name(name: str) -> str:
    """name in lower case without a compression suffix (model.pkl.gz is model.pkl)."""
    low = name.lower()
    for comp in (".gz", ".bz2", ".xz", ".lzma", ".zst", ".z"):
        if low.endswith(comp):
            low = low[: -len(comp)]
    return low


def model_ext(name: str) -> bool:
    base = os.path.basename(uncompressed_name(name))
    return os.path.splitext(base)[1] in EXTENSIONS or base in ("pickle", "data.pkl", "storages", "tensors")


def core_ext(name: str) -> bool:
    """Extensions that are always pickles: an unparseable one is reported."""
    low = name.lower()
    return low.endswith((".pkl", ".pickle", ".pt", ".pth", ".ckpt", ".joblib", ".dill")) or os.path.basename(low) == "data.pkl"


def looks_like_pickle(head: bytes, legacy_ok: bool) -> bool:
    if len(head) >= 2 and head[0] == 0x80 and 2 <= head[1] <= 5:
        return True
    return legacy_ok and head[:1] in LEGACY_FIRST


def bounded(make, data: bytes, pad: bytes = b"") -> tuple[bytes | None, bool]:
    """Decompress every concatenated stream, as gzip.open, bz2.open,
    lzma.open and joblib do, up to MAX_DECOMPRESSED bytes in all. make
    returns a fresh decompressor; pad is skipped between streams (gzip's zero
    padding). Returns (output, cut): output is None when data does not start
    with a valid stream; cut is True when there is more than MAX_DECOMPRESSED
    bytes, so only the start is scanned. Leftover bytes that are not another
    stream are ignored, as those loaders ignore or refuse them."""
    out, rest, first = bytearray(), data, True
    while rest:
        room = MAX_DECOMPRESSED - len(out)
        if room <= 0:
            return bytes(out), True
        decomp = make()
        try:
            out += decomp.decompress(rest, room)
        except Exception:
            if first:
                return None, False
            break
        if not decomp.eof:  # cut at the bound, or a truncated stream
            return bytes(out) or None, len(out) >= MAX_DECOMPRESSED
        first = False
        rest = decomp.unused_data.lstrip(pad) if pad else decomp.unused_data
    return bytes(out) or None, False


def compressed_magic(head: bytes) -> bool:
    """Whether head starts like one of the streams unwrap reads. A zlib header
    is two bytes that raw numbers often hold, so it must also decompress."""
    if head[:2] == b"\x1f\x8b" or head[:3] in (b"BZh", b"\x5d\x00\x00") or head[:6] == b"\xfd7zXZ\x00":
        return True
    return head[:1] == b"\x78" and unwrap(head)[0] is not None


def unwrap(data) -> tuple[bytes | None, bool]:
    """One layer of gzip/zlib/bz2/xz/lzma as (output, cut) (see bounded), or (None, False)."""
    head = bytes(data[:6])
    if head[:2] == b"\x1f\x8b":
        return bounded(lambda: zlib.decompressobj(wbits=31), data, b"\x00")
    if head[:1] == b"\x78" and len(head) > 1 and (head[0] * 256 + head[1]) % 31 == 0:
        return bounded(zlib.decompressobj, data)
    if head[:3] == b"BZh":
        return bounded(bz2.BZ2Decompressor, data)
    if head == b"\xfd7zXZ\x00":
        return bounded(lzma.LZMADecompressor, data)
    if head[:3] == b"\x5d\x00\x00":
        return bounded(lambda: lzma.LZMADecompressor(format=lzma.FORMAT_ALONE), data)
    return None, False


# Jinja builds a name from parts (B330, B376): it joins adjacent string
# literals and ~ or +, decodes backslash escapes in a literal, formats with %,
# applies the string filters and methods (join, format, replace, reverse,
# lower, upper, str.format, ...), * and slices and indexes, reads a name
# {% set %} or {% with %} gave a literal value, skips {% raw %} text,
# and reads x|attr('n') and x['n'] as x.n. Template code is read as Jinja's
# lexer splits it: a block ends at its close delimiter outside strings and
# brackets, so a quote or a "}}" in the text or in a string can neither hide
# code nor end a block. The reader is one pass over the tokens with a stack
# for brackets and code kept as a tree flattened once, so its time is linear
# in the template at any nesting depth (B376).
_JINJA_OPEN = re.compile(r"\{[{%#]")
_JINJA_TOKEN = re.compile(r"""\s*(?:(?P<s>'(?:[^'\\]|\\.)*'?|"(?:[^"\\]|\\.)*"?)|(?P<n>[A-Za-z_][A-Za-z0-9_]*)|"""
                          r"""(?P<d>\d+(?![\w.]))|(?P<o>\}\}|%\}|//|\*\*|[=!<>]=|\S))""", re.S)
# {% set x = ... %}, {% set ns.x = ... %}, {% set a, b = ... %}, {% with x =
# ..., y = ... %}, and the block {% set x %}...{% endset %}.
_JINJA_SET = re.compile(r"\s*[-+]?\s*(set|with)\s+([A-Za-z_][A-Za-z0-9_]*(?:\s*\.\s*[A-Za-z_][A-Za-z0-9_]*)?"
                        r"(?:\s*,\s*[A-Za-z_][A-Za-z0-9_]*)*)\s*(=|(?=[-+]?%\}))")
_JINJA_KWARG = re.compile(r"\s*=(?!=)")  # a name before "=" is assigned or a keyword, not read
_JINJA_ENDSET = re.compile(r"\{%[-+]?\s*endset\s*[-+]?%\}")
# {% raw %} text runs to the first {% endraw %}, quotes and all, as Jinja's
# lexer reads it.
_JINJA_RAW = re.compile(r"[-+]?\s*raw\s*[-+]?%\}")
_JINJA_ENDRAW = re.compile(r"\{%[-+]?\s*endraw\s*[-+]?%\}")
_JINJA_SPACE = re.compile(r"\s+")
_JINJA_WORDS = frozenset(("and", "or", "not", "in", "is", "if", "else", "elif", "for", "set", "with", "true", "false",
                          "none", "True", "False", "None", "recursive", "endif", "endfor", "macro", "call", "import"))
_JINJA_SLICE = re.compile(r"(-?\d*):(-?\d*)(?::(-?\d*))?")
# A value computed from literals is kept up to MAX_LITERAL characters: past
# it, its first and last halves around a NUL (no listed name holds one), so
# a name built where two values meet is still read, and no fold costs more
# than a few times the bound however values are reused (a {% set a = a ~ a %}
# chain doubles nothing). A tuple of more characters is not a literal.
MAX_LITERAL = 256
_JINJA_WIDTH = re.compile(r"%[-+ #0]*[1-9*]|%[^%]*\.[1-9*]")  # '%999999999s' would build a huge string
# A str.format field: an index or a name, and a spec of at most three-digit
# widths ("{:_^11}"); attribute and item access ("{0.__class__}") is refused.
_JINJA_FIELD = re.compile(r"\{(?:\d*|[A-Za-z_]\w*)(?:![rsa])?(?::(?:[^{}\d]|\d{1,3}(?!\d))*)?\}")
_JINJA_WIDE = ("center", "ljust", "rjust", "zfill", "expandtabs")  # their int argument is a width
# Filters and str methods applied to literals: the name and its function (a
# method's, when it differs from the filter's, under "." and its name).
_JINJA_FOLDS = {
    ".format": lambda v, *a: _str_format(v, a), "list": tuple, "safe": str, "e": str, "escape": str,
    "forceescape": str, "casefold": str.casefold, "removeprefix": str.removeprefix,
    "removesuffix": str.removesuffix, "center": str.center, "ljust": str.ljust, "rjust": str.rjust,
    "zfill": str.zfill, "expandtabs": str.expandtabs, "split": lambda v, *a: tuple(v.split(*a)),
    "rsplit": lambda v, *a: tuple(v.rsplit(*a)), "partition": str.partition, "rpartition": str.rpartition,
    "lower": str.lower, "upper": str.upper, "capitalize": str.capitalize, "title": str.title,
    "swapcase": str.swapcase, "strip": str.strip, "lstrip": str.lstrip, "rstrip": str.rstrip, "trim": str.strip,
    "replace": str.replace, "string": str, "reverse": lambda v: v[::-1],
    "first": lambda v: v[0], "last": lambda v: v[-1],
    "join": lambda v, sep="": v.join(sep) if type(v) is str and type(sep) is tuple else sep.join(v),
    "format": lambda v, *a: _format(v, a),
}


class _Lit:
    """A value Jinja computes from literals: a string, a tuple of them, or
    an int (a count, a width or a format argument)."""
    __slots__ = ("v",)

    def __init__(self, v):
        self.v = v


def jinja_literal(s: str) -> str:
    """A string literal's value, its escapes decoded as Jinja's lexer does."""
    if "\\" not in s:
        return s
    try:
        return s.encode("ascii", "backslashreplace").decode("unicode-escape")
    except UnicodeDecodeError:
        return s


def _cut(v: str) -> str:
    """v kept to MAX_LITERAL characters: its halves around a NUL."""
    h = MAX_LITERAL // 2
    return v if len(v) <= MAX_LITERAL else v[:h] + "\x00" + v[-h:]


class _Cut:
    """A tuple of strings of more than MAX_LITERAL characters (B565): its
    first and last MAX_TEMPLATE_VALUES items, each kept as _cut keeps a
    string (all of them when there are at most twice that many), and how
    many there are, so that an item read from either end, the first, the
    last and a loop over a short one are what Jinja reads."""
    __slots__ = ("head", "tail", "n")

    def __init__(self, head, tail, n):
        self.head, self.tail, self.n = head, tail, n

    def item(self, i: int) -> "str | None":
        i += self.n if i < 0 else 0
        if 0 <= i < len(self.head):
            return self.head[i]
        if self.n - len(self.tail) <= i < self.n:
            return self.tail[i - self.n + len(self.tail)]
        return None


def _seq(items: tuple):
    """The literal value of a tuple of strings: the tuple, or past
    MAX_LITERAL characters a _Cut."""
    if sum(map(len, items)) <= MAX_LITERAL:
        return items
    k = MAX_TEMPLATE_VALUES
    if len(items) <= 2 * k:
        return _Cut(tuple(map(_cut, items)), (), len(items))
    return _Cut(tuple(map(_cut, items[:k])), tuple(map(_cut, items[-k:])), len(items))


def _cut_fold(base: str, c: _Cut, a: tuple) -> "_Lit | None":
    """first, last, list, reverse and join on a _Cut; a join of one whose
    middle items are not kept has a NUL where they are."""
    if base in ("first", "last"):
        v = c.item(0 if base == "first" else -1)
        return None if v is None else _Lit(v)
    if base == "list":
        return _Lit(c)
    if base == "reverse":
        return _Lit(_Cut(c.head[::-1], (), c.n) if not c.tail else _Cut(c.tail[::-1], c.head[::-1], c.n))
    if base == "join" and len(a) <= 1 and all(type(x) is str for x in a):
        sep = _cut(a[0]) if a else ""
        return _lit(sep.join(c.head) + (sep + "\x00" + sep + sep.join(c.tail) if c.tail else ""))
    return None


def _lit(v) -> "_Lit | None":
    """A literal of value v, a string kept to MAX_LITERAL characters (_cut)
    and a tuple of strings as _seq keeps it; None for a value that is not a
    string, a tuple of them or a small int."""
    if type(v) is str:
        return _Lit(_cut(v))
    if type(v) is tuple and all(type(p) is str for p in v):
        return _Lit(_seq(v))
    if type(v) is int and abs(v) <= 64 * MAX_LITERAL:
        return _Lit(v)
    return None


def _str_format(v: str, args: tuple) -> str:
    """v.format(*args), refused for a field that reads an attribute or an
    item, or a width of more than three digits."""
    if v.count("{") - 2 * v.count("{{") != len(_JINJA_FIELD.findall(v)):
        raise ValueError("field")
    return v.format(*args)


def _format(v: str, args: tuple) -> str:
    """v % args, as Jinja's format filter and % read them, refused for a
    width or precision."""
    if _JINJA_WIDTH.search(v):
        raise ValueError("width")
    return v % args


def _fold(name: str, v, args) -> "_Lit | None":
    """Filter or method name applied to literal v and arguments, or None. A
    value cut to MAX_LITERAL is not folded, and neither is a replace or join
    that would build more than 64 times the bound."""
    base = name.lstrip(".")
    f = _JINJA_FOLDS.get(name) or _JINJA_FOLDS.get(base)
    a = tuple(x.v for x in args)
    if type(v) is _Dict:
        return _dict_fold(base, v, a)
    if type(v) is _Cut:
        return _cut_fold(base, v, a)
    if any(type(x) in (_Dict, _Cut) for x in a):
        return None
    if type(v) is int:
        return _lit(str(v)) if base == "string" else None
    if f is None or (type(v) is tuple and base not in ("join", "reverse", "first", "last", "list")) or \
            any("\x00" in p for p in (v if type(v) is tuple else (v,)) + a if type(p) is str):
        return None
    if base in ("replace", "join") and sum(len(p) for p in a if type(p) is str) * (len(v) + 1) > 64 * MAX_LITERAL:
        return None
    if base in _JINJA_WIDE and any(type(p) is int and p > 4 * MAX_LITERAL for p in a):
        return None
    try:
        return _lit(f(v, *a))
    except (TypeError, ValueError, IndexError):
        return None


def _repeat(a, b):
    """a * b for a string and a count, refused past 64 times MAX_LITERAL."""
    s, n = (a, b) if type(a) is str else (b, a)
    if type(s) is not str or type(n) is not int or "\x00" in s or len(s) * n > 64 * MAX_LITERAL:
        return None
    return s * n


def _concat(cur: list) -> list:
    """Fold literal % literal and string * count, then literal ~ literal
    (an int written as a string) and literal + literal (string
    concatenation does not depend on how the run is grouped)."""
    for ops in (("%", "*"), ("~", "+")):
        out = []
        for x in cur:
            if len(out) >= 2 and type(x) is _Lit and out[-1] in ops and type(out[-2]) is _Lit:
                left, op, v = out[-2].v, out[-1], None
                try:
                    if op == "%" and "\x00" not in left:
                        v = _format(left, x.v if type(x.v) is tuple else (x.v,))
                    elif op == "*":
                        v = _repeat(left, x.v)
                    elif op == "~" or type(left) is type(x.v) is str:
                        v = (str(left) if type(left) is int else left) + (str(x.v) if type(x.v) is int else x.v)
                except (TypeError, ValueError):
                    pass
                if type(v) is str:
                    out[-2:] = [_lit(v)]
                    continue
            out.append(x)
        cur = out
    return cur


class _Dict:
    """A dict Jinja builds from literals (dict(k=v), {'k': v}): its keys, in
    order, and the literal of each value (None when it is not one)."""
    __slots__ = ("keys", "vals", "_index", "_seq")

    def __init__(self, keys, vals):
        self.keys, self.vals, self._index, self._seq = keys, vals, None, None

    def get(self, k) -> "_Lit | None":
        if self._index is None:
            self._index = {key: i for i, key in enumerate(self.keys)}
        i = self._index.get(k)
        return None if i is None else self.vals[i]

    def seq(self):
        """Its keys, as a tuple literal keeps them (_seq), worked out once."""
        if self._seq is None:
            self._seq = _seq(self.keys)
        return self._seq


class _NS:
    """namespace(k=v, ...): the literal of each keyword (None when it is not one)."""
    __slots__ = ("attrs",)

    def __init__(self, attrs):
        self.attrs = attrs


def _dict_fold(base: str, d: _Dict, a: tuple) -> "_Lit | None":
    """A filter or method on a literal dict: what reads its keys (first,
    list, join, iteration), .keys(), .values() and .get(k)."""
    if base in ("first", "last", "list", "join", "reverse", "keys"):
        return _fold(base if base != "keys" else "list", d.seq(), tuple(_Lit(x) for x in a))
    if base == "values" and all(v is not None and type(v.v) is str for v in d.vals):
        return _lit(tuple(v.v for v in d.vals))
    if base == "get" and a and type(a[0]) is str:
        return d.get(a[0])
    return None


def _make_dict(pairs) -> "_Lit | None":
    """The literal of a dict of string keys: a key given twice keeps its
    first place and its last value, as in Python."""
    d = {}
    for k, v in pairs:
        d[k] = v
    return _Lit(_Dict(tuple(d), tuple(d.values())))


def _kwargs(elems) -> "list | None":
    """The (name, literal or None) of each keyword argument k=v, or None
    when an argument is not one."""
    out = []
    for e in elems:
        if not (type(e) is list and len(e) == 3 and type(e[0]) is list and len(e[0]) == 1 and type(e[0][0]) is str
                and e[1] == "="):
            return None
        out.append((e[0][0], e[2] if type(e[2]) is _Lit else None))
    return out


class _Frame:
    """A bracket of a block, or the block: what the bracket is (post), the
    pieces of its current element (operands: _Lit or a code tree; and
    operators and keywords as str), the elements before its commas, and for
    a subscript of a literal its tokens (a slice)."""
    __slots__ = ("post", "cur", "elems", "comma", "toks")

    def __init__(self, post, toks=None):
        self.post, self.cur, self.elems, self.comma, self.toks = post, [], [], False, toks

    def end_elem(self, ctx, comma=False):
        cur = _ternary(_concat(self.cur), ctx)
        if cur:
            self.elems.append(cur[0] if len(cur) == 1 and type(cur[0]) is not str else cur)
        self.cur, self.comma = [], self.comma or comma


def _ternary(cur: list, ctx) -> list:
    """A conditional expression (a if c else b, and a chain of them: a if c
    else b if d else e) is the value of one of its branches (B565): a branch
    that is a literal, each in a reading of its own when several are
    (ctx.pick); the conditions and the other branches are kept for the
    search (ctx.side). Anything else is left as it is."""
    if len(cur) < 4 or type(cur[0]) is str or cur[1] != "if":
        return cur
    vals, k = [0], 2  # the index of each branch in cur
    while True:
        j = next((m for m in range(k, len(cur)) if cur[m] == "else"), -1)
        if j < 0 or j + 1 >= len(cur) or type(cur[j + 1]) is str:
            return cur
        vals.append(j + 1)
        if j + 2 == len(cur):
            break
        if cur[j + 2] != "if":
            return cur
        k = j + 3
    lits = [i for i in vals if type(cur[i]) is _Lit]
    if not lits:
        return cur
    pick = lits[ctx.pick(len(lits))] if len(lits) > 1 else lits[0]
    ctx.side.append(cur[:pick] + cur[pick + 1:])
    return [cur[pick]]


def _close(fr: _Frame, ctx):
    """The operand a closed bracket is in its parent."""
    fr.end_elem(ctx)
    elems, (kind, target, name) = fr.elems, fr.post
    lits = bool(elems) and all(type(e) is _Lit for e in elems)
    one = elems[0] if len(elems) == 1 and type(elems[0]) is _Lit and type(elems[0].v) is str else None
    seq = type(target) is _Lit and type(target.v) in (str, tuple) and "\x00" not in target.v
    index = None  # an int subscript: x[2], x[-1]
    if kind == "sub" and len(elems) == 1:
        e = elems[0]
        if type(e) is _Lit and type(e.v) is int:
            index = e.v
        elif type(e) is list and len(e) == 2 and e[0] == "-" and type(e[1]) is _Lit and type(e[1].v) is int:
            index = -e[1].v
    if kind in ("filter", "method") and type(target) is _Lit and (lits or not elems):
        if (v := _fold(("." if kind == "method" else "") + name, target.v, elems)) is not None:
            return v
    if kind == "sub" and one and type(target) is _Lit and type(target.v) is _Dict:
        if (v := target.v.get(one.v)) is not None:  # {'k': v}['k']
            return v
    if index is not None and type(target) is _Lit and type(target.v) is _Cut and (v := target.v.item(index)) is not None:
        return _Lit(v)
    if one and (kind == "sub" or kind == "filter" and name == "attr"):
        return [target, "." + one.v]
    if index is not None and seq:  # 'abc'[0], ('a', 'b')[-1]
        try:
            return _lit(target.v[index])
        except IndexError:
            pass
    if kind == "sub" and seq and (m := _JINJA_SLICE.fullmatch("".join(fr.toks))):
        return _lit(target.v[slice(*(int(g) if g not in (None, "", "-") else None for g in m.groups()))])
    if kind == "paren" and len(elems) == 1 and not fr.comma:
        return elems[0]
    if kind in ("paren", "list") and lits and (v := _lit(tuple(e.v for e in elems))):
        return v
    callee = target[0] if kind == "call" and type(target) is list and len(target) == 1 and type(target[0]) is str else ""
    if callee in ("dict", "namespace") and (kw := _kwargs(elems)) is not None:
        if callee == "namespace":
            return _NS(dict(kw))
        if (v := _make_dict(kw)) is not None:
            return v
    if kind == "dict" and elems and all(type(e) is list and len(e) == 3 and type(e[0]) is _Lit and type(e[0].v) is str
                                        and e[1] == ":" for e in elems):
        if (v := _make_dict([(e[0].v, e[2] if type(e[2]) is _Lit else None) for e in elems])) is not None:
            return v
    if callee:
        ctx.called(callee, elems)
    code = [] if target is None else [target]
    code.append({"filter": "|" + name + "(", "method": "." + name + "(", "sub": "[", "list": "[", "dict": "{"}.get(kind, "("))
    for e in elems:
        code += (e, ",")
    code[-1 if elems else len(code):] = [{"sub": "]", "list": "]", "dict": "}"}.get(kind, ")")]
    return code


def _apply(fr: _Frame, pending, ctx) -> None:
    """Filter or attribute pending (x|f, x.n) applied without arguments to
    the operand it follows; ns.x is the literal {% set ns.x %} gave it, and
    {'k': v}.k is v."""
    tgt = fr.cur.pop()
    if pending[0] == "method" and type(tgt) is list and len(tgt) == 1 and (v := ctx.value(tgt[0] + "." + pending[1])):
        fr.cur.append(v)
        return
    if pending[0] == "method" and type(tgt) is _Lit and type(tgt.v) is _Dict and (v := tgt.v.get(pending[1])) is not None:
        fr.cur.append(v)
        return
    v = _fold(pending[1], tgt.v, ()) if type(tgt) is _Lit else None
    fr.cur.append(v or [tgt, ("|" if pending[0] == "filter" else ".") + pending[1]])


def _flatten(tree) -> str:
    """A code tree written out, without recursion."""
    out, stack = [], [tree]
    while stack:
        x = stack.pop()
        if type(x) is str:
            out.append(x)
        elif type(x) is list:
            stack.extend(reversed(x))
        elif type(x) is _NS:
            stack.extend(reversed(["namespace("] + [p for k, v in x.attrs.items() for p in (k, "=", v or "?", ",")] + [")"]))
        elif type(x.v) is str:
            out.append("'" + x.v + "'")
        elif type(x.v) is int:
            out.append(str(x.v))
        elif type(x.v) is _Dict:
            stack.extend(reversed(["{"] + [p for k, v in zip(x.v.keys, x.v.vals) for p in (_Lit(k), ":", v or "?", ",")] + ["}"]))
        elif type(x.v) is _Cut:
            out.append("(" + ", ".join("'" + p + "'" for p in x.v.head + ("...",) + x.v.tail) + ")")
        else:
            out.append("(" + ", ".join("'" + p + "'" for p in x.v) + ")")
    return _JINJA_SPACE.sub(" ", " ".join(out)).replace(" .", ".").replace(". ", ".")  # "os . popen"


def _assigned(target: str, elems: list, with_: bool):
    """The names a {% set %} or {% with %} assigns and the literal each gets
    (None when it is not one; a namespace() is _NS): set a = x, set a, b = x,
    y (or a tuple), and with a = x, b = y."""
    pieces, cur = [], []
    for e in ([] if not elems else elems[0] if len(elems) == 1 and type(elems[0]) is list else elems):
        if e == ",":
            pieces.append(cur)
            cur = []
        else:
            cur.append(e)
    pieces.append(cur)
    lit = [p[0] if len(p) == 1 and type(p[0]) in (_Lit, _NS) else None for p in pieces]
    names = target.split(",")
    if with_:
        yield names[0], lit[0]
        for p in pieces[1:]:
            if len(p) >= 3 and type(p[0]) is list and len(p[0]) == 1 and type(p[0][0]) is str and p[1] == "=":
                yield p[0][0], p[2] if len(p) == 3 and type(p[2]) in (_Lit, _NS) else None
        return
    if len(names) > 1 and len(lit) == 1 and lit[0] is not None and type(lit[0].v) is tuple:
        lit = [_Lit(x) for x in lit[0].v]  # set a, b = ('x', 'y')
    if len(names) > 1 and len(lit) != len(names):
        lit = [None] * len(names)
    yield from zip(names, lit if len(names) > 1 else [lit[0] if len(lit) == 1 else None])


class TemplateTooLong(Exception):
    """Template code past the token budget of one file (MAX_TEMPLATE_TOKENS),
    or past the bounds on values (MAX_TEMPLATE_VALUES) and nesting
    (MAX_TEMPLATE_DEPTH)."""


def template_budget() -> list:
    """The token budget one file's templates share."""
    return [MAX_TEMPLATE_TOKENS]


class _Block:
    """One {{ }} or {% %} block: its tokens (kind, text), where its close
    delimiter starts, its statement keyword, and for a {% set %} or
    {% with %} what it assigns (target, assign, with_) and the literal of a
    block set's text. read is set once it has been read once: every later
    reading takes its tokens from the budget again."""
    __slots__ = ("toks", "end", "kw", "target", "assign", "with_", "text", "read")

    def __init__(self, toks, end, kw, target=None, assign="", with_=False, text=None):
        self.toks, self.end, self.kw, self.target, self.assign, self.with_, self.text, self.read = \
            toks, end, kw, target, assign, with_, text, False


def _jinja_lex(text: str, budget: list) -> list:
    """The blocks of a template, as Jinja's lexer splits them: comments are
    skipped, {% raw %} text is text, and a block ends at its close delimiter
    outside strings and brackets ("}}" in brackets is two "}"). An unclosed
    block runs to the end. Each token takes one from budget."""
    out, pos, n, left = [], 0, len(text), budget[0]
    while m := _JINJA_OPEN.search(text, pos):
        if m.group() == "{#":
            end = text.find("#}", m.end())
            pos = n if end < 0 else end + 2
            continue
        close, i = ("}}" if m.group() == "{{" else "%}"), m.end()
        if close == "%}" and (r := _JINJA_RAW.match(text, i)):
            end = _JINJA_ENDRAW.search(text, r.end())
            pos = n if end is None else end.end()
            continue
        if (left := left - 1) < 0:  # a block takes one too, so that empty blocks are bounded
            raise TemplateTooLong
        target, assign, with_ = None, "", False
        if close == "%}" and (s := _JINJA_SET.match(text, i)) and (s.group(3) or s.group(1) == "set"):
            target, assign, with_, i = _JINJA_SPACE.sub("", s.group(2)), s.group(3), s.group(1) == "with", s.end()
        toks, depth, end = [], 0, n
        while t := _JINJA_TOKEN.match(text, i):
            if (left := left - 1) < 0:
                raise TemplateTooLong
            i, kind = t.end(), t.lastgroup
            tok = t.group(kind)
            if tok in ("}}", "%}"):
                if tok == close and depth == 0:
                    end = t.start(kind)
                    break
                tok, i = tok[0], t.start(kind) + 1
            if kind == "o" and tok in "([{":
                depth += 1
            elif kind == "o" and tok in ")]}" and depth:
                depth -= 1
            toks.append((kind, tok))
        kw = ""
        if close == "%}":
            first = next((t for t in toks if t[1] not in ("-", "+")), ("", ""))
            kw = "set" if target is not None and not with_ else "with" if with_ else first[1] if first[0] == "n" else ""
        lit = None
        if target is not None and not assign:  # {% set x %}text{% endset %}
            body = _JINJA_ENDSET.search(text, end)
            if body and "{" not in text[end + 2:body.start()]:
                # Stripped as {% set x -%} and {%- endset %} strip it, and as
                # trim_blocks may: a name read with too little space around
                # it is reported, never one with too much.
                lit = _lit(text[end + 2:body.start()].strip())
        out.append(_Block(toks, end, kw, target, assign, with_, lit))
        pos = end + 2
    budget[0] = left
    return out


# The statements that hold others, and the words that end them or start
# another part (else, elif).
_JINJA_SCOPES = {"if": "endif", "for": "endfor", "macro": "endmacro", "call": "endcall", "with": "endwith"}


def _jinja_tree(blocks: list) -> list:
    """The statements of a template as a tree: each node is (keyword, block,
    parts), where parts are the lists of nodes of each part of a statement
    that holds others ({% if %} and each {% elif %} and {% else %}, a loop
    and its {% else %}). An end tag closes the innermost open statement of
    its kind; one that closes none is skipped, and a statement left open
    runs to the end. More than MAX_TEMPLATE_DEPTH open statements fail
    closed."""
    root = []
    stack = [("", None, [root])]  # (keyword, block, parts)
    for b in blocks:
        kw = b.kw
        if kw in _JINJA_SCOPES:
            node = (kw, b, [[]])
            stack[-1][2][-1].append(node)
            stack.append(node)
            if len(stack) > MAX_TEMPLATE_DEPTH:
                raise TemplateTooLong
        elif kw in ("elif", "else") and any(s[0] in ("if", "for") for s in stack[1:]):
            while stack[-1][0] not in ("if", "for"):
                stack.pop()
            if kw == "elif" and stack[-1][0] != "if":
                stack[-1][2][-1].append(("", b, []))
                continue
            stack[-1][2].append([("", b, [])] if kw == "elif" else [])
        elif kw.startswith("end") and any(s[0] and _JINJA_SCOPES[s[0]] == kw for s in stack[1:]):
            while _JINJA_SCOPES.get(stack[-1][0]) != kw:
                stack.pop()
            stack.pop()
        else:
            stack[-1][2][-1].append(("", b, []))
    return root


class _Choices:
    """The readings of one block (B565): a reading picks one value of each
    name it reads that holds several, and one branch of each conditional
    expression whose branches are both literals; the readings go through
    every choice, depth first. One choice is made the same way wherever the
    reading meets it again (a name read twice has one value)."""

    def __init__(self):
        self.path, self.k = [], 0

    def pick(self, arity: int) -> int:
        if self.k == len(self.path):
            self.path.append([0, arity])
        c = self.path[self.k]
        self.k += 1
        c[1] = arity
        c[0] = min(c[0], arity - 1)
        return c[0]

    def next(self) -> bool:
        del self.path[self.k:]
        self.k = 0
        while self.path and self.path[-1][0] + 1 >= self.path[-1][1]:
            self.path.pop()
        if not self.path:
            return False
        self.path[-1][0] += 1
        return True


def _union(vals) -> "tuple | None":
    """The literals of vals, each once, in order (None: no literal). A value
    that is not a literal (unknown, from the template's context) can build no
    name, so it is left out. Past MAX_TEMPLATE_VALUES the file fails closed."""
    out, seen = [], set()
    for v in vals:
        if v is None:
            continue
        k = (type(v.v), id(v.v) if type(v.v) in (_Dict, _Cut) else v.v)
        if k not in seen:
            seen.add(k)
            out.append(v)
    if len(out) > MAX_TEMPLATE_VALUES:
        raise TemplateTooLong
    return tuple(out) or None


class _Reader:
    """Reads a template's statement tree with the literal values each name
    may hold (B565): env maps a name (or ns.attr) to a tuple of literals,
    and a name it lacks is unknown. Changes are logged so that a part of a
    statement can be undone (the branches of an {% if %} start from the same
    values, and the names any of them set hold the union after it) and a
    scope can end ({% for %}, {% with %} and macros keep no {% set %} past
    them, except a namespace attribute). Loops over a literal list are read
    once per item, in order, as Jinja runs them; macros are read once their
    calls are known, with each parameter holding the literals of its calls
    and its default. Every reading after a block's first takes its tokens
    from the budget again."""

    def __init__(self, budget: list):
        self.env, self.log, self.budget = {}, None, budget
        self.macros, self.side, self.memo, self.choices = {}, [], {}, None
        self.calls, self.active, self.depth = {}, set(), 0

    # The values of names, with an undo log.

    def set(self, name: str, vals) -> None:
        if self.log is not None:
            self.log.append((name, self.env.get(name)))
        if vals is None:
            self.env.pop(name, None)
        else:
            self.env[name] = vals

    def begin(self):
        saved, self.log = self.log, []
        return saved

    def undo(self, saved) -> dict:
        """Undoes the changes since begin and returns them: each name
        changed, and its value before the undo. Each change takes one from
        the budget, so that the bookkeeping of nested scopes is bounded as
        the reading is."""
        log, self.log = self.log, saved
        if (left := self.budget[0] - len(log)) < 0:
            raise TemplateTooLong
        self.budget[0] = left
        changed = {name: self.env.get(name) for name, _ in log}
        for name, old in reversed(log):
            if old is None:
                self.env.pop(name, None)
            else:
                self.env[name] = old
        return changed

    def keep(self, changed: dict, names=None) -> None:
        """Sets again what changed set (after undo): the namespace
        attributes only, unless names says which."""
        for name, v in changed.items():
            if "." in name if names is None else name in names:
                self.set(name, v)

    # One reading of a block.

    def value(self, name: str):
        vals = self.env.get(name)
        if not vals:
            return None
        if len(vals) == 1:
            return vals[0]
        if name not in self.memo:
            self.memo[name] = self.choices.pick(len(vals))
        return vals[self.memo[name]]

    def pick(self, arity: int) -> int:
        return self.choices.pick(arity)

    def called(self, name: str, elems: list) -> None:
        """A call of a macro of this template, not one being read: the
        parameter each argument binds and its literal (None when it is not
        one), kept for the block (block reads the body after it)."""
        m = self.macros.get(name)
        if m is None or name in self.active:
            return
        args = self.calls.setdefault(name, {})
        for i, e in enumerate(elems):
            if type(e) is list and len(e) == 3 and type(e[0]) is list and len(e[0]) == 1 and e[1] == "=":
                p, v = e[0][0], e[2]
            else:
                p, v = m.params[i] if i < len(m.params) else "", e
            if p in m.params:
                args.setdefault(p, []).append(v if type(v) is _Lit else None)

    def charge(self, b: _Block) -> None:
        if b.read:
            if (left := self.budget[0] - len(b.toks) - 1) < 0:
                raise TemplateTooLong
            self.budget[0] = left
        b.read = True

    def readings(self, b: _Block):
        """Each reading of block b: the top frame's elements, and the code
        written out, prefixed for a {% set %}."""
        self.charge(b)
        choices, passes = _Choices(), 0
        while True:
            if (passes := passes + 1) > MAX_TEMPLATE_VALUES:
                raise TemplateTooLong
            self.choices, self.memo, self.side = choices, {}, []
            elems = self.read_once(b.toks)
            code = (["set", b.target, "="] if b.target is not None else []) + elems + self.side
            yield elems, _flatten(code)
            if not choices.next():
                return
            self.charge(b)

    def read_once(self, toks: list) -> list:
        """One reading of a block's tokens: literal-only expressions folded,
        a name with a literal value replaced by it (the one this reading
        picks), x|attr('n') and x['n'] written x.n."""
        stack, after, pending, prev = [_Frame(None)], None, None, ""
        for k, (kind, tok) in enumerate(toks):
            fr = stack[-1]
            if fr.toks is not None:
                fr.toks.append(tok)
            if after and kind != "n":  # "|" or "." not before a name
                fr.cur.append(after)
                after = None
            if pending and tok != "(":  # x|f or x.n without arguments
                _apply(fr, pending, self)
                pending = None
            operand = bool(fr.cur) and type(fr.cur[-1]) is not str
            if kind == "d":
                fr.cur.append(_Lit(int(tok)) if len(tok) < 6 else tok)
            elif kind == "s":
                lit = jinja_literal(tok[1:-1] if len(tok) > 1 and tok[-1] == tok[0] else tok[1:])
                if operand and prev == "s" and type(fr.cur[-1]) is _Lit and type(fr.cur[-1].v) is str:
                    lit = fr.cur.pop().v + lit  # adjacent literals are one
                fr.cur.append(_lit(lit))
            elif kind == "n" and after:
                pending, after = ("filter" if after == "|" else "method", tok), None
            elif kind == "n":  # a name assigned or a keyword (b = ..., f(a=...)) is not read
                kwarg = k + 1 < len(toks) and toks[k + 1] == ("o", "=")
                fr.cur.append((None if kwarg else self.value(tok)) or (tok if tok in _JINJA_WORDS else [tok]))
            elif tok in ("|", ".") and operand:
                after = tok
            elif tok == "(":
                post = (pending[0], fr.cur.pop(), pending[1]) if pending else ("call", fr.cur.pop(), "") if operand else (
                    "paren", None, "")
                pending = None
                stack.append(_Frame(post))
            elif tok == "[":
                tgt = fr.cur.pop() if operand else None
                stack.append(_Frame(("sub", tgt, "") if operand else ("list", None, ""), [] if type(tgt) is _Lit else None))
            elif tok == "{":
                stack.append(_Frame(("dict", None, "")))
            elif tok in (")", "]", "}") and len(stack) > 1:
                if fr.toks:
                    fr.toks.pop()
                stack.pop()
                stack[-1].cur.append(_close(fr, self))
            elif tok == "," and len(stack) > 1:
                fr.end_elem(self, comma=True)
            else:
                fr.cur.append(tok)
            prev = kind
        if pending:
            _apply(stack[-1], pending, self)
        while len(stack) > 1:  # brackets left open at the end
            fr = stack.pop()
            stack[-1].cur.append(_close(fr, self))
        top = stack[0]
        if top.cur and top.cur[-1] in ("-", "+"):  # whitespace control: -%}
            top.cur.pop()
        top.end_elem(self)
        return top.elems

    # Statements.

    def block(self, b: _Block):
        """Reads a block, sets what it assigns, and yields its code; then
        the body of each macro it calls, as Jinja runs it there."""
        got, self.calls = {}, {}
        for elems, code in self.readings(b):
            yield code
            if b.target is not None and b.assign:
                for name, v in _assigned(b.target, elems, b.with_):
                    got.setdefault(name, []).append(v)
        if b.target is not None and not b.assign:
            for name in b.target.split(","):
                self.set(name, (b.text,) if b.text else None)
        for name, vals in got.items():
            for ns in [v for v in vals if type(v) is _NS]:  # set ns = namespace(a=...)
                for attr, v in ns.attrs.items():
                    self.set(name + "." + attr, _union([v]))
            self.set(name, _union(v for v in vals if type(v) is _Lit))
        calls, self.calls = self.calls, {}
        for name, args in calls.items():
            yield from self.call(self.macros[name], args)

    def call(self, m: "_Macro", args: dict):
        """The body of macro m read with each parameter holding the literals
        its arguments gave it in the readings of the call (args), or its
        default when the call gave it none; a {% set %} in it lasts only to
        its end, a namespace attribute past it."""
        self.active.add(m.name)
        m.read = True
        saved = self.enter()
        for p in m.params:
            self.set(p, _union(args[p]) if p in args else m.defaults.get(p))
        for p in ("caller", "varargs", "kwargs"):
            self.set(p, None)
        yield from self.nodes(m.body)
        self.leave(saved)
        self.active.discard(m.name)

    def enter(self):
        """Starts a scope, one level deeper (past MAX_TEMPLATE_DEPTH, with
        macros read inside others, the file fails closed)."""
        self.depth += 1
        if self.depth > MAX_TEMPLATE_DEPTH:
            raise TemplateTooLong
        return self.begin()

    def leave(self, saved) -> None:
        """Ends a scope: undone, but for its namespace attributes."""
        self.depth -= 1
        self.keep(self.undo(saved))

    def items(self, b: _Block):
        """The target and the items of a {% for %} over a literal list,
        tuple, string or dict, as each reading of its block gives them (the
        items of all, each once); (target, None) when the list is not
        literal. Yields the code of each reading."""
        toks = [t for t in b.toks if t[1] not in ("-", "+")]
        end = next((k for k, t in enumerate(toks) if t == ("n", "in")), len(toks))
        self.targets = [t[1] for t in toks[1:end] if t[0] == "n"]
        target = self.targets[0] if end == 2 and self.targets else None
        items, known = [], True
        for elems, code in self.readings(b):
            yield code
            pieces = elems[0] if len(elems) == 1 and type(elems[0]) is list else elems
            i = next((k for k, p in enumerate(pieces) if p == "in"), -1)
            v = pieces[i + 1] if 0 <= i < len(pieces) - 1 else None
            v = v.v if type(v) is _Lit else None
            if type(v) is _Dict:
                v = v.seq()
            if type(v) is _Cut:
                v = v.head if not v.tail else tuple(range(v.n))  # past the bound: fails closed below
            seq = v if type(v) in (str, tuple) and "\x00" not in v else None
            if seq is None:
                known = False
            else:
                items += [x for x in seq if x not in items]
        if len(items) > MAX_TEMPLATE_VALUES:
            raise TemplateTooLong
        self.target_items = (target, items if known and target else None)

    def nodes(self, nodes: list):
        for kw, b, parts in nodes:
            if kw == "":
                yield from self.block(b)
            elif kw == "if":
                yield from self.branches(b, parts)
            elif kw == "for":
                yield from self.loop(b, parts)
            elif kw == "macro":
                yield from self.macro(b, parts[0])
            else:  # with, call: a scope
                saved = self.enter()
                yield from self.block(b)
                yield from self.nodes(parts[0])
                self.leave(saved)

    def branches(self, b: _Block, parts: list):
        """{% if %}, {% elif %} and {% else %}: each part read from the same
        values; after it, a name any part set holds what each part left it,
        and what it held before when no {% else %} part is there."""
        yield from self.block(b)
        ends = []
        for part in parts:
            saved = self.enter()
            yield from self.nodes(part)
            self.depth -= 1
            ends.append(self.undo(saved))
        has_else = len(parts) > 1 and not (parts[-1] and parts[-1][0][0] == "" and parts[-1][0][1].kw == "elif")
        got = {}  # name -> what each part that set it left it
        for e in ends:
            for name, v in e.items():
                got.setdefault(name, []).append(v)
        for name, vals in got.items():
            if len(vals) < len(ends) or not has_else:  # a part, or no part, left it as it was
                vals.append(self.env.get(name))
            self.set(name, _union(v for t in vals if t for v in t))

    def loop(self, b: _Block, parts: list):
        """{% for %}: over a literal list, its body once per item in order,
        each from the values before the loop, with the namespace attributes
        each sets kept for the next (B565); else its body once with the
        target unknown, a namespace attribute holding what it held before and
        after. The {% else %} part runs when the list is empty or not known."""
        yield from self.items(b)
        target, items = self.target_items
        body, other = parts[0], parts[1] if len(parts) > 1 else []
        if items is None:
            saved = self.enter()
            for t in self.targets:
                self.set(t, None)
            yield from self.nodes(body)
            self.depth -= 1
            for name, v in self.undo(saved).items():
                if "." in name:
                    self.set(name, _union([*(self.env.get(name) or ()), *(v or ())]))
            if other:
                saved = self.enter()
                yield from self.nodes(other)
                self.leave(saved)
            return
        for n, item in enumerate(items):
            if n:
                self.charge(b)
            saved = self.enter()
            self.set(target, (_Lit(item),))
            yield from self.nodes(body)
            self.leave(saved)
        if not items:
            saved = self.enter()
            yield from self.nodes(other)
            self.leave(saved)

    def macro(self, b: _Block, body: list):
        """{% macro name(params) %}: its parameters and the literal default
        of each. The body is read where the macro is called (call), and
        once at the end if it never is (finish)."""
        toks = [t for t in b.toks if t[1] not in ("-", "+")]
        if len(toks) < 2 or toks[1][0] != "n":
            yield from self.nodes(body)
            return
        m = _Macro(toks[1][1], body)
        depth = 0
        for k in range(3, len(toks)):
            kind, tok = toks[k]
            if kind == "o" and tok in "([{":
                depth += 1
            elif kind == "o" and tok in ")]}":
                if depth == 0:
                    break
                depth -= 1
            elif kind == "n" and depth == 0 and toks[k - 1] in (("o", "("), ("o", ",")):
                m.params.append(tok)
                if k + 2 < len(toks) and toks[k + 1] == ("o", "=") and toks[k + 2][0] == "s" and \
                        (k + 3 >= len(toks) or toks[k + 3][1] in (",", ")")):
                    s = toks[k + 2][1]
                    m.defaults[tok] = (_lit(jinja_literal(s[1:-1] if len(s) > 1 and s[-1] == s[0] else s[1:])),)
        self.macros[m.name] = m

    def finish(self):
        """Reads the body of each macro no block called, with its
        parameters at their defaults."""
        for m in list(self.macros.values()):
            if not m.read:
                yield from self.call(m, {})


class _Macro:
    """A {% macro %}: its name, parameters, the literal default of each,
    its body, and whether it has been read."""
    __slots__ = ("name", "params", "defaults", "body", "read")

    def __init__(self, name, body):
        self.name, self.params, self.defaults, self.body, self.read = name, [], {}, body, False


def jinja_blocks(text: str, budget: list):
    """The code of each reading of each {{ }} and {% %} block of a template
    with names built from parts written out: literal-only expressions folded
    to one literal, a name replaced by each literal value it may hold
    (_Reader, B565), and x|attr('n') and x['n'] written x.n. Comments are
    skipped and an unclosed block runs to the end. Each token takes one from
    budget, and so does every token of a block read again; TemplateTooLong
    is raised when none is left, or past MAX_TEMPLATE_VALUES or
    MAX_TEMPLATE_DEPTH."""
    reader = _Reader(budget)
    yield from reader.nodes(_jinja_tree(_jinja_lex(text, budget)))
    yield from reader.finish()


def template_escape(text, budget: list | None = None) -> str:
    """The first Jinja sandbox escape in a chat template (bytes, or text), or
    "": a listed name as written, or in the template's code once names built
    from parts are written out (B330, B376); TEMPLATE_UNREAD when the code
    runs past budget (template_budget, shared by the templates of one file).
    GGUF metadata, tokenizer JSON, .jinja files and safetensors metadata
    share it."""
    if not isinstance(text, str):
        text = bytes(text).decode("latin-1")
    esc = TEMPLATE_ESCAPE.search(text)
    if not esc:
        try:
            esc = next(filter(None, map(TEMPLATE_ESCAPE.search, jinja_blocks(text, budget or template_budget()))), None)
        except TemplateTooLong:
            return TEMPLATE_UNREAD
    return esc.group() if esc else ""


def raw_template_escape(data, json_text: bool = False) -> str:
    r"""The template check over raw bytes: the window after each
    "chat_template" (a GGUF metadata key, or a JSON key too large to decode).
    In JSON text the window's escapes (\" \\ \u005f) are decoded first, as
    the loader decodes the string. Windows that overlap are read as one span
    of up to MAX_TEMPLATE bytes, so a key repeated every few bytes costs one
    read of the bytes, not one per key. The windows share one token budget."""
    key, budget = len("chat_template"), template_budget()
    m = CHAT_TEMPLATE.search(data)
    while m:
        start, end = m.start(), m.start() + TEMPLATE_WINDOW
        while (m := CHAT_TEMPLATE.search(data, m.end(), end + key - 1)) and end - start < MAX_TEMPLATE:
            end = m.start() + TEMPLATE_WINDOW
        span = bytes(data[start:end])
        esc = template_escape(span.decode("unicode-escape", "replace") if json_text else span, budget)
        if esc:
            return esc
        m = m or CHAT_TEMPLATE.search(data, end)
    return ""


def json_chat_templates(data) -> list[tuple[str, str]]:
    r"""The (name, template) pairs of a JSON object's chat_template field, as
    transformers reads tokenizer_config.json and chat_template.json: one
    string, or a list of {"name", "template"}. Decoded, so escapes in the JSON
    text (\u005f) are read as the loader reads them."""
    try:
        doc = json.loads(bytes(data))
    except (ValueError, RecursionError):
        return []
    tpl = doc.get("chat_template") if isinstance(doc, dict) else None
    if isinstance(tpl, str):
        return [("", tpl)]
    out = []
    for t in tpl if isinstance(tpl, list) else []:
        if isinstance(t, dict) and isinstance(t.get("template"), str):
            out.append((str(t.get("name", "")), t["template"]))
    return out


def structural(location: str, name: str, data, member: str = "") -> list[dict]:
    """Checks on non-pickle model formats; data is bytes or an mmap."""
    out = []
    where = f" (in {member})" if member else ""
    head = bytes(data[:8])
    low = name.lower()

    def add(sev: str, msg: str, evidence: str = ""):
        f = {"detection_id": "CG-SC-001", "severity": sev, "location": location, "message": msg + where}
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
        esc = raw_template_escape(data)
        if esc:
            add(*(("high", "GGUF chat template " + TEMPLATE_UNREAD, "") if esc == TEMPLATE_UNREAD else
                  ("critical", "GGUF chat template " + TEMPLATE_ESCAPED, esc)))
    elif low.endswith(".onnx"):
        for m in ONNX_LOCATION.finditer(data):
            n = m.group(1)[0]
            val = bytes(data[m.end(): m.end() + n]).decode("utf-8", "replace")
            norm = val.replace("\\", "/")
            if norm.startswith("/") or re.match(r"^[A-Za-z]:/", norm) or ".." in norm.split("/"):
                add("high", "ONNX external data points outside the model directory (arbitrary file read)", val)
                break
    # A tokenizer config's chat_template is rendered like GGUF metadata. Up to
    # MAX_TEMPLATE the JSON is decoded when it holds the key or any \u
    # escape (the key may be escaped); past it the text is searched raw, as
    # GGUF is, in one pass.
    if low.endswith(".json"):
        if len(data) > MAX_TEMPLATE:
            found = [("", raw_template_escape(data, json_text=True))]
        elif CHAT_TEMPLATE.search(data) or data.find(b"\\u") >= 0:
            budget = template_budget()
            found = [(f'"{n[:64]}" ' if n else "", template_escape(t, budget)) for n, t in json_chat_templates(data)]
        else:
            found = []
        for tname, esc in found:
            if esc:
                add(*(("high", f"tokenizer chat template {tname}{TEMPLATE_UNREAD}", "") if esc == TEMPLATE_UNREAD else
                      ("critical", f"tokenizer chat template {tname}{TEMPLATE_ESCAPED}", esc)))
                break
    return out


def scan_bytes(location: str, name: str, data: bytes, legacy_ok: bool, depth: int = 0, member: str = "") -> list[dict]:
    """Scan one blob: a file, an archive member or a decompressed stream."""
    if not data:
        return []
    head = data[:8]
    out = []  # not-scanned records; the checks below still run
    is_zip = head[:4] in (b"PK\x03\x04", b"PK\x05\x06") or (name.lower().endswith((".zip", ".pt", ".pth", ".keras", ".npz", ".ckpt"))
                                                            and zipfile.is_zipfile(io.BytesIO(data)))
    is_tar = len(data) > 262 and data[257:262] == b"ustar"
    if depth < MAX_DEPTH:
        if is_zip:
            try:
                with zipfile.ZipFile(io.BytesIO(data)) as z:
                    return scan_zip(location, name, z, depth, member)
            except Exception as exc:
                out.append(not_scanned(location, f"zip archive could not be opened ({type(exc).__name__})", member))
        if is_tar:
            try:
                with tarfile.open(fileobj=io.BytesIO(data)) as t:
                    return out + scan_tar(location, name, t, depth, member)
            except Exception as exc:
                out.append(not_scanned(location, f"tar archive could not be opened ({type(exc).__name__})", member))
        inner, cut = unwrap(data)
        if inner is not None:
            if cut:
                out.append(not_scanned(location, f"stream decompresses to more than {MAX_DECOMPRESSED} bytes; "
                                                 "only the start was scanned", member))
            bare = uncompressed_name(name)  # model.safetensors.gz holds model.safetensors (B377)
            if bare == name.lower():
                bare = name.rsplit(".", 1)[0] if model_ext(name) and not core_ext(name) else name
            return out + scan_bytes(location, bare, inner, legacy_ok or model_ext(name), depth + 1, member)
    elif is_zip or is_tar or unwrap(data)[0] is not None:
        out.append(not_scanned(location, f"archive or compressed stream nested more than {MAX_DEPTH} levels deep", member))
    if depth:  # B377: a member or a decompressed stream; a file on disk is checked by scan_file
        out += safetensors_findings(location, io.BytesIO(data), len(data), data[:HEAD_BYTES], member, name)
    if head[:6] == b"\x93NUMPY" and len(data) > 12:
        major = data[6]
        hlen = int.from_bytes(data[8:10], "little") if major == 1 else int.from_bytes(data[8:12], "little")
        body = data[(10 if major == 1 else 12) + hlen:]
        if looks_like_pickle(body[:2], True):
            return out + findings_for(location, body, strict=True, member=member)
        return out
    if looks_like_pickle(head, legacy_ok):
        return out + findings_for(location, data, strict=core_ext(name), member=member)
    if legacy_ok and head[:1] in START_OPS:  # a legacy pickle can start with any of them
        out += findings_for(location, data, strict=False, member=member, named_only=True)
    return out + structural(location, name, data, member)


HEAD_BYTES = 512  # read from a member too large to scan, to tell code from raw data


def could_hold_code(name: str, head: bytes) -> bool:
    """Whether an archive member too large to read could hold code. Raw
    tensor storage (PyTorch's archive/data/N) holds none and is skipped, or
    every large checkpoint would fail the gate. A pickle header, a pickle
    extension, a nested archive or compressed stream, or a NumPy array of
    objects is reported as not scanned."""
    if core_ext(name) or looks_like_pickle(head[:2], False):
        return True
    if head[:4] in (b"PK\x03\x04", b"PK\x05\x06") or head[257:262] == b"ustar" or compressed_magic(head):
        return True
    if head[:6] == b"\x93NUMPY":
        return b"'O'" in head or b"|O" in head or b"object" in head
    return False


def scan_zip(location: str, name: str, z: zipfile.ZipFile, depth: int, member: str) -> list[dict]:
    out = []
    legacy = model_ext(name)
    infos = z.infolist()
    if len(infos) > MAX_MEMBERS:
        out.append(not_scanned(location, f"archive has {len(infos)} members; only the first {MAX_MEMBERS} were scanned", member))
    for info in infos[:MAX_MEMBERS]:
        if info.is_dir():
            continue
        inner = f"{member}/{info.filename}" if member else info.filename
        if info.flag_bits & 0x1:
            out.append(not_scanned(location, "archive member is encrypted", inner))
            continue
        if info.file_size > MAX_DECOMPRESSED:
            try:
                with z.open(info) as f:
                    head = f.read(HEAD_BYTES)
                    out += safetensors_findings(location, f, info.file_size, head, inner, info.filename)
            except Exception:
                head = b"\x80\x05"  # unreadable: assume the worst
            if could_hold_code(info.filename, head):
                out.append(not_scanned(location, f"archive member larger than {MAX_DECOMPRESSED} bytes", inner))
            continue
        try:
            data = z.read(info)
        except Exception as exc:  # CRC mismatch, bad compression, unsupported method
            out.append(not_scanned(location, f"archive member could not be read ({type(exc).__name__})", inner))
            continue
        out += scan_bytes(location, info.filename, data, legacy or model_ext(info.filename), depth + 1, inner)
    return out


def scan_tar(location: str, name: str, t: tarfile.TarFile, depth: int, member: str) -> list[dict]:
    out = []
    legacy = model_ext(name)
    try:
        for i, info in enumerate(t):
            if i >= MAX_MEMBERS:
                out.append(not_scanned(location, f"archive has more than {MAX_MEMBERS} members; the rest were not scanned",
                                       member))
                break
            if not info.isfile():
                continue
            inner = f"{member}/{info.name}" if member else info.name
            if info.size > MAX_DECOMPRESSED:
                f = t.extractfile(info)
                head = f.read(HEAD_BYTES) if f is not None else b""
                if f is not None:
                    out += safetensors_findings(location, f, info.size, head, inner, info.name)
                if f is None or could_hold_code(info.name, head):
                    out.append(not_scanned(location, f"archive member larger than {MAX_DECOMPRESSED} bytes", inner))
                continue
            f = t.extractfile(info)  # reads bytes only; nothing is written to disk
            if f is None:
                continue
            out += scan_bytes(location, info.name, f.read(), legacy or model_ext(info.name), depth + 1, inner)
    except Exception as exc:  # truncated or corrupt: the rest of the archive is unread
        out.append(not_scanned(location, f"tar archive could not be read to the end ({type(exc).__name__})", member))
    return out


def safetensors_problem(header: bytes, buffer: int) -> tuple[str, str]:
    """What is wrong with a safetensors header, as (severity, reason): high
    with the reason the reference loader refuses it, medium with why its
    __metadata__ is unusual for weights, or ("", ""). buffer is the byte count
    after the header: every byte of it must be in exactly one tensor, so
    nothing else (a pickle, an archive) can ride along."""
    try:
        doc = json.loads(header.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return "high", "the header is not UTF-8 JSON"
    if not isinstance(doc, dict) or not header.startswith(b"{"):
        return "high", "the header is not a JSON object"
    meta = doc.pop("__metadata__", {})
    if not isinstance(meta, dict) or not all(isinstance(v, str) for v in meta.values()):
        return "high", "__metadata__ is not a map of strings"
    spans = []
    for name, t in doc.items():
        t = t if isinstance(t, dict) else {}
        shape, offsets, bits = t.get("shape"), t.get("data_offsets"), SAFETENSORS_DTYPES.get(t.get("dtype"))
        if not bits or not sizes(shape) or not sizes(offsets) or len(offsets) != 2 or offsets[0] > offsets[1]:
            return "high", f"tensor {name[:64]!r} is not a dtype, shape and data_offsets entry"
        size = bits
        for d in shape:
            size *= d
        if size % 8 or size // 8 != offsets[1] - offsets[0]:
            return "high", f"tensor {name[:64]!r}: dtype and shape do not match its byte range"
        spans.append(offsets)
    end = 0
    for begin, stop in sorted(spans):
        if begin != end:
            return "high", ("tensors overlap" if begin < end else "bytes between tensors belong to none")
        end = stop
    if end != buffer:
        return "high", ("bytes after the last tensor belong to none" if end < buffer else "a tensor ends past the file")
    budget = template_budget()
    for key, v in meta.items():
        if looks_like_pickle(v[:2].encode("latin-1", "replace"), False) or looks_like_pickle(b64_head(v), False):
            return "medium", f"__metadata__ {key[:64]!r} holds a pickle"
        if esc := template_escape(v, budget):
            return "medium", f"__metadata__ {key[:64]!r} " + (
                "holds template code longer than the read limit" if esc == TEMPLATE_UNREAD else "holds a Jinja sandbox escape")
    return "", ""


def sizes(v) -> bool:
    """Whether v is a JSON list of non-negative integers (true and false are not)."""
    return isinstance(v, list) and all(type(x) is int and x >= 0 for x in v)


def b64_head(v: str) -> bytes:
    """The first bytes of v read as base64 (standard or URL-safe), or b""."""
    try:
        return base64.b64decode(v[:8].translate(B64_URLSAFE), validate=True)
    except ValueError:
        return b""


def safetensors_findings(path: str, f, size: int, head: bytes, member: str = "", name: str = "") -> list[dict]:
    """B265: a .safetensors file, or any file whose head reads as a
    safetensors header (a length, then a JSON object with tensor keys), is
    checked as the loader would check it. Only the header is read. B377: f
    may be an archive member or a decompressed stream, named name, at
    member in the file at path."""
    n = int.from_bytes(head[:8], "little") if len(head) >= 8 else -1
    if not (name or path).lower().endswith(".safetensors") and not (
            2 <= n <= SAFETENSORS_MAX_HEADER and head[8:9] == b"{" and SAFETENSORS_KEYS.search(head, 8)):
        return []
    if n < 0 or n > SAFETENSORS_MAX_HEADER or 8 + n > size:
        severity, reason = "high", f"the header length ({max(n, 0)} bytes) is out of range"
    else:
        f.seek(8)
        severity, reason = safetensors_problem(f.read(n), size - 8 - n)
    if not severity:
        return []
    rec = {"detection_id": "CG-SC-001", "severity": severity, "location": path, "evidence": reason[:120],
           "message": SAFETENSORS_MESSAGES[severity] + (f" (in {member})" if member else "")}
    if member:
        rec["attributes"] = {"member": member}
    return [rec]


def chat_template_file(path: str) -> bool:
    """Whether a .jinja file is a chat template (B329): transformers writes
    chat_template.jinja and additional_chat_templates/*.jinja, and a .jinja
    next to tokenizer files or weights is one too."""
    low = path.lower()
    if not low.endswith(".jinja"):
        return False
    d = os.path.dirname(path)
    if os.path.basename(low) == "chat_template.jinja" or os.path.basename(d) == "additional_chat_templates":
        return True
    try:
        names = os.listdir(d or ".")
    except OSError:
        return False
    return any(x.lower() in MODEL_DIR_FILES or x.lower().endswith(MODEL_DIR_EXTENSIONS) for x in names)


def scan_file(path: str) -> list[dict]:
    try:
        st = os.lstat(path)
    except OSError:
        return []
    if not stat.S_ISREG(st.st_mode) or st.st_size == 0:
        return []
    legacy_ok = model_ext(path)
    try:
        with open(path, "rb") as f:
            head = f.read(512)
            return safetensors_findings(path, f, st.st_size, head) + scan_open_file(path, f, head, st.st_size, legacy_ok)
    except OSError as exc:
        return [not_scanned(path, f"could not be read ({exc.strerror or type(exc).__name__})")]


def scan_open_file(path: str, f, head: bytes, size: int, legacy_ok: bool) -> list[dict]:
    """scan_file's checks on an open regular file; head is its first 512 bytes."""
    # Archives are opened from disk and read member by member (each
    # bounded), so the size of the file does not matter.
    if head[:4] in (b"PK\x03\x04", b"PK\x05\x06") or (legacy_ok and zipfile.is_zipfile(path)):
        try:
            with zipfile.ZipFile(path) as z:
                return scan_zip(path, path, z, 0, "")
        except Exception as exc:
            return [not_scanned(path, f"zip archive could not be opened ({type(exc).__name__})")]
    if len(head) > 262 and head[257:262] == b"ustar":
        try:
            with tarfile.open(path) as t:
                return scan_tar(path, path, t, 0, "")
        except Exception as exc:
            return [not_scanned(path, f"tar archive could not be opened ({type(exc).__name__})")]
    is_stream = unwrap(head)[0] is not None or head[:2] == b"\x1f\x8b" or head[:3] == b"BZh" or head[:6] == b"\xfd7zXZ\x00"
    if is_stream or head[:6] == b"\x93NUMPY" or looks_like_pickle(head, legacy_ok):
        if size > MAX_BYTES:  # this path reads the whole file into memory
            return [not_scanned(path, f"larger than the {MAX_BYTES}-byte limit for content read into memory")]
        f.seek(0)
        return scan_bytes(path, path, f.read(), legacy_ok)
    if head[:8] == b"\x89HDF\r\n\x1a\n" or head[:4] == b"GGUF" or path.lower().endswith((".onnx", ".json")):
        # Any size: a Keras config padded past a cap would otherwise
        # be skipped. Large JSON without "class_name" (tokenizers)
        # costs two literal searches ("class_name", "chat_template"),
        # each about half a second per GiB.
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:  # mapped, not read: any size
            return structural(path, path, m)
    if chat_template_file(path):
        if size > MAX_TEMPLATE:
            return [not_scanned(path, f"chat template larger than the {MAX_TEMPLATE}-byte limit")]
        f.seek(0)
        esc = template_escape(f.read())
        if esc == TEMPLATE_UNREAD:
            return [not_scanned(path, "chat template " + TEMPLATE_UNREAD)]
        return [{"detection_id": "CG-SC-001", "severity": "critical", "location": path, "evidence": esc[:120],
                 "message": "chat template file " + TEMPLATE_ESCAPED}] if esc else []
    if legacy_ok and head[:1] in START_OPS:  # walked in place, so large weights cost no memory
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
            return findings_for(path, m, strict=False, named_only=True)
    return []


def scan(target: str) -> list[dict]:
    if os.path.isfile(target):
        return scan_file(target)
    out = []

    def unreadable(err: OSError) -> None:
        out.append(not_scanned(err.filename or target, f"directory could not be read ({err.strerror or type(err).__name__})"))

    for root, dirs, files in os.walk(target, onerror=unreadable):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fn in sorted(files):
            out += scan_file(os.path.join(root, fn))
    return out


def main() -> int:
    target = os.environ.get("CIGUA_TARGET") or (sys.argv[1] if len(sys.argv) > 1 else "")
    if not target:
        print("CIGUA_TARGET is not set", file=sys.stderr)
        return 2
    for f in scan(target):
        sys.stdout.write(json.dumps(f) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
