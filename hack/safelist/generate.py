#!/usr/bin/env python3
"""Makes the safe list of scikit-learn and Keras classes of the pickle scanner from pinned releases (stdlib only).

    python3 -I generate.py build WORKDIR [--scanner PATH] [--records DIR]   # install, probe, read, write records and blocks
    python3 -I generate.py read --probed DIR --root PKG:VERSION:DIR ... --sdist PKG:VERSION:FILE ... [--records DIR]
    python3 -I generate.py build --records DIR [--scanner PATH]             # offline: the blocks from the records
    python3 -I generate.py check [PATH] [--records DIR]                     # offline: the blocks are what the records make
    python3 -I generate.py probe PACKAGE                                    # internal: run by the python of one release

`build WORKDIR` installs each pinned release of RELEASES into its own throwaway uv environment under WORKDIR, runs `probe`
with that environment's python (never loading a model: it imports the library's own modules and lists their classes with
`inspect`), then reads the source files of the release as text (the reader below: syntax trees and Cython text, nothing
imported or run) and writes the records under hack/safelist/records (RECORDS_DIR): for each release, its wheel and the
SHA-256 of the wheel's RECORD, and for each class its name, its constructor's parameters and, for a module that is read,
what its own hooks use of HOOK_NAMES and what each method a load runs reaches of the screen, or why it could not be read.
Names only: no source is kept. The blocks of plugins/pickle-scanner/scanner.py, and the tables of what was left out and
why (`<package>-left-out.tsv`), are then made from the records alone, so `build --records DIR` makes them again byte for
byte with nothing installed, and `check` (no network) says whether the blocks, their headers and the tables are what the
committed records make. `read` makes the records from an earlier probe's output (`<package>-records.json`) and the
unpacked package directory of each release (a wheel in uv's cache, or an sdist), when nothing may be installed.

A release whose wheel holds its Cython modules compiled, with no .pyx (scikit-learn 1.0.2 to 1.4.2), is read with the
source of its sdist, which RELEASES pins by file name and SHA-256 (`--sdist`; `build` downloads it from PyPI): the
tarball is unpacked, files and directories only, into a new directory that is removed afterwards, its PKG-INFO must be
of the release and every .py of the wheel must be the same bytes in it, and only the .pyx or .pyx.tp of a module that
the wheel holds compiled alone is taken from it. The release's line in the records names the sdist and its SHA-256, and
`check` fails when they are not the pinned ones.

What goes in, and what stays out:

* Classes only, by the exact module a pickle names (`cls.__module__`, which for a Cython type of a meson build is `_loss`,
  not `sklearn._loss._loss`, and is found by the file of that module lying under the package) and the exact qualified
  name (`Outer.Inner`). Never a function, never a method (`Class.method` is a different name), never a package prefix.
* Cython's `__pyx_unpickle_<Class>` helpers only where `<Class>` is a class of the same module as the helper
  (`__pyx_unpickle_Enum`, which names no class of its module, stays out).
* Keras: only the modules of RELEASES that hold what is pickled (`keras.src.legacy.preprocessing`, `keras.src.metrics`,
  `keras.src.callbacks`). Layers, models, saving and serialization code (`from_config` and `deserialize_keras_object`
  import a module by name) are not in the list.
* A class whose constructor takes code, a module name, an import path or a function (a parameter of one of CODE_PARAMS,
  except `score_func` of the seven feature selectors, ALLOWED_PARAMS),
  or whose own `__reduce__`, `__setstate__` or `__new__` uses what imports or runs by name (HOOK_NAMES), or that
  EXCLUDED names after its source was read, stays out.
* So does a class of which a load runs something that acts: REDUCE runs the constructor (`__new__`, `__init__`, Cython's
  `__cinit__`), BUILD runs `__setstate__` or `__setattr__`, and the other methods of LOAD_METHODS run on the object a
  load makes. Each of them that the class or a base of it in the package defines is read with what it reaches in the
  package, and the class stays out when that reaches a name of ACT_PREFIXES or ACT_ATTRIBUTES or a mark of MARKS (a file,
  a directory, a thread, a process, a socket, a URL, a library, an import by name, a change of what is global).
* And so does a class that cannot be read in every pinned release that defines it: a Cython type with no .pyx in the
  wheel or the pinned sdist, a class whose methods a load runs reach such a module or a name the source
  does not hold, a base outside the package that is not in INERT_BASES, a reach wider than MAX_REACH. Failing closed is
  the rule; every exclusion has its reason in the left-out table.

* The test, example and vendored modules of a package are not read (SKIP_MODULES), nor `sklearn.datasets`, which the
  scanner denies as a whole.

A second block holds the few module-level functions that the pickles of ordinary estimators name (FUNCTIONS: the score
functions of the feature selectors, the single-run function of k-means, `numpy.mean`, the `newObj` helper of the trees
and metrics). They were collected by pickling the estimators of every release and reading each pickle with an unpickler
that returns stubs, and each was read by hand; the generator checks that the release holds each as a function of its own
module and that its source uses nothing of FUNCTION_SCREEN. A function is "ref" (a pickle only names it; the scanner
reports a call) or "new" (a pickle calls it with one class). No other function is listed, and no function of numpy or
scipy but `numpy.mean`.
"""

from __future__ import annotations

import ast
import builtins
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

BEGIN = "# BEGIN GENERATED SAFE CLASSES (hack/safelist/generate.py)"
END = "# END GENERATED SAFE CLASSES"

# What is installed: the pinned releases, the python of the environment and what the library needs to import. Several
# minors, because a class moves between them (sklearn.compose._column_transformer._RemainderColsList is new in 1.4;
# _loss.CyHalfBinomialLoss is `sklearn._loss._loss` in 1.3 and `_loss` in 1.5).
_OLD = ("numpy==1.26.4", "scipy==1.11.4")
RELEASES = {
    "sklearn": {"dist": "scikit-learn", "python": "3.12", "env": {},
                "versions": ["1.0.2", "1.1.3", "1.2.2", "1.3.2", "1.4.2", "1.5.2", "1.6.1", "1.7.2", "1.8.0", "1.9.1", "1.10.0"],
                # a release from before Python 3.12 is installed with the python, numpy and scipy of its own time
                "old": {"1.0.2": ("3.10", _OLD), "1.1.3": ("3.10", _OLD), "1.2.2": ("3.10", _OLD)},
                # the wheels of these releases hold their Cython modules compiled, with no .pyx: the source of those
                # modules is read from the release's sdist, by its file name and PyPI's SHA-256 (sdist_source)
                "sdists": {"1.0.2": ("scikit-learn-1.0.2.tar.gz",
                                     "b5870959a5484b614f26d31ca4c17524b1b0317522199dc985c3b4256e030767"),
                           "1.1.3": ("scikit-learn-1.1.3.tar.gz",
                                     "bef51978a51ec19977700fe7b86aecea49c825884f3811756b74a3b152bb4e35"),
                           "1.2.2": ("scikit-learn-1.2.2.tar.gz",
                                     "8429aea30ec24e7a8c7ed8a3fa6213adf3814a6efbea09e16e0a0c71e1a1a3d7"),
                           "1.3.2": ("scikit-learn-1.3.2.tar.gz",
                                     "a2f54c76accc15a34bfb9066e6c7a56c1e7235dda5762b990792330b52ccfb05"),
                           "1.4.2": ("scikit-learn-1.4.2.tar.gz",
                                     "daa1c471d95bad080c6e44b4946c9390a4842adc3082572c20e4f8884e39e959")}},
    # the numpy backend of Keras imports jax and scipy, so a release of Keras is installed with them
    "keras": {"dist": "keras", "python": "3.12", "env": {"KERAS_BACKEND": "numpy"}, "extras": ["scipy", "jax"],
              "versions": ["3.5.0", "3.8.0", "3.10.0", "3.12.4", "3.14.1", "3.16.0"]},
}
# Keras: the modules a pickle of a preprocessing object, a metric or a callback can name; layers, models and saving code
# are not among them. A package with no entry takes every module not skipped.
ONLY_MODULES = {"keras": ("keras.src.legacy.preprocessing", "keras.src.metrics", "keras.src.callbacks")}
# Modules that are not read, by a dotted part of their name, and a module whose last part is `x_test` or `test_x`.
SKIP_MODULES = {"tests", "test", "testing", "_testing", "_mocking", "conftest", "externals", "datasets", "estimator_checks",
                "_build_utils", "__check_build", "experimental", "__main__"}
# A parameter of a constructor with one of these names, or that starts with one of the prefixes, takes code, a module or a
# function (`on_epoch_end` of LambdaCallback).
CODE_PARAMS = {"func", "inverse_func", "fn", "function", "callable", "code", "module", "module_name", "import_path",
               "entry_point", "score_func", "loss_fn", "schedule", "preprocessing_function"}
CODE_PREFIXES = ("on_",)
# A name that the `__reduce__`, `__setstate__` or `__new__` of the class itself must not use: it imports or runs by name,
# or unpickles. Read in the syntax tree of the hook, so a word in a comment or a docstring is not one.
HOOK_NAMES = {"eval", "exec", "compile", "__import__", "import_module", "importlib", "getattr", "setattr", "globals",
              "locals", "pickle", "loads", "load", "subprocess", "system", "popen", "open", "run_path", "run_module"}
HOOKS = ("__reduce__", "__reduce_ex__", "__setstate__", "__new__", "__getnewargs__", "__getnewargs_ex__")
MAX_DEPTH = 3  # classes inside classes

# Classes that take a function parameter of CODE_PARAMS and are kept for it: the feature selectors store `score_func` in
# `__init__`, which a REDUCE of the class runs and which the screen of LOAD_METHODS reads like any other (it only stores
# the value); BUILD restores the state without it, and what the state names is judged by its own name (the score functions
# of FUNCTIONS pass, any other global is reported). Only the parameters named here; a class with another code parameter, a
# hook that runs things, a load method that reaches the screen or an `EXCLUDED` entry is still left out.
_SELECTION = "sklearn.feature_selection._univariate_selection."
ALLOWED_PARAMS: "dict[str, tuple[tuple[str, ...], str]]" = {
    _SELECTION + name: (("score_func",), "its __init__ only stores the score function; the state's global is judged by its own name")
    for name in ("SelectKBest", "SelectPercentile", "SelectFpr", "SelectFdr", "SelectFwe", "GenericUnivariateSelect", "_BaseFilter")}

# Classes left out after their source was read by hand, with the reason. The reader's own exclusions (what a load runs
# acts, or cannot be read) are in the records and the left-out tables, and are made again from them.
EXCLUDED: "dict[str, str]" = {}

FUNCTIONS_BEGIN = "# BEGIN GENERATED SAFE FUNCTIONS (hack/safelist/generate.py)"
FUNCTIONS_END = "# END GENERATED SAFE FUNCTIONS"
# The module-level functions that the pickles of ordinary estimators of the releases name (collected by pickling them,
# default and fitted, and by reading each pickle with an unpickler that returns stubs, so nothing of the library runs),
# each read by hand in the source of the oldest and the newest release. name -> (the package whose environment finds it,
# how a pickle uses it, why it is safe to name). "ref": the pickle only names it, as a value in an estimator's attributes
# (a score function, the single-run function of k-means); the scanner reports a call of it, so no source can be run
# through it. "new": a pickle calls it, with exactly one class (a helper that makes an instance without its constructor,
# `obj.__new__(obj)`); the scanner reports a call with anything else, and the class is judged by its own name.
FUNCTIONS: "dict[str, tuple[str, str, str]]" = {
    "sklearn.cluster._kmeans._kmeans_single_lloyd": (
        "sklearn", "ref", "numerical loop of k-means over arrays, kept by BisectingKMeans as the function it runs"),
    "sklearn.cluster._kmeans._kmeans_single_elkan": (
        "sklearn", "ref", "the same for algorithm='elkan'"),
    "sklearn.feature_selection._univariate_selection.f_classif": (
        "sklearn", "ref", "score function of SelectKBest and the other selectors: statistics over X and y"),
    "sklearn.feature_selection._univariate_selection.f_regression": ("sklearn", "ref", "score function, as f_classif"),
    "sklearn.feature_selection._univariate_selection.chi2": ("sklearn", "ref", "score function, as f_classif"),
    "sklearn.feature_selection._univariate_selection.r_regression": ("sklearn", "ref", "score function, as f_classif"),
    "sklearn.feature_selection._mutual_info.mutual_info_classif": (
        "sklearn", "ref", "score function, as f_classif (neighbour counts over X and y)"),
    "sklearn.feature_selection._mutual_info.mutual_info_regression": ("sklearn", "ref", "score function, as above"),
    "numpy.mean": ("sklearn", "ref", "default pooling_func of FeatureAgglomeration, kept as a value"),
    "sklearn.neighbors._kd_tree.newObj": (
        "sklearn", "new", "`def newObj(obj): return obj.__new__(obj)`, which KDTree.__reduce__ returns with its own class"),
    "sklearn.neighbors._ball_tree.newObj": ("sklearn", "new", "the same for BallTree"),
    "sklearn.metrics._dist_metrics.newObj": ("sklearn", "new", "the same for the distance metrics (`self.__class__`)"),
}
# Names that the source of a listed function must not use (it would import, run, open, write or reach the network).
FUNCTION_SCREEN = HOOK_NAMES | {"os", "socket", "urlopen", "urlretrieve", "shutil", "requests", "urllib", "http", "Popen",
                                "check_output", "remove", "unlink", "rmtree", "write_text", "write_bytes"}


def probe(package: str) -> list[dict]:
    """Every class that the modules of package define, as a pickle names it, and the helpers Cython writes for them.
    Run by the python of one release; imports the library's modules and reads them with inspect, loads no model."""
    import importlib
    import inspect
    import pkgutil

    root = importlib.import_module(package)
    base = os.path.dirname(os.path.realpath(root.__file__))
    found = {package: root}
    for info in pkgutil.walk_packages(root.__path__, package + ".", onerror=lambda name: None):
        if SKIP_MODULES & set(info.name.split(".")):
            continue
        try:
            found[info.name] = importlib.import_module(info.name)
        except BaseException:  # noqa: BLE001 - a module that does not import here (a missing extra) is not read
            pass

    def ours(modname: str) -> bool:
        mod = sys.modules.get(modname)
        path = getattr(mod, "__file__", None)
        return bool(path) and os.path.realpath(path).startswith(base + os.sep)

    def hook(cls, name: str) -> dict:
        """Where a hook of the class itself is defined and its source, when it has one (Cython's and the generated ones
        have none)."""
        fn = getattr(cls.__dict__.get(name), "__func__", cls.__dict__.get(name))
        try:
            src = inspect.getsource(fn)
        except (OSError, TypeError):
            src = ""
        return {"module": getattr(fn, "__module__", None), "source": src[:12000]}

    seen, out = set(), [{"kind": "root", "path": base}]

    def take(cls, depth: int) -> None:
        modname, qual = getattr(cls, "__module__", None), getattr(cls, "__qualname__", None)
        if not (isinstance(modname, str) and isinstance(qual, str)) or "<locals>" in qual or (modname, qual) in seen:
            return
        seen.add((modname, qual))
        if not ours(modname):
            return
        target = sys.modules[modname]
        try:
            for part in qual.split("."):
                target = getattr(target, part)
        except AttributeError:
            return
        if target is not cls:
            return
        try:
            params = [p for p in inspect.signature(cls.__init__).parameters if p != "self"]
        except (TypeError, ValueError):
            params = []
        out.append({"kind": "class", "module": modname, "name": qual, "params": params,
                    "hooks": {h: hook(cls, h) for h in HOOKS if h in cls.__dict__}})
        if depth < MAX_DEPTH:
            for inner in list(vars(cls).values()):
                if inspect.isclass(inner):
                    take(inner, depth + 1)

    for modname, mod in sorted(found.items()):
        for name, obj in sorted(vars(mod).items()):
            if inspect.isclass(obj):
                take(obj, 0)
            elif callable(obj) and name.startswith("__pyx_unpickle_"):
                cls = getattr(mod, name[len("__pyx_unpickle_"):], None)
                home = getattr(obj, "__module__", None)
                out.append({"kind": "helper", "module": home, "name": name, "of": name[len("__pyx_unpickle_"):],
                            "class_module": getattr(cls, "__module__", None) if inspect.isclass(cls) else None})
    for full, (home_package, _mode, _why) in sorted(FUNCTIONS.items()):
        if home_package != package:
            continue
        module, _, name = full.rpartition(".")
        rec = {"kind": "function", "module": module, "name": name, "found": False}
        try:
            obj = getattr(importlib.import_module(module), name)
            rec.update(found=True, is_class=inspect.isclass(obj), is_callable=callable(obj),
                       home=getattr(obj, "__module__", None))
            try:
                rec["used"] = sorted(names_used(inspect.getsource(obj)) or ())
                rec["has_source"] = True
            except (OSError, TypeError):
                rec["has_source"] = False
        except Exception:  # noqa: BLE001 - not in this release
            pass
        out.append(rec)
    return out


def module_allowed(package: str, module: str) -> bool:
    """Whether the classes of module are read, by the rules above."""
    parts = module.split(".")
    if SKIP_MODULES & set(parts) or parts[-1].endswith("_test") or parts[-1].startswith("test_"):
        return False
    only = ONLY_MODULES.get(package)
    return not only or any(module == m or module.startswith(m + ".") for m in only)


def judge(package: str, rec: dict) -> str:
    """"" when the record is a name to keep, else the reason it is left out."""
    module, name = rec["module"], rec["name"]
    if rec["kind"] == "function":
        return judge_function(rec)
    if not isinstance(module, str) or not module_allowed(package, module):
        return "module not read"
    full = f"{module}.{name}"
    if full in EXCLUDED:
        return EXCLUDED[full]
    if rec["kind"] == "helper":
        return "" if rec["class_module"] == module else f"names no class of its module ({rec['of']})"
    allowed = ALLOWED_PARAMS.get(full, ((), ""))[0]
    bad = sorted(p for p in rec["params"] if (p in CODE_PARAMS or p.startswith(CODE_PREFIXES)) and p not in allowed)
    if bad:
        return "constructor takes " + ", ".join(bad)
    for hook, used in (rec["own"] if "own" in rec else own_hooks(package, rec)).items():
        if used is None:
            return f"{hook} could not be parsed"
        if set(used) & HOOK_NAMES:
            return f"{hook} uses {', '.join(sorted(set(used) & HOOK_NAMES))}"
    if rec.get("unread"):
        return f"not read: {rec['unread']}"
    if "load" not in rec:
        return "not read: the source of the release was not read"
    for method, hits in rec["load"].items():
        if hits:
            return f"{method} reaches {', '.join(hits)}"
    return ""


def own_hooks(package: str, rec: dict) -> "dict[str, list[str] | None]":
    """{hook: the names of HOOK_NAMES that its source uses, or None when it does not parse} for each hook of HOOKS that
    the class itself defines in the library's own code with a source (the standard library's, an enum's `__new__`, and
    Cython's, which have none, are read by the screen of LOAD_METHODS instead)."""
    out: "dict[str, list[str] | None]" = {}
    for hook, found in rec.get("hooks", {}).items():
        if not own(package, found["module"]) or not found["source"]:
            continue
        used = names_used(found["source"])
        out[hook] = None if used is None else sorted(used & HOOK_NAMES)
    return out


def judge_function(rec: dict) -> str:
    """"" when the release holds the function and its source uses nothing of FUNCTION_SCREEN, "absent" when the release
    lacks it, else the reason it is left out."""
    if not rec["found"]:
        return "absent"
    if rec["is_class"] or not rec["is_callable"]:
        return "is a class or not a function"
    if rec["home"] != rec["module"]:
        return f"is defined in {rec['home']}"
    used = set(rec.get("used", ())) & FUNCTION_SCREEN
    return f"its source uses {', '.join(sorted(used))}" if used else ""


def own(package: str, module: "str | None") -> bool:
    """Whether a hook lies in the library's own code and not in the standard library (an enum's `__new__`)."""
    return isinstance(module, str) and module.split(".")[0] not in sys.stdlib_module_names


def names_used(source: str) -> "set[str] | None":
    """The names and attributes that a function's code uses, from its syntax tree; None when it does not parse."""
    import textwrap
    try:
        tree = ast.parse(textwrap.dedent(source))
    except SyntaxError:
        return None
    used: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            used.add(node.id)
        elif isinstance(node, ast.Attribute):
            used.add(node.attr)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            used |= {a.name.split(".")[0] for a in node.names} | {a.name for a in node.names}
            used |= {node.module.split(".")[0]} if isinstance(node, ast.ImportFrom) and node.module else set()
    return used


# ---- What a load runs, read in the source of a release: text and syntax trees, never imported and never run ----
#
# A pickle that names a class can make an object of it three ways: REDUCE calls the class (`__new__`, `__init__`, a
# Cython `__cinit__`, a dataclass's `__post_init__`), NEWOBJ calls `__new__` (and Cython's `__cinit__`), and BUILD looks
# up `__setstate__` (through `__getattr__` when there is none) and calls it, or sets the attributes (`__setattr__`).
# SETITEMS and APPENDS call `__setitem__`, `append` and `extend` of the object, a key of a dict is hashed and compared,
# and the object is freed (`__del__`, `__dealloc__`). Each of these that the class or a base of it in the package defines
# is read, and so is what it reaches in the package: the methods of the class it calls, the functions it calls, the
# classes it makes (their constructors) and the methods of an object a module makes at import, in any module of the
# package, by the names that the module and the method import. What it reaches outside the package is screened by its
# name against ACT_PREFIXES; a base outside the package that is not inert, a class with no source in the release (a
# Cython type with no .pyx in the wheel or its pinned sdist) and a reach too wide to read are each a reason to leave the class out.
LOAD_METHODS = ("__new__", "__init__", "__cinit__", "__post_init__", "__setstate__", "__setstate_cython__", "__setattr__",
                "__getattr__", "__getattribute__", "__setitem__", "append", "extend", "__hash__", "__eq__", "__del__",
                "__dealloc__")
MAKE_METHODS = ("__new__", "__init__", "__cinit__", "__post_init__")  # what making an object of a class runs
# What a method that a load runs must not reach, by the qualified name it reaches (a prefix): it opens, writes, lists or
# deletes a file or a directory, starts a thread or a process, opens a socket or a URL, loads a library, imports or runs
# code by name, unpickles, or changes the process (its signals, its exit, its import path, joblib's backend).
ACT_PREFIXES = (
    "builtins.open", "builtins.eval", "builtins.exec", "builtins.compile", "builtins.__import__", "builtins.breakpoint",
    "builtins.input", "builtins.globals", "builtins.exit", "builtins.quit",
    "io.open", "io.FileIO", "_io.", "codecs.open", "gzip.", "bz2.", "lzma.", "zipfile.", "tarfile.", "shelve.", "dbm.",
    "sqlite3.", "mmap.", "fileinput.", "shutil.", "tempfile.", "glob.",
    "os.system", "os.popen", "os.exec", "os.spawn", "os.posix_spawn", "os.fork", "os.kill", "os.remove", "os.unlink",
    "os.rmdir", "os.removedirs", "os.rename", "os.renames", "os.replace", "os.makedirs", "os.mkdir", "os.mkfifo", "os.mknod",
    "os.listdir", "os.scandir", "os.walk", "os.fwalk", "os.chdir", "os.chmod", "os.chown", "os.lchown", "os.link",
    "os.symlink", "os.truncate", "os.ftruncate", "os.open", "os.fdopen", "os.write", "os.putenv", "os.unsetenv",
    "os.startfile", "os.add_dll_directory", "os.environ.update", "os.environ.setdefault", "os.environ.pop",
    "os.environ.clear", "os.environ.__setitem__",
    "subprocess.", "multiprocessing.", "concurrent.futures.", "threading.Thread", "threading.Timer", "_thread.",
    "asyncio.", "signal.", "atexit.", "weakref.finalize", "sys.settrace", "sys.setprofile", "sys.addaudithook", "sys.exit",
    "sys.path.", "sys.modules.", "sys.meta_path", "sys.path_hooks",
    "socket.", "socketserver.", "ssl.", "http.", "urllib.", "requests.", "httpx.", "aiohttp.", "ftplib.", "smtplib.",
    "poplib.", "imaplib.", "telnetlib.", "xmlrpc.", "webbrowser.", "selectors.",
    "ctypes.", "_ctypes.", "cffi.", "importlib.", "runpy.", "pkgutil.", "imp.", "zipimport.", "pickle.", "_pickle.",
    "marshal.", "cloudpickle.", "dill.", "code.", "codeop.", "pdb.",
    "joblib.load", "joblib.dump", "joblib.parallel_backend", "joblib.parallel_config", "joblib.register_parallel_backend",
    "joblib.Parallel", "joblib.Memory", "joblib.register_store_backend", "joblib.numpy_pickle", "joblib.externals.",
    "joblib.pool", "joblib.executor",
    "logging.FileHandler", "logging.handlers.", "logging.config.", "logging.basicConfig",
    "numpy.load", "numpy.save", "numpy.memmap", "numpy.fromfile", "numpy.loadtxt", "numpy.genfromtxt", "numpy.savetxt",
    "numpy.lib.format.open_memmap", "numpy.ctypeslib.", "numpy.DataSource", "numpy.lib.npyio.", "scipy.io.",
    "pandas.read_", "pandas.io.", "h5py.", "PIL.", "pydot.", "graphviz.", "tensorflow.io.", "tensorflow.summary.",
    "tensorflow.saved_model.", "tensorflow.keras.models.load_model", "tensorflow.compat.v1.gfile", "tensorflow.gfile",
    "torch.load", "torch.save", "torch.hub.", "torch.distributed.", "torch.multiprocessing.", "jax.distributed.",
    "orbax.", "libc.stdio.", "libc.stdlib.system", "posix.",
)
# A method of an object the reader cannot follow that only a path or a file has (`Path(p).mkdir()`).
ACT_ATTRIBUTES = frozenset({"mkdir", "makedirs", "rmtree", "unlink", "rmdir", "touch", "write_text", "write_bytes",
                            "symlink_to", "hardlink_to", "iterdir", "rglob", "listdir", "scandir", "urlopen", "urlretrieve"})
# What the reader sees in the code itself: a `global` statement, an assignment to an attribute of something a module
# imports (a module, a class), to `sys.modules` or to `os.environ`.
MARKS = ("<global>", "<module-attr>", "<environ>")
# Bases outside the package whose methods do nothing at load beyond storing values: a base not here and not in the
# package leaves the class out.
INERT_BASES = frozenset(
    {f"builtins.{n}" for n in ("object", "dict", "list", "tuple", "set", "frozenset", "str", "int", "float", "bytes",
                                "type", "property", "BaseException", "Exception", "ArithmeticError", "AttributeError",
                                "IndexError", "KeyError", "LookupError", "NotImplementedError", "RuntimeError",
                                "TypeError", "ValueError", "OSError", "Warning", "UserWarning", "DeprecationWarning",
                                "FutureWarning", "RuntimeWarning", "ImportWarning", "PendingDeprecationWarning")}
    | {"abc.ABC", "abc.ABCMeta", "enum.Enum", "enum.IntEnum", "enum.Flag", "enum.IntFlag", "enum.StrEnum", "enum.EnumMeta",
       "enum.EnumType", "typing.NamedTuple", "typing.Generic", "typing.Protocol", "typing.TypedDict",
       "typing_extensions.Protocol", "typing_extensions.TypedDict", "collections.namedtuple", "collections.UserList",
       "collections.UserDict", "collections.OrderedDict", "collections.defaultdict", "collections.Counter",
       "numbers.Number", "numbers.Integral",
       "numbers.Real", "numbers.Complex", "numbers.Rational", "dataclasses.make_dataclass"}
    | {f"collections.abc.{n}" for n in ("Mapping", "MutableMapping", "Sequence", "MutableSequence", "Set", "MutableSet",
                                         "Iterable", "Iterator", "Container", "Sized", "Callable", "Hashable", "Collection")})
# A module-level `Name = factory(...)` that makes a class of the standard library's own (no method of the package).
CLASS_FACTORIES = frozenset({"collections.namedtuple", "typing.NamedTuple", "typing.TypedDict", "enum.Enum",
                             "enum.IntEnum", "enum.Flag", "enum.IntFlag", "enum.StrEnum", "dataclasses.make_dataclass"})
MAX_REACH = 6000  # the functions one class may reach before the reach is called too wide to read
SOURCE_SUFFIXES = (".py", ".pyx", ".pyx.tp")  # in this order: what a template made, when the wheel has it, before it
_BUILTINS = frozenset(dir(builtins))


def act_hits(qualified: "set[str]", attrs: "set[str]", marks: "set[str]") -> "set[str]":
    """The names of ACT_PREFIXES and ACT_ATTRIBUTES, and the marks, in what a method reached."""
    return ({q for q in qualified if q.startswith(ACT_PREFIXES)} | {"." + a for a in attrs & ACT_ATTRIBUTES}
            | (marks & set(MARKS)))


class Unit:
    """A function or a method: the dotted names it refers to (resolved by the reader), the attributes it uses, its marks
    and its own imports."""

    def __init__(self, mod: "Mod", cls: "Cls | None", key: str):
        self.mod, self.cls, self.key = mod, cls, key
        self.refs: "set[str]" = set()
        self.attrs: "set[str]" = set()
        self.marks: "set[str]" = set()
        self.imports: "dict[str, str]" = {}


class Cls:
    """A class of the source: its module, qualified name, bases (dotted, as written), methods and nested classes."""

    def __init__(self, mod: "Mod", qual: str, bases: "list[str]"):
        self.mod, self.qual, self.bases = mod, qual, bases
        self.methods: "dict[str, Unit]" = {}
        self.nested: "dict[str, Cls]" = {}
        self.pattern: "re.Pattern | None" = None  # a class of a Tempita template: the names it makes


class Mod:
    """A module of the source: what it defines and imports at its top level."""

    def __init__(self, name: str, path: str, is_pkg: bool):
        self.name, self.path, self.is_pkg = name, path, is_pkg
        self.funcs: "dict[str, Unit]" = {}
        self.classes: "dict[str, Cls]" = {}
        self.assigns: "dict[str, tuple[Unit, str, str]]" = {}  # name -> (the value's refs, what it calls, what it aliases)
        self.imports: "dict[str, str]" = {}
        self.stars: "list[str]" = []
        self.declared: "set[str]" = set()  # names a Cython .pxd declares with no code: types, constants, members
        self.error = ""
        self.cython = False


def _absolute(mod: "Mod", module: "str | None", level: int) -> str:
    """The absolute name of `from <level dots><module> import`, from inside mod."""
    if not level:
        return module or ""
    parts = mod.name.split(".")
    base = parts if mod.is_pkg else parts[:-1]
    if level - 1 >= len(base):  # above the top of the package: nothing the release holds
        return "<outside the package>"
    base = base[:len(base) - (level - 1)] if level > 1 else base
    return ".".join(base + ([module] if module else []))


def _walk(node: ast.AST):
    """ast.walk without annotations: a type named in an annotation is not run."""
    todo = [node]
    while todo:
        n = todo.pop()
        yield n
        for field, value in ast.iter_fields(n):
            if field in ("annotation", "returns", "type_comment"):
                continue
            if isinstance(value, list):
                todo.extend(v for v in value if isinstance(v, ast.AST))
            elif isinstance(value, ast.AST):
                todo.append(value)


def _chain(node: ast.AST) -> "str | None":
    """`a.b.c` for a Name or an Attribute of one, `super.m` for `super().m`, else None."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        return ".".join([node.id] + parts[::-1])
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "super" and parts:
        return ".".join(["super"] + parts[::-1])
    return None


def _imports_of(mod: "Mod", node: ast.AST, into: "dict[str, str]", stars: "list[str]") -> None:
    if isinstance(node, ast.Import):
        for a in node.names:
            into[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
    elif isinstance(node, ast.ImportFrom):
        base = _absolute(mod, node.module, node.level)
        for a in node.names:
            if a.name == "*":
                stars.append(base)
            else:
                into[a.asname or a.name] = f"{base}.{a.name}" if base else a.name


def _py_unit(mod: "Mod", cls: "Cls | None", fn: ast.AST, key: str) -> Unit:
    """The refs, attributes and marks of a function (or of a value of a class or a module), from its syntax tree."""
    unit = Unit(mod, cls, key)
    stars: "list[str]" = []
    declared: "set[str]" = set()
    params: "list[str]" = []
    if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
        a = fn.args
        params = [p.arg for p in a.posonlyargs + a.args + a.kwonlyargs] + [p.arg for p in (a.vararg, a.kwarg) if p]
    for n in _walk(fn):
        if isinstance(n, (ast.Import, ast.ImportFrom)):
            _imports_of(mod, n, unit.imports, stars)
        elif isinstance(n, (ast.Global, ast.Nonlocal)):
            declared |= set(n.names)
            if isinstance(n, ast.Global):
                unit.marks.add("<global>")
    me = params[0] if params and cls is not None else None
    local = set(params) - {me} if me else set(params)
    for n in _walk(fn):
        if isinstance(n, ast.Name) and isinstance(n.ctx, (ast.Store, ast.Del)):
            local.add(n.id)
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n is not fn:
            local.add(n.name)
        elif isinstance(n, ast.arg) and n.arg != me:
            local.add(n.arg)
        elif isinstance(n, ast.ExceptHandler) and n.name:
            local.add(n.name)
    local -= declared
    module_like = set(mod.imports) | set(unit.imports)

    def ref(text: str) -> None:
        head = text.split(".")[0]
        if me and head == me:
            unit.refs.add("self" + text[len(me):])
        elif head not in local or head in unit.imports:
            unit.refs.add(text)

    for n in _walk(fn):
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load):
            ref(n.id)
        elif isinstance(n, ast.Attribute):
            unit.attrs.add(n.attr)
            text = _chain(n)
            if text:
                ref(text)
        elif isinstance(n, (ast.Assign, ast.AugAssign, ast.AnnAssign, ast.Delete)):
            targets = n.targets if isinstance(n, (ast.Assign, ast.Delete)) else [n.target]
            for t in targets:
                for s in _walk(t):
                    if isinstance(s, ast.Attribute) and isinstance(s.value, ast.Name) and s.value.id in module_like \
                            and s.value.id not in local:
                        unit.marks.add("<module-attr>")
                    if isinstance(s, ast.Subscript):
                        base = _chain(s.value) or ""
                        if base.endswith("environ"):
                            unit.marks.add("<environ>")
                        elif base.endswith("modules"):
                            unit.marks.add("<module-attr>")
        elif isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id in ("setattr", "delattr") and n.args:
            first = n.args[0]
            if isinstance(first, ast.Name) and first.id in module_like and first.id not in local:
                unit.marks.add("<module-attr>")
    unit.refs |= {f"{s}.*" for s in stars}
    return unit


def _py_body(body: list):
    """The statements of a body and of the `if`, `try` and `with` blocks in it (not of functions or classes)."""
    for node in body:
        yield node
        if isinstance(node, (ast.If, ast.Try, ast.With)) or type(node).__name__ == "TryStar":
            for part in ("body", "orelse", "finalbody"):
                yield from _py_body(getattr(node, part, []))
            for handler in getattr(node, "handlers", []):
                yield from _py_body(handler.body)


def _py_class(mod: "Mod", node: ast.ClassDef, prefix: str) -> Cls:
    bases = []
    for b in node.bases:
        b = b.value if isinstance(b, ast.Subscript) else b
        if isinstance(b, ast.Call) and _chain(b.func):
            bases.append("<call>" + _chain(b.func))  # `class X(namedtuple(...))`: the factory is the base
        else:
            bases.append(_chain(b) or "<base that is not a name>")
    bases += [c for k in node.keywords if k.arg == "metaclass" for c in [_chain(k.value) or "<metaclass>"]]
    cls = Cls(mod, prefix + node.name, bases)
    for item in _py_body(node.body):
        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
            cls.methods[item.name] = _py_unit(mod, cls, item, f"{mod.name}.{cls.qual}.{item.name}")
        elif isinstance(item, ast.ClassDef):
            cls.nested[item.name] = _py_class(mod, item, cls.qual + ".")
        elif isinstance(item, (ast.Assign, ast.AnnAssign)) and item.value is not None:
            for t in item.targets if isinstance(item, ast.Assign) else [item.target]:
                if isinstance(t, ast.Name) and t.id not in cls.methods:
                    cls.methods[t.id] = _py_unit(mod, cls, item.value, f"{mod.name}.{cls.qual}.{t.id}")
    return cls


def _py_mod(mod: "Mod", text: str) -> None:
    import warnings
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")  # an escape in a docstring is the compiler's warning, not a fault
            tree = ast.parse(text)
    except (SyntaxError, ValueError) as e:
        mod.error = f"does not parse ({e.__class__.__name__})"
        return
    for node in _py_body(tree.body):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            _imports_of(mod, node, mod.imports, mod.stars)
    for node in _py_body(tree.body):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            mod.funcs[node.name] = _py_unit(mod, None, node, f"{mod.name}.{node.name}")
        elif isinstance(node, ast.ClassDef):
            mod.classes[node.name] = _py_class(mod, node, "")
        elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            calls = _chain(node.value.func) or "" if isinstance(node.value, ast.Call) else ""
            alias = _chain(node.value) or "" if isinstance(node.value, (ast.Name, ast.Attribute)) else ""
            for t in targets:
                if isinstance(t, ast.Name):
                    mod.assigns[t.id] = (_py_unit(mod, None, node.value, f"{mod.name}.{t.id}"), calls, alias)


# Cython, read as text: strings and comments cut out, Tempita's `{{...}}` made a wildcard, blocks found by indentation.
_STR_OR_COMMENT = re.compile(r'''[rbfuRBFU]{0,2}("""|\'\'\')[\s\S]*?\1|[rbfuRBFU]{0,2}"(?:\\.|[^"\\\n])*"'''
                             r'''|[rbfuRBFU]{0,2}\'(?:\\.|[^\'\\\n])*\'|(#[^\n]*)''')
_PYX_CLASS = re.compile(r"^(\s*)(?:cdef\s+|cpdef\s+)?(?:(?:public|final|api|readonly|packed)\s+)*class\s+([\w{}]+)\s*"
                        r"(?:\[[^\]]*\]\s*)?(?:\(([^)]*)\))?\s*:")
_PYX_DEF = re.compile(r"^(\s*)(?:async\s+)?(?:cdef|cpdef|def)\s+(?:(?:inline|public|api|nogil)\s+)*(?:\([^)]*\)\s*)?"
                      r"(?:[\w.\[\]*,]+\s+)*?(\w+)\s*\(")
_PYX_IMPORT = re.compile(r"^\s*(?:from\s+(\.*)([\w.]*)\s+)?c?import\s+(.+)$")
_PYX_INCLUDE = re.compile(r'^(\s*)include\s+"([^"]+)"')
_PYX_DECLARED = re.compile(r"^\s*(?:ctypedef|cdef|cpdef)\b[^(\n]*?\b(\w+)\s*(?:\[[^\]]*\])?\s*(?:=.*)?:?$|^\s{4,}(\w+)\s*(?:=.*)?$",
                           re.M)
_PYX_ENUM = re.compile(r"^\s*cpdef\s+enum\s+(?:class\s+)?(\w+)\s*:", re.M)
_TOKEN = re.compile(r"(?<![\w.])([A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)*)")
_WILD = "TEMPLATEX"


def _tempita(text: str) -> str:
    """A Tempita template as Cython: `{{py: ...}}` blocks and `{{for}}`/`{{if}}`/`{{end...}}` lines dropped, every
    other `{{...}}` made one wildcard word."""
    text = re.sub(r"\{\{py:.*?\}\}", "", text, flags=re.S)
    text = re.sub(r"^[ \t]*\{\{(?:for|endfor|if|elif|else|endif|py)\b.*?\}\}[ \t]*$", "", text, flags=re.M)
    return re.sub(r"\{\{.*?\}\}", _WILD, text)


def _pyx_text(path: str, seen: "set[str] | None" = None) -> str:
    """The text of a Cython file with each `include` put in its place (a .pxi or the template of one beside it)."""
    seen = set() if seen is None else seen
    if path in seen:
        return ""
    seen.add(path)
    with open(path, encoding="utf-8", errors="replace") as f:
        text = f.read()
    if path.endswith(".tp"):
        text = _tempita(text)
    out = []
    for line in text.splitlines():
        m = _PYX_INCLUDE.match(line)
        if m:
            # beside the file, or under a directory above it (`include "sklearn/utils/_blas_int.pxi"`)
            here, dirs = os.path.dirname(path), []
            while here and here not in dirs:
                dirs.append(here)
                here = os.path.dirname(here)
            found = next((p for d in dirs for p in (os.path.join(d, m.group(2)) + x for x in ("", ".tp", ".in"))
                          if os.path.isfile(p)), None)
            if found is None:
                raise OSError(f"include {m.group(2)} is not in the release")
            out.append(_pyx_text(found, seen))
        else:
            out.append(line)
    return "\n".join(out)


def _pyx_block(lines: "list[str]", start: int) -> "tuple[list[str], int]":
    base = len(lines[start]) - len(lines[start].lstrip())
    end = start + 1
    while end < len(lines) and (not lines[end].strip() or len(lines[end]) - len(lines[end].lstrip()) > base):
        end += 1
    return lines[start:end], end


def _pyx_unit(mod: "Mod", cls: "Cls | None", lines: "list[str]", key: str) -> Unit:
    unit = Unit(mod, cls, key)
    text = "\n".join(lines)
    for m in _TOKEN.finditer(text):
        word = re.sub(r"\s+", "", m.group(1))
        unit.refs.add(word)
    unit.attrs |= set(re.findall(r"\.\s*([A-Za-z_]\w*)", text))
    if re.search(r"(?m)^\s*global\s", text):
        unit.marks.add("<global>")
    logical: "list[str]" = []
    for line in lines:  # `from x cimport (a,\n b)` as one line
        if logical and logical[-1].count("(") > logical[-1].count(")"):
            logical[-1] += " " + line.strip()
        else:
            logical.append(line)
    for line in logical:
        im = _PYX_IMPORT.match(line.replace("(", " ").replace(")", " "))
        if im:
            base = _absolute(mod, im.group(2) or None, len(im.group(1) or ""))
            for part in im.group(3).split(","):
                bits = part.split()
                if not bits:
                    continue
                name, alias = bits[0], bits[2] if len(bits) >= 3 and bits[1] == "as" else None
                unit.imports[alias or name.split(".")[0]] = f"{base}.{name}" if base else (name if alias else name.split(".")[0])
    return unit


def _pyx_mod(mod: "Mod", text: str) -> None:
    mod.cython = True
    text = _STR_OR_COMMENT.sub(lambda m: "" if m.group(2) else '""', text)
    lines = text.splitlines()
    logical: "list[str]" = []
    for line in lines:
        if logical and logical[-1].count("(") > logical[-1].count(")"):
            logical[-1] += " " + line.strip()
        else:
            logical.append(line)
    imports = _pyx_unit(mod, None, [ln for ln in logical if not ln[:1].isspace()], mod.name).imports
    mod.declared |= {m.group(1) for ln in logical if (m := re.match(r"(\w+)\s*(?::[^=]*)?=[^=]", ln))}
    mod.declared |= {a or b for a, b in _PYX_DECLARED.findall(text)}
    mod.imports.update(imports)
    i = 0
    while i < len(lines):
        m = _PYX_CLASS.match(lines[i])
        d = _PYX_DEF.match(lines[i])
        if m and not m.group(1):
            block, end = _pyx_block(lines, i)
            qual = m.group(2).replace("{", "").replace("}", "")
            bases = [b.strip() for b in (m.group(3) or "").split(",") if b.strip() and "=" not in b]
            cls = Cls(mod, qual, [re.sub(r"\[.*", "", b) for b in bases])
            if _WILD in qual:
                cls.pattern = re.compile(re.escape(qual).replace(_WILD, r"\w*") + r"\Z")
            j = 1
            while j < len(block):
                dm = _PYX_DEF.match(block[j])
                if dm:
                    body, nxt = _pyx_block(block, j)
                    cls.methods[dm.group(2)] = _pyx_unit(mod, cls, body, f"{mod.name}.{qual}.{dm.group(2)}")
                    j = nxt
                else:
                    # a value of the class (`valid_metrics = VALID_METRIC_IDS`), read as in a Python class
                    am = re.match(r"(\s+)(\w+)\s*=[^=]", block[j])
                    if am and am.group(2) not in cls.methods and len(am.group(1)) == min(
                            len(ln) - len(ln.lstrip()) for ln in block[1:] if ln.strip()):
                        cls.methods[am.group(2)] = _pyx_unit(mod, cls, [block[j]], f"{mod.name}.{qual}.{am.group(2)}")
                    j += 1
            mod.classes[qual] = cls
            i = end
        elif d and not d.group(1):
            block, end = _pyx_block(lines, i)
            mod.funcs[d.group(2)] = _pyx_unit(mod, None, block, f"{mod.name}.{d.group(2)}")
            i = end
        else:
            i += 1


class Source:
    """The modules of one release's package directory (`root`, the directory of the package itself), read as text."""

    def __init__(self, package: str, root: str, sdist: "str | None" = None):
        self.package = package
        self.modules: "dict[str, Mod]" = {}
        self.compiled: "set[str]" = set()  # modules that the release holds only as an extension, with no source
        self.enums: "dict[str, set[str]]" = {}  # module -> the `cpdef enum` names that its .pxd or .pyx declares
        top = os.path.dirname(os.path.abspath(root))
        found: "dict[str, tuple[str, str]]" = {}
        for dirpath, dirs, files in os.walk(root):
            dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d != "__pycache__")
            for fname in sorted(files):
                path = os.path.join(dirpath, fname)
                rel = os.path.relpath(path, top)
                if fname.endswith((".so", ".pyd")):
                    self.compiled.add(rel.split(".", 1)[0].replace(os.sep, "."))
                    continue
                if fname.endswith((".pxd", ".pyx")):  # a `cpdef enum` is a class that Cython makes, with no code of ours
                    with open(path, encoding="utf-8", errors="replace") as f:
                        names = _PYX_ENUM.findall(f.read())
                    self.enums.setdefault(rel.split(".", 1)[0].replace(os.sep, "."), set()).update(names)
                suffix = next((s for s in SOURCE_SUFFIXES if fname.endswith(s)), None)
                if suffix is None:
                    continue
                name = rel[:-len(suffix)].replace(os.sep, ".")
                is_pkg = name.endswith(".__init__")
                name = name[:-len(".__init__")] if is_pkg else name
                if name not in found or SOURCE_SUFFIXES.index(suffix) < SOURCE_SUFFIXES.index(found[name][1]):
                    found[name] = (path, suffix)
        if sdist:  # the Cython source of what the wheel holds compiled alone, from the release's sdist (sdist_source)
            filled = set()
            for dirpath, dirs, files in os.walk(sdist):
                dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d != "__pycache__")
                for fname in sorted(files):
                    rel = os.path.relpath(os.path.join(dirpath, fname), os.path.dirname(os.path.abspath(sdist)))
                    stem = rel.split(".", 1)[0].replace(os.sep, ".")
                    suffix = next((x for x in (".pyx", ".pyx.tp") if fname.endswith(x)), None)
                    if suffix is None or stem not in self.compiled or stem in found:
                        continue
                    filled.add(stem)
                    path = os.path.join(dirpath, fname)
                    found[stem] = (path, suffix)
                    for decl in (path, path[:-len(suffix)] + ".pxd"):
                        if os.path.isfile(decl):
                            with open(decl, encoding="utf-8", errors="replace") as f:
                                self.enums.setdefault(stem, set()).update(_PYX_ENUM.findall(f.read()))
            self.compiled -= filled
        for name, (path, suffix) in sorted(found.items()):
            mod = Mod(name, path, os.path.basename(path).startswith("__init__."))
            try:
                if suffix == ".py":
                    with open(path, encoding="utf-8", errors="replace") as f:
                        _py_mod(mod, f.read())
                else:
                    _pyx_mod(mod, _pyx_text(path))
                    stem = path[:-len(suffix)]
                    pxd = next((p for p in (stem + ".pxd", stem + ".pxd.tp") if os.path.isfile(p)), None)
                    if pxd:  # what the module declares for others to cimport: types, constants, inline functions
                        decl = Mod(name, pxd, mod.is_pkg)
                        text = _pyx_text(pxd)
                        _pyx_mod(decl, text)
                        for fname, unit in decl.funcs.items():
                            mod.funcs.setdefault(fname, unit)
                        for cname, cls in decl.classes.items():
                            mod.classes.setdefault(cname, cls)
                        for k, v in decl.imports.items():
                            mod.imports.setdefault(k, v)
                        mod.declared |= {a or b for a, b in _PYX_DECLARED.findall(_STR_OR_COMMENT.sub("", text))}
            except OSError as e:
                mod.error = str(e)
            self.modules[name] = mod
        self._chains: "dict[int, tuple[list[Cls], list[str]]]" = {}
        self._direct: "dict[int, list[tuple]]" = {}

    # -- finding what a name is

    def module_for(self, module: str) -> "list[Mod]":
        """The module a record names: by its dotted name, or, for an extension module of a meson build that is named by
        its last part alone (`_loss`), every module of the release with that last part."""
        if module in self.modules:
            return [self.modules[module]]
        if "." not in module:
            return [m for n, m in sorted(self.modules.items()) if n.rpartition(".")[2] == module and m.cython]
        return []

    def find(self, module: str, qual: str) -> "tuple[list[Cls], str]":
        """The definitions of a class a record names, or the reason there is none to read."""
        if any(qual in names for m, names in self.enums.items() if m == module or ("." not in module and
                                                                                 m.rpartition(".")[2] == module)):
            return [Cls(Mod(module, "", False), qual, [])], ""  # an IntEnum-like type with no method of ours
        mods = self.module_for(module)
        if not mods:
            compiled = module in self.compiled or ("." not in module and any(
                c.rpartition(".")[2] == module for c in self.compiled))
            return [], ("compiled, and the release has no source of it" if compiled else "no source of its module")
        bad = [m.name for m in mods if m.error]
        if bad:
            return [], f"the source of {bad[0]} {mods[0].error}"
        found = []
        for mod in mods:
            parts = qual.split(".")
            cls = mod.classes.get(parts[0])
            for p in parts[1:]:
                cls = cls.nested.get(p) if cls else None
            if cls is None and len(parts) == 1:
                cls = next((c for c in mod.classes.values() if c.pattern and c.pattern.match(qual)), None)
            if cls is None and len(parts) == 1 and parts[0] in mod.assigns:
                _unit, calls, _alias = mod.assigns[parts[0]]
                if calls and self.ext_name(mod, calls) in CLASS_FACTORIES:
                    cls = Cls(mod, qual, [calls])
            if cls is not None:
                found.append(cls)
        return (found, "") if found else ([], "no definition of the class in the source of its module")

    def ext_name(self, mod: "Mod", text: str) -> str:
        """The qualified name of a dotted name of mod that is outside the package, else ""."""
        head, _, rest = text.partition(".")
        target = mod.imports.get(head)
        if target is None:
            return f"builtins.{text}" if head in _BUILTINS and head not in mod.funcs and head not in mod.classes else ""
        full = target + ("." + rest if rest else "")
        return "" if full.split(".")[0] == self.package else full

    def resolve(self, unit: Unit, text: str) -> "list[tuple]":
        """What a dotted name of a unit is: ("unit", Unit), ("class", Cls), ("ext", qualified name), or nothing."""
        if text.endswith(".*"):  # a star import inside a function: everything of that module
            mod = self.modules.get(text[:-2])
            return [("unit", u) for u in mod.funcs.values()] + [("class", c) for c in mod.classes.values()] if mod else []
        parts = text.split(".")
        head, rest = parts[0], parts[1:]
        if head == "self" and unit.cls is not None:
            return self.members(unit.cls, rest, False)
        if head == "super" and unit.cls is not None:
            return self.members(unit.cls, rest, True)
        if head in unit.imports:
            return self.dotted(unit.imports[head], rest, 0)
        found = self.attribute(unit.mod, head, rest, 0)
        if not found and head in _BUILTINS and head not in unit.mod.imports:
            return [("ext", "builtins." + text)]
        return found

    def dotted(self, target: str, rest: "list[str]", depth: int) -> "list[tuple]":
        full = target.split(".") + rest
        if full[0].startswith("<"):
            return [("missing", ".".join(full))]
        if full[0] != self.package:
            return [("ext", ".".join(full))]
        for i in range(len(full), 0, -1):
            name = ".".join(full[:i])
            if name in self.modules:
                if i == len(full):
                    return [("module", name)]
                return self.attribute(self.modules[name], full[i], full[i + 1:], depth + 1) or [("missing", ".".join(full))]
            if name in self.compiled:
                return [("compiled", name)]
        return [("missing", ".".join(full))]

    def attribute(self, mod: "Mod", name: str, rest: "list[str]", depth: int) -> "list[tuple]":
        """What mod.name.rest is, following what mod imports (and what it imports with `*`)."""
        if depth > 12:
            return []
        if name in mod.funcs:
            return [("unit", mod.funcs[name])]
        if name in mod.classes:
            return self.class_path(mod.classes[name], rest)
        made = [c for c in mod.classes.values() if c.pattern and c.pattern.match(name)] if mod.cython else []
        if made:  # a class of a template, by a name it makes (`KDTree64` of `KDTree{{name_suffix}}`)
            return [t for c in made for t in self.class_path(c, rest)]
        if name in mod.assigns:
            unit, calls, alias = mod.assigns[name]
            if alias:
                return self.resolve(unit, ".".join([alias] + rest))
            if calls and rest:  # an object the module makes at import: the method of its class that is used
                return [t for kind, c in self.resolve(unit, calls) if kind == "class"
                        for t in (self.members(c, rest, False) or self.members(c, ["__getattr__"], False))] or [
                    ("value", f"{mod.name}.{name}")]
            return [("value", f"{mod.name}.{name}")]
        if name in mod.declared or name in self.enums.get(mod.name, ()):
            return [("value", f"{mod.name}.{name}")]
        if name in mod.imports:
            return self.dotted(mod.imports[name], rest, depth + 1)
        sub = f"{mod.name}.{name}"
        out = []
        if sub in self.modules:  # a submodule, and whatever a `*` import binds under the same name
            out += self.attribute(self.modules[sub], rest[0], rest[1:], depth + 1) if rest else [("module", sub)]
        for star in mod.stars:
            if star in self.modules:
                out += self.attribute(self.modules[star], name, rest, depth + 1)
        return out

    def class_path(self, cls: Cls, rest: "list[str]") -> "list[tuple]":
        if not rest:
            return [("class", cls)]
        if rest[0] in cls.nested:
            return self.class_path(cls.nested[rest[0]], rest[1:])
        return self.members(cls, rest, False)

    def members(self, cls: Cls, rest: "list[str]", above: bool) -> "list[tuple]":
        """The methods named rest[0] of the class and its bases in the package (of the bases only, for super())."""
        if not rest:
            return []
        chain, _ext = self.chain(cls)
        return [("unit", c.methods[rest[0]]) for c in (chain[1:] if above else chain) if rest[0] in c.methods]

    def chain(self, cls: Cls) -> "tuple[list[Cls], list[str]]":
        """The class and every base of it in the package, and the qualified names of the bases outside it."""
        key = id(cls)
        if key in self._chains:
            return self._chains[key]
        self._chains[key] = ([cls], [])  # a cycle ends here
        chain, ext = [cls], []
        holder = Unit(cls.mod, None, cls.qual)
        for base in cls.bases:
            if base.startswith("<call>"):
                targets = self.resolve(holder, base[len("<call>"):])
                if not targets or any(not (kind == "ext" and v in CLASS_FACTORIES) for kind, v in targets):
                    ext.append(f"{cls.mod.name}:{base}")
                continue
            if base.startswith("<"):
                ext.append(base)
                continue
            targets = self.resolve(holder, base)
            if not targets:
                ext.append(f"{cls.mod.name}:{base}")
            for kind, value in targets:
                if kind == "class":
                    sub, sub_ext = self.chain(value)
                    chain += [c for c in sub if all(c is not o for o in chain)]
                    ext += [e for e in sub_ext if e not in ext]
                elif kind == "ext":
                    ext.append(value)
                else:
                    ext.append(f"{cls.mod.name}:{base}")
        self._chains[key] = (chain, ext)
        return chain, ext

    # -- what a method reaches

    def direct(self, unit: Unit) -> "list[tuple]":
        key = id(unit)
        if key not in self._direct:
            out = []
            for text in sorted(unit.refs):
                found = self.resolve(unit, text)
                if any(kind not in ("missing", "compiled") for kind, _v in found):  # one way that reads is enough
                    found = [(kind, v) for kind, v in found if kind not in ("missing", "compiled")]
                out += found
            self._direct[key] = out
        return self._direct[key]

    def reach(self, starts: "list[Unit]") -> "tuple[set[str], str]":
        """The names of ACT_PREFIXES and ACT_ATTRIBUTES and the marks that the units reach, and a reason when the reach
        cannot be read whole (too wide)."""
        seen: "dict[int, Unit]" = {}
        todo = list(starts)
        qualified: "set[str]" = set()
        attrs: "set[str]" = set()
        marks: "set[str]" = set()
        unread: "set[str]" = set()
        while todo:
            unit = todo.pop()
            if id(unit) in seen:
                continue
            seen[id(unit)] = unit
            if len(seen) > MAX_REACH:
                return act_hits(qualified, attrs, marks), f"reaches more than {MAX_REACH} functions"
            attrs |= unit.attrs
            marks |= unit.marks
            for kind, value in self.direct(unit):
                if kind == "unit":
                    todo.append(value)
                elif kind == "ext":
                    qualified.add(value)
                elif kind in ("missing", "compiled"):
                    unread.add(value)
                elif kind == "class":
                    chain, ext = self.chain(value)
                    qualified |= {e for e in ext if not e.startswith("<") and ":" not in e}
                    todo += [c.methods[m] for c in chain for m in MAKE_METHODS if m in c.methods]
                    todo += [c.methods["__call__"] for c in chain if "__call__" in c.methods and _is_meta(c)]
        if unread:
            first = sorted(unread)[0]
            return act_hits(qualified, attrs, marks), (f"reaches {first}, which has no source in the release"
                                                       if first in self.compiled else f"reaches {first}, which is not in the source")
        return act_hits(qualified, attrs, marks), ""

    def screen(self, module: str, qual: str) -> "tuple[dict[str, list[str]], str]":
        """({load method: the names of the screen it reaches}, the reason the class cannot be read, or "")."""
        found, why = self.find(module, qual)
        if why:
            return {}, why
        out: "dict[str, set[str]]" = {}
        for cls in found:
            chain, ext = self.chain(cls)
            bad = [e for e in ext if e not in INERT_BASES]
            if bad:
                return {}, f"its base {bad[0]} is not read"
            for method in LOAD_METHODS:
                starts = [c.methods[method] for c in chain if method in c.methods]
                if starts:
                    hits, wide = self.reach(starts)
                    if wide:
                        return {}, f"{method} {wide}"
                    out.setdefault(method, set()).update(hits)
        return {m: sorted(v) for m, v in out.items()}, ""


def read_release(package: str, root: str, records: "list[dict]", sdist: "str | None" = None) -> "list[dict]":
    """The records of one release as the generator keeps them: names only. A class of a module that is read gets what
    its own hooks use of HOOK_NAMES (`own`), and what each load method reaches of the screen (`load`), read from the
    source under root (and the sdist's package directory, for what the wheel holds compiled alone), or the reason it
    cannot be read (`unread`); a class of another module keeps its name alone."""
    src = Source(package, root, sdist)
    out = []
    for rec in records:
        kind = rec["kind"]
        if kind == "class":
            new = {"kind": kind, "module": rec["module"], "name": rec["name"]}
            if isinstance(rec["module"], str) and module_allowed(package, rec["module"]):
                new["params"] = list(rec["params"])
                new["own"] = own_hooks(package, rec)
                load, why = src.screen(rec["module"], rec["name"])
                new["load"] = load
                if why:
                    new["unread"] = why
        elif kind == "helper":
            new = {k: rec[k] for k in ("kind", "module", "name", "of", "class_module")}
        elif kind == "function":
            new = dict(rec)
        else:
            continue
        out.append(new)
    return out


def _is_meta(cls: Cls) -> bool:
    return any(b.rpartition(".")[2] in ("type", "ABCMeta", "EnumMeta", "EnumType") for b in cls.bases)


def merge(package: str, releases: "dict[str, list[dict]]") -> "tuple[list[str], dict[str, str]]":
    """The names to keep, and the reason for each name left out, over every release read. A name that any release
    excludes is excluded."""
    kept, left = set(), {}
    helpers: "list[tuple[str, str]]" = []
    for version, records in releases.items():
        for rec in records:
            if rec["kind"] in ("function", "release"):
                continue
            full = f"{rec['module']}.{rec['name']}"
            why = judge(package, rec)
            if why and why != "module not read":
                left[full] = why
            elif not why:
                kept.add(full)
                if rec["kind"] == "helper":
                    helpers.append((full, f"{rec['module']}.{rec['of']}"))
    for full, of in helpers:  # `__pyx_unpickle_X` makes an X by `X.__new__(X)`, which runs its `__cinit__`
        if of in left or of not in kept:
            left[full] = f"its class is left out ({left.get(of, 'not on the list')})"
    return sorted(kept - set(left)), dict(sorted(left.items()))


def merge_functions(package: str, releases: "dict[str, list[dict]]") -> "tuple[dict[str, str], dict[str, str]]":
    """({name: mode} to keep, {name: reason} for each left out) over the releases of one package. A name is kept when at
    least one release holds it as a function and none says otherwise; every name of FUNCTIONS is accounted for."""
    held: "dict[str, set[str]]" = {}
    bad: "dict[str, str]" = {}
    for version, records in releases.items():
        for rec in records:
            if rec["kind"] != "function":
                continue
            full = f"{rec['module']}.{rec['name']}"
            why = judge_function(rec)
            if why == "":
                held.setdefault(full, set()).add(version)
            elif why != "absent":
                bad[f"{full}"] = f"{why} (release {version})"
    kept = {n: FUNCTIONS[n][1] for n in sorted(held) if n not in bad}
    left = dict(bad)
    for full, (home, _mode, _why) in FUNCTIONS.items():
        if home == package and full not in kept and full not in left:
            left[full] = "held by no release"
    return kept, dict(sorted(left.items()))


RECORDS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "records")
RECORDS_LINE = "# records: hack/safelist/records/{sklearn,keras}.jsonl, SHA-256 of the files one after the other: "


def records_text(package: str, releases: "dict[str, list[dict]]", wheels: "dict[str, dict]") -> str:
    """The records of one package as the file holds them: a line for each release read (its wheel and the SHA-256 of
    the wheel's own RECORD), then each record once, with the releases that hold it as it is; JSON, keys sorted."""
    lines = [json.dumps({"kind": "release", "package": package, "version": v, **wheels.get(v, {})}, sort_keys=True,
                        separators=(",", ":")) for v in RELEASES[package]["versions"]]
    held: "dict[str, list[str]]" = {}
    for version in RELEASES[package]["versions"]:
        for rec in releases[version]:
            held.setdefault(json.dumps(rec, sort_keys=True, separators=(",", ":")), []).append(version)
    for text, versions in sorted(held.items()):
        rec = json.loads(text)
        rec["releases"] = versions
        lines.append(json.dumps(rec, sort_keys=True, separators=(",", ":")))
    return "\n".join(lines) + "\n"


def load_records(package: str, text: str) -> "tuple[dict[str, list[dict]], dict[str, dict]]":
    """({version: records}, {version: its wheel}) of a records file, in the order of RELEASES."""
    versions = RELEASES[package]["versions"]
    releases: "dict[str, list[dict]]" = {v: [] for v in versions}
    wheels: "dict[str, dict]" = {}
    for line in text.splitlines():
        rec = json.loads(line)
        if rec["kind"] == "release":
            wheels[rec["version"]] = {k: v for k, v in rec.items() if k not in ("kind", "package", "version")}
            continue
        for v in rec.pop("releases"):
            if v not in releases:
                raise SystemExit(f"{package}: the records hold release {v}, which RELEASES does not name")
            releases[v].append(rec)
    if set(wheels) != set(versions):
        raise SystemExit(f"{package}: the records are of other releases than RELEASES names")
    return releases, wheels


def records_digest(texts: "dict[str, str]") -> str:
    """SHA-256 of the records files of the packages of RELEASES, one after the other."""
    return hashlib.sha256("".join(texts[p] for p in RELEASES).encode("utf-8")).hexdigest()


def read_records(records: str) -> "dict[str, str]":
    out = {}
    for package in RELEASES:
        with open(os.path.join(records, f"{package}.jsonl"), encoding="utf-8") as f:
            out[package] = f.read()
    return out


def make(texts: "dict[str, str]") -> "tuple[str, str, dict[str, str]]":
    """(the block of classes, the block of functions, {package: its left-out table}) that the records make."""
    digest = records_digest(texts)
    releases = {p: load_records(p, texts[p])[0] for p in RELEASES}
    names, left = {}, {}
    for package, by_version in releases.items():
        names[package], left[package] = merge(package, by_version)
    kept_functions: "dict[str, str]" = {}
    for package, by_version in releases.items():
        kept, why = merge_functions(package, by_version)
        kept_functions.update(kept)
        left[package].update(why)
    tables = {p: "".join(f"{full}\t{why}\n" for full, why in sorted(left[p].items())) for p in RELEASES}
    return (render({p: RELEASES[p]["versions"] for p in RELEASES}, names, digest),
            render_functions(RELEASES["sklearn"]["versions"], kept_functions, digest), tables)


def render_functions(versions: "list[str]", kept: "dict[str, str]", records: str = "") -> str:
    """The second block of scanner.py: the functions a pickle may name (SAFE_FUNCTIONS) and the ones it may call with one
    class (NEWOBJ_FUNCTIONS), with the releases they were read in, the hash of the lines `mode name`, sorted, and the
    hash of the records they were made from."""
    lines_hashed = sorted(f"{mode} {name}" for name, mode in kept.items())
    digest = hashlib.sha256("\n".join(lines_hashed).encode()).hexdigest()
    refs = sorted(n for n, m in kept.items() if m == "ref")
    news = sorted(n for n, m in kept.items() if m == "new")
    lines = [FUNCTIONS_BEGIN,
             "# Module-level functions that the pickles of ordinary scikit-learn estimators name, found in the releases",
             f"#   scikit-learn {', '.join(versions)}",
             "# and read by hand in their source (the reasons are in FUNCTIONS of the generator).",
             "# SAFE_FUNCTIONS: a pickle only names them; a call of one is reported. NEWOBJ_FUNCTIONS: a pickle calls them",
             "# with exactly one class; a call with anything else is reported.",
             f"# {len(kept)} names ({len(refs)} named, {len(news)} called), SHA-256 of the lines `mode name`, sorted: {digest}"]
    lines += [RECORDS_LINE + records] if records else []
    lines += ['SAFE_FUNCTIONS = frozenset("""']
    lines += [f"    {n}" for n in refs]
    lines += ['""".split())', 'NEWOBJ_FUNCTIONS = frozenset("""']
    lines += [f"    {n}" for n in news]
    lines += ['""".split())', FUNCTIONS_END]
    return "\n".join(lines) + "\n"


def parse_functions(text: str) -> "tuple[list[str], list[str], str] | None":
    """(named, called, the hash in the header) of the block of functions in text, or None when there is none."""
    m = re.search(re.escape(FUNCTIONS_BEGIN) + r"\n(.*?)\n" + re.escape(FUNCTIONS_END), text, re.S)
    if not m:
        return None
    block = m.group(1)
    h = re.search(r"SHA-256 of the lines `mode name`, sorted: ([0-9a-f]{64})", block)
    refs = re.search(r'SAFE_FUNCTIONS = frozenset\("""\n(.*?)\n?""".split\(\)\)', block, re.S)
    news = re.search(r'NEWOBJ_FUNCTIONS = frozenset\("""\n(.*?)\n?""".split\(\)\)', block, re.S)
    if not (h and refs and news):
        return None
    return refs.group(1).split(), news.group(1).split(), h.group(1)


def render(versions: "dict[str, list[str]]", names: "dict[str, list[str]]", records: str = "") -> str:
    """The block that goes into scanner.py: markers, a header with the versions, the count, the hash of the names and
    the hash of the records they were made from, and the names."""
    every = sorted({n for ns in names.values() for n in ns})
    digest = hashlib.sha256("\n".join(every).encode()).hexdigest()
    lines = [BEGIN, "# Classes of scikit-learn and Keras by the module and name a pickle gives them, from the releases"]
    for package, vs in versions.items():
        lines.append(f"#   {RELEASES[package]['dist']} {', '.join(vs)}")
    lines += ["# each class read in the source of every release that defines it, with what a load runs of it",
              f"# {len(every)} names, SHA-256 of the names one to a line, sorted: {digest}"]
    lines += [RECORDS_LINE + records] if records else []
    lines += ['SAFE_CLASSES = frozenset("""']
    lines += [f"    {n}" for n in every]
    lines += ['""".split())', END]
    return "\n".join(lines) + "\n"


def parse(text: str) -> "tuple[list[str], str] | None":
    """(the names, the hash in the header) of the block in text, or None when there is none."""
    m = re.search(re.escape(BEGIN) + r"\n(.*?)\n" + re.escape(END), text, re.S)
    if not m:
        return None
    block = m.group(1)
    h = re.search(r"SHA-256 of the names one to a line, sorted: ([0-9a-f]{64})", block)
    body = re.search(r'frozenset\("""\n(.*?)\n""".split\(\)\)', block, re.S)
    if not (h and body):
        return None
    return body.group(1).split(), h.group(1)


def _block(text: str, begin: str, end: str) -> str:
    m = re.search(re.escape(begin) + r"\n.*?\n" + re.escape(end) + "\n", text, re.S)
    return m.group(0) if m else ""


def _header_versions(block: str) -> "dict[str, list[str]]":
    return {m.group(1): m.group(2).split(", ") for m in re.finditer(r"^#   ([\w-]+) ([\d.]+(?:, [\d.]+)*)$", block, re.M)}


GENERATED = ("SAFE_CLASSES", "SAFE_FUNCTIONS", "NEWOBJ_FUNCTIONS")
GENERATED_ROOTS = ("sklearn", "keras", "_loss")  # the first part of the names the blocks hold


def outside_the_blocks(text: str) -> "list[str]":
    """What else in the scanner binds or changes the generated sets, or lets a name of the generated packages pass
    without them: a second binding of a set (an assignment, `|=`, a `global`, an import, a def), a call of a method
    on one (`.update`, `.add`), a name of sklearn or keras written by hand in SAFE_EXACT (by an assignment or
    `SAFE_EXACT.add`), or a package prefix of theirs in _CLASS_PACKAGES."""
    try:
        tree = ast.parse(text)
    except SyntaxError as e:
        return [f"the scanner does not parse: {e.msg}"]
    problems: "list[str]" = []
    bound = {n: 0 for n in GENERATED}

    def ours(value: object) -> bool:
        return isinstance(value, str) and value.split(".")[0] in GENERATED_ROOTS

    for node in ast.walk(tree):
        targets: "list[ast.AST]" = []
        if isinstance(node, ast.Assign):
            targets = node.targets
        elif isinstance(node, (ast.AugAssign, ast.AnnAssign, ast.NamedExpr, ast.For, ast.comprehension)):
            targets = [node.target]
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            targets = [i.optional_vars for i in node.items if i.optional_vars is not None]
        for t in targets:
            for n in ast.walk(t):
                if isinstance(n, ast.Name) and n.id in bound:
                    bound[n.id] += 1
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for a in node.names:
                if (a.asname or a.name).split(".")[0] in bound:
                    bound[(a.asname or a.name).split(".")[0]] += 1
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node.name in bound:
            bound[node.name] += 1
        if isinstance(node, (ast.Global, ast.Nonlocal)):
            problems += [f"{n} is declared {type(node).__name__.lower()}" for n in node.names if n in bound]
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
            if node.func.value.id in bound:
                problems.append(f"{node.func.value.id}.{node.func.attr}() is called on a generated set")
            elif node.func.value.id == "SAFE_EXACT":
                problems += [f"SAFE_EXACT.{node.func.attr}() adds {c.value}, a name of a generated package"
                             for a in node.args for c in ast.walk(a) if isinstance(c, ast.Constant) and ours(c.value)]
        if isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
            names = [t.id for t in (node.targets if isinstance(node, ast.Assign) else [node.target]) if isinstance(t, ast.Name)]
            if node.value is not None and ("SAFE_EXACT" in names or "_CLASS_PACKAGES" in names):
                problems += [f"{names[0]} holds {c.value}, a name of a generated package: it is generated or reported"
                             for c in ast.walk(node.value) if isinstance(c, ast.Constant) and ours(c.value)]
    problems += [f"{n} is bound {k} times, not once (by its block)" for n, k in bound.items() if k != 1]
    return problems


def check(path: str, records: str = RECORDS_DIR) -> list[str]:
    """What is wrong with the blocks in the scanner: a hash that is not the hash of its names, names not sorted and
    unique or not a module and a name, a count or a list of versions in a header that is not the block's or RELEASES's,
    a hash of the records that is not that of the files under records, blocks or left-out tables other than the ones the
    records make, or a binding or a name outside the blocks that changes what they let pass."""
    with open(path, encoding="utf-8") as f:
        text = f.read()
    got = parse(text)
    if got is None:
        return ["no generated block"]
    names, want = got
    problems = []
    if hashlib.sha256("\n".join(names).encode()).hexdigest() != want:
        problems.append("the hash in the header is not the hash of the names")
    if names != sorted(set(names)):
        problems.append("the names are not sorted and unique")
    problems += [f"not a module and a name: {n}" for n in names if not re.fullmatch(r"[A-Za-z_][\w]*(\.[A-Za-z_]\w*)+", n)]
    block = _block(text, BEGIN, END)
    count = re.search(r"^# (\d+) names, SHA-256", block, re.M)
    if not count or int(count.group(1)) != len(names):
        problems.append(f"the header counts {count.group(1) if count else 'no'} names, the block holds {len(names)}")
    want_versions = {spec["dist"]: spec["versions"] for spec in RELEASES.values()}
    if _header_versions(block) != want_versions:
        problems.append(f"the header names the releases {_header_versions(block)}, RELEASES names {want_versions}")
    funcs = parse_functions(text)
    if funcs is None:
        return problems + ["no generated block of functions"]
    refs, news, want = funcs
    kept = {**{n: "ref" for n in refs}, **{n: "new" for n in news}}
    if hashlib.sha256("\n".join(sorted(f"{m} {n}" for n, m in kept.items())).encode()).hexdigest() != want:
        problems.append("the hash in the header of the functions is not the hash of the names")
    if refs != sorted(set(refs)) or news != sorted(set(news)) or set(refs) & set(news):
        problems.append("the functions are not sorted, unique and apart")
    problems += [f"not a module and a name: {n}" for n in kept if not re.fullmatch(r"[A-Za-z_][\w]*(\.[A-Za-z_]\w*)+", n)]
    problems += [f"a function that FUNCTIONS does not name as {m}: {n}" for n, m in kept.items() if n not in FUNCTIONS or FUNCTIONS[n][1] != m]
    problems += [f"a class name on the list of functions: {n}" for n in kept if n in set(names)]
    fblock = _block(text, FUNCTIONS_BEGIN, FUNCTIONS_END)
    fcount = re.search(r"^# (\d+) names \((\d+) named, (\d+) called\)", fblock, re.M)
    if not fcount or tuple(map(int, fcount.groups())) != (len(kept), len(refs), len(news)):
        problems.append("the header of the functions counts other names than the block holds")
    if _header_versions(fblock) != {RELEASES["sklearn"]["dist"]: RELEASES["sklearn"]["versions"]}:
        problems.append("the header of the functions names other releases than RELEASES")
    problems += outside_the_blocks(text)
    try:
        texts = read_records(records)
    except OSError as e:
        return problems + [f"the records cannot be read: {e}"]
    digest = records_digest(texts)
    for label, b in (("classes", block), ("functions", fblock)):
        m = re.search("^" + re.escape(RECORDS_LINE) + "([0-9a-f]{64})$", b, re.M)
        if not m or m.group(1) != digest:
            problems.append(f"the header of the {label} names records {m.group(1) if m else 'none'}, the records hash to {digest}")
    for package, spec in RELEASES.items():
        try:
            _releases, lines = load_records(package, texts[package])
        except (SystemExit, ValueError, KeyError) as e:
            return problems + [f"the records are not valid: {e}"]
        for version in spec["versions"]:
            pin = spec.get("sdists", {}).get(version)
            got = (lines[version].get("sdist"), lines[version].get("sdist_sha256"))
            if got != (tuple(pin) if pin else (None, None)):
                problems.append(f"{package} {version}: the records read the sdist {got[0]} ({got[1]}), RELEASES pins {pin}")
    try:
        made, made_functions, tables = make(texts)
    except (SystemExit, ValueError, KeyError) as e:
        return problems + [f"the records are not valid: {e}"]
    if made != block:
        problems.append("the block of classes is not the one the records make")
    if made_functions != fblock:
        problems.append("the block of functions is not the one the records make")
    for package, table in tables.items():
        try:
            with open(os.path.join(records, f"{package}-left-out.tsv"), encoding="utf-8") as f:
                if f.read() != table:
                    problems.append(f"{package}-left-out.tsv is not the table the records make")
        except OSError:
            problems.append(f"{package}-left-out.tsv is missing")
    return problems


def uv(*args: str, env: "dict | None" = None) -> str:
    done = subprocess.run(["uv", *args], capture_output=True, text=True, check=False, env={**os.environ, **(env or {})})
    if done.returncode:
        raise SystemExit(f"uv {' '.join(args)}: {done.stderr.strip()[-600:]}")
    return done.stdout


def wheel_of(package: str, root: str, version: str) -> dict:
    """The wheel a package directory was unpacked from, by its .dist-info beside it: the tag and the SHA-256 of the
    wheel's RECORD (which holds the hash of every file of it). Refuses a directory of another release."""
    dist = RELEASES[package]["dist"].replace("-", "_")
    above = os.path.dirname(os.path.abspath(root))
    info = os.path.join(above, f"{dist}-{version}.dist-info")
    pkg_info = os.path.join(above, "PKG-INFO")
    if not os.path.isdir(info) and os.path.isfile(pkg_info):  # an unpacked sdist: its PKG-INFO says the release
        with open(pkg_info, "rb") as f:
            data = f.read()
        if re.search(rb"^Version: " + re.escape(version.encode()) + rb"\r?$", data, re.M) is None:
            raise SystemExit(f"{root}: the PKG-INFO beside it is not of the release {version}")
        return {"sdist": f"{dist}-{version}", "pkg_info_sha256": hashlib.sha256(data).hexdigest()}
    if not os.path.isdir(info):
        raise SystemExit(f"{root}: no {dist}-{version}.dist-info beside it, so it is not the release {version}")
    with open(os.path.join(info, "WHEEL"), encoding="utf-8") as f:
        tags = [ln.split(":", 1)[1].strip() for ln in f if ln.startswith("Tag:")]
    with open(os.path.join(info, "RECORD"), "rb") as f:
        manifest = hashlib.sha256(f.read()).hexdigest()
    return {"wheel": f"{dist}-{version} {' '.join(tags)}", "wheel_record_sha256": manifest}


def sdist_source(package: str, version: str, tarball: str, work: str, wheel: str) -> "tuple[str, dict]":
    """The package directory of a release's sdist, unpacked into work (a new, empty directory), and what its release
    line records of it. Refused: a release that RELEASES pins no sdist for, a file of another name or SHA-256, a member
    that is not a file or a directory or that lands outside work, a PKG-INFO of another release, and an sdist that is
    not the wheel's source (a .py of the wheel at root `wheel` that it lacks or holds other bytes of). Nothing of it is
    built, run or imported: its files are read as text."""
    pin = RELEASES[package].get("sdists", {}).get(version)
    if pin is None:
        raise SystemExit(f"RELEASES pins no sdist of {package} {version}")
    name, digest = pin
    with open(tarball, "rb") as f:
        data = f.read()
    if os.path.basename(tarball) != name or hashlib.sha256(data).hexdigest() != digest:
        raise SystemExit(f"{tarball}: not {name} with the SHA-256 {digest}")
    if os.listdir(work):
        raise SystemExit(f"{work}: the sdist is unpacked into a new, empty directory only")
    top = name[:-len(".tar.gz")]
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as t:
        members = t.getmembers()
        for m in members:
            if not (m.isfile() or m.isdir()) or m.name.split("/")[0] != top:
                raise SystemExit(f"{name}: the member {m.name!r} is not a file or a directory under {top}/")
        try:
            t.extractall(work, members=members, filter="data")
        except tarfile.FilterError as e:
            raise SystemExit(f"{name}: {e}") from e
    root = os.path.join(work, top, os.path.basename(os.path.abspath(wheel)))
    wheel_of(package, root, version)  # its PKG-INFO is of the release
    for dirpath, _dirs, files in os.walk(wheel):
        for fname in files:
            if not fname.endswith(".py"):
                continue
            rel = os.path.relpath(os.path.join(dirpath, fname), wheel)
            try:
                with open(os.path.join(dirpath, fname), "rb") as a, open(os.path.join(root, rel), "rb") as b:
                    same = a.read() == b.read()
            except OSError:
                same = False
            if not same:
                raise SystemExit(f"{name}: {rel} is not the wheel's, so the sdist is not the source of the wheel")
    return root, {"sdist": name, "sdist_sha256": digest}


def fetch_sdist(package: str, version: str, work: str) -> str:
    """Downloads the pinned sdist of a release from PyPI into work (https only; sdist_source checks its SHA-256)."""
    name = RELEASES[package]["sdists"][version][0]
    dist = RELEASES[package]["dist"]
    with urllib.request.urlopen(f"https://pypi.org/pypi/{dist}/{version}/json", timeout=60) as r:
        urls = [u["url"] for u in json.load(r)["urls"] if u["packagetype"] == "sdist" and u["filename"] == name]
    if len(urls) != 1 or not urls[0].startswith("https://"):
        raise SystemExit(f"PyPI lists no single https sdist {name}")
    path = os.path.join(work, name)
    with urllib.request.urlopen(urls[0], timeout=300) as r, open(path, "wb") as f:
        shutil.copyfileobj(r, f)
    return path


def read_with_sdist(package: str, version: str, root: str, records: "list[dict]", tarball: "str | None") -> "tuple[list[dict], dict]":
    """The records of one release, with the source of its pinned sdist when RELEASES pins one (unpacked into a new
    directory that is removed afterwards), and the release's line."""
    wheel = wheel_of(package, root, version)
    pinned = version in RELEASES[package].get("sdists", {})
    if pinned != (tarball is not None):
        raise SystemExit(f"{package} {version}: " + ("RELEASES pins an sdist: give it (--sdist PKG:VERSION:FILE)"
                                                     if pinned else "RELEASES pins no sdist of this release"))
    if not pinned:
        return read_release(package, root, records), wheel
    work = tempfile.mkdtemp(prefix="sdist-")
    try:
        sdist, info = sdist_source(package, version, tarball, work, root)
        return read_release(package, root, records, sdist), {**wheel, **info}
    finally:
        shutil.rmtree(work, ignore_errors=True)


def write_records(records: str, read: "dict[str, dict[str, list[dict]]]", wheels: "dict[str, dict[str, dict]]") -> None:
    os.makedirs(records, exist_ok=True)
    for package in RELEASES:
        with open(os.path.join(records, f"{package}.jsonl"), "w", encoding="utf-8") as f:
            f.write(records_text(package, read[package], wheels[package]))


def write_blocks(scanner: str, records: str) -> None:
    """The blocks and left-out tables that the records under `records` make, into scanner.py and beside the records."""
    texts = read_records(records)
    block, function_block, tables = make(texts)
    for package, table in tables.items():
        with open(os.path.join(records, f"{package}-left-out.tsv"), "w", encoding="utf-8") as f:
            f.write(table)
    with open(scanner, encoding="utf-8") as f:
        text = f.read()
    for marks in ((BEGIN, END), (FUNCTIONS_BEGIN, FUNCTIONS_END)):
        if marks[0] not in text or marks[1] not in text:
            raise SystemExit("scanner.py has no generated block: put the two marker lines where it goes")
    text = re.sub(re.escape(BEGIN) + r".*?" + re.escape(END) + "\n", lambda _: block, text, count=1, flags=re.S)
    text = re.sub(re.escape(FUNCTIONS_BEGIN) + r".*?" + re.escape(FUNCTIONS_END) + "\n", lambda _: function_block, text,
                  count=1, flags=re.S)
    with open(scanner, "w", encoding="utf-8") as f:
        f.write(text)
    print("wrote", len(parse(block)[0]), "names,", parse(block)[1], file=sys.stderr)
    print("wrote", len(parse_functions(function_block)[0]) + len(parse_functions(function_block)[1]), "functions,",
          parse_functions(function_block)[2], file=sys.stderr)
    print("records", records_digest(texts), file=sys.stderr)


def build(work: str, scanner: str, records: str) -> None:
    """Installs each release of RELEASES into its own environment under work, probes it, reads its source, writes the
    records and then the blocks from them."""
    read: "dict[str, dict[str, list[dict]]]" = {}
    wheels: "dict[str, dict[str, dict]]" = {}
    for package, spec in RELEASES.items():
        read[package], wheels[package] = {}, {}
        for version in spec["versions"]:
            env = os.path.join(work, f"{package}-{version}")
            py = os.path.join(env, "bin", "python")
            python, extras = spec.get("old", {}).get(version, (spec["python"], spec.get("extras", [])))
            if not os.path.exists(py):
                uv("venv", "-q", env, "--python", python)
            uv("pip", "install", "-q", "--python", py, f"{spec['dist']}=={version}", *extras)
            quiet = subprocess.run([py, "-I", os.path.abspath(__file__), "probe", package], capture_output=True, text=True,
                                   check=False, cwd=work, env={**os.environ, **spec["env"]})
            if quiet.returncode:
                raise SystemExit(f"probe {package} {version}: {quiet.stderr.strip()[-600:]}")
            probed = json.loads(quiet.stdout.splitlines()[-1])
            root = next(r["path"] for r in probed if r["kind"] == "root")
            tarball = fetch_sdist(package, version, env) if version in spec.get("sdists", {}) else None
            read[package][version], wheels[package][version] = read_with_sdist(package, version, root, probed, tarball)
            print(package, version, len(read[package][version]), "records", file=sys.stderr)
    write_records(records, read, wheels)
    write_blocks(scanner, records)


def read(probed: str, roots: "list[str]", records: str, sdists: "list[str] | None" = None) -> None:
    """The records from what an earlier `probe` gave (`<package>-records.json` under probed, as `build` once dumped it)
    and the unpacked package directory of each release (`PACKAGE:VERSION:DIR`), with the pinned sdist of a release that
    RELEASES pins one for (`PACKAGE:VERSION:FILE`), with nothing installed or imported."""
    where, tarballs = {}, {}
    for item in roots:
        package, version, path = item.split(":", 2)
        where[(package, version)] = path
    for item in sdists or []:
        package, version, path = item.split(":", 2)
        tarballs[(package, version)] = path
    out: "dict[str, dict[str, list[dict]]]" = {}
    wheels: "dict[str, dict[str, dict]]" = {}
    for package, spec in RELEASES.items():
        with open(os.path.join(probed, f"{package}-records.json"), encoding="utf-8") as f:
            raw = json.load(f)
        if set(raw) != set(spec["versions"]):
            raise SystemExit(f"{package}: the probe records are of other releases than RELEASES names")
        out[package], wheels[package] = {}, {}
        for version in spec["versions"]:
            if (package, version) not in where:
                raise SystemExit(f"no directory given for {package} {version} (--root {package}:{version}:DIR)")
            out[package][version], wheels[package][version] = read_with_sdist(
                package, version, where[(package, version)], raw[version], tarballs.pop((package, version), None))
            print(package, version, len(out[package][version]), "records", file=sys.stderr)
    if tarballs:
        raise SystemExit(f"sdists of releases that RELEASES does not name: {sorted(tarballs)}")
    write_records(records, out, wheels)


def main(argv: list[str]) -> int:
    here = os.path.dirname(os.path.abspath(__file__))
    default = os.path.join(here, "..", "..", "plugins", "pickle-scanner", "scanner.py")
    rest = argv[2:]

    def opt(name: str, fallback: str) -> str:
        return rest[rest.index(name) + 1] if name in rest and rest.index(name) + 1 < len(rest) else fallback

    if len(argv) >= 3 and argv[1] == "probe":
        print(json.dumps(probe(argv[2])))
        return 0
    if len(argv) >= 2 and argv[1] == "check":
        problems = check(rest[0] if rest and not rest[0].startswith("--") else default, opt("--records", RECORDS_DIR))
        print("\n".join(problems) or "ok")
        return 1 if problems else 0
    if len(argv) >= 2 and argv[1] == "read":
        read(opt("--probed", ""), [rest[i + 1] for i, a in enumerate(rest) if a == "--root" and i + 1 < len(rest)],
             opt("--records", RECORDS_DIR), [rest[i + 1] for i, a in enumerate(rest) if a == "--sdist" and i + 1 < len(rest)])
        return 0
    if len(argv) >= 2 and argv[1] == "build":
        scanner, records = opt("--scanner", default), opt("--records", RECORDS_DIR)
        if rest and not rest[0].startswith("--"):
            build(os.path.abspath(rest[0]), scanner, records)
        else:
            write_blocks(scanner, records)
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
