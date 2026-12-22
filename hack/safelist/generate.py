#!/usr/bin/env python3
"""Makes the safe list of scikit-learn and Keras classes of the pickle scanner from pinned releases (stdlib only).

    python3 -I generate.py build WORKDIR [--scanner PATH] [--dump DIR] [--records DIR [--refresh PKG,..]]  # install, read, filter, write the blocks
    python3 -I generate.py check [PATH]                                  # offline: the block in scanner.py matches its hash
    python3 -I generate.py probe PACKAGE                                 # internal: run by the python of one release

`build` installs each pinned release of RELEASES into its own throwaway uv environment under WORKDIR, runs `probe` with
that environment's python (never loading a model: it imports the library's own modules and reads their classes with
`inspect`), keeps the classes the rules below allow, and writes them between the markers of plugins/pickle-scanner/scanner.py
with a header that names the versions and the SHA-256 of the names. `--dump` also writes what each release gave and what
was left out, with the reason; `--records DIR` makes the block again from such a dump with nothing installed. `check` needs
no network.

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
  or whose own `__reduce__`, `__setstate__` or `__new__` calls what imports or runs by name (HOOK_CALLS), or that
  EXCLUDED names after its source was read, stays out. Every exclusion has its reason in the output.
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
import hashlib
import json
import os
import re
import subprocess
import sys

BEGIN = "# BEGIN GENERATED SAFE CLASSES (hack/safelist/generate.py)"
END = "# END GENERATED SAFE CLASSES"

# What is installed: the pinned releases, the python of the environment and what the library needs to import. Several
# minors, because a class moves between them (sklearn.compose._column_transformer._RemainderColsList is new in 1.4;
# _loss.CyHalfBinomialLoss is `sklearn._loss._loss` in 1.3 and `_loss` in 1.5).
RELEASES = {
    "sklearn": {"dist": "scikit-learn", "python": "3.12", "env": {},
                "versions": ["1.3.2", "1.4.2", "1.5.2", "1.6.1", "1.7.2", "1.8.0", "1.9.1", "1.10.0"]},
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
               "entry_point", "score_func", "loss_fn", "schedule"}
CODE_PREFIXES = ("on_",)
# A name that the `__reduce__`, `__setstate__` or `__new__` of the class itself must not use: it imports or runs by name,
# or unpickles. Read in the syntax tree of the hook, so a word in a comment or a docstring is not one.
HOOK_NAMES = {"eval", "exec", "compile", "__import__", "import_module", "importlib", "getattr", "setattr", "globals",
              "locals", "pickle", "loads", "load", "subprocess", "system", "popen", "open", "run_path", "run_module"}
HOOKS = ("__reduce__", "__reduce_ex__", "__setstate__", "__new__", "__getnewargs__", "__getnewargs_ex__")
MAX_DEPTH = 3  # classes inside classes

# Classes that take a function parameter of CODE_PARAMS and are kept for it: the feature selectors store `score_func` in
# `__init__`, and loading a pickle never runs `__init__` (BUILD restores the state), so what the state names is judged by its
# own name (the score functions of FUNCTIONS pass, any other global is reported). Only the parameters named here, and a class
# with another code parameter, a hook that runs things or an `EXCLUDED` entry is still left out.
_SELECTION = "sklearn.feature_selection._univariate_selection."
ALLOWED_PARAMS: "dict[str, tuple[tuple[str, ...], str]]" = {
    _SELECTION + name: (("score_func",), "its __init__ only stores the score function; the state's global is judged by its own name")
    for name in ("SelectKBest", "SelectPercentile", "SelectFpr", "SelectFdr", "SelectFwe", "GenericUnivariateSelect", "_BaseFilter")}

# Classes left out after their source was read, with the reason. Filled by reading the output of `build --dump`.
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

    seen, out = set(), []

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
    for hook, found in rec["hooks"].items():
        if not own(package, found["module"]) or not found["source"]:
            continue  # the standard library's (an enum's `__new__`, a namedtuple's) or generated: not read here
        used = names_used(found["source"])
        if used is None:
            return f"{hook} could not be parsed"
        if used & HOOK_NAMES:
            return f"{hook} uses {', '.join(sorted(used & HOOK_NAMES))}"
    return ""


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


def merge(package: str, releases: "dict[str, list[dict]]") -> "tuple[list[str], dict[str, str]]":
    """The names to keep, and the reason for each name left out, over every release read. A name that any release
    excludes is excluded."""
    kept, left = set(), {}
    for version, records in releases.items():
        for rec in records:
            if rec["kind"] == "function":
                continue
            full = f"{rec['module']}.{rec['name']}"
            why = judge(package, rec)
            if why and why != "module not read":
                left[full] = why
            elif not why:
                kept.add(full)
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


def render_functions(versions: "list[str]", kept: "dict[str, str]") -> str:
    """The second block of scanner.py: the functions a pickle may name (SAFE_FUNCTIONS) and the ones it may call with one
    class (NEWOBJ_FUNCTIONS), with the releases they were read in and the hash of the lines `mode name`, sorted."""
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
             f"# {len(kept)} names ({len(refs)} named, {len(news)} called), SHA-256 of the lines `mode name`, sorted: {digest}",
             'SAFE_FUNCTIONS = frozenset("""']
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


def render(versions: "dict[str, list[str]]", names: "dict[str, list[str]]") -> str:
    """The block that goes into scanner.py: markers, a header with the versions and the hash, and the names."""
    every = sorted({n for ns in names.values() for n in ns})
    digest = hashlib.sha256("\n".join(every).encode()).hexdigest()
    lines = [BEGIN, "# Classes of scikit-learn and Keras by the module and name a pickle gives them, read with `inspect` from"]
    for package, vs in versions.items():
        lines.append(f"#   {RELEASES[package]['dist']} {', '.join(vs)}")
    lines += [f"# {len(every)} names, SHA-256 of the names one to a line, sorted: {digest}",
              'SAFE_CLASSES = frozenset("""']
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


def check(path: str) -> list[str]:
    """What is wrong with the block in the scanner: its hash does not match its names, the names are not sorted and
    unique, or a name is not a module and a class."""
    with open(path, encoding="utf-8") as f:
        got = parse(f.read())
    if got is None:
        return ["no generated block"]
    names, want = got
    problems = []
    if hashlib.sha256("\n".join(names).encode()).hexdigest() != want:
        problems.append("the hash in the header is not the hash of the names")
    if names != sorted(set(names)):
        problems.append("the names are not sorted and unique")
    problems += [f"not a module and a name: {n}" for n in names if not re.fullmatch(r"[A-Za-z_][\w]*(\.[A-Za-z_]\w*)+", n)]
    with open(path, encoding="utf-8") as f:
        funcs = parse_functions(f.read())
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
    return problems


def uv(*args: str, env: "dict | None" = None) -> str:
    done = subprocess.run(["uv", *args], capture_output=True, text=True, check=False, env={**os.environ, **(env or {})})
    if done.returncode:
        raise SystemExit(f"uv {' '.join(args)}: {done.stderr.strip()[-600:]}")
    return done.stdout


def build(work: str, scanner: str, dump: str, records: str = "", refresh: "tuple[str, ...]" = ()) -> None:
    releases: "dict[str, dict[str, list[dict]]]" = {}
    for package, spec in RELEASES.items():
        releases[package] = {}
        if records and package not in refresh:  # what an earlier run dumped: the same names, with nothing installed
            with open(os.path.join(records, f"{package}-records.json"), encoding="utf-8") as f:
                dumped = json.load(f)
            if set(dumped) != set(spec["versions"]):
                raise SystemExit(f"{package}: the records are of other releases than RELEASES names")
            releases[package] = {v: dumped[v] for v in spec["versions"]}
            continue
        for version in spec["versions"]:
            env = os.path.join(work, f"{package}-{version}")
            py = os.path.join(env, "bin", "python")
            if not os.path.exists(py):
                uv("venv", "-q", env, "--python", spec["python"])
            uv("pip", "install", "-q", "--python", py, f"{spec['dist']}=={version}", *spec.get("extras", []))
            quiet = subprocess.run([py, "-I", os.path.abspath(__file__), "probe", package], capture_output=True, text=True,
                                   check=False, cwd=work, env={**os.environ, **spec["env"]})
            if quiet.returncode:
                raise SystemExit(f"probe {package} {version}: {quiet.stderr.strip()[-600:]}")
            releases[package][version] = json.loads(quiet.stdout.splitlines()[-1])
            print(package, version, len(releases[package][version]), "records", file=sys.stderr)
    names, left = {}, {}
    for package, by_version in releases.items():
        names[package], left[package] = merge(package, by_version)
    block = render({p: list(v) for p, v in releases.items()}, names)
    kept_functions: "dict[str, str]" = {}
    for package, by_version in releases.items():
        kept, why = merge_functions(package, by_version)
        kept_functions.update(kept)
        left[package].update(why)
    function_block = render_functions(list(releases["sklearn"]), kept_functions)
    if dump:
        os.makedirs(dump, exist_ok=True)
        for package in releases:
            with open(os.path.join(dump, f"{package}-left-out.tsv"), "w", encoding="utf-8") as f:
                for full, why in left[package].items():
                    print(full, why, sep="\t", file=f)
            with open(os.path.join(dump, f"{package}-records.json"), "w", encoding="utf-8") as f:
                json.dump(releases[package], f, indent=1, sort_keys=True)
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
    print("wrote", len(kept_functions), "functions,", parse_functions(function_block)[2], file=sys.stderr)


def main(argv: list[str]) -> int:
    here = os.path.dirname(os.path.abspath(__file__))
    default = os.path.join(here, "..", "..", "plugins", "pickle-scanner", "scanner.py")
    if len(argv) >= 3 and argv[1] == "probe":
        print(json.dumps(probe(argv[2])))
        return 0
    if len(argv) >= 2 and argv[1] == "check":
        problems = check(argv[2] if len(argv) > 2 else default)
        print("\n".join(problems) or "ok")
        return 1 if problems else 0
    if len(argv) >= 3 and argv[1] == "build":
        rest = argv[3:]
        scanner = rest[rest.index("--scanner") + 1] if "--scanner" in rest else default
        dump = rest[rest.index("--dump") + 1] if "--dump" in rest else ""
        records = rest[rest.index("--records") + 1] if "--records" in rest else ""
        refresh = tuple(rest[rest.index("--refresh") + 1].split(",")) if "--refresh" in rest else ()
        build(os.path.abspath(argv[2]), scanner, dump, records, refresh)
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
