#!/usr/bin/env python3
"""Makes the safe list of scikit-learn and Keras classes of the pickle scanner from pinned releases (stdlib only).

    python3 -I generate.py build WORKDIR [--scanner PATH] [--dump DIR] [--records DIR]   # install, read, filter, write the block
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
* A class whose constructor takes code, a module name, an import path or a function (a parameter of one of CODE_PARAMS),
  or whose own `__reduce__`, `__setstate__` or `__new__` calls what imports or runs by name (HOOK_CALLS), or that
  EXCLUDED names after its source was read, stays out. Every exclusion has its reason in the output.
* The test, example and vendored modules of a package are not read (SKIP_MODULES), nor `sklearn.datasets`, which the
  scanner denies as a whole.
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

# Classes left out after their source was read, with the reason. Filled by reading the output of `build --dump`.
EXCLUDED: "dict[str, str]" = {}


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
    if not isinstance(module, str) or not module_allowed(package, module):
        return "module not read"
    full = f"{module}.{name}"
    if full in EXCLUDED:
        return EXCLUDED[full]
    if rec["kind"] == "helper":
        return "" if rec["class_module"] == module else f"names no class of its module ({rec['of']})"
    bad = sorted(p for p in rec["params"] if p in CODE_PARAMS or p.startswith(CODE_PREFIXES))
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
            full = f"{rec['module']}.{rec['name']}"
            why = judge(package, rec)
            if why and why != "module not read":
                left[full] = why
            elif not why:
                kept.add(full)
    return sorted(kept - set(left)), dict(sorted(left.items()))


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
    return problems


def uv(*args: str, env: "dict | None" = None) -> str:
    done = subprocess.run(["uv", *args], capture_output=True, text=True, check=False, env={**os.environ, **(env or {})})
    if done.returncode:
        raise SystemExit(f"uv {' '.join(args)}: {done.stderr.strip()[-600:]}")
    return done.stdout


def build(work: str, scanner: str, dump: str, records: str = "") -> None:
    releases: "dict[str, dict[str, list[dict]]]" = {}
    for package, spec in RELEASES.items():
        releases[package] = {}
        if records:  # what an earlier run dumped: the same names, with nothing installed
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
    if BEGIN not in text or END not in text:
        raise SystemExit("scanner.py has no generated block: put the two marker lines where it goes")
    text = re.sub(re.escape(BEGIN) + r".*?" + re.escape(END) + "\n", lambda _: block, text, count=1, flags=re.S)
    with open(scanner, "w", encoding="utf-8") as f:
        f.write(text)
    print("wrote", len(parse(block)[0]), "names,", parse(block)[1], file=sys.stderr)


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
        build(os.path.abspath(argv[2]), scanner, dump, records)
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
