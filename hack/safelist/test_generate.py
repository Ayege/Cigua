"""Tests of generate.py on made-up records and made-up package trees: no network, and no package is installed, imported
or run (the reader reads the files of a tree as text)."""

import hashlib
import io
import json
import os
import shutil
import sys
import tarfile
import tempfile
import textwrap
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import generate  # noqa: E402

SCANNER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "plugins", "pickle-scanner", "scanner.py")


def cls(module, name, params=(), hooks=None, load=None, unread=None):
    """A record of a class as the probe gives it (hooks with their source) and the reader fills in (load, unread)."""
    rec = {"kind": "class", "module": module, "name": name, "params": list(params), "hooks": hooks or {},
           "load": {} if load is None else load}
    if unread:
        rec["unread"] = unread
    return rec


def helper(module, of, class_module="same"):
    return {"kind": "helper", "module": module, "name": "__pyx_unpickle_" + of, "of": of,
            "class_module": module if class_module == "same" else class_module}


def hook(src, module="sklearn.x"):
    return {"module": module, "source": src}


class JudgeTest(unittest.TestCase):
    def test_a_plain_class_is_kept(self):
        self.assertEqual(generate.judge("sklearn", cls("sklearn.calibration", "_CalibratedClassifier", ["estimator"])), "")
        self.assertEqual(generate.judge("sklearn", cls("_loss", "CyHalfBinomialLoss")), "")  # a Cython type of a meson build

    def test_a_helper_is_kept_only_for_a_class_of_its_own_module(self):
        self.assertEqual(generate.judge("sklearn", helper("_loss", "CyHalfMultinomialLoss")), "")
        self.assertIn("no class", generate.judge("sklearn", helper("_loss", "Enum", class_module=None)))  # Cython's own Enum
        self.assertIn("no class", generate.judge("sklearn", helper("_loss", "Other", class_module="sklearn.elsewhere")))

    def test_a_constructor_that_takes_code_or_a_function_is_left_out(self):
        for param in ("func", "inverse_func", "fn", "function", "callable", "code", "module", "import_path", "score_func",
                      "on_epoch_end", "on_batch_begin", "preprocessing_function"):
            self.assertIn("constructor takes", generate.judge("sklearn", cls("sklearn.m", "C", ["a", param])), param)

    def test_the_feature_selectors_are_kept_for_score_func_alone(self):
        sel = "sklearn.feature_selection._univariate_selection"
        for name in ("SelectKBest", "SelectPercentile", "SelectFpr", "SelectFdr", "SelectFwe", "GenericUnivariateSelect", "_BaseFilter"):
            self.assertEqual(generate.judge("sklearn", cls(sel, name, ["score_func", "k"])), "", name)
            # another code parameter, or a hook that runs things, still leaves it out
            self.assertIn("func", generate.judge("sklearn", cls(sel, name, ["score_func", "func"])), name)
            self.assertIn("eval", generate.judge("sklearn", cls(sel, name, ["score_func"], {"__setstate__": hook("def f(self, s):\n    eval(s)")})), name)
        # the same parameter of any other class, or of a class of the same name elsewhere, is not allowed
        for module, name in (("sklearn.other", "SelectKBest"), (sel, "SelectKBestX"), (sel, "FunctionTransformer"), (sel, "_Scorer")):
            self.assertIn("score_func", generate.judge("sklearn", cls(module, name, ["score_func"])), (module, name))
        self.assertIn("func", generate.judge("sklearn", cls("sklearn.preprocessing._function_transformer", "FunctionTransformer", ["func"])))
        self.assertTrue(all(params == ("score_func",) for params, _ in generate.ALLOWED_PARAMS.values()))
        self.assertEqual(len(generate.ALLOWED_PARAMS), 7)

    def test_a_hook_that_imports_or_runs_by_name_is_left_out(self):
        for src in ("def __setstate__(self, s):\n    getattr(self, s['n'])()\n",
                    "def __reduce__(self):\n    return (eval, (self.code,))\n",
                    "def __setstate__(self, s):\n    importlib.import_module(s['m'])\n",
                    "def __new__(cls, v):\n    import pickle\n    return pickle.loads(v)\n",
                    "def __reduce__(self):\n    return (__import__, (self.m,))\n"):
            for name in ("__reduce__", "__setstate__", "__new__", "__reduce_ex__", "__getnewargs__"):
                with self.subTest(f"{src[:30]} {name}"):
                    self.assertIn("uses", generate.judge("sklearn", cls("sklearn.m", "C", hooks={name: hook(src)})))

    def test_a_word_in_a_comment_or_a_docstring_is_not_a_name(self):
        src = 'def __setstate__(self, state):\n    """Used by pickle; no eval or getattr here."""\n    # pickle\n    self.__dict__.update(state)\n'
        self.assertEqual(generate.judge("sklearn", cls("sklearn.m", "C", hooks={"__setstate__": hook(src)})), "")

    def test_a_hook_of_the_standard_library_or_without_source_is_not_read(self):
        bad = "def __new__(cls, v):\n    return getattr(cls, v)\n"
        self.assertEqual(generate.judge("sklearn", cls("sklearn.m", "E", hooks={"__new__": hook(bad, "enum")})), "")
        self.assertEqual(generate.judge("sklearn", cls("sklearn.m", "E", hooks={"__new__": hook("", "sklearn.m")})), "")
        self.assertIn("parsed", generate.judge("sklearn", cls("sklearn.m", "C", hooks={"__new__": hook("def (:", "sklearn.m")})))

    def test_modules_that_are_not_read(self):
        for module in ("sklearn.tests.test_x", "sklearn.utils._testing", "sklearn.externals._packaging.version",
                       "sklearn.datasets._base", "sklearn.utils._mocking", "sklearn.utils.estimator_checks", "sklearn.x.foo_test",
                       "sklearn.x.test_foo"):
            self.assertEqual(generate.judge("sklearn", cls(module, "C")), "module not read", module)

    def test_keras_keeps_its_preprocessing_metrics_and_callbacks_only(self):
        for module in ("keras.src.legacy.preprocessing.text", "keras.src.metrics.accuracy_metrics", "keras.src.callbacks.history"):
            self.assertEqual(generate.judge("keras", cls(module, "C")), "", module)
        for module in ("keras.src.layers.core.dense", "keras.src.models.sequential", "keras.src.saving.saving_lib",
                       "keras.src.saving.serialization_lib", "keras.src.layers.preprocessing.text_vectorization",
                       "keras.src.legacy.saving.serialization", "keras.src.metrics_other", "keras.src.legacy.preprocessingx",
                       "keras.src.metrics.accuracy_metrics_test"):
            self.assertEqual(generate.judge("keras", cls(module, "C")), "module not read", module)

    def test_a_name_written_by_hand_is_left_out(self):
        generate.EXCLUDED["sklearn.m.Hand"] = "reason"
        try:
            self.assertEqual(generate.judge("sklearn", cls("sklearn.m", "Hand")), "reason")
        finally:
            del generate.EXCLUDED["sklearn.m.Hand"]


class MergeTest(unittest.TestCase):
    def test_a_name_that_one_release_excludes_is_excluded(self):
        kept, left = generate.merge("sklearn", {
            "1": [cls("sklearn.m", "A"), cls("sklearn.m", "B", ["func"]), cls("sklearn.m", "Nested.Inner"),
                  cls("sklearn.m", "D", unread="compiled, and the release has no source of it")],
            "2": [cls("sklearn.m", "A"), cls("sklearn.m", "B"), cls("sklearn.m", "C"), cls("sklearn.m", "D")]})
        self.assertEqual(kept, ["sklearn.m.A", "sklearn.m.C", "sklearn.m.Nested.Inner"])
        self.assertEqual(list(left), ["sklearn.m.B", "sklearn.m.D"])

    def test_a_helper_goes_with_its_class(self):
        # `__pyx_unpickle_X` makes an X with `X.__new__(X)`, which runs its `__cinit__`
        kept, left = generate.merge("sklearn", {"1": [cls("sklearn.m", "X", load={"__cinit__": ["builtins.open"]}),
                                                      helper("sklearn.m", "X"), cls("sklearn.m", "Y"), helper("sklearn.m", "Y")]})
        self.assertEqual(kept, ["sklearn.m.Y", "sklearn.m.__pyx_unpickle_Y"])
        self.assertIn("its class is left out", left["sklearn.m.__pyx_unpickle_X"])

    def test_a_class_whose_load_reaches_the_screen_or_was_not_read_is_left_out(self):
        self.assertIn("__init__ reaches builtins.open", generate.judge("sklearn", cls("sklearn.m", "C", load={"__init__": ["builtins.open"]})))
        self.assertIn("not read", generate.judge("sklearn", cls("sklearn.m", "C", unread="its base x is not read")))
        rec = cls("sklearn.m", "C")
        del rec["load"]  # a record the reader never filled in
        self.assertIn("not read", generate.judge("sklearn", rec))
        self.assertEqual(generate.judge("sklearn", cls("sklearn.m", "C", load={"__init__": [], "__setstate__": []})), "")


def fn(module, name, **kw):
    rec = {"kind": "function", "module": module, "name": name, "found": True, "is_class": False, "is_callable": True,
           "home": module, "used": [], "has_source": True}
    rec.update(kw)
    return rec


class FunctionTest(unittest.TestCase):
    def test_a_function_of_its_own_module_is_kept(self):
        self.assertEqual(generate.judge_function(fn("numpy", "mean")), "")
        self.assertEqual(generate.judge_function(fn("sklearn.neighbors._kd_tree", "newObj", has_source=False, used=[])), "")

    def test_a_release_without_it_is_no_objection(self):
        self.assertEqual(generate.judge_function(fn("sklearn.m", "f", found=False)), "absent")
        kept, left = generate.merge_functions("sklearn", {"1": [fn("numpy", "mean")], "2": [fn("numpy", "mean", found=False)]})
        self.assertEqual(kept["numpy.mean"], "ref")

    def test_a_class_or_a_name_defined_elsewhere_or_a_source_that_runs_things_is_left_out(self):
        for rec, why in ((fn("sklearn.m", "f", is_class=True), "class"), (fn("sklearn.m", "f", is_callable=False), "not a function"),
                         (fn("sklearn.m", "f", home="other.module"), "defined in"),
                         (fn("sklearn.m", "f", used=["open", "np"]), "open"), (fn("sklearn.m", "f", used=["eval"]), "eval"),
                         (fn("sklearn.m", "f", used=["subprocess"]), "subprocess"), (fn("sklearn.m", "f", used=["urlopen"]), "urlopen")):
            self.assertIn(why, generate.judge_function(rec))

    def test_one_release_that_objects_leaves_the_name_out(self):
        kept, left = generate.merge_functions("sklearn", {"1": [fn("numpy", "mean")], "2": [fn("numpy", "mean", used=["eval"])]})
        self.assertNotIn("numpy.mean", kept)
        self.assertIn("eval", left["numpy.mean"])

    def test_a_name_that_no_release_holds_is_accounted_for(self):
        kept, left = generate.merge_functions("sklearn", {"1": []})
        self.assertEqual(kept, {})
        self.assertEqual(left["numpy.mean"], "held by no release")

    def test_the_table_names_functions_only(self):
        for full, (package, mode, why) in generate.FUNCTIONS.items():
            self.assertIn(mode, ("ref", "new"), full)
            self.assertTrue(why and package in generate.RELEASES, full)
            module, _, name = full.rpartition(".")
            self.assertFalse(name[:1].isupper(), full)  # a class reads as one
            self.assertTrue(module.split(".")[0] in ("sklearn", "numpy"), full)  # no other package, scipy among them
            if mode == "new":
                self.assertEqual(name, "newObj", full)

    def test_the_block_round_trips(self):
        block = generate.render_functions(["1.0.0", "1.1.0"], {"numpy.mean": "ref", "sklearn.neighbors._kd_tree.newObj": "new"})
        refs, news, _ = generate.parse_functions(block)
        self.assertEqual((refs, news), (["numpy.mean"], ["sklearn.neighbors._kd_tree.newObj"]))
        self.assertIn("scikit-learn 1.0.0, 1.1.0", block)
        namespace = {}
        exec(block[block.index("SAFE_FUNCTIONS = "):block.index(generate.FUNCTIONS_END)], namespace)
        self.assertEqual((sorted(namespace["SAFE_FUNCTIONS"]), sorted(namespace["NEWOBJ_FUNCTIONS"])), (refs, news))
        # the mode is part of the hash: the same names in the other list are another block
        other = generate.render_functions(["1.0.0", "1.1.0"], {"numpy.mean": "new", "sklearn.neighbors._kd_tree.newObj": "ref"})
        self.assertNotEqual(generate.parse_functions(other)[2], generate.parse_functions(block)[2])


class BlockTest(unittest.TestCase):
    VERSIONS = {"sklearn": ["1.0.0"], "keras": ["3.0.0"]}

    FUNCTIONS = generate.render_functions(["1.0.0"], {"numpy.mean": "ref", "sklearn.neighbors._kd_tree.newObj": "new"})

    def write(self, text, functions=True):
        path = os.path.join(tempfile.mkdtemp(), "scanner.py")
        with open(path, "w", encoding="utf-8") as f:
            f.write(text + (self.FUNCTIONS if functions else ""))
        return path

    def test_the_block_round_trips_and_its_hash_is_that_of_its_names(self):
        block = generate.render(self.VERSIONS, {"sklearn": ["sklearn.b.B", "_loss.A"], "keras": ["keras.k.K"]})
        names, _ = generate.parse(block)
        self.assertEqual(names, ["_loss.A", "keras.k.K", "sklearn.b.B"])
        self.assertIn("scikit-learn 1.0.0", block)
        self.assertIn("keras 3.0.0", block)
        self.assertEqual(generate.render(self.VERSIONS, {"sklearn": ["_loss.A", "sklearn.b.B"], "keras": ["keras.k.K"]}), block)
        namespace = {}
        exec(block[block.index("SAFE_CLASSES"):block.index(generate.END)], namespace)  # a made-up assignment of names
        self.assertEqual(sorted(namespace["SAFE_CLASSES"]), names)

    def test_the_block_of_the_scanner_is_the_one_that_was_generated(self):
        self.assertEqual(generate.check(SCANNER), [])


SMALL = {"sklearn": {"dist": "scikit-learn", "python": "3.12", "env": {}, "versions": ["1.0.0", "1.1.0"]},
         "keras": {"dist": "keras", "python": "3.12", "env": {}, "versions": ["3.0.0"]}}
SCANNER_TEXT = ('SAFE_EXACT = {"collections.OrderedDict", "tensorflow.python.keras.metrics.Mean"}\n'
                + generate.BEGIN + "\n" + generate.END + "\n" + generate.FUNCTIONS_BEGIN + "\n" + generate.FUNCTIONS_END + "\n"
                + '_CLASS_PACKAGES = ("torch.nn.", "pandas.core.")\n')


class CheckTest(unittest.TestCase):
    """check() on a scanner and records made here, with two made-up releases of scikit-learn and one of Keras."""

    def setUp(self):
        patch = mock.patch.object(generate, "RELEASES", SMALL)
        patch.start()
        self.addCleanup(patch.stop)
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.records = os.path.join(self.dir, "records")
        read = {"sklearn": {"1.0.0": [cls("sklearn.b", "B"), cls("sklearn.b", "Out", load={"__init__": ["os.listdir"]}),
                                      fn("numpy", "mean")],
                            "1.1.0": [cls("sklearn.b", "B"), fn("numpy", "mean")]},
                "keras": {"3.0.0": [cls("keras.src.metrics.m", "K")]}}
        wheels = {p: {v: {"wheel": f"{p}-{v} py3-none-any"} for v in spec["versions"]} for p, spec in SMALL.items()}
        generate.write_records(self.records, read, wheels)
        self.scanner = os.path.join(self.dir, "scanner.py")
        with open(self.scanner, "w", encoding="utf-8") as f:
            f.write(SCANNER_TEXT)
        generate.write_blocks(self.scanner, self.records)
        with open(self.scanner, encoding="utf-8") as f:
            self.text = f.read()

    def problems(self, text=None, records=None):
        with open(self.scanner, "w", encoding="utf-8") as f:
            f.write(self.text if text is None else text)
        return generate.check(self.scanner, records or self.records)

    def test_what_the_records_make_passes_and_is_made_again_byte_for_byte(self):
        self.assertEqual(self.problems(), [])
        self.assertIn("    sklearn.b.B\n", self.text)
        self.assertNotIn("sklearn.b.Out", self.text)
        before = self.text
        generate.write_blocks(self.scanner, self.records)
        with open(self.scanner, encoding="utf-8") as f:
            self.assertEqual(f.read(), before)
        with open(os.path.join(self.records, "sklearn-left-out.tsv"), encoding="utf-8") as f:
            self.assertIn("sklearn.b.Out\t__init__ reaches os.listdir\n", f.read())

    def test_a_name_added_or_removed_by_hand(self):
        for bad in (self.text.replace("    sklearn.b.B\n", "    sklearn.b.B\n    sklearn.b.C\n"),
                    self.text.replace("    sklearn.b.B\n", "    sklearn.b.B\n    sklearn.b\n"),
                    self.text.replace("    sklearn.b.B\n", ""),
                    self.text.replace("    numpy.mean\n", "    numpy.mean\n    numpy.median\n")):
            self.assertTrue(self.problems(bad))
        self.assertTrue(self.problems("x = 1\n"))

    def test_the_count_and_the_releases_of_a_header(self):
        count = self.text.replace("# 2 names, SHA-256", "# 3 names, SHA-256")
        self.assertNotEqual(count, self.text)
        self.assertIn("the header counts 3 names, the block holds 2", self.problems(count))
        versions = self.text.replace("#   scikit-learn 1.0.0, 1.1.0\n#   keras", "#   scikit-learn 1.1.0\n#   keras")
        self.assertNotEqual(versions, self.text)
        self.assertTrue(any("releases" in p for p in self.problems(versions)))
        with mock.patch.object(generate, "RELEASES", {**SMALL, "sklearn": {**SMALL["sklearn"], "versions": ["1.0.0", "1.2.0"]}}):
            self.assertTrue(self.problems())
        functions = self.text.replace("# 1 names (1 named, 0 called)", "# 2 names (2 named, 0 called)")
        self.assertNotEqual(functions, self.text)
        self.assertIn("the header of the functions counts other names than the block holds", self.problems(functions))

    def test_records_that_are_not_the_ones_hashed(self):
        path = os.path.join(self.records, "keras.jsonl")
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps({**cls("keras.src.metrics.m", "Extra"), "releases": ["3.0.0"]}) + "\n")
        found = self.problems()
        self.assertTrue(any("the records hash to" in p for p in found), found)
        self.assertIn("the block of classes is not the one the records make", found)
        self.assertTrue(self.problems(records=os.path.join(self.dir, "nowhere")))

    def test_the_source_of_a_release_is_the_sdist_that_releases_pins(self):
        pinned = {**SMALL, "sklearn": {**SMALL["sklearn"], "sdists": {"1.0.0": ("scikit-learn-1.0.0.tar.gz", "a" * 64)}}}
        with mock.patch.object(generate, "RELEASES", pinned):
            self.assertTrue(any("sdist" in p for p in self.problems()))  # the records name no sdist
            for line in ({"sdist": "scikit-learn-1.0.0.tar.gz", "sdist_sha256": "b" * 64},
                         {"sdist": "scikit-learn-1.0.1.tar.gz", "sdist_sha256": "a" * 64}):
                self.rewrite_release("1.0.0", line)
                self.assertTrue(any("sdist" in p for p in generate.check(self.scanner, self.records)), line)
            self.rewrite_release("1.0.0", {"sdist": "scikit-learn-1.0.0.tar.gz", "sdist_sha256": "a" * 64})
            self.assertFalse(any("sdist" in p for p in generate.check(self.scanner, self.records)))
        self.assertTrue(any("sdist" in p for p in generate.check(self.scanner, self.records)))  # one RELEASES does not pin

    def rewrite_release(self, version, extra):
        path = os.path.join(self.records, "sklearn.jsonl")
        with open(path, encoding="utf-8") as f:
            lines = f.read().splitlines()
        for i, line in enumerate(lines):
            rec = json.loads(line)
            if rec["kind"] == "release" and rec["version"] == version:
                rec = {k: v for k, v in rec.items() if not k.startswith("sdist")}
                lines[i] = json.dumps({**rec, **extra}, sort_keys=True, separators=(",", ":"))
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")

    def test_a_left_out_table_changed_by_hand(self):
        with open(os.path.join(self.records, "sklearn-left-out.tsv"), "w", encoding="utf-8") as f:
            f.write("")
        self.assertIn("sklearn-left-out.tsv is not the table the records make", self.problems())

    def test_a_binding_after_the_block_or_a_hand_written_name_of_the_packages(self):
        for extra in ("SAFE_CLASSES = SAFE_CLASSES | {'sklearn.x.Y'}\n", "SAFE_CLASSES |= {'sklearn.x.Y'}\n",
                      "SAFE_CLASSES = frozenset()\n", "NEWOBJ_FUNCTIONS = frozenset({'os.system'})\n",
                      "def f():\n    global SAFE_FUNCTIONS\n", "SAFE_EXACT.add('sklearn.x.Y')\n",
                      "SAFE_EXACT.update({'keras.src.x.Y'})\n", "SAFE_EXACT = {'keras.src.x.Y'}\n",
                      "SAFE_EXACT |= {'_loss.Z'}\n", "_CLASS_PACKAGES = ('sklearn.',)\n", "from x import SAFE_CLASSES\n",
                      "for SAFE_CLASSES in []:\n    pass\n", "SAFE_CLASSES.__init__()\n"):
            with self.subTest(extra):
                self.assertTrue(self.problems(self.text + extra))
        # a name of another package by hand, a reading of the set, or the word in a string, is no objection
        for fine in ("SAFE_EXACT.add('tensorflow.python.keras.metrics.Mean')\n", "x = 'sklearn.b.B' in SAFE_CLASSES\n",
                     "y = 'SAFE_CLASSES = frozenset()'\n"):
            with self.subTest(fine):
                self.assertEqual(self.problems(self.text + fine), [])


def tree(files, cleanup=None):
    """A made-up package tree under a new directory: {relative path: text}. Returns the package directory."""
    top = tempfile.mkdtemp()
    if cleanup:
        cleanup(shutil.rmtree, top, True)
    for rel, text in files.items():
        path = os.path.join(top, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(textwrap.dedent(text))
    return os.path.join(top, "sklearn")


class ScreenTest(unittest.TestCase):
    """What a load runs of a class, read in the source of a made-up release (never imported)."""

    ROOT = None

    @classmethod
    def setUpClass(cls):
        cls.ROOT = tree(cleanup=cls.addClassCleanup, files={
            "sklearn/__init__.py": "",
            "sklearn/a.py": '''
                import os
                import socket
                import threading
                from pathlib import Path
                from multiprocessing.pool import ThreadPool
                import joblib
                import numpy as np
                from .b import Channel, helper
                from . import b


                def _walk_dir(path):
                    return [os.path.join(path, f) for f in os.listdir(path)]


                class Opener:
                    def __init__(self, path):
                        self._file = open(path, "wb")


                class OpensLater(Opener):
                    pass


                class Starter:
                    def __init__(self, target):
                        self._t = threading.Thread(target=target)
                        self._t.start()


                class Pool:
                    def __init__(self):
                        self.pool = ThreadPool(4)


                class Sock:
                    def __init__(self, host):
                        self.s = socket.socket()
                        self.s.connect((host, 80))


                class Plain:
                    """Opens nothing: the word open, a docstring and a comment (# os.system) are no call."""

                    def __init__(self, a, b=None, *, c=3):
                        self.a = a
                        self.b = b
                        self.c = [c, len(str(a))]
                        self.d = np.zeros(3)

                    def __setstate__(self, state):
                        self.__dict__.update(state)

                    def save(self, path):  # not run by a load
                        with open(path, "w") as f:
                            f.write("x")


                class Lister:
                    def __init__(self, directory):
                        self.files = _walk_dir(directory)


                class Mkdir:
                    def __init__(self, p):
                        Path(p).mkdir(parents=True)


                class Monitor:
                    def __setstate__(self, state):
                        self.__dict__.update(state)
                        self._channel = Channel(self._log.append)


                class ByModule:
                    def __init__(self):
                        self.x = b.helper()


                class Backend:
                    def __init__(self, name):
                        joblib.parallel_backend(name)


                class Env:
                    def __init__(self, v):
                        os.environ["X"] = v


                class Global:
                    def __init__(self):
                        global _STATE
                        _STATE = 1


                class Patches:
                    def __init__(self):
                        np.load = None


                class Thready(threading.Thread):
                    pass


                class Dict(dict):
                    def __setitem__(self, k, v):
                        os.remove(v)


                class Gets:
                    def __getattr__(self, name):
                        return __import__(name)


                class Dies:
                    def __del__(self):
                        os.unlink(self.path)


                class Escapes:
                    def __init__(self):
                        from .... import outside
                        outside.run()


                class Annotated:
                    def __init__(self, x: "Opener" = None, y: Opener = None):
                        self.x = x
            ''',
            "sklearn/b.py": '''
                from multiprocessing.connection import Listener


                def open_listener(consumer):
                    return Listener(("localhost", 0))


                def helper():
                    import subprocess
                    return subprocess.check_output(["true"])


                class Channel:
                    def __init__(self, consumer):
                        self._address = open_listener(consumer)
            ''',
            "sklearn/c.pyx": '''
                from libc.stdio cimport fopen
                from libc.stdlib cimport malloc

                cdef class Fine:
                    cdef int n

                    def __cinit__(self, int n):
                        self.n = n
                        self.data = malloc(n)

                    def __reduce__(self):
                        return (Fine, (self.n,))


                cdef class Bad:
                    def __cinit__(self, path):
                        self.f = fopen(path, "w")


                class Wrapper(Fine):
                    pass
            ''',
            "sklearn/t.pyx.tp": '''
                {{py:
                suffixes = ['64', '32']
                }}
                {{for name_suffix in suffixes}}
                cdef class Tmpl{{name_suffix}}:
                    def __init__(self):
                        self.x = 0

                {{endfor}}
            ''',
            "sklearn/d.cpython-312-darwin.so": "",
        })

    def screen(self, module, name):
        return generate.Source("sklearn", self.ROOT).screen(module, name)

    def test_a_class_that_only_stores_attributes_is_kept(self):
        for module, name in (("sklearn.a", "Plain"), ("sklearn.a", "Annotated"), ("sklearn.c", "Fine"),
                             ("sklearn.c", "Wrapper"), ("sklearn.t", "Tmpl64"), ("sklearn.t", "Tmpl32")):
            with self.subTest(name):
                load, why = self.screen(module, name)
                self.assertEqual(why, "")
                self.assertTrue(load, name)  # something was read
                self.assertEqual({m: h for m, h in load.items() if h}, {})

    def test_a_class_that_opens_a_file_starts_a_thread_or_opens_a_socket_is_left_out(self):
        for name, method, hit in (("Opener", "__init__", "builtins.open"), ("OpensLater", "__init__", "builtins.open"),
                                  ("Starter", "__init__", "threading.Thread"),
                                  ("Pool", "__init__", "multiprocessing.pool.ThreadPool"),
                                  ("Sock", "__init__", "socket.socket"), ("Lister", "__init__", "os.listdir"),
                                  ("Mkdir", "__init__", ".mkdir"),
                                  ("Monitor", "__setstate__", "multiprocessing.connection.Listener"),
                                  ("ByModule", "__init__", "subprocess.check_output"),
                                  ("Backend", "__init__", "joblib.parallel_backend"), ("Env", "__init__", "<environ>"),
                                  ("Global", "__init__", "<global>"), ("Patches", "__init__", "<module-attr>"),
                                  ("Dict", "__setitem__", "os.remove"), ("Gets", "__getattr__", "builtins.__import__"),
                                  ("Dies", "__del__", "os.unlink")):
            with self.subTest(name):
                load, why = self.screen("sklearn.a", name)
                self.assertEqual(why, "")
                self.assertIn(hit, load[method])
                self.assertIn(f"{method} reaches", generate.judge("sklearn", {**cls("sklearn.a", name), "load": load}))
        load, why = self.screen("sklearn.c", "Bad")
        self.assertIn("libc.stdio.fopen", load["__cinit__"])

    def test_what_cannot_be_read_leaves_the_class_out(self):
        for module, name, reason in (("sklearn.d", "Compiled", "compiled"), ("sklearn.a", "Thready", "threading.Thread"),
                                     ("sklearn.a", "NoSuchClass", "no definition"), ("sklearn.nowhere", "X", "no source"),
                                     ("sklearn.a", "Escapes", "not in the source")):
            with self.subTest(name):
                load, why = self.screen(module, name)
                self.assertIn(reason, why)
                self.assertIn("not read", generate.judge("sklearn", {**cls(module, name), "load": load, "unread": why}))

    def test_read_release_records_names_only(self):
        rec = cls("sklearn.a", "Opener", ["path"], {"__new__": hook("def __new__(cls): return object.__new__(cls)", "sklearn.a")})
        del rec["load"]
        out = generate.read_release("sklearn", self.ROOT, [rec, cls("sklearn.tests.t", "T"), helper("sklearn.c", "Fine"),
                                                            {"kind": "root", "path": self.ROOT}])
        self.assertEqual(out[0]["load"]["__init__"], ["builtins.open"])
        self.assertEqual(out[0]["own"], {"__new__": []})
        self.assertNotIn("hooks", out[0])  # no source is kept
        self.assertEqual(out[1], {"kind": "class", "module": "sklearn.tests.t", "name": "T"})  # a module not read: the name
        self.assertEqual(len(out), 3)
        self.assertNotIn("def ", json.dumps(out))

    def test_the_release_a_directory_holds_is_checked(self):
        # a wheel's .dist-info or an sdist's PKG-INFO beside the package says which release it is; another is refused
        sdist = tree(cleanup=self.addCleanup, files={"sklearn/__init__.py": "", "PKG-INFO": "Name: scikit-learn\nVersion: 1.3.2\n"})
        self.assertIn("pkg_info_sha256", generate.wheel_of("sklearn", sdist, "1.3.2"))
        for version in ("1.3.20", "1.3", "1.4.2"):
            with self.assertRaises(SystemExit):
                generate.wheel_of("sklearn", sdist, version)
        with self.assertRaises(SystemExit):
            generate.wheel_of("sklearn", self.ROOT, "1.3.2")  # neither


def tarball(members, cleanup):
    """A gzipped tar under a new directory: {name: text, or ("link", target)}. Returns its path and its SHA-256."""
    top = tempfile.mkdtemp()
    cleanup(shutil.rmtree, top, True)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for name, text in members.items():
            info = tarfile.TarInfo(name)
            if isinstance(text, tuple):
                info.type, info.linkname = tarfile.SYMTYPE, text[1]
                t.addfile(info)
                continue
            data = textwrap.dedent(text).encode()
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    path = os.path.join(top, "scikit-learn-1.0.0.tar.gz")
    with open(path, "wb") as f:
        f.write(buf.getvalue())
    return path, hashlib.sha256(buf.getvalue()).hexdigest()


class CythonValueTest(unittest.TestCase):
    """A value of a Cython class (`valid_metrics = ...`) is read as one of a Python class is, also through a base."""

    def screen(self, value):
        root = tree({
            "sklearn/__init__.py": "",
            "sklearn/_tree.pyx": f"""
                import os
                NAMES = make(["euclidean"])

                cdef class Base:
                    names = {value}

                    def __init__(self, n):
                        self.n = n

                cdef class Tree(Base):
                    pass
                """,
            "sklearn/kde.py": """
                from ._tree import Tree

                class Density:
                    def __init__(self, metric):
                        if metric not in Tree.names:
                            raise ValueError(metric)

                class Other:
                    def __init__(self, metric):
                        Tree.nothing
                """}, self.addCleanup)
        source = generate.Source("sklearn", root)
        return source.screen("sklearn.kde", "Density"), source.screen("sklearn.kde", "Other")

    def test_a_value_is_read_and_what_it_names_is_screened(self):
        (acts, why), (_, other) = self.screen("NAMES")
        self.assertEqual((acts.get("__init__", []), why), ([], ""))
        self.assertIn("sklearn._tree.Tree.nothing", other)  # a name the source does not hold still fails closed
        (acts, why), _ = self.screen("os.listdir('/')")
        self.assertTrue(why or any("os." in n for n in acts["__init__"]), (acts, why))


class SdistTest(unittest.TestCase):
    """A wheel that ships a module compiled, with no .pyx, is read with the Cython source of its release's pinned sdist."""

    WHEEL = {"sklearn/__init__.py": "", "sklearn/p.py": "from .d import Compiled\n",
             "sklearn/d.cpython-312-darwin.so": "", "sklearn/e.cpython-312-darwin.so": ""}
    SDIST = {"scikit-learn-1.0.0/PKG-INFO": "Name: scikit-learn\nVersion: 1.0.0\n",
             "scikit-learn-1.0.0/sklearn/__init__.py": "", "scikit-learn-1.0.0/sklearn/p.py": "from .d import Compiled\n",
             "scikit-learn-1.0.0/sklearn/d.pyx": """
                 cdef class Compiled:
                     def __cinit__(self, int n):
                         self.n = n

                 cdef class Opens:
                     def __cinit__(self, path):
                         self.f = open(path, "w")
             """,
             # a module that the wheel holds as source is read from the wheel, never from the sdist
             "scikit-learn-1.0.0/sklearn/q.pyx": "cdef class Q:\n    def __cinit__(self):\n        open('x')\n"}

    def setUp(self):
        self.wheel = tree(dict(self.WHEEL, **{"sklearn/q.pyx": "cdef class Q:\n    def __cinit__(self):\n        self.x = 1\n"}),
                          cleanup=self.addCleanup)
        self.path, digest = tarball(self.SDIST, self.addCleanup)
        self.pin(digest)

    def pin(self, digest, members=None):
        pins = {**SMALL["sklearn"], "sdists": {"1.0.0": ("scikit-learn-1.0.0.tar.gz", digest)}}
        patch = mock.patch.object(generate, "RELEASES", {**SMALL, "sklearn": pins})
        patch.start()
        self.addCleanup(patch.stop)

    def source(self, path=None):
        work = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, work, True)
        return generate.sdist_source("sklearn", "1.0.0", path or self.path, work, self.wheel)

    def test_a_compiled_module_is_read_from_the_sdist_and_screened(self):
        load, why = generate.Source("sklearn", self.wheel).screen("sklearn.d", "Compiled")
        self.assertIn("compiled", why)  # the wheel alone cannot be read
        root, info = self.source()
        self.assertEqual(info, {"sdist": "scikit-learn-1.0.0.tar.gz", "sdist_sha256": generate.RELEASES["sklearn"]["sdists"]["1.0.0"][1]})
        src = generate.Source("sklearn", self.wheel, root)
        self.assertEqual(src.screen("sklearn.d", "Compiled"), ({"__cinit__": []}, ""))
        load, why = src.screen("sklearn.d", "Opens")
        self.assertEqual((load["__cinit__"], why), (["builtins.open"], ""))
        self.assertEqual(src.screen("sklearn.q", "Q"), ({"__cinit__": []}, ""))  # the wheel's own source wins
        self.assertIn("compiled", src.screen("sklearn.e", "E")[1])  # a module the sdist does not hold stays unread

    def test_an_sdist_that_is_not_the_pinned_one_or_not_the_wheels_source_is_refused(self):
        bad = {"another hash": None,
               "a .py of the wheel that differs": {**self.SDIST, "scikit-learn-1.0.0/sklearn/p.py": "import os\n"},
               "a .py of the wheel that is missing": {k: v for k, v in self.SDIST.items() if not k.endswith("p.py")},
               "another release": {**self.SDIST, "scikit-learn-1.0.0/PKG-INFO": "Name: scikit-learn\nVersion: 1.0.1\n"},
               "a member outside the folder": {**self.SDIST, "../outside.pyx": "x = 1\n"},
               "a link": {**self.SDIST, "scikit-learn-1.0.0/sklearn/d.pyx": ("link", "/etc/passwd")}}
        for label, members in bad.items():
            with self.subTest(label):
                path, digest = tarball(members, self.addCleanup) if members else (self.path, "0" * 64)
                self.pin(digest)
                with self.assertRaises(SystemExit):
                    self.source(path)
                self.assertFalse(os.path.exists(os.path.join(os.path.dirname(path), "outside.pyx")))
        with mock.patch.object(generate, "RELEASES", SMALL):  # a release that RELEASES pins no sdist for
            with self.assertRaises(SystemExit):
                self.source()

    def test_the_folder_it_is_unpacked_in_must_be_new(self):
        work = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, work, True)
        with open(os.path.join(work, "x"), "w", encoding="utf-8") as f:
            f.write("")
        with self.assertRaises(SystemExit):
            generate.sdist_source("sklearn", "1.0.0", self.path, work, self.wheel)


if __name__ == "__main__":
    unittest.main()
