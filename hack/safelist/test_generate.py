"""Tests of generate.py on made-up records: no network, and no package is installed or imported."""

import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import generate  # noqa: E402

SCANNER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "plugins", "pickle-scanner", "scanner.py")


def cls(module, name, params=(), hooks=None):
    return {"kind": "class", "module": module, "name": name, "params": list(params), "hooks": hooks or {}}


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
                      "on_epoch_end", "on_batch_begin"):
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
            "1": [cls("sklearn.m", "A"), cls("sklearn.m", "B", ["func"]), cls("sklearn.m", "Nested.Inner")],
            "2": [cls("sklearn.m", "A"), cls("sklearn.m", "B"), cls("sklearn.m", "C")]})
        self.assertEqual(kept, ["sklearn.m.A", "sklearn.m.C", "sklearn.m.Nested.Inner"])
        self.assertEqual(list(left), ["sklearn.m.B"])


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

    def test_check_finds_a_name_added_by_hand(self):
        block = generate.render({"sklearn": ["1"]}, {"sklearn": ["sklearn.b.B"]})
        self.assertEqual(generate.check(self.write(block)), [])
        self.assertTrue(generate.check(self.write(block.replace("    sklearn.b.B\n", "    sklearn.b.B\n    sklearn.b.C\n"))))
        self.assertTrue(generate.check(self.write(block.replace("    sklearn.b.B\n", "    sklearn.b.B\n    sklearn.b\n"))))
        self.assertTrue(generate.check(self.write("x = 1\n")))
        self.assertEqual(generate.check(self.write(block, functions=False)), ["no generated block of functions"])

    def test_check_finds_a_function_added_by_hand(self):
        block = generate.render({"sklearn": ["1"]}, {"sklearn": ["sklearn.b.B"]})
        self.assertEqual(generate.check(self.write(block)), [])
        text = self.FUNCTIONS
        for bad in (text.replace("    numpy.mean\n", "    numpy.mean\n    numpy.median\n"),  # a name the table does not hold
                    text.replace("    numpy.mean\n", ""),  # a name removed: the hash
                    text.replace("    sklearn.neighbors._kd_tree.newObj\n", "    sklearn.neighbors._kd_tree.newObj\n    numpy.mean\n"),
                    text.replace("numpy.mean", "numpy.Mean")):
            path = self.write(block, functions=False)
            with open(path, "a", encoding="utf-8") as f:
                f.write(bad)
            self.assertTrue(generate.check(path), bad)
        path = self.write(block, functions=False)  # a function moved from named to called
        with open(path, "a", encoding="utf-8") as f:
            f.write(text.replace("    numpy.mean\n", "").replace('""".split())\nNEWOBJ', '""".split())\nNEWOBJ').replace(
                "    sklearn.neighbors._kd_tree.newObj\n", "    sklearn.neighbors._kd_tree.newObj\n    numpy.mean\n"))
        self.assertTrue(generate.check(path))

    def test_the_block_of_the_scanner_is_the_one_that_was_generated(self):
        self.assertEqual(generate.check(SCANNER), [])


if __name__ == "__main__":
    unittest.main()
