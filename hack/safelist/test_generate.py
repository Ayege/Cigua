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


class BlockTest(unittest.TestCase):
    VERSIONS = {"sklearn": ["1.0.0"], "keras": ["3.0.0"]}

    def write(self, text):
        path = os.path.join(tempfile.mkdtemp(), "scanner.py")
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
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

    def test_the_block_of_the_scanner_is_the_one_that_was_generated(self):
        self.assertEqual(generate.check(SCANNER), [])


if __name__ == "__main__":
    unittest.main()
