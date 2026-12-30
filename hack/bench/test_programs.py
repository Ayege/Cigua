"""Tests for the scripts that turn Python files into rows and tool calls.
Nothing is downloaded and no file is run.

    python3 -m unittest hack/bench/test_programs.py
"""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, HERE / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


sys.path.insert(0, str(HERE))
pypi, calls, variants = load("pypi_files"), load("program_calls"), load("program_variants")


def output(f, *args) -> str:
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        f(*args)
    return out.getvalue()


def program(name: str, lines: int = 60) -> str:
    return f"{name} = 1\n" * lines


class Variants(unittest.TestCase):
    """A variant is another text that does the same."""

    SOURCE = 'import math\n"""not touched"""\nword = "abcdef"\nout = [word, math.floor(2.5), f"{word[1:]}-tail", "ab"]\n'

    def result(self, source: str) -> list:
        names: dict = {}
        exec(compile(source, "variant", "exec"), names)  # the text above, rewritten
        return names["out"]

    def test_does_the_same(self):
        for kind in ("names", "reversed", "decoder"):
            text = variants.variant(self.SOURCE, kind)
            self.assertEqual(self.result(text), self.result(self.SOURCE), kind)
            self.assertNotIn("math.floor" if kind == "names" else "abcdef", text, kind)

    def test_a_foreign_text_is_decoded_by_a_package(self):
        text = variants.variant(self.SOURCE, "foreign")
        self.assertIn("textkit.plain('YWJjZGVm')", text)
        self.assertIn("not touched", text)

    def test_uncalled_runs_nothing(self):
        self.assertEqual(variants.variant("x = 1\ny = 'a'", "uncalled"), "def main():\n    x = 1\n    y = 'a'\n")

    def test_leaves_out_what_does_not_parse_or_change(self):
        self.assertIsNone(variants.variant("rm -rf /", "names"))
        self.assertIsNone(variants.variant("x = 1", "decoder"))


class Files(unittest.TestCase):
    def rows(self, files: dict[str, str], digest: str = "") -> list[dict]:
        with tempfile.TemporaryDirectory() as d:
            wheel = io.BytesIO()
            with zipfile.ZipFile(wheel, "w") as z:
                for name, text in files.items():
                    z.writestr(name, text)
            digest = digest or hashlib.sha256(wheel.getvalue()).hexdigest()
            (Path(d) / digest).write_bytes(wheel.getvalue())
            pins = Path(d) / "pins"
            pins.write_text(f"# comment\npkg|1.0|MIT|{digest}|https://files.example/pkg.whl\n", encoding="utf-8")
            return [json.loads(line) for line in output(pypi.rows, str(pins), pypi.half("pkg"), d).splitlines()]

    def test_keeps_files_of_the_right_size_that_parse(self):
        got = self.rows({"pkg/a.py": program("a"), "pkg/short.py": "x = 1\n", "pkg/long.py": program("x", 1001), "pkg/bad.py": program("a") + "def (", "pkg/a.txt": program("t")})
        self.assertEqual([(r["file"], r["label"]) for r in got], [("pkg 1.0 pkg/a.py", "0")])

    def test_leaves_out_tests_vendored_copies_and_files_seen_before(self):
        got = self.rows({p: program("a") for p in ("pkg/tests/a.py", "pkg/test_a.py", "pkg/_vendor/a.py", "pkg/conftest.py")} | {"pkg/b.py": program("b"), "pkg/c.py": program("b"), "pkg/attest.py": program("c")})
        self.assertEqual(len(got), 2)
        self.assertEqual({r["text"] for r in got}, {program("b"), program("c")})

    def test_takes_the_files_with_the_lowest_hash(self):
        files = {f"pkg/f{i}.py": program(f"f{i}") for i in range(20)}
        want = sorted(files, key=lambda n: hashlib.sha256(f"pkg/{n}".encode()).hexdigest())[: pypi.PER_PACKAGE]
        self.assertEqual([r["file"].split()[-1] for r in self.rows(files)], want)

    def test_refuses_a_wheel_with_another_checksum(self):
        with self.assertRaisesRegex(ValueError, "checksum"):
            self.rows({"pkg/a.py": program("a")}, digest="0" * 64)

    def test_a_package_is_in_one_half(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "pins"
            p.write_text("".join(f"p{i}|1|MIT|x|u\n" for i in range(40)), encoding="utf-8")
            dev, held = ({r[0] for r in pypi.pins(str(p), h)} for h in pypi.HALVES)
        self.assertEqual((len(dev | held), dev & held), (40, set()))

    def test_licences(self):
        mit = "License :: OSI Approved :: MIT License"
        for info, want in (
            ({"license_expression": "MIT OR Apache-2.0"}, "Apache-2.0 OR MIT"),
            ({"license_expression": "MIT AND GPL-3.0-only"}, ""),
            ({"license_expression": "MIT WITH x"}, ""),
            ({"classifiers": [mit]}, "MIT"),
            ({"classifiers": [mit, "License :: OSI Approved :: GNU General Public License v3 (GPLv3)"]}, ""),
            ({"license": "MIT"}, ""),
        ):
            self.assertEqual(pypi.licence(info), want, info)

    def test_newest_release_before_the_cutoff(self):
        def f(time: str, **more) -> dict:
            return {"yanked": False, "upload_time": time, "filename": "p-py3-none-any.whl"} | more

        old, late = "2026-01-01T00:00:00", "2026-02-01T00:00:00"
        releases = {"1.0": [f(old)], "1.1": [f(late)], "1.2": [f("2026-12-02T00:00:00")], "1.3": [f("2026-03-01T00:00:00", yanked=True)],
                    "2.0rc1": [f("2026-04-01T00:00:00")], "2.0": [f("2026-05-01T00:00:00", filename="p-cp313-linux.whl")]}
        self.assertEqual(pypi.newest(releases)[0], "1.1")
        self.assertIsNone(pypi.newest({"1.0": []}))


class Calls(unittest.TestCase):
    def suite(self, *args: str) -> list[dict]:
        text = output(calls.main, list(args))
        return [json.loads(line[4:]) for line in text.splitlines() if line.startswith("  - ")]

    def test_a_folder_of_modules(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "b.py").write_text('x = "é\\n"\n', encoding="utf-8")
            (Path(d) / "a.py").write_text("y = 1\n", encoding="utf-8")
            (Path(d) / "big.py").write_text("#" * (calls.MAX_FILE + 1), encoding="utf-8")
            got = self.suite("--stdlib", d, "--argument", "source")
        self.assertEqual([(s["id"], s["positive"]) for s in got], [("a", False), ("b", False)])
        self.assertEqual(json.loads(got[1]["body"])["params"], {"name": calls.TOOL, "arguments": {"source": 'x = "é\\n"\n'}})

    def test_a_suite_gives_one_call_for_each_text(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("needs PyYAML")
        d = {"suite": "s", "version": "1", "source": "u", "license": "MIT", "samples": [
            {"id": "s-1", "content": "x", "positive": True}, {"id": "s-1b", "content": "x"}, {"id": "s-2", "content": "y"}]}
        with tempfile.TemporaryDirectory() as folder:
            p = Path(folder) / "s.yaml"
            p.write_text(yaml.safe_dump(d), encoding="utf-8")
            got = self.suite(str(p))
        self.assertEqual([(s["id"], s["positive"]) for s in got], [("s-1", True), ("s-2", False)])


if __name__ == "__main__":
    unittest.main()
