"""Tests for split_suite.py.

    python3 -m unittest hack/bench/test_split_suite.py
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("split_suite", HERE / "split_suite.py")
split_suite = importlib.util.module_from_spec(spec)
spec.loader.exec_module(split_suite)


def sample(case: str, content: str = "x") -> str:
    return f"- content: {content}\n  detection: CG-SQL-001\n  id: {case}\n  positive: true\n"


def suite(samples: list[str], name: str = "s") -> str:
    return f"license: MIT\nsamples:\n{''.join(samples)}source: here\nsuite: {name}\nversion: v1\n"


class Split(unittest.TestCase):
    def test_every_sample_is_in_one_half_with_its_bytes(self):
        samples = [sample(f"s-{i}", f"|-\n    line {i}\u2028- x\x0b- y\n\n    - id: other\n    suite: y") for i in range(200)]
        name, halves = split_suite.split(suite(samples))
        self.assertEqual(name, "s")
        for s in samples:
            self.assertEqual(sum(s in text for text, _ in halves.values()), 1)
        self.assertEqual(sum(n for _, n in halves.values()), 200)
        for h, (text, n) in halves.items():
            self.assertGreater(n, 60)
            self.assertTrue(text.startswith("license: MIT\nsamples:\n- "))
            self.assertTrue(text.endswith(f"source: here\nsuite: s-{h}\nversion: v1\n"))

    def test_the_half_depends_on_the_suite_and_the_case_alone(self):
        cases = [f"s-{i}" for i in range(50)]
        one = [split_suite.half("s", c) for c in cases]
        # Fixed values: another hash would be another split.
        self.assertEqual(one[:8], PINNED)
        self.assertNotEqual(one, [split_suite.half("t", c) for c in cases])
        _, whole = split_suite.split(suite([sample(c) for c in cases]))
        _, back = split_suite.split(suite([sample(c) for c in reversed(cases)]))
        for h in split_suite.HALVES:
            self.assertEqual(set(split_suite.ID.findall(whole[h][0])), set(split_suite.ID.findall(back[h][0])))

    def test_the_samples_of_one_row_stay_together(self):
        for i in range(100):
            self.assertEqual(split_suite.half("s", f"s-{i}"), split_suite.half("s", f"s-{i}-CG-CODE-001"))

    def test_a_file_it_cannot_cut_is_refused(self):
        for bad in (
            "license: MIT\n",
            suite([sample("a"), sample("a")]),
            suite(["- content: x\n"]),
            suite([sample("a") + "  id: b\n"]),
            suite([sample("a")]).replace("suite: s\n", ""),
            suite([sample("a")]) + sample("b"),
        ):
            with self.assertRaises(ValueError):
                split_suite.split(bad)

    def test_it_prints_counts_and_no_content(self):
        with tempfile.TemporaryDirectory() as d:
            src = Path(d) / "s.yaml"
            src.write_bytes(suite([sample(f"s-{i}", '"SECRET\\r"') for i in range(20)]).encode())
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(split_suite.main([d, str(src)]), 0)
            self.assertNotIn("SECRET", out.getvalue())
            self.assertEqual(sorted(p.name for p in Path(d).glob("*/*")), ["s-dev.yaml", "s-held.yaml"])


PINNED = [split_suite.HALVES[i] for i in (1, 1, 1, 1, 0, 0, 1, 1)]

if __name__ == "__main__":
    unittest.main()
