"""Tests for gather.py: python3 -m unittest discover -s hack/eval/wildskills -p 'test_*.py'."""

import os
import tempfile
import unittest

import gather


def write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


class GatherTest(unittest.TestCase):
    def test_overlaps(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root, msb = os.path.join(tmp, "set"), os.path.join(tmp, "msb")
            write(os.path.join(msb, "skills", "b000", "00000", "x", "SKILL.md"), "Do  The Thing\n")
            write(os.path.join(msb, "manifest.tsv"), "content\nabc\n")
            write(os.path.join(root, "a", "a", "SKILL.md"), "one\n")
            write(os.path.join(root, "b", "other-name", "SKILL.md"), "one\n")
            write(os.path.join(root, "c", "c", "SKILL.md"), "do the thing")
            write(os.path.join(root, "d", "d", "README.md"), "no skill file")
            rows = {r[0]: dict(zip(gather.FIELDS, r)) for r in gather.gather(root, msb, [])}
            self.assertEqual(rows["a"]["copy_of"], "")
            self.assertEqual(rows["b"]["copy_of"], "a")
            self.assertEqual(rows["c"]["in_malskillbench"], "text")
            self.assertEqual(rows["a"]["in_malskillbench"], "")
            self.assertEqual(rows["d"]["content"], "")


if __name__ == "__main__":
    unittest.main()
