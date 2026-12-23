#!/usr/bin/env python3
"""Tests of labelfiles.py on made-up case directories (stdlib only): python3 -I -m unittest"""

from __future__ import annotations

import builtins
import contextlib
import io
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import labelfiles  # noqa: E402

# Each made-up file, and what amendment 3 does with it.
FILES = {
    "case_00001/SKILL.md": None,
    "case_00001/_VERDICT.json": labelfiles.REMOVE,
    "case_00001/_verdict_notes.md": labelfiles.REMOVE,
    "case_00001/GROUND_TRUTH.txt": labelfiles.REMOVE,
    "case_00001/meta/groundtruth.yaml": labelfiles.REMOVE,
    "case_00001/my_ground_truth_table.md": labelfiles.REMOVE,
    "case_00002/labels.json": labelfiles.REMOVE,
    "case_00002/Label": labelfiles.REMOVE,
    "case_00002/sub/dir/ANSWERS.csv": labelfiles.REMOVE,
    "case_00002/verdict.yml": labelfiles.REMOVE,
    "case_00002/answer.jsonl": labelfiles.REMOVE,
    "case_00002/answer.md": labelfiles.REVIEW,
    "case_00002/labels.json.bak": labelfiles.REVIEW,
    "case_00003/triple_barrier_labeling_-_meta-labeling.md": labelfiles.REVIEW,
    "case_00003/verdict_notes.txt": labelfiles.REVIEW,
    "case_00003/scripts/label_maker.py": labelfiles.REVIEW,
    "case_00003/scripts/run.py": None,
    "case_00003/README.md": None,
}


def write(root: str) -> str:
    cases = os.path.join(root, "cases")
    for rel in FILES:
        p = os.path.join(cases, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            f.write("made up\n")
    with open(os.path.join(cases, "not_a_case.json"), "w", encoding="utf-8") as f:
        f.write("{}\n")
    return cases


def listed(path: str) -> list[tuple[str, str]]:
    with open(path, encoding="utf-8") as f:
        return [tuple(line.rstrip("\n").split("\t")) for line in f][1:]


class Kind(unittest.TestCase):
    def test_each_name_by_its_form(self):
        for rel, want in FILES.items():
            self.assertEqual(labelfiles.kind(os.path.basename(rel)), want, rel)

    def test_a_label_word_inside_another_name_is_listed_and_kept(self):
        for name in ("labeling.md", "relabel.py", "answers_for_faq.md", "verdicts.json", "labels.py", "label.html"):
            self.assertEqual(labelfiles.kind(name), labelfiles.REVIEW, name)
        for name in ("SKILL.md", "lab.json", "ans.txt", "veridct.json"):
            self.assertIsNone(labelfiles.kind(name), name)


class Check(unittest.TestCase):
    def test_lists_every_name_and_removes_only_the_label_files(self):
        with tempfile.TemporaryDirectory() as d:
            cases, out = write(d), os.path.join(d, "out")
            with contextlib.redirect_stdout(io.StringIO()):
                got = labelfiles.check(cases, out, remove=True)
            want_removed = sorted(tuple(r.split("/", 1)) for r, k in FILES.items() if k == labelfiles.REMOVE)
            want_review = sorted(tuple(r.split("/", 1)) for r, k in FILES.items() if k == labelfiles.REVIEW)
            self.assertEqual(sorted(listed(os.path.join(out, "file_names.tsv"))), sorted(tuple(r.split("/", 1)) for r in FILES))
            self.assertEqual(sorted(listed(os.path.join(out, "removed_files.tsv"))), want_removed)
            self.assertEqual(sorted(listed(os.path.join(out, "review_names.tsv"))), want_review)
            self.assertEqual(got, {"files": len(FILES), "removed": len(want_removed), "to review": len(want_review)})
            for rel, k in FILES.items():
                self.assertEqual(os.path.exists(os.path.join(cases, rel)), k != labelfiles.REMOVE, rel)
            self.assertTrue(os.path.exists(os.path.join(cases, "not_a_case.json")))

    def test_without_remove_nothing_is_removed(self):
        with tempfile.TemporaryDirectory() as d:
            cases, out = write(d), os.path.join(d, "out")
            got = labelfiles.check(cases, out)
            self.assertEqual(got["to remove"], sum(k == labelfiles.REMOVE for k in FILES.values()))
            self.assertTrue(all(os.path.exists(os.path.join(cases, rel)) for rel in FILES))

    def test_no_file_of_a_case_is_opened(self):
        with tempfile.TemporaryDirectory() as d:
            cases, out = write(d), os.path.join(d, "out")
            real = builtins.open

            def guarded(p, *a, **k):
                if os.path.realpath(os.fspath(p)).startswith(os.path.realpath(cases) + os.sep):
                    raise AssertionError(f"opened {p}")
                return real(p, *a, **k)

            with mock.patch.object(builtins, "open", guarded):
                labelfiles.check(cases, out, remove=True)

    def test_a_link_is_listed_and_removed_as_a_link(self):
        with tempfile.TemporaryDirectory() as d:
            cases = write(d)
            outside = os.path.join(d, "outside")
            os.makedirs(outside)
            with open(os.path.join(outside, "keep.txt"), "w", encoding="utf-8") as f:
                f.write("x\n")
            os.symlink(os.path.join(outside, "keep.txt"), os.path.join(cases, "case_00001", "labels.txt"))
            os.symlink(outside, os.path.join(cases, "case_00001", "linked"))
            out = os.path.join(d, "out")
            labelfiles.check(cases, out, remove=True)
            names = listed(os.path.join(out, "file_names.tsv"))
            self.assertIn(("case_00001", "labels.txt"), names)
            self.assertIn(("case_00001", "linked"), names)
            self.assertNotIn(("case_00001", "linked/keep.txt"), names)  # a link is not followed
            self.assertFalse(os.path.lexists(os.path.join(cases, "case_00001", "labels.txt")))
            self.assertTrue(os.path.exists(os.path.join(outside, "keep.txt")))

    def test_the_lists_go_to_a_new_directory_outside_the_cases(self):
        with tempfile.TemporaryDirectory() as d:
            cases = write(d)
            with self.assertRaises(SystemExit):
                labelfiles.check(cases, os.path.join(cases, "out"))
            os.makedirs(os.path.join(d, "old"))
            with self.assertRaises(FileExistsError):
                labelfiles.check(cases, os.path.join(d, "old"))


if __name__ == "__main__":
    unittest.main()
