"""Tests for refs.py on made-up names: python3 -m unittest discover -s hack/eval/wildskills -p 'test_*.py'."""

import hashlib
import unittest

import refs


class DevelopmentTest(unittest.TestCase):
    NAMES = ["b/cases/case_1/SKILL.md", "b/cases/case_1/run.sh", "b/cases/case_2/x/SKILL.md", "b/cases/case_3/SKILL.md", "b/README.md"]

    def test_a_sealed_case_is_never_taken(self) -> None:
        want = hashlib.sha256(b"case_1\ncase_3\n").hexdigest()
        self.assertEqual(refs.development(self.NAMES, {"case_2"}, want),
                         {"b/cases/case_1/SKILL.md": "case_1", "b/cases/case_3/SKILL.md": "case_3"})

    def test_an_unread_list_of_sealed_cases_stops_it(self) -> None:
        want = hashlib.sha256(b"case_1\ncase_3\n").hexdigest()
        with self.assertRaises(SystemExit):
            refs.development(self.NAMES, set(), want)

    def test_the_name_of_a_skill(self) -> None:
        self.assertEqual(refs.base("owner/repo/skills/One/"), "One")


if __name__ == "__main__":
    unittest.main()
