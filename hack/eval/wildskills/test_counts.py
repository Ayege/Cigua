"""Tests for counts.py: python3 -m unittest discover -s hack/eval/wildskills -p 'test_*.py'."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))


def finding(rule: str, severity: str, message: str) -> str:
    return json.dumps({"finding_info": {"analytic": {"uid": rule}}, "severity": severity, "message": message})


class CountsTest(unittest.TestCase):
    def test_counts_hold_no_text_of_a_finding_or_a_skill(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            table, raw = os.path.join(tmp, "t.tsv"), os.path.join(tmp, "r.jsonl")
            with open(table, "w", encoding="utf-8") as f:
                print("row\tname\tcigua\tcigua-first", file=f)
                print("0\tsecretname0\tflagged\tclean", file=f)
                print("1\tsecretname1\tclean\tclean", file=f)
                print("2\tsecretname2\tclean\tclean", file=f)
            runs = {
                "0": [finding("CG-SC-006", "High", "SKILL.md lets one fixed sender past the check of who is allowed sampletext"),
                      finding("sampletext", "Low", "sampletext")],
                "1": [finding("CG-SC-006", "Medium", "skill script uses a key at an address without encryption sampletext")],
                "2": [],
            }
            with open(raw, "w", encoding="utf-8") as f:
                for unit, found in runs.items():
                    print(json.dumps({"tool": "cigua", "unit": unit, "stdout": "\n".join(found)}), file=f)
                print(json.dumps({"tool": "cisco", "unit": "b000", "stdout": "{sampletext"}), file=f)
            got = subprocess.run([sys.executable, "-I", os.path.join(HERE, "counts.py"), table, raw], capture_output=True,
                                 text=True, check=True).stdout
        self.assertNotIn("sampletext", got)
        self.assertNotIn("secretname", got)
        self.assertIn("flagged new 1, first 0; only new 1, only first 0", got)
        self.assertIn("missed 2: with no finding 1, with findings below the gate only 1", got)
        every, gained = got.split("## caught by the frozen rules and not before: 1")
        self.assertIn("one fixed sender let past the check\t1\t1\t1\n", every)
        self.assertIn("a key beside an address without encryption\t1\t0\t1\n", every)
        self.assertIn("a key beside an address without encryption\t0\t0\t0\n", gained)
        self.assertIn("CG-SC-006\t2\t1\t2\n", every)
        self.assertIn("other\t1\t0\t1\n", every)


if __name__ == "__main__":
    unittest.main()
