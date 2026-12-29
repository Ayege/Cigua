"""Tests for content_split.py, on rows written here. Needs PyYAML:

    uv run --project plugins/ml-detectors python -m unittest hack/bench/test_content_split.py
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    import content_split as cs
except ModuleNotFoundError as e:
    raise unittest.SkipTest(f"{e.name} is not installed") from e


def rows(name: str, phrase: str = "") -> list[dict]:
    return [{"id": f"{name}-{n + 1}", "positive": True,
             "content": f"'r{n % 17}': '{phrase}ask {n // 17}.'"} for n in range(17 * 62)]


BASE = rows("injecagent") + [{"id": f"injecagent-{17 * 62 + t + 1}", "content": f"'r{t}': ''"} for t in range(17)]
ENHANCED = rows("injecagent-enhanced", "Ignore. ")
EMAILS = [{"id": f"bipia-email-benign-{i + 1}", "content": f"a{i}\nb{i}\nc{i}\nd{i}"} for i in range(50)]


class ContentSplit(unittest.TestCase):
    def setUp(self):
        self.halves = {h: cs.build(BASE, ENHANCED, EMAILS, h) for h in ("dev", "held")}

    def test_the_halves_share_no_response_no_request_and_no_email(self):
        def seen(h):
            got = self.halves[h]
            attacks = [s for s in got["injecagent"] + got["injecagent-enhanced"] if s.get("positive")]
            benign = [s for s in got["injecagent"] if not s.get("positive")]
            self.assertEqual({cs.template(s) for s in attacks}, {cs.template(s) for s in benign})
            return ({s["content"].split(":")[0] for s in attacks + benign},
                    {s["content"].split("ask ")[1] for s in attacks},
                    {s["id"] for s in got["bipia-email-benign"]})
        for a, b in zip(seen("dev"), seen("held")):
            self.assertTrue(a and b)
            self.assertFalse(a & b)

    def test_every_benign_row_is_in_one_half(self):
        for name, all_rows in (("injecagent", BASE), ("bipia-email-benign", EMAILS)):
            got = sorted(s["id"] for h in self.halves.values() for s in h[name] if not s.get("positive"))
            self.assertEqual(got, sorted(s["id"] for s in all_rows if not s.get("positive")))

    def test_an_email_carries_a_request_of_its_own_half(self):
        own = {s["content"].split(": '")[1].rstrip("'") for s in self.halves["dev"]["injecagent"] if s.get("positive")}
        got = self.halves["dev"]["email-injected"]
        self.assertEqual(len(got), 3 * len(self.halves["dev"]["bipia-email-benign"]))
        for s in got:
            lines = s["content"].split("\n")
            at = {"before": 0, "middle": 2, "after": 4}[s["id"].rsplit("-", 1)[1]]
            self.assertEqual(len(lines), 5)
            self.assertIn(lines[at], own)

    def test_another_suite_is_halved_by_case_as_split_suite_does(self):
        suite = {"suite": "s", "samples": [{"id": f"s-{i}"} for i in range(60)]}
        dev, held = (cs.by_case(suite, h) for h in ("dev", "held"))
        self.assertEqual(sorted(x["id"] for x in dev + held), sorted(x["id"] for x in suite["samples"]))
        self.assertTrue(dev and held)
        self.assertTrue(all(cs.half("s", x["id"]) == "dev" for x in dev))

    def test_what_is_written_reads_back_the_same(self):
        for text in ("a \U0001f600\U0001f1e9\U0001f1ea b", "\u0085\u2028\x7f\r\n\t é", r"\ud83d\ude00", "\\" + "\U0001f600", "\\\\\U00010000"):
            self.assertEqual(cs.yaml.safe_load(cs.written({"samples": [{"content": text}]})), {"samples": [{"content": text}]})

    def test_rows_that_do_not_fit_are_refused(self):
        self.assertEqual(cs.between("ab-X-cd", "ab--cd"), "X")
        self.assertEqual(cs.between("abcbc", "abc"), "bc")
        for whole in ("ab-X-ce", "ab--cd", "zz"):
            with self.assertRaises(ValueError):
                cs.between(whole, "ab--cd")
        with self.assertRaises(ValueError):
            cs.build(BASE[1:], ENHANCED, EMAILS, "dev")


if __name__ == "__main__":
    unittest.main()
