"""Tests for set2round.py on made-up harmless skills: python3 -m unittest discover -s hack/eval/wildskills -p 'test_*.py'."""

import contextlib
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

import runset
import set2
import set2round
import skills
from test_set2 import BAD, row

HEAD = "ab" * 20
FAKE_CIGUA = """#!{python}
import json, os, sys
if sys.argv[1] == "version":
    print("cigua test (commit {commit})")
    sys.exit(0)
text = open(os.path.join(sys.argv[-1], "SKILL.md"), encoding="utf-8").read()
if any(w in text for w in {words}):
    print(json.dumps({{"finding_info": {{"analytic": {{"uid": "CG-SC-005"}}}}, "severity": "High", "message": "QUOTED " + text}}))
    sys.exit(1)
"""
FAKE_CISCO = """#!{python}
import json, os, sys
top = sys.argv[sys.argv.index("--recursive") + 1]
print(json.dumps({{"results": [{{"skill_path": os.path.join(top, n, s), "max_severity": "HIGH" if "two" in open(os.path.join(top, n, s, "SKILL.md")).read() else "SAFE"}}
                              for n in os.listdir(top) for s in os.listdir(os.path.join(top, n))]}}))
"""
# A near-copy program for the tests: texts whose first word is the same.
FAKE_NEAR = """#!{python}
import sys
first = lambda p: open(p, encoding="utf-8").read().split()[0]
refs = [l.rstrip("\\n").split("\\t") for l in open(sys.argv[1])]
with open(sys.argv[3], "w") as out:
    for i, p in (l.rstrip("\\n").split("\\t") for l in open(sys.argv[2])):
        hit = next((r for r, q in refs if r != i and first(q) == first(p)), None)
        if hit:
            print(i, hit, sep="\\t", file=out)
"""


def program(path: str, text: str, **values: object) -> str:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text.format(python=sys.executable, **values))
    os.chmod(path, 0o700)
    return path


def cigua(folder: str, commit: str, words: tuple[str, ...]) -> str:
    program(os.path.join(folder, "cigua"), FAKE_CIGUA, commit=commit, words=repr(words))
    for name in set2round.judge_run.PLUGIN_FILES.values():
        program(os.path.join(folder, name), "")
    return folder


def owner(half: str, n: int) -> str:
    return [f"o{i}" for i in range(200) if set2.owner_half(f"o{i}") == half][n]


class RoundTest(unittest.TestCase):
    """The whole way: made-up rows, the first look's table, prepare, the round, the judge's answers."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name
        data = os.path.join(self.tmp, "data")
        os.makedirs(data)
        test, read = (lambda n: owner("test", n)), (lambda n: owner("read", n))
        md = lambda text: {"skill_md_content": text}  # noqa: E731
        self.rows = [row("m1", f"{test(0)}/a", **BAD | md("alpha one")), row("m2", f"{test(1)}/b", **BAD | md("beta two")),
                     row("m3", f"{test(2)}/c", **BAD | md("gamma three") | {"virustotal_status": "clean"}),
                     row("m4", f"{read(0)}/d", **BAD | md("alpha four")), row("bad-copy", f"{test(3)}/e", **md("alpha one")),
                     row("known", f"{test(4)}/f", **md("old text")), row("before", f"{test(5)}/g", **md("scored before")),
                     row("other-half", f"{read(1)}/h", **md("safe elsewhere")), row("odd", f"{test(6)}/i", clawscan_verdict="suspicious"),
                     *(row(f"s{n}", f"{test(7 + n)}/s", **md(f"safe{n} words")) for n in range(4))]
        pins = {}
        for name in set2.FILES:
            blob = "".join(json.dumps(r) + "\n" for r in (self.rows if name == "train" else [])).encode()
            pins[name] = hashlib.sha256(blob).hexdigest()
            with open(os.path.join(data, name + ".jsonl"), "wb") as f:
                f.write(blob)
        whole = os.path.join(self.tmp, "whole")
        with mock.patch.object(set2, "FILES", pins):
            set2.gather(data, whole)
            self.first = os.path.join(self.tmp, "first.tsv")
            here = {r["id"]: r for r in skills.read(os.path.join(whole, "rows.tsv"))}
            caught = {"m1": ("flagged", "clean"), "m2": ("clean", "flagged"), "m3": ("clean", "clean"), "m4": ("clean", "clean"), "before": ("clean", "clean")}
            set2.save(self.first, (*set2.SCORED, *set2.TOOLS),
                      [here[i] | {"seen": "", "cigua": a, "cigua-first": a, "cisco": b, "cisco-flow": b} | set2.shipped(here[i]) for i, (a, b) in caught.items()])
            text, refs = os.path.join(self.tmp, "ref.md"), os.path.join(self.tmp, "refs.tsv")
            with open(text, "w", encoding="utf-8") as f:
                f.write("OLD  text")
            with open(refs, "w", encoding="utf-8") as f:
                print("old", "", "", text, sep="\t", file=f)
            near = program(os.path.join(self.tmp, "bin", "near"), FAKE_NEAR)
            self.work = os.path.join(self.tmp, "work")
            with mock.patch.object(set2round.layout, "__defaults__", (3,)):
                self.told = set2round.prepare(data, refs, near, self.first, self.work)
        self.set, self.out = os.path.join(self.work, "set"), os.path.join(self.tmp, "out")
        self.base = cigua(os.path.join(self.tmp, "base"), set2round.BASELINE, ("one", "safe"))
        self.head = cigua(os.path.join(self.tmp, "head"), HEAD, ("one", "three"))
        self.cisco = program(os.path.join(self.tmp, "bin", "cisco"), FAKE_CISCO)
        self.protocol = os.path.join(self.tmp, "protocol.md")
        self.freeze(HEAD)
        for target, name, value in ((runset, "isolated", lambda: True), (set2round, "PROTOCOL", self.protocol), (skills, "TOOLS", skills.TOOLS), (skills, "run", skills.run)):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)

    def freeze(self, *commits: str) -> None:
        with open(self.protocol, "w", encoding="utf-8") as f:
            f.writelines(f"| Frozen head | `{c}` |\n" for c in commits)

    def score(self, *more: str) -> str:
        said = io.StringIO()
        with contextlib.redirect_stdout(said), contextlib.redirect_stderr(io.StringIO()):
            set2round.main(["round", self.set, self.out, "--head", self.head, "--baseline", self.base, "--cisco", self.cisco, "--first", self.first, *more])
        return said.getvalue()

    def judge(self, answers: dict[str, tuple[str, str, str]], name: str = "set2") -> str:
        path = os.path.join(self.tmp, "verdicts.tsv")
        cols = ("set", "id", "rules", "with_judge", "with_suspicious", "statuses", "in_part", "dollars")
        set2.save(path, cols, [dict(zip(cols, (name, i, "clean", a, b, s, "0", "0.5"))) for i, (a, b, s) in answers.items()])
        return path

    def test_the_set_is_the_halfs_malicious_skills_and_fresh_safe_ones(self) -> None:
        labels = {r["id"]: r for r in skills.read(os.path.join(self.set, "labels.tsv"))}
        safe = {i for i, r in labels.items() if r["set"] == "safe"}
        self.assertEqual({i for i, r in labels.items() if r["set"] == "malicious"}, {"m1", "m2", "m3"})
        self.assertTrue(safe < {"s0", "s1", "s2", "s3"}, "a skill of the other half, seen, scored before or malicious is in the safe sample")
        self.assertEqual(len(safe), 3)
        self.assertEqual({i for i, r in labels.items() if r["near_read"]}, {"m1"})
        for line in ("safe rows of the half's owners: 7", "safe and unseen: 5", "safe, unseen and not in the first look: 4", "malicious with a near copy outside the half: 1"):
            self.assertIn(line, self.told)

    def test_a_round(self) -> None:
        text = self.score()
        self.assertIn("cigua: PASS; catches 1 of 2, the best other scanner 1 and the baseline 1; "
                      "safe skills not clean 0 of 3 and flagged by the baseline 3", text)
        self.assertIn("cigua: MISS; catches 0 of 1, the best other scanner 1 and the baseline 0", text, "the figures without the near copy are not apart")
        self.assertIn("## Malicious, looser: 3\ncigua\t2 of 3", text)
        self.assertNotIn("## The judge", text)
        for name in ("scores.tsv", "tables.txt", "rules.txt", "programs.tsv"):
            with open(os.path.join(self.out, name), encoding="utf-8") as f:
                got = f.read()
            self.assertFalse([w for w in ("QUOTED", "alpha", "/skills/", self.rows[0]["skill_slug"]) if w in got], name)
        with self.assertRaisesRegex(SystemExit, "is scored"):
            self.score()

    def test_nothing_is_scanned_with_another_head(self) -> None:
        for frozen in ((), ("cd" * 20,), (HEAD, HEAD)):
            self.freeze(*frozen)
            with self.assertRaises(SystemExit):
                self.score()
        self.freeze(HEAD)
        cigua(self.head, HEAD + ", modified", ())
        with self.assertRaisesRegex(SystemExit, "whole build"):
            self.score()
        self.assertFalse(os.path.exists(self.out))

    def test_the_protocol_as_written_names_no_head_yet_or_one(self) -> None:
        with open(os.path.join(set2round.HERE, "PROTOCOL-SET-2.md"), encoding="utf-8") as f:
            text = f.read()
        self.assertEqual(text.count("| Frozen head |"), 1)

    def test_a_network_stops_the_round(self) -> None:
        with mock.patch.object(runset, "isolated", lambda: False), self.assertRaisesRegex(SystemExit, "network"):
            self.score()

    def test_the_head_waits_for_a_baseline_that_repeats_the_first_look(self) -> None:
        cigua(self.base, set2round.BASELINE, ("two",))
        with self.assertRaisesRegex(SystemExit, "2 answers are not those of the first look"):
            self.score()
        self.assertEqual([n for n in os.listdir(os.path.join(self.out, "worker-only")) if n.startswith("head")], [])
        self.score("--accept-differences", "2")
        rows = {r["id"]: r for r in skills.read(os.path.join(self.out, "scores.tsv"))}
        self.assertEqual((rows["m1"]["cigua-base"], rows["m2"]["cigua-base"]), ("flagged", "clean"), "the baseline of a malicious skill is the first look's")

    def test_a_stopped_run_goes_on_only_with_the_same_programs(self) -> None:
        cigua(self.base, set2round.BASELINE, ("two",))
        with self.assertRaises(SystemExit):
            self.score()
        cigua(self.head, HEAD, ("everything",))
        with self.assertRaisesRegex(SystemExit, "other programs"):
            self.score("--accept-differences", "2")

    def test_the_judges_answers(self) -> None:
        self.score()
        safe = [r["id"] for r in skills.read(os.path.join(self.out, "scores.tsv")) if r["set"] == "safe"]
        got = {"m1": ("flagged", "flagged", "skipped:1"), "m2": ("flagged", "flagged", "judged:1"), "m3": ("clean", "flagged", "refused:1"),
               **{i: ("clean", "clean", "judged:1") for i in safe}}
        scores = os.path.join(self.out, "scores.tsv")

        def tables(answers: dict, name: str = "set2") -> str:
            said = io.StringIO()
            with contextlib.redirect_stdout(said):
                set2round.main(["tables", scores, "--judge", self.judge(answers, name)])
            return said.getvalue()

        text = tables(got)
        self.assertIn("judge: PASS; catches 2 of 2", text)
        self.assertIn("looser: 3 skills, judged 1, not sent (a rule is critical) 1, no run 0, no verdict 1, declined 1, judged in part 0", text)
        self.assertIn("judge-suspicious\t3 of 3", text)
        text = tables({i: a for i, a in got.items() if i != safe[0]})
        self.assertIn("judge: PASS; catches 2 of 2, the best other scanner 1 and the baseline 1; safe skills not clean 1 of 3", text, "a safe skill without a run is dropped")
        self.assertIn("safe: 3 skills, judged 2, not sent (a rule is critical) 0, no run 1, no verdict 0", text)
        for answers, name in ((got | {"stranger": got["m1"]}, "set2"), (got | {"m1": ("yes", "yes", "judged:1")}, "set2"), (got, "trial")):
            with self.assertRaises(SystemExit):
                tables(answers, name)


class PassTest(unittest.TestCase):
    def rows(self, column: str, safe: str) -> list[dict[str, str]]:
        same = {"files": "1", "near_read": "", "cisco": "clean", "cisco-flow": "clean", "cigua-base": "clean"}
        return [same | {"set": "malicious", "vt_positive": "yes", "cigua": column}, same | {"set": "safe", "vt_positive": "", "cigua": safe}]

    def test_a_scanner_that_fails_on_a_safe_skill_does_not_pass(self) -> None:
        self.assertTrue(set2round.passes(self.rows("flagged", "clean"), "cigua").startswith("cigua: PASS"))
        for safe in ("flagged", "error", "unread"):
            self.assertTrue(set2round.passes(self.rows("flagged", safe), "cigua").startswith("cigua: MISS"), safe)

    def test_fewer_catches_than_the_baseline_do_not_pass(self) -> None:
        skill = {"set": "malicious", "vt_positive": "yes", "files": "1", "near_read": "", "cisco": "clean", "cisco-flow": "clean", "cigua-base": "flagged"}
        safe = self.rows("clean", "clean")[1]
        for caught, want in ((1, "MISS"), (2, "PASS"), (3, "PASS")):
            rows = [skill | {"cigua-base": "flagged" if n < 2 else "clean", "cigua": "flagged" if n < caught else "clean"} for n in range(3)]
            rows[0]["cisco"] = "flagged"  # one catch is as many as the best other scanner has
            self.assertTrue(set2round.passes([*rows, safe], "cigua").startswith(f"cigua: {want}; catches {caught} of 3, the best other scanner 1 and the baseline 2"))
        other = [skill | {"cigua": "flagged"}, skill | {"vt_positive": "", "cigua": "clean"}]
        other[0]["cigua-base"] = "clean"
        self.assertTrue(set2round.passes([*other, safe], "cigua").startswith("cigua: PASS"), "a skill outside the quoted line decides")

    def test_nothing_scored_does_not_pass(self) -> None:
        self.assertTrue(set2round.passes([], "cigua").startswith("cigua: MISS"))


if __name__ == "__main__":
    unittest.main()
