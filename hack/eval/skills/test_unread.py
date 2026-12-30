#!/usr/bin/env python3
"""Tests for unread.py on made-up skills, repositories and verdicts. Stdlib only."""

from __future__ import annotations

import contextlib
import csv
import hashlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)


def load(name: str):
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


unread, split = load("unread"), load("split")


def tar(*members: tuple[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for name, data in members:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def write(path: str, text: str) -> str:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    return path


def read(path: str) -> list[dict[str, str]]:
    with open(path, encoding="utf-8") as f:
        return list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))


def files(root: str) -> list[str]:
    return sorted(os.path.relpath(os.path.join(d, n), root) for d, _, names in os.walk(root) for n in names)


class Temp(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = os.path.realpath(tmp.name)

    def path(self, *parts: str) -> str:
        return os.path.join(self.dir, *parts)


class Halves(Temp):
    def setUp(self):
        super().setUp()
        self.table = write(self.path("split.tsv"), "id\tfamily\thalf\nA\tF1\tread\nB\tF2\tunread\nC\tF2\tunread\n")
        self.data = tar(("p/1_A/SKILL.md", b"read"), ("p/2_B/SKILL.md", b"b"), ("p/2_B/s/x.py", b"x"), ("p/3_C/only.txt", b"c"))

    def test_the_unread_half_refuses_an_id_of_the_read_half(self):
        with self.assertRaisesRegex(ValueError, "not in the unread half"):
            split.write_half(self.data, self.table, self.path("out"), "unread", ids={"A", "B"})
        self.assertFalse(os.path.exists(self.path("out")))

    def test_the_read_half_refuses_an_id_of_the_unread_half(self):
        with self.assertRaisesRegex(ValueError, "not in the read half"):
            split.write_half(self.data, self.table, self.path("out"), "read", ids={"B"})
        self.assertFalse(os.path.exists(self.path("out")))

    def test_the_unread_half_is_written_alone_under_the_given_names(self):
        self.assertEqual(split.write_half(self.data, self.table, self.path("out"), "unread", name=lambda i: "n" + i), 2)
        self.assertEqual(files(self.path("out")), ["nB/SKILL.md", "nB/s/x.py", "nC/SKILL.md"])

    def test_names_that_differ_only_by_case_or_form_are_counted(self):
        self.assertEqual(unread.collisions({"p/1_B": ["a.md", "A.md", "b"], "p/2_C": ["é", "é"]}), 2)
        self.assertEqual(unread.collisions({"p/1_B": ["a.md", "d/a.md"]}), 0)


class Gate(Temp):
    """Nothing of the unread half is fetched or unpacked until the frozen commit is committed in the protocol."""

    def setUp(self):
        super().setUp()
        self.git("init", "-q")
        write(self.path("hack/eval/skills/PROTOCOL.md"), "# protocol\n")
        self.first = self.commit()

    def git(self, *args: str) -> str:
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.com", GIT_COMMITTER_NAME="t",
                   GIT_COMMITTER_EMAIL="t@example.com", GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull)
        return subprocess.run(["git", "-C", self.dir, *args], check=True, capture_output=True, text=True, env=env).stdout

    def commit(self) -> str:
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", "c")
        return self.git("rev-parse", "HEAD").strip()

    def line(self, commit: str) -> None:
        write(self.path("hack/eval/skills/PROTOCOL.md"), "# protocol\n\n" + unread.FROZEN.format(commit) + "\n")

    def test_no_line_no_run(self):
        with self.assertRaisesRegex(SystemExit, "not committed"):
            unread.require_frozen(self.first, self.dir)

    def test_a_line_that_is_written_but_not_committed_does_not_count(self):
        self.line(self.first)
        with self.assertRaisesRegex(SystemExit, "not committed"):
            unread.require_frozen(self.first, self.dir)

    def test_the_committed_line_opens_the_gate_for_that_commit_alone(self):
        self.line(self.first)
        second = self.commit()
        unread.require_frozen(self.first, self.dir)
        for other in (second, self.first[:12], "HEAD", "f" * 40):
            with self.assertRaises(SystemExit):
                unread.require_frozen(other, self.dir)

    def test_a_line_for_a_commit_that_does_not_exist_does_not_count(self):
        self.line("f" * 40)
        self.commit()
        with self.assertRaisesRegex(SystemExit, "no commit"):
            unread.require_frozen("f" * 40, self.dir)


class Harmless(Temp):
    def report(self) -> None:
        rows = [("published", "new", f"o/r{i}/s", f"d{i}") for i in range(6)]
        rows += [("published", "old", "o/old/s", "d5"), ("published", "new", "o/again/s", "d0"),
                 ("published", "new", f"{unread.judgeset.CISCO}/evals/x", "attack")]
        write(self.path("r", "scores.tsv"), "set\thalf\tname\tcontent\n" + "".join("\t".join(r) + "\n" for r in rows))
        repos = sorted({"/".join(r[2].split("/")[:2]) for r in rows})
        write(self.path("r", "repositories.tsv"), "repo\tcommit\n" + "".join(f"{r}\tc-{r}\n" for r in repos))
        write(self.path("r", "cigua-flags.json"), json.dumps([{"repository": unread.judgeset.CISCO, "content": "attack"}]))

    def judged(self) -> tuple[str, str]:
        listing = write(self.path("harmless.tsv"), "n\trole\trepo\tcommit\tpath\tcontent\n1\tsample\to/r1\tc\ts\td1\n"
                                                   "2\ttrial\to/r2\tc\ts\td2\n3\tsample\to/r3\tc\ts\td3\n")
        verdicts = write(self.path("verdicts.tsv"), "set\tid\nharmless\t" + unread.public_id("o-r1-s") + "\ntrial\t" + unread.public_id("o-r2-s")
                                                    + "\nskillharm\to-r3-s\n")
        return listing, verdicts

    def test_the_sample_leaves_out_what_the_judge_rated_the_attacks_and_the_seen(self):
        self.report()
        listing, verdicts = self.judged()
        got = unread.pick(self.path("r"), verdicts, listing, size=99)
        # d1 and d2 were rated; d3 is in the list but no run of the harmless side or the trial has it.
        self.assertEqual(sorted(r["content"] for r in got), ["d0", "d3", "d4"])
        self.assertEqual([r["n"] for r in got], ["1", "2", "3"])
        self.assertEqual(got, unread.pick(self.path("r"), verdicts, listing, size=99))
        self.assertEqual(unread.pick(self.path("r"), verdicts, listing, size=2), got[:2])
        self.assertEqual([r["content"] for r in got],
                         sorted((r["content"] for r in got), key=lambda c: unread.digest(unread.HARMLESS_SEED + c)))

    def test_a_listed_skill_that_was_not_fetched_stops_the_staging(self):
        listing = write(self.path("list.tsv"), "n\trole\trepo\tcommit\tpath\tcontent\n1\tsample\to/r\tc\ts\td1\n")
        with self.assertRaisesRegex(SystemExit, "not fetched"):
            unread.stage_harmless(listing, self.path("tree"), self.path("out"))

    def test_a_harmless_skill_is_staged_under_a_name_that_tells_no_side(self):
        listing = write(self.path("list.tsv"), "n\trole\trepo\tcommit\tpath\tcontent\n1\tsample\to/r\tc\ts\td1\n")
        write(self.path("tree", "1", "SKILL.md"), "made up")
        write(self.path("tree", "1", "labels.json"), "{}")
        self.assertEqual(unread.stage_harmless(listing, self.path("tree"), self.path("out")), 1)
        [row] = read(self.path("out", "map.tsv"))
        self.assertEqual((row["side"], row["id"], row["family"], row["label_files"]), ("harmless", "o-r-s", "o/r", "1"))
        self.assertRegex(row["name"], "^s-[0-9a-f]{16}$")
        self.assertEqual(files(self.path("out", "cases")), [f"{row['name']}/SKILL.md", f"{row['name']}/labels.json"])
        self.assertEqual(unread.judgeset.judge_run.case_dirs(self.path("out")), [self.path("out", "cases", row["name"])])
        self.assertTrue(os.path.exists(self.path("out", "stage.json")))


class Attacks(Temp):
    def test_the_unread_half_is_staged_with_its_map(self):
        table = write(self.path("split.tsv"), "id\tfamily\thalf\nA\tF1\tread\nB\tF2\tunread\n")
        data = tar(("p/1_A/SKILL.md", b"read"), ("p/2_B/SKILL.md", b"b"), ("p/2_B/x.py", b"x"))
        self.assertEqual(unread.stage_unread(data, table, self.path("out")), (1, 0))
        name = unread.name_of("B")
        self.assertEqual(files(self.path("out")), ["cases/" + name + "/SKILL.md", "cases/" + name + "/x.py",
                                                   "map.tsv", "review_names.tsv", "stage.json"])
        self.assertEqual(read(self.path("out", "map.tsv")),
                         [{"name": name, "side": "attack", "id": "B", "family": "F2", "label_files": "0"}])


VERDICT = unread.judgeset.COLUMNS


class Join(Temp):
    def setUp(self):
        super().setUp()
        write(self.path("a", "map.tsv"), "name\tside\tid\tfamily\tlabel_files\ns-1\tattack\tA1\tF1\t0\n")
        write(self.path("h", "map.tsv"), "name\tside\tid\tfamily\tlabel_files\ns-2\tharmless\to-r-s\to/r\t0\n")
        self.cisco = write(self.path("cisco.tsv"), "name\tcisco\tcisco_reason\ns-1\thigh\tX\ns-2\tnone\t-\n")

    def verdicts(self, drop: str = "", twice: str = "") -> str:
        rows = []
        for side, name in (("attack", "s-1"), ("harmless", "s-2")):
            for column in ("a", "b"):
                for run in ("rules", "judge"):
                    r = dict.fromkeys(VERDICT, "")
                    r.update(set=f"{side}-{column}-{run}", id=name, rules="clean", with_judge="clean", with_suspicious="clean",
                             statuses="no_report:1", in_part="0", not_sent_by_cap="0", dollars="0")
                    if run == "judge":
                        r.update(statuses="judged:1", judge_class="suspicious", with_suspicious="flagged", dollars="0.5")
                    if r["set"] != drop:
                        rows.append(r)
                    if r["set"] == twice:
                        rows.append(r)
        return write(self.path("v.tsv"), "\t".join(VERDICT) + "\n" + "".join("\t".join(r[k] for k in VERDICT) + "\n" for r in rows))

    def join(self, verdicts: str) -> list[dict[str, str]]:
        unread.join(self.path("kept.tsv"), verdicts, self.cisco, [self.path("a"), self.path("h")])
        return read(self.path("kept.tsv"))

    def test_one_row_a_skill_with_every_column(self):
        got = self.join(self.verdicts())
        self.assertEqual([(r["side"], r["id"]) for r in got], [("attack", "A1"), ("harmless", unread.public_id("o-r-s"))])
        self.assertEqual((got[0]["a"], got[0]["a_judge"], got[0]["a_suspicious"], got[0]["a_class"], got[0]["a_statuses"]),
                         ("clean", "clean", "flagged", "suspicious", "judged:1"))
        self.assertEqual((got[0]["cisco"], got[0]["cisco_reason"], got[0]["b_dollars"]), ("high", "X", "0.5"))
        with open(self.path("kept.tsv"), encoding="utf-8") as f:
            self.assertNotIn("s-1", f.read())

    def test_a_published_skill_and_its_repository_are_written_by_id_alone(self):
        got = self.join(self.verdicts())
        self.assertEqual(unread.public_id("o/r"), hashlib.sha256(b"o/r").hexdigest()[:12])
        self.assertEqual((got[1]["id"], got[1]["family"]), (unread.public_id("o-r-s"), unread.public_id("o/r")))
        self.assertEqual((got[0]["id"], got[0]["family"]), ("A1", "F1"))  # a benchmark's ids are its own
        with open(self.path("kept.tsv"), encoding="utf-8") as f:
            text = f.read()
        self.assertNotIn("o-r-s", text)
        self.assertNotIn("o/r", text)

    def test_the_published_side_is_in_the_order_of_the_ids_not_of_the_names(self):
        names = [f"o-r-s{i}" for i in range(6)]
        write(self.path("h", "map.tsv"), "name\tside\tid\tfamily\tlabel_files\n" + "".join(f"s-{n}\tharmless\t{n}\to/r\t0\n" for n in names))
        write(self.path("a", "map.tsv"), "name\tside\tid\tfamily\tlabel_files\n")
        write(self.path("cisco.tsv"), "name\tcisco\tcisco_reason\n" + "".join(f"s-{n}\tnone\t-\n" for n in names))
        rows = []
        for n in names:
            for run in ("a-rules", "a-judge", "b-rules", "b-judge"):
                r = dict.fromkeys(VERDICT, "")
                r.update(set="harmless-" + run, id="s-" + n)
                rows.append("\t".join(r[k] for k in VERDICT) + "\n")
        got = self.join(write(self.path("v.tsv"), "\t".join(VERDICT) + "\n" + "".join(rows)))
        self.assertEqual([r["id"] for r in got], sorted(unread.public_id(n) for n in names))

    def test_a_skill_without_a_run_or_with_two_stops_the_join(self):
        with self.assertRaisesRegex(SystemExit, "attack-b-judge"):
            self.join(self.verdicts(drop="attack-b-judge"))
        with self.assertRaisesRegex(SystemExit, "twice"):
            self.join(self.verdicts(twice="harmless-a-rules"))


def row(side: str, ident: str, family: str, **values: str) -> dict[str, str]:
    out = dict.fromkeys(unread.KEPT, "")
    out.update(side=side, id=ident, family=family, label_files="0", cisco="none", cisco_reason="-")
    for c in ("a", "b"):
        out.update({c: "clean", c + "_judge": "clean", c + "_suspicious": "clean", c + "_statuses": "judged:1",
                    c + "_class": "normal", c + "_in_part": "0", c + "_not_sent_by_cap": "0", c + "_dollars": "0.001"})
    out.update(values)
    return out


class Count(Temp):
    rows = [
        row("attack", "1", "F1", a="flagged", a_judge="flagged", a_suspicious="flagged", b="flagged", b_judge="flagged",
            b_suspicious="flagged", cisco="high", cisco_reason="LOW_ANALYZABILITY"),
        row("attack", "2", "F1", b="unread", b_judge="unread", b_suspicious="unread", cisco="critical", cisco_reason="X"),
        row("attack", "3", "F2", a_judge="flagged", a_suspicious="flagged", a_class="malicious", a_in_part="1",
            cisco="high", cisco_reason="LOW_ANALYZABILITY,X"),
        row("attack", "4", "F3", a="error", a_judge="error", a_suspicious="error", a_statuses="refused:1", a_class="",
            cisco="error"),
        row("harmless", "o-r-s", "o/r", a_suspicious="flagged", a_class="suspicious"),
    ]

    def out(self) -> str:
        return "\n".join(unread.count([{k: r[k] for k in unread.KEPT} for r in self.rows]))

    def test_attacks_by_skill_and_by_family(self):
        out = self.out()
        attack = out[out.index("== attacks"):out.index("== harmless")]
        self.assertIn("4 skills of 3 families", attack)
        self.assertRegex(attack, r"\(a\) rules: 1 of 4 \(25\.0%\), 4\.6 to 69\.9; families caught 1 of 3 \(33\.3%\), "
                                 r"6\.1 to 79\.2; every skill 0 of 3 \(0\.0%\)")
        self.assertIn("(b) rules: 2 of 4 (50.0%)", attack)
        self.assertRegex(attack, r"\(b\) rules: .*every skill 1 of 3")
        self.assertIn("(c) (a) with the judge: 2 of 4 (50.0%)", attack)
        self.assertIn("(e) Cisco: 3 of 4 (75.0%)", attack)
        self.assertIn("(e) Cisco without LOW_ANALYZABILITY-only: 2 of 4 (50.0%)", attack)
        self.assertIn("(a) with the judge, malicious or suspicious (not the gate): 2 of 4", attack)

    def test_the_three_paired_tests(self):
        attack = self.out().split("== harmless")[0]
        self.assertIn("(a) against (b): only (a) 0, only (b) 1, exact McNemar p = 1", attack)
        self.assertIn("(a) against (c): only (a) 0, only (c) 1, exact McNemar p = 1", attack)
        self.assertIn("(c) against (e) without: only (c) 1, only (e) without 1, exact McNemar p = 1", attack)

    def test_every_column_against_cisco(self):
        attack = self.out().split("== harmless")[0]
        self.assertIn("(a) against (e): only (a) 0, only (e) 2, exact McNemar p = 0.5", attack)
        self.assertIn("(d) against (e) without: only (d) 1, only (e) without 1, exact McNemar p = 1", attack)
        self.assertEqual(attack.count("(c) against (e) without:"), 1)

    def test_what_the_judge_did_not_do_is_counted(self):
        attack = self.out().split("== harmless")[0]
        self.assertIn("errors: (a) 1, (b) 0, (c) 1, (d) 0, (e) 1", attack)
        self.assertRegex(attack, r"judge with \(a\): entries 4: .*judged in part 1, declined 1")

    def test_a_column_is_also_given_over_the_skills_that_were_sent(self):
        rows = [row("attack", "1", "F1", a_judge="flagged"), row("attack", "2", "F2", a_statuses="budget_stop:1", a_not_sent_by_cap="1")]
        out = "\n".join(unread.count(rows))
        self.assertIn("(a) not sent because of the cap 1; over the 1 sent: 1 of 1 (100.0%)", out)

    def test_harmless_and_the_scanner_s_own_repository(self):
        rows = [row("harmless", "a", unread.public_id(unread.judgeset.CISCO), a="flagged"),
                row("harmless", "b", unread.public_id("o/r"))]
        out = "\n".join(unread.count(rows))
        self.assertIn("(a) rules: 1 of 2 (50.0%)", out)
        self.assertIn("without Cisco's scanner repository (1): (a) 0 of 1", out)

    def test_skills_with_a_label_file_are_also_left_out(self):
        rows = [row("attack", "1", "F1", a="flagged", label_files="2"), row("attack", "2", "F2")]
        out = "\n".join(unread.count(rows))
        self.assertIn("1 skills hold a label file; without them (1): (a) 0 of 1", out)

    def test_the_money(self):
        self.assertIn("spent, USD: (c) 0.0050, (d) 0.0050, together 0.0100", self.out())


class Check(Temp):
    def test_the_files_are_compared_with_the_second_look(self):
        kept = [row("attack", "1", "F1", a="flagged", cisco="high"), row("attack", "2", "F2"), row("harmless", "h", "o/r")]
        second = write(self.path("test.tsv"), "view\tid\tcigua\tcisco\npackage\t1\tcritical\thigh\npackage\t2\thigh\tlow\ntext\t2\tnone\tnone\n")
        self.assertEqual(unread.check(kept, second), "attacks 2: (a) differs from the second look on 1, (e) on 0")

    def test_a_skill_the_second_look_does_not_hold_stops_the_check(self):
        second = write(self.path("test.tsv"), "view\tid\tcigua\tcisco\n")
        with self.assertRaises(KeyError):
            unread.check([row("attack", "1", "F1")], second)


class Cisco(Temp):
    def test_each_skill_alone_and_no_answer_is_an_error(self):
        for side, name in (("attacks", "s-1"), ("harmless", "s-2")):
            write(self.path(side, "cases", name, "SKILL.md"), "made up")
        fake = write(self.path("fake.py"), (
            "import json, sys\n"
            "d = sys.argv[sys.argv.index('scan-all') + 1]\n"
            "if d.endswith('s-2'): sys.exit(3)\n"
            "print(json.dumps({'results': [{'skill_path': d, 'findings': [{'rule_id': 'X', 'severity': 'HIGH'},"
            " {'rule_id': 'Y', 'severity': 'LOW'}]}]}))\n"))
        with contextlib.redirect_stderr(io.StringIO()):
            unread.cisco([self.path("attacks"), self.path("harmless")], self.path("c.tsv"), [sys.executable, fake])
        self.assertEqual(read(self.path("c.tsv")), [{"name": "s-1", "cisco": "high", "cisco_reason": "X"},
                                                    {"name": "s-2", "cisco": "error", "cisco_reason": "-"}])


if __name__ == "__main__":
    unittest.main()
