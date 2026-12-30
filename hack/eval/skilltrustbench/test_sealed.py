#!/usr/bin/env python3
"""Tests of sealed.py on made-up cases and a made-up program (stdlib only): python3 -I -m unittest"""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import score  # noqa: E402
import sealed  # noqa: E402

COMMIT, FIRST = "a" * 40, "9" * 40
HIGH = json.dumps({"severity": "High", "message": "m", "unmapped": {"cigua": {"detection_id": "CG-SC-006"}}})
# A program that names a commit, and reports a high finding for a case with the file bad.sh.
CIGUA = """#!/bin/sh
if [ "$1" = version ]; then echo "cigua 0 (commit %s)"; exit 0; fi
for case; do :; done
echo "$case" >> "%s"
if [ -e "$case/bad.sh" ]; then echo '%s'; exit 1; fi
"""
# A stand-in for the dataset's script: score.py's own numbers, with the arguments of the real one.
OFFICIAL = """import json, sys
sys.path.insert(0, %r)
import score
a = dict(zip(sys.argv[1::2], sys.argv[2::2]))
print(json.dumps(score.metrics(score.load_truth(a["--ground-truth"]), score.load_predictions(a["--predictions"]))))
"""
CASES = {"case_00001": "normal", "case_00002": "malicious", "case_00003": "suspicious"}


def put(path: str, text: str, mode: int = 0o644) -> str:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(path, mode)
    return path


def sha(path: str) -> str:
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


class Sealed(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        d = self.d = os.path.realpath(tmp.name)
        self.scanned = os.path.join(d, "scanned.txt")
        self.cigua = put(os.path.join(d, "bin", "cigua"), CIGUA % (COMMIT, self.scanned, HIGH), stat.S_IRWXU)
        # the preregistered program finds nothing
        self.first = put(os.path.join(d, "bin0", "cigua"), CIGUA % (FIRST, self.scanned, ""), stat.S_IRWXU)
        for name in ("cigua-agent-config-scanner", "cigua-pickle-scanner"):
            put(os.path.join(d, "bin", name), "made up\n")
            put(os.path.join(d, "bin0", name), "made up, first\n")
        self.first_facts = sealed.judge.binary_facts(self.first)
        put(os.path.join(d, "rules", "a.go"), "package a\n")
        put(os.path.join(d, "rules", "a_test.go"), "package a // not hashed\n")
        self.ids = put(os.path.join(d, "ids.txt"), "".join(c + "\n" for c in CASES))
        self.truth = put(os.path.join(d, "truth.json"), json.dumps({"test_cases": [{"id": i, "judgment": j} for i, j in CASES.items()]}))
        self.official = put(os.path.join(d, "official.py"), OFFICIAL % os.path.dirname(os.path.abspath(score.__file__)))
        self.archive = os.path.join(d, "archive.zip")
        self.pack({})
        self.freeze(COMMIT, hashlib.sha256(b"package a\n").hexdigest())
        self.out = os.path.join(d, "out")
        self.repo = os.path.join(d, "repo")
        self.judge = self.commit_frozen()
        for target, name, value in ((sealed, "PROTOCOL", os.path.join(d, "PROTOCOL.md")), (sealed, "RULES", os.path.join(d, "rules")), (sealed, "REPO", self.repo),
                                    (sealed, "RESULTS", os.path.join(d, "reports", "*skilltrustbench-sealed*")), (sealed, "CASES", len(CASES)),
                                    (sealed, "TRUTH_BLOB", sealed.git_blob(self.truth)), (score, "OFFICIAL_SHA256", sha(self.official)),
                                    (score, "DEV_IDS_SHA256", score.ids_hash(list(CASES))), (sealed, "interfaces", lambda: [])):
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)
        env = mock.patch.dict(os.environ)
        env.start()
        self.addCleanup(env.stop)

    def pack(self, more: dict[str, str]) -> None:
        with zipfile.ZipFile(self.archive, "w") as z:
            for c in CASES:
                z.writestr(f"subset/cases/{c}/SKILL.md", "made up\n")
            z.writestr("subset/cases/case_00002/bad.sh", "made up\n")
            z.writestr("subset/ground_truth.json", "{}")
            for name, text in more.items():
                z.writestr("subset/cases/" + name, text)
        p = mock.patch.object(sealed, "ARCHIVE_SHA256", sha(self.archive))
        p.start()
        self.addCleanup(p.stop)

    def commit_frozen(self, **other: str) -> str:
        """Commits a FROZEN.md for the made-up program, with the values of other in place of its own; the commit's ID."""
        values = {k: "made-up" for k in sealed.judge.FROZEN_KEYS} | sealed.judge.binary_facts(self.cigua) | other
        put(os.path.join(self.repo, sealed.JUDGE_FROZEN), "".join(f"{k}: {values[k]}\n" for k in sealed.judge.FROZEN_KEYS if values[k]))
        git = ["git", "-C", self.repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]
        for args in (["init", "-q"], ["add", "-A"], ["commit", "-q", "--allow-empty", "-m", "made up"]):
            subprocess.run(git + args, check=True, capture_output=True)
        return subprocess.run([*git, "rev-parse", "HEAD"], check=True, capture_output=True, text=True).stdout.strip()

    def freeze(self, commit: str, rules: str, section: str = "## The sealed run: made up", **first: str) -> None:
        f = self.first_facts | first
        put(os.path.join(self.d, "PROTOCOL.md"), f"## Another round\n\n> Frozen: commit `{'b' * 40}`. SHA-256 `{'c' * 64}`.\n\n{section}\n\n"
            f"> Frozen: commit `{commit}`, on a day. The rules (`rules/*.go`,\n> joined) have SHA-256 `{rules}`.\n\n"
            f"> Preregistered: commit `{f['cigua_commit']}`, built once. SHA-256 of `cigua`\n> `{f['cigua_sha256']}`, of the two plugins\n"
            f"> `{f['plugin_agent_config_scanner_sha256']}` and\n> `{f['plugin_pickle_scanner_sha256']}`.\n\nArchive: SHA-256 `{'d' * 64}`.\n")

    def go(self, *more: str, mode: str = "sealed", source: str | None = None) -> tuple[int, str]:
        text = io.StringIO()
        with contextlib.redirect_stdout(text):
            code = sealed.main([mode, self.out, "--cigua", self.cigua, "--source", source or self.archive, "--ids", self.ids,
                                "--truth", self.truth, "--official", self.official, "--judge-frozen", self.judge, "--preregistered", self.first, *more])
        return code, text.getvalue()

    def refused(self, why: str, *more: str, **kw) -> None:
        with self.assertRaisesRegex(SystemExit, why):
            self.go(*more, **kw)
        self.assertFalse(os.path.exists(self.scanned), "a case was scanned")

    def untouched(self, why: str) -> None:
        """Refused before the archive, the IDs or the labels are opened."""
        os.remove(self.archive)
        os.remove(self.ids)
        os.remove(self.truth)
        self.refused(why)
        self.assertFalse(os.path.exists(self.out))

    def test_the_whole_path_scores_once(self):
        code, _ = self.go()
        self.assertEqual(code, 0)
        with open(os.path.join(self.out, "result.json"), encoding="utf-8") as f:
            r = json.load(f)
        new, old = r["columns"]["rules"], r["columns"]["rules-preregistered"]
        self.assertEqual(new["predicted"], {"normal": 2, "malicious": 1})
        self.assertAlmostEqual(new["metrics"]["macro_f1"], (2 / 3 + 0 + 1) / 3)
        self.assertEqual((new["cigua"]["cigua_commit"], old["cigua"]["cigua_commit"]), (COMMIT, FIRST))
        self.assertEqual(old["predicted"], {"normal": 3})
        self.assertAlmostEqual(old["metrics"]["macro_f1"], (1 / 2 + 0 + 0) / 3)
        self.assertEqual(r["paired"], {"right_by_rules_only": 1, "right_by_preregistered_only": 0, "mcnemar_p": 1.0})
        self.assertEqual(len(new["intervals"]["macro_f1"]), 2)
        for name in ("predictions.jsonl", "predictions-preregistered.jsonl"):
            self.assertEqual(score.read_ids(self.ids), list(score.load_predictions(os.path.join(self.out, name))))
        with open(os.path.join(self.out, "stage.json"), encoding="utf-8") as f:
            self.assertTrue(json.load(f)["sealed"])  # the judge's run reads this set as the sealed one
        with open(os.path.join(self.out, "listing.json"), encoding="utf-8") as f:
            self.assertEqual(json.load(f)["labelfiles"], {"files": 4, "to remove": 0, "to review": 0})
        os.remove(self.scanned)
        self.refused("not repeated")
        first, self.out = self.out, self.out + "-2"
        self.refused("not repeated")  # nor into another folder
        self.assertTrue(os.path.exists(first))

    def test_no_label_is_read_before_both_programs_scanned_every_case(self):
        real, seen = score.load_truth, []

        def late(path):
            with open(self.scanned, encoding="utf-8") as f:
                seen.append(len(f.read().split()))
            return real(path)

        with mock.patch.object(score, "load_truth", late):
            self.go()
        self.assertEqual(seen, [2 * len(CASES)])

    def test_a_second_scan_that_was_cut_off_prints_no_number_and_is_not_repeated(self):
        real = sealed.judge.run_cases

        def cut(cigua, *a, **kw):
            if cigua == self.first:
                raise KeyboardInterrupt
            return real(cigua, *a, **kw)

        text = io.StringIO()
        with mock.patch.object(sealed.judge, "run_cases", cut), self.assertRaises(KeyboardInterrupt), contextlib.redirect_stdout(text):
            sealed.main(["sealed", self.out, "--cigua", self.cigua, "--source", self.archive, "--ids", self.ids, "--truth", self.truth,
                         "--official", self.official, "--judge-frozen", self.judge, "--preregistered", self.first])
        self.assertNotIn("macro_f1", text.getvalue())
        self.assertFalse(os.path.exists(os.path.join(self.out, "result.json")))
        os.remove(self.scanned)
        self.refused("cut off")

    def test_another_preregistered_scanner_opens_nothing(self):
        rules = hashlib.sha256(b"package a\n").hexdigest()
        for key in ("cigua_sha256", "plugin_agent_config_scanner_sha256", "plugin_pickle_scanner_sha256"):
            self.freeze(COMMIT, rules, **{key: "0" * 64})
            self.refused(key)
            self.assertFalse(os.path.exists(self.out), key)
        self.freeze(COMMIT, rules, cigua_sha256="to be filled in")
        self.refused("names 2 hashes")
        self.freeze(COMMIT, rules, cigua_commit="to be filled in")
        self.refused("0 filled preregistered lines")
        self.freeze(COMMIT, rules)
        self.first = self.cigua  # the frozen program in both columns
        self.untouched("not the scanner of the preregistered line")

    def test_a_scoring_that_was_cut_off_is_not_repeated(self):
        with mock.patch.object(sealed.judge, "run_cases", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            self.go()
        self.refused("cut off")

    def test_an_unfilled_frozen_line_opens_nothing(self):
        self.freeze("to be filled in", "to be filled in")
        self.untouched("0 filled frozen lines")

    def test_a_commit_without_its_rules_does_not_take_a_hash_from_the_text_below(self):
        self.freeze(COMMIT, "to be filled in")
        self.untouched("0 filled frozen lines")

    def test_the_frozen_line_of_another_section_does_not_count(self):
        self.freeze(COMMIT, "e" * 64, section="## Another section")
        self.untouched("0 filled frozen lines")

    def test_a_program_of_another_commit_opens_nothing(self):
        self.freeze("f" * 40, hashlib.sha256(b"package a\n").hexdigest())
        self.untouched("was built from")

    def test_a_program_of_a_modified_tree_opens_nothing(self):
        put(self.cigua, (CIGUA % (COMMIT + ", modified", self.scanned, HIGH)), stat.S_IRWXU)
        self.untouched(r"\+dirty")

    def test_other_rules_open_nothing(self):
        put(os.path.join(self.d, "rules", "b.go"), "package a\n")
        self.untouched("the rules of this checkout")

    def test_a_judge_that_is_not_frozen_for_these_files_opens_nothing(self):
        good = self.judge
        for other, why in (({"cigua_commit": "f" * 40}, "names other files"), ({"cigua_sha256": "0" * 64}, "names other files"),
                           ({"plugin_agent_config_scanner_sha256": "0" * 64}, "names other files"), ({"plugin_pickle_scanner_sha256": "0" * 64}, "names other files"),
                           ({"prompt_sha256": ""}, "lacks: prompt_sha256")):
            self.judge = self.commit_frozen(**other)
            self.refused(why)
            self.assertFalse(os.path.exists(self.out), other)
        for self.judge, why in (("0" * 40, "holds no"), ("HEAD", "40-character"), (good[:12], "40-character")):
            self.refused(why)
        # a FROZEN.md that is only in the working tree is not committed: the commit's own is read
        self.judge = self.commit_frozen(cigua_sha256="0" * 64)
        with open(os.path.join(self.repo, sealed.JUDGE_FROZEN), "w", encoding="utf-8") as f:
            f.write("")
        self.untouched("names other files")

    def test_a_plugin_that_changed_after_the_freeze_opens_nothing(self):
        put(os.path.join(self.d, "bin", "cigua-pickle-scanner"), "built again\n")
        self.untouched("plugin_pickle_scanner_sha256")

    def test_a_committed_result_opens_nothing(self):
        put(os.path.join(self.d, "reports", "2000-01-01-skilltrustbench-sealed.md"), "made up\n")
        self.untouched("a result of the sealed run is committed")

    def test_a_process_with_a_network_opens_nothing(self):
        with mock.patch.object(sealed, "interfaces", lambda: ["eth0"]):
            self.untouched("no network")

    def test_another_archive_is_not_unpacked(self):
        with mock.patch.object(sealed, "ARCHIVE_SHA256", "0" * 64):
            self.refused("not the archive")
        self.assertFalse(os.path.exists(self.out + ".unpacked"))

    def test_other_ids_labels_or_scoring_script_stop_before_the_archive(self):
        for target, name, value, why in ((sealed, "CASES", 556, "IDs"), (sealed, "TRUTH_BLOB", "0" * 40, "not the label file"),
                                         (score, "OFFICIAL_SHA256", "0" * 64, "not the pinned")):
            with mock.patch.object(target, name, value):
                self.refused(why)
            self.assertFalse(os.path.exists(self.out), name)

    def test_cases_other_than_those_of_the_ids_are_not_scored(self):
        self.pack({"case_00009/SKILL.md": "made up\n"})
        self.refused("not those of the ID file")

    def test_label_files_are_left_out_and_other_names_wait_for_a_person(self):
        self.pack({"case_00001/labels.json": "{}", "case_00001/label-guide.md": "made up\n", "case_00003/ui.json": '{"label": "normal"}'})
        code, text = self.go()
        self.assertEqual(code, sealed.WAITS)
        self.assertFalse(os.path.exists(self.scanned))
        self.assertFalse(os.path.exists(os.path.join(self.out, "scoring-started.json")))
        with open(os.path.join(self.out, "listing.json"), encoding="utf-8") as f:
            self.assertEqual(json.load(f)["labelfiles"], {"files": 7, "to remove": 1, "to review": 1})
        flags = text.split("\n  ")[1:]
        self.assertEqual(len(flags), 2)
        self.assertEqual(self.go("--names-reviewed", "0" * 64)[0], sealed.WAITS)
        os.remove(self.archive)  # it goes on from the staged set: the archive is opened once
        self.assertEqual(self.go(*(w for f in flags for w in f.split(": ")[1].split()))[0], 0)
        self.assertFalse(os.path.exists(os.path.join(self.out, "cases", "case_00001", "labels.json")))
        self.assertTrue(os.path.exists(os.path.join(self.out, "cases", "case_00003", "ui.json")))

    def test_a_name_that_only_one_protocol_takes_out_is_for_the_maintainer(self):
        self.pack({"case_00001/_verdicts/notes.md": "made up\n"})
        self.refused("the maintainer decides")

    def test_an_opening_that_was_cut_off_is_not_repeated(self):
        os.makedirs(self.out)
        self.refused("cut off")

    def dev(self, expect: str, commit: str = COMMIT, first: str = "0.167") -> tuple[int, str]:
        source = os.path.join(self.d, "development")
        for c in CASES:
            put(os.path.join(source, c, "SKILL.md"), "made up\n")
        put(os.path.join(source, "case_00002", "bad.sh"), "made up\n")
        return self.go("--commit", commit, *(("--expect", expect) if expect else ()), "--expect-preregistered", first, mode="dev", source=source)

    def test_the_dry_run_compares_with_the_recorded_number(self):
        self.assertEqual(self.dev("0.556", first="0.167")[0], 0)
        self.out += "-2"
        code, text = self.dev("0.758", first="0.167")
        self.assertEqual(code, 1)
        self.assertIn("rules: macro F1 0.5556 is not the recorded 0.758", text)
        self.out += "-3"
        code, text = self.dev("0.556", first="0.758")
        self.assertEqual(code, 1)
        self.assertIn("rules-preregistered: macro F1 0.1667 is not the recorded 0.758", text)

    def test_a_dry_run_without_a_recorded_number_compares_the_other_one(self):
        self.assertEqual(self.dev("", first="0.167")[0], 0)
        self.out += "-2"
        self.assertEqual(self.dev("", first="0.758")[0], 1)

    def test_the_dry_run_refuses_another_commit_and_other_ids(self):
        with self.assertRaisesRegex(SystemExit, "was built from"):
            self.dev("0.556", "f" * 40)
        with mock.patch.object(score, "DEV_IDS_SHA256", "0" * 64), self.assertRaisesRegex(SystemExit, "development IDs"):
            self.dev("0.556")
        self.assertFalse(os.path.exists(self.scanned))


class Findings(unittest.TestCase):
    def test_a_scan_without_an_answer_has_no_findings(self):
        with tempfile.TemporaryDirectory() as d:
            raw = put(os.path.join(d, "raw.jsonl"), "".join(json.dumps(r) + "\n" for r in (
                {"case": "case_1", "code": 1, "stdout": HIGH + "\ngate failed\n"}, {"case": "case_2", "code": 124, "stdout": HIGH}, {"case": "case_3", "code": 0, "stdout": ""})))
            sealed.findings(raw, os.path.join(d, "f.jsonl"))
            got = score.read_findings(os.path.join(d, "f.jsonl"))
        self.assertEqual({i: r["findings"] for i, r in got.items()}, {"case_1": [["CG-SC-006", "high", "m"]], "case_2": None, "case_3": []})


if __name__ == "__main__":
    unittest.main()
