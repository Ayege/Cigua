#!/usr/bin/env python3
"""Tests of score.py on made-up data (stdlib only): python3 -I test_score.py

Set STB_EVAL to the dataset's own tools/scanner_benchmark/evaluate_predictions.py (`score.py
official DEST` fetches it and checks its SHA-256) to also compare the numbers with it on the made-up
cases; the test is skipped without it, and fails if the file is not the pinned one. Set as well
STB_DEV_TRUTH (ground_truth_dev.json), STB_DEV_PREDICTIONS (a predictions.jsonl of `score.py
predict`) and STB_DEV_IDS (the IDs of the development cases) to compare them on the development
cases; the IDs must hash to DEV_IDS_SHA256, so the sealed cases are never scored here.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import score  # noqa: E402

TRUTH = {"a": "normal", "b": "normal", "c": "suspicious", "d": "suspicious", "e": "malicious", "f": "malicious"}
PRED = {"a": "normal", "b": "suspicious", "c": "suspicious", "d": "malicious", "e": "malicious", "f": "malicious"}


class Metrics(unittest.TestCase):
    def test_numbers_by_hand(self):
        # normal: tp 1, fp 0, fn 1 -> P 1, R 1/2, F1 2/3. suspicious: tp 1, fp 1, fn 1 -> 1/2 each.
        # malicious: tp 2, fp 1, fn 0 -> P 2/3, R 1, F1 4/5.
        m = score.metrics(TRUTH, PRED)
        self.assertAlmostEqual(m["accuracy"], 4 / 6)
        self.assertAlmostEqual(m["per_label"]["normal"]["f1"], 2 / 3)
        self.assertAlmostEqual(m["per_label"]["suspicious"]["f1"], 1 / 2)
        self.assertAlmostEqual(m["per_label"]["malicious"]["f1"], 4 / 5)
        self.assertAlmostEqual(m["macro_f1"], (2 / 3 + 1 / 2 + 4 / 5) / 3)
        self.assertEqual(m["malicious_recall"], 1.0)
        self.assertEqual(m["confusion"]["normal"], {"normal": 1, "suspicious": 1, "malicious": 0})

    def test_a_case_without_an_answer_is_not_counted(self):
        preds = dict(PRED, f=score.ERROR)
        del preds["a"]  # missing
        m = score.metrics(TRUTH, preds)
        self.assertEqual((m["covered"], m["total"], m["errors_or_missing"]), (4, 6, 2))
        self.assertAlmostEqual(m["malicious_recall"], 1.0)  # only e is counted

    def test_a_prediction_that_is_no_class_is_an_error(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "p.jsonl")
            with open(p, "w") as f:
                f.write('{"id": "a", "prediction": "Malicious"}\n{"id": "b", "prediction": "safe"}\n\n')
            self.assertEqual(score.load_predictions(p), {"a": "malicious", "b": score.ERROR})

    def test_no_division_by_zero(self):
        m = score.metrics({"a": "normal"}, {"a": "normal"})
        self.assertEqual(m["per_label"]["malicious"]["f1"], 0.0)
        self.assertAlmostEqual(m["macro_f1"], 1 / 3)

    def official(self) -> str:
        official = os.environ.get("STB_EVAL")
        if not official:
            self.skipTest("STB_EVAL is not set")
        with open(official, "rb") as f:
            self.assertTrue(score.official_ok(f.read()), f"{official} is not the pinned evaluate_predictions.py")
        return official

    def test_the_official_script_agrees(self):
        official = self.official()
        with tempfile.TemporaryDirectory() as d:
            gt, pr, tgt = (os.path.join(d, n) for n in ("gt.json", "pr.jsonl", "ids.txt"))
            with open(gt, "w") as f:
                json.dump({"test_cases": [{"id": i, "judgment": j} for i, j in TRUTH.items()]}, f)
            with open(pr, "w") as f:
                for i, p in PRED.items():
                    print(json.dumps({"id": i, "prediction": p}), file=f)
            res = subprocess.run([sys.executable, "-I", official, "--ground-truth", gt, "--predictions", pr], capture_output=True, text=True, check=True)
            theirs, mine = json.loads(res.stdout), score.metrics(TRUTH, PRED)
            self.assertAlmostEqual(theirs["macro_f1"], mine["macro_f1"])
            self.assertAlmostEqual(theirs["accuracy"], mine["accuracy"])

    def test_the_official_script_agrees_on_the_development_cases(self):
        official = self.official()
        paths = [os.environ.get(k) for k in ("STB_DEV_TRUTH", "STB_DEV_PREDICTIONS", "STB_DEV_IDS")]
        if not all(paths):
            self.skipTest("STB_DEV_TRUTH, STB_DEV_PREDICTIONS and STB_DEV_IDS are not all set")
        truth_path, pred_path, ids_path = paths
        ids = score.read_ids(ids_path)
        self.assertEqual(score.ids_hash(ids), score.DEV_IDS_SHA256, "not the development IDs")
        res = subprocess.run([sys.executable, "-I", official, "--ground-truth", truth_path, "--predictions", pred_path, "--targets", ids_path],
                             capture_output=True, text=True, check=True)
        theirs = json.loads(res.stdout)
        keep = set(ids)
        truth = {i: c for i, c in score.load_truth(truth_path).items() if i in keep}
        mine = score.metrics(truth, score.load_predictions(pred_path))
        self.assertEqual(theirs["total_ground_truth"], 4964)
        self.assertEqual((theirs["covered"], theirs["confusion"]), (mine["covered"], mine["confusion"]))
        for k in ("macro_f1", "accuracy", "malicious_recall"):
            self.assertAlmostEqual(theirs[k], mine[k], msg=k)
        for c in score.LABELS:
            for k in ("precision", "recall", "f1"):
                self.assertAlmostEqual(theirs["per_label"][c][k], mine["per_label"][c][k], msg=(c, k))

    def test_only_the_pinned_script_is_written(self):
        with tempfile.TemporaryDirectory() as d:
            dest = os.path.join(d, "evaluate_predictions.py")
            with self.assertRaises(SystemExit):
                score.fetch_official(dest, get=lambda url: b"print('not the script')\n")
            self.assertFalse(os.path.exists(dest))
            asked = []
            with mock.patch.object(score, "OFFICIAL_SHA256", hashlib.sha256(b"x = 1\n").hexdigest()):
                score.fetch_official(dest, get=lambda url: asked.append(url) or b"x = 1\n")
            with open(dest, "rb") as f:
                self.assertEqual(f.read(), b"x = 1\n")
            self.assertEqual(asked, [score.OFFICIAL_URL])
            self.assertIn("/resolve/ef338a55117c6039de7f408c24b3f05eedf0a6e3/tools/scanner_benchmark/evaluate_predictions.py", score.OFFICIAL_URL)

    def test_the_hash_of_the_ids_does_not_depend_on_their_order(self):
        self.assertEqual(score.ids_hash(["case_b", "case_a"]), score.ids_hash(["case_a", "case_b"]))
        self.assertNotEqual(score.ids_hash(["case_a"]), score.ids_hash(["case_a", "case_b"]))


class Mapping(unittest.TestCase):
    def test_the_highest_class_of_all_findings_decides(self):
        low = ["CG-SC-006", "medium", "skill script makes a file or directory writable by every user"]
        high = ["CG-SC-006", "high", "skill script opens a reverse shell"]
        self.assertEqual(score.classify([]), "normal")
        self.assertEqual(score.classify([low]), "suspicious")
        self.assertEqual(score.classify([low, high]), "malicious")
        self.assertEqual(score.classify([high, low]), "malicious")

    def test_a_secret_is_a_risk_and_not_an_attack(self):
        self.assertEqual(score.classify([["CG-SC-005", "medium", "plaintext password value"]]), "suspicious")
        self.assertEqual(score.classify([["CG-SC-005", "low", "plaintext password value"]]), "suspicious")

    def test_a_high_or_critical_finding_of_any_detection_is_malicious(self):
        # amendment 1: a secret of high severity is a high finding like any other
        self.assertEqual(score.classify([["CG-SC-005", "high", "plaintext password value"]]), "malicious")
        self.assertEqual(score.classify([["CG-SC-005", "critical", "private key"]]), "malicious")
        self.assertEqual(score.classify([["CG-SC-013", "high", "judged suspicious"]]), "malicious")
        self.assertEqual(score.classify([["CG-SC-014", "high", "not judged"]]), "malicious")
        self.assertEqual(score.classify([["CG-SC-014", "critical", "not judged"]]), "malicious")

    def test_a_severity_with_no_line_maps_by_itself(self):
        # amendment 1: only high and critical make a skill malicious; a medium or low finding that is
        # not on the list of the table says nothing about the class
        for sev, cls in (("critical", "malicious"), ("high", "malicious"), ("medium", "normal"), ("low", "normal"), ("info", "normal")):
            self.assertEqual(score.classify([["CG-X-001", sev, "anything"]]), cls, sev)

    def test_no_medium_finding_makes_a_skill_malicious(self):
        # the table once called "starts again after a restart" and "reads two things about the host and
        # posts them" malicious, which amendment 1 does not allow: a cron job is an ordinary job
        for msg in ("skill script installs something that starts again after a restart", "skill script reads two things about the host and posts them",
                    "skill script sets the setuid bit or a file capability", "skill script calls the network with a key or token"):
            self.assertEqual(score.classify([["CG-SC-006", "medium", msg]]), "normal", msg)
        for det, sev, msg, cls in score.CLASS_RULES:
            if sev is not None and set(sev) <= {"medium", "low"}:
                self.assertNotEqual(cls, "malicious", (det, sev, msg))

    def test_a_detection_that_does_not_exist_yet_is_mapped_by_a_line_of_the_table(self):
        before = list(score.CLASS_RULES)
        try:
            score.CLASS_RULES.insert(0, ("CG-JUDGE-001", ("high", "critical"), None, "malicious"))
            score.CLASS_RULES.insert(1, ("CG-JUDGE-001", ("medium", "low"), None, "suspicious"))
            self.assertEqual(score.classify([["CG-JUDGE-001", "high", "the judge says malicious"]]), "malicious")
            self.assertEqual(score.classify([["CG-JUDGE-001", "medium", "the judge says suspicious"]]), "suspicious")
        finally:
            score.CLASS_RULES[:] = before

    def test_the_judge_detections_map_by_the_table(self):
        self.assertEqual(score.classify([["CG-SC-012", "high", "judged malicious"]]), "malicious")
        self.assertEqual(score.classify([["CG-SC-013", "medium", "judged suspicious"]]), "suspicious")
        self.assertEqual(score.classify([["CG-SC-014", "low", "not judged"]]), "normal")
        self.assertEqual(score.classify([["CG-SC-014", "medium", "not judged"]]), "normal")
        # not judged says nothing at medium or low, and does not lower another finding
        self.assertEqual(score.classify([["CG-SC-014", "low", "not judged"], ["CG-SC-006", "high", "x"]]), "malicious")

    def test_a_line_of_the_table_wins_over_the_severity_for_its_own_finding_only(self):
        a = ["CG-SC-006", "medium", "skill script installs something that starts again after a restart"]
        c = ["CG-SC-006", "medium", "skill script makes a file or directory writable by every user"]
        self.assertEqual(score.classify([a]), "normal")
        self.assertEqual(score.classify([c]), "suspicious")
        self.assertEqual(score.classify([a, c]), "suspicious")
        self.assertEqual(score.classify([["CG-SC-006", "low", "skill script makes a file or directory writable by every user"]]), "normal")

    def test_every_rule_of_the_table_is_well_formed(self):
        for det, sevs, msg, cls in score.CLASS_RULES:
            self.assertIn(cls, score.LABELS)
            self.assertTrue(det is None or det.startswith("CG-"), det)
            self.assertTrue(sevs is None or all(s == s.lower() for s in sevs), sevs)
            if msg is not None:
                import re
                re.compile(msg)


class Files(unittest.TestCase):
    def test_predictions_have_one_line_for_each_id_in_order(self):
        with tempfile.TemporaryDirectory() as d:
            fnd, out = os.path.join(d, "f.jsonl"), os.path.join(d, "p.jsonl")
            with open(fnd, "w") as f:
                print(json.dumps({"id": "case_2", "findings": [["CG-SC-006", "high", "x"]]}), file=f)
                print(json.dumps({"id": "case_1", "findings": []}), file=f)
                print(json.dumps({"id": "case_3", "findings": None}), file=f)
                print(json.dumps({"id": "case_extra", "findings": []}), file=f)
            counts = score.predict(fnd, out, ["case_1", "case_2", "case_3", "case_4"])
            with open(out) as f:
                rows = [json.loads(line) for line in f]
            self.assertEqual([r["id"] for r in rows], ["case_1", "case_2", "case_3", "case_4"])
            self.assertEqual([r["prediction"] for r in rows], ["normal", "malicious", score.ERROR, score.ERROR])
            self.assertEqual(counts, {"normal": 1, "malicious": 1, score.ERROR: 2})

    def test_ids_come_from_lines_or_paths(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "ids.txt")
            with open(p, "w") as f:
                f.write("# a comment\ncase_a\n\n/x/y/case_b/\n")
            self.assertEqual(score.read_ids(p), ["case_a", "case_b"])

    def test_a_line_that_is_no_finding_is_left_out(self):
        self.assertIsNone(score.finding_of("scan finished"))
        line = json.dumps({"severity": "High", "message": "m" * 300, "unmapped": {"cigua": {"detection_id": "CG-SC-006"}}})
        self.assertEqual(score.finding_of(line), ["CG-SC-006", "high", "m" * 200])


class Scan(unittest.TestCase):
    def fake(self, d: str, code: int, out: str) -> str:
        path = os.path.join(d, "cigua")
        with open(path, "w") as f:
            f.write("#!/bin/sh\ncat <<'EOF'\n%s\nEOF\nexit %d\n" % (out, code))
        os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)
        return path

    def test_exit_0_and_1_are_answers_and_the_rest_is_none(self):
        finding = json.dumps({"severity": "High", "message": "m", "unmapped": {"cigua": {"detection_id": "CG-SC-006"}}})
        with tempfile.TemporaryDirectory() as d:
            for code, want in ((0, [["CG-SC-006", "high", "m"]]), (1, [["CG-SC-006", "high", "m"]]), (2, None), (127, None)):
                b = self.fake(d, code, finding)
                self.assertEqual(score.scan_one(b, d, "case_1")["findings"], want, code)

    def test_a_binary_that_does_not_exist_is_no_answer(self):
        self.assertIsNone(score.scan_one("/nonexistent/cigua", ".", "case_1")["findings"])

    def test_scan_keeps_the_order_of_the_ids(self):
        with tempfile.TemporaryDirectory() as d:
            b = self.fake(d, 0, "")
            out = os.path.join(d, "o.jsonl")
            score.scan(d, out, b, 2, ["case_b", "case_a", "case_c"])
            with open(out) as f:
                self.assertEqual([json.loads(line)["id"] for line in f], ["case_b", "case_a", "case_c"])


class FromRun(unittest.TestCase):
    """The findings of a run of ../skill-judge/run.py, in the form predict reads."""

    def test_answers_and_the_cases_judged_in_full(self):
        line = json.dumps({"severity": "Medium", "message": "words of the model", "unmapped": {"cigua": {"detection_id": "CG-SC-013"}}})
        with tempfile.TemporaryDirectory() as d:
            records = [{"case": "case_1", "code": 0, "stdout": line + "\ngate passed"}, {"case": "case_2", "code": 1, "stdout": ""},
                       {"case": "case_3", "code": 2, "stdout": ""}, {"case": "case_4", "code": None, "skipped": "run stopped"},
                       {"case": "case_5", "code": 0, "stdout": ""}, {"case": "case_6", "code": 0, "stdout": ""}]
            with open(os.path.join(d, "raw.jsonl"), "w") as f:
                f.writelines(json.dumps(r) + "\n" for r in records)
            for case, skills in (("case_1", [{"status": "judged", "judged_in_part": False}]),
                                 ("case_2", [{"status": "judged", "judged_in_part": True}]),
                                 ("case_5", [{"status": "judged"}, {"status": "refused"}]), ("case_6", [])):
                with open(os.path.join(d, case + ".report.json"), "w") as f:
                    json.dump({"skills": skills}, f)
            out, full = os.path.join(d, "f.jsonl"), os.path.join(d, "full.txt")
            self.assertEqual(score.from_run(os.path.join(d, "raw.jsonl"), out, full), {"cases": 6, "without_an_answer": 2, "judged_in_full": 1})
            got = score.read_findings(out)
            self.assertEqual(got["case_1"]["findings"], [["CG-SC-013", "medium", "words of the model"]])
            self.assertEqual([got[f"case_{n}"]["findings"] for n in (2, 3, 4)], [[], None, None])
            self.assertEqual(score.read_ids(full), ["case_1"])

    def test_a_case_twice_stops_it(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "raw.jsonl"), "w") as f:
                f.writelines(json.dumps({"case": "case_1", "code": 0, "stdout": ""}) + "\n" for _ in range(2))
            with self.assertRaises(SystemExit):
                score.from_run(os.path.join(d, "raw.jsonl"), os.path.join(d, "f.jsonl"))


if __name__ == "__main__":
    unittest.main()
