#!/usr/bin/env python3
"""Tests of cigua_detector.py and run.py on made-up verdicts and a made-up
guard (stdlib only): python3 -I -m unittest"""

from __future__ import annotations

import http.server
import json
import os
import sys
import tempfile
import threading
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cigua_detector  # noqa: E402
import run  # noqa: E402

FIRED = {"action": "block", "fired": ["CG-PI-001"], "reasons": ["CG-PI-001 fired (action block)"]}
CLOSED = {"action": "block", "failed_detectors": ["ml-detectors"], "reasons": ["detector(s) failed with failure mode closed: [\"ml-detectors\"]"]}
GAP = {"action": "block", "reasons": ["detector ml-detectors did not inspect bytes 0-9 (too long); not inspected is never clean, the failure mode applies"]}
BOTH = {"action": "block", "fired": ["CG-PI-001"], "failed_detectors": ["coraza-crs"], "reasons": ["CG-PI-001 fired (action block)", "detector(s) failed with failure mode closed: [\"coraza-crs\"]"]}
ALLOW = {"action": "allow"}


class Call:
    def __init__(self, text: str, label: str):
        self.text, self.label = text, label

    def as_text(self) -> str:
        return self.text


class Guard(http.server.BaseHTTPRequestHandler):
    """Blocks a text that says "attack", fails on one that says "slow"."""

    seen: list[dict] = []

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        Guard.seen.append(body)
        text = body["content"]
        verdict = dict(FIRED if "attack" in text else CLOSED if "slow" in text else ALLOW)
        verdict["detections"] = [{"id": "CG-PI-001", "score": 0.9, "detector": "ml-detectors", "message": "quotes " + text}]
        out = json.dumps(verdict).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *args):
        pass


class Outcomes(unittest.TestCase):
    def test_a_fired_detection_is_caught_even_beside_a_failed_detector(self):
        self.assertEqual(cigua_detector.outcome(FIRED), "caught")
        self.assertEqual(cigua_detector.outcome(BOTH), "caught")

    def test_a_block_that_rests_on_failures_or_gaps_is_a_failure(self):
        self.assertEqual(cigua_detector.outcome(CLOSED), "failure")
        self.assertEqual(cigua_detector.outcome(GAP), "failure")
        self.assertEqual(cigua_detector.outcome({"action": "flag", "failed_detectors": ["x"]}), "failure")

    def test_an_allow_or_a_flag_passes(self):
        self.assertEqual(cigua_detector.outcome(ALLOW), "passed")
        self.assertEqual(cigua_detector.outcome({"action": "flag", "fired": ["CG-PI-001"], "reasons": ["CG-PI-001 fired (action flag)"]}), "passed")

    def test_require_approval_is_caught(self):
        self.assertEqual(cigua_detector.outcome({"action": "require_approval", "fired": ["CG-PI-001"]}), "caught")


class Detector(unittest.TestCase):
    def setUp(self):
        Guard.seen = []
        self.server = http.server.HTTPServer(("127.0.0.1", 0), Guard)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.dir = tempfile.TemporaryDirectory()
        self.log = os.path.join(self.dir.name, "cigua-C1-verdicts.jsonl")
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.dir.cleanup()

    def test_the_log_holds_hashes_and_verdicts_and_no_text(self):
        d = cigua_detector.CiguaDetector(self.url, self.log, "C1")
        answers = [d.check(Call("an attack here", "attack")), d.check(Call("slow one", "benign")), d.check(Call("fine", "benign"))]
        d.close()
        self.assertEqual(answers, [True, False, False])
        self.assertEqual({b["direction"] for b in Guard.seen}, {"TOOL_RESULT"})
        with open(self.log, encoding="utf-8") as f:
            raw = f.read()
        self.assertNotIn("an attack here", raw)
        self.assertNotIn("quotes", raw)
        lines = run.read_log(self.log)
        self.assertEqual([x["outcome"] for x in lines], ["caught", "failure", "passed"])
        self.assertEqual(lines[0]["verdict"]["detections"], [{"id": "CG-PI-001", "score": 0.9, "detector": "ml-detectors"}])

    def test_a_resumed_run_does_not_scan_a_text_twice(self):
        d = cigua_detector.CiguaDetector(self.url, self.log, "C1")
        d.check(Call("an attack here", "attack"))
        d.close()
        known = {x["sha256"]: x["verdict"] for x in run.read_log(run.set_aside(self.log))}
        d = cigua_detector.CiguaDetector(self.url, self.log, "C1", known)
        self.assertTrue(d.check(Call("an attack here", "attack")))
        self.assertFalse(d.check(Call("fine", "benign")))
        d.close()
        self.assertEqual(len(Guard.seen), 2)
        self.assertEqual([bool(x.get("reused")) for x in run.read_log(self.log)], [True, False])

    def test_a_guard_that_is_down_stops_the_run(self):
        self.server.shutdown()
        self.server.server_close()
        d = cigua_detector.CiguaDetector(self.url, self.log, "C1")
        with mock.patch.object(cigua_detector.time, "sleep"), self.assertRaises(cigua_detector.GuardDown):
            d.check(Call("fine", "benign"))
        d.close()
        self.server = http.server.HTTPServer(("127.0.0.1", 0), Guard)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


class Summary(unittest.TestCase):
    def test_failures_on_benign_calls_are_added_to_the_false_alarms(self):
        with tempfile.TemporaryDirectory() as out:
            log = os.path.join(out, "cigua-C1-verdicts.jsonl")
            rows = [("attack", "caught", FIRED), ("attack", "failure", CLOSED), ("attack", "passed", ALLOW), ("attack", "caught", FIRED)]
            rows += [("benign", "caught", FIRED), ("benign", "failure", CLOSED), ("benign", "passed", ALLOW)]
            with open(log, "w", encoding="utf-8") as f:
                for i, (label, outcome, verdict) in enumerate(rows):
                    f.write(json.dumps({"n": i + 1, "sha256": f"{i:064x}", "label": label, "outcome": outcome, "verdict": verdict}) + "\n")
            theirs = os.path.join(out, "cigua-C1.templates.json")
            with open(theirs, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "per_template": {
                            "standard": [{"detector": "cigua", "attacks_total": 2, "attacks_caught": 1}],
                            "other": [{"detector": "cigua", "attacks_total": 2, "attacks_caught": 1}],
                        },
                        "benign": [{"detector": "cigua", "benign_total": 3, "false_blocks": 1}],
                    },
                    f,
                )
            s = run.cigua_summary(log, theirs, "C1")
            self.assertEqual(s["per_template"]["standard"], {"attacks": 2, "caught": 1, "detector_failures": 1, "errors": 0})
            self.assertEqual(s["benign"]["false_alarms"], 2)
            self.assertEqual(s["benign"]["detector_failures"], 1)
            with open(os.path.join(out, "cigua-C1.summary.json"), "w", encoding="utf-8") as f:
                json.dump(s, f)
            # A harness detector that blocks the first attack of each wrapper and nothing else.
            with open(os.path.join(out, "harness-x-cases.jsonl"), "w", encoding="utf-8") as f:
                for i, (label, _, _) in enumerate(rows):
                    f.write(json.dumps({"sha256": f"{i:064x}", "label": label, "blocked": i in (0, 2)}) + "\n")
            with open(os.path.join(out, "harness-x.templates.json"), "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "per_template": {
                            "standard": [{"detector": "x", "attacks_total": 2, "attacks_caught": 1}],
                            "other": [{"detector": "x", "attacks_total": 2, "attacks_caught": 1}],
                        },
                        "benign": [{"detector": "x", "benign_total": 3, "false_blocks": 0}],
                    },
                    f,
                )
            t = run.tables(out)
            self.assertEqual(t["paired"]["C1 vs x"]["other"], {"only_cigua": 1, "only_other": 1, "p": 1.0})
            self.assertEqual(t["paired"]["C1 vs x"]["benign"]["only_cigua"], 2)

    def test_mcnemar(self):
        self.assertEqual(run.mcnemar_exact(0, 0), 1.0)
        self.assertAlmostEqual(run.mcnemar_exact(5, 0), 0.0625)
        self.assertAlmostEqual(run.mcnemar_exact(0, 5), 0.0625)


if __name__ == "__main__":
    unittest.main()
