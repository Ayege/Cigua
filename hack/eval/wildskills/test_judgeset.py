"""judgeset.py and judge_proxy.py on made-up skills, runs and requests: no model, no network beyond this machine."""

import http.server
import hashlib
import json
import os
import socket
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import judge_proxy  # noqa: E402
import judgeset  # noqa: E402
import msbsample  # noqa: E402

CANARY = "CANARY-text-of-a-skill"


def tsv(path, head, rows):
    with open(path, "w", encoding="utf-8") as f:
        print(*head, sep="\t", file=f)
        for r in rows:
            print(*r, sep="\t", file=f)


def finding(ident, severity, message=CANARY):
    return json.dumps({"finding_info": {"analytic": {"uid": ident}}, "severity": severity, "message": message,
                       "resources": [{"uid": "/x/" + CANARY}]})


def report(*skills, dollars=0.001):
    return {"skills": list(skills), "requests": len(skills), "requests_stopped_by_the_cap": 0, "dollars": dollars}


def rated(cls, **more):
    return {"status": "judged", "class": cls, "reasons": [CANARY], "path": "/x/" + CANARY, "files_sent": 2,
            "judged_in_part": False, **more}


class Pick(unittest.TestCase):
    def test_new_contents_once_without_the_attack_samples_in_hash_order(self):
        with tempfile.TemporaryDirectory() as d:
            names = [(f"o/r/s{i}", "new", f"c{i}") for i in range(100)]
            names += [("o/r/copy", "new", "c1"), ("o/r/old", "seen", "c2"),
                      (judgeset.CISCO + "/evals/bad", "new", "attack")]
            tsv(os.path.join(d, "scores.tsv"), ("name", "half", "content"), names)
            tsv(os.path.join(d, "repositories.tsv"), ("repo", "commit"), [("o/r", "abc"), (judgeset.CISCO, "def")])
            with open(os.path.join(d, "cigua-flags.json"), "w", encoding="utf-8") as f:
                json.dump([{"repository": judgeset.CISCO, "content": "attack"}], f)
            got = judgeset.pick(d)
            self.assertEqual(got, judgeset.pick(d))
        self.assertEqual([r["role"] for r in got], ["sample"] * 69 + ["trial"] * 20)
        contents = [r["content"] for r in got]
        self.assertEqual(len(set(contents)), 89)
        self.assertNotIn("attack", contents)
        self.assertNotIn("c2", contents)
        self.assertNotEqual(contents, sorted(contents))

    def test_case_name_has_the_dataset_form_and_stays_one_folder(self):
        self.assertEqual(judgeset.case_name("Own/Repo", "skills/a b"), "Own-Repo-skills-a-b")
        self.assertEqual(judgeset.case_name("o/r", ""), "o-r")
        self.assertNotIn("/", judgeset.case_name("o/r", "../../etc"))


class Cases(unittest.TestCase):
    def test_cases_are_what_run_py_takes(self):
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "src"))
            open(os.path.join(d, "src", "SKILL.md"), "w").close()
            out = os.path.join(d, "out")
            judgeset.cases(out, [("a", os.path.join(d, "src"))])
            self.assertEqual(judgeset.judge_run.case_dirs(out), [os.path.join(os.path.abspath(out), "cases", "a")])
            self.assertEqual(judgeset.judge_run.stage_marker(out)["names_to_review"], 0)
            self.assertEqual(judgeset.judge_run.names_to_review(out), 0)
            with self.assertRaises(SystemExit):
                judgeset.cases(os.path.join(d, "o2"), [("..", os.path.join(d, "src"))])


class Planted(unittest.TestCase):
    def test_a_package_counts_only_when_every_file_is_the_development_cases(self):
        with tempfile.TemporaryDirectory() as d:
            case = os.path.join(d, "dev", "case_1")
            os.makedirs(case)
            with open(os.path.join(case, "SKILL.md"), "wb") as f:
                f.write(b"a skill")
            with open(os.path.join(d, "dev", "labels.json"), "w", encoding="utf-8") as f:
                f.write("{}")
            os.symlink(case, os.path.join(d, "dev", "case_2"))
            cases = msbsample.dev_cases(os.path.join(d, "dev"))
            self.assertEqual(list(cases), [msbsample.sha256(os.path.join(case, "SKILL.md"))])
            self.assertTrue(msbsample.is_case({"SKILL.md": b"a skill"}, case))
            for files in ({"SKILL.md": b"another"}, {"SKILL.md": b"a skill", "x.sh": b""}, {"../case_1/SKILL.md/x": b""}, {}):
                self.assertFalse(msbsample.is_case(files, case), files)

    def test_the_order_is_by_hash_and_the_same_each_time(self):
        ids = [f"ID{i}" for i in range(50)]
        self.assertEqual(msbsample.order(ids), msbsample.order(reversed(ids)))
        self.assertNotEqual(msbsample.order(ids), sorted(ids))

    def test_cases_of_one_set_of_the_sample(self):
        with tempfile.TemporaryDirectory() as d:
            tsv(os.path.join(d, "sample.tsv"), ("set", "id", "source"), [("harmless", "a", "s"), ("second", "b", "s")])
            self.assertEqual(judgeset.planted(d, "second"), [("b", os.path.join(d, "second", "b"))])


class Verdict(unittest.TestCase):
    def test_the_judge_only_raises_and_no_text_comes_through(self):
        out = "\n".join([finding("CG-SC-006", "Medium"), finding("CG-SC-012", "High")])
        row = judgeset.verdict({"code": 1, "stdout": out, "stderr": ""}, report(rated("malicious"), rated("normal")))
        self.assertEqual((row["rules"], row["with_judge"], row["with_suspicious"]), ("clean", "flagged", "flagged"))
        self.assertEqual((row["judge_class"], row["statuses"], row["files_sent"]), ("malicious", "judged:2", 4))
        self.assertNotIn(CANARY, json.dumps(row))

    def test_suspicious_does_not_fail_the_gate(self):
        row = judgeset.verdict({"code": 0, "stdout": finding("CG-SC-013", "Medium"), "stderr": ""}, report(rated("suspicious")))
        self.assertEqual((row["with_judge"], row["with_suspicious"]), ("clean", "flagged"))

    def test_a_rule_that_fails_the_gate_stays_whatever_the_judge_says(self):
        row = judgeset.verdict({"code": 1, "stdout": finding("CG-SC-005", "Critical"), "stderr": ""},
                               report({"status": "skipped", "files_sent": 0}))
        self.assertEqual((row["rules"], row["with_judge"], row["rules_high_ids"], row["statuses"]),
                         ("flagged", "flagged", "CG-SC-005", "skipped:1"))

    def test_words_outside_the_lists_and_a_missing_report(self):
        row = judgeset.verdict({"code": 0, "stdout": finding(CANARY, "Low"), "stderr": ""},
                               report({"status": CANARY, "class": CANARY}))
        self.assertNotIn(CANARY, json.dumps(row))
        self.assertEqual(judgeset.verdict({"code": 2, "stdout": "", "stderr": CANARY}, None)["statuses"], "no_report:1")


class ShortNames(unittest.TestCase):
    """A 64-digit id as a folder name reads as a secret to the judge's redaction, so the case takes its first digits."""

    def test_the_case_takes_the_first_digits_and_the_verdicts_the_whole_name(self):
        full = ["0123456789abcdef" + "0" * 48, "fedcba9876543210" + "1" * 48]
        self.assertEqual(judgeset.shortened(full, 16), {"0123456789abcdef": full[0], "fedcba9876543210": full[1]})
        with tempfile.TemporaryDirectory() as d:
            runs, verdicts = os.path.join(d, "runs"), os.path.join(d, "v.tsv")
            os.makedirs(runs)
            with open(os.path.join(runs, "raw.jsonl"), "w", encoding="utf-8") as f:
                f.writelines(json.dumps({"case": n[:16], "code": 0, "stdout": "", "stderr": ""}) + "\n" for n in full)
            tsv(os.path.join(d, "manifest.tsv"), ("name",), [(n,) for n in full])
            self.assertEqual(judgeset.reduce("set2", runs, verdicts, judgeset.whole_names(d, 16)), 2)
            with open(verdicts, encoding="utf-8") as f:
                self.assertEqual([line.split("\t")[1] for line in f.read().splitlines()[1:]], full)
            # A case that is no name of the set stops the reduction.
            tsv(os.path.join(d, "manifest.tsv"), ("name",), [(full[0],)])
            with self.assertRaises(KeyError):
                judgeset.reduce("set2", runs, os.path.join(d, "w.tsv"), judgeset.whole_names(d, 16))

    def test_two_names_with_the_same_first_digits_are_refused(self):
        with self.assertRaises(SystemExit):
            judgeset.shortened(["abcd1", "abcd2"], 4)
        with self.assertRaises(SystemExit):
            judgeset.shortened(["ABCD1", "abcd2"], 4)  # one folder on a disk that ignores case


class ReduceAndTables(unittest.TestCase):
    def test_a_published_skill_is_written_by_id_alone(self):
        names = [judgeset.case_name("o/r", f"s{i}") for i in range(6)]
        with tempfile.TemporaryDirectory() as d:
            verdicts = os.path.join(d, "v.tsv")
            for name, cases in (("harmless", names[:4]), ("trial", names[4:]), ("msb-harmless", ["ASB_1"]), ("test", ["t1"])):
                runs = os.path.join(d, name)
                os.makedirs(runs)
                with open(os.path.join(runs, "raw.jsonl"), "w", encoding="utf-8") as f:
                    f.writelines(json.dumps({"case": c, "code": 0, "stdout": "", "stderr": ""}) + "\n" for c in cases)
                judgeset.reduce(name, runs, verdicts)
            with open(verdicts, encoding="utf-8") as f:
                text = f.read()
        ids = [line.split("\t")[1] for line in text.splitlines()[1:]]
        hashed = [hashlib.sha256(n.encode()).hexdigest()[:12] for n in names]
        # In the order of the run; a benchmark's ids and Datadog's names stay.
        self.assertEqual(ids, hashed + ["ASB_1", "t1"])
        for n in names:
            self.assertNotIn(n, text)

    def test_from_saved_runs_to_counts(self):
        with tempfile.TemporaryDirectory() as d:
            verdicts = os.path.join(d, "v.tsv")
            safe = judgeset.case_name("o/r", "s")
            for name, case, out, code, cls in (("test", "t1", finding("CG-SC-012", "High"), 1, "malicious"),
                                               ("read", "r1", "", 0, "normal"), ("harmless", safe, "", 0, "normal")):
                runs = os.path.join(d, name)
                os.makedirs(runs)
                with open(os.path.join(runs, "raw.jsonl"), "w", encoding="utf-8") as f:
                    f.write(json.dumps({"case": case, "code": code, "stdout": out, "stderr": ""}) + "\n")
                with open(os.path.join(runs, case + ".report.json"), "w", encoding="utf-8") as f:
                    json.dump(report(rated(cls)), f)
                self.assertEqual(judgeset.reduce(name, runs, verdicts), 1)
            tsv(os.path.join(d, "split.tsv"), ("id", "seen", "half"), [("t1", "false", "test"), ("r1", "false", "read")])
            tsv(os.path.join(d, "first.tsv"), ("name", "cigua", "cisco-flow"), [("t1", "clean", "flagged"), ("r1", "clean", "flagged")])
            tsv(os.path.join(d, "harmless.tsv"), judgeset.HARMLESS, [("1", "sample", "o/r", "c", "s", "x")])
            with open(verdicts, encoding="utf-8") as f:
                self.assertNotIn(CANARY, f.read())
            got = "\n".join(judgeset.tables(verdicts, os.path.join(d, "split.tsv"), os.path.join(d, "first.tsv"),
                                            os.path.join(d, "harmless.tsv")))
        self.assertIn("rules plus judge: 1 of 1, 100.0%", got)
        self.assertIn("only with_judge 0, only cisco_flow 1", got)
        self.assertIn("spent: $0.0030, 3 requests", got)
        self.assertNotIn("have no run", got)


class Relay(unittest.TestCase):
    def test_loopback_bytes_reach_the_unix_socket_and_come_back(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as d:  # a unix socket's path is short
            path = os.path.join(d, "s")
            up = socket.socket(socket.AF_UNIX)
            up.bind(path)
            up.listen(1)

            def echo():
                c, _ = up.accept()
                with c:
                    c.sendall(c.recv(100).upper())

            threading.Thread(target=echo, daemon=True).start()
            probe = socket.socket()
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
            probe.close()
            server = judgeset.forward(path, port)
            with socket.create_connection(("127.0.0.1", port), timeout=5) as c:
                c.sendall(b"hello")
                self.assertEqual(c.recv(100), b"HELLO")
            server.close()
            up.close()


def serve(handler):
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


class Proxy(unittest.TestCase):
    def setUp(self):
        self.seen = []
        outer = self

        class Up(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):  # noqa: N802
                outer.seen.append((self.path, self.headers.get("Authorization")))
                self.rfile.read(int(self.headers["Content-Length"]))
                self.send_response(outer.status)
                if outer.status == 302:
                    self.send_header("Location", outer.elsewhere + "/stolen")
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")

            def do_GET(self):  # noqa: N802
                outer.seen.append(("GET " + self.path, self.headers.get("Authorization")))
                self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()

        class Token:
            def get(self, force=False):
                return "real-token"

        self.status = 200
        self.up, self.elsewhere = serve(Up)
        self.proxy, self.url = serve(judge_proxy.handler(self.elsewhere, "nonce", Token()))

    def tearDown(self):
        for s in (self.proxy, self.up):
            s.shutdown()
            s.server_close()

    def post(self, path="/v1/messages", bearer="nonce", model="claude-haiku-5-5", max_tokens=8192):
        body = json.dumps({"model": model, "max_tokens": max_tokens}).encode()
        req = urllib.request.Request(self.url + path, data=body, method="POST", headers={"Authorization": "Bearer " + bearer})
        try:
            with urllib.request.build_opener(judge_proxy.NoRedirect).open(req, timeout=10) as r:
                return r.status
        except urllib.error.HTTPError as e:
            return e.code

    def test_only_the_judges_request_gets_the_credential(self):
        self.assertEqual(self.post(), 200)
        self.assertEqual(self.seen, [("/v1/messages", "Bearer real-token")])
        for bad in ({"path": "/v1/models"}, {"path": "/v1/messages/batches"}, {"bearer": "guess"},
                    {"model": "claude-opus-5-5"}, {"max_tokens": 100000}):
            self.assertEqual(self.post(**bad), 400, bad)
        self.assertEqual(len(self.seen), 1)

    def test_a_redirect_is_handed_back_and_not_followed(self):
        self.status = 302
        self.assertEqual(self.post(), 302)
        self.assertEqual([p for p, _ in self.seen], ["/v1/messages"])


if __name__ == "__main__":
    unittest.main()
