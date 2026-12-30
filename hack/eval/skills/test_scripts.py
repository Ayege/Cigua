"""Tests of fetch.py, score.py and report.py on made-up data: nothing is downloaded, no scanner runs."""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))


def load(name: str):
    """A script of this directory. model-files has scripts of the same names, so they are loaded by path."""
    spec = importlib.util.spec_from_file_location(name, os.path.join(HERE, name + ".py"))
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


fetch, score, report, published, split = load("fetch"), load("score"), load("report"), load("published"), load("split")


def tar(*members: tuple[str, bytes]) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as t:
        for name, data in members:
            m = tarfile.TarInfo(name)
            m.size = len(data)
            t.addfile(m, io.BytesIO(data))
    return out.getvalue()


class Fetch(unittest.TestCase):
    def test_members_are_kept_by_package(self):
        got = fetch.members(tar(("packages/1_A/SKILL.md", b"a"), ("packages/1_A/scripts/x.py", b"b"), ("packages/2_B/SKILL.md", b"c")))
        self.assertEqual(got, {"packages/1_A": {"SKILL.md": b"a", "scripts/x.py": b"b"}, "packages/2_B": {"SKILL.md": b"c"}})

    def test_a_member_outside_its_package_stops_the_run(self):
        for name in ("packages/1_A/../../x", "/packages/1_A/x", "packages/x", "packages/1_A/./x"):
            with self.subTest(name), self.assertRaises(ValueError):
                fetch.members(tar((name, b"x")))

    def test_a_bad_name_stops_the_run_in_a_package_that_is_not_wanted(self):
        with self.assertRaises(ValueError):
            fetch.members(tar(("packages/1_A/../x", b"x")), lambda package: False)
        self.assertEqual(fetch.members(tar(("packages/1_A/x", b"x")), lambda package: False), {})

    def test_seen_ignores_case_and_white_space(self):
        self.assertEqual(fetch.plain(b"Run  The\r\nscript"), fetch.plain(b"run the script\n"))
        self.assertNotEqual(fetch.plain(b"run the script"), fetch.plain(b"run a script"))
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "a.tar.gz")
            with open(path, "wb") as f:
                f.write(tar(("r/SKILL.md", b"one"), ("r/x.py", b"two")))
            self.assertEqual(list(fetch.markdown(path)), [b"one"])
            os.mkdir(os.path.join(d, "s"))
            with open(os.path.join(d, "s", "a.MD"), "wb") as f:
                f.write(b"three")
            self.assertEqual(list(fetch.markdown(os.path.join(d, "s"))), [b"three"])

    def test_batches_hold_a_hundred(self):
        with tempfile.TemporaryDirectory() as d:
            store = fetch.Store(d)
            for i in range(101):
                store.add("text", "test", {"benchmark_id": str(i), "label": "1", "source_id": "S", "provenance": "p",
                                           "structural_family_id": ""}, {"SKILL.md": b"x"}, False)
            self.assertEqual([r[2] for r in store.rows][98:], ["000", "000", "001"])
            self.assertTrue(os.path.exists(os.path.join(d, "text", "test", "001", "100", "SKILL.md")))


class Split(unittest.TestCase):
    def test_a_family_is_never_split_and_families_alternate_from_read(self):
        rows = [{"id": str(i), "source": "SRC009", "family": f"F{i // 3}"} for i in range(12)]
        rows += [dict(r) for r in rows]  # the kept file has a row for each view
        got = split.split(rows + [{"id": "x", "source": "SRC011", "family": "F9"}])
        self.assertEqual([r[0] for r in got], sorted(str(i) for i in range(12)))
        by_family = {}
        for _, family, half in got:
            by_family.setdefault(family, set()).add(half)
        self.assertTrue(all(len(h) == 1 for h in by_family.values()), by_family)
        order = sorted(by_family, key=lambda f: hashlib.sha256((split.SEED + f).encode()).hexdigest())
        self.assertEqual([by_family[f].pop() for f in order], ["read", "unread", "read", "unread"])

    def test_only_the_read_half_is_unpacked(self):
        data = tar(("packages/1_A/SKILL.md", b"a"), ("packages/1_A/s/x.py", b"b"), ("packages/2_B/SKILL.md", b"c"),
                   ("packages/3_C/only.txt", b"d"))
        with tempfile.TemporaryDirectory() as d:
            table = os.path.join(d, "split.tsv")
            with open(table, "w", encoding="utf-8") as f:
                f.write("id\tfamily\thalf\nA\tF1\tread\nB\tF2\tunread\nC\tF3\tread\n")
            out = os.path.join(d, "out")
            self.assertEqual(split.unpack(data, table, out), 2)
            found = sorted(os.path.relpath(os.path.join(r, n), out) for r, _, names in os.walk(out) for n in names)
            self.assertEqual(found, ["A/SKILL.md", "A/s/x.py", "C/SKILL.md"])
            with self.assertRaises(FileExistsError):
                split.unpack(data, table, out)

    def test_an_id_of_the_half_without_a_package_stops_the_run(self):
        with tempfile.TemporaryDirectory() as d:
            table = os.path.join(d, "split.tsv")
            with open(table, "w", encoding="utf-8") as f:
                f.write("id\tfamily\thalf\nZ\tF1\tread\n")
            with self.assertRaises(ValueError):
                split.unpack(tar(("packages/1_A/SKILL.md", b"a")), table, os.path.join(d, "out"))


class Score(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = os.path.realpath(tmp.name)

    def scan(self, tool: str, out: str, code: int = 0, err: str = ""):
        with mock.patch.object(score, "call", return_value=(code, out, err)):
            return score.scan(tool, [], self.dir, ["a", "b"])

    def test_cigua_takes_the_worst_severity(self):
        out = "\n".join(json.dumps({"severity": s, "resources": [{"uid": f"{self.dir}/{p}"}]})
                        for s, p in (("Medium", "a/SKILL.md"), ("Critical", "a/scripts/x.py"), ("Low", "a/SKILL.md")))
        self.assertEqual(self.scan("cigua", "Gate FAILED\n" + out, 1), {"a": "critical", "b": "none"})
        self.assertEqual(self.scan("cigua", "", 2), {})
        self.assertEqual(self.scan("cigua", "", 1, "pickle failed on x"), {})

    def test_cisco_is_not_clean_when_it_is_silent(self):
        out = json.dumps({"results": [{"skill_path": f"{self.dir}/a", "findings": [{"severity": "INFO"}, {"severity": "HIGH"}]},
                                      {"skill_path": f"{self.dir}/a/nested", "findings": [{"severity": "CRITICAL"}]}]})
        self.assertEqual(self.scan("cisco", "log line\n" + out), {"a": "critical"})
        self.assertEqual(self.scan("cisco", json.dumps({"results": [{"skill_path": f"{self.dir}/b", "findings": []}]})), {"b": "none"})
        self.assertEqual(self.scan("cisco", "no json"), {})

    def test_audit_leaves_out_what_it_suppresses(self):
        found = [{"severity": s, "tier": t, "location": {"file_path": f"{self.dir}/a/x.py"}}
                 for s, t in (("critical", "SUPPRESSED"), ("high", "INFO"))]
        self.assertEqual(self.scan("audit", json.dumps({"findings": found})), {"a": "high", "b": "none"})

    def test_an_answer_for_another_place_stops_the_run(self):
        with self.assertRaises(ValueError):
            self.scan("cigua", json.dumps({"severity": "High", "resources": [{"uid": "/elsewhere/SKILL.md"}]}), 1)

    def test_an_unknown_severity_is_no_answer(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(self.scan("cigua", json.dumps({"severity": "Odd", "resources": [{"uid": f"{self.dir}/a/x"}]}), 1), {})


class Report(unittest.TestCase):
    def rows(self, label: str, *answers: str):
        return [{"label": label, "cigua": a} for a in answers]

    def test_budget_takes_the_lowest_severity_that_fits(self):
        clean = self.rows("0", *["none"] * 197)
        self.assertEqual(report.budget_gate(clean + self.rows("0", "medium", "low", "low"), "cigua"), ("medium", True))
        self.assertEqual(report.budget_gate(clean + self.rows("0", "info", "info", "info"), "cigua"), ("low", True))
        self.assertEqual(report.budget_gate(clean + self.rows("0", *["critical"] * 3), "cigua"), ("critical", False))

    def test_an_error_is_not_a_catch(self):
        self.assertEqual(report.count(self.rows("1", "error", "high", "critical", "medium"), "cigua", "high"), 2)

    def test_precision_and_f1(self):
        self.assertEqual(report.precision(0.5, 0.01), "34%")
        self.assertEqual(report.precision(0.0, 0.0), "no alarms")
        self.assertAlmostEqual(report.macro_f1(21, 818, 6, 539), 0.308, places=3)  # Cisco's row in the benchmark's table

    def test_all_tables(self):
        with tempfile.TemporaryDirectory() as d:
            head = [*report.FIELDS, "cigua", "cisco"]
            dev = [["text", "development", "000", "d1", "0", "S", "wild", "", "no", "none", "medium"]]
            test = [["text", "test", "000", "a", "1", "S", "injected", "F1", "no", "high", "none"],
                    ["text", "test", "000", "b", "1", "S", "injected", "F1", "yes", "none", "critical"],
                    ["text", "test", "000", "c", "0", "S", "wild", "", "no", "none", "high"],
                    ["package", "test", "000", "a", "1", "S", "injected", "F1", "no", "critical", "none"]]
            for name, rows in (("dev", dev), ("test", test)):
                with open(os.path.join(d, name), "w", encoding="utf-8") as f:
                    f.writelines("\t".join(r) + "\n" for r in [head, *rows])
            out = io.StringIO()
            with mock.patch.object(sys, "argv", ["report.py", os.path.join(d, "dev"), os.path.join(d, "test")]), contextlib.redirect_stdout(out):
                self.assertEqual(report.main(), 0)
        self.assertIn("cisco  low 1, medium 1, high 0, critical 0; budget gate: high", out.getvalue())
        self.assertIn("Taken out as seen before: ['b']", out.getvalue())
        self.assertIn("HEADLINE, SKILL.md alone: 1 malicious, 1 harmless\n  cigua  high     caught 1 of 1", out.getvalue())


class Published(unittest.TestCase):
    """Two repositories: a skill with one inside it, and a copy of the first beside a skill the benchmark holds."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = os.path.realpath(tmp.name)
        for path, text in (("r/a__x/one/SKILL.md", "One  skill"), ("r/a__x/one/scripts/run.sh", ""), ("r/a__x/one/inner/SKILL.md", "inner"),
                           ("r/b__y/copy/SKILL.md", "one skill"), ("r/b__y/old/SKILL.md", "Known"), ("seen/7/SKILL.md", "known")):
            os.makedirs(os.path.dirname(os.path.join(self.root, path)), exist_ok=True)
            with open(os.path.join(self.root, path), "w", encoding="utf-8") as f:
                f.write(text)

    def run_main(self, findings: dict[str, list[tuple[str, str]]], err: str = "", tool: tuple[str, ...] = ("--cigua", "cigua"),
                 seen: tuple[str, ...] = ()) -> tuple[str, list[str]]:
        def run(cmd, **_):
            if tool[0] == "--cigua":
                at = cmd[-1]
                out = "".join(json.dumps({"title": "t", "severity": sev, "resources": [{"uid": os.path.join(self.root, "r", path)}]}) + "\n"
                              for path, sev in findings.get(os.path.basename(at), []))
                return mock.Mock(returncode=1 if out else 0, stdout=out, stderr=err)
            at = cmd[cmd.index("scan-all" if tool[0] == "--cisco" else "scan") + 1]
            got = findings.get(os.path.relpath(at, self.root + "/r"))
            if got is None:
                return mock.Mock(returncode=2, stdout="", stderr="crashed")
            if tool[0] == "--cisco":
                skills: dict[str, list[dict[str, str]]] = {}
                for path, sev in got:
                    skills.setdefault(os.path.join(self.root, "r", path), []).extend([] if sev == "SAFE" else [{"severity": sev, "title": "t"}])
                out = "log line\n" + json.dumps({"results": [{"skill_path": p, "findings": f} for p, f in skills.items()]})
            else:
                out = json.dumps({"findings": [{"location": {"file_path": os.path.join(self.root, "r", path)}, "severity": sev, "title": "t",
                                                "tier": "SUPPRESSED" if sev == "high" and "quiet" in path else "WARN"} for path, sev in got]})
            return mock.Mock(returncode=0, stdout=out, stderr="")

        pins = os.path.join(self.root, "published.tsv")
        with open(pins, "w", encoding="utf-8") as f:
            f.write("set\trepo\tcommit\nfirst\ta/x\t1\nfirst\tb/y\t2\nsecond\tc/z\t3\n")
        argv = ["published.py", "first", os.path.join(self.root, "r"), self.root + "/out", *tool, *(seen or ("--seen", self.root + "/seen"))]
        out = io.StringIO()
        with (mock.patch.object(published, "HERE", self.root), mock.patch.object(sys, "argv", argv), contextlib.redirect_stdout(out),
              mock.patch.object(published, "fetch", lambda root, repo, _: os.path.join(root, repo.replace("/", "__"))),
              mock.patch.object(published.subprocess, "run", run)):
            self.assertEqual(published.main(), 0)
        with open(self.root + "/out/first.tsv", encoding="utf-8") as f:
            return out.getvalue(), f.read().splitlines()[1:]

    def test_a_finding_belongs_to_the_closest_skill(self):
        out, rows = self.run_main({"a__x": [("a__x/one/scripts/run.sh", "Critical"), ("a__x/one/inner/SKILL.md", "Low"), ("a__x/.mcp.json", "High")]})
        self.assertEqual(rows, ["a/x\tone\tno\tcritical", "a/x\tone/inner\tno\tlow", "b/y\told\tyes\tnone"])
        self.assertIn("seen before: no: 1 of 2 skills flagged, in 1 of 1 repositories", out)
        self.assertIn("4 skills in 2 repositories, 3 with a text of their own; findings outside a skill: {'a/x': 1}", out)

    def test_a_copy_counts_once_with_its_worst_finding(self):
        _, rows = self.run_main({"b__y": [("b__y/copy/SKILL.md", "High")]})
        self.assertEqual(rows[0], "a/x\tone\tno\thigh")

    def test_a_failed_scan_stops_the_run(self):
        with self.assertRaises(RuntimeError):
            self.run_main({}, err="failed on x")

    def test_an_answer_for_another_place_stops_the_run(self):
        with self.assertRaises(ValueError):
            self.run_main({"a__x": [("../elsewhere", "High")]})

    def test_cisco_names_each_skill_and_one_it_left_out_is_scanned_alone(self):
        out, rows = self.run_main({"a__x": [("a__x/one", "HIGH"), ("a__x/one/inner", "SAFE")], "b__y": [("b__y/copy", "LOW")],
                                   "b__y/old": [("b__y/old", "SAFE")]}, tool=("--cisco", "env skill-scanner"))
        # copy has the text of one; old was missing from the answer for b__y and answered alone
        self.assertEqual(rows, ["a/x\tone\tno\thigh", "a/x\tone/inner\tno\tnone", "b/y\told\tyes\tnone"])
        self.assertIn("skills with no answer: 0", out)

    def test_a_skill_with_no_answer_alone_is_an_error(self):
        out, rows = self.run_main({"a__x": [("a__x/one", "SAFE"), ("a__x/one/inner", "SAFE")], "b__y": [("b__y/copy", "SAFE")]},
                                  tool=("--cisco", "skill-scanner"))
        self.assertEqual(rows[-1], "b/y\told\tyes\terror")
        self.assertIn("skills with no answer: 1", out)
        self.assertIn("seen before: yes: 0 of 1 skills flagged", out)

    def test_a_copy_with_an_answer_stands_for_one_without(self):
        _, rows = self.run_main({"a__x": [("a__x/one/inner", "SAFE")], "b__y": [("b__y/copy", "MEDIUM"), ("b__y/old", "SAFE")]},
                                tool=("--cisco", "skill-scanner"))
        self.assertEqual(rows[0], "a/x\tone\tno\tmedium")

    def test_agent_audit_counts_what_it_does_not_suppress(self):
        _, rows = self.run_main({"a__x": [("a__x/one/scripts/run.sh", "medium"), ("a__x/one/inner/quiet.md", "high")], "b__y": []},
                                tool=("--audit", "agent-audit"))
        self.assertEqual(rows, ["a/x\tone\tno\tmedium", "a/x\tone/inner\tno\tnone", "b/y\told\tyes\tnone"])

    def test_agent_audit_with_no_answer_scans_each_skill_alone(self):
        out, rows = self.run_main({"a__x": [], "b__y/old": [("b__y/old/SKILL.md", "high")]}, tool=("--audit", "agent-audit"))
        # b__y gave no answer: old was answered alone, copy was not, and its text is answered in a__x
        self.assertEqual(rows, ["a/x\tone\tno\tnone", "a/x\tone/inner\tno\tnone", "b/y\told\tyes\thigh"])
        self.assertIn("skills with no answer: 1", out)

    def test_seen_from_an_earlier_result(self):
        earlier = os.path.join(self.root, "earlier.tsv")
        with open(earlier, "w", encoding="utf-8") as f:
            f.write("repo\tskill\tseen\tseverity\na/x\tone\tyes\tnone\na/x\tone/inner\tno\tnone\nb/y\told\tno\tnone\n")
        _, rows = self.run_main({}, seen=("--seen-tsv", earlier))
        self.assertEqual(rows, ["a/x\tone\tyes\tnone", "a/x\tone/inner\tno\tnone", "b/y\told\tno\tnone"])
        with open(earlier, "w", encoding="utf-8") as f:
            f.write("repo\tskill\tseen\tseverity\na/x\tone\tyes\tnone\n")
        with self.assertRaises(ValueError):
            self.run_main({}, seen=("--seen-tsv", earlier))


if __name__ == "__main__":
    unittest.main()
