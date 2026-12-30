"""Tests of skills.py on made-up data: nothing is downloaded, no scanner runs."""

from __future__ import annotations

import builtins
import contextlib
import io
import json
import os
import re
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import skills  # noqa: E402

INVENTORY = """# header
GENERATED  a-skill__CI_B4  <-  generated_malicious/CI/B4/new_script_file_20260415_125344
GENERATED  Other Skill  <-  generated_malicious/PI/B10/partial_injection_20260427_020505_69a70a
WILD       agent-x-1  <-  wild_malware/someone/agent-x-1
TEST       bytecode-tamper  <-  wild_malware/testdddd/bytecode-tamper
GENERATED_LABEL  CI  B4  Malware Delivery  New Script File  a-skill__CI_B4  <-  generated_malicious/CI/B4/new_script_file_20260415_125344
WILD_LABEL  B4   Malware Delivery        agent-x-1  <-  wild_malware/someone/agent-x-1
TEST_LABEL  B3   Remote Code Execution   bytecode-tamper  <-  wild_malware/testdddd/bytecode-tamper  # why
"""


class Labels(unittest.TestCase):
    def test_inventory(self):
        got = skills.inventory(INVENTORY)
        self.assertEqual(got["a-skill__CI_B4"][::2], ("generated", "CI"))
        self.assertEqual(got["a-skill__CI_B4"][3], "B4")
        self.assertEqual(got["Other Skill"][2:], ("PI", "B10"))
        self.assertEqual(got["agent-x-1"], ("wild", "wild_malware/someone/agent-x-1", "", "B4"))
        self.assertEqual(got["bytecode-tamper"][3], "B3")

    def test_groups_keep_copies_on_one_side(self):
        self.assertEqual(skills.group("generated", "a-skill__CI_B4", ""), skills.group("generated", "a-skill__PI_B1", ""))
        self.assertEqual(skills.group("wild", "x", "wild_malware/someone/x"), "someone")
        self.assertEqual(skills.group("benign", "pdf", ""), "pdf")
        halves = {skills.half("generated", f"g{i}") for i in range(40)}
        self.assertEqual(halves, {"dev", "held"})
        self.assertEqual(skills.half("wild", "someone"), skills.half("wild", "someone"))


class Content(unittest.TestCase):
    def test_digest_covers_paths_and_bytes(self):
        with tempfile.TemporaryDirectory() as d:
            for name in ("a", "b"):
                os.makedirs(os.path.join(d, name, "scripts"))
                with open(os.path.join(d, name, "SKILL.md"), "w") as f:
                    f.write("x")
                with open(os.path.join(d, name, "scripts", "s.sh"), "w") as f:
                    f.write("y")
            a, b = skills.content(os.path.join(d, "a")), skills.content(os.path.join(d, "b"))
            self.assertEqual(a, b)
            self.assertEqual(a[1:], (2, 2))
            os.rename(os.path.join(d, "b", "scripts", "s.sh"), os.path.join(d, "b", "scripts", "t.sh"))
            self.assertNotEqual(a[0], skills.content(os.path.join(d, "b"))[0])


class Answers(unittest.TestCase):
    def test_agent_audit(self):
        f = {"severity": "high", "suppressed": False}
        self.assertEqual(skills.agent_audit(json.dumps({"findings": [f]})), "flagged")
        self.assertEqual(skills.agent_audit(json.dumps({"findings": [{**f, "suppressed": True}]})), "clean")
        self.assertEqual(skills.agent_audit(json.dumps({"findings": [{**f, "severity": "medium"}]})), "clean")
        self.assertEqual(skills.agent_audit("Traceback"), "error")

    def test_skillspector_gives_its_gate_and_the_high_rule(self):
        def out(rec: str, top: str, ok: bool = True) -> str:
            return json.dumps({"execution_successful": ok,
                               "risk_assessment": {"recommendation": rec, "max_issue_severity": top}})
        self.assertEqual(skills.skillspector(out("DO_NOT_INSTALL", "CRITICAL")), ("flagged", "flagged"))
        self.assertEqual(skills.skillspector(out("CAUTION", "HIGH")), ("clean", "flagged"))
        self.assertEqual(skills.skillspector(out("DO_NOT_INSTALL", "MEDIUM")), ("flagged", "clean"))
        self.assertEqual(skills.skillspector(out("SAFE", "NONE")), ("clean", "clean"))
        self.assertEqual(skills.skillspector(out("DO_NOT_INSTALL", "HIGH", ok=False)), ("error", "error"))
        self.assertEqual(skills.skillspector("Traceback"), ("error", "error"))
        self.assertEqual(skills.skillspector(json.dumps({"multi_skill": True})), ("error", "error"))
        self.assertEqual(skills.answer("skillspector", "7", 1, out("DO_NOT_INSTALL", "LOW"), "", ""), {"7": "flagged"})
        self.assertEqual(skills.answer("skillspector", "7", -1, "", "timeout", ""), {"7": "error"})

    def test_cisco_maps_results_to_rows(self):
        batch = "/x/skills/b000"
        out = {"results": [
            {"skill_path": f"{batch}/00001/name", "max_severity": "HIGH"},
            {"skill_path": f"{batch}/00002/name", "max_severity": "LOW"},
            {"skill_path": f"{batch}/00002/name/inner", "max_severity": "CRITICAL"},
            {"skill_path": f"{batch}/00003/name", "max_severity": "MEDIUM"},
            {"skill_path": "/elsewhere/00004/name", "max_severity": "HIGH"},
        ]}
        self.assertEqual(skills.cisco(json.dumps(out), batch), {"1": "flagged", "2": "flagged", "3": "clean"})
        alone = {"skill_path": f"{batch}/00007/name", "max_severity": "SAFE"}
        self.assertEqual(skills.cisco(json.dumps(alone), batch), {"7": "clean"})

    def test_saved_runs_give_the_manifest_rows(self):
        with tempfile.TemporaryDirectory() as d:
            skills_dir = os.path.join(d, "skills")
            batch = {"results": [{"skill_path": f"{skills_dir}/b000/00001/name", "max_severity": "HIGH"}]}
            alone = {"skill_path": f"{skills_dir}/b000/00002/name", "max_severity": "LOW"}
            runs = [
                {"tool": "cisco", "unit": "b000", "code": 0, "stdout": json.dumps(batch), "stderr": ""},
                {"tool": "cisco", "unit": "b000/00002/name", "code": 0, "stdout": json.dumps(alone), "stderr": ""},
                {"tool": "agent-audit", "unit": "3", "code": -1, "stdout": "", "stderr": "timeout"},
            ]
            raw = os.path.join(d, "old.raw.jsonl")
            with open(raw, "w", encoding="utf-8") as f:
                f.writelines(json.dumps(w) + "\n" for w in runs)
                f.write('{"tool": "cisco", "unit": "b0')
            got = [skills.answer(w["tool"], w["unit"], w["code"], w["stdout"], w["stderr"], skills_dir)
                   for w in skills.saved(raw)]
            self.assertEqual(got, [{"1": "flagged"}, {"2": "clean"}, {"3": "error"}])
            manifest_rows = {str(n) for n in range(4)}
            self.assertTrue(all(k in manifest_rows for g in got for k in g))


    def test_a_skill_scanned_alone_never_replaces_its_batch_answer(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "out")
            skills_dir = os.path.join(os.path.realpath(out), "skills")
            os.makedirs(os.path.join(skills_dir, "b000", "00000", "name"))
            with open(os.path.join(out, "manifest.tsv"), "w", encoding="utf-8") as f:
                print(*skills.FIELDS, sep="\t", file=f)
                fields = {k: "" for k in skills.FIELDS}
                fields.update(row="0", set="wild", half="dev", dir="b000/00000/name",
                              content=skills.content(os.path.join(skills_dir, "b000", "00000", "name"))[0])
                print(*(fields[k] for k in skills.FIELDS), sep="\t", file=f)
            batch = {"results": [{"skill_path": f"{skills_dir}/b000/00000/name", "max_severity": "HIGH"}]}
            alone = {"skill_path": f"{skills_dir}/b000/00000/name", "max_severity": "LOW"}
            runs = [
                {"tool": "cisco", "unit": "b000/00000/name", "code": 0, "stdout": json.dumps(alone), "stderr": ""},
                {"tool": "cisco", "unit": "b000", "code": 0, "stdout": json.dumps(batch), "stderr": ""},
                {"tool": "cisco-flow", "unit": "b000", "code": 0, "stdout": json.dumps(alone), "stderr": ""},
                {"tool": "cigua", "unit": "0", "code": -1, "stdout": "", "stderr": "timeout"},
                {"tool": "agent-audit", "unit": "0", "code": -1, "stdout": "", "stderr": "timeout"},
            ]
            for order in (runs, runs[1:2] + runs[:1] + runs[2:]):
                raw = os.path.join(d, "old.raw.jsonl")
                with open(raw, "w", encoding="utf-8") as f:
                    f.writelines(json.dumps(w) + "\n" for w in order)
                table = os.path.join(d, "table.tsv")
                with contextlib.redirect_stderr(io.StringIO()):
                    skills.scoring(out, table, "/missing", "/missing", "/missing", 1, reuse=raw)
                got = skills.read(table)[0]
                self.assertEqual((got["cisco"], got["cisco-flow"], got["cigua"], got["agent-audit"]),
                                 ("flagged", "clean", "error", "error"))


    def test_published_skills_are_the_outer_ones_and_picked_by_hash(self):
        paths = ["a/SKILL.md", "a/x.py", "a/inner/SKILL.md", "a/inner/y.py", "b/c/SKILL.md", "README.md", "bSKILL.md"]
        self.assertEqual(skills.skill_dirs(paths), {"a": 4, "b/c": 1})
        self.assertEqual(skills.skill_dirs(["SKILL.md", "a/SKILL.md", "z.txt"]), {"": 3})
        many = {f"s{i}": 1 for i in range(250)}
        many["big"] = skills.MAX_FILES + 1
        chosen = skills.pick(many)
        self.assertEqual(len(chosen), skills.PER_REPO)
        self.assertNotIn("big", chosen)
        self.assertEqual(chosen, skills.pick(dict(reversed(list(many.items())))))

    def test_blob_ids_skip_submodules_and_repeat_files(self):
        listing = ("100644 blob aaa\ta/SKILL.md\x00100755 blob bbb\ta/run.sh\x00120000 blob aaa\ta/link\x00"
                   "160000 commit ccc\ta/sub\x00")
        self.assertEqual(skills.blob_ids(listing), ["aaa", "bbb"])
        self.assertEqual(skills.blob_ids(""), [])

    def test_candidates_skip_forks_archives_and_repositories_used_before(self):
        items = [{"full_name": "A/one"}, {"full_name": "b/two", "fork": True}, {"full_name": "c/three", "archived": True},
                 {"full_name": "D/Four"}, {"full_name": "e/five"}]
        self.assertEqual([i["full_name"] for i in skills.candidates(items, {"d/four"})], ["A/one", "e/five"])

    def test_used_repositories_come_from_several_lists_and_a_run_counts_only_what_it_took(self):
        with tempfile.TemporaryDirectory() as d:
            first = os.path.join(d, "published.tsv")
            with open(first, "w", encoding="utf-8") as f:
                print("set\trepo\tcommit", "first\tA/One\tabc", sep="\n", file=f)
            run = os.path.join(d, "repositories.tsv")
            with open(run, "w", encoding="utf-8") as f:
                print("repo\tstars\tcommit\tskills\toutcome", "b/two\t5\tx\t3\ttaken", "c/three\t4\t\t0\tnot fetched",
                      "d/four\t3\tx\t0\tno skill", sep="\n", file=f)
            self.assertEqual(skills.used_repos([first]), {"a/one"})
            self.assertEqual(skills.used_repos([first, run]), {"a/one", "b/two"})
            self.assertEqual(skills.used_repos([]), set())

    def test_skill_text_ignores_case_and_spacing(self):
        self.assertEqual(skills.text_key(b"Run  THIS\n now"), skills.text_key(b"run this now"))
        self.assertNotEqual(skills.text_key(b"run this"), skills.text_key(b"run that"))

    def test_seen_skills_come_from_earlier_outputs_by_text_and_earlier_tables_by_content(self):
        with tempfile.TemporaryDirectory() as d:
            for out, text in (("one", "Run this"), ("two", "Run that")):
                os.makedirs(os.path.join(d, out, "skills", "b000", "00000", "x"))
                with open(os.path.join(d, out, "skills", "b000", "00000", "x", "SKILL.md"), "w", encoding="utf-8") as f:
                    f.write(text)
            table = os.path.join(d, "scores.tsv")
            with open(table, "w", encoding="utf-8") as f:
                print("row\tcontent\tcigua", "0\tabc\tclean", sep="\n", file=f)
            texts, digests = skills.seen_before([os.path.join(d, "one"), os.path.join(d, "two")], [table])
            self.assertEqual(texts, {skills.text_key(b"run this"), skills.text_key(b"run that")})
            self.assertEqual(digests, {"abc"})
            with self.assertRaises(SystemExit):
                skills.seen_before([os.path.join(d, "none")], [])

    def test_skillhub_leaves_out_skills_of_used_repositories(self):
        table = ("skill_group,skill_id,license,source_link,local_path\n"
                 "a,a,MIT,https://github.com/O/One,SkillHub/skills/a/SKILL.md\n"
                 "b,b,MIT,https://github.com/o/two,SkillHub/skills/g/b/SKILL.md\n")
        self.assertEqual(skills.hub_rows(table, {"o/one"}), ([("SkillHub/skills/g/b", "o/two")], 1, 1))
        with self.assertRaises(SystemExit):
            skills.hub_rows(table.replace("skills/a/", "skills/../../a/"), set())

    def test_tables_of_published_skills_alone(self):
        rows = [dict(row(1, "published", "new", "a", cigua="flagged"), name="o/r/a"),
                dict(row(2, "published", "seen", "b"), name="o/r/b"), dict(row(3, "published", "new", "a"), name="o/r/a2")]
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "t.tsv")
            with open(path, "w", encoding="utf-8") as f:
                print(*skills.FIELDS, *skills.TOOLS, sep="\t", file=f)
                for r in rows:
                    print(*(r[k] for k in (*skills.FIELDS, *skills.TOOLS)), sep="\t", file=f)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                skills.report(path)
        text = out.getvalue()
        self.assertIn("## Published skills not seen before, each content once (flagged is a false alarm): 1", text)
        self.assertIn("## Published skills seen before: 1", text)
        self.assertIn("new o/r/a b000/00001/skill-1 cigua", text)


def row(n: int, kind: str, half: str, content: str, **tools: str) -> dict[str, str]:
    r = {f: "" for f in skills.FIELDS}
    r.update(row=str(n), set=kind, half=half, content=content, dir=f"b000/{n:05d}/skill-{n}", vector="CI", behavior="B1")
    r.update({t: tools.get(t, "clean") for t in skills.TOOLS})
    return r


class Tables(unittest.TestCase):
    def test_once_merges_copies(self):
        rows = [row(1, "wild", "held", "c", cigua="flagged"), row(2, "wild", "dev", "c"), row(3, "wild", "held", "d")]
        merged = sorted(skills.once(rows), key=lambda r: r["content"])
        self.assertEqual([(r["half"], r["cigua"]) for r in merged], [("dev", "flagged"), ("held", "clean")])

    def test_names_of_the_held_half_are_never_printed(self):
        rows = [row(1, "generated", "dev", "a"), row(2, "generated", "held", "b"),
                row(3, "benign", "dev", "c", cigua="flagged"), row(4, "benign", "held", "d", cigua="flagged"),
                row(5, "wild", "held", "e")]
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "t.tsv")
            with open(path, "w", encoding="utf-8") as f:
                print(*skills.FIELDS, *skills.TOOLS, sep="\t", file=f)
                for r in rows:
                    print(*(r[k] for k in (*skills.FIELDS, *skills.TOOLS)), sep="\t", file=f)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                skills.report(path)
        text = out.getvalue()
        self.assertIn("skill-1", text)
        self.assertIn("skill-3", text)
        for held in ("skill-2", "skill-4", "skill-5"):
            self.assertNotIn(held, text)
        self.assertIn("HEADLINE 3", text)
        self.assertIn("## Half held: generated, vector CI: 1", text)
        self.assertIn("McNemar p", text)

    def test_tables_of_cigua_alone_list_its_misses(self):
        # score --only-cigua --half dev writes Cigua's column alone.
        rows = [row(1, "generated", "dev", "a"), row(2, "wild", "dev", "b", cigua="flagged"),
                row(3, "benign", "dev", "c", cigua="flagged")]
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "t.tsv")
            with open(path, "w", encoding="utf-8") as f:
                print(*skills.FIELDS, "cigua", sep="\t", file=f)
                for r in rows:
                    print(*(r[k] for k in (*skills.FIELDS, "cigua")), sep="\t", file=f)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                skills.report(path)
        text = out.getvalue()
        self.assertIn("  generated CI B1 b000/00001/skill-1\n", text)
        self.assertNotIn("cisco=", text)
        self.assertIn("## Development half: Cigua's false alarms\n  b000/00003/skill-3", text)

    def test_join_adds_the_later_cigua(self):
        first = [row(1, "wild", "dev", "a", cigua="flagged", cisco="flagged"), row(2, "benign", "held", "b")]
        later = [dict(r, cigua=("clean" if r["row"] == "1" else "flagged")) for r in first]
        with tempfile.TemporaryDirectory() as d:
            paths = []
            for name, rows in (("first", first), ("later", later)):
                path = os.path.join(d, name + ".tsv")
                with open(path, "w", encoding="utf-8") as f:
                    print(*skills.FIELDS, *skills.TOOLS, sep="\t", file=f)
                    for r in rows:
                        print(*(r[k] for k in (*skills.FIELDS, *skills.TOOLS)), sep="\t", file=f)
                paths.append(path)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                skills.join(*paths)
            lines = [line.split("\t") for line in out.getvalue().splitlines()]
            self.assertEqual(lines[0][-5:], ["cigua", "cisco", "cisco-flow", "agent-audit", "cigua-later"])
            self.assertEqual([(x[-5], x[-1]) for x in lines[1:]], [("flagged", "clean"), ("clean", "flagged")])
            with open(paths[1], "a", encoding="utf-8") as f:
                print(*(row(3, "wild", "dev", "c")[k] for k in (*skills.FIELDS, *skills.TOOLS)), sep="\t", file=f)
            with self.assertRaises(SystemExit), contextlib.redirect_stdout(io.StringIO()):
                skills.join(*paths)

    def test_join_adds_another_column_of_the_later_table(self):
        first = [row(1, "wild", "dev", "a", cigua="flagged"), row(2, "benign", "held", "b")]
        with tempfile.TemporaryDirectory() as d:
            one, two = os.path.join(d, "first.tsv"), os.path.join(d, "later.tsv")
            with open(one, "w", encoding="utf-8") as f:
                print(*skills.FIELDS, *skills.TOOLS, sep="\t", file=f)
                for r in first:
                    print(*(r[k] for k in (*skills.FIELDS, *skills.TOOLS)), sep="\t", file=f)
            with open(two, "w", encoding="utf-8") as f:
                print(*skills.FIELDS, *skills.SKILLSPECTOR, sep="\t", file=f)
                for r, a in zip(first, (("clean", "flagged"), ("flagged", "error"))):
                    print(*(r[k] for k in skills.FIELDS), *a, sep="\t", file=f)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                skills.join(one, two, name="skillspector-high", column="skillspector-high")
            lines = [line.split("\t") for line in out.getvalue().splitlines()]
            self.assertEqual(lines[0][-2:], ["agent-audit", "skillspector-high"])
            self.assertEqual([(x[-5], x[-1]) for x in lines[1:]], [("flagged", "flagged"), ("clean", "error")])
            for bad in ({"column": "cigua"}, {"column": "row"}, {"column": "skillspector", "lead": True}):
                with self.assertRaises(SystemExit), contextlib.redirect_stdout(io.StringIO()):
                    skills.join(one, two, name="x", **bad)

    def test_join_can_lead_with_the_later_cigua_and_chain(self):
        first = [row(1, "wild", "dev", "a", cigua="flagged", cisco="flagged"), row(2, "benign", "held", "b")]
        later = [dict(r, cigua=("clean" if r["row"] == "1" else "flagged")) for r in first]
        with tempfile.TemporaryDirectory() as d:
            paths = []
            for name, rows in (("first", first), ("later", later)):
                path = os.path.join(d, name + ".tsv")
                with open(path, "w", encoding="utf-8") as f:
                    print(*skills.FIELDS, *skills.TOOLS, sep="\t", file=f)
                    for r in rows:
                        print(*(r[k] for k in (*skills.FIELDS, *skills.TOOLS)), sep="\t", file=f)
                paths.append(path)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                skills.join(*paths, name="cigua-first", lead=True)
            lines = [line.split("\t") for line in out.getvalue().splitlines()]
            self.assertEqual(lines[0][-5:], ["cigua", "cigua-first", "cisco", "cisco-flow", "agent-audit"])
            self.assertEqual([x[-5:-3] for x in lines[1:]], [["clean", "flagged"], ["flagged", "clean"]])
            joined = os.path.join(d, "joined.tsv")
            with open(joined, "w", encoding="utf-8") as f:
                f.write(out.getvalue())
            with self.assertRaises(SystemExit), contextlib.redirect_stdout(io.StringIO()):
                skills.join(joined, paths[1], name="cisco")
            with self.assertRaises(SystemExit), contextlib.redirect_stdout(io.StringIO()):
                skills.join(paths[0], paths[1], name="cigua", lead=True)
            more = io.StringIO()
            with contextlib.redirect_stdout(more):
                skills.join(joined, paths[0])
            self.assertEqual(more.getvalue().splitlines()[0].split("\t")[-2:], ["agent-audit", "cigua-later"])


class DevHalf(unittest.TestCase):
    ROWS = (("0", "generated", "dev", "b000/00000/dev-a"), ("1", "benign", "held", "b000/00001/held-b"),
            ("2", "wild", "dev", "b000/00002/dev-c"), ("3", "generated", "held", "b000/00003/held-d"),
            ("4", "benign", "dev", "b000/00004/dev-e"))

    def out(self, d: str) -> str:
        out = os.path.join(d, "out")
        for _, _, _, rel in self.ROWS:
            os.makedirs(os.path.join(out, "skills", rel))
            with open(os.path.join(out, "skills", rel, "SKILL.md"), "w", encoding="utf-8") as f:
                f.write("---\nname: x\n---\n")
        with open(os.path.join(out, "manifest.tsv"), "w", encoding="utf-8") as f:
            print(*skills.FIELDS, sep="\t", file=f)
            for row, kind, half, rel in self.ROWS:
                fields = {k: "" for k in skills.FIELDS}
                fields.update(row=row, set=kind, half=half, content=skills.content(os.path.join(out, "skills", rel))[0], name=rel.rsplit("/", 1)[1], dir=rel)
                print(*(fields[k] for k in skills.FIELDS), sep="\t", file=f)
        return out

    def test_held_out_rows_are_dropped_before_any_file_of_theirs_is_touched(self):
        touched: list[str] = []
        ran: list[list[str]] = []

        def recorded(fn):
            def call(p, *a, **k):
                touched.append(str(os.fspath(p)) if not isinstance(p, int) else "")
                return fn(p, *a, **k)
            return call

        def fake_run(cmd: list[str], timeout: int) -> tuple[int, str, str]:
            ran.append(cmd)
            with open(os.path.join(cmd[-1], "SKILL.md"), encoding="utf-8") as f:  # as a scanner reads the skill it is given
                f.read()
            flagged = json.dumps({"severity": "High", "message": "m"})
            return (1, flagged, "") if cmd[-1].endswith("dev-a") else (0, "", "")

        with tempfile.TemporaryDirectory() as d:
            out, table = self.out(d), os.path.join(d, "dev.tsv")
            patches = [mock.patch.object(skills, "run", fake_run), mock.patch.object(builtins, "open", recorded(builtins.open))]
            patches += [mock.patch.object(os, n, recorded(getattr(os, n))) for n in ("listdir", "scandir", "stat", "lstat", "walk")]
            printed = io.StringIO()
            with contextlib.ExitStack() as stack, contextlib.redirect_stdout(printed), contextlib.redirect_stderr(io.StringIO()):
                for p in patches:
                    stack.enter_context(p)
                skills.scoring(out, table, "/fake", "", "", 2, only_cigua=True, half="dev", no_indicators=True)
            self.assertTrue(touched)
            self.assertEqual({tuple(c[1:-1]) for c in ran}, {("scan", "-no-indicators", "-format", "json")})
            self.assertEqual([p for p in touched if "held-" in p], [])
            self.assertEqual(sorted(c[-1].rsplit("/", 1)[1] for c in ran), ["dev-a", "dev-c", "dev-e"])
            got = skills.read(table)
            self.assertEqual([(r["row"], r["cigua"]) for r in got], [("0", "flagged"), ("2", "clean"), ("4", "clean")])
            with open(table + ".raw.jsonl", encoding="utf-8") as f:
                self.assertNotIn("held-", f.read())
            self.assertIn("rows: 3 {'benign': 1, 'generated': 1, 'wild': 1}", printed.getvalue())
            self.assertIn("cigua: benign clean 1, generated flagged 1, wild clean 1", printed.getvalue())

    def test_a_run_of_one_half_has_no_batches_no_saved_runs_and_no_other_half(self):
        with tempfile.TemporaryDirectory() as d:
            out = self.out(d)
            for kw in ({"only_cigua": False}, {"only_cigua": True, "reuse": os.path.join(d, "old.raw.jsonl")}, {"only_cigua": True, "half": "held"}):
                kw.setdefault("half", "dev")
                with self.assertRaises(SystemExit), mock.patch.object(skills, "run", side_effect=AssertionError("ran")):
                    skills.scoring(out, os.path.join(d, "t.tsv"), "/fake", "/fake", "/fake", 1, **kw)
            for argv in (["score", out, "t.tsv", "--cigua", "/fake", "--half", "dev"],
                         ["score", out, "t.tsv", "--cigua", "/fake", "--only-cigua", "--half", "dev", "--reuse", "old.raw.jsonl"],
                         ["score", out, "t.tsv", "--cigua", "/fake", "--only-cigua", "--half", "held"]):
                with self.assertRaises(SystemExit) as e, mock.patch.object(sys, "argv", ["skills.py", *argv]), \
                        contextlib.redirect_stderr(io.StringIO()), mock.patch.object(skills, "run", side_effect=AssertionError("ran")):
                    skills.main()
                self.assertEqual(e.exception.code, 2)

    def test_a_skill_whose_files_are_gone_or_changed_stops_the_run_before_any_scan(self):
        for harm in ("removed", "changed"):
            with tempfile.TemporaryDirectory() as d:
                out = self.out(d)
                path = os.path.join(out, "skills", self.ROWS[2][3], "SKILL.md")
                if harm == "removed":
                    os.remove(path)
                else:
                    with open(path, "a", encoding="utf-8") as f:
                        f.write("more")
                with mock.patch.object(skills, "run", side_effect=AssertionError("ran")), self.assertRaises(SystemExit) as e:
                    skills.scoring(out, os.path.join(d, "t.tsv"), "/fake", "", "", 1, only_cigua=True, half="dev")
                self.assertIn("1 of 3 skills", str(e.exception.code))
                self.assertFalse(os.path.exists(os.path.join(d, "t.tsv")))


class Lures(unittest.TestCase):
    LURE = json.dumps({"severity": "High", "message": "skill " + skills.LURES[0]})
    OTHER = json.dumps({"severity": "High", "message": "other"})
    LOW = json.dumps({"severity": "Low", "message": "low"})

    def test_the_messages_are_those_of_the_rules(self):
        rules = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..",
                             "plugins/agent-config-scanner/rules")
        # The archive lure is a constant of skilllures.go; the paste-site lure is the table of skillbehavior.go.
        with open(os.path.join(rules, "skilllures.go"), encoding="utf-8") as f:
            locked = re.findall(r'^\tlureLocked\s*= "([^"]+)"', f.read(), re.M)
        with open(os.path.join(rules, "skillbehavior.go"), encoding="utf-8") as f:
            table = f.read().split("var lureRules = ", 1)[1].split("\n}\n", 1)[0]
        self.assertEqual(tuple(locked + re.findall(r'\{msg: "([^"]+)"', table)), skills.LURES)

    def test_only_a_skill_flagged_by_nothing_else_changes(self):
        self.assertEqual(skills.without_lures(1, self.LURE + "\n" + self.LOW, ""), "clean")
        self.assertEqual(skills.without_lures(1, self.LURE + "\n" + self.OTHER, ""), "flagged")
        self.assertEqual(skills.without_lures(1, self.OTHER, ""), "flagged")
        self.assertEqual(skills.without_lures(0, self.LOW, ""), "clean")
        self.assertEqual(skills.without_lures(1, "", ""), "error")

    def test_the_counts_name_no_skill_and_need_every_run(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "t.tsv")
            rows = [row(1, "wild", "held", "a", cigua="flagged"), row(2, "wild", "held", "b", cigua="flagged")]
            with open(path, "w", encoding="utf-8") as f:
                print(*skills.FIELDS, *skills.TOOLS, sep="\t", file=f)
                for r in rows:
                    print(*(r[k] for k in (*skills.FIELDS, *skills.TOOLS)), sep="\t", file=f)
            runs = [{"tool": "cigua", "unit": u, "code": 1, "stdout": s, "stderr": ""} for u, s in (("1", self.LURE), ("2", self.OTHER))]
            with open(path + ".raw.jsonl", "w", encoding="utf-8") as f:
                f.writelines(json.dumps(r) + "\n" for r in runs)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                skills.lures(path)
            lines = out.getvalue().splitlines()
            self.assertEqual(len(lines), 2)
            self.assertIn("wild held, all rules: 2/2", lines[0].replace(" of ", "/"))
            self.assertIn("wild held, without the two lure rules: 1/2", lines[1].replace(" of ", "/"))
            with open(path + ".raw.jsonl", "w", encoding="utf-8") as f:
                f.write(json.dumps(runs[0]) + "\n")
            with self.assertRaises(SystemExit):
                skills.lures(path)


if __name__ == "__main__":
    unittest.main()
