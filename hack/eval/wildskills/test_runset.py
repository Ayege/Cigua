"""Tests for runset.py: python3 -m unittest discover -s hack/eval/wildskills -p 'test_*.py'."""

import json
import os
import tempfile
import unittest

import gather
import runset
import skills


def write(path: str, text: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


class RunSetTest(unittest.TestCase):
    def test_layout_holds_the_scored_skills_only(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root, out = os.path.join(tmp, "set"), os.path.join(tmp, "out")
            for ident in ("a", "b", "c-poc"):
                write(os.path.join(root, ident, ident, "SKILL.md"), ident + "\n")
            table = os.path.join(tmp, "g.tsv")
            blank = dict.fromkeys(gather.FIELDS, "")
            with open(table, "w", encoding="utf-8") as f:
                print(*gather.FIELDS, sep="\t", file=f)
                for ident, extra in (("a", {}), ("b", {"copy_of": "a"}), ("c-poc", {"left_out": "*-poc"})):
                    content = skills.content(os.path.join(root, ident, ident))[0]
                    row = blank | {"id": ident, "content": content, "dir": f"{ident}/{ident}"} | extra
                    print(*(row[k] for k in gather.FIELDS), sep="\t", file=f)
            runset.layout(root, table, out)
            rows = skills.read(os.path.join(out, "manifest.tsv"))
            self.assertEqual([r["name"] for r in rows], ["a"])
            skills.whole(os.path.join(out, "skills"), rows)

    def test_findings_leave_out_the_text_of_the_sample(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            raw, manifest = os.path.join(tmp, "raw"), os.path.join(tmp, "m")
            write(manifest, "row\tname\n0\tentry\n")
            finding = {"severity": "Critical", "message": "SECRET-TEXT", "finding_info": {"analytic": {"uid": "CG-X"}},
                       "resources": [{"name": "SKILL.md"}], "unmapped": {"cigua": {"line": 5, "evidence": "SECRET-TEXT"}}}
            write(raw, json.dumps({"tool": "cigua", "unit": "0", "stdout": json.dumps(finding) + "\ntext\n"}) + "\n")
            got = runset.findings(raw, manifest)
            self.assertEqual(got, [("entry", "CG-X", "Critical", "SKILL.md", 5)])

    def test_publisher_is_read_from_the_name(self) -> None:
        self.assertEqual(runset.publisher("openclaw-Hightower6eu-update"), "hightower6eu")
        self.assertEqual(runset.publisher("sanjay3290-ai-skills-gmail"), "sanjay3290")

    def test_summary_splits_seen_and_averages_over_campaigns(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            members, table = os.path.join(tmp, "m"), os.path.join(tmp, "t")
            write(members, "id\tcampaign\tseen\na\ta\tfalse\nb\ta\tfalse\nc\tc\tfalse\nd\td\ttrue\n")
            answers = {"a": "flagged", "b": "flagged", "c": "clean", "d": "error"}
            rows = ["\t".join([*(ident if f == "name" else "-" for f in skills.FIELDS), answer])
                    for ident, answer in answers.items()]
            write(table, "\n".join(["\t".join([*skills.FIELDS, "cigua"]), *rows]) + "\n")
            got = runset.summary(members, table)
            self.assertIn("unseen\tskills 2 of 3, 66.7%", got[0])
            self.assertIn("campaigns: 1.0 of 2, 50.0%", got[0])
            self.assertIn("cigua\tunseen\tcampaign a\t2/2", got)
            self.assertTrue(any("seen\tskills 0 of 1" in line and "errors 1" in line for line in got))

    def test_a_network_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            os.mkdir(os.path.join(tmp, "lo"))
            self.assertTrue(runset.isolated(tmp))
            os.mkdir(os.path.join(tmp, "eth0"))
            self.assertFalse(runset.isolated(tmp))
            self.assertFalse(runset.isolated(os.path.join(tmp, "absent")))


if __name__ == "__main__":
    unittest.main()
