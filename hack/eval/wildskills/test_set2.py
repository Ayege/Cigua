"""Tests for set2.py on made-up rows: python3 -m unittest discover -s hack/eval/wildskills -p 'test_*.py'."""

import hashlib
import json
import os
import stat
import tempfile
import unittest
from unittest import mock

import set2
import skills


def row(ident: str, slug: str, **over) -> dict:
    return {"id": ident, "skill_slug": slug, "skill_md_content": f"# {ident}\n", "skill_bundle_content": [],
            "clawscan_verdict": "clean", "clawscan_confidence": "high", "virustotal_status": "clean",
            "virustotal_malicious_count": 0, "virustotal_suspicious_count": 0, "static_status": "clean",
            "static_reason_codes": [], "skillspector_status": "clean", "skillspector_severity": "LOW",
            "skillspector_score": 0} | over


BAD = {"clawscan_verdict": "malicious", "virustotal_status": "malicious", "virustotal_malicious_count": 3}


class LabelTest(unittest.TestCase):
    def test_definitions(self) -> None:
        got = set2.label(row("a", "o/x", **BAD))
        self.assertEqual((got["set"], got["primary"], got["stricter"], got["looser"]), ("malicious", "yes", "yes", "yes"))
        got = set2.label(row("a", "o/x", **BAD | {"virustotal_malicious_count": 1}))
        self.assertEqual((got["primary"], got["stricter"], got["looser"]), ("yes", "", "yes"))
        got = set2.label(row("a", "o/x", **BAD | {"virustotal_status": "clean", "virustotal_malicious_count": None}))
        self.assertEqual((got["primary"], got["stricter"], got["looser"], got["vt_positive"]), ("", "", "yes", ""))
        got = set2.label(row("a", "o/x", **BAD | {"virustotal_status": "suspicious"}))
        self.assertEqual((got["primary"], got["vt_positive"]), ("", "yes"))

    def test_a_scanner_that_is_compared_decides_nothing(self) -> None:
        loud = {"skillspector_status": "suspicious", "skillspector_severity": "CRITICAL", "skillspector_score": 100}
        self.assertEqual(set2.label(row("a", "o/x", **loud))["set"], "safe")

    def test_safe_needs_every_field(self) -> None:
        self.assertEqual(set2.label(row("a", "o/x"))["set"], "safe")
        for field, value in (("clawscan_confidence", "medium"), ("virustotal_status", "stale"), ("virustotal_malicious_count", None),
                             ("virustotal_malicious_count", 1), ("virustotal_suspicious_count", None), ("static_status", None),
                             ("static_status", "suspicious")):
            self.assertEqual(set2.label(row("a", "o/x", **{field: value}))["set"], "clean", field)
        for verdict in ("suspicious", "unknown", None):
            self.assertEqual(set2.label(row("a", "o/x", clawscan_verdict=verdict))["set"], "other")

    def test_the_half_is_the_owners(self) -> None:
        halves = {set2.label(row(str(n), f"Owner/{n}", **BAD))["half"] for n in range(20)}
        self.assertEqual(len(halves), 1)
        self.assertEqual(halves, {set2.label(row("x", "owner/other", **BAD))["half"]})
        self.assertEqual({set2.label(row(str(n), f"o{n}/x", **BAD))["half"] for n in range(40)}, {"read", "test"})


class WriteTest(unittest.TestCase):
    def test_a_name_cannot_leave_the_folder(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = os.path.join(tmp, "in", "skill")
            bad = ["../out", "/abs", "a/../../out", "a//b", "a\\b", "", None, "SKILL.md", "./x"]
            left = set2.write_skill(base, "x", [{"path": p, "content": "y"} for p in bad] + [{"path": "s/run.sh", "content": "#!/bin/sh"}])
            self.assertEqual(left, len(bad))
            self.assertEqual(sorted(os.listdir(base)), ["SKILL.md", "s"])
            self.assertEqual(os.listdir(tmp), ["in"])
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(base, "s", "run.sh")).st_mode), 0o600)
            with open(os.path.join(base, "SKILL.md"), encoding="utf-8") as f:
                self.assertEqual(f.read(), "x")

    def test_folder_names(self) -> None:
        self.assertEqual(set2.folder("owner/../.."), "skill")
        self.assertEqual(set2.folder("a/b c\n"), "b-c-")


class FlowTest(unittest.TestCase):
    def test_from_rows_to_tables(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data, cand, out = (os.path.join(tmp, d) for d in ("data", "cand", "set"))
            os.makedirs(data)
            rows = {name: [] for name in set2.FILES}
            rows["train"] = [row("m1", "a/evil", **BAD), row("m2", "b/evil2", **BAD | {"skillspector_status": None}), row("m3", "c/known", **BAD),
                             row("copy", "d/evil3", **BAD | {"skill_md_content": "# m1\n"}),
                             row("s-m1", "e/same", skill_md_content="# m1\n"), row("none", "f/x", skill_md_content=None),
                             row("odd", "g/x", clawscan_verdict="unknown"), row("t1", "h/x", clawscan_confidence="low")]
            rows["test"] = [row(f"s{n}", f"o/s{n}") for n in range(6)]
            pins = {}
            for name, rs in rows.items():
                blob = "".join(json.dumps(r) + "\n" for r in rs).encode()
                pins[name] = hashlib.sha256(blob).hexdigest()
                with open(os.path.join(data, name + ".jsonl"), "wb") as f:
                    f.write(blob)
            with self.assertRaises(SystemExit):
                set2.gather(data, cand)
            with mock.patch.object(set2, "FILES", pins):
                told = set2.gather(data, cand, 6)
            self.assertIn("no SKILL.md, safe: 1", told)
            refs = os.path.join(tmp, "refs.tsv")
            text = os.path.join(tmp, "ref.md")
            with open(text, "w", encoding="utf-8") as f:
                f.write("#  S3")
            with open(refs, "w", encoding="utf-8") as f:
                print("old", "Known", "", "", sep="\t", file=f)
                print("old", "", "", text, sep="\t", file=f)
            near = os.path.join(tmp, "near.tsv")
            with open(near, "w", encoding="utf-8") as f:
                print("s4", "old", sep="\t", file=f)
            seen = os.path.join(tmp, "seen.tsv")
            set2.seen(cand, refs, near, seen)
            why = {r["id"]: r["seen"] for r in skills.read(seen) if r["seen"]}
            self.assertEqual(why, {"m3": "name:old", "s3": "text:old", "s4": "near:old"})
            with self.assertRaises(SystemExit):
                set2.layout(cand, seen, os.path.join(tmp, "too-many"), 5, 1)
            set2.layout(cand, seen, out, 3, 1)
            labels = skills.read(os.path.join(out, "labels.tsv"))
            safe = [r["id"] for r in labels if r["set"] == "safe"]
            self.assertEqual(len(safe), 3)
            self.assertFalse({"s3", "s4", "s-m1"} & set(safe), "a seen skill or the content of a malicious one is called safe")
            self.assertEqual(sum(r["set"] == "malicious" for r in labels), 3, "a copy counts once")
            self.assertEqual({r["half"] for r in labels if r["id"] == "m3"}, {"read"})
            manifest = skills.read(os.path.join(out, "manifest.tsv"))
            skills.whole(os.path.join(out, "skills"), manifest)
            first = next(r["id"] for r in labels if r["id"] in ("m1", "copy"))
            tables = []
            for name in ("peers", "first"):
                tables.append(os.path.join(tmp, name))
                with open(tables[-1], "w", encoding="utf-8") as f:
                    print(*skills.FIELDS, "cigua", "cisco", "cisco-flow", sep="\t", file=f)
                    for r in manifest:
                        print(*(r[k] for k in skills.FIELDS), "flagged" if r["name"] == first and name == "peers" else "clean", "clean", "error",
                              sep="\t", file=f)
            scored = os.path.join(tmp, "scores.tsv")
            set2.scores(os.path.join(out, "labels.tsv"), *tables, scored)
            got = skills.read(scored)
            raw = os.path.join(tmp, "raw.jsonl")
            unit = next(r["row"] for r in manifest if r["name"] == first)
            finding = {"finding_info": {"analytic": {"uid": "CG-SC-005"}}, "severity": "High", "message": "SECRET TEXT"}
            flat = finding | {"severity": "Low", "message": set2.FLATTENED + " (name)"}
            missed = next(r["row"] for r in manifest if r["set"] == "malicious" and r["name"] not in (first, "m3"))
            with open(raw, "w", encoding="utf-8") as f:
                print(json.dumps({"tool": "cigua", "unit": unit, "code": 1, "stdout": json.dumps(finding), "stderr": ""}), file=f)
                print(json.dumps({"tool": "cigua", "unit": missed, "code": 0, "stdout": json.dumps(flat), "stderr": ""}), file=f)
            text_out = "\n".join(set2.report(got) + set2.rules(got, raw))
            self.assertIn("## Malicious, primary, unseen: 2\ncigua\t1 of 2", text_out)
            self.assertIn("cisco-flow\t0 of 2, 0.0% (0.0 to 65.8)\terrors 2, no result 0", text_out)
            self.assertIn("shipped-ss\t0 of 1, 0.0% (0.0 to 79.3)\terrors 0, no result 1", text_out)
            self.assertIn("CG-SC-005\t1\t1", text_out)
            self.assertIn("## Missed by Cigua, malicious, vt_positive, unseen: 1\nno finding at all\t1\nfindings below the gate only\t0", text_out)
            self.assertIn("static reason code (none)\t1", text_out)
            self.assertNotIn("SECRET", text_out)
            with open(scored, encoding="utf-8") as f:
                self.assertNotIn("evil", f.read(), "a slug is published")


class ControlTest(unittest.TestCase):
    def test_the_development_half_alone_as_released_and_flattened(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            msb, out = os.path.join(tmp, "msb"), os.path.join(tmp, "out")
            rows = []
            for n, half in enumerate(("dev", "held")):
                rel = f"b000/{n:05d}/s{n}"
                os.makedirs(os.path.join(msb, "skills", rel))
                for name in ("SKILL.md", "run.sh"):
                    with open(os.path.join(msb, "skills", rel, name), "w", encoding="utf-8") as f:
                        f.write("---\nname: x\n---\n")
                rows.append(dict.fromkeys(skills.FIELDS, "") | {"row": str(n), "set": "benign", "half": half, "name": f"s{n}", "dir": rel})
            set2.save(os.path.join(msb, "manifest.tsv"), skills.FIELDS, rows)
            set2.flatten(msb, out)
            texts = {}
            for kind in ("asis", "flat"):
                manifest = skills.read(os.path.join(out, kind, "manifest.tsv"))
                self.assertEqual([r["name"] for r in manifest], ["s0"], "a held-out skill is copied")
                skills.whole(os.path.join(out, kind, "skills"), manifest)
                for name in ("SKILL.md", "run.sh"):
                    with open(os.path.join(out, kind, "skills", manifest[0]["dir"], name), encoding="utf-8") as f:
                        texts[kind, name] = f.read()
            self.assertEqual(texts["flat", "SKILL.md"], "--- name: x ---")
            self.assertEqual({texts["asis", "SKILL.md"], texts["asis", "run.sh"], texts["flat", "run.sh"]}, {"---\nname: x\n---\n"})

    def test_what_is_lost_and_gained(self) -> None:
        row = {"set": "benign", "vector": "", "content": "", "files": "1"}
        rows = [row | dict.fromkeys(set2.CONTROL[4:], "clean") | {"cigua-flattened": "flagged"} for _ in range(2)]
        self.assertIn("benign\tcigua\t0 of 2, 0.0% (0.0 to 65.8)\t2 of 2, 100.0% (34.2 to 100.0)\t0\t2\t0.5000", set2.control(rows))


if __name__ == "__main__":
    unittest.main()
