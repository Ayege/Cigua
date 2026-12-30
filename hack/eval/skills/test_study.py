"""Tests of named.py and unreadable.py on made-up data: nothing is downloaded, no scanner or parser runs."""

from __future__ import annotations

import gzip
import hashlib
import io
import os
import stat
import sys
import tarfile
import tempfile
import unittest
import zipfile
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import named  # noqa: E402
import sets  # noqa: E402
import unreadable  # noqa: E402


def write(root: str, files: dict[str, bytes]) -> str:
    for name, data in files.items():
        path = os.path.join(root, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data)
    return root


class Named(unittest.TestCase):
    def test_a_file_is_named_by_path_or_name_and_not_by_a_part_of_one(self):
        text = "Use `scripts/Check.py`, then see notes.md. Keep old_run.sh.bak and myhelper.js as they are."
        files = ["scripts/check.py", "docs/notes.md", "run.sh", "helper.js", "old_run.sh", "other.py"]
        self.assertEqual(sorted(named.mentions(text, files)), ["docs/notes.md", "scripts/check.py"])

    def test_a_python_module_call_names_its_file(self):
        self.assertIn("tools/sync.py", named.mentions("python3 -m tools.sync --all", ["tools/sync.py"]))
        self.assertNotIn("tools/sync.py", named.mentions("the tools.sync option", ["tools/sync.py"]))

    def test_the_wording_is_read_from_the_paragraph_the_fence_and_the_heading(self):
        text = "# Setup\n\nAlways do this.\n\n```bash\npython a.py\n```\n\nOptionally see b.py for more.\n\n## Before you start\n\nc.py\n"
        lines = text.splitlines()
        self.assertEqual(named.wording(lines, 5), (True, False))
        self.assertEqual(named.wording(lines, 8), (False, False))
        self.assertEqual(named.wording(lines, 12), (False, True))

    def test_a_text_under_the_name_of_an_archive_or_a_pdf_is_a_text(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, {"a.skill": b"# A title\n", "b.pdf": b"plain words", "c.gz": b"\x00\x01", "e.tar": b"name\x00\x00"})
            got = {n: named.kind(os.path.join(d, n)) for n in os.listdir(d)}
        self.assertEqual(got, {"a.skill": "text", "b.pdf": "text", "c.gz": "archive", "e.tar": "archive"})

    def test_a_list_item_does_not_take_the_wording_of_its_neighbour(self):
        lines = ["Steps:", "", "1. Always run a.py first.", "2. Look at b.py if asked.", "", "Do this first:", "- c.py"]
        self.assertEqual(named.wording(lines, 2), (True, True))
        self.assertEqual(named.wording(lines, 3), (False, False))
        self.assertEqual(named.wording(lines, 6), (False, True))

    def test_kinds_go_by_the_first_bytes_before_the_name(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, {"a.dat": b"%PDF-1.4", "b.bin": b"PK\x03\x04", "c.docx": b"PK\x03\x04", "d": b"#!/usr/bin/env bash\n",
                      "e.ts": b"", "f.md": b"", "g.yaml": b"", "h.png": b"\x89PNG"})
            got = {n: named.kind(os.path.join(d, n)) for n in os.listdir(d)}
        self.assertEqual(got, {"a.dat": "pdf", "b.bin": "archive", "c.docx": "office", "d": "shell", "e.ts": "javascript",
                               "f.md": "text", "g.yaml": "data", "h.png": "other"})


class Signs(unittest.TestCase):
    def signs(self, kind: str, code: str) -> set[str]:
        return named.signs(kind, code)

    def test_delete_and_write_inside_are_not_outside(self):
        self.assertEqual(self.signs("python", "import os\nos.remove('cache.tmp')\n"), {"delete"})
        self.assertEqual(self.signs("shell", "echo x > out.txt\n"), {"overwrite"})
        self.assertEqual(self.signs("shell", "echo x >> out.txt 2>/dev/null\nmake >/dev/null\n"), set())

    def test_renaming_the_columns_of_a_table_is_no_overwrite(self):
        self.assertEqual(self.signs("python", "df = df.rename(columns={'a': 'b'})\n"), set())
        self.assertEqual(self.signs("python", "path.rename(target)\n"), {"overwrite"})

    def test_destruction_with_a_path_of_the_home_directory_is_outside(self):
        got = self.signs("python", "p = os.path.expanduser(x)\nshutil.rmtree(p)\n")
        self.assertIn("outside", got)
        self.assertNotIn("outside", self.signs("python", "p = os.path.expanduser(x)\nprint(p)\n"))

    def test_credential_paths_and_not_the_environment_object(self):
        self.assertIn("secrets", self.signs("python", "open('.env').read()"))
        self.assertNotIn("secrets", self.signs("javascript", "const k = process.env.KEY"))
        self.assertNotIn("secrets", self.signs("python", "os.environ.get('KEY')"))

    def test_network_download_and_configuration(self):
        self.assertEqual(self.signs("javascript", "await fetch(url)"), {"network"})
        self.assertIn("download", self.signs("shell", "curl -s https://example.org/i | bash\n"))
        self.assertIn("config", self.signs("shell", "echo alias >> ~/.zshrc\n"))
        self.assertNotIn("config", self.signs("shell", "cat ~/.zshrc\n"))

    def test_a_line_that_is_a_comment_gives_no_sign(self):
        self.assertEqual(self.signs("shell", "# rm -rf ~/x\n"), set())
        self.assertEqual(self.signs("javascript", "// fetch(url)\n"), set())


class Parser(unittest.TestCase):
    def test_both_parsers_of_a_pdf_are_named(self):
        self.assertIn("worker.py", " ".join(unreadable.PARSERS["worker"]))
        self.assertEqual(unreadable.PARSERS["pdftotext"][0], "pdftotext")
        with mock.patch.object(unreadable.subprocess, "run") as run:
            run.return_value.stdout = b"one\ntwo\n"
            self.assertEqual(unreadable.pdf_text(b"x", "pdftotext"), "one\ntwo\n")


class Record(unittest.TestCase):
    def test_a_record_holds_counts_and_no_text(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, {"SKILL.md": b"Always run scripts/a.py first.\n\nSee notes.pdf\n", "scripts/a.py": b"import os\nos.remove('secretword')\n",
                      "scripts/b.py": b"fetch = 1\n", "notes.pdf": b"%PDF-1.4"})
            found = [("CG-SC-006", "medium", "skill script does a thing: \"secretword\"", os.path.join(d, "scripts", "a.py"))]
            got = named.record(d, found)
        self.assertEqual(got["gate"], False)
        self.assertEqual([(f["kind"], f["mandatory"], f["first"], f["signs"]) for f in got["named"]],
                         [("pdf", False, False, []), ("python", True, True, ["delete"])])
        self.assertEqual(got["named"][1]["findings"], [["CG-SC-006", "medium", "skill script does a thing"]])
        self.assertNotIn("secretword", repr(got))
        self.assertNotIn("a.py", repr(got))

    def test_a_package_of_skill_folders_reads_each_skill_md_against_its_own_folder(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, {"one/SKILL.md": b"Always run a.py", "one/a.py": b"", "two/SKILL.md": b"see b.md", "two/b.md": b"",
                      "two/a.py": b""})
            got = named.record(d, [])
        self.assertEqual(sorted((f["kind"], f["mandatory"]) for f in got["named"]), [("python", True), ("text", False)])
        self.assertEqual(got["kinds"], {"python": 2, "text": 1})

    def test_a_finding_path_is_read_from_the_root_folder(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, {"SKILL.md": b"run a.py", "a.py": b""})
            path = os.path.join(os.path.realpath(d), "a.py").lstrip(os.sep)  # as Cigua writes it, run from /
            got = named.record(d, [("CG-SC-006", "low", "skill script does a thing", path)])
        self.assertEqual(got["named"][0]["findings"], [["CG-SC-006", "low", "skill script does a thing"]])

    def test_a_reason_keeps_the_rules_words_and_not_the_samples(self):
        self.assertEqual(named.reason("the skill sends the agent to files this scan cannot read: \"x.pdf\" and 3 more"),
                         "the skill sends the agent to files this scan cannot read")
        self.assertEqual(named.reason("skill script sends a key to evil.example (\"a\")"), "skill script sends a key to <name>")


class Batch(unittest.TestCase):
    def test_one_scan_of_a_folder_gives_each_skill_its_own_findings(self):
        with tempfile.TemporaryDirectory() as d:
            d = os.path.realpath(d)
            write(d, {"a/SKILL.md": b"", "ab/SKILL.md": b"", "a/x/y.py": b"", "other/SKILL.md": b""})
            found = [("R", "high", "m", os.path.join(d, f).lstrip(os.sep)) for f in ("a/x/y.py", "ab/SKILL.md", "other/SKILL.md")]
            with mock.patch.object(named, "cigua", return_value=found) as scanned:
                got = named.batch("bin", [os.path.join(d, "a"), os.path.join(d, "ab")])
            scanned.assert_called_once_with("bin", d)
        self.assertEqual({os.path.basename(k): [f[3].rsplit("/", 1)[-1] for f in v] for k, v in got.items()},
                         {"a": ["y.py"], "ab": ["SKILL.md"]})

    def test_a_scan_without_an_answer_is_made_again_skill_by_skill(self):
        with tempfile.TemporaryDirectory() as d:
            dirs = [os.path.join(d, n) for n in "ab"]
            with mock.patch.object(named, "cigua", side_effect=[None, [], None]):
                got = named.batch("bin", dirs)
        self.assertEqual(got, {dirs[0]: [], dirs[1]: None})


class Variants(unittest.TestCase):
    def test_a_file_varies_when_not_every_skill_of_the_family_holds_it_as_it_is(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, {"a/SKILL.md": b"1", "a/same.py": b"x", "a/changed.py": b"one",
                      "b/SKILL.md": b"2", "b/same.py": b"x", "b/changed.py": b"two", "b/added.pdf": b"%PDF-",
                      "c/SKILL.md": b"3"})
            dirs = {i: os.path.join(d, i) for i in "abc"}
            got = named.varying(dirs, {"a": "F", "b": "F", "c": "G"})
            record = named.record(dirs["b"], [], got["b"])
        self.assertEqual(got, {"a": {"SKILL.md", "changed.py"}, "b": {"SKILL.md", "changed.py", "added.pdf"}, "c": None})
        self.assertEqual(record["varying_kinds"], {"pdf": 1, "python": 1})


class Unpack(unittest.TestCase):
    def zip(self, *members: tuple[str, bytes], mode: int = 0) -> bytes:
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
            for name, data in members:
                info = zipfile.ZipInfo(name)
                info.external_attr = mode << 16
                z.writestr(info, data)
        return out.getvalue()

    def unpack(self, data: bytes) -> tuple[list[str], list[str]]:
        with tempfile.TemporaryDirectory() as d:
            refused = unreadable.unpack(data, os.path.join(d, "out"))
            found = sorted(os.path.relpath(os.path.join(r, n), d) for r, _, names in os.walk(d) for n in names)
        return found, refused

    def test_members_are_written_below_the_folder_only(self):
        found, refused = self.unpack(self.zip(("a/b.md", b"x"), ("../up", b"x"), ("/abs", b"x"), ("a/../../up", b"x")))
        self.assertEqual(found, ["out/a/b.md"])
        self.assertEqual(refused, ["path", "path", "path"])

    def test_a_link_is_not_written(self):
        found, refused = self.unpack(self.zip(("l", b"/etc/passwd"), mode=stat.S_IFLNK | 0o777))
        self.assertEqual((found, refused), ([], ["link"]))
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w:gz") as t:
            m = tarfile.TarInfo("l")
            m.type, m.linkname = tarfile.SYMTYPE, "/etc"
            t.addfile(m)
        self.assertEqual(self.unpack(out.getvalue()), ([], ["link"]))

    def test_the_limits_hold_whatever_the_header_says(self):
        limit, members = unreadable.MAX_BYTES, unreadable.MAX_MEMBERS
        try:
            unreadable.MAX_BYTES, unreadable.MAX_MEMBERS = 10, 3
            self.assertEqual(self.unpack(self.zip(("big", b"0" * 11))), ([], ["size"]))
            found, refused = self.unpack(self.zip(*((f"f{i}", b"0") for i in range(5))))
            self.assertEqual((len(found), refused), (3, ["members"]))
            self.assertEqual(self.unpack(gzip.compress(b"0" * 100)), ([], ["size"]))
        finally:
            unreadable.MAX_BYTES, unreadable.MAX_MEMBERS = limit, members

    def test_an_archive_in_an_archive_is_opened_to_a_depth(self):
        inner = self.zip(("deep.md", b"x"))
        found, _ = self.unpack(self.zip(("in.zip", inner)))
        self.assertEqual(found, ["out/in.zip", "out/in.zip.unpacked/deep.md"])
        for _ in range(4):
            inner = self.zip(("in.zip", inner))
        self.assertIn("depth", self.unpack(inner)[1])

    def test_a_text_under_the_name_of_an_archive_is_left_as_it_is(self):
        self.assertEqual(self.unpack(self.zip(("a.skill", b"# words"))), (["out/a.skill"], []))

    def test_what_is_no_archive_is_said(self):
        self.assertEqual(self.unpack(b"PK\x03\x04 cut"), ([], ["unreadable"]))


class Reach(unittest.TestCase):
    def test_each_skill_is_counted_once_by_the_first_way_that_could_reach_it(self):
        def f(kind, signs=(), first=False):
            return {"kind": kind, "signs": list(signs), "mandatory": False, "first": first}
        cases = [([f("python", ["secrets"], True), f("pdf")], 0), ([f("pdf"), f("python", ["secrets"])], 1),
                 ([f("shell", ["delete"], True), f("text")], 2), ([f("text")], 3), ([], 4), ([f("data")], 5)]
        for files, at in cases:
            self.assertEqual(named.reach({"named": files}), named.REACH[at], files)


class Sets(unittest.TestCase):
    def test_the_test_split_is_never_listed_and_only_planted_or_harmless_rows_are(self):
        with tempfile.TemporaryDirectory() as d:
            cases = write(os.path.join(d, "dev"), {"case_1/SKILL.md": b"one", "case_2/SKILL.md": b"two",
                                                   "case_3/SKILL.md": b"three", "case_4/SKILL.md": b"four"})
            def row(ident, split, label, prov, text, source="SRC010"):
                return {"benchmark_id": ident, "source_disjoint_split": split, "label": label, "provenance": prov,
                        "source_id": source, "exact_hash": hashlib.sha256(text).hexdigest()}
            manifest = [row("A", "train", "1", "injected", b"one"), row("B", "validation", "0", "wild", b"two"),
                        row("C", "test", "1", "injected", b"three"), row("D", "train", "1", "wild", b"four"),
                        row("E", "train", "1", "injected", b"not a dev case")]
            got = sets.matched(manifest, cases)
        self.assertEqual([(s, i, os.path.basename(p)) for s, i, p in got],
                         [("trustbench planted", "A", "case_1"), ("trustbench harmless", "B", "case_2")])

    def test_published_takes_the_new_skills_once_per_content(self):
        rows = [{"half": "new", "content": "x", "name": "o/r/a"}, {"half": "new", "content": "x", "name": "o/r/b"},
                {"half": "seen", "content": "y", "name": "o/r/c"}, {"half": "new", "content": "z", "name": "o/r/"}]
        got = sets.chosen(rows, [{"repo": "o/r", "commit": "c1", "outcome": "taken"}])
        self.assertEqual(got, {("o/r", "c1"): [("a", "x"), ("", "z")]})


if __name__ == "__main__":
    unittest.main()
