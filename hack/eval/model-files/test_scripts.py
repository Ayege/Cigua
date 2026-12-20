"""Tests of fetch.py, score.py and tables.py on made-up data: nothing is downloaded, no scanner runs."""

from __future__ import annotations

import contextlib
import io
import os
import pickle
import sys
import tarfile
import tempfile
import unittest
import zipfile
import zlib
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fetch  # noqa: E402
import score  # noqa: E402
import tables  # noqa: E402


def tar(*members: tuple[str, bytes | str | None]) -> bytes:
    """A .tar.gz: bytes make a file, a string a link to that target, None a directory."""
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w:gz") as t:
        for name, what in members:
            m = tarfile.TarInfo(name)
            if what is None:
                m.type = tarfile.DIRTYPE
            elif isinstance(what, str):
                m.type, m.linkname = tarfile.SYMTYPE, what
            else:
                m.size = len(what)
            t.addfile(m, io.BytesIO(what) if isinstance(what, bytes) else None)
    return out.getvalue()


class Fetch(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store = fetch.Store(os.path.join(tmp.name, "out"))

    def unpack(self, data: bytes, *named: str):
        fetch.unpack(self.store, "model/me/repo", data, set(named))
        return {r[4]: r[7] for r in self.store.rows}, {(r[1], r[2]) for r in self.store.skipped}

    def test_named_files_are_marked(self):
        kept, skipped = self.unpack(tar(("repo", None), ("repo/a/x.pkl", b"1"), ("repo/README.md", b"2"), ("repo/.git/config", b"3")),
                                    "a/x.pkl")
        self.assertEqual(kept, {"a/x.pkl": "yes", "README.md": "no"})
        self.assertEqual(skipped, set())

    def test_a_link_is_the_file_it_leads_to(self):
        kept, skipped = self.unpack(tar(("repo/blobs/00ff", b"bad"), ("repo/x.pkl", "blobs/00ff"), ("repo/y.pkl", "blobs/gone")), "x.pkl")
        self.assertEqual(kept, {"blobs/00ff": "no", "x.pkl": "yes"})
        self.assertEqual(skipped, {("y.pkl", "link to no file of the archive")})

    def test_a_name_that_is_no_path(self):
        z = io.BytesIO()
        with zipfile.ZipFile(z, "w") as f:
            f.writestr("archive/data.pkl", b"N.")
        with contextlib.redirect_stdout(io.StringIO()) as said:
            kept, skipped = self.unpack(tar(("repo/snapshots/1/x.pkl", b"N."), ("repo/notx.pkl", b"N."), ("repo/m.bin", z.getvalue()),
                                            ("repo/other.bin", b"1")), "x.pkl", "archive/data.pkl")
        self.assertEqual(kept, {"snapshots/1/x.pkl": "yes", "notx.pkl": "no", "m.bin": "yes", "other.bin": "no"})
        self.assertEqual(skipped, set())
        self.assertIn("by the end of the path", said.getvalue())
        self.assertIn("as a zip member", said.getvalue())

    def test_links_in_a_circle(self):
        kept, skipped = self.unpack(tar(("repo/a", "b"), ("repo/b", "a"), ("repo/x.pkl", b"1")), "x.pkl")
        self.assertEqual(kept, {"x.pkl": "yes"})
        self.assertEqual({p for p, _ in skipped}, {"a", "b"})

    def test_nothing_vanishes_silently(self):
        _, skipped = self.unpack(tar(("repo", None)), "x.pkl")
        self.assertEqual(skipped, {("x.pkl", "named by the study, not in the archive"), ("", "no files")})

    def test_a_damaged_archive_is_reported(self):
        whole = tar(("repo/x.pkl", os.urandom(50_000)), ("repo/y.pkl", os.urandom(50_000)))
        kept, skipped = self.unpack(whole[:70_000], "x.pkl", "y.pkl")
        self.assertEqual(kept, {"x.pkl": "yes"})
        self.assertTrue(any(reason.startswith("archive damaged after 1 files") for _, reason in skipped), skipped)
        self.assertIn(("y.pkl", "named by the study, not in the archive"), skipped)

    def test_a_huge_member_is_left_out(self):
        with mock.patch.object(fetch, "MAX_MEMBER", 10):
            _, skipped = self.unpack(tar(("repo/x.pkl", b"0" * 11)), "x.pkl")
        self.assertIn(("x.pkl", "too large unpacked"), skipped)

    def test_odd_names_stay_one_field_and_one_directory(self):
        self.unpack(tar(("repo/a\r\tb\n.pkl", b"1"), ("repo/..", b"2"), ("repo/\udcff.pkl", b"3")))
        self.store.close()
        with open(os.path.join(self.store.out, "manifest.tsv"), encoding="utf-8", newline="") as f:
            lines = f.read().split("\n")
        self.assertEqual([len(line.split("\t")) for line in lines[:-1]], [9] * 4)
        self.assertNotIn("\r", "".join(lines))
        for d in ("00000", "00001", "00002"):
            self.assertEqual(len(os.listdir(os.path.join(self.store.out, "malicious", d))), 1)

    def test_malicious_reads_stored_and_deflated_archives(self):
        body, collection = {"a": tar(("a/x.pkl", b"1")), "b": tar(("b/y.pkl", b"2"))}, io.BytesIO()
        with zipfile.ZipFile(collection, "w") as z:
            z.writestr("malhug_result/model/me/a/me-a.tar.gz", body["a"], zipfile.ZIP_DEFLATED)
            z.writestr("malhug_result/dataset/me/b/me-b.tar.gz", body["b"], zipfile.ZIP_STORED)
        data, asked = collection.getvalue(), []

        def curl(url, *args, timeout=0):
            asked.append(url)
            if len(asked) == 2:
                return b""  # a failed request is made again
            first, last = map(int, args[1].rsplit("-", 1))
            return data[max(first, 0):last + 1]

        out = os.path.join(self.store.out, "run")
        names = {"model/me/a": {"x.pkl"}, "dataset/me/b": {"y.pkl"}}
        with mock.patch.multiple(fetch, MALHUG_SIZE=len(data), REPOS=2, curl=curl, labels=lambda: names), \
                contextlib.redirect_stdout(io.StringIO()):
            fetch.malicious(out, None)
        got = tables.read(os.path.join(out, "manifest.tsv"))
        self.assertEqual([(r["source"], r["path"], r["named"]) for r in got],
                         [("dataset/me/b", "y.pkl", "yes"), ("model/me/a", "x.pkl", "yes")])

    def test_another_selection_stops_the_run(self):
        collection = io.BytesIO()
        with zipfile.ZipFile(collection, "w") as z:
            z.writestr("malhug_result/model/me/a/me-a.tar.gz", b"x")
        data = collection.getvalue()
        with mock.patch.multiple(fetch, MALHUG_SIZE=len(data), curl=lambda *a, **k: data), \
                contextlib.redirect_stdout(io.StringIO()), self.assertRaises(SystemExit):
            fetch.malicious(os.path.join(self.store.out, "run"), None)

    def test_pickled(self):
        z = io.BytesIO()
        with zipfile.ZipFile(z, "w") as f:
            f.writestr("archive/data.pkl", b"N.")
        for data, want in ((pickle.dumps([1], 2), True), (pickle.dumps([1], 0), True), (pickle.dumps(["word"] * 1 + list(range(20000)), 0), True), (z.getvalue(), True), (b"", False),
                           (b"\x80", False), (b"GGUF....", False), (zlib.compress(b"x"), False), (b"PK\x03\x04", False)):
            self.assertEqual(fetch.pickled(data), want, data[:8])


class Score(unittest.TestCase):
    def test_cigua(self):
        def line(severity, message):
            return f'{{"severity":"{severity}","message":"{message}"}}\n'
        for code, out, err, want in (
                (0, "", "", "clean"), (0, line("Medium", "pickle could not be fully parsed (x)"), "", "error"), (0, line("Medium", "x"), "", "clean"),
                (1, line("Critical", "pickle imports os.system"), "Gate FAILED", "flagged"),
                (1, line("High", "not scanned: zip archive could not be opened"), "Gate FAILED", "unread"),
                (1, line("High", "not scanned: x") + line("High", "pickle imports a.b"), "Gate FAILED", "flagged"),
                (1, line("Medium", "x"), "scanner pickle failed on /d: timeout", "error"), (2, "", "no such file", "error")):
            self.assertEqual(score.cigua(code, out, err), want, (code, out, err))

    def test_picklescan(self):
        for code, text, want in (
                (0, "Scanned files: 1\n", "clean"), (0, "Scanned files: 0\n", "not supported"), (1, "", "flagged"),
                (0, "x: dangerous import 'os system' FOUND", "flagged"), (2, "", "error"),
                (0, "WARNING: could not parse x as pickle: e\nScanned files: 1", "error"),
                (0, "ERROR: parsing pickle in x: e\nScanned files: 1", "error"),
                (0, "WARNING: Invalid PyTorch magic number for file e. Trying to scan as non-PyTorch file.\nScanned files: 1", "clean")):
            self.assertEqual(score.picklescan(code, "", text), want, text)

    def test_modelscan(self):
        for code, text, want in (
                (0, "No issues found!", "clean"), (1, "Total Issues: 1", "flagged"), (2, "Total Issues: 2\n--- Errors ---", "flagged"),
                (2, "--- Errors ---", "error"), (3, "--- Errors --- \nError 1", "error"), (3, "No issues found!", "not supported")):
            self.assertEqual(score.modelscan(code, text, ""), want, text)


class Tables(unittest.TestCase):
    def test_headlines(self):
        def row(source, path, sha, named="", holds="yes", cigua="clean", other="clean", group="pickle"):
            return dict(zip((*tables.FIELDS, "cigua", "other"), (group, "0", source, "r", path, "1", sha, named, holds, cigua, other)))
        bad = [row("model/a/caught", "x", "1", "yes", cigua="flagged"),
               row("model/a/wrong-file", "x", "2", "yes", other="flagged"), row("model/a/wrong-file", "y", "3", "no", cigua="flagged"),
               row("model/b/unread", "x", "4", "yes", cigua="unread"), row("model/b/seen-file", "x", "5", "yes", cigua="flagged"),
               row("model/b/seen-name", "x", "6", "yes", cigua="flagged"), row("model/b/nothing-named", "x", "7", "no", cigua="flagged"),
               row("dataset/b/script", "x.py", "8", "yes")]
        safe = [row("m/1", "a.bin", "11", cigua="flagged"), row("m/2", "a.bin", "11", cigua="flagged"),
                row("m/3", "training_args.bin", "12"), row("m/4", "a.onnx", "13", holds="no", cigua="flagged"), row("m/5", "a.bin", "5")]
        with tempfile.TemporaryDirectory() as d:
            paths = [os.path.join(d, n) for n in ("seen", "names", "bad", "safe")]
            for path, rows in zip(paths[2:], (bad, safe)):
                with open(path, "w", encoding="utf-8") as f:
                    print(*rows[0], sep="\t", file=f)
                    for r in rows:
                        print(*r.values(), sep="\t", file=f)
            for path, text in zip(paths, ("5\n", "b/seen-name\n")):
                with open(path, "w", encoding="utf-8") as f:
                    f.write(text)
            out = io.StringIO()
            with mock.patch.object(sys, "argv", ["tables.py", *paths]), contextlib.redirect_stdout(out):
                self.assertEqual(tables.main(), 0)
        text = out.getvalue()
        self.assertIn("used before: ['model/b/seen-file', 'model/b/seen-name']", text)
        self.assertIn("is in the archive: ['model/b/nothing-named']", text)
        one, two = (text.split(h)[1].split("\n## ")[0] for h in ("HEADLINE 1", "HEADLINE 2"))
        self.assertIn("cigua      flagged 2 of 3,", one)
        self.assertIn("other      flagged 1 of 3,", one)
        self.assertIn("only cigua 2, only other 1, McNemar p = 1.0000", one)
        self.assertIn("cigua missed: model/a/wrong-file", one)
        self.assertIn("only because it could not read the file: ['model/b/unread']", one)
        self.assertIn("cigua      flagged 1 of 2,", two)

    def test_statistics(self):
        self.assertEqual(tables.wilson(8, 10), "8 of 10, 80.0% (49.0 to 94.3)")
        self.assertEqual(tables.wilson(0, 0), "0 of 0")
        self.assertAlmostEqual(tables.mcnemar(0, 6), 0.03125)
        self.assertEqual(tables.mcnemar(0, 0), 1.0)


if __name__ == "__main__":
    unittest.main()
