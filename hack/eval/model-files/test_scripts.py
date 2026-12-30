"""Tests of fetch.py, score.py, reanswer.py, tables.py, round2.py, round3.py, round4.py, round5.py and hf_status.py on made-up data: nothing is downloaded, no scanner runs."""

from __future__ import annotations

import bz2
import contextlib
import gzip
import hashlib
import io
import json
import lzma
import os
import pickle
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
import zlib
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fetch  # noqa: E402
import hf_status  # noqa: E402
import round2  # noqa: E402
import round3  # noqa: E402
import reanswer  # noqa: E402
import round4  # noqa: E402
import round5  # noqa: E402
import round6  # noqa: E402
import round7  # noqa: E402
import round8  # noqa: E402
import round9  # noqa: E402
import scanner  # noqa: E402  (round4 puts its directory on the path)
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

    def test_fickling_and_modelaudit_answer_by_exit_code(self):
        for code, want in ((0, "clean"), (1, "flagged"), (2, "error"), (3, "error"), (-9, "error"), (127, "error")):
            self.assertEqual(score.fickling(code, "", "Fickling failed to parse this pickle file"), want, code)
            self.assertEqual(score.modelaudit(code, '{"issues": []}', ""), want, code)
        # exit 1 is also what Python gives a tool that dies on an exception: fickling does on the opcode PERSID, which is no verdict
        crash = "Traceback (most recent call last):\n  File x\nNotImplementedError: TODO: Add support for Pickle opcode PERSID"
        self.assertEqual(score.fickling(1, "", crash), "error")
        self.assertEqual(score.modelaudit(1, "", crash), "error")
        self.assertEqual(score.fickling(1, "", "Warning: malformed pickle file. BINGET references non-existent memo key 24"), "flagged")
        # a scan error that also holds findings is an error, as the tool's own exit code says, never a flag
        self.assertEqual(score.modelaudit(2, '{"issues": [{"severity": "critical"}]}', ""), "error")

    def test_fickling_and_modelaudit_run_offline_on_the_file(self):
        """Each is given the file (not its directory), under a sandbox that denies the network, with modelaudit's telemetry off."""
        with mock.patch.object(shutil, "which", return_value="/usr/bin/sandbox-exec"):  # only macOS has it; CI runs on Linux
            cmd = score.offline(["x", "y"])
        self.assertEqual(cmd[:3], score.NO_NETWORK[:3])
        self.assertEqual(cmd[-2:], ["x", "y"])
        self.assertIn("PROMPTFOO_DISABLE_TELEMETRY=1", cmd)
        self.assertIn("NO_ANALYTICS=1", cmd)
        with mock.patch.object(shutil, "which", return_value=None), self.assertRaises(SystemExit):
            score.offline(["x"])
        with tempfile.TemporaryDirectory() as d:
            tool = os.path.join(d, "tool.sh")  # exit 1 when its last argument is a file and the telemetry is off, 3 otherwise
            with open(tool, "w", encoding="utf-8") as f:
                f.write('#!/bin/sh\nfor a; do last=$a; done\n[ -f "$last" ] && [ "$PROMPTFOO_DISABLE_TELEMETRY" = 1 ] && [ "$NO_ANALYTICS" = 1 ] && exit 1\nexit 3\n')
            os.chmod(tool, 0o755)
            store = fetch.Store(os.path.join(d, "files"))
            store.keep("pickle", "me/a", "s", "x.pt", b"1")
            store.close()
            out = os.path.join(d, "t.tsv")
            argv = ["score.py", store.out, out, "--cigua", shutil.which("true"), "--fickling", tool, "--modelaudit", tool, "--jobs", "1"]
            with mock.patch.object(sys, "argv", argv), mock.patch.object(score, "NO_NETWORK", ["env"]), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(score.main(), 0)
            got = tables.read(out)
            raw = [json.loads(line) for line in open(out + ".raw.jsonl", encoding="utf-8")]
        self.assertEqual([(r["fickling"], r["modelaudit"]) for r in got], [("flagged", "flagged")])
        self.assertEqual(sorted(r["tool"] for r in raw), ["cigua", "fickling", "modelaudit"])

    def test_answers_are_made_again_from_the_kept_output(self):
        rows = [{"group": "pickle", "dir": "00000", "fickling": "flagged", "cigua": "clean"},
                {"group": "pickle", "dir": "00001", "fickling": "flagged", "cigua": "clean"},
                {"group": "pickle", "dir": "00002", "fickling": "error", "cigua": "clean"}]
        crash = "Traceback (most recent call last):\nNotImplementedError: PERSID"
        raw = [{"tool": "fickling", "group": "pickle", "dir": "00000", "code": 1, "out": "", "err": crash, "answer": "flagged"},
               {"tool": "fickling", "group": "pickle", "dir": "00001", "code": 1, "out": "", "err": "", "answer": "flagged"},
               {"tool": "fickling", "group": "pickle", "dir": "00002", "code": None, "out": "", "err": "timeout", "answer": "error"},
               {"tool": "cigua", "group": "pickle", "dir": "00000", "code": 1, "out": "", "err": crash, "answer": "clean"}]
        self.assertEqual(reanswer.reanswer(rows, raw, ["fickling"]), 1)
        self.assertEqual([r["fickling"] for r in rows], ["error", "flagged", "error"])  # a crash is no flag; a timeout keeps its answer
        self.assertEqual([r["cigua"] for r in rows], ["clean"] * 3)                  # a tool not named is left as it was

    def test_a_list_of_some_files_and_a_second_cigua(self):
        true, false = shutil.which("true"), shutil.which("false")
        with tempfile.TemporaryDirectory() as d:
            store = fetch.Store(os.path.join(d, "files"))
            store.keep("pickle", "me/a", "s", "x.pt", b"1")
            store.keep("pickle", "me/b", "s", "y.pt", b"2")
            store.close()
            some = os.path.join(d, "some.tsv")
            with open(os.path.join(store.out, "manifest.tsv"), encoding="utf-8") as f:
                lines = f.read().splitlines()
            with open(some, "w", encoding="utf-8") as f:
                print(lines[0], lines[2], sep="\n", file=f)
            out = os.path.join(d, "t.tsv")
            argv = ["score.py", store.out, out, "--cigua", true, "--cigua-r2", false, "--cigua-r3", true, "--manifest", some, "--jobs", "1"]
            with mock.patch.object(sys, "argv", argv), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(score.main(), 0)
            got = tables.read(out)
        self.assertEqual([(r["source"], r["cigua"], r["cigua-r2"], r["cigua-r3"]) for r in got], [("me/b", "clean", "error", "clean")])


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
        self.assertAlmostEqual(tables.fisher(1, 10, 9, 10), 202 / 184756)  # the splits 0, 1, 9 and 10 of 10
        self.assertAlmostEqual(tables.fisher(5, 5, 0, 5), 2 / 252)
        self.assertEqual(tables.fisher(0, 10, 0, 10), 1.0)
        self.assertEqual(tables.fisher(3, 30, 3, 30), 1.0)



def gguf(order: str, *entries: tuple[str, bytes]) -> bytes:
    """A GGUF file: entries are (key, type and value)."""
    text = lambda s: struct.pack(order + "Q", len(s)) + s.encode()  # noqa: E731
    return b"GGUF" + struct.pack(order + "IQQ", 3, 0, len(entries)) + b"".join(text(k) + v for k, v in entries)


def text_value(order: str, s: str) -> bytes:
    return struct.pack(order + "IQ", 8, len(s)) + s.encode()


class Round2(unittest.TestCase):
    def test_gguf_templates(self):
        for order in "<>":
            data = gguf(order, ("a", struct.pack(order + "II", 4, 7)), ("t", struct.pack(order + "IIQ", 9, 8, 2) + 2 * struct.pack(order + "Qc", 1, b"x")),
                        ("n", struct.pack(order + "IIQ", 9, 5, 3) + bytes(12)), ("tokenizer.chat_template", text_value(order, "{{ a }}")),
                        ("tokenizer.chat_template.tool", text_value(order, "{{ b }}")))
            self.assertEqual(round2.gguf_templates(data + b"tensors"), (["{{ a }}", "{{ b }}"], len(data)))
            for cut in (3, 20, 30, len(data) - 1):
                with self.assertRaises(ValueError):
                    round2.gguf_templates(data[:cut])

    def test_config_templates(self):
        for found, want in (('"x"', ["x"]), ('[{"name": "a", "template": "x"}, 1]', ["x"]), ('{"a": "x", "b": "y"}', ["x", "y"]), ("null", [])):
            self.assertEqual(round2.config_templates(b'{"chat_template": %s}' % found.encode()), want)
        for data in (b"{", b"[]", b"\xff"):
            self.assertEqual(round2.config_templates(data), [])

    def test_picks_in_order_and_by_rank(self):
        models = [{"id": i, "sha": "1", "siblings": [{"rfilename": f} for f in files], **more} for i, files, more in (
            ("a", ["tokenizer_config.json", "x.pt"], {}), ("used", ["x.pt"], {}), ("gated", ["x.pt"], {"gated": "auto"}),
            ("b", ["tokenizer_config.json", "chat_template.jinja", "z.pt", "y.pt", "x.pt", "m.onnx"], {}))]
        self.assertEqual([(k, r, p) for k, r, _, p in round2.picks(models, {"used"}, 2)],
                         [("template", "a", "tokenizer_config.json"), ("template", "b", "chat_template.jinja"), ("pickle", "b", "x.pt"),
                          ("pickle", "b", "y.pt"), ("format", "b", "m.onnx")])

    def test_a_template_counts_once(self):
        body = {"1": b"{{ a }}", "2": b"{{ a }}\n", "3": b"{{ seen }}", "4": b"", "5": b"{{ c }}", "6": b"{{ d }}"}
        jobs = [("template", r, "s", "chat_template.jinja") for r in body] + [("gguf", "g", "s", "m.gguf"), ("gguf", "h", "s", "m.gguf")]
        body |= {"g": gguf("<", ("tokenizer.chat_template", text_value("<", "{{ g }}"))) + bytes(3 << 20), "h": b"GGUF" + bytes(30)}
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()), \
                mock.patch.object(fetch, "request", lambda url, *a, **k: (0, body[url.split("/")[3]])):
            store = fetch.Store(os.path.join(d, "out"))
            round2.collect(store, jobs, {round2.digest("{{ seen }}")}, {"template": 2, "gguf": 5})
            self.assertEqual([r[2] for r in store.rows], ["1", "5", "g"])
            self.assertLess(store.rows[2][5], 2 << 20, "the file after its metadata is cut")
            self.assertEqual({(s, why) for s, _, why in store.skipped},
                             {("2", "template seen before"), ("3", "template seen before"), ("4", "empty"), ("h", "no template")})

    def test_tables_leave_out_what_was_seen(self):
        head = "group dir source revision path bytes sha256 named pickle cigua".split()
        rows = [("pickle", "0", "a", "s", "x.pt", "1", "a" * 64, "", "yes", "flagged"), ("pickle", "1", "b", "s", "x.pt", "1", "b" * 64, "", "yes", "flagged"),
                ("gguf", "2", "c", "s", "m.gguf", "1", "c" * 64, "", "no", "clean"), ("gguf", "3", "d", "s", "m.gguf", "1", "c" * 64, "", "no", "clean")]
        with tempfile.TemporaryDirectory() as d:
            for name, text in (("safe.tsv", "\n".join("\t".join(r) for r in (head, *rows))), ("seen", f"x\t{'a' * 64}\n"),
                               ("old.tsv", "group\tsource\npickle\tmodel/me/a\n"), ("list.txt", "me/b\tx\n")):
                with open(os.path.join(d, name), "w", encoding="utf-8") as f:
                    f.write(text)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                round2.report(os.path.join(d, "safe.tsv"), [os.path.join(d, "seen")])
            self.assertIn("HEADLINE. Safe files: 2\n  cigua      flagged 1 of 2", out.getvalue())
            self.assertIn("cigua flagged: b x.pt", out.getvalue())
            self.assertLessEqual({"me/a", "me/b"}, round2.repositories([os.path.join(d, "old.tsv"), os.path.join(d, "list.txt")]))


class Round3(unittest.TestCase):
    @staticmethod
    def scorer(calls: list):
        """A score.py that flags every file named bad.pt, and records the files of each batch."""
        def score(manifest: str, table: str) -> None:
            rows = tables.read(manifest)
            calls.append([r["dir"] for r in rows])
            with open(table, "w", encoding="utf-8") as f:
                print(*tables.FIELDS, "cigua", "other", sep="\t", file=f)
                for r in rows:
                    print(*r.values(), "flagged" if r["path"] == "bad.pt" else "clean", "error", sep="\t", file=f)
            with open(table + ".raw.jsonl", "w", encoding="utf-8") as f:
                print(json.dumps({"dirs": [r["dir"] for r in rows]}), file=f)
        return score

    def test_batches_are_scored_pruned_and_go_on_after_a_stop(self):
        calls, free = [], [1 << 40]
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()), \
                mock.patch.object(round3.shutil, "disk_usage", lambda p: mock.Mock(free=free[0])):
            out = os.path.join(d, "out")
            store = round3.Batches(out, self.scorer(calls), limit=10, free=100)
            store.keep("pickle", "me/a", "s", "x.pt", b"123456")
            store.keep("pickle", "me/a", "s", "bad.pt", b"12345")  # 11 bytes on disk: the first batch
            self.assertEqual(sorted(os.listdir(os.path.join(out, "pickle"))), ["00001"])
            free[0] = 99
            with self.assertRaises(SystemExit):
                store.keep("template", "me/t", "s", "chat_template.jinja", b"{{ x }}" + b" " * 10)  # a batch, then the stop
            os.makedirs(os.path.join(out, "pickle", "00003"))  # fetched after the stop, never scored
            free[0] = 1 << 40
            store = round3.Batches(out, self.scorer(calls), resume=True, limit=10, free=100)
            self.assertEqual((store.batches, store.done, store.on_disk), (2, 3, 5))
            self.assertFalse(os.path.exists(os.path.join(out, "pickle", "00003")))
            store.keep("pickle", "me/c", "s", "y.pt", b"1")
            store.close()
            self.assertEqual(calls, [["00000", "00001"], ["00002"], ["00003"]])
            self.assertEqual(sorted(os.listdir(os.path.join(out, "pickle"))), ["00001"])
            self.assertFalse(os.listdir(os.path.join(out, "template")))
            got = tables.read(os.path.join(out, "round3.tsv"))
            self.assertEqual([(r["dir"], r["cigua"]) for r in got], [("00000", "clean"), ("00001", "flagged"), ("00002", "clean"), ("00003", "clean")])
            self.assertEqual(len(tables.read(os.path.join(out, "manifest.tsv"))), 4)
            with open(os.path.join(out, "templates.sha256"), encoding="utf-8") as f:
                self.assertEqual(f.read().split(), [round2.digest("{{ x }}")])
            with open(os.path.join(out, "round3.tsv.raw.jsonl"), encoding="utf-8") as f:
                self.assertEqual(len(f.read().splitlines()), 3)

    def test_a_run_takes_its_ranks_and_goes_on_where_it_stopped(self):
        def model(i, *files):
            return {"id": i, "sha": "s", "siblings": [{"rfilename": f} for f in files]}
        listings = {"": [model("first", "x.pt", "chat_template.jinja"), model("used", "x.pt"), model("a", "x.pt", "bad.pt"),
                         model("b", "x.pt", "chat_template.jinja")],
                    "&filter=gguf": [model("g0", "m.gguf"), model("g1", "m.gguf")]}
        body = {"a": b"12345678", "b": b"1"}
        asked, calls, free = [], [], [1 << 40]

        def request(url, *args, timeout=0):
            asked.append(url)
            repo, name = url.split("/")[3], url.rsplit("/", 1)[1]
            if name.endswith(".gguf"):
                return 0, gguf("<", ("tokenizer.chat_template", text_value("<", "{{ %s }}" % repo)))
            return 0, b"{{ b }}" if name.endswith(".jinja") else body[repo] + name.encode()

        def score(manifest, table):
            self.scorer(calls)(manifest, table)
            free[0] = 1  # the disk fills while the first batch is scored

        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()), \
                mock.patch.object(round3.shutil, "disk_usage", lambda p: mock.Mock(free=free[0])), \
                mock.patch.object(fetch, "listing", lambda pages, query="": iter(listings[query])), \
                mock.patch.object(fetch, "request", request), \
                mock.patch.multiple(round3, START=1, GGUF_START=1, BATCH=10, FREE=100):
            seen, used = os.path.join(d, "seen"), os.path.join(d, "used.txt")
            with open(seen, "w", encoding="utf-8") as f:
                f.write("")
            with open(used, "w", encoding="utf-8") as f:
                f.write("me/used\nused\n")
            out = os.path.join(d, "out")
            with self.assertRaises(SystemExit):
                round3.run(out, seen, [used], score)
            with open(os.path.join(out, "jobs.json"), encoding="utf-8") as f:
                jobs, ggufs = json.load(f)
            self.assertEqual([(j[1], j[3]) for j in jobs], [("a", "bad.pt"), ("a", "x.pt"), ("b", "chat_template.jinja"), ("b", "x.pt")])
            self.assertEqual([(j[1], j[3]) for j in ggufs], [("g1", "m.gguf")])
            free[0], first = 1 << 40, len(asked)
            round3.run(out, seen, [], self.scorer(calls), resume=True)
            again = asked[first:]
            got = tables.read(os.path.join(out, "round3.tsv"))
        self.assertEqual(calls[0], ["00000"], "14 bytes fill a batch of 10")
        self.assertNotIn(asked[0], again, "a file scored before the stop is not fetched again")
        self.assertEqual([(r["source"], r["path"]) for r in got],
                         [("a", "bad.pt"), ("a", "x.pt"), ("b", "chat_template.jinja"), ("b", "x.pt"), ("g1", "m.gguf")])

    def test_known_gguf_takes_the_bytes_that_were_scored_only(self):
        same = gguf("<", ("tokenizer.chat_template", text_value("<", "{{ same }}"))) + bytes(10)
        other = gguf("<", ("tokenizer.chat_template", text_value("<", "{{ other }}")))
        head = "group dir source revision path bytes sha256".split()
        rows = [("gguf", "0", "me/same", "r", "m.gguf", "1", hashlib.sha256(same).hexdigest()),
                ("gguf", "1", "me/other", "r", "m.gguf", "1", "0" * 64), ("pickle", "2", "me/p", "r", "x.pt", "1", "1" * 64)]
        answers = {"same": same, "other": other}
        with tempfile.TemporaryDirectory() as d:
            table = os.path.join(d, "t.tsv")
            with open(table, "w", encoding="utf-8") as f:
                f.write("\n".join("\t".join(r) for r in (head, *rows)) + "\n")
            out, err = io.StringIO(), io.StringIO()
            with mock.patch.object(fetch, "request", lambda url, *a, **k: (0, answers[url.split("/")[4]])), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                round3.known_gguf(table)
        self.assertEqual(out.getvalue().split(), [round2.digest("{{ same }}")])
        self.assertIn("1 of 2 GGUF files", err.getvalue())
        self.assertIn("me/other m.gguf", err.getvalue())

    def test_tables_against_an_earlier_round(self):
        head = "group dir source revision path bytes sha256 named pickle cigua other".split()
        then = [("pickle", "0", "a", "s", "x.pt", "1", "a" * 64, "", "yes", "flagged", "clean"),
                ("pickle", "1", "b", "s", "x.pt", "1", "b" * 64, "", "yes", "flagged", "clean"),
                ("template", "2", "c", "s", "t.jinja", "1", "c" * 64, "", "no", "clean", "clean")]
        now = [("pickle", "0", "d", "s", "x.pt", "1", "d" * 64, "", "yes", "clean", "clean"),
               ("pickle", "1", "e", "s", "x.pt", "1", "a" * 64, "", "yes", "flagged", "clean"),
               ("gguf", "2", "f", "s", "m.gguf", "1", "f" * 64, "", "no", "flagged", "clean")]
        with tempfile.TemporaryDirectory() as d:
            paths = []
            for name, rows in (("then.tsv", then), ("now.tsv", now)):
                paths.append(os.path.join(d, name))
                with open(paths[-1], "w", encoding="utf-8") as f:
                    f.write("\n".join("\t".join(r) for r in (head, *rows)) + "\n")
            out = io.StringIO()
            with mock.patch.object(sys, "argv", ["round3.py", "tables", paths[1], paths[0], "--against", paths[0]]), \
                    contextlib.redirect_stdout(out):
                self.assertEqual(round3.main(), 0)
        text = out.getvalue().split("Against the earlier round")[1]
        self.assertIn("All files: cigua 2 of 3 then, 1 of 2 now, p = 1.0000", text)
        self.assertIn("Those that hold a pickle: cigua 2 of 2 then, 0 of 1 now", text)
        self.assertIn("Those that hold a chat template: other 0 of 1 then, 0 of 1 now", text)


def archive(*names: str) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for n in names:
            z.writestr(n, b"x")
    return out.getvalue()


class Round4(unittest.TestCase):
    def test_a_torchscript_archive_is_known_by_its_members(self):
        script = archive("m/data.pkl", "m/constants.pkl", "m/code/__torch__/m.py", "m/version")
        self.assertTrue(round4.torchscript(script))
        self.assertFalse(round4.torchscript(archive("m/data.pkl", "m/version", "m/data/0")), "torch.save: no code")
        self.assertFalse(round4.torchscript(archive("m/data.pkl", "m/code/x.py")), "no constants.pkl beside it")
        self.assertFalse(round4.torchscript(archive("m/constants.pkl", "other/code/x.py")), "another directory")
        self.assertFalse(round4.torchscript(b"cos\nsystem\n(S'x'\ntR."))

    def test_a_template_that_looks_up_a_table_it_defines(self):
        self.assertTrue(round4.lookup("{%- set effort_map = {'low': 'a'} -%}{{ effort_map[key] }}"))
        self.assertTrue(round4.lookup("{% set languages = {'en': 'English'} %}{% if x %}{{ languages [code] }}{% endif %}"))
        self.assertFalse(round4.lookup("{% set languages = {'en': 'English'} %}{{ languages.en }}"))
        self.assertFalse(round4.lookup("{{ other[key] }}{% set t = {'a': 1} %}"), "the subscript comes before the table")
        self.assertFalse(round4.lookup("{% set ns = namespace(a=1) %}{{ ns[k] }}"))

    def test_a_namespace_table_is_a_lookup_too(self):
        # round 3's REFS.defs[_k]: a dict in a namespace, which the dict-only rule left in the plain templates
        self.assertTrue(round4.lookup("{%- set REFS = namespace(defs={'A': 'a'}) -%}{{ REFS.defs[_k] }}"))
        self.assertTrue(round4.lookup("{% set ns = namespace(n=0, defs={'A': {'b': 1}}) %}{{ ns . defs [k] }}"))
        self.assertTrue(round4.lookup("{% set ns = namespace() %}{% set ns.t = {'a': 'b'} %}{{ ns.t[k] }}"))
        self.assertTrue(round4.lookup("{% set d = dict(a='b') %}{{ d[k] }}"))
        self.assertFalse(round4.lookup("{% set REFS = namespace(defs={'A': 'a'}) %}{{ REFS.defs.A }}"))
        self.assertFalse(round4.lookup("{% set REFS = namespace(defs={'A': 'a'}) %}{{ REFS.other[k] }}"))
        self.assertFalse(round4.lookup("{% set REFS = namespace(n=0) %}{{ REFS.defs[k] }}"))
        self.assertEqual(round4.classify("template", "chat_template.jinja",
                                         b"{%- set REFS = namespace(defs={'A': 'a'}) -%}{{ REFS.defs[_k] }}"), "lookup")

    def test_the_skipped_members_are_listed_from_the_central_directory(self):
        def two_names(raw, other, data=b"x"):
            out = io.BytesIO()
            with zipfile.ZipFile(out, "w") as z:
                info = zipfile.ZipInfo(raw)
                u = other.encode()
                info.extra = struct.pack("<HHBL", 0x7075, 5 + len(u), 1, zlib.crc32(raw.encode())) + u
                z.writestr(info, data)
                z.writestr("D/constants.pkl", b"x")
                z.writestr("D/code/__torch__/m.py", b"class M(Module):\n  x = 1\n")
            return out.getvalue()

        got = round4.skipped(two_names("D/data.pkl", "D/code/x.py", b"cos\nsystem\n0."))
        self.assertEqual(got["two_names"], [("D/data.pkl", "D/code/x.py")])
        self.assertEqual(got["skipped"], ["D/code/__torch__/m.py"])  # D/code/x.py is the Python name, not the member
        self.assertEqual(got["not_source"], [])
        # a member torch reads under a source name that holds a pickle, or text Python rejects, is not a source
        for body in (b"cos\nsystem\n0.", b"class M(:\n", b"\xff"):
            out = io.BytesIO()
            with zipfile.ZipFile(out, "w") as z:
                for n, b in (("D/data.pkl", b"x"), ("D/constants.pkl", b"x"), ("D/code/M.PY", body)):
                    z.writestr(n, b)
            self.assertEqual(round4.skipped(out.getvalue())["not_source"], ["D/code/M.PY"], body)
        self.assertEqual(round4.skipped(b"not a zip"), {"skipped": [], "not_source": [], "two_names": []})

    def test_an_info_zip_archive_has_one_name_for_each_member(self):
        # Info-ZIP of a UTF-8 locale: the UTF-8 bytes of the name, bit 11 clear, a 0x7075 field of the same name. zipfile
        # shows the field and cp437 mojibake as orig_filename; torch reads the bytes. One name, as the scanner reads it.
        names = ["mod\u00e8le/data.pkl", "mod\u00e8le/constants.pkl", "mod\u00e8le/code/__torch__/m.py"]
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as z:
            for k, n in enumerate(names):
                stand_in = "ZYX"[k] * len(n.encode())
                info = zipfile.ZipInfo(stand_in)
                u = n.encode()
                info.extra = struct.pack("<HHBL", 0x7075, 5 + len(u), 1, zlib.crc32(u)) + u
                z.writestr(info, b"class M(Module):\n  x = 1\n" if n.endswith(".py") else b"x")
        data = out.getvalue()
        for k, n in enumerate(names):
            data = data.replace(b"ZYX"[k:k + 1] * len(n.encode()), n.encode())
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            self.assertEqual([i.filename for i in z.infolist()], names)
            self.assertNotEqual([i.orig_filename for i in z.infolist()], names)
        got = round4.skipped(data)
        self.assertEqual(got["two_names"], [])
        self.assertEqual(got["skipped"], [names[2]])
        self.assertEqual(got["not_source"], [])
        self.assertTrue(round4.torchscript(data))

    def test_a_zip_is_known_by_the_names_torch_reads(self):
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w") as z:
            info = zipfile.ZipInfo("m/constants.pkl")
            u = b"m/other"
            info.extra = struct.pack("<HHBL", 0x7075, 5 + len(u), 1, zlib.crc32(b"m/constants.pkl")) + u
            z.writestr(info, b"x")
            z.writestr("m/code/a.py", b"x")
        self.assertEqual(fetch.members(out.getvalue()), ["m/constants.pkl", "m/code/a.py"])
        self.assertTrue(round4.torchscript(out.getvalue()))

    def test_a_file_counts_as_what_its_bytes_show(self):
        table = "{% set m = {'a': 'b'} %}{{ m[k] }}"
        self.assertEqual(round4.classify("pickle", "a.pt", archive("m/constants.pkl", "m/code/a.py")), "torchscript")
        self.assertEqual(round4.classify("pickle", "a.pt", archive("m/data.pkl")), "pickle")
        self.assertEqual(round4.classify("pickle", "a.JOBLIB", b"x"), "joblib")
        self.assertEqual(round4.classify("pickle", "callbacks.bin", b"ctensorflow.python.keras.metrics\nMean\n"), "keras")
        self.assertEqual(round4.classify("pickle", "a.pt", archive("m/data.pkl", "m/keras")), "pickle", "a zip hides the word")
        self.assertEqual(round4.classify("format", "m.h5", b"x"), "keras")
        self.assertEqual(round4.classify("format", "m.onnx", b"keras"), "format")
        self.assertEqual(round4.classify("template", "chat_template.jinja", table.encode()), "lookup")
        self.assertEqual(round4.classify("template", "chat_template.jinja", b"{{ x }}"), "template")
        self.assertEqual(round4.classify("gguf", "m.gguf", b"x"), "gguf")

    def test_quotas_by_kind_and_the_tag_lists(self):
        def model(i, *files):
            return {"id": i, "sha": "s", "siblings": [{"rfilename": f} for f in files]}
        script, plain = archive("m/constants.pkl", "m/code/a.py"), archive("m/data.pkl")
        listings = {"": [model("first", "x.pt"), model("a", "a.pt"), model("b", "b.pt", "chat_template.jinja"),
                         model("c", "c.pt", "chat_template.jinja"), model("d", "d.pt"), model("e", "same.pt")],
                    "&filter=torchscript": [model("ts1", "a.pt"), model("ts2", "a.pt"), model("a", "a.pt")],
                    "&filter=joblib": [model("j1", "m.joblib")], "&filter=sklearn": [model("j1", "m.joblib"), model("j2", "m.joblib")],
                    "&filter=keras": [model("k1", "m.keras")], "&filter=tf-keras": [],
                    "&filter=gguf": [model("g0", "m.gguf"), model("g1", "m.gguf")]}
        bodies = {"a": plain, "b": b"x", "c": b"x", "d": b"x", "e": b"seen bytes", "ts1": script, "ts2": script, "j1": b"j1", "j2": b"j2",
                  "k1": b"k"}

        def request(url, *args, timeout=0):
            repo, name = url.split("/")[3], url.rsplit("/", 1)[1]
            if name.endswith(".gguf"):
                return 0, gguf("<", ("tokenizer.chat_template", text_value("<", "{{ %s }}" % repo)))
            if name.endswith(".jinja"):
                return 0, ("{% set t = {'a': 1} %}{{ t[k] }}{{ R }}" if repo == "b" else "{{ R }}").replace("R", repo).encode()
            return 0, bodies[repo]

        calls = []
        quotas = {"pickle": 2, "torchscript": 1, "joblib": 1, "keras": 1, "format": 1, "template": 1, "lookup": 1, "gguf": 1}
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()), \
                mock.patch.object(round3.shutil, "disk_usage", lambda p: mock.Mock(free=1 << 40)), \
                mock.patch.object(fetch, "listing", lambda pages, query="": iter(listings[query])), \
                mock.patch.object(fetch, "request", request), \
                mock.patch.multiple(round4, START=1, GGUF_START=1, QUOTAS=quotas):
            seen, used, same = (os.path.join(d, n) for n in ("seen", "used.txt", "old.tsv"))
            for p, text in ((seen, ""), (used, "me/used\n"), (same, "source\tsha256\nold\t%s\n" % hashlib.sha256(b"seen bytes").hexdigest())):
                with open(p, "w", encoding="utf-8") as f:
                    f.write(text)
            out = os.path.join(d, "out")
            round4.run(out, seen, [used, same], Round3.scorer(calls))
            got = tables.read(os.path.join(out, "round4.tsv"))
            skipped = tables.read(os.path.join(out, "skipped.tsv"))
        self.assertEqual(sorted((r["group"], r["source"]) for r in got),
                         [("gguf", "g1"), ("joblib", "j1"), ("keras", "k1"), ("lookup", "b"), ("pickle", "a"), ("pickle", "b"),
                          ("template", "c"), ("torchscript", "ts1")],
                         "each kind to its quota; the first model is rank 0 and skipped; a torchscript model is read once")
        self.assertIn(("e", "same.pt", "counts as seen, which is not wanted here"), [tuple(r.values()) for r in skipped])


class Request(unittest.TestCase):
    """curl answers 56 over HTTP/2 for a file over the limit, for an HTTP error and for 429 alike."""

    def ask(self, *answers: tuple[int, str], url: str = "https://x/y"):
        given = [subprocess.CompletedProcess([], code, b"body", b"\n" + said.encode()) for code, said in answers]
        with mock.patch.object(fetch.subprocess, "run", side_effect=given) as run, mock.patch.object(fetch.time, "sleep") as sleep, \
                mock.patch.object(fetch, "PACE", mock.Mock()):
            got = fetch.request(url, "--max-filesize", "10")
        return got, run.call_count, [c.args[0] for c in sleep.call_args_list]

    def test_a_file_refused_while_another_is_answered_is_one_that_cannot_be_fetched(self):
        """The Hub answers 429 for one file's address for good (its redirect's query), with requests left."""
        busy, control, refused = (56, "429 0"), (0, ""), "https://huggingface.co/a/b/resolve/c/d.json"
        with mock.patch.object(fetch, "REFUSAL", 2):
            self.assertEqual(self.ask(busy, busy, control, url=refused), ((fetch.HTTP_ERROR, b""), 3, [60]))
            with mock.patch.object(fetch, "BUSY", 2), self.assertRaises(SystemExit):  # the control file is refused too
                self.ask(busy, busy, (56, ""), busy, (56, ""), url=refused)
            with mock.patch.object(fetch, "BUSY", 2), self.assertRaises(SystemExit):  # a listing is never given up
                self.ask(busy, busy, busy, url="https://huggingface.co/api/models?limit=1000")

    def test_the_reason_is_read_from_the_status_and_the_length(self):
        self.assertEqual(self.ask((0, "200 4")), ((0, b"body"), 1, []))
        self.assertEqual(self.ask((56, "200 11")), ((fetch.TOO_LARGE, b""), 1, []))
        self.assertEqual(self.ask((56, "404 9")), ((fetch.HTTP_ERROR, b""), 1, []))
        self.assertEqual(self.ask((63, "200 11")), ((63, b""), 1, []))

    def test_too_many_requests_is_waited_for_and_never_an_answer(self):
        self.assertEqual(self.ask((56, "429 0"), (22, "429"), (0, "200 4")), ((0, b"body"), 3, [60, 60]))
        with mock.patch.object(fetch, "BUSY", 1), self.assertRaises(SystemExit):
            self.ask((56, "429 0"), (56, "429 0"))

    def test_a_broken_transfer_is_asked_again(self):
        self.assertEqual(self.ask((56, "200 4"), (0, "200 4")), ((0, b"body"), 2, []))
        self.assertEqual(self.ask((56, "200 4"), (56, "200"), (56, "")), ((56, b""), 3, []))


def script_archive(tagged: bytes, member: str = "m/data.pkl") -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as z:
        for n in {"m/data.pkl", "m/constants.pkl", member} - {member}:
            z.writestr(n, b"\x80\x02).")
        z.writestr("m/code/__torch__/m.py", b"x = 1\n")
        z.writestr(member, tagged)
    return out.getvalue()


class Round5(unittest.TestCase):
    TAG = b"ctorch.jit._pickle\nrestore_type_tag\n"

    def test_the_type_strings_are_read_without_loading(self):
        def text(s):
            return b"X" + struct.pack("<I", len(s)) + s
        one = self.TAG + b"(]q\x00(K\x01K\x02e" + text(b"List[int]") + b"q\x01tR"
        again = b"q\x03" + self.TAG + b"(]h\x01tR\x86"  # the text from the memo, as torch writes a repeated one
        self.assertEqual(round5.calls(b"\x80\x02" + one + again + b"."), ["List[int]", "List[int]"])
        nested = self.TAG + b"(](" + self.TAG + b"(]" + text(b"List[str]") + b"tRe" + text(b"List[List[str]]") + b"tR"
        self.assertEqual(round5.calls(b"\x80\x02" + nested + b"."), ["List[str]", "List[List[str]]"])
        self.assertEqual(round5.calls(self.TAG + b"(]K\x01tR."), [None])
        self.assertEqual(round5.calls(b"cos\nsystem\n(X\x01\x00\x00\x00atR."), [])
        with self.assertRaises(ValueError):
            round5.calls(b"\x80\x02tR.")

    def test_tags_name_what_the_grammar_refuses_and_another_member(self):
        def body(s):
            return b"\x80\x02" + self.TAG + b"(]X" + struct.pack("<I", len(s)) + s + b"tR."
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "m.pt")
            for text, member, refused, elsewhere in ((b"List[str]", "m/data.pkl", [], []), (b"List[Future[int]]", "m/data.pkl", ["List[Future[int]]"], []),
                                                     (b"List[str]", "m/extra/x.pkl", [], ["m/extra/x.pkl"])):
                with open(path, "wb") as f:
                    f.write(script_archive(body(text), member))
                got = round5.tags(path)
                self.assertEqual((got["types"], got["refused"], got["elsewhere"], got["unread"]),
                                 ({member: {text.decode(): 1}}, refused, elsewhere, []))

    def test_two_strata_in_order(self):
        def model(i, *files):
            return {"id": i, "sha": "s", "siblings": [{"rfilename": f} for f in files]}
        script, plain = archive("m/constants.pkl", "m/code/a.py"), archive("m/data.pkl")
        table = "{% set t = {'a': 1} %}{{ t[k] }}"
        listings = {
            "": [model("first", "a.pt"), model("n1", "a.joblib", "chat_template.jinja"), model("n2", "bad.pt"), model("old", "a.pt"),
                 model("n3", "a.pt"), model("q0", "a.joblib"), model("q1", "a.pt", "chat_template.jinja"), model("q2", "m.onnx"),
                 model("n1b", "m.onnx"), model("beyond", "a.pt")],
            "&filter=torchscript": [model("n2", "b.pt"), model("t1", "a.pt")], "&filter=joblib": [model("j0", "a.joblib"), model("j1", "a.joblib")],
            "&filter=sklearn": [], "&filter=keras": [model("k1", "m.h5")], "&filter=tf-keras": [],
            "&filter=gguf": [model("g0", "m.gguf"), model("g1", "m.gguf"), model("g2", "m.gguf"), model("g3", "m.gguf")]}
        bodies = {"n1": b"n1", "n2": script, "old": b"old bytes", "n3": plain, "q0": b"q0", "q1": b"q1", "q2": b"q2", "n1b": b"n1b", "t1": script,
                  "j0": b"n1", "j1": b"j1", "k1": b"k1"}

        def request(url, *args, timeout=0):
            repo, name = url.split("/")[3], url.rsplit("/", 1)[1]
            if name.endswith(".gguf"):
                return 0, gguf("<", ("tokenizer.chat_template", text_value("<", "{{ %s }}" % repo)))
            if name.endswith(".jinja"):
                return 0, ((table if repo == "q1" else "") + "{{ %s }}" % repo).encode()
            return 0, bodies[repo]

        def flags(manifest, to):
            rows = tables.read(manifest)
            calls.append([r["group"] for r in rows])
            with open(to, "w", encoding="utf-8") as f:
                print(*tables.FIELDS, "cigua", "modelaudit", sep="\t", file=f)
                for r in rows:
                    print(*r.values(), "clean", "flagged" if r["path"].endswith(("gguf", "onnx")) else "clean", sep="\t", file=f)
            open(to + ".raw.jsonl", "w", encoding="utf-8").close()

        def stops(manifest, to):
            raise SystemExit("stopped")

        for stop in (False, True):
            calls: list = []
            with self.subTest(stop=stop), tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()), \
                    mock.patch.object(round3.shutil, "disk_usage", lambda p: mock.Mock(free=1 << 40)), \
                    mock.patch.object(fetch, "listing", lambda pages, query="": iter(listings[query])), \
                    mock.patch.object(fetch, "request", request), \
                    mock.patch.multiple(round5, START=1, STOP=9, GGUF_RANKS={"natural": (1, 2), "quota": (2, 3)},
                                        NATURAL={"pickle": 3, "format": 1, "template": 1, "gguf": 5}, NATURAL_ARGS=1,
                                        QUOTA={k: 1 for k in round5.QUOTA}):
                seen, used, same = (os.path.join(d, n) for n in ("seen", "used.txt", "old.tsv"))
                for p, text in ((seen, ""), (used, "me/used\n"), (same, "source\tsha256\nx\t%s\n" % hashlib.sha256(b"old bytes").hexdigest())):
                    with open(p, "w", encoding="utf-8") as f:
                        f.write(text)
                out = os.path.join(d, "out")
                if stop:
                    with self.assertRaises(SystemExit):
                        round5.run(out, seen, [used, same], stops)
                round5.run(out, seen, [used, same], flags, resume=stop)
                got = {k: [(r["group"], r["source"]) for r in tables.read(os.path.join(out, f"safe-{k}.tsv"))] for k in ("natural", "quota")}
                skipped = [tuple(r.values()) for r in tables.read(os.path.join(out, "skipped.tsv"))]
                on_disk = sorted((g, r["source"]) for r in tables.read(os.path.join(out, "round5.tsv")) for g in [r["group"]]
                                 if os.path.isdir(os.path.join(out, g, r["dir"])))
                ranks = tables.read(os.path.join(out, "ranks.tsv"))
                with open(os.path.join(out, "gguf-templates.jsonl"), encoding="utf-8") as f:
                    cut = [json.loads(line) for line in f]
            self.assertEqual(sorted(got["natural"]), [("format", "q2"), ("gguf", "g1"), ("joblib", "n1"), ("pickle", "n3"), ("template", "n1"),
                                                      ("torchscript", "n2")], "kinds by the bytes, no quota for any; the old bytes left out")
            self.assertEqual({k for k, _ in got["quota"]}, {"format", "gguf", "joblib", "keras", "pickle", "template"},
                             "t1 holds the bytes of n2, a file of the first stratum")
            self.assertEqual(dict((k, r) for k, r in got["quota"]), {"format": "n1b", "gguf": "g2", "joblib": "j1", "keras": "k1", "pickle": "q1", "template": "q1"},
                             "after the last candidate of each kind; no repository of the first stratum; j0 holds the bytes of n1")
            self.assertIn(("old", "a.pt", "counts as seen, which is not wanted here"), skipped)
            self.assertIn(("q0", "a.joblib", "counts as joblib, which is not wanted here"), skipped)
            self.assertIn(("t1", "a.pt", "counts as seen, which is not wanted here"), skipped)
            self.assertEqual(on_disk, [("natural-format", "q2"), ("natural-torchscript", "n2"), ("quota-format", "n1b")])
            self.assertEqual([(c["source"], c["templates"]) for c in cut], [("g1", ["{{ g1 }}"]), ("g2", ["{{ g2 }}"])])
            self.assertTrue(all(len({g.partition("-")[0] for g in c}) == 1 for c in calls), "the strata share no batch")
            self.assertIn(("general", "2", "n1"), [tuple(r.values()) for r in ranks])

    def test_tables_keep_the_strata_apart_and_pool_the_earlier_rounds(self):
        head = "\t".join([*tables.FIELDS, "cigua"])

        def row(group, n, answer):
            return "\t".join([group, str(n), f"me/{group}{n}", "s", "a.pt", "1", f"{n:064x}", "", "yes", answer])
        with tempfile.TemporaryDirectory() as d:
            paths = [os.path.join(d, n) for n in ("now.tsv", "seen", "r2.tsv", "r3.tsv")]
            for p, lines in zip(paths, ([head, row("natural-pickle", 1, "flagged"), row("natural-joblib", 2, "clean"), row("quota-joblib", 3, "flagged")],
                                        [], [head, row("pickle", 4, "flagged")], [head, row("pickle", 5, "clean")])):
                with open(p, "w", encoding="utf-8") as f:
                    f.write("\n".join(lines) + "\n")
            with contextlib.redirect_stdout(io.StringIO()) as out:
                round5.report(paths[0], [paths[1]], [[paths[2]], [paths[3]]])
        natural, _, quota = out.getvalue().partition("# The quota stratum")
        self.assertIn("HEADLINE. Safe files: 2", natural)
        self.assertIn("All files, pooled: cigua 1 of 2 then, 1 of 2 now", natural)
        self.assertIn("HEADLINE. Safe files: 1", quota)


class Round6(unittest.TestCase):
    KD = b"\x80\x04" + round6.short("sklearn.neighbors._kd_tree") + b"\x94" + round6.short("newObj") + b"\x94\x93\x94."

    @staticmethod
    def score(flag: dict, medium: tuple = ()):
        """A score.py with a cigua and a modelaudit column: flag maps a repository to the tools that flag it."""
        def score(manifest: str, table: str) -> None:
            rows = tables.read(manifest)
            with open(table, "w", encoding="utf-8") as f, open(table + ".raw.jsonl", "w", encoding="utf-8") as raw:
                print(*tables.FIELDS, "cigua", "modelaudit", sep="\t", file=f)
                for r in rows:
                    got = {t: "flagged" if t in flag.get(r["source"], ()) else "clean" for t in ("cigua", "modelaudit")}
                    print(*r.values(), *got.values(), sep="\t", file=f)
                    said = {"cigua": "tokenizer chat template is not valid Jinja, so" if r["source"] in medium else "", "modelaudit": "{}"}
                    for t in got:
                        print(json.dumps({"tool": t, "group": r["group"], "dir": r["dir"], "out": said[t]}), file=raw)
        return score

    def test_a_template_the_reader_cannot_follow_is_not_one_that_jinja_refuses(self):
        """Both of Cigua's messages say "not valid Jinja"; only the medium one says that Jinja refuses the template."""
        refused = lambda said: any(m in said for m in round6.REFUSED)  # noqa: E731
        self.assertFalse(refused("chat template file " + scanner.TEMPLATE_UNSURE))
        self.assertTrue(refused("tokenizer chat template " + scanner.TEMPLATE_REFUSED))
        self.assertTrue(refused("__metadata__ 'k' holds template code that is not valid Jinja"))

    def test_a_function_is_found_by_its_name_in_the_bytes(self):
        kd = "sklearn.neighbors._kd_tree.newObj"
        self.assertEqual(set(round6.FUNCTIONS), set(scanner.SAFE_FUNCTIONS) | set(scanner.NEWOBJ_FUNCTIONS))
        self.assertEqual(round6.functions(self.KD), [kd])
        self.assertEqual(round6.functions(b"\x80\x03csklearn.neighbors._kd_tree\nnewObj\nq\x00."), [kd])
        for packed in (zlib.compress(self.KD), gzip.compress(self.KD), bz2.compress(self.KD), lzma.compress(self.KD)):
            self.assertEqual(round6.functions(packed), [kd])
        memo = b"\x80\x04" + round6.short("newObj") + b"\x94" + round6.short("sklearn.neighbors._kd_tree") + b"\x94h\x00\x93."
        self.assertEqual(round6.functions(memo), [kd])
        other = b"\x80\x04" + round6.short("sklearn.neighbors._kd_tree") + b"\x94" + round6.short("KDTree") + b"\x94\x93."
        self.assertEqual(round6.functions(other), [])
        self.assertEqual(round6.functions(b"\x80\x04" + round6.short("numpy") + b"\x94" + round6.short("mean") + b"\x94."), [], "a text is no import")

    def test_the_imports_that_run_code_are_told(self):
        body = b"\x80\x04" + round6.short("os") + b"\x94" + round6.short("system") + b"\x94\x93" + round6.short("collections") + round6.short("OrderedDict") + b"\x93."
        self.assertEqual(round6.runs(round6.imports(body)), ["os.system"])
        self.assertEqual(round6.runs(round6.imports(b"\x80\x02cjoblib.numpy_pickle\nNumpyArrayWrapper\n\xff\xffcbuiltins\neval\n.")), ["builtins.eval"], "past an array")
        self.assertEqual(round6.runs(["osmium.x", "None.system", "sklearn.svm._classes.SVC", "builtins.set"]), ["None.system"])

    def world(self, d: str):
        """Listings and files of four lists, and what the Hub says of them."""
        def model(i, *files):
            return {"id": i, "sha": "s", "siblings": [{"rfilename": f} for f in files]}
        script = script_archive(b"\x80\x02).")
        listings = {"": [model("o/rank0", "a.pt"), model("n/1", "a.pt"), model("n/2", "chat_template.jinja"), model("t/0", "big.pt"), model("n/3", "a.pt")],
                    "&filter=gguf": [], "&filter=torchscript": [model("t/0", "big.pt"), model("t/1", "a.pt", "b.pt"), model("t/2", "a.pt"), model("n/1", "a.pt")],
                    "&filter=joblib": [model("k/%d" % i, "a.joblib") for i in range(4)] + [model("p/1", "a.joblib")],
                    "&filter=sklearn": [model("k/1", "a.joblib"), model("z/1", "a.joblib")]}
        bodies = {"n/1": b"\x80\x02}.", "n/2": b"{{ $x }}", "n/3": b"\x80\x02).", "t/0": None, "t/1": script, "t/2": archive("m/data.pkl"),
                  "p/1": b"\x80\x04.", "z/1": self.KD + b"z", **{"k/%d" % i: self.KD + bytes([i]) for i in range(4)}}
        asked: list = []

        def request(url, *args, timeout=0):
            repo = "/".join(url.split("/")[3:5])
            asked.append((repo, args[0]))
            if bodies[repo] is None:
                return fetch.TOO_LARGE, b""
            return 0, bodies[repo]

        def files(repo, revision, paths):
            name = repo.removeprefix("models/")
            size = round6.SCRIPT_MAX + 1 if bodies[name] is None and big[0] else len(bodies[name] or script)
            return {paths[0]: {"path": paths[0], "size": size}}

        big = [True]
        patches = (mock.patch.object(fetch, "listing", lambda pages, query="": iter(listings[query])), mock.patch.object(fetch, "request", request),
                   mock.patch.object(hf_status, "files", files), mock.patch.multiple(round6, START=1, STOP=9, PER_PUBLISHER=2),
                   mock.patch.object(round3.shutil, "disk_usage", lambda p: mock.Mock(free=free[0])))
        free = [1 << 40]
        seen, used = os.path.join(d, "seen"), os.path.join(d, "used.txt")
        for p in (seen, used):
            with open(p, "w", encoding="utf-8") as f:
                f.write("me/used\n")
        return patches, asked, free, seen, used

    def test_three_strata_and_what_stays_for_reading(self):
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()):
            patches, asked, _, seen, used = self.world(d)
            out = os.path.join(d, "out")
            with contextlib.ExitStack() as stack:
                for p in patches:
                    stack.enter_context(p)
                round6.run(out, seen, [used], self.score({"n/1": ["cigua"], "k/0": ["modelaudit"], "t/1": ["cigua"]}, ("n/2",)))
            rows = tables.read(os.path.join(out, "round6.tsv"))
            self.assertEqual([(r["group"], r["source"], r["path"]) for r in rows],
                             [("natural-pickle", "n/1", "a.pt"), ("natural-template", "n/2", "chat_template.jinja"), ("natural-pickle", "n/3", "a.pt"),
                              ("torchscript-torchscript", "t/1", "a.pt"), ("sklearn-functions", "k/0", "a.joblib"), ("sklearn-functions", "k/1", "a.joblib"),
                              ("sklearn-functions", "z/1", "a.joblib")], "two files of a publisher; b.pt has the bytes of a.pt")
            skipped = {(r["source"], r["path"], r["reason"]) for r in tables.read(os.path.join(out, "skipped.tsv"))}
            self.assertIn(("t/0", "big.pt", "too large"), skipped, "in the natural draw")
            self.assertIn(("t/0", "big.pt", f"too large: {round6.SCRIPT_MAX + 1}"), skipped, "and asked again among the archives")
            self.assertIn(("t/2", "a.pt", "not a TorchScript archive"), skipped)
            self.assertEqual([a for r, a in asked if r == "t/2"], ["-r"], "what is no archive is not fetched whole")
            read = {r["source"]: r["answer"] for r in tables.read(os.path.join(out, "sklearn-read.tsv"))}
            self.assertEqual((read["k/2"], read["p/1"]), ("publisher has enough", "names none"))
            with open(os.path.join(out, "readings.jsonl"), encoding="utf-8") as f:
                readings = {r["source"]: r for r in map(json.loads, f)}
            self.assertEqual({k: r["why"][:1] for k, r in readings.items() if k != "k/0"}, {"n/1": ["flagged"], "n/2": ["refused"], "t/1": ["flagged"]})
            self.assertEqual(readings["n/2"]["templates"], ["{{ $x }}"])
            self.assertEqual(readings["t/1"]["archive"]["members"]["skipped"], ["m/code/__torch__/m.py"])
            here = {r["source"] for r in rows if os.path.isdir(os.path.join(out, r["group"], r["dir"]))}
            self.assertEqual(here - {"k/0"}, {"n/1", "n/2"}, "a flagged file and a refused template; of an archive the pickles only")
            self.assertEqual(sorted(n for n in os.listdir(out) if n.startswith("safe")), ["safe-natural.tsv", "safe-sklearn.tsv", "safe-torchscript.tsv"])
            self.assertEqual(len(os.listdir(os.path.join(out + ".pickles", "torchscript-torchscript-00003"))), 2)
            with contextlib.redirect_stdout(io.StringIO()) as said:
                round6.held(out)
            self.assertIn("B685: of 1 archives, those that call restore_type_tag where torch reads it: 0 files of 0 publishers, TOO FEW", said.getvalue())
            self.assertIn("B689: files that name one of the 12 functions: 3 files of 2 publishers, TOO FEW", said.getvalue())
            self.assertIn("  3 sklearn.neighbors._kd_tree.newObj\n", said.getvalue())
            self.assertIn("flagged, its cause to be read: t/1 a.pt", said.getvalue())
            with contextlib.redirect_stdout(io.StringIO()) as said:
                round6.report(os.path.join(out, "round6.tsv"), [used], [])
            self.assertIn("HEADLINE. Safe files: 3", said.getvalue())
            self.assertIn("| cigua | all | 3 | 3 | 0 | 0 | 0 | 1 of 3 |", said.getvalue())

    def test_round_7_goes_on_where_round_6_stopped(self):
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()):
            patches, asked, _, seen, used = self.world(d)
            out, read = os.path.join(d, "out"), os.path.join(d, "read.tsv")
            with open(read, "w", encoding="utf-8") as f:
                f.write("source\tpath\tbytes\tanswer\tfunctions\nk/0\ta.joblib\t1\tnames none\t\n")
            score = self.score({"n/3": ["cigua"]}, ())
            with contextlib.ExitStack() as stack:
                for p in patches:
                    stack.enter_context(p)
                stack.enter_context(mock.patch.multiple(round6, listed=round6.listed, **{k: getattr(round6, k) for k in round7.SETTINGS}))
                stack.enter_context(mock.patch.multiple(round5, NATURAL=round5.NATURAL, NATURAL_ARGS=round5.NATURAL_ARGS))
                stack.enter_context(mock.patch.multiple(round7, START=2, STOP=9))
                stack.enter_context(mock.patch.object(round3, "scorer", lambda out, options: score))
                stack.enter_context(mock.patch.object(sys, "argv", ["round7.py", "run", out, seen, read, used, "--", "--cigua", "x"]))
                self.assertEqual(round7.main(), 0)
            rows = tables.read(os.path.join(out, "round7.tsv"))
            self.assertEqual([(r["group"], r["source"]) for r in rows],
                             [("natural-template", "n/2"), ("natural-pickle", "n/3"), ("sklearn-functions", "k/1"), ("sklearn-functions", "k/2"),
                              ("sklearn-functions", "z/1")], "rank 1 and 2, the archives and what round 6 read are left out")
            self.assertNotIn("k/0", {r for r, _ in asked})

    def test_round_8_draws_the_natural_stratum_only(self):
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()):
            patches, asked, _, seen, used = self.world(d)
            out = os.path.join(d, "out")
            score = self.score({"n/3": ["cigua"]}, ())
            with contextlib.ExitStack() as stack:
                for p in patches:
                    stack.enter_context(p)
                stack.enter_context(mock.patch.multiple(round6, **{k: getattr(round6, k) for k in round8.SETTINGS}))
                stack.enter_context(mock.patch.multiple(round5, NATURAL=round5.NATURAL, NATURAL_ARGS=round5.NATURAL_ARGS))
                stack.enter_context(mock.patch.multiple(round8, START=2, STOP=9))
                stack.enter_context(mock.patch.object(round3, "scorer", lambda out, options: score))
                stack.enter_context(mock.patch.object(sys, "argv", ["round8.py", "run", out, seen, used, "--", "--cigua", "x"]))
                self.assertEqual(round8.main(), 0)
            rows = tables.read(os.path.join(out, "round8.tsv"))
            self.assertEqual([(r["group"], r["source"]) for r in rows], [("natural-template", "n/2"), ("natural-pickle", "n/3")])
            self.assertFalse({"k/0", "k/1", "t/1"} & {r for r, _ in asked}, "no list of scikit-learn files or archives")

    def test_round_8_says_whether_the_fix_was_exercised(self):
        named = '{"evidence":"typing.Any"}'
        cases = {  # publisher -> what the old and the new scanner print
            "held": ({"a/1": (named, ""), "b/1": (named, ""), "c/1": (named, ""), "d/1": ("", "")}, "3 files of 3 publishers", ": HELD"),
            "one publisher": ({"a/1": (named, ""), "a/2": (named, ""), "a/3": (named, "")}, "3 files of 1 publishers", "NOT MEASURED"),
            "still flagged": ({"a/1": (named, named)}, "1 files of 1 publishers", "NOT HELD"),
        }
        for what, (sources, count, verdict) in cases.items():
            with tempfile.TemporaryDirectory() as d:
                with open(os.path.join(d, "round8.tsv"), "w", encoding="utf-8") as f, \
                        open(os.path.join(d, "round8.tsv.raw.jsonl"), "w", encoding="utf-8") as raw:
                    print("group", "dir", "source", "path", "sha256", sep="\t", file=f)
                    for i, (source, (old, new)) in enumerate(sources.items()):
                        print("natural-pickle", i, "model/" + source, "x.bin", f"{i:064x}", sep="\t", file=f)
                        for tool, text in (("cigua-r7", old), ("cigua", new)):
                            print(json.dumps({"tool": tool, "group": "natural-pickle", "dir": str(i), "out": text}), file=raw)
                with contextlib.redirect_stdout(io.StringIO()) as said:
                    round8.held(d)
                self.assertIn(count, said.getvalue(), what)
                self.assertIn(verdict, said.getvalue(), what)

    def test_round_9_draws_the_natural_stratum_from_its_own_ranks(self):
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()):
            patches, asked, _, seen, used = self.world(d)
            out = os.path.join(d, "out")
            score = self.score({"n/3": ["cigua"]}, ())
            with contextlib.ExitStack() as stack:
                for p in patches:
                    stack.enter_context(p)
                stack.enter_context(mock.patch.multiple(round6, **{k: getattr(round6, k) for k in round9.SETTINGS}))
                stack.enter_context(mock.patch.multiple(round5, NATURAL=round5.NATURAL, NATURAL_ARGS=round5.NATURAL_ARGS))
                stack.enter_context(mock.patch.multiple(round8, **{k: getattr(round8, k) for k in ("START", "STOP", "GGUF_START", "GGUF_STOP")}))
                stack.enter_context(mock.patch.multiple(round9, START=2, STOP=9))
                stack.enter_context(mock.patch.object(round3, "scorer", lambda out, options: score))
                stack.enter_context(mock.patch.object(sys, "argv", ["round9.py", "run", out, seen, used, "--", "--cigua", "x"]))
                self.assertEqual(round9.main(), 0)
            rows = tables.read(os.path.join(out, "round9.tsv"))
            self.assertEqual([(r["group"], r["source"]) for r in rows], [("natural-template", "n/2"), ("natural-pickle", "n/3")])
        self.assertEqual((round9.START, round9.GGUF_START), (308_885, round8.GGUF_STOP), "it begins where round 8 ended")

    def test_round_9_lists_the_templates_the_change_is_about(self):
        cannot = '{"evidence":"builds an attribute name from its own text ' + round9.MARK + '"}'
        scanner = os.path.join(os.path.dirname(os.path.abspath(round9.__file__)), "../../../plugins/pickle-scanner/scanner.py")
        with open(scanner, encoding="utf-8") as f:
            self.assertIn(round9.MARK, f.read())
        cases = {  # source -> what the old and the new scanner print
            "three": ({"a/1": (cannot, ""), "b/1": (cannot, ""), "c/1": (cannot, cannot), "d/1": ("", "")},
                      ["not followed by cigua-r8: 3 files of 3 publishers\n", "passes: model/a/1", "still reported: model/c/1"]),
            "one publisher": ({"a/1": (cannot, ""), "a/2": (cannot, ""), "a/3": (cannot, "")}, ["3 files of 1 publishers: NOT MEASURED"]),
            "a new one": ({"a/1": ("", cannot)}, ["not followed by this scanner alone: 1 files of 1 publishers\n  still reported: model/a/1"]),
        }
        for what, (sources, wanted) in cases.items():
            with self.subTest(what), tempfile.TemporaryDirectory() as d:
                with open(os.path.join(d, "round9.tsv"), "w", encoding="utf-8") as f, \
                        open(os.path.join(d, "round9.tsv.raw.jsonl"), "w", encoding="utf-8") as raw:
                    print("group", "dir", "source", "path", "sha256", sep="\t", file=f)
                    for i, (source, (old, new)) in enumerate(sources.items()):
                        print("natural-template", i, "model/" + source, "chat_template.jinja", f"{i:064x}", sep="\t", file=f)
                        for tool, text in (("cigua-r8", old), ("cigua", new)):
                            print(json.dumps({"tool": tool, "group": "natural-template", "dir": str(i), "out": text}), file=raw)
                with contextlib.redirect_stdout(io.StringIO()) as said:
                    round9.held(d)
                for text in wanted:
                    self.assertIn(text, said.getvalue())

    def test_it_stops_before_the_disk_is_full_and_goes_on(self):
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()):
            patches, asked, free, seen, used = self.world(d)
            out = os.path.join(d, "out")
            score = self.score({"n/1": ["cigua"], "t/1": ["cigua"]})

            def fills(manifest, table):
                score(manifest, table)
                free[0] = round6.FREE - 1

            with contextlib.ExitStack() as stack:
                for p in patches:
                    stack.enter_context(p)
                with self.assertRaises(SystemExit):
                    round6.run(out, seen, [used], fills)
                before = len(asked)
                with self.assertRaises(SystemExit):
                    round6.run(out, seen, [used], score, resume=True)
                self.assertEqual(len(asked), before, "nothing is fetched while the disk is full")
                free[0] = 1 << 40
                with mock.patch.object(round6.Batches, "keep", side_effect=SystemExit("stopped")), self.assertRaises(SystemExit):
                    round6.run(out, seen, [used], score, resume=True)
                round6.run(out, seen, [used], score, resume=True)
            rows = tables.read(os.path.join(out, "round6.tsv"))
            self.assertEqual([r["source"] for r in rows], ["n/1", "n/2", "n/3", "t/1", "k/0", "k/1", "z/1"])
            self.assertEqual([r["answer"] for r in tables.read(os.path.join(out, "sklearn-read.tsv"))].count("kept"), 3)
            self.assertEqual(len(os.listdir(out + ".pickles")), 1, "the pickles outlive --resume")
            with open(os.path.join(out, "readings.jsonl"), encoding="utf-8") as f:
                self.assertEqual(len(f.read().splitlines()), 2, "each file is read once")

    def test_a_malicious_repository_is_fetched_checked_scored_and_deleted(self):
        def tar(name, body):
            out = io.BytesIO()
            with tarfile.open(fileobj=out, mode="w:gz") as t:
                info = tarfile.TarInfo(name)
                info.size = len(body)
                t.addfile(info, io.BytesIO(body))
            return out.getvalue()
        packed = io.BytesIO()
        with zipfile.ZipFile(packed, "w", zipfile.ZIP_DEFLATED) as z:
            for repo in ("a/caught", "a/missed", "a/small", "a/used"):
                z.writestr(f"malhug_result/model/{repo}/x.tar.gz", tar(repo.split("/")[1] + "/w.bin", repo.encode()) + b"\0" * (0 if "small" in repo else 4000))
        whole = packed.getvalue()

        def curl(cmd, check=False):
            first, last = map(int, cmd[cmd.index("-r") + 1].split("-"))
            with open(cmd[cmd.index("-o") + 1], "wb") as f:
                f.write(whole[first:last + 1])
            return subprocess.CompletedProcess(cmd, 0)

        labels = {f"model/a/{n}": {"w.bin"} for n in ("caught", "missed", "small", "used")}
        with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()) as said, \
                mock.patch.multiple(fetch, MALHUG_SIZE=len(whole), MAX_REPO=2000, curl=lambda *a, **k: whole, labels=lambda: labels), \
                mock.patch.object(round3.shutil, "disk_usage", lambda p: mock.Mock(free=1 << 40)), \
                mock.patch.object(round3.subprocess, "run", return_value=mock.Mock(stdout="")), mock.patch.object(round6, "subprocess", mock.Mock(run=curl)):
            hashes, repositories, out = (os.path.join(d, n) for n in ("h", "r", "out"))
            for p, text in ((hashes, ""), (repositories, "a/used\n")):
                with open(p, "w", encoding="utf-8") as f:
                    f.write(text)
            score = self.score({"model/a/caught": ["cigua"], "model/a/small": ["cigua"]})
            round6.malicious(out, hashes, repositories, score)
            table = os.path.join(out, "malicious.tsv")
            self.assertEqual([(r["source"], r["named"], r["cigua"]) for r in tables.read(table)],
                             [("model/a/caught", "yes", "flagged"), ("model/a/missed", "yes", "clean")], "over the limit, and not used before")
            self.assertEqual(os.listdir(os.path.join(out, "malicious")), ["00001"], "a miss stays for reading")
            self.assertFalse(os.path.exists(os.path.join(out, "archive")))
            round6.malicious_report(table, hashes, repositories)
            self.assertIn("Malicious model repositories, by the files the study names: 2", said.getvalue())
            first = os.path.join(d, "first.tsv")
            with open(first, "w", encoding="utf-8") as f:
                print(*tables.FIELDS, "cigua", "modelscan", sep="\t", file=f)
                for repo, sha in (("caught", hashlib.sha256(b"a/caught").hexdigest()), ("small", "0" * 64), ("used", "1" * 64)):
                    print("malicious", "0", f"model/a/{repo}", "s", "w.bin", 1, sha, "yes", "yes", "flagged", "flagged", sep="\t", file=f)
            round6.malicious(out + "2", hashes, repositories, score, known=first)
            round6.malicious_report(os.path.join(out + "2", "malicious.tsv"), hashes, repositories, first)
            self.assertIn("round 1: cigua 2 of 2, modelscan 2; now cigua 2", said.getvalue())
            self.assertIn("or gone: [('model/a/small', 'w.bin')]", said.getvalue())
            whole = whole[:120] + b"\xff\xff" + whole[122:]
            with mock.patch.object(round6.time, "sleep"), self.assertRaises(SystemExit):
                round6.malicious(out + "3", hashes, repositories, score)

    def test_files_read_are_counted_apart_from_errors(self):
        rows = [{"group": k, "cigua": a, "sha256": ""} for k, a in (("pickle", "flagged"), ("pickle", "unread"), ("gguf", "error"), ("gguf", "not supported"))]
        with mock.patch.object(round3, "tools", lambda r: ["cigua"]), contextlib.redirect_stdout(io.StringIO()) as out:
            round6.files_read(rows, "x")
        self.assertIn("| cigua | all | 4 | 1 | 1 | 1 | 1 | 2 of 4 | 1 of 1,", out.getvalue())
        self.assertIn("| cigua | gguf | 2 | 0 | 1 | 0 | 1 | 0 of 2 | 0 of 0 |", out.getvalue())


class HFStatus(unittest.TestCase):
    ROW = {"group": "pickle", "dir": "00000", "source": "me/m", "revision": "a" * 40, "path": "x.bin", "sha256": "s"}

    def test_a_verdict_is_about_the_same_file_only(self):
        listed = {"securityRepoStatus": {"scansDone": True, "filesWithIssues": [
            {"path": "x.bin", "level": "unsafe"}, {"path": "y.bin", "level": "caution"}]}}
        same, other = {"oid": "1"}, {"oid": "2"}
        cases = [
            (self.ROW, None, same, same, None, ("gone", "gone")),
            (self.ROW, {"securityRepoStatus": None}, same, same, None, ("not scanned", "not scanned")),
            (self.ROW, {"securityRepoStatus": {"scansDone": False}}, same, same, None, ("not scanned", "not scanned")),
            (self.ROW, listed, same, same, None, ("flagged", "flagged")),
            ({**self.ROW, "path": "y.bin"}, listed, same, same, None, ("caution", "flagged")),
            ({**self.ROW, "path": "z.bin"}, listed, same, same, None, ("clean", "clean")),
            (self.ROW, listed, same, other, None, ("changed", "changed")),
            (self.ROW, listed, None, same, None, ("changed", "changed")),
            (self.ROW, listed, same, None, None, ("changed", "changed")),
        ]
        archive = {**self.ROW, "revision": "zenodo:1", "sha256": "abc"}
        cases += [
            (archive, listed, {"oid": "p", "lfs": {"oid": "abc"}}, None, None, ("flagged", "flagged")),
            (archive, listed, {"oid": "p", "lfs": {"oid": "abd"}}, None, None, ("changed", "changed")),
            (archive, listed, {"oid": hf_status.blob(b"bytes")}, None, b"bytes", ("flagged", "flagged")),
            (archive, listed, {"oid": hf_status.blob(b"bytes")}, None, b"other", ("changed", "changed")),
            (archive, listed, {"oid": hf_status.blob(b"bytes")}, None, None, ("changed", "changed")),
        ]
        for row, info, now, then, data, want in cases:
            with self.subTest(row=row["path"], info=info, now=now, then=then, data=data):
                self.assertEqual(hf_status.verdict(row, info, now, then, data), want)

    def test_blob_is_the_git_object_id(self):
        self.assertEqual(hf_status.blob(b"hello\n"), "ce013625030ba8dba906f756967f9e9ca394464a")

    def test_repository(self):
        self.assertEqual([hf_status.repository(s) for s in ("model/a/b", "dataset/a/b", "a/b")],
                         ["models/a/b", "datasets/a/b", "models/a/b"])

    def test_add_asks_each_repository_once_and_keeps_the_rows(self):
        rev, old = "b" * 40, "a" * 40
        answers = {
            f"{hf_status.API}/models/me/m?securityStatus=true":
                (200, b'{"sha": "%s", "securityRepoStatus": {"scansDone": true, "filesWithIssues": [{"path": "x.bin", "level": "unsafe"}]}}' % rev.encode()),
            f"{hf_status.API}/models/me/m/paths-info/{rev}": (200, b'[{"type": "file", "path": "x.bin", "oid": "1"}]'),
            f"{hf_status.API}/models/me/m/paths-info/{old}": (200, b'[{"type": "file", "path": "x.bin", "oid": "1"}]'),
            f"{hf_status.API}/models/gone/m?securityStatus=true": (404, b"{}"),
        }
        asked = []

        def call(url, *args):
            asked.append(url)
            return answers[url]

        with tempfile.TemporaryDirectory() as d:
            table = os.path.join(d, "t.tsv")
            with open(table, "w", encoding="utf-8") as f:
                print("group", "dir", "source", "revision", "path", "bytes", "sha256", "cigua", sep="\t", file=f)
                print("pickle", "00000", "me/m", "a" * 40, "x.bin", "1", "s", "flagged", sep="\t", file=f)
                print("pickle", "00001", "me/m", "a" * 40, "x.bin", "1", "s", "flagged", sep="\t", file=f)
                print("pickle", "00002", "gone/m", "a" * 40, "x.bin", "1", "s", "clean", sep="\t", file=f)
            out, err = io.StringIO(), io.StringIO()
            with mock.patch.object(hf_status, "call", call), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                hf_status.add(table, None)
            lines = out.getvalue().splitlines()
            self.assertEqual(lines[0].split("\t")[-3:], ["cigua", "hf", "hf-any"])
            self.assertEqual([line.split("\t")[-2] for line in lines[1:]], ["flagged", "flagged", "gone"])
            self.assertEqual(len(asked), len(set(asked)))
            with open(os.path.join(d, "hf.tsv"), "w", encoding="utf-8") as f:
                f.write(out.getvalue())
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                hf_status.keep_same(os.path.join(d, "hf.tsv"))
            self.assertEqual([line.split("\t")[1] for line in out.getvalue().splitlines()], ["dir", "00000", "00001"])
            with open(table, "w", encoding="utf-8") as f:
                print("group", "dir", "source", "revision", "path", "bytes", "sha256", "cigua", sep="\t", file=f)
                print("pickle", "00000", "me/m", rev, "x.bin", "1", "s", "flagged", sep="\t", file=f)
            asked.clear()
            out = io.StringIO()
            with mock.patch.object(hf_status, "call", call), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                hf_status.add(table, None)
            self.assertEqual(out.getvalue().splitlines()[1].split("\t")[-2:], ["flagged", "flagged"])
            self.assertEqual(asked, [f"{hf_status.API}/models/me/m?securityStatus=true"])

    def run_add(self, answers: dict, rows: list[list[str]], files_dir: str | None = None) -> list[str]:
        """The hf column that add writes for rows, with the Hub's answers made up."""
        with tempfile.TemporaryDirectory() as d:
            table = os.path.join(d, "t.tsv")
            with open(table, "w", encoding="utf-8") as f:
                print("group", "dir", "source", "revision", "path", "bytes", "sha256", "cigua", sep="\t", file=f)
                for row in rows:
                    print(*row, sep="\t", file=f)
            out = io.StringIO()
            with mock.patch.object(hf_status, "call", lambda url, *a: answers[url]), \
                    contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                hf_status.add(table, files_dir)
            return [line.split("\t")[-2] for line in out.getvalue().splitlines()[1:]]

    def test_a_listing_the_hub_refuses_is_not_read_and_has_no_verdict(self):
        rev, old, other = "b" * 40, "a" * 40, "c" * 40
        status = (200, b'{"sha": "%s", "securityRepoStatus": {"scansDone": true, "filesWithIssues": [{"path": "x.bin", "level": "unsafe"}]}}' % rev.encode())
        listed = (200, b'[{"type": "file", "path": "x.bin", "oid": "1"}]')
        base = f"{hf_status.API}/models/me/m"
        rows = [["pickle", "00000", "me/m", old, "x.bin", "1", "s", "flagged"],
                ["pickle", "00001", "me/m", other, "x.bin", "1", "s", "flagged"]]
        for refused, want in [(rev, ["not read", "not read"]), (old, ["not read", "flagged"])]:
            with self.subTest(refused=refused):
                answers = {f"{base}?securityStatus=true": status, **{f"{base}/paths-info/{r}": listed for r in (rev, old, other)}}
                answers[f"{base}/paths-info/{refused}"] = (404, b'{"error": "not found"}')
                self.assertEqual(self.run_add(answers, rows), want)
        self.assertIn("not read", hf_status.NO_VERDICT)

    def test_entries_without_an_id_are_not_the_same_file(self):
        listed = {"securityRepoStatus": {"scansDone": True, "filesWithIssues": [{"path": "x.bin", "level": "unsafe"}]}}
        self.assertEqual(hf_status.verdict(self.ROW, listed, {"path": "x.bin"}, {"path": "x.bin"}, None), ("changed", "changed"))

    def test_an_archive_row_is_compared_by_the_bytes_kept(self):
        rev = "b" * 40
        base = f"{hf_status.API}/models/me/m"
        answers = {
            f"{base}?securityStatus=true":
                (200, b'{"sha": "%s", "securityRepoStatus": {"scansDone": true, "filesWithIssues": [{"path": "x.bin", "level": "unsafe"}]}}' % rev.encode()),
            f"{base}/paths-info/{rev}": (200, b'[{"type": "file", "path": "x.bin", "oid": "%s"}]' % hf_status.blob(b"bytes").encode()),
        }
        row = ["pickle", "00000", "me/m", "zenodo:1", "x.bin", "5", "s", "flagged"]
        for kept, want in [(b"bytes", "flagged"), (b"other", "changed"), (None, "changed")]:
            with self.subTest(kept=kept), tempfile.TemporaryDirectory() as files_dir:
                if kept is not None:
                    os.makedirs(os.path.join(files_dir, "pickle", "00000"))
                    with open(os.path.join(files_dir, "pickle", "00000", "x.bin"), "wb") as f:
                        f.write(kept)
                self.assertEqual(self.run_add(answers, [row], files_dir), [want])

    def test_call_waits_on_a_busy_hub_and_stops_when_it_never_answers(self):
        def answer(code: str):
            return mock.Mock(returncode=0, stdout=b"body\n" + code.encode())

        with mock.patch.object(hf_status.time, "sleep"):
            with mock.patch.object(hf_status.subprocess, "run", side_effect=[answer("429"), answer("200")]) as run:
                self.assertEqual(hf_status.call("https://example.invalid/x"), (200, b"body"))
                self.assertEqual(run.call_count, 2)
            with mock.patch.object(hf_status.subprocess, "run", return_value=answer("503")) as run:
                with self.assertRaises(SystemExit):
                    hf_status.call("https://example.invalid/x")
                self.assertEqual(run.call_count, hf_status.TRIES)
            with mock.patch.object(hf_status.subprocess, "run", return_value=answer("404")) as run:
                self.assertEqual(hf_status.call("https://example.invalid/x"), (404, b"body"))


if __name__ == "__main__":
    unittest.main()
