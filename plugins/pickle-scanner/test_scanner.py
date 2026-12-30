import ast
import base64
import bz2
import collections
import datetime
import decimal
import fractions
import gzip
import inspect
import io
import json
import lzma
import struct
import tarfile
import zlib
import os
import pickletools
import pickle
import random
import re
import sys
import tempfile
import time
import unittest
from unittest import mock
import uuid
import zipfile

sys.path.insert(0, os.path.dirname(__file__))
import borrowed  # noqa: E402
import scanner  # noqa: E402

EVIL_P0 = b"cos\nsystem\n(S'echo hi'\ntR."
# protocol 4 STACK_GLOBAL for subprocess.Popen, built by hand (never executed)
EVIL_P4 = (b"\x80\x04\x95\x00\x00\x00\x00\x00\x00\x00\x00"
           b"\x8c\nsubprocess\x94\x8c\x05Popen\x94\x93\x94\x8c\x02ls\x94\x85\x94R\x94.")


class ScannerTest(unittest.TestCase):
    def ids(self, data):
        return [(f["detection_id"], f["severity"]) for f in scanner.findings_for("x", data)]

    def test_protocol0_os_system(self):
        self.assertIn(("CG-SC-001", "critical"), self.ids(EVIL_P0))

    def test_denylist_beats_safe_prefix(self):
        # numpy.* is safe-listed, but numpy.testing runstring executes code.
        evil = b"cnumpy.testing._private.utils\nrunstring\n(S'print(1)'\ntR."
        self.assertIn(("CG-SC-001", "critical"), self.ids(evil))
        for mod, name in (("cProfile", "run"), ("timeit", "timeit"), ("pip", "main")):
            data = f"c{mod}\n{name}\n(S'x'\ntR.".encode()
            self.assertIn(("CG-SC-001", "critical"), self.ids(data), mod)
        benign = b"cnumpy.core.multiarray\n_reconstruct\n(t."
        self.assertNotIn("CG-SC-001", [i for i, _ in self.ids(benign)])

    def test_stack_global(self):
        imports, err = scanner.pickle_globals(EVIL_P4)
        self.assertIsNone(err)
        self.assertEqual(imports, ["subprocess.Popen"])
        self.assertIn(("CG-SC-001", "critical"), self.ids(EVIL_P4))

    def test_safe_pickle(self):
        data = pickle.dumps(collections.OrderedDict(a=[1, 2.0, "x"]), protocol=4)
        got = self.ids(data)
        self.assertNotIn(("CG-SC-001", "critical"), got)
        self.assertEqual([i for i in got if i[0] == "CG-SC-001"], [])
        self.assertIn(("CG-SC-009", "info"), got)

    def test_plain_data_has_no_findings(self):
        self.assertEqual(self.ids(pickle.dumps({"a": [1, 2, 3]})), [])

    def test_truncated_is_suspicious(self):
        self.assertIn(("CG-SC-001", "medium"), self.ids(EVIL_P4[:20]))

    def test_torch_zip(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "model.pt")
            with zipfile.ZipFile(p, "w") as z:
                z.writestr("archive/data.pkl", EVIL_P0)
                z.writestr("archive/version", "3")
            got = scanner.scan(d)
            self.assertTrue(any(f["severity"] == "critical" for f in got))

    def test_non_pickle_bin_ignored(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "model.bin")
            open(p, "wb").write(b"GGUF\x03\x00\x00\x00")
            self.assertEqual(scanner.scan(d), [])


# Opcode-level fixtures (pickletools names). They are disassembled, never loaded.
P4 = b"\x80\x04"
POP, POP_MARK, MARK, MEMOIZE, STACK_GLOBAL = b"0", b"1", b"(", b"\x94", b"\x93"
TUPLE1, REDUCE, STOP, EMPTY_DICT = b"\x85", b"R", b".", b"}"


def u(s):
    """SHORT_BINUNICODE: push a str."""
    return b"\x8c" + bytes([len(s)]) + s.encode()


def binget(i):
    return b"h" + bytes([i])


CALL_ECHO = u("echo") + TUPLE1 + REDUCE + STOP


class StackModelTest(unittest.TestCase):
    """B196: STACK_GLOBAL must name what is on the stack, not the last strings seen."""

    def check(self, data, want):
        pickletools.dis(data, out=io.StringIO())  # well formed: stack and memo use are consistent
        imports, err = scanner.pickle_globals(data)
        self.assertIsNone(err)
        self.assertEqual(imports, want)
        return [(f["detection_id"], f["severity"]) for f in scanner.findings_for("x", data)]

    def test_popped_decoy_does_not_hide_global(self):
        # pickle loads os.system; the popped collections.OrderedDict is a decoy.
        decoy = u("collections") + u("OrderedDict")
        for data in (P4 + u("os") + u("system") + decoy + POP + POP + STACK_GLOBAL + CALL_ECHO,
                     P4 + u("os") + u("system") + MARK + decoy + POP_MARK + STACK_GLOBAL + CALL_ECHO,
                     P4 + u("os") + u("system") + MARK + decoy + b"t" + POP + STACK_GLOBAL + CALL_ECHO):  # TUPLE
            self.assertIn(("CG-SC-001", "critical"), self.check(data, ["os.system"]))

    def test_memoize_index_always_advances(self):
        # MEMOIZE of a non-string (the dict) still takes memo slot 0, so slots
        # 1 and 3 hold os and system. A scanner that skips that slot reads 1
        # and 3 as collections and OrderedDict.
        data = (P4 + EMPTY_DICT + MEMOIZE + POP + u("os") + MEMOIZE + POP + u("collections") + MEMOIZE + POP
                + u("system") + MEMOIZE + POP + u("OrderedDict") + MEMOIZE + POP
                + binget(1) + binget(3) + STACK_GLOBAL + CALL_ECHO)
        self.assertIn(("CG-SC-001", "critical"), self.check(data, ["os.system"]))

    def test_computed_operands_are_unknown(self):
        # The operands are str("os") and str("system"), computed at load time.
        # They cannot be resolved statically, so the scan fails closed.
        to_str = b"cbuiltins\nstr\n"
        data = (P4 + to_str + u("os") + TUPLE1 + REDUCE + to_str + u("system") + TUPLE1 + REDUCE
                + u("collections") + u("OrderedDict") + POP + POP + STACK_GLOBAL + CALL_ECHO)
        got = self.check(data, ["builtins.str", "builtins.str", "<unknown>.<unknown>"])
        self.assertIn(("CG-SC-001", "high"), got)

    def test_extension_registry_import_is_unresolved(self):
        # EXT1 loads a global from the copyreg extension registry: not resolvable here.
        data = P4 + b"\x82\x01" + b")" + REDUCE + STOP
        self.assertIn(("CG-SC-001", "high"), self.check(data, ["<extension>.1"]))

    def test_real_pickles_resolve_exactly(self):
        # pickle.dumps (protocol 4, Python 3.13) of the object below. Counter's
        # module is a BINGET of the memoized "collections" (h\x02), which a
        # scanner that skips the first MEMOIZE (the dict) reads as OrderedDict.
        real = (b"\x80\x04\x95\xbe\x00\x00\x00\x00\x00\x00\x00}\x94(\x8c\x01a\x94\x8c\x0bcollections\x94\x8c\x0bOrderedDict"
                b"\x94\x93\x94)R\x94\x8c\x01x\x94]\x94(K\x01G@\x00\x00\x00\x00\x00\x00\x00h\x06es\x8c\x01b\x94\x8c\x0bcollections"
                b"\x94\x8c\x0bdefaultdict\x94\x93\x94\x8c\x08builtins\x94\x8c\x04list\x94\x93\x94\x85\x94R\x94\x8c\x01k\x94]\x94"
                b"\x8c\x01v\x94as\x8c\x01c\x94h\x02\x8c\x07Counter\x94\x93\x94}\x94(h\x01K\x02h\x08K\x01h\x14K\x01u\x85\x94R\x94"
                b"\x8c\x01d\x94]\x94(h\x04)R\x94h\x04)R\x94eu.")
        self.check(real, ["collections.OrderedDict", "collections.defaultdict", "builtins.list", "collections.Counter"])
        obj = {"a": collections.OrderedDict(x=[1, 2.0, "x"]), "b": collections.defaultdict(list, k=["v"]),
               "c": collections.Counter("abca"), "d": [collections.OrderedDict(), collections.OrderedDict()]}
        for proto in range(0, pickle.HIGHEST_PROTOCOL + 1):
            imports, err = scanner.pickle_globals(pickle.dumps(obj, protocol=proto))
            self.assertIsNone(err, proto)
            self.assertNotIn("<unknown>.<unknown>", imports, proto)
            got = [f for f in scanner.findings_for("x", pickle.dumps(obj, protocol=proto)) if f["detection_id"] == "CG-SC-001"]
            self.assertEqual(got, [], proto)


def glob_pickle(mod, name, arg="x"):
    """Protocol 2 pickle calling mod.name(arg), written by hand (never loaded)."""
    return (b"\x80\x02c" + mod.encode() + b"\n" + name.encode() + b"\nX" +
            struct.pack("<I", len(arg)) + arg.encode() + b"\x85R.")


def call_pickle(mod, name):
    """Protocol 2 pickle calling mod.name(), as a pickle of an empty object does."""
    return b"\x80\x02c" + mod.encode() + b"\n" + name.encode() + b"\n)R."


EVIL = glob_pickle("os", "system", "echo test")
# Protocol 2 pickle of an empty dict, written by hand (never loaded).
SAFE_PICKLE = b"\x80\x02}q\x00."


class ParserParityTest(unittest.TestCase):
    """The walk must read on wherever pickle.loads reads on, or a global can
    hide behind an opcode the walk rejects. Only benign pickles are loaded
    here: one text-argument opcode and STOP, which builds a number or a
    string and runs no code."""

    ARGS = (b"0x10", b"0X1f", b"0o17", b"0b101", b"-0x5", b"017", b"00", b"01", b" 12", b"12 ", b"1_0", b"+5",
            b"12L", b"0x10L", b"'a'", b'"a"', b"inf", b"1.5", b"\\x41", b"\xff", b"9" * 30, b"")

    def test_walk_accepts_what_pickle_loads_accepts(self):
        for op in b"ILFSV":
            for arg in self.ARGS:
                data = bytes([op]) + arg + b"\n."
                try:
                    pickle.loads(data)
                except Exception:
                    continue
                self.assertIsNone(scanner.pickle_globals(data)[1], data)


READS = os.path.join(os.path.dirname(__file__), "testdata", "reads.json")


class ReadSniffingParityTest(unittest.TestCase):
    """Which files the scanner opens, by their name and first bytes. The Go
    side (pluginrt.PickleReads, which a scan uses to list the model files that
    no scanner read) judges the same samples in testdata/reads.json, so the
    two cannot drift apart without a test failing."""

    PARSERS = ("scan_zip", "scan_tar", "scan_bytes", "findings_for", "structural", "safetensors_problem")

    def opened(self, name, data):
        """Whether scan_file opened the file: a parser ran on it, or the
        safetensors check, which its extension always calls, had something to
        say."""
        called = []
        saved = {n: getattr(scanner, n) for n in self.PARSERS + ("safetensors_findings",)}

        def spy(n):
            def run(*a, **kw):
                called.append(n)
                return saved[n](*a, **kw)
            return run

        for n in self.PARSERS:
            setattr(scanner, n, spy(n))
        found = None
        try:
            with tempfile.TemporaryDirectory() as d:
                p = os.path.join(d, name)
                with open(p, "wb") as f:
                    f.write(data)
                found = scanner.scan_file(p)
        finally:
            for n in self.PARSERS:
                setattr(scanner, n, saved[n])
        return bool(called) or bool(found) and name.endswith(".safetensors"), found

    def test_the_samples_the_go_side_judges(self):
        with open(READS) as f:
            samples = json.load(f)
        for s in samples:
            opened, _ = self.opened(s["name"], bytes.fromhex(s["hex"]))
            self.assertEqual(opened, s["read"], f"{s['name']} ({s['note']}): {s['hex'][:40]}")

    def test_zstd_and_compress_are_reported_and_never_walked_as_a_pickle(self):
        evil = EVIL_P0
        zstd = b"\x28\xb5\x2f\xfd\x24\x08\x41\x00\x00" + evil
        z = b"\x1f\x9d\x90" + evil
        for name, data, kind in (("evil.pkl.zst", zstd, "zstd"), ("evil.bin.zst", zstd, "zstd"), ("evil.pkl.Z", z, "compress (.Z)"),
                                 ("evil.pkl", zstd, "zstd"), ("weights.bin", z, "compress (.Z)")):
            _, found = self.opened(name, data)
            self.assertEqual([(f["detection_id"], f["severity"], f["message"]) for f in found],
                             [("CG-SC-001", "high", f"not scanned: {kind} archive format is not read")], name)
        # Not a model name: a .tar.zst of anything is not reported, and a file
        # that starts like compress with flags that are none is not one.
        for name, data in (("release.tar.zst", zstd), ("notes.txt", z), ("weights.bin", b"\x1f\x9d\xff" + evil)):
            self.assertEqual([f for f in self.opened(name, data)[1] if "archive format" in f["message"]], [], name)

    def test_a_member_that_is_raw_data_is_not_taken_for_zstd(self):
        # Raw tensor storage has no header: a few bytes that look like one are no finding.
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("archive/data.pkl", b"\x80\x02}q\x00.")
            zf.writestr("archive/data/0", b"\x28\xb5\x2f\xfd" + b"\x00" * 16)
        self.assertEqual(scanner.scan_bytes("m.pt", "m.pt", buf.getvalue(), True), [])


class ContentSniffingTest(unittest.TestCase):
    def scan(self, name, data):
        return self.scan_files({name: data})

    def scan_files(self, files):
        with tempfile.TemporaryDirectory() as d:
            for name, data in files.items():
                p = os.path.join(d, name)
                os.makedirs(os.path.dirname(p), exist_ok=True)
                with open(p, "wb") as f:
                    f.write(data if isinstance(data, bytes) else data.encode())
            return [(f["detection_id"], f["severity"]) for f in scanner.scan(d)]

    def assertCritical(self, name, data):
        self.assertIn(("CG-SC-001", "critical"), self.scan(name, data), name)

    def test_extension_does_not_matter(self):
        for name in ("weights.model", "weights", "model.safetensors", "notes.txt", "sub/dir/blob.xyz"):
            self.assertCritical(name, EVIL)

    def test_compressed_streams(self):
        for name, data in (("model.pkl.gz", gzip.compress(EVIL)), ("model.joblib", zlib.compress(EVIL)),
                           ("model.pkl.bz2", bz2.compress(EVIL)), ("model.pkl.xz", lzma.compress(EVIL)),
                           ("blob", gzip.compress(gzip.compress(EVIL)))):
            self.assertCritical(name, data)

    def test_concatenated_streams(self):
        # gzip.open, bz2.open, lzma.open and joblib read every concatenated
        # stream, so a benign (or empty) first stream must not hide the next.
        for comp in (gzip.compress, zlib.compress, bz2.compress, lzma.compress):
            for first in (b"", SAFE_PICKLE):
                self.assertCritical("model.pkl.gz", comp(first) + comp(EVIL))
        # gzip allows zero padding between members; trailing garbage is ignored.
        self.assertCritical("model.pkl.gz", gzip.compress(SAFE_PICKLE) + b"\x00" * 16 + gzip.compress(EVIL))
        self.assertEqual(self.scan("model.pkl.gz", gzip.compress(SAFE_PICKLE) + b"not a stream"), [])

    def test_concatenated_streams_share_the_bound(self):
        old = scanner.MAX_DECOMPRESSED
        scanner.MAX_DECOMPRESSED = 1024
        try:
            got = self.scan("bomb.gz", gzip.compress(b"\x00" * 1000) + gzip.compress(b"\x00" * 1000))
            self.assertEqual(got, [("CG-SC-001", "high")])
        finally:
            scanner.MAX_DECOMPRESSED = old

    def test_global_after_a_base_prefixed_number(self):
        # pickle.loads reads INT and LONG in base 0 (0x1, 0o7); pickletools
        # does not, so a walk built on it alone stopped before the global.
        for prefix in (b"I0x1\n0", b"L0o7L\n0", b"I-0b1\n0"):
            for name in ("weights.bin", "model.pkl"):
                self.assertCritical(name, prefix + EVIL_P0)
        # The unpickler needs no PROTO header, so a model file is walked when
        # its first byte is any opcode that can start a pickle.
        self.assertCritical("weights.bin", EVIL_P4[2:])

    def test_raw_weights_stay_clean(self):
        rng = random.Random(11)
        for i in range(300):
            data = (struct.pack("<512f", *(rng.gauss(0, 0.02) for _ in range(512))) if i % 2
                    else rng.randbytes(2048))
            self.assertEqual(self.scan("weights.bin", data), [], i)

    def test_decompression_is_bounded(self):
        # A stream that inflates past the cap is cut there, and the rest is
        # reported as not scanned (fail closed), never as clean.
        old = scanner.MAX_DECOMPRESSED
        scanner.MAX_DECOMPRESSED = 1024
        try:
            self.assertEqual(self.scan("bomb.gz", gzip.compress(b"\x00" * (1 << 20))), [("CG-SC-001", "high")])
        finally:
            scanner.MAX_DECOMPRESSED = old

    def test_any_zip_member(self):
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w") as z:
            z.writestr("archive/weights.bin", EVIL)
        self.assertCritical("model.pt", b.getvalue())
        self.assertCritical("bundle.zip", b.getvalue())

    def test_legacy_tar(self):
        b = io.BytesIO()
        with tarfile.open(fileobj=b, mode="w") as t:
            ti = tarfile.TarInfo("pickle")
            ti.size = len(EVIL)
            t.addfile(ti, io.BytesIO(EVIL))
        self.assertCritical("model.pt", b.getvalue())

    def test_npy_object_array(self):
        header = b"{'descr': '|O', 'fortran_order': False, 'shape': (1,), }".ljust(117) + b"\n"
        npy = b"\x93NUMPY\x01\x00" + struct.pack("<H", len(header)) + header
        self.assertCritical("arr.npy", npy + EVIL)
        self.assertEqual(self.scan("floats.npy", npy.replace(b"|O", b"<f") + b"\x00" * 8), [])

    def test_npy_numbers_that_look_like_a_pickle(self):
        # numpy unpickles what follows the header only for a dtype that holds
        # Python objects. Numbers that start like a pickle and then break off
        # are no finding; a named import is one in any file.
        numbers = b"\x80\x02\x82\x30\xff\xff\xff\xff"  # EXT1, then no opcode
        for descr in ("'<f4'", "'|S8'", "'<U2'", "'<M8[ns]'", "[('a', '<f4'), ('b', '|b1', (2,))]", "'|V8'"):
            self.assertEqual(self.scan("a.npy", npy(descr, numbers)), [], descr)
            self.assertCritical("a.npy", npy(descr, EVIL))
        for descr in ("'|O'", "[('a', '<f4'), ('b', '|O')]", "[('a', [('b', 'O')])]", "('O', (2,))", "{'aO': 1}", "['aO']",
                      "'f4,O'", "b'O'", "('|V8', [('a', '|O')])", "[('a', '|V8', [('b', '|O')])]", "unreadable"):
            self.assertIn(("CG-SC-001", "high"), self.scan("a.npy", npy(descr, numbers)), descr)

    def test_weights_that_look_like_a_pickle(self):
        # torch copies the members data/0, data/1, ... of its archive and
        # unpickles none, so an import without a name there is chance. Their
        # names alone prove nothing: there must be a data.pkl beside them.
        weights = {"an extension code": b"\x80\x02\x82\x30\xff\xff\xff\xff", "a name that is not known": b"00\x93\xcb" * 4,
                   "protocol 2 and noise": b"\x80\x02\xff\xff"}
        for what, raw in weights.items():
            for stem in ("archive/data", "data", "a/b/constants"):
                self.assertEqual(self.scan("m.pt", zip_of({stem + ".pkl": SAFE_PICKLE, stem + "/0": raw})), [], what)
            for names in (("archive/data.pkl", "archive/extra/0"), ("archive/data.pkl", "archive/data/x"), ("archive/data.pkl", "data/0"),
                          ("data.txt", "data/0"), ("archive/data.pkl", "archive/data/0/x"), ("archive/data.pkl", "archive/data/0.pkl")):
                got = self.scan("m.pt", zip_of({names[0]: SAFE_PICKLE, names[1]: weights["an extension code"]}))
                self.assertIn(("CG-SC-001", "high"), got, names)

    def test_a_pickle_among_the_weights_is_still_reported(self):
        for what, body in {"a whole pickle": EVIL, "protocol 0": EVIL_P0, "broken off after the call": EVIL[:-1] + b"\xff\xff",
                           "compressed": gzip.compress(EVIL), "an archive": zip_of({"x.pkl": EVIL}), "numpy objects": npy("'|O'", EVIL)}.items():
            self.assertCritical("m.pt", zip_of({"archive/data.pkl": SAFE_PICKLE, "archive/data/0": b"\0" * 8, "archive/data/1": body}))
        # An object array there is a pickle to the reader that opens it.
        got = self.scan("m.pt", zip_of({"archive/data.pkl": SAFE_PICKLE, "archive/data/0": npy("'|O'", b"\x80\x02\x82\x30.")}))
        self.assertIn(("CG-SC-001", "high"), got)

    def test_random_weights_raise_nothing(self):
        rnd = random.Random(7)
        for _ in range(40):
            raw = {f"archive/data/{i}": bytes((rnd.choice((0x80, 0x28, 0x7D, 0x5D, 0x63)),)) + rnd.randbytes(63) for i in range(60)}
            self.assertEqual(self.scan("m.pt", zip_of({"archive/data.pkl": SAFE_PICKLE, **raw})), [])

    def test_text_files_are_not_pickles(self):
        for name, data in (("notes.txt", b"compute the result\n"), ("main.c", b"int main(void) { return 0; }\n"),
                           ("data.csv", b"col1,col2\n1,2\n"), ("README.md", b"# Title\n"),
                           ("cfg.json", b'{"class_name": "Dense"}'), ("model.bin", b"cool binary weights")):
            self.assertEqual(self.scan(name, data), [], name)

    def test_symlinks_are_not_followed(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as outside:
            with open(os.path.join(outside, "evil.pkl"), "wb") as f:
                f.write(EVIL)
            os.symlink(os.path.join(outside, "evil.pkl"), os.path.join(d, "link.pkl"))
            self.assertEqual(scanner.scan(d), [])


def zip_of(members, method=zipfile.ZIP_STORED):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", method) as z:
        for name, data in members.items():
            z.writestr(name, data)
    return b.getvalue()


def npy(descr, body):
    header = f"{{'descr': {descr}, 'fortran_order': False, 'shape': (1,), }}".encode().ljust(117) + b"\n"
    return b"\x93NUMPY\x01\x00" + struct.pack("<H", len(header)) + header + body


def tar_gz_of(members):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w:gz") as t:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return b.getvalue()


TORCH_MAGIC = b"\x80\x02\x8a\nl\xfc\x9cF\xf9 j\xa8P\x19."  # pickle of torch's legacy magic number
LOADER = b"\x8c\rtorch.storage\x8c\x10_load_from_bytes\x93\x94"  # STACK_GLOBAL, memoized as 0


def legacy(obj=SAFE_PICKLE, raw=b"\x08" + bytes(7) + b"cos\nsystem\n(S'x'\ntR."):
    """A stream in torch's legacy format: five pickles, then raw storage bytes."""
    return TORCH_MAGIC + b"\x80\x02M\xe9\x03." + b"\x80\x02}." + obj + b"\x80\x02]." + raw


def binbytes(data):
    return b"B" + struct.pack("<I", len(data)) + data


def loads_bytes(*payloads):
    """Protocol 4 pickle calling torch.storage._load_from_bytes on each payload
    (the callable is taken from the memo after the first call), as pickle.dumps
    writes a tensor. Written by hand, never loaded."""
    calls = b"".join((b"h\x00" if i else LOADER) + binbytes(p) + b"\x85R" + (b"0" if i else b"")
                     for i, p in enumerate(payloads))
    return b"\x80\x04" + calls + b"."


class LoadedBytesTest(unittest.TestCase):
    """torch.storage._load_from_bytes(b) is torch.load on b with weights_only
    off. The bytes are read as torch.load reads them; where they cannot be,
    the import stays critical."""

    def worst(self, data):
        order = ["info", "low", "medium", "high", "critical"]
        got = [f["severity"] for f in scanner.findings_for("x", data) if f["detection_id"] == "CG-SC-001"]
        return max(got, key=order.index) if got else ""

    def test_bytes_in_the_legacy_format_that_import_nothing_dangerous_are_clean(self):
        self.assertEqual(self.worst(loads_bytes(legacy())), "")
        self.assertEqual(self.worst(loads_bytes(legacy(), legacy(), legacy())), "")
        tensor = glob_pickle("torch._utils", "_rebuild_tensor_v2")
        self.assertEqual(self.worst(loads_bytes(legacy(tensor))), "")

    def test_a_dangerous_import_inside_the_bytes_is_reported(self):
        for evil in (legacy(EVIL), TORCH_MAGIC + EVIL + b"\x80\x02}." + SAFE_PICKLE + b"\x80\x02]."):
            got = [f for f in scanner.findings_for("x", loads_bytes(legacy(), evil)) if f["severity"] == "critical"]
            self.assertEqual(len(got), 1, got)
            self.assertEqual(got[0]["evidence"], "os.system")
            self.assertIn("torch.storage._load_from_bytes", got[0]["message"])

    def test_an_import_on_neither_list_inside_the_bytes_is_reported(self):
        self.assertEqual(self.worst(loads_bytes(legacy(glob_pickle("torch.hubx", "thing")))), "high")

    def test_bytes_torch_would_not_read_as_the_legacy_format_stay_critical(self):
        for payload in (SAFE_PICKLE, EVIL, b"", b"not a model", TORCH_MAGIC,
                        TORCH_MAGIC + b"\x80\x02M\xe9\x03." + b"\x80\x02}." + SAFE_PICKLE,  # four pickles, not five
                        TORCH_MAGIC + b"\x80\x02M\xe9\x03." + b"\x80\x02}." + b"\x80\x02c"):
            self.assertEqual(self.worst(loads_bytes(payload)), "critical", payload)

    def test_a_call_the_scanner_cannot_follow_stays_critical(self):
        body = binbytes(legacy())
        for name, pickle_ in {
            "never called": b"\x80\x04" + LOADER + b".",
            "argument is not bytes": b"\x80\x04" + LOADER + b"\x8c\x01x\x85R.",
            "argument computed at load time": b"\x80\x04" + LOADER + b"cbuiltins\nbytes\n)R\x85R.",
            "two arguments": b"\x80\x04" + LOADER + body + body + b"\x86R.",
            "passed to another callable": b"\x80\x04cbuiltins\nmap\n" + LOADER + b"]\x86R.",
            "called through OBJ": b"\x80\x04(" + LOADER + body + b"o.",
            "called through INST": b"\x80\x04(" + body + b"itorch.storage\n_load_from_bytes\n.",
            "its attributes are set first": b"\x80\x04" + LOADER + b"}" + text_op("a") + b"K\x01sb" + body + b"\x85R.",
            "one call followed, one not": b"\x80\x04" + LOADER + body + b"\x85R0h\x00N\x85R.",
            "bytes memoized before the import": b"\x80\x04" + body + b"\x940" + LOADER + b"h\x00\x85R.",
        }.items():
            self.assertEqual(self.worst(pickle_), "critical", name)

    def test_a_zip_in_the_bytes_stays_critical(self):
        # pickle.dumps of a tensor never writes one, and torch reads a zip
        # with its own reader, which may not see the members zipfile sees.
        self.assertEqual(self.worst(loads_bytes(zip_of({"archive/data.pkl": SAFE_PICKLE}))), "critical")
        self.assertEqual(self.worst(loads_bytes(zip_of({"archive/data.pkl": EVIL}))), "critical")

    def test_a_class_of_an_unknown_package_inside_the_bytes_is_not_lowered(self):
        unknown = glob_pickle("acme_corp_sdk", "RemoteExec")
        self.assertEqual(self.worst(unknown), "medium")
        self.assertEqual(self.worst(loads_bytes(legacy(unknown))), "high")
        self.assertEqual(self.worst(loads_bytes(legacy(loads_bytes(legacy(unknown))))), "high")

    def test_bytes_that_also_open_as_a_tar_archive_stay_critical(self):
        # Old torch.load tries tarfile first and unpickles the member named
        # "pickle"; five pickles fit in the name field of a tar header.
        five = legacy(b"N.", raw=b"")
        info = tarfile.TarInfo(five.decode("latin-1"))
        polyglot = info.tobuf(tarfile.USTAR_FORMAT, "latin-1", "strict") + bytes(1024)
        self.assertTrue(polyglot.startswith(five))
        with tarfile.open(fileobj=io.BytesIO(polyglot), mode="r:"):
            pass
        self.assertEqual(self.worst(loads_bytes(polyglot)), "critical")

    def test_nesting_deeper_than_the_limit_stays_critical(self):
        deep = legacy()
        for _ in range(scanner.MAX_DEPTH):
            deep = legacy(loads_bytes(deep))
        self.assertEqual(self.worst(loads_bytes(deep)), "critical")
        shallow = legacy()
        for _ in range(scanner.MAX_DEPTH - 1):
            shallow = legacy(loads_bytes(shallow))
        self.assertEqual(self.worst(loads_bytes(shallow)), "")

    def test_bytes_past_the_memory_limit_are_not_followed(self):
        with limits(MAX_DECOMPRESSED=len(legacy()) * 2):
            self.assertEqual(self.worst(loads_bytes(legacy(), legacy())), "")
            self.assertEqual(self.worst(loads_bytes(legacy(), legacy(), legacy())), "critical")

    def test_the_inventory_still_lists_the_import(self):
        info = [f for f in scanner.findings_for("x", loads_bytes(legacy())) if f["detection_id"] == "CG-SC-009"]
        self.assertIn("torch.storage._load_from_bytes", info[0]["attributes"]["globals"])

    def test_inside_a_zip_member(self):
        with tempfile.TemporaryDirectory() as d:
            for name, inner, want in (("ok.pt", legacy(), []), ("bad.pt", legacy(EVIL), ["critical"])):
                path = os.path.join(d, name)
                with open(path, "wb") as f:
                    f.write(zip_of({"archive/data.pkl": loads_bytes(inner)}))
                got = [f["severity"] for f in scanner.scan(path) if f["detection_id"] == "CG-SC-001"]
                self.assertEqual(got, want, name)


class limits:
    """Temporarily lower scanner limits (MAX_BYTES, MAX_DECOMPRESSED, ...)."""

    def __init__(self, **kw):
        self.kw, self.old = kw, {}

    def __enter__(self):
        for k, v in self.kw.items():
            self.old[k] = getattr(scanner, k)
            setattr(scanner, k, v)

    def __exit__(self, *exc):
        for k, v in self.old.items():
            setattr(scanner, k, v)


class NotScannedTest(unittest.TestCase):
    """B197: what the scanner cannot read is reported as not scanned (high), never as clean."""

    def scan(self, files):
        with tempfile.TemporaryDirectory() as d:
            for name, data in files.items():
                with open(os.path.join(d, name), "wb") as f:
                    f.write(data)
            return scanner.scan(d)

    def assertNotScanned(self, got, reason):
        hits = [f for f in got if f["detection_id"] == "CG-SC-001" and f["severity"] == "high"
                and reason in f.get("attributes", {}).get("not_scanned", "")]
        self.assertTrue(hits, f"no not-scanned finding with {reason!r} in {got}")

    def test_archive_formats_that_are_not_read(self):
        for name, magic in (("model.7z", b"7z\xbc\xaf\x27\x1c\x00\x04"), ("model.bin", b"7z\xbc\xaf\x27\x1c\x00\x04"),
                            ("model.rar", b"Rar!\x1a\x07\x01\x00"), ("weights", b"Rar!\x1a\x07\x00"),
                            ("model.joblib", b"\x04\x22\x4d\x18\x64\x40\xa7"), ("model.bin", b"\x04\x22\x4d\x18\x64\x40\xa7")):
            self.assertNotScanned(self.scan({name: magic + bytes(64)}), "archive format")
        # the same archive as a member of a zip
        self.assertNotScanned(self.scan({"bundle.zip": zip_of({"inner.7z": b"7z\xbc\xaf\x27\x1c\x00\x04" + bytes(64)})}), "archive format")
        # text that merely starts with the letters is not an archive
        self.assertEqual(self.scan({"notes.txt": b"7z is a format. Rar! is another."}), [])

    def test_one_file_the_scanner_fails_on(self):
        # A filter given arguments it does not take, and any other error, is
        # one finding on that file: the others are still scanned.
        files = {"a.jinja": b"{{ 'a'|join(1) }}{{ 'a'.center('b') }}", "b.safetensors": b"x", "c.pkl": b"cos\nsystem\n(S'id'\ntR."}
        got = self.scan(files)
        self.assertEqual([f["severity"] for f in got if "a.jinja" in f["location"]], [])
        self.assertIn("critical", [f["severity"] for f in got])
        # Nor does the error hide what the other checks find in that file, or
        # the other members of its archive.
        pkl = files["c.pkl"]
        files = {"d.pkl": pkl, "m.zip": zip_of({"a.json": "{}", "b.pkl": pkl, "c.json": "{}"}), "w.pb": b"\x80\x02" + pkl[:-1] + b"0N."}
        tar = io.BytesIO()
        with tarfile.open(fileobj=tar, mode="w") as t:
            for name, data in (("a.json", b"{}"), ("b.pkl", pkl)):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                t.addfile(info, io.BytesIO(data))
        files["m.tar"] = tar.getvalue()
        real = scanner.structural
        for err, why in ((ZeroDivisionError, "the scanner failed on it (ZeroDivisionError)"), (MemoryError, "(MemoryError)"),
                         (OSError(5, "I/O error"), "could not be read (I/O error)")):
            def fails(location, name, data, member=""):
                if name.endswith((".json", ".pb")):
                    raise err
                return real(location, name, data, member)
            try:
                scanner.structural = fails
                got = self.scan(files)
            finally:
                scanner.structural = real
            self.assertNotScanned(got, why)
            for name in files:
                here = [f["severity"] for f in got if name in f["location"]]
                self.assertIn("critical", here, name)
                self.assertEqual(here.count("high"), {"d.pkl": 0, "m.zip": 2}.get(name, 1), name)

    def test_an_archive_member_the_scanner_fails_on(self):
        # Wherever in the reading of a member the error is raised.
        pkl, real = b"cos\nsystem\n(S'id'\ntR.", scanner.scan_bytes
        tar = io.BytesIO()
        with tarfile.open(fileobj=tar, mode="w") as t:
            for name, data in (("a.bin", b"x"), ("b.pkl", pkl)):
                info = tarfile.TarInfo(name)
                info.size = len(data)
                t.addfile(info, io.BytesIO(data))
        def fails(location, name, *args, **kw):
            if name == "a.bin":
                raise ValueError
            return real(location, name, *args, **kw)
        for name, data in (("m.zip", zip_of({"a.bin": "x", "b.pkl": pkl})), ("m.tar", tar.getvalue())):
            try:
                scanner.scan_bytes = fails
                got = self.scan({name: data})
            finally:
                scanner.scan_bytes = real
            self.assertEqual(sorted(f["severity"] for f in got if f["severity"] != "info"), ["critical", "high"], name)

    def test_archive_member_that_leaves_the_directory(self):
        def tar_of(names):
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w") as t:
                for n in names:
                    info = tarfile.TarInfo(n); info.size = 2
                    t.addfile(info, io.BytesIO(b"hi"))
            return buf.getvalue()
        def slips(got):
            return [f for f in got if f["detection_id"] == "CG-SC-001" and f["severity"] == "high" and "leaves the directory" in f["message"]]
        for names in (["../../../../tmp/test.txt", "model_config.yaml"], ["/etc/cron.d/x"], ["a/../../b.txt"], ["ok/..\\..\\b.txt"]):
            self.assertEqual(len(slips(self.scan({"slip.tar": tar_of(names)}))), 1, names)
        self.assertEqual(len(slips(self.scan({"slip.zip": zip_of({"../../evil.txt": b"hi", "fine.txt": b"hi"})}))), 1)
        for names in (["model/config.yaml", "a..b/c.txt", "..hidden", "dir/..name/x"],):
            self.assertEqual(self.scan({"fine.tar": tar_of(names)}), [], names)
        self.assertEqual(self.scan({"fine.zip": zip_of({"a/b.txt": b"hi", "c..d": b"hi"})}), [])

    def test_oversize_file(self):
        with limits(MAX_BYTES=64):
            self.assertNotScanned(self.scan({"big.pkl": EVIL + b"\x00" * 100}), "larger than")
            # Content the scanner would not read anyway stays clean at any size,
            self.assertEqual(self.scan({"weights.safetensors": safetensors(
                {"w": {"dtype": "U8", "shape": [200], "data_offsets": [0, 200]}}, bytes(200))}), [])
            # and archives are read from disk member by member, so size is no excuse.
            got = self.scan({"model.pt": zip_of({"archive/data.pkl": EVIL + b"\x00" * 100})})
            self.assertIn("critical", [f["severity"] for f in got])

    def test_oversize_member(self):
        with limits(MAX_DECOMPRESSED=64):
            got = self.scan({"model.pt": zip_of({"archive/data.pkl": EVIL + b"\x00" * 100})})
            self.assertNotScanned(got, "larger than")
            self.assertEqual(got[0]["attributes"]["member"], "archive/data.pkl")
            b = io.BytesIO()
            with tarfile.open(fileobj=b, mode="w") as t:
                ti = tarfile.TarInfo("pickle")
                ti.size = len(EVIL) + 100
                t.addfile(ti, io.BytesIO(EVIL + b"\x00" * 100))
            self.assertNotScanned(self.scan({"model.tar": b.getvalue()}), "larger than")

    def test_oversize_raw_storage_is_skipped(self):
        # A large checkpoint's tensor storage (archive/data/N) is raw numbers,
        # not code: too large to read, it is skipped as before, or every big
        # model fails the gate. What could hold code is still reported.
        with limits(MAX_DECOMPRESSED=64):
            raw = bytes(range(16, 256)) * 2
            self.assertEqual(self.scan({"model.pt": zip_of({"archive/data.pkl": SAFE_PICKLE, "archive/data/0": raw})}), [])
            for name, data in (("archive/data/1", EVIL + b"\x00" * 100),        # a pickle header
                               ("archive/data/2", b"\x1f\x8b\x08" + raw),       # a compressed stream
                               ("archive/data/3", b"PK\x03\x04" + raw),          # a nested archive
                               ("extra.pkl", raw)):                                # a pickle extension
                got = self.scan({"model.pt": zip_of({"archive/data.pkl": SAFE_PICKLE, name: data})})
                self.assertNotScanned(got, "larger than")

    def test_encrypted_member(self):
        data = bytearray(zip_of({"archive/data.pkl": EVIL}))
        data[6] |= 0x1                                # local file header: general purpose flag
        data[data.find(b"PK\x01\x02") + 8] |= 0x1     # central directory: the same flag
        self.assertNotScanned(self.scan({"model.pt": bytes(data)}), "encrypted")

    def test_unreadable_member(self):
        data = bytearray(zip_of({"archive/data.pkl": EVIL}))
        i = data.find(b"echo test")
        data[i] ^= 0x20                               # CRC no longer matches
        self.assertNotScanned(self.scan({"model.pt": bytes(data)}), "could not be read")

    def test_broken_archive(self):
        self.assertNotScanned(self.scan({"model.pt": b"PK\x03\x04" + b"\x00" * 64}), "could not be opened")
        nested = zip_of({"inner.zip": b"PK\x03\x04" + b"\x00" * 64})
        self.assertNotScanned(self.scan({"bundle.zip": nested}), "could not be opened")

    def test_member_cap(self):
        with limits(MAX_MEMBERS=2):
            got = self.scan({"bundle.zip": zip_of({"a.txt": b"a", "b.txt": b"b", "c.pkl": EVIL})})
            self.assertNotScanned(got, "members")

    def test_nesting_depth(self):
        data = zip_of({"evil.pkl": EVIL})
        for i in range(3):
            data = zip_of({f"l{i}.zip": data})
        self.assertNotScanned(self.scan({"bundle.zip": data}), "nested")

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0, "root reads any file")
    def test_unreadable_file_and_directory(self):
        with tempfile.TemporaryDirectory() as d:
            p, sub = os.path.join(d, "evil.pkl"), os.path.join(d, "sub")
            with open(p, "wb") as f:
                f.write(EVIL)
            os.mkdir(sub)
            os.chmod(p, 0)
            os.chmod(sub, 0)
            try:
                got = scanner.scan(d)
            finally:
                os.chmod(p, 0o600)
                os.chmod(sub, 0o700)
            self.assertNotScanned([f for f in got if f["location"] == p], "could not be read")
            self.assertNotScanned([f for f in got if f["location"] == sub], "could not be read")


class AllowlistTest(unittest.TestCase):
    def sev(self, mod, name):
        got = [f["severity"] for f in scanner.findings_for("x", call_pickle(mod, name)) if f["detection_id"] == "CG-SC-001"]
        return got[0] if got else None

    def test_code_running_callables_under_ml_packages(self):
        for mod, name in (("torch", "load"), ("torch.utils.collect_env", "run"), ("torch.utils.bottleneck.__main__", "run_env_analysis"),
                          ("torch.distributed.run", "main"), ("torch.hub", "load"), ("torch.storage", "_load_from_bytes"),
                          ("pandas", "read_pickle"), ("pandas", "read_csv"), ("pandas.io.pickle", "read_pickle"),
                          ("numpy", "load"), ("numpy", "loadtxt"), ("numpy.lib.npyio", "load"),
                          ("types", "FunctionType"), ("types", "CodeType"), ("smtplib", "SMTP"), ("ftplib", "FTP"),
                          ("sqlite3", "connect"), ("shelve", "open"), ("ssl", "get_server_certificate"),
                          ("http.server", "HTTPServer"), ("threading", "Thread"), ("_thread", "start_new_thread"),
                          ("codecs", "open"), ("io", "open"), ("_io", "FileIO"), ("pathlib", "Path"), ("xmlrpc.client", "ServerProxy")):
            self.assertEqual(self.sev(mod, name), "critical", f"{mod}.{name}")

    def test_unknown_imports_fail_the_gate(self):
        for mod, name in (("builtins", "map"), ("builtins", "filter"), ("builtins", "print"),
                          ("torch.nn.functional", "relu"), ("sklearn.utils", "some_function"),
                          ("transformers.utils", "run_thing"), ("torch", "manual_seed"),
                          ("accelerate.state", "is_initialized"), ("accelerate.utils", "DistributedType"),
                          ("accelerate.commands.launch", "LaunchCommand"), ("torch", "float_power"),
                          # an unknown function, whatever the package
                          ("mypkg.model", "build"), ("mypkg", "_Helper"), ("mypkg.model", "Net.run"), ("__main__", "main"),
                          # an unknown class of the standard library or of an ML package: the
                          # published bypasses are these
                          ("logging", "FileHandler"), ("uuid", "_get_command_stdout"), ("_aix_support", "_read_cmd_output"),
                          ("torch.jit.unsupported_tensor_ops", "execWrapper"), ("argparse", "ArgumentParser"),
                          ("torch.utils._config_module", "ConfigModule"), ("copy_reg", "Thing"), ("numpy.lib", "Thing")):
            self.assertEqual(self.sev(mod, name), "high", f"{mod}.{name}")

    def test_a_class_of_a_package_the_scanner_does_not_know_is_reported_below_the_gate(self):
        # What a publisher's own training code leaves in training_args.bin.
        for mod, name in (("mypkg.model", "Net"), ("alignment.configs", "DPOConfig"), ("__main__", "TrainingArguments"),
                          ("axolotl.core.trainer_builder", "AxolotlTrainingArguments"), ("axolotl.utils.dict", "DictDefault"),
                          ("h4.training.config", "DPOTrainingArguments"), ("ultralytics.nn.modules.block", "Bottleneck")):
            self.assertEqual(self.sev(mod, name), "medium", f"{mod}.{name}")

    def test_nothing_is_lowered_when_the_scanner_cannot_tell(self):
        self.assertEqual(scanner.unknown_severity(scanner.UNKNOWN, "Popen"), "high")
        self.assertEqual(scanner.unknown_severity("mypkg", scanner.UNKNOWN), "high")
        std = scanner._STDLIB
        try:
            scanner._STDLIB = None  # an interpreter older than 3.10
            self.assertEqual(scanner.unknown_severity("mypkg.model", "Net"), "high")
        finally:
            scanner._STDLIB = std

    def test_functions_a_metric_keeps_by_name(self):
        for name in ("cat", "max", "mean", "min", "sum"):
            self.assertIsNone(self.sev("torchmetrics.utilities.data", "dim_zero_" + name))
        self.assertIsNone(self.sev("torchmetrics.metric", "jit_distributed_available"))
        self.assertEqual(self.sev("torchmetrics.utilities.data", "apply_to_collection"), "high")

    def test_packages_that_run_commands_or_open_connections_are_dangerous(self):
        for mod, name in (("sh", "Command"), ("pexpect", "spawn"), ("pexpect.pty_spawn", "spawn"), ("plumbum.machines.local", "LocalCommand"),
                          ("paramiko.client", "SSHClient"), ("fabric.connection", "Connection"), ("invoke.context", "Context"),
                          ("docker.client", "DockerClient"), ("psutil", "Popen"), ("urllib3", "PoolManager"),
                          ("websocket", "WebSocketApp"), ("boto3.session", "Session"), ("IPython.terminal.embed", "InteractiveShellEmbed"),
                          ("jinja2", "Template"), ("yaml", "load"), ("jsonpickle", "decode")):
            self.assertEqual(self.sev(mod, name), "critical", f"{mod}.{name}")

    def test_training_arguments_pickles_stay_clean(self):
        # What transformers writes to training_args.bin: dtypes, and the
        # accelerate state and enums a TrainingArguments object holds.
        for mod, name in (("torch", "bfloat16"), ("torch", "float16"), ("torch", "float32"), ("torch", "int64"),
                          ("torch", "bool"), ("torch", "complex64"), ("torch", "quint8"),
                          ("accelerate.state", "PartialState"), ("accelerate.utils.dataclasses", "DistributedType"),
                          ("accelerate.utils.dataclasses", "DeepSpeedPlugin"),
                          ("accelerate.utils.deepspeed", "HfDeepSpeedConfig"), ("argparse", "Namespace"),
                          ("transformers.training_args", "TrainingArguments")):
            self.assertIsNone(self.sev(mod, name), f"{mod}.{name}")

    def test_torch_constants_of_quantized_tensors_and_new_dtypes(self):
        # The qscheme of a quantized tensor and the dtypes of recent torch are
        # plain constants that a pickle names and cannot call.
        for name in ("per_tensor_affine", "per_channel_affine", "per_tensor_symmetric", "per_channel_symmetric",
                     "per_channel_affine_float_qparams", "float8_e4m3fn", "float8_e4m3fnuz", "float8_e5m2", "float8_e5m2fnuz",
                     "float8_e8m0fnu", "float4_e2m1fn_x2", "uint16", "uint32", "uint64", "int4", "uint7", "bits8", "bits4x2",
                     "chalf", "cfloat", "cdouble"):
            self.assertIsNone(self.sev("torch", name), name)
        # a name that merely looks like one, or a function of torch, is not
        for name in ("per_tensor", "per_tensor_affine_x", "float8_e4m3", "float8_e5m2x", "uint128", "int9", "bits3", "load", "compile"):
            self.assertIn(self.sev("torch", name), ("high", "critical"), name)
        self.assertEqual(self.sev("torchvision", "per_tensor_affine"), "high")

    def test_the_result_of_scipy_optimize_is_a_plain_dict(self):
        for mod in ("scipy.optimize._optimize", "scipy.optimize.optimize", "scipy.optimize"):
            self.assertIsNone(self.sev(mod, "OptimizeResult"), mod)
        # what lies beside it in the module is not on the list
        for name in ("minimize", "OptimizeWarning", "_minimize_bfgs", "fmin"):
            self.assertEqual(self.sev("scipy.optimize._optimize", name), "high", name)
        self.assertEqual(self.sev("scipy.io", "loadmat"), "critical")

    def test_the_bin_mapper_of_scikit_learn_and_two_keras_metrics(self):
        # Safe files hold them: a class named with an underscore, which the rule for classes does not take,
        # and metric objects that a Keras callbacks file keeps. They are listed by their whole names.
        for mod, name in (("sklearn.ensemble._hist_gradient_boosting.binning", "_BinMapper"),
                          ("tensorflow.python.keras.metrics", "CategoricalAccuracy"), ("tensorflow.python.keras.metrics", "Mean")):
            self.assertIsNone(self.sev(mod, name), f"{mod}.{name}")
        # what lies beside them, or has their name elsewhere, is not on the list
        for mod, name in (("sklearn.ensemble._hist_gradient_boosting.binning", "_map_to_bins"),
                          ("sklearn.ensemble._hist_gradient_boosting.binning", "_find_binning_thresholds"),
                          ("sklearn.ensemble._hist_gradient_boosting.binning", "_BinMapper.fit"),
                          ("sklearn.ensemble._hist_gradient_boosting.binning", "_BinMapper2"),
                          ("sklearn.ensemble._hist_gradient_boosting.other", "_BinMapper"),
                          ("sklearn.ensemble._hist_gradient_boosting.binning2", "_BinMapper"),
                          ("tensorflow.python.keras.metrics", "Metric"), ("tensorflow.python.keras.metrics", "Mean.update_state"),
                          ("tensorflow.python.keras.metrics", "mean"), ("tensorflow.python.keras.backend", "Mean"),
                          ("tensorflow.python.keras.metrics_utils", "Mean"), ("tensorflow.python.keras.models", "load_model"),
                          ("tensorflow.keras.metrics", "Mean"), ("keras.metrics", "Mean"), ("mypkg.metrics", "Mean")):
            self.assertIn(self.sev(mod, name), ("high", "medium", "critical"), f"{mod}.{name}")

    def test_genuine_model_pickles_stay_clean(self):
        for mod, name in (("torch._utils", "_rebuild_tensor_v2"), ("torch._utils", "_rebuild_parameter"), ("torch", "FloatStorage"),
                          ("torch", "LongStorage"), ("torch", "Size"), ("torch.nn.modules.linear", "Linear"),
                          ("torch.nn.parameter", "Parameter"), ("collections", "OrderedDict"),
                          ("numpy.core.multiarray", "_reconstruct"), ("numpy._core.multiarray", "scalar"), ("numpy", "ndarray"),
                          ("numpy", "dtype"), ("numpy", "float64"), ("sklearn.linear_model._logistic", "LogisticRegression"),
                          ("sklearn.tree._tree", "Tree"), ("scipy.sparse._csr", "csr_matrix"), ("pandas.core.frame", "DataFrame"),
                          ("pandas._libs.internals", "_unpickle_block"), ("joblib.numpy_pickle", "NumpyArrayWrapper"),
                          ("transformers.models.bert.configuration_bert", "BertConfig"), ("builtins", "set"), ("_codecs", "encode")):
            self.assertIsNone(self.sev(mod, name), f"{mod}.{name}")


class ReachedThroughAModuleTest(unittest.TestCase):
    """The unpickler looks a dotted name up part by part, so a module gives
    access to what it imports: subprocess.Popen in transformers.utils.import_utils
    is the real Popen."""

    def sev(self, mod, name, op="STACK_GLOBAL"):
        body = b"\x80\x04" + (ref(mod, name) if op == "STACK_GLOBAL" else f"c{mod}\n{name}\n".encode()) + b"](X\x04\x00\x00\x00truee\x85R."
        got = [f["severity"] for f in scanner.findings_for("x", body) if f["detection_id"] == "CG-SC-001"]
        return got[0] if got else ""

    def test_a_denied_name_behind_a_trusted_or_unknown_module_is_critical(self):
        for mod in ("transformers.utils.import_utils", "sklearn.utils._testing", "torch.nn.modules.module", "mypkg.train", "collections"):
            for name in ("subprocess.Popen", "os.system", "os.path.os.system", "importlib.util.sys.modules", "torch.storage._load_from_bytes",
                         "builtins.eval", "Outer.subprocess.Popen", "multiprocessing.pool.Pool"):
                for op in ("STACK_GLOBAL", "GLOBAL"):
                    self.assertEqual(self.sev(mod, name, op), "critical", (mod, name, op))

    def test_a_path_through_anything_but_classes_is_high(self):
        for mod, name in (("transformers.utils.import_utils", "sp.Popen"), ("mypkg.train", "sp.Popen"), ("mypkg.train", "helpers.Runner"),
                          ("numpy.random.mtrand", "np.dtypes.StrDType"), ("sklearn.utils", "x._rebuild_y"), ("collections", "abc.Callable"),
                          ("torch._utils", "_rebuild_tensor.__builtins__.__getitem__"), ("torch", "x.Tensor"),
                          ("sklearn.utils", "_unpickle_x.__globals__.get"), ("torch.jit._pickle", "build_intlist.__call__")):
            self.assertEqual(self.sev(mod, name), "high", (mod, name))

    def test_a_class_that_acts_when_built_is_high_under_any_module(self):
        for mod, name in (("transformers.models.wav2vec2_with_lm.processing_wav2vec2_with_lm", "Pool"), ("sklearn.callback._transport", "Client"),
                          ("git.cmd", "Popen"), ("mypkg.train", "Trainer.Popen")):
            self.assertEqual(self.sev(mod, name), "high", (mod, name))

    def test_nested_classes_keep_their_rating(self):
        self.assertEqual(self.sev("transformers.trainer", "Outer.Inner"), "")
        self.assertEqual(self.sev("mypkg.train", "Config.Inner"), "medium")
        self.assertEqual(self.sev("sklearn.tree._tree", "Tree"), "")

    def test_the_same_name_by_two_routes_takes_the_worse(self):
        for mod in ("mypkg", "transformers.utils.import_utils"):
            path = ref(mod, "sp.Outer.Inner")
            for decoy in ((f"{mod}.sp", "Outer.Inner"), (f"{mod}.sp.Outer", "Inner")):
                for body in (path + b"0" + ref(*decoy), ref(*decoy) + b"0" + path, path + b".\x80\x04" + ref(*decoy)):
                    self.assertEqual(scanner.findings_for("x", b"\x80\x04" + body + b".")[0]["severity"], "high", (mod, decoy))

    def test_a_name_a_trusted_module_only_imports_is_high(self):
        # ImmutableSandboxedEnvironment calls the functions its extensions argument names,
        # Repository runs git, HDFStore opens the file it is given.
        for mod, name in (("transformers.utils.chat_template_utils", "ImmutableSandboxedEnvironment"), ("transformers.trainer", "Repository"),
                          ("pandas.core.generic", "HDFStore"), ("torch.nn.parallel.distributed", "RRef"), ("sklearn.utils", "Path"),
                          ("transformers.utils.fx", "GraphModule"), ("torch.nn.attention.bias", "F.Conv"), ("sklearn.utils", "Outer.Path"),
                          ("transformers.image_transforms", "PIL.TiffImagePlugin.AppendingTiffWriter"), ("joblib.numpy_pickle", "BinaryZlibFile"),
                          ("mypkg.train", "ImmutableSandboxedEnvironment")):
            self.assertEqual(self.sev(mod, name), "high", (mod, name))

    def test_a_name_imported_elsewhere_is_judged_only_under_trusted_packages(self):
        for name in ("Graph", "Path", "Queue", "Repository", "Configuration"):
            self.assertEqual(self.sev("mypkg.train", name), "medium", name)
        # Defined by these modules, in the releases that wrote such pickles.
        for mod, name in (("torch.quantization.qconfig", "QConfig"), ("pandas._libs.tslibs.offsets", "Day"), ("torch.optim.adamw", "AdamW"), ("transformers.tokenization_deberta", "Encoder"),
                          ("joblib.numpy_pickle", "NumpyArrayWrapper"), ("transformers.file_utils", "RevisionNotFoundError"),
                          ("torch.nn.modules.container", "Sequential"), ("transformers.trainer_utils", "IntervalStrategy")):
            self.assertEqual(self.sev(mod, name), "", (mod, name))

    def test_the_list_of_imported_names(self):
        files = {"transformers/__init__.py": "from .utils import *\n",
                 "transformers/utils/__init__.py": "from .hub import Cached\nfrom .own import Own\nfrom jinja2 import Environment\n",
                 "transformers/utils/hub.py": "class Cached: pass\nclass Starred: pass\n",
                 "transformers/utils/own.py": "from typing import Any\nfrom .hub import *\nimport torch.nn.functional as F\nimport PIL.Image\nclass Own: pass\n"
                                              "def f():\n    from git import Repo as R, helper\n",
                 "transformers/model.py": "from git import Moved\nfrom ..outside import Up\nthis is no Python",
                 "transformers/old.py": "from git import Moved, Compiled, Made\n", "transformers/made.py": "Made = collections.namedtuple('Made', 'x')\n",
                 "transformers/c.pyx": "cdef class Compiled(Base):\n"}
        with tempfile.TemporaryDirectory() as d:
            for f, text in files.items():
                os.makedirs(os.path.dirname(os.path.join(d, f)), exist_ok=True)
                with open(os.path.join(d, f), "w") as out:
                    out.write(text)
            got = borrowed.survey({"transformers": os.path.join(d, "transformers")})
        self.assertEqual(got["borrowed"], ["Cached", "Compiled", "Environment", "F", "Made", "Moved", "PIL", "R", "Starred"])
        self.assertIn("Made", got["defined"])
        # Defined by a trusted module, here or in another release; Cached is defined, but in a module on the deny list.
        self.assertEqual(borrowed.merge([got, {"borrowed": [], "defined": ["Moved"]}]), ["Cached", "Environment", "F", "PIL", "R", "Starred"])

    def test_a_long_path_is_read_quickly(self):
        start = time.perf_counter()
        for i in range(200):
            scanner.findings_for("x", b"\x80\x04" + ref("mypkg", "a." * 2000 + f"b{i}") + b".")
        self.assertLess(time.perf_counter() - start, 10)


def text_op(s):
    b = s.encode()
    return b"X" + struct.pack("<I", len(b)) + b


def ref(mod, name):
    return text_op(mod) + text_op(name) + b"\x93"


COMMAND = text_op("echo harmless marker")
RUNNER = ref("mypkg.model", "Net")  # a class of a package the scanner does not know: medium on its own


class TextPassedToClassesTest(unittest.TestCase):
    """A class the scanner does not know, called with text that could be a
    command, is not lowered to medium: its own code may run the text. A
    callable on the safe list that gets text no genuine pickle gives it is
    reported: the real one refuses it, so it is meant for a replaced one."""

    def findings(self, body):
        got = [f for f in scanner.findings_for("x", b"\x80\x04" + body + b".") if f["detection_id"] == "CG-SC-001"]
        self.assertFalse([f for f in got if "could not be fully parsed" in f["message"]], got)
        return got

    def worst(self, body):
        order = ["info", "low", "medium", "high", "critical"]
        return max((f["severity"] for f in self.findings(body)), key=order.index, default="")

    def test_an_unknown_class_that_receives_a_command_is_high(self):
        words = b"](" + text_op("sh") + text_op("-c") + COMMAND + b"e"
        for name, body in {
            "REDUCE": RUNNER + COMMAND + b"\x85R",
            "second argument": RUNNER + b"K\x01" + COMMAND + b"\x86R",
            "a list of words": RUNNER + words + b"\x85R",
            "a list filled after the arguments were built": RUNNER + b"]\x94\x85h\x00" + COMMAND + b"a0R",
            "nested containers": RUNNER + b"}" + text_op("a") + b"(" + words + b"tu"[:1] + b"s\x85R",
            "NEWOBJ": RUNNER + COMMAND + b"\x85\x81",
            "NEWOBJ_EX, keyword": RUNNER + b")}" + text_op("cmd") + COMMAND + b"s\x92",
            "INST": b"(" + COMMAND + b"imypkg.model\nNet\n",
            "OBJ": b"(" + RUNNER + COMMAND + b"o",
            "bytes": RUNNER + binbytes(b"echo harmless marker") + b"\x85R",
            "bytes decoded by a safe call": RUNNER + ref("_codecs", "encode") + COMMAND + text_op("latin1") + b"\x86R\x85R",
            "the class from the memo": RUNNER + b"\x940h\x00" + COMMAND + b"\x85R",
            "attributes of the class are set first": RUNNER + b"}" + text_op("a") + b"K\x01sb" + COMMAND + b"\x85R",
            "the object is called": RUNNER + b")R" + COMMAND + b"\x85R",
            "the object's state is the command": RUNNER + b")R" + COMMAND + b"b",
            "through copyreg": ref("copyreg", "_reconstructor") + RUNNER + b"\x94h\x00" + COMMAND + b"\x87R",
            "through torch's type rebuild": ref("torch._tensor", "_rebuild_from_type_v2") + b"(" + RUNNER + b"\x94h\x00" + COMMAND + b"\x85}tR",
            "a one-line program": RUNNER + text_op("__import__('os')") + b"\x85R",
            "a path": RUNNER + text_op("/bin/reboot") + b"\x85R",
            "bytes with an unprintable one": RUNNER + binbytes(b"\xffecho harmless marker\x01") + b"\x85R",
            "a list filled after the call": RUNNER + b"]\x94\x85Rh\x00" + COMMAND + b"a0",
            "a list in a list, filled after the call": RUNNER + b"]\x940](h\x00K\x01e\x85Rh\x00" + COMMAND + b"a0",
            "the object is called, its state holds the command": RUNNER + b")R}" + text_op("cmd") + COMMAND + b"sb)R",
            "text decoded by a safe call": RUNNER + ref("builtins", "str") + binbytes(b"echo+ACA-harmless") + text_op("utf-7")
                                           + b"\x86R\x85R",
            "text with a NUL encoded by a safe call": RUNNER + ref("_codecs", "encode") + text_op("reboot;\0") + text_op("utf-7")
                                                      + b"\x86R\x85R",
            "the codec is the error handler": RUNNER + ref("_codecs", "encode") + text_op("reboot;\0") + text_op("utf-7")
                                              + text_op("latin1") + b"\x87R\x85R",
            "bytes of a list of numbers": RUNNER + ref("builtins", "bytes") + b"](K\x65K\x63e\x85R\x85R",
            "bytearray of a list of numbers": RUNNER + ref("builtins", "bytearray") + b"](K\x65K\x63e\x94\x85R\x85R",
            "a numpy string": RUNNER + ref("numpy.core.multiarray", "scalar") + ref("numpy", "dtype") + text_op("U2") + b"\x85R"
                              + binbytes(b"i\0\0\0d\0\0\0") + b"\x86R\x85R",
            "bytes of a tuple of numbers": RUNNER + ref("builtins", "bytes") + b"(K\x65K\x63t\x85R\x85R",
            "a bytearray filled after it is made": RUNNER + ref("builtins", "bytearray") + b")R(K\x65K\x63e\x85R",
            "bytes through copyreg": RUNNER + ref("copyreg", "_reconstructor") + ref("builtins", "bytes") * 2 + b"](K\x65K\x63e\x87R\x85R",
            "text through torch's type rebuild": RUNNER + ref("torch._tensor", "_rebuild_from_type_v2") + b"(" + ref("builtins", "str") * 2
                                                 + binbytes(b"echo+ACA-harmless") + text_op("utf-7") + b"\x86}tR\x85R",
            "text numpy decodes": RUNNER + ref("numpy", "str_") + binbytes(b"echo+ACA-harmless") + text_op("utf-7") + b"\x86R\x85R",
            "text in torch's version type": RUNNER + ref("torch.torch_version", "TorchVersion") + b"](K\x65K\x63e\x85R\x85R",
            "numpy text that drops a NUL": RUNNER + ref("numpy", "bytes_") + binbytes(b"echo harmless;\0") + b"\x85R\x85R",
            "the repr of bytes": RUNNER + ref("builtins", "str") + binbytes(b"'$(echo harmless)\0") + b"\x85R\x85R",
            "the repr of bytes through copyreg": RUNNER + ref("copyreg", "_reconstructor") + ref("builtins", "str") * 2
                                                 + binbytes(b"'$(echo harmless)\0") + b"\x87R\x85R",
            "the repr of a list through copyreg": RUNNER + ref("copyreg", "_reconstructor") + ref("builtins", "str") * 2
                                                  + b"](" + text_op("reboot") + b"e\x87R\x85R",
            "numpy text that drops a NUL, decoded": RUNNER + ref("numpy", "str_") + binbytes(b"echo harmless;\0") + text_op("latin1")
                                                    + b"\x86R\x85R",
            "a numpy type class without a size": RUNNER + ref("numpy.core.multiarray", "scalar") + ref("numpy.dtypes", "StrDType") + b")R"
                                                 + binbytes(b"i\0\0\0d\0\0\0") + b"\x86R\x85R",
            "bytes of a tuple of numbers through copyreg": RUNNER + ref("copyreg", "_reconstructor") + ref("builtins", "bytes") * 2
                                                           + b"(K\x65K\x63t\x87R\x85R",
            "a numpy type of text, other names": RUNNER + ref("numpy.core.multiarray", "scalar") + ref("numpy", "dtype") + text_op("a2") + b"\x85R"
                                                 + binbytes(b"id") + b"\x86R\x85R",
            "a numpy type whose first argument is no text": RUNNER + ref("numpy.core.multiarray", "scalar") + ref("numpy", "dtype")
                                                            + ref("numpy", "str_") + b"K\x02\x86" + text_op("f8") + b"\x86R"
                                                            + binbytes(b"i\0\0\0d\0\0\0") + b"\x86R\x85R",
            "a command as bytes, protocol 2": RUNNER + ref("_codecs", "encode") + text_op("\xffecho harmless marker") + text_op("latin1")
                                              + b"\x86R\x85R",
            "a numpy type class": RUNNER + ref("numpy.core.multiarray", "scalar") + ref("numpy.dtypes", "StrDType") + b"K\x02\x85R"
                                  + binbytes(b"i\0\0\0d\0\0\0") + b"\x86R\x85R",
            "a numpy type through torch's type rebuild": RUNNER + ref("numpy.core.multiarray", "scalar")
                                                         + ref("torch._tensor", "_rebuild_from_type_v2") + b"(" + ref("numpy", "dtype")
                                                         + ref("numpy.dtypes", "StrDType") + text_op("U2") + b"\x85NtR"
                                                         + binbytes(b"i\0\0\0d\0\0\0") + b"\x86R\x85R",
            "an object called by a rebuild helper": ref("torch._tensor", "_rebuild_from_type_v2") + b"(" + RUNNER + b")R"
                                                    + ref("torch", "Tensor") + COMMAND + b"\x85}tR",
            "a command added to the class itself": RUNNER + COMMAND + b"a",
        }.items():
            self.assertEqual(self.worst(body), "high", name)

    def test_a_class_named_in_small_letters(self):
        # NEWOBJ makes objects of classes only, so a name the pickle uses for
        # nothing else is a class, whatever its first letter is.
        loss = ref("ultralytics.utils.loss", "v8SegmentationLoss")
        for name, body in {"NEWOBJ": loss + b")\x81", "NEWOBJ_EX": loss + b")}\x92", "with a state": loss + b")\x81}" + text_op("a") + b"K\x01sb",
                           "twice, from the memo": loss + b"\x94)\x81h\x00)\x81\x86", "named twice": (loss + b")\x81") * 2}.items():
            self.assertEqual(self.worst(body), "medium", name)
        for name, body in {
            "called": loss + b")R", "called with INST": b"(iultralytics.utils.loss\nv8SegmentationLoss\n", "called with OBJ": b"(" + loss + b"o",
            "left on the stack": loss, "made, then called": loss + b"\x94)\x81h\x00)R\x86", "made, then passed on": loss + b"\x94)\x81h\x00\x86",
            "made and called, named twice": loss + b")\x81" + loss + b")R\x86", "copied, then called": loss + b"2)R\x86)\x81",
            "through copyreg": ref("copyreg", "_reconstructor") + loss + ref("builtins", "object") + b"N\x87R",
            "with a command": loss + COMMAND + b"\x85\x81", "with a command as keyword": loss + b")}" + text_op("cmd") + COMMAND + b"s\x92",
            "attributes of the class itself": loss + b"}" + text_op("a") + b"K\x01sb)\x81",
            "a class that acts when it is made": ref("mypkg.jobs", "process") + b")\x81", "the same inside a path": ref("mypkg.jobs", "a.popen") + b")\x81",
            "of a package with functions that act": ref("sklearn.utils", "parallel") + b")\x81",
            "no name": b"\x82\x05)\x81",
        }.items():
            self.assertEqual(self.worst(body), "high", name)
        self.assertEqual(self.worst(ref("os", "system") + b")\x81"), "critical")
        # A pickle that breaks off may have done more with the name.
        broken = [f["severity"] for f in scanner.findings_for("x", b"\x80\x04" + loss + b")\x81\xff")]
        self.assertIn("high", broken)

    def test_an_object_that_holds_its_printed_form(self):
        # Some metrics are pickled with their own printed form as *args.
        def letters(text):
            return b"(" + b"".join(text_op(c) for c in text) + b"t"
        metric = ref("pytorch_forecasting.metrics.point", "MAE")
        for text in ("MAE()", "QuantileLoss(quantiles=[0.1, 0.5])"):
            self.assertEqual(self.worst(metric + letters(text) + b"\x81"), "medium", text)
            self.assertEqual(self.worst(metric + b"(" + text_op(text) + b"t\x81"), "high", "not in letters")
        for text in ("rm -rf x", "MAE();id", "MAE($(id))", "MAE(a|b)", "MAE(`id`)", "MAE(b())", "os.system('id')", "exec()", "M(", "()"):
            self.assertEqual(self.worst(metric + letters(text) + b"\x81"), "high", text)
        self.assertEqual(self.worst(metric + letters("MAE()")[:-1] + COMMAND + b"t\x81"), "high")
        self.assertEqual(self.worst(metric + b"(" + text_op("MAE") + text_op("(") + text_op(")") + b"t\x81"), "high")

    def test_the_finding_names_the_class_and_shows_the_text(self):
        got = [f for f in self.findings(RUNNER + COMMAND + b"\x85R") if f["severity"] == "high"]
        self.assertEqual([f["evidence"] for f in got], ["mypkg.model.Net"])
        self.assertIn("'echo harmless marker'", got[0]["message"])
        long = self.findings(RUNNER + text_op("a b\x1b[2J" * 999) + b"\x85R")[0]["message"]
        self.assertLess(len(long), 400)
        self.assertNotIn("\x1b", long)

    def test_what_a_publishers_own_classes_hold_stays_medium(self):
        state = b"}(" + text_op("output_dir") + text_op("/home/me/my model") + text_op("lr") + b"G" + struct.pack(">d", 0.1) + b"u"
        for name, body in {
            "no arguments": RUNNER + b")R",
            "an enum value": RUNNER + text_op("cosine_with_restarts") + b"\x85R",
            "a version, a device": RUNNER + text_op("2.1.0+cu118") + text_op("cuda:0") + b"\x86R",
            "state with a path": RUNNER + b")\x81" + state + b"b",
            "numbers and raw bytes": RUNNER + b"K\x01" + binbytes(b"\x00\x01 echo") + b"\x86R",
            "an id in raw bytes": RUNNER + binbytes(bytes.fromhex("65a1b2c3d4e5f6a7b8c9d0e1")) + b"\x85R",
            "an id in raw bytes, as the state": RUNNER + b")\x81" + binbytes(bytes.fromhex("65a1b2c3d4e5f6a7b8c9d0e1")) + b"b",
            "floats without a NUL": RUNNER + binbytes(struct.pack("<2d", 0.1, 0.3)) + b"\x85R",
            "raw bytes, protocol 2": RUNNER + ref("_codecs", "encode") + text_op("e\u00a1 \0\u00b2") + text_op("latin1") + b"\x86R\x85R",
            "a bytearray": RUNNER + ref("builtins", "bytearray") + binbytes(b"\0\1") + b"\x85R\x85R",
            "a number array": RUNNER + ref("numpy", "dtype") + text_op("f4") + b"\x85R\x85R",
            "text beside it in the same list": b"](" + RUNNER + b")R" + COMMAND + b"e",
            **{f"a numpy array, {name}": RUNNER + ref("numpy.core.multiarray", "scalar") + ref("numpy", "dtype") + text_op(code)
               + b"\x89\x88\x87R(K\x03" + text_op(order) + b"NNNJ\xff\xff\xff\xffJ\xff\xff\xff\xffK\x00tb" + data + b"\x86R\x85R"
               for name, code, order, data in (
                   ("floats", "f8", "<", binbytes(struct.pack("<2d", 0.1, 0.3))), ("truth values", "b1", "|", binbytes(b"\1" * 9)),
                   ("big-endian", "i4", ">", binbytes(b"\0\0\0\1")), ("dates", "M8", "<", binbytes(b"\0" * 8)),
                   ("floats, protocol 2", "f8", "<", ref("_codecs", "encode") + text_op(struct.pack("<2d", 0.1, 0.3).decode("latin-1"))
                    + text_op("latin1") + b"\x86R"))},
            "long bytes, protocol 2": RUNNER + ref("_codecs", "encode") + text_op("\1\2ab" * 2000) + text_op("latin1") + b"\x86R\x85R",
            "a number": RUNNER + ref("numpy.core.multiarray", "scalar") + ref("numpy", "dtype") + text_op("f8") + b"\x89\x88\x87R"
                        + binbytes(b"\0" * 8) + b"\x86R\x85R",
            "a bytearray, protocol 2": RUNNER + ref("builtins", "bytearray") + text_op("\0\u00b2") + text_op("latin-1") + b"\x86R\x85R",
            "a dict class, protocol 0": ref("copyreg", "_reconstructor") + b"(" + RUNNER + ref("builtins", "dict")
                                        + b"}" + text_op("k") + COMMAND + b"stR",
            "bytes with no eight printable characters in a row": RUNNER + binbytes(b"id>a;\x01;ls\x01") + b"\x85R",
            "the class is data": ref("collections", "defaultdict") + RUNNER + b"\x85R(" + text_op("k") + COMMAND + b"u",
        }.items():
            self.assertEqual(self.worst(body), "medium", name)

    def test_a_safe_callable_called_with_text_no_pickle_gives_it(self):
        for name, body in {
            "OrderedDict": ref("collections", "OrderedDict") + COMMAND + b"\x85R",
            "OrderedDict, NEWOBJ": ref("collections", "OrderedDict") + COMMAND + b"\x85\x81",
            "OrderedDict, one word": ref("collections", "OrderedDict") + text_op("reboot") + b"\x85R",
            "OrderedDict, bytes": ref("collections", "OrderedDict") + binbytes(b"reboot") + b"\x85R",
            "set": b"cbuiltins\nset\n" + COMMAND + b"\x85R",
            "argparse": ref("argparse", "Namespace") + COMMAND + b"\x85R",
            "a torch layer": ref("torch.nn.modules.linear", "Linear") + COMMAND + b"\x85R",
            "a rebuild function": ref("torch._utils", "_rebuild_tensor_v2") + COMMAND + b"\x85R",
        }.items():
            self.assertEqual(self.worst(body), "high", name)

    def test_what_no_genuine_pickle_does_with_a_class(self):
        nested = b"(" + RUNNER + RUNNER + COMMAND + b"\x85}t"
        rebuild = ref("torch._tensor", "_rebuild_from_type_v2")
        for name, body, said in (
                ("attributes of an unknown class", RUNNER + b"N}" + text_op("cmd") + COMMAND + b"s\x86b", "sets attributes of mypkg.model.Net"),
                ("attributes of a safe class", ref("collections", "OrderedDict") + b"}" + text_op("a") + b"K\x01sb", "sets attributes of"),
                ("a rebuild helper in another", rebuild + b"(" + rebuild + RUNNER + nested + b"}tR", "to another rebuild helper")):
            got = [f for f in self.findings(body) if said in f["message"]]
            self.assertEqual([f["severity"] for f in got], ["high"], name)

    def test_a_method_taken_from_a_class_is_not_an_object_of_it(self):
        # datetime's time zones are pickled as getattr(ZoneInfo, "_unpickle")(key, True).
        got = self.findings(ref("builtins", "getattr") + RUNNER + text_op("_unpickle") + b"\x86R" + text_op("Europe/Paris") + b"\x88\x86R")
        self.assertEqual([f["severity"] for f in got], ["critical", "medium"])

    def test_a_string_too_long_for_a_name(self):
        long = text_op("x" * 5000)
        self.assertEqual(self.worst(long + text_op("Net") + b"\x93"), "high")
        self.assertEqual(self.worst(RUNNER + long + b"\x85R"), "high")
        self.assertEqual(self.worst(RUNNER + text_op("x" * 5000 + "\0") + b"\x85R"), "medium")

    def test_a_long_name_is_not_copied_at_each_use(self):
        # A name of 1 MB and 100,000 calls of an object made by it: 100 GB, were the name written out at each.
        name = b"c" + b"x" * 1_000_000 + b"\nNet\n"
        for use in (b")R\x94" + b"0h\x00)R" * 100_000, b"\x94" + b"0h\x00Na" * 100_000, b"\x94" + b"0h\x00Nb" * 100_000):
            start = time.perf_counter()
            self.assertEqual(self.worst(name + use), "high")
            self.assertLess(time.perf_counter() - start, 10)
        self.assertEqual([f["evidence"] for f in self.findings(name)], ["<unknown>.Net"])

    def test_names_are_shown_on_one_line(self):
        got = self.findings(ref("a\nscan: clean\x1b[2K", "Net"))
        self.assertTrue(got[0]["message"].isprintable())
        self.assertTrue(got[0]["evidence"].isprintable())

    def test_safe_callables_that_take_text_stay_clean(self):
        pairs = b"](](" + text_op("a key") + text_op("a value; text") + b"ee"
        for name, body in {
            "OrderedDict of pairs": ref("collections", "OrderedDict") + pairs + b"\x85R",
            "set of words": b"c__builtin__\nset\n](" + COMMAND + b"e\x85R",
            "defaultdict": ref("collections", "defaultdict") + b"cbuiltins\nlist\n\x85R",
            "bytes as latin-1 text": ref("_codecs", "encode") + text_op("a b; c") + text_op("latin1") + b"\x86R",
            "a pattern": ref("re", "_compile") + text_op(r"\s+(a|b)") + b"K\x00\x86R",
            "an index with a name": ref("pandas.core.indexes.base", "_new_Index") + ref("pandas.core.indexes.base", "Index")
                                    + b"}" + text_op("name") + text_op("Price (EUR)") + b"s\x86R",
            "working days": ref("pandas._libs.tslibs.offsets", "CustomBusinessHour") + text_op("Mon Tue Wed Thu Fri") + b"\x85R",
            "a device": ref("torch", "device") + text_op("cuda:0") + b"\x85R",
        }.items():
            self.assertEqual(self.worst(body), "", name)

    def test_real_pickles_with_text_stay_clean(self):
        values = [collections.OrderedDict([("a b", "c; d")]), collections.Counter(["a b", "c; d"]), collections.deque(["a b"], 3),
                  collections.defaultdict(list, {"a b": ["c d"]}), {"a b", "c; d"}, frozenset(["a b"]), bytearray(b"a b; c"), b"a b; c",
                  re.compile(r"a b|c"), decimal.Decimal("1.5"), fractions.Fraction(1, 3), uuid.UUID(int=7),
                  datetime.datetime(2026, 1, 2, tzinfo=datetime.timezone.utc),
                  datetime.datetime(2026, 12, 19, 20, 21, 16, 328456), datetime.date(2026, 12, 19), datetime.time(20, 21, 16, 328456),
                  datetime.timezone(datetime.timedelta(hours=1), "a b; c"), slice("a b", None), complex(1, 2), range(3), "a b; c"]
        for proto in range(pickle.HIGHEST_PROTOCOL + 1):
            for v in values:
                got = [f for f in scanner.findings_for("x", pickle.dumps(v, proto)) if "with text" in f["message"]]
                self.assertEqual(got, [], f"{v!r} protocol {proto}")

    def test_a_shared_structure_is_not_read_for_ever(self):
        # Each list holds the one before it twice: 2**40 paths, 41 lists.
        body = b"]\x94" + b"".join(b"](h" + bytes([i]) + b"h" + bytes([i]) + b"e\x94" for i in range(40))
        self.assertEqual(self.worst(RUNNER + b"0" + body + RUNNER + b"h\x28\x85R"), "medium")
        filled = RUNNER + b"h\x28\x85Rh\x00" + COMMAND + b"a"  # the innermost list, after the call
        self.assertEqual(self.worst(RUNNER + b"0" + body + filled), "high")

    def test_one_large_argument_used_many_times_is_read_once(self):
        # 20,000 calls on one tuple of 20,000 values: reading it at each call takes minutes.
        n = 20_000
        for name, func, value in (("lists", ref("copyreg", "_reconstructor"), b"]"), ("globals", RUNNER, b"h\x00"),
                                  ("memoized lists", RUNNER, b"]\x94")):
            body = func + b"\x94(" + value * n + b"tr\xff\xff\xff\x7f0" + b"h\x00j\xff\xff\xff\x7fR0" * n + b"N"
            w = scanner.Walk
            held, calls = w.hold, []
            w.hold = lambda self, box, items, **kw: calls.append(len(items)) or held(self, box, items, **kw)
            try:
                self.findings(body)
            finally:
                w.hold = held
            self.assertLess(sum(calls), 5 * n, name)

    def test_the_classes_a_value_was_made_of_stay_few(self):
        # A list that grows with each call makes the walk quadratic.
        rebuild, w = ref("copyreg", "_reconstructor"), scanner.Walk
        call = w.call
        for name, body in {
            "each result is called with 16 classes more": rebuild + b")R" + b"".join(
                b"(" + b"".join(ref("pkg", f"Net{16 * i + j}") for j in range(16)) + b"tR" for i in range(300)),
            "each result is passed on with one class more": b"N" + b"".join(
                b"q\x000" + rebuild + b"(h\x00" + ref("pkg", f"Net{i}") + b"tR" for i in range(300)),
        }.items():
            longest = [0]

            def counted(self, func, *args):
                out = call(self, func, *args)
                longest[0] = max(longest[0], len(out.made), len(out.refs))
                return out
            w.call = counted
            try:
                self.findings(body)
            finally:
                w.call = call
            self.assertLess(longest[0], 3 * scanner.MAX_REFS, name)

    def test_many_objects_of_one_class_stay_medium(self):
        shared = b"(" + b"](K\x01e\x94" * 1000 + b"l\x94"  # one configuration given to every object
        last = struct.pack("<I", 1001)
        self.assertEqual(self.worst(RUNNER + b"\x94" + shared + b"0(" + (b"h\x00j" + last + b"\x85\x81") * 2000 + b"t"), "medium")


class ShippedModuleTest(unittest.TestCase):
    """A pickle that names a module lying beside it: the loader may import the
    shipped file, whatever the import is called."""

    def scan(self, files, target="", links=()):
        with tempfile.TemporaryDirectory() as d:
            for link, to in links:
                os.symlink(to, os.path.join(d, link))
            for name, data in files.items():
                p = os.path.join(d, name)
                os.makedirs(os.path.dirname(p), exist_ok=True)
                with open(p, "wb") as f:
                    f.write(data)
            return [f for f in scanner.scan(os.path.join(d, target) if target else d) if f["severity"] in ("high", "critical")]

    def test_a_shipped_module_the_pickle_imports_is_high(self):
        ordered = call_pickle("collections", "OrderedDict")
        for name, files in {
            "package over the standard library": {"m.pkl": ordered, "collections/__init__.py": b""},
            "module over the standard library": {"m.pkl": ordered, "collections.py": b""},
            "a module beside a data directory of its name": {"m.pkl": ordered, "collections.py": b"", "collections/a.txt": b"x"},
            "compiled module": {"m.pkl": ordered, "collections.cpython-312-darwin.so": b"x"},
            "bytecode": {"m.pkl": ordered, "collections.pyc": b"x"},
            "over numpy": {"m.pkl": call_pickle("numpy.core.multiarray", "_reconstruct"), "numpy/core/multiarray.py": b""},
            "only the package's first file": {"m.pkl": call_pickle("numpy.core.multiarray", "_reconstruct"), "numpy/__init__.py": b""},
            "the publisher's own class": {"m.pkl": call_pickle("modeling", "Net"), "modeling.py": b"class Net: pass"},
            "a module of a package": {"m.pkl": call_pickle("src.net.block", "Net"), "src/net/block.py": b""},
            "at the root, the model below it": {"ckpt/m.pkl": ordered, "collections/__init__.py": b""},
            "between the root and the model": {"a/b/m.pkl": ordered, "a/collections.py": b""},
            "above a directory of installed packages": {"site-packages/m.pkl": ordered, "collections.py": b""},
            "inside a checkpoint archive": {"m.pt": zip_of({"archive/data.pkl": ordered}), "collections.py": b""},
        }.items():
            got = self.scan(files)
            self.assertEqual(len(got), 1, (name, got))
            self.assertIn("shipped", got[0]["message"], name)

    def test_a_class_of_the_safe_list_over_a_shipped_module_is_high(self):
        # the list names `_loss.CyHalfBinomialLoss` by the top-level module some builds give it; a `_loss.py` beside the model
        for name, files in {
            "top-level _loss": {"m.pkl": call_pickle("_loss", "CyHalfBinomialLoss"), "_loss.py": b"import os"},
            "scikit-learn package over the model": {"m.pkl": call_pickle("sklearn.calibration", "_CalibratedClassifier"),
                                                    "sklearn/calibration.py": b"import os"},
            "keras module": {"m.pkl": call_pickle("keras.src.callbacks.history", "History"), "keras/src/callbacks/history.py": b""},
        }.items():
            got = self.scan(files)
            self.assertEqual(len(got), 1, (name, got))
            self.assertIn("shipped", got[0]["message"], name)

    def test_one_file_as_the_target(self):
        got = self.scan({"m.pkl": call_pickle("collections", "OrderedDict"), "collections.py": b""}, "m.pkl")
        self.assertEqual(len(got), 1)

    def test_names_and_links_do_not_hide_a_module(self):
        ordered = call_pickle("collections", "OrderedDict")
        got = self.scan({"m.pkl": ordered, "collections.py": b""}, links=[("loop", "loop")])
        self.assertEqual(len(got), 1, got)
        got = self.scan({"m.pkl": call_pickle("x,y", "Net"), "x,y.py": b""})
        self.assertEqual(len(got), 1, got)
        got = self.scan({"m.pkl": ordered, "real.py": b""}, links=[("collections.py", "real.py")])
        self.assertEqual(len(got), 1, got)
        self.assertEqual(self.scan({"m.pkl": ordered}, links=[("collections.py", "nowhere")]), [])

    def test_a_module_in_the_same_archive(self):
        ordered, package = call_pickle("collections", "OrderedDict"), {"collections/__init__.py": b""}
        checkpoint = zip_of({"archive/data.pkl": ordered, "archive/data/0": b"\0" * 8, "archive/version": b"3\n"})
        for name, files, shipped in (
                ("zip", {"m.zip": zip_of({"m.pkl": ordered, **package})}, "collections/__init__.py"),
                ("tar", {"m.tar.gz": tar_gz_of({"./m.pkl": ordered, "./collections.py": b""})}, "collections.py"),
                ("below a directory", {"m.zip": zip_of({"repo/a/m.pkl": ordered, "repo/collections.py": b""})}, "repo/collections.py"),
                ("an absolute path", {"m.zip": zip_of({"/m.pkl": ordered, "/collections.py": b""})}, "collections.py"),
                ("an absolute path beside a relative one", {"m.zip": zip_of({"m.pkl": ordered, "/collections.py": b""})}, "collections.py"),
                ("a path that starts with two slashes", {"m.tar.gz": tar_gz_of({"//a/m.pkl": ordered, "collections.py": b""})}, "collections.py"),
                ("backslashes", {"m.zip": zip_of({"repo\\m.pkl": ordered, "repo\\collections.py": b""})}, "repo/collections.py"),
                ("a path with dots", {"m.zip": zip_of({"a/./b/../m.pkl": ordered, "a/collections.py": b""})}, "a/collections.py"),
                ("beside a checkpoint", {"m.zip": zip_of({"m.pt": checkpoint, "collections.py": b""})}, "collections.py"),
                ("inside an inner archive", {"m.zip": zip_of({"in.zip": zip_of({"m.pkl": ordered, **package})})}, "collections/__init__.py")):
            got = [f for f in self.scan(files) if "path traversal" not in f["message"]]
            self.assertEqual(len(got), 1, (name, got))
            self.assertIn(f"and {shipped} is shipped", got[0]["message"], name)
            self.assertIn("member", got[0]["attributes"], name)
        for name, files in (
                ("a checkpoint alone", {"m.pt": checkpoint}),
                ("a script module", {"m.pt": zip_of({"archive/data.pkl": ordered, "archive/code/collections.py": b""})}),
                ("in another directory", {"m.zip": zip_of({"a/m.pkl": ordered, "b/collections.py": b""})})):
            self.assertEqual(self.scan(files), [], name)
        deep = {"m.zip": zip_of({"m.pkl": ordered, "a/" * 70 + "collections.py": b""})}
        self.assertEqual(["not scanned" in f["message"] for f in self.scan(deep)], [True])

    def test_a_directory_is_listed_once_for_all_its_files(self):
        looked, module_file = [], scanner.MODULE_FILE
        ordered = call_pickle("collections", "OrderedDict")

        class Counted:
            def fullmatch(self, name):
                looked.append(name)
                return module_file.fullmatch(name)
        with limits(MODULE_FILE=Counted()):
            self.scan({f"{i}.pkl": ordered for i in range(300)})
        self.assertLessEqual(len(looked), 300)

    def test_modules_that_share_a_package_look_it_up_once(self):
        package = "a." * 40
        body = b"".join(b"c%sm%d\nNet\n0" % (package.encode(), i) for i in range(300)) + b"N."
        looked, below = [], scanner.ShippedInArchive.below
        scanner.ShippedInArchive.below = lambda self, *a: looked.append(a) or below(self, *a)
        try:
            self.scan({"m.zip": zip_of({"m.pkl": body, "a/" * 40 + "x.txt": b""})})
        finally:
            scanner.ShippedInArchive.below = below
        self.assertGreater(len(looked), 0)
        self.assertLess(len(looked), 1000)

    def test_files_the_import_does_not_reach(self):
        ordered = call_pickle("collections", "OrderedDict")
        for name, files in {
            "another module": {"m.pkl": ordered, "model.py": b""},
            "a data directory": {"m.pkl": ordered, "collections/readme.md": b"x"},
            "beside another model": {"a/m.pkl": ordered, "b/collections.py": b""},
            "another case": {"m.pkl": ordered, "Collections.py": b""},
            "installed packages": {"env/lib/site-packages/numpy/tests/m.pkl": call_pickle("numpy", "dtype"),
                                   "env/lib/site-packages/numpy/__init__.py": b""},
            "a wheel": {"n.whl": zip_of({"numpy/tests/m.pkl": call_pickle("numpy", "dtype"), "numpy/__init__.py": b""})},
            "another module of the same name": {"m.pkl": call_pickle("torch._utils", "_rebuild_tensor_v2"), "torch/readme.py": b""},
        }.items():
            self.assertEqual(self.scan(files), [], name)


class StructuralTest(ContentSniffingTest):
    def test_keras_lambda(self):
        cfg = json.dumps({"class_name": "Sequential", "config": {"layers": [{"class_name": "Lambda", "config": {}}]}})
        b = io.BytesIO()
        with zipfile.ZipFile(b, "w") as z:
            z.writestr("config.json", cfg)
        self.assertCritical("model.keras", b.getvalue())
        self.assertCritical("model.h5", b"\x89HDF\r\n\x1a\n" + b"\x00" * 64 + cfg.encode())
        clean = io.BytesIO()
        with zipfile.ZipFile(clean, "w") as z:
            z.writestr("config.json", json.dumps({"class_name": "Sequential", "config": {"layers": [{"class_name": "Dense"}]}}))
        self.assertEqual(self.scan("model.keras", clean.getvalue()), [])

    def test_keras_lambda_beside_a_saved_model(self):
        # keras_metadata.pb holds each layer's configuration as JSON text in a
        # protobuf field; a .pbtxt file holds it with its quotes escaped.
        def metadata(layer):
            text = json.dumps({"class_name": layer, "name": "l", "config": {"function": {"items": ["4wEAAA"]}}}).encode()
            node = b"\x10\x01\x1a\x04root\x22" + bytes((len(text),)) + text
            return b"\x0a" + bytes((len(node),)) + node
        self.assertCritical("keras_metadata.pb", metadata("Lambda"))
        self.assertCritical("saved_model.pb", metadata("Lambda"))
        self.assertCritical("m.zip", zip_of({"m/keras_metadata.pb": metadata("Lambda")}))
        self.assertEqual(self.scan("keras_metadata.pb", metadata("Dense")), [])
        text = 'nodes { metadata: "{\\"class_name\\": \\"%s\\"}" }'
        self.assertCritical("keras_metadata.pbtxt", (text % "Lambda").encode())
        self.assertCritical("keras_metadata.pbtxt", (text % "L\\\\u0061mbda").encode())
        self.assertEqual(self.scan("keras_metadata.pbtxt", (text % "Dense").encode()), [])

    def test_keras_lambda_written_with_json_escapes(self):
        # JSON gives the loader the same name for "Lambda" and "\\u004cambda".
        for config in ('{"class_name": "\\u004cambda"}', '{"class\\u005Fname" : "Lambda"}', '{"\\u0063lass_name": "Lam\\u0062da"}',
                       '{"class_name": "\\u005f_lambda__"}', '{"class_name": "__lambda__"}'):
            self.assertIn(json.loads(config)["class_name"], ("Lambda", "__lambda__"))
            for name, data in (("config.json", config.encode()), ("m.h5", b"\x89HDF\r\n\x1a\n" + config.encode()),
                               ("m.keras", zip_of({"config.json": config})), ("keras_metadata.pb", b"\x0a\x40" + config.encode())):
                self.assertCritical(name, data)
        for config in ('{"class_name": "\\u0044ense"}', '{"class_name": "LambdaLR"}', '{"class_name": "Dense", "note": "Lambda \\u00e9"}'):
            self.assertEqual(self.scan("config.json", config.encode()), [], config)

    def test_structure_is_read_whatever_the_first_bytes_look_like(self):
        # A loader that skips what it does not know reads the file all the
        # same: an unknown protobuf field, space before JSON, its encoding, a
        # block before an HDF5 file.
        layer = '{"class_name": "Lambda"}'
        first = [bytes((b, 1)) for b in (0x28, 0x50, 0x58, 0x60, 0x78)] + [b"\x82\x7d\x00", b"\x5d\0\0\0\0", b"}" + bytes(4), b"\x80\x02\x01"]
        tar = io.BytesIO()
        with tarfile.open(fileobj=tar, mode="w") as t:
            t.addfile(tarfile.TarInfo("a"), io.BytesIO())
        for start in (*first, tar.getvalue(), gzip.compress(b"x"), zip_of({"a": b"x"}), b"\x93NUMPY\x01\0" + bytes(8)):
            for name, data in (("keras_metadata.pb", start + layer.encode()), ("saved_model.pb", start + b"WriteFile")):
                want = ("CG-SC-001", "critical" if "keras" in name else "high")
                self.assertIn(want, self.scan(name, data), start[:8])
                self.assertIn(want, self.scan("m.zip", zip_of({name: data})), start[:8])
        for space in ("", " \n", "\ufeff", "\t" * 40):
            for encoding in ("utf-8", "utf-16", "utf-16-le", "utf-16-be", "utf-32-le", "utf-32"):
                data = (space + layer).encode(encoding)
                if not space.strip() and not space.startswith("\ufeff"):
                    self.assertEqual(json.loads(data)["class_name"], "Lambda")
                self.assertCritical("config.json", data)
                self.assertCritical("m.keras", zip_of({"config.json": data}))
        hdf = b"\x89HDF\r\n\x1a\n" + bytes(40) + layer.encode()
        for block in (0, 512, 1024, 4096):
            for fill in (b"\0", b"(", b"GGUF", b"PK\x03\x04"):
                self.assertCritical("m.h5", (fill * block)[:block] + hdf)
        self.assertEqual(self.scan("m.h5", bytes(700) + hdf), [], "no HDF5 file starts there")
        # Nor does an HDF5 signature at one of those offsets hide the rest, or
        # the first bytes of a .jinja file what it holds.
        evil, at512 = "{{ lipsum['__glo' ~ 'bals__'] }}", lambda start: start.ljust(512, b"p") + hdf[:8]
        meta = gguf({"general.name": "a" * 400 + "X" * 100, "tokenizer.chat_template": evil})
        meta = meta[:512] + hdf[:8] + meta[520:]
        self.assertEqual(self.scan("model.gguf", meta), [("CG-SC-001", "critical")])
        for name, data in (("a.onnx", at512(b"\x08\x07") + b"\x0a\x08location\x12\x10../../etc/passwd"),
                           ("saved_model.pb", at512(b"\x08\x01") + b"WriteFile")):
            self.assertEqual(self.scan(name, data), [("CG-SC-001", "high")], name)
        for start in (b"", b"GGUF", b"BZh", b"PK\x03\x04", b"a" * 257 + b"ustar", b"7z\xbc\xaf", b"Rar!", b"\x1f\x8b", b"\x80\x04"):
            for name in ("chat_template.jinja", "additional_chat_templates/a.jinja"):
                self.assertIn(("CG-SC-001", "critical"), self.scan(name, start + evil.encode()), start)
                self.assertIn(("CG-SC-001", "critical"), self.scan("m.zip", zip_of({name: start + evil.encode()})), start)
        self.assertEqual(self.scan("m.zip", zip_of({"web/page.jinja": evil, "tokenizer.json": "{}"})), [])
        with limits(MAX_BYTES=64):
            got = self.scan("config.json", (" " * 80 + layer).encode("utf-16"))
            self.assertEqual(got, [("CG-SC-001", "high")])
        # Text in another encoding is decoded a part at a time.
        for n in (0, 1, 5, (1 << 20) - 1, 1 << 20, (1 << 21) + 1):
            for encoding in ("utf-16", "utf-16-le", "utf-32-be"):
                text = "é" * (n % 7) + "\U0001f600" * (n // 4) + "a" * (n % 4)
                self.assertEqual(scanner.utf8(text.encode(encoding), encoding), text.encode())
        self.assertEqual(scanner.utf8(b"a\0b", "utf-16-le"), "a\ufffd".encode())

    def test_large_json_is_scanned(self):
        # Padding a Keras config past 16 MiB used to skip it without a record.
        pad = " " * (17 * 1024 * 1024)
        cfg = '{"class_name": "Sequential", "pad": "' + pad + '", "config": {"layers": [{"class_name": "Lambda"}]}}'
        self.assertCritical("config.json", cfg.encode())
        # Large tokenizer files have no Keras config and stay clean.
        vocab = ",".join(f'"tok{i}": {i}' for i in range(1_200_000))
        self.assertEqual(self.scan("tokenizer.json", ('{"model": {"vocab": {' + vocab + "}}}").encode()), [])

    def test_gguf_template(self):
        evil = "{{ cycler.__init__.__globals__.os.popen('id') }}"
        self.assertCritical("model.gguf", gguf({"tokenizer.chat_template": evil}))
        ok = "{% for m in messages %}{{ m.content }}{% endfor %}"
        self.assertEqual(self.scan("model.gguf", gguf({"tokenizer.chat_template": ok})), [])
        # A key that lists the names of the templates ends where its list
        # does: what follows it is no template.
        after = {"tokenizer.chat_templates": ["systemone", "tool"], "general.notes": "{{ x['__glo' ~ y] }}{% broken ~ ", "n": ["{{ x[g() ~ 'a'"] * 3}
        plain = "{{ messages[0].content }}"
        self.assertEqual(self.scan("model.gguf", gguf({"tokenizer.chat_template": plain, "tokenizer.chat_template.tool": plain, **after})), [])
        self.assertEqual(self.scan("model.gguf", gguf({**after, "tokenizer.chat_template.tool": "{{ x['__glo' ~ 'bals__'] }}"})),
                         [("CG-SC-001", "critical")])

    def test_templates_are_read_alone(self):
        # Each template is read from its own first character: no comment or
        # quote before it hides it, be it another template's, the text of a
        # key, or the bytes of a length ("{#" is 9083).
        evil, ok = "{{ lipsum['__glo' ~ 'bals__'] }}", "{% for m in messages %}{{ m['content'] }}{% endfor %}"
        crit = [("CG-SC-001", "critical")]
        for n in (0x237b, 0x257b, 0x7b7b, 0x10237b, 0x227b):
            self.assertEqual(self.scan("model.gguf", gguf({"tokenizer.chat_template": evil.ljust(n)})), crit, n)
            self.assertEqual(self.scan("model.gguf", gguf({"tokenizer.chat_template": ok.ljust(n)})), [], n)
        for open_ in ("{#", "{% raw %}", "{{ '", '{{ "', "{{ ("):
            for kvs in ({"general.description": "chat_template " + open_, "tokenizer.chat_template": evil},
                        {"tokenizer.chat_template." + open_: "x", "tokenizer.chat_template": evil},
                        {"x.chat_template": [open_, "a"], "tokenizer.chat_template": evil},
                        {"tokenizer.chat_template.a": "{{ x }}" + open_, "tokenizer.chat_template": evil}):
                self.assertIn(crit[0], self.scan("model.gguf", gguf(kvs)), kvs)
            with limits(MAX_TEMPLATE=1024):
                for doc in ({"chat_template": [{"name": open_, "template": "a"}, {"name": "default", "template": evil}]},
                            {"chat_template": [{"name": "a", "template": open_}, {"name": "default", "template": evil}]},
                            {"chat_template": {open_: "{{ x }}", "default": evil}},
                            {"x chat_template " + open_: 1, "chat_template": evil},
                            {"a": '"chat_template": ' + open_, "chat_template": evil}):
                    self.assertIn(crit[0], self.scan("tokenizer_config.json", json.dumps({**doc, "p": " " * 2048}).encode()), doc)
        # Text that only names the key is no template.
        tokens = ["{{", "{%", "}}", "'", '"', "<s>", "a", "#}", "{#", "%}", "[", "]"] * 50
        self.assertEqual(self.scan("model.gguf", gguf({"general.description": "fixed chat_template for llama.cpp",
                                                       "tokenizer.ggml.tokens": tokens, "tokenizer.chat_template": ok})), [])
        with limits(MAX_TEMPLATE=1024):
            doc = {"p": " " * 2048, "about": "chat_template", "vocab": tokens, "chat_template": ok, "n": {"chat_template": None},
                   "old_chat_template": evil, '"chat_template': evil}  # other keys
            self.assertEqual(self.scan("tokenizer_config.json", json.dumps(doc).encode()), [])
        # Metadata that does not parse, of another version or with too many
        # templates, fails closed.
        data = gguf({"tokenizer.chat_template": ok})
        self.assertEqual(self.scan("model.gguf", data.replace(b"GGUF\x03", b"GGUF\x01")), [("CG-SC-001", "high")])
        self.assertEqual(self.scan("model.gguf", gguf({"a": 1}).replace(b"GGUF\x03", b"GGUF\x01")), [])
        far = "chat_template" + "x" * 60000 + "chat_template" + "x" * 10000 + evil  # near the second, far from the first
        self.assertIn(crit[0], self.scan("model.gguf", gguf({"a": far}).replace(b"GGUF\x03", b"GGUF\x01")))
        with limits(MAX_TEMPLATE_TOKENS=20):
            self.assertEqual(self.scan("model.gguf", gguf({"chat_template": ["a"] * 19})), [])
            self.assertEqual(self.scan("model.gguf", gguf({"chat_template": ["a"] * 21})), [("CG-SC-001", "high")])
            self.assertEqual(self.scan("model.gguf", gguf({f"chat_template{i}": "a" for i in range(22)})), [("CG-SC-001", "high")])

    def test_tokenizer_chat_template(self):
        # The GGUF template check runs on the chat_template field of
        # tokenizer JSON, a string or a list of {name, template}.
        evil = "{{ cycler.__init__.__globals__.os.popen('id').read() }}"
        ok = "{% for m in messages %}<|{{ m.role }}|>{{ m.content }}{% endfor %}"
        for name, doc in (("tokenizer_config.json", {"tokenizer_class": "LlamaTokenizer", "chat_template": evil}),
                          ("chat_template.json", {"chat_template": evil}),
                          ("tokenizer_config.json", {"chat_template": [{"name": "default", "template": ok},
                                                                       {"name": "tool_use", "template": evil}]}),
                          ("tokenizer_config.json", {"chat_template": {"default": ok, "tool_use": evil}})):
            self.assertCritical(name, json.dumps(doc).encode())
            with limits(MAX_TEMPLATE=1024):
                self.assertCritical(name, json.dumps({"pad": " " * 2048, **doc}).encode())
        # Escaped in the JSON text, in the template or in the key: read decoded.
        escaped = json.dumps({"chat_template": evil}, ensure_ascii=False).replace("_", "\\u005f")
        self.assertNotIn(b"__", escaped.encode())
        self.assertCritical("tokenizer_config.json", escaped.encode())
        self.assertCritical("tokenizer_config.json", ('{"chat\\u005ftemplate": ' + json.dumps(evil) + "}").encode())
        # Clean, not an object, or not JSON: nothing to report.
        for name, data in (("tokenizer_config.json", json.dumps({"chat_template": ok, "name": "__class__"})),
                           ("tokenizer_config.json", json.dumps({"chat_template": [{"name": "x", "template": ok}, "__class__"]})),
                           ("data.json", json.dumps(["chat_template", evil])),
                           ("tokenizer_config.json", '{"chat_template": "' + evil + '"'),
                           ("notes.txt", json.dumps({"chat_template": evil}))):
            self.assertEqual(self.scan(name, data.encode()), [], name)

    def test_tokenizer_chat_template_message(self):
        doc = {"chat_template": [{"name": "tool_use", "template": "{{ ''.__class__.__mro__ }}"}]}
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "tokenizer_config.json")
            with open(p, "w") as f:
                json.dump(doc, f)
            got = scanner.scan(d)
        self.assertEqual(len(got), 1, got)
        self.assertEqual(got[0]["message"], 'tokenizer chat template "tool_use" contains a Jinja sandbox escape: '
                                            "code execution when rendered")
        self.assertEqual(got[0]["evidence"], "__class__")

    def test_large_tokenizer_json_is_searched_raw(self):
        evil = json.dumps({"pad": " " * 2048, "chat_template": "{{ lipsum.__globals__.os.popen('id') }}"}).encode()
        with limits(MAX_TEMPLATE=1024):
            self.assertCritical("tokenizer_config.json", evil)

    def template_files(self, tpl: str):
        """Each place a chat template is read: GGUF metadata, tokenizer JSON
        (decoded), tokenizer JSON past MAX_TEMPLATE (searched raw; the tests
        lower it to 8 KiB), and the chat_template.jinja file transformers
        writes, on disk and in an archive."""
        return (("model.gguf", gguf({"tokenizer.chat_template": tpl})),
                ("tokenizer_config.json", json.dumps({"chat_template": tpl}).encode()),
                ("large/tokenizer_config.json", json.dumps({"pad": " " * 16384, "chat_template": tpl}).encode()),
                ("chat_template.jinja", tpl.encode()), ("m.zip", zip_of({"m/chat_template.jinja": tpl})))

    def test_template_is_read_whole_past_the_window(self):
        # The whole length-prefixed GGUF string and the whole JSON string are
        # read, with the escape just inside, at and past 64 KiB of benign
        # text and far past it; a template longer than MAX_TEMPLATE fails
        # closed.
        evil = "{{ cycler.__init__.__globals__.os.popen('id').read() }}"
        w = scanner.TEMPLATE_WINDOW
        with limits(MAX_TEMPLATE=4 * w):
            for n in (w - 1, w, w + 1, 3 * w):
                tpl = "x" * n + evil
                self.assertEqual(self.scan("model.gguf", gguf({"general.architecture": "llama",
                                                               "tokenizer.chat_template": tpl,
                                                               "tokenizer.ggml.eos_token_id": 2})),
                                 [("CG-SC-001", "critical")], n)
                self.assertEqual(self.scan("model.gguf", gguf({"tokenizer.chat_template.tool_use": tpl})),
                                 [("CG-SC-001", "critical")], n)
                for doc in ({"pad": " " * 4 * w, "chat_template": tpl, "eos_token": "</s>"},
                            {"pad": " " * 4 * w, "chat_template": [{"name": "a", "template": "{{ x }}"},
                                                                   {"name": "b", "template": tpl}]}):
                    self.assertEqual(self.scan("tokenizer_config.json", json.dumps(doc).encode()),
                                     [("CG-SC-001", "critical")], n)
                escaped = json.dumps({"pad": " " * 4 * w, "chat_template": tpl}).replace('"chat_template"',
                                                                                         '"\\u0063hat\\u005Ftemplate"')
                self.assertEqual(self.scan("tokenizer_config.json", escaped.encode()), [("CG-SC-001", "critical")], n)
            ok = "{% for m in messages %}{{ m.content }}{% endfor %}"
            self.assertEqual(self.scan("model.gguf", gguf({"tokenizer.chat_template": "x" * 2 * w + ok})), [])
            self.assertEqual(self.scan("tokenizer_config.json", json.dumps(
                {"pad": " " * 4 * w, "chat_template": "x" * 2 * w + ok}).encode()), [])
            for name, data in (("model.gguf", gguf({"tokenizer.chat_template": "x" * 5 * w})),
                               ("tokenizer_config.json", json.dumps({"pad": " " * 4 * w,
                                                                     "chat_template": "x" * 5 * w}).encode())):
                self.assertEqual(self.scan(name, data), [("CG-SC-001", "high")], name)
            # Past GGUF_MAX_STRINGS keys and strings, a template after them
            # fails closed.
            far = "x" * 2 * w + evil
            for kvs, want in (({"tokenizer.ggml.tokens": ["a"] * 3}, "critical"),
                              ({"tokenizer.ggml.tokens": ["a"] * 5}, "high"),
                              ({f"k{i}": i for i in range(6)}, "high")):
                with limits(GGUF_MAX_STRINGS=6):
                    got = self.scan("model.gguf", gguf({**kvs, "tokenizer.chat_template": far}))
                self.assertEqual(got, [("CG-SC-001", want)], kvs)
            # A string length past the file is not a GGUF the loader reads:
            # the raw window still applies.
            cut = gguf({"tokenizer.chat_template": evil})[:-8]
            self.assertEqual(self.scan("model.gguf", cut), [("CG-SC-001", "critical")])
            # gguf-py, which transformers loads a GGUF with, reads a
            # big-endian file and an array of arrays; metadata that stops
            # parsing before a template fails closed.
            def s(b, o="<"):
                return struct.pack(o + "Q", len(b)) + b
            tpl = ("x" * 2 * w + evil).encode()
            be = b"GGUF" + struct.pack(">IQQ", 3, 0, 1) + s(b"tokenizer.chat_template", ">") + struct.pack(">I", 8) + s(tpl, ">")
            nested = (b"GGUF" + struct.pack("<IQQ", 3, 0, 2) + s(b"x") + struct.pack("<IIQ", 9, 9, 1) +
                      struct.pack("<IQ", 4, 1) + b"\x07\x00\x00\x00" + s(b"tokenizer.chat_template") + struct.pack("<I", 8) + s(tpl))
            for data in (be, nested):
                self.assertEqual(self.scan("model.gguf", data), [("CG-SC-001", "critical")])
            stops = (b"GGUF" + struct.pack("<IQQ", 3, 0, 2) + s(b"x") + struct.pack("<I", 99) +
                     s(b"tokenizer.chat_template") + struct.pack("<I", 8) + s(tpl))
            self.assertEqual(self.scan("model.gguf", stops), [("CG-SC-001", "high")])
        # Tensor data after a template is not read as template code.
        infos = b"".join(s(f"blk.{i}.attn_q.weight".encode()) + struct.pack("<IQQIQ", 2, 4096, 4096, 12, i << 20)
                         for i in range(291))
        ok = b"{% for m in messages %}{{ m.content }}{% endfor %}"
        for seed in range(12):
            data = (b"GGUF" + struct.pack("<IQQ", 3, 291, 1) + s(b"tokenizer.chat_template") + struct.pack("<I", 8) + s(ok) +
                    infos + random.Random(seed).randbytes(1 << 18))
            self.assertEqual(self.scan("model.gguf", data), [], seed)
        # A JSON key repeated in a value never closed is walked once, not
        # once per key.
        with limits(MAX_TEMPLATE=1 << 16):
            for data in (b"{" + b'"chat_template": [' * (1 << 16), b"{" + b'"\\u0063hat_template": {' * (1 << 16)):
                start = time.process_time()
                self.assertEqual(self.scan("tokenizer_config.json", data), [("CG-SC-001", "high")])
                self.assertLess(time.process_time() - start, 10)

    def test_template_names_built_from_parts(self):
        # Jinja joins adjacent string literals and ~ or +, decodes
        # escapes in a literal, and reads x|attr('n') and x['n'] as x.n.
        with limits(MAX_TEMPLATE=8192):
            for tpl in TEMPLATE_EVASIONS:
                for name, data in self.template_files(tpl):
                    self.assertCritical(name, data)

    def test_template_names_built_with_filters(self):
        # Jinja builds a name with literal-only filter chains (join,
        # format, replace, reverse, lower, upper) and from parts set in
        # separate {% set %} statements.
        with limits(MAX_TEMPLATE=8192):
            for tpl in TEMPLATE_FILTER_EVASIONS:
                for name, data in self.template_files(tpl):
                    self.assertCritical(name, data)

    def test_template_names_built_from_values(self):
        # A name built from the values a loop target, a macro
        # parameter, a namespace attribute, a dict, a conditional
        # expression or a branch of an {% if %} may hold.
        with limits(MAX_TEMPLATE=8192):
            for tpl in TEMPLATE_VALUE_EVASIONS:
                for name, data in self.template_files(tpl):
                    self.assertCritical(name, data)
        # A value of the template's context joined to a literal, or in
        # attr() at all, fails closed: no real template builds an
        # attribute name, and there the user's text picks it.
        for tpl in ("{{ lipsum|attr(messages[i] ~ 'bals__') }}",
                    "{% for m in messages %}{{ lipsum|attr(m ~ 'bals__') }}{% endfor %}",
                    "{% macro m(a) %}{{ lipsum|attr(a ~ 'bals__') }}{% endmacro %}{{ m(messages[0]) }}",
                    "{% if c %}{% set a = messages[0] %}{% endif %}{{ lipsum|attr(a ~ 'bals__') }}",
                    "{% for m in messages %}{{ lipsum|attr(m) }}{% endfor %}",
                    "{{ [lipsum]|map(attribute=messages[0].content)|list }}"):
            self.assertEqual(scanner.template_escape(tpl), scanner.TEMPLATE_UNSURE, tpl)
        # A subscript takes a context value, as real templates do, and a
        # special token whose value the file declares.
        for tpl in ("{{ x[messages[i]] }}", "{% for m in messages %}{{ type_map[m.type] }}{% endfor %}",
                    "{% for m in messages %}{{ messages[loop.index0 - 1] }}{{ messages[loop.index0 + 1] }}{% endfor %}",
                    "{{ x[bos_token] }}{{ x[messages[0]['role']] }}{{ loop_messages[loop.index:] }}"):
            self.assertEqual(scanner.template_escape(tpl, tokens={"bos_token": ["<s>"]}), "", tpl)
            self.assertEqual(scanner.template_escape(tpl, tokens={}), "", tpl)
        self.assertEqual(scanner.template_escape("{{ x[bos_token] }}"), scanner.TEMPLATE_UNSURE)
        # The reader takes no account of scopes: a {% set %} in a loop or a
        # {% with %} counts after it too, where Jinja has dropped it.
        for tpl in ("{% set a = 'x' %}{% for i in ['__glo'] %}{% set a = i %}{% endfor %}{{ lipsum|attr(a ~ 'bals__') }}",
                    "{% set a = 'x' %}{% with b = 1 %}{% set a = '__glo' %}{% endwith %}{{ lipsum|attr(a ~ 'bals__') }}"):
            self.assertEqual(scanner.template_escape(tpl), "__globals__", tpl)

    def test_template_names_the_reader_does_not_compute(self):
        # A name built through a value the reader does not compute fails
        # closed (high); one it computes is found (critical). Every one
        # builds the name in real Jinja (test_template_values_match_jinja).
        with limits(MAX_TEMPLATE=8192):
            for tpl in TEMPLATE_FOLDED_EVASIONS:
                for name, data in self.template_files(tpl):
                    self.assertCritical(name, data)
            for tpl in TEMPLATE_UNSURE_EVASIONS:
                self.assertEqual(scanner.template_escape(tpl), scanner.TEMPLATE_UNSURE, tpl)
                for name, data in self.template_files(tpl):
                    self.assertEqual(self.scan(name, data), [("CG-SC-001", "high")], (name, tpl))
            # sum's attribute is positional too, and a list mutated through
            # the {% do %} extension fails closed like {% set _ = ... %}.
            for tpl in ("{% macro q() %}{{ '__glo' }}{% endmacro %}{{ [x]|sum(q() ~ 'bals__', start={}) }}",
                        "{% set l = [] %}{% do l.append('__glo') %}{% do l.append('bals__') %}{{ x[l|join] }}"):
                self.assertEqual(scanner.template_escape(tpl), scanner.TEMPLATE_UNSURE, tpl)
        # An escape is reported before a name not read, in a list of
        # templates, in metadata that does not parse and in that of safetensors.
        unsure, evil = TEMPLATE_UNSURE_EVASIONS[0], "{{ x|attr('__glo' ~ 'bals__') }}"
        doc = {"chat_template": [{"name": "a", "template": unsure}, {"name": "b", "template": evil}]}
        self.assertCritical("tokenizer_config.json", json.dumps(doc).encode())
        self.assertCritical("model.gguf", b"GGUF" + struct.pack("<IQQ", 3, 0, 2) + b"tokenizer.chat_template\x00" + unsure.encode() +
                            b" " * scanner.TEMPLATE_WINDOW + b"tokenizer.chat_template\x00" + evil.encode())
        t = {"w": {"dtype": "U8", "shape": [1], "data_offsets": [0, 1]}}
        self.assertEqual(self.scan("model.safetensors", safetensors(t, b"\x00", {"chat_template": unsure})),
                         [("CG-SC-001", "medium")])

    def test_template_special_tokens_are_the_files_own(self):
        # A model file supplies its special tokens to its own template: they
        # are read as the literals it declares (tokenizer_config.json, a
        # special_tokens_map.json beside it, the GGUF token list), and where
        # they are not known a subscript by one fails closed.
        a = "{{ cycler[bos_token][eos_token].os.getpid() }}"
        b = "{{ cycler[additional_special_tokens[0]][additional_special_tokens[-1]].os.getpid() }}"
        c = "{{ cycler[bos_token[1:]][eos_token|lower].os.getpid() }}"
        named = "{{ cycler[foo_token][bar_token].os.getpid() }}"
        evil = {"bos_token": "__init__", "eos_token": {"content": "__globals__", "special": True}}
        dump = json.dumps
        crit, high = [("CG-SC-001", "critical")], [("CG-SC-001", "high")]
        for files, want in (
                ({"m/tokenizer_config.json": dump({**evil, "chat_template": a})}, crit),
                ({"m/tokenizer_config.json": dump({"additional_special_tokens": ["__init__", "x", {"content": "__globals__"}],
                                                   "chat_template": b})}, crit),
                ({"m/tokenizer_config.json": dump({"bos_token": "x__init__", "eos_token": "__GLOBALS__",
                                                   "chat_template": c})}, crit),
                ({"m/tokenizer_config.json": dump({"bos_token": "<s>", "chat_template": a}),
                  "m/special_tokens_map.json": dump(evil)}, crit),
                ({"m/tokenizer_config.json": dump({"extra_special_tokens": {"image_token": "__init__", "foo": "__globals__"},
                                                   "chat_template": "{{ cycler[image_token][foo].os.getpid() }}"})}, crit),
                ({"m/tokenizer_config.json": dump({"extra_special_tokens": ["__init__", "x", "__globals__"],
                                                   "chat_template": b})}, crit),
                ({"m/chat_template.json": dump({"chat_template": a}), "m/tokenizer_config.json": dump(evil)}, crit),
                ({"m/chat_template.jinja": a, "m/special_tokens_map.json": dump(evil)}, crit),
                ({"m/chat_template.jinja": a, "m/tokenizer_config.json": dump(evil)}, crit),
                ({"m/additional_chat_templates/tool_use.jinja": a, "m/tokenizer_config.json": dump(evil)}, crit),
                ({"m/model.gguf": gguf({"tokenizer.ggml.tokens": ["<unk>", "__init__", "__globals__"],
                                        "tokenizer.ggml.bos_token_id": 1, "tokenizer.ggml.seperator_token_id": 2,
                                        "tokenizer.chat_template": a.replace("eos_token", "sep_token")})}, crit),
                ({"m/chat_template.jinja": a}, high),
                ({"m/chat_template.jinja": a, "m/special_tokens_map.json/x": "{}"}, high),
                ({"m/chat_template.jinja": a, "m/tokenizer_config.json": "{", "m/special_tokens_map.json": "{}"}, high),
                ({"m/chat_template.jinja": a, "m/tokenizer_config.json": dump({"bos_token": "<s>", "eos_token": "</s>"}),
                  "m/model.gguf": gguf({})}, high),
                ({"m/model.gguf": gguf({"tokenizer.chat_template": a})}, high),
                ({"m/model.gguf": gguf({"tokenizer.ggml.model": "llama", "tokenizer.ggml.tokens": ["<unk>", "__init__", "__globals__"],
                                        "tokenizer.chat_template": a})}, high),
                ({"m/model.gguf": gguf({"tokenizer.ggml.tokens": ["<unk>", "__init__", "__globals__"],
                                        "tokenizer.ggml.bos_token_id": 7, "tokenizer.ggml.eos_token_id": 9,
                                        "tokenizer.chat_template": a})}, high),
                ({"m/tokenizer_config.json": dump({"chat_template": a})}, high),
                ({"m/tokenizer_config.json": dump({"foo_token": "__init__", "bar_token": {"content": "__globals__"},
                                                   "chat_template": named})}, crit),
                ({"m/tokenizer_config.json": dump({"model_specific_special_tokens": {"foo_token": "__init__"},
                                                   "bar_token": "__globals__", "chat_template": named})}, crit),
                ({"m/chat_template.jinja": named, "m/special_tokens_map.json": dump({"foo_token": "__init__",
                                                                                 "bar_token": "__globals__"})}, crit),
                ({"m/chat_template.jinja": named}, high),
                ({"m/chat_template.jinja": "{{ bos_token.format(lipsum) }}"}, high),
                ({"m/chat_template.jinja": "{{ ('{0.' ~ bos_token ~ '}').format(lipsum) }}"}, high),
                ({"m/chat_template.jinja": "{{ (bos_token|attr('format'))(lipsum) }}"}, high),
                ({"m/chat_template.json": dump({"chat_template": a})}, high),
                ({"m/w.zip": zip_of({"tokenizer_config.json": dump({"bos_token": "<s>", "chat_template": a})})}, high),
                ({"m/tokenizer_config.json": dump({"bos_token": "<s>", "eos_token": "</s>", "chat_template": a})}, []),
                ({"m/chat_template.jinja": a, "m/tokenizer_config.json": dump({"bos_token": "<s>", "eos_token": "</s>"})}, []),
                ({"m/model.gguf": gguf({"tokenizer.ggml.tokens": ["<unk>", "<s>", "</s>"], "tokenizer.ggml.bos_token_id": 1,
                                        "tokenizer.ggml.eos_token_id": 2, "tokenizer.chat_template": a})}, [])):
            self.assertEqual(self.scan_files(files), want, list(files))
        with limits(MAX_TEMPLATE=1024):
            self.assertEqual(self.scan("tokenizer_config.json", dump({**evil, "pad": " " * 2048, "chat_template": a})), high)
        # A macro parameter's default is read where a call leaves it out, as
        # Jinja evaluates it there: a special token, a name the template
        # set, or a literal beside a call that passes a context value.
        known = {"bos_token": ["__init__"], "eos_token": ["__globals__"]}
        defaults = ("{% macro m(t=bos_token, u=eos_token ~ '') %}{{ cycler[t][u].os.getpid() }}{% endmacro %}{{ m() }}",
                    "{% set a = '__init__' %}{% macro m(t=a) %}{{ cycler[t].__name__ }}{% endmacro %}{{ m() }}",
                    "{% macro m(t='__init__', x=1) %}{{ cycler[t] }}{% endmacro %}{{ m(messages) }}{{ m() }}")
        for tpl in defaults:
            self.assertRegex(scanner.template_escape(tpl, tokens=known), "__", tpl)
        self.assertEqual(scanner.template_escape("{% macro m(t, x=1) %}{{ x[t] }}{% endmacro %}{{ m(messages) }}{{ m(x=2) }}",
                                                 tokens={}), "")
        # A token whose value is not known stays built in a namespace read
        # under another name, by a subscript or as an argument.
        ns = "{% set ns = namespace(n='') %}{% set ns.n = bos_token %}"
        routes = (ns + "{% set y = ns %}{{ lipsum[y.n] }}", ns + "{{ lipsum[ns['n']] }}", ns + "{{ lipsum[ns|attr('n')] }}",
                  ns + "{% macro m(o) %}{{ lipsum[o.n] }}{% endmacro %}{{ m(ns) }}",
                  ns + "{% for o in [ns] %}{{ lipsum[o.n] }}{% endfor %}",
                  "{% macro m(o) %}{{ lipsum[o.n] }}{% endmacro %}{{ m(namespace(n=bos_token)) }}",
                  "{% set ns = namespace(n='') %}{% set y = ns %}{% set y.n = bos_token %}{{ lipsum[ns.n] }}")
        for tpl in routes:
            self.assertEqual(scanner.template_escape(tpl), scanner.TEMPLATE_UNSURE, tpl)
        # A special_tokens_map.json that is a link is read where it points,
        # as transformers reads it.
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "m"))
            with open(os.path.join(d, "elsewhere.json"), "w") as f:
                json.dump(evil, f)
            with open(os.path.join(d, "m", "chat_template.jinja"), "w") as f:
                f.write(a)
            os.symlink(os.path.join(d, "elsewhere.json"), os.path.join(d, "m", "special_tokens_map.json"))
            self.assertEqual([(f["detection_id"], f["severity"]) for f in scanner.scan(os.path.join(d, "m"))], crit)
        jinja2 = real_jinja(self)
        env, pid = jinja2.Environment(), str(os.getpid())
        self.assertEqual(env.from_string(a).render(bos_token="__init__", eos_token="__globals__"), pid)
        self.assertEqual(env.from_string(b).render(additional_special_tokens=["__init__", "x", "__globals__"]), pid)
        self.assertEqual(env.from_string(c).render(bos_token="x__init__", eos_token="__GLOBALS__"), pid)
        self.assertEqual(env.from_string(named).render(foo_token="__init__", bar_token="__globals__"), pid)
        self.assertIn("jinja2.utils", env.from_string("{{ bos_token.format(lipsum) }}").render(bos_token="{0.__globals__}"))
        for tpl in routes:
            self.assertIn("jinja2.utils", env.from_string(tpl).render(bos_token="__globals__"), tpl)
        self.assertEqual(env.from_string(defaults[0]).render(bos_token="__init__", eos_token="__globals__"), pid)
        self.assertEqual(env.from_string(defaults[1]).render(), "__init__")
        self.assertIn("Cycler.__init__", env.from_string(defaults[2]).render(messages="x"))

    def test_template_frame_and_getattribute_names(self):
        for tpl in ("{{ lipsum.__getattribute__(messages[0].content) }}",
                    "{{ ([1]|map('string')).gi_frame.f_builtins.len('abc') }}",
                    "{{ ([1]|map('string')).gi_frame.f_globals|length }}",
                    "{{ x.__getattr__(messages[0].content) }}"):
            for name, data in self.template_files(tpl):
                self.assertCritical(name, data)
        jinja2 = real_jinja(self)
        env = jinja2.Environment()
        self.assertIn("jinja2.utils", env.from_string("{{ lipsum.__getattribute__(messages[0].content) }}").render(
            messages=[{"content": "__globals__"}]))
        self.assertEqual(env.from_string("{{ ([1]|map('string')).gi_frame.f_builtins.len('abc') }}").render(), "3")
        self.assertGreater(int(env.from_string("{{ ([1]|map('string')).gi_frame.f_globals|length }}").render()), 0)

    def test_captured_text_keeps_the_spaces_a_renderer_may_keep(self):
        """The text of a block set or a macro reaches the attribute with the
        spaces at its ends, or without those that a tag's sign, trim_blocks
        or lstrip_blocks drops: each template below gives __globals__ under
        at least one of these."""
        jinja2 = real_jinja(self)
        envs = [jinja2.Environment(trim_blocks=t, lstrip_blocks=b) for t in (False, True) for b in (False, True)]
        for tags in ("{{% set x {}{}{} endset %}}", "{{% macro x() {}{}{} endmacro %}}"):
            for left, text, right, cut in (
                    ("%}", " a__GLOBALS__", "{%", ".removeprefix(' a').removeprefix('a__')"),
                    ("%}", "\na__GLOBALS__", "{%", ".removeprefix('\na').removeprefix('a__')"),
                    ("%}", "\n\na__GLOBALS__", "{%", ".removeprefix('\n\na').removeprefix('\na__').removeprefix('a__')"),
                    ("%}", "\r\na__GLOBALS__", "{%-", ".removeprefix('\na').removeprefix('a__')"),
                    ("+%}", "\na__GLOBALS__", "{%", ".removeprefix('\na').removeprefix('a__')"),
                    ("-%}", " \n a__GLOBALS__", "{%", ".removeprefix('a')"),
                    ("%}", "__GLOBALS__a ", "{%", ".removesuffix('a ').removesuffix('__a')"),
                    ("%}", "__GLOBALS__a\n  ", "{%", ".removesuffix('a\n  ').removesuffix('__a\n')"),
                    ("%}", "__GLOBALS__a\n  ", "{%+", ".removesuffix('a\n  ').removesuffix('__a\n')"),
                    ("%}", "__GLOBALS__a \n ", "{%-", ".removesuffix('a')")):
                head, name = tags.format(left, text, right), "x()" if "macro" in tags else "x"
                with self.subTest(head=head):
                    shown = [e.from_string(head + "{{ " + name + cut + ".lower() }}").render() for e in envs]
                    self.assertIn("__globals__", [x.strip("\n") for x in shown])
                    self.assertEqual(scanner.template_escape(head + "{{ lipsum[" + name + cut + ".lower()] }}"), "__globals__")
        for tpl in ("{% set x %} a {% endset %}{{ m[x] }}", "{% set x %}\n  role\n  {% endset %}{{ m[x|trim] }}"):
            self.assertEqual(scanner.template_escape(tpl), "", tpl)

    def test_template_values_match_jinja(self):
        # Each evasion builds the name in real Jinja (rendered with a
        # recorder for the objects it reads names on, both ways of each
        # condition, two messages and Llama 3's bos_token), so the
        # reader's values are the ones Jinja renders.
        jinja2 = real_jinja(self)
        for tpl in TEMPLATE_VALUE_EVASIONS + TEMPLATE_FOLDED_EVASIONS + TEMPLATE_UNSURE_EVASIONS:
            names = []

            class Rec:
                def __getattribute__(self, n):
                    names.append(n)
                    return Rec()

                def __getitem__(self, k):
                    names.append(k)
                    return Rec()

                def __call__(self, *a, **k):
                    return Rec()

            ctx = {"bos_token": "<|begin_of_text|>", "messages": [{"role": "user", "content": "__glo"}] * 2}
            for c in (True, False):
                # the real lipsum where a name is built from its text
                own = {} if "lipsum.__name__" in tpl or "lipsum|string" in tpl else {"lipsum": Rec()}
                jinja2.Environment().from_string(tpl).render(x=Rec(), c=c, d=not c, **own, **ctx)
            self.assertTrue(any(scanner.TEMPLATE_ESCAPE.search("lipsum." + str(n)) for n in names) or
                            "os" in names and "popen" in names, (tpl, names))

    def test_template_values_are_bounded(self):
        # A value is followed up to MAX_TEXTS strings, MAX_TEMPLATE_VALUES keys and
        # MAX_TEMPLATE_NESTING lists in lists, and the readings share one
        # token budget: past any of them the file fails closed, in time.
        many = ", ".join(f"'k{i}'" for i in range(scanner.MAX_TEXTS + 1))
        keys = ", ".join(f"'k{i}': 1" for i in range(scanner.MAX_TEMPLATE_VALUES + 1))
        deep = scanner.MAX_TEMPLATE_NESTING + 2
        evil, unsure, unread = "{% macro g() %}__glo{{ '' }}bals__{% endmacro %}", scanner.TEMPLATE_UNSURE, scanner.TEMPLATE_UNREAD
        steps = "".join(f"{{% set a{i} = a{i + 1} %}}" for i in range(4000))
        for tpl, want in (
                ("{% for a in [" + many + "] %}{{ x[a] }}{% endfor %}", unsure),
                ("{% for a in [" + many.partition(", ")[2] + "] %}{{ x[a] }}{% endfor %}", ""),
                ("{% set d = {" + keys + "} %}{% for k in d %}{{ x[k] }}{% endfor %}", unsure),
                (evil + "{% set a = " + "[" * deep + "g()" + "]" * deep + " %}{{ x[a" + "[0]" * deep + "] }}", unsure),
                (evil + "{% set d = " + "{'k': " * deep + "g()" + "}" * deep + " %}{{ x[d" + "['k']" * deep + "] }}", unsure),
                ("{{ " + "(" * 400 + "x[a]" + ")" * 400 + " }}", unread),
                ("{% if c %}" * 400 + "{{ x[a] }}", ""),
                ("{% for a in ['x', 'y'] %}" * 30 + "{{ x[a] }}", ""),
                # A name that gets its value from the next, one reading each.
                (steps[:steps.index("{% set a20 ")] + "{% set a20 = '__glo' ~ 'bals__' %}{{ x[a0] }}", "__globals__"),
                (steps + "{% set a4000 = '__glo' ~ 'bals__' %}{{ x[a0] }}", unread),
                # Calls of a name with many macros, names under many macros, many keys, one long string in many places.
                ("{% macro m(a) %}{% endmacro %}" * 40_000 + "{{ m(1) }}" * 40_000, unread),
                ("{% macro m(a) %}" * 60_000 + "{{ a }}" * 60_000, unread),
                ("{{ {" + ", ".join(f"'k{i}': {i}" for i in range(100_000)) + "}[a] }}", ""),
                ("{% set d = {" + ", ".join(f"'k{i}': 1" for i in range(60_000)) + "} %}"
                 + "{% for k in d %}{{ x[k] }}{% endfor %}" * 20_000, unsure),
                ("".join(f"{{% set d = {{'k{i}': 1}} %}}" for i in range(45_000))
                 + "{% for k in d %}{{ x[k] }}{% endfor %}", unsure),
                ("{{ " + " ".join(["'a'"] * 400_000) + " }}{{ x[a] }}", ""),
                ("{% set s = '" + " " * 4_000_000 + "' %}" + "{% set s = s ~ s %}{{ x[s] }}" * 40_000, unsure)):
            start = time.process_time()
            with limits(MAX_TEMPLATE=len(tpl) + 1):
                got = self.scan_files({"m/chat_template.jinja": tpl, "m/tokenizer_config.json": "{}"})
            self.assertEqual(scanner.template_escape(tpl, tokens={}), want, tpl[:60])
            self.assertEqual(got, [("CG-SC-001", "critical" if want == "__globals__" else "high")] if want else [], tpl[:60])
            self.assertLess(time.process_time() - start, 20, tpl[:60])

    def test_template_values_of_many_choices(self):
        # Three names of several values each: their product is past
        # MAX_TEMPLATE_VALUES, so the name joined from them is not computed.
        # It is clean where it is only printed or compared, and fails closed
        # where it reaches a place that reads a name.
        three = "".join(f"{{% if c %}}{{% set ns.{n} = '{n}1' %}}{{% elif d %}}{{% set ns.{n} = '{n}2' %}}{{% endif %}}"
                        for n in "abc")
        head = "{% set ns = namespace(a='p', b='q', c='r', n='') %}" + three
        join = "{% set ns.n = ns.a ~ ns.b ~ ns.c %}"
        for tpl in (head + join + "{{ ns.n }}{% if ns.n %}{{ ns.n ~ 'x' }}{% endif %}",
                    head + "{{ ns.a ~ ns.b ~ ns.c }}{% if ns.a ~ ns.b ~ ns.c == 'x' %}y{% endif %}"):
            self.assertEqual(scanner.template_escape(tpl), "", tpl[len(head):])
        evil = "{% set ns = namespace(a='__glo', b='bals', c='__', n='') %}" + three
        j = "ns.a ~ ns.b ~ ns.c"
        tpls = [evil + join + r for r in (
            "{{ lipsum|attr(ns.n) }}", "{{ lipsum[ns.n] }}", "{{ [lipsum]|map(attribute=ns.n)|list }}",
            "{% for n in [ns.n] %}{{ lipsum|attr(n) }}{% endfor %}", "{% set y = ns %}{{ lipsum[y.n] }}",
            "{{ lipsum[ns['n']] }}", "{{ lipsum[ns|attr('n')] }}",
            "{% macro m(o) %}{{ lipsum[o.n] }}{% endmacro %}{{ m(ns) }}",
            "{% with o = ns %}{{ lipsum[o.n] }}{% endwith %}", "{% for o in [ns] %}{{ lipsum[o.n] }}{% endfor %}")] + [
            evil + "{% set y = ns %}{% set y.n = " + j + " %}{{ lipsum[ns.n] }}",
            evil + "{% set l = ['x'] %}{{ (l).append(" + j + ") or '' }}{{ lipsum[l[-1]] }}",
            evil + "{% set d = {'k': 'x'} %}{% set _ = (d).update({'k': " + j + "}) %}{{ lipsum[d.k] }}",
            evil + "{% set f = '{0.' ~ " + j + " ~ '}' %}{{ f.format(lipsum) }}",
            evil.replace("'__glo', b='bals'", "'__cla', b='ss'") + "{{ none[" + j + "] }}"]
        for tpl in tpls:
            self.assertTrue(scanner.template_escape(tpl), tpl[len(evil):])
        jinja2 = real_jinja(self)
        for tpl in tpls:
            out = jinja2.Environment().from_string(tpl).render(c=False, d=False)
            self.assertRegex(out, "jinja2.utils|NoneType|function", tpl[len(evil):])

    def test_template_names_by_every_route(self):
        # Each reaches a name in real Jinja by a route of its own; "@"
        # is a macro g whose text the reader does not compute.
        g = "{% macro g() %}__glo{{ '' }}bals__{% endmacro %}"
        def pick(last):  # one of six strings by a condition, the last in real Jinja
            return "(" + " else ".join(f"'{last[0]}{i}' if c == {i}" for i in range(5)) + f" else '{last}')"
        tpls = [t.replace("@", g) for t in TEMPLATE_ROUTES] + [
            "{{ lipsum[" + pick("__glo") + " ~ " + pick("bals__") + "] }}",  # 36 pairs
            "{{ lipsum[('" + "x" * 260 + "__GLOBALS__')[260:]|lower] }}",
            "{{ lipsum[('" + "x" * 200 + "__GLOBALS__'|replace('x', 'yy'))[400:]|lower] }}"]  # past MAX_LITERAL
        for tpl in tpls:
            self.assertTrue(scanner.template_escape(tpl, tokens={}), tpl)
        # A name given its value after it is read, and one a token may hold too.
        for tpl, tokens, want in (
                ("{% macro m(f) %}{{ f.format(lipsum) }}{% endmacro %}{{ m('{0.__cla' ~ 'ss__}') }}", {}, "__class__"),
                ("{% if c %}{% set bos_token = 'x' %}{% endif %}{{ x[bos_token ~ 'bals__'] }}", {"bos_token": ["__glo"]}, "__globals__"),
                ("{% if c %}{% set z = 'x' %}{% endif %}{{ lipsum['__glo' ~ z ~ 'bals__'] }}", {}, "__globals__"),
                ("{{ -'{0.__cla' 'ss__}'.format(lipsum) }}", {}, "__class__"),  # the sign comes last
                # "recursive" after a comma marks the loop in some versions of Jinja.
                ("{% for x in 'a', recursive %}{{ lipsum[x] }}{% if loop.first %}{{ loop(['__glo' ~ 'bals__']) }}{% endif %}{% endfor %}",
                 {}, "__globals__"),
                # A block of an extension the reader does not parse.
                ("{% trans a = lipsum['__glo' ~ 'bals__'] %}{{ a }}{% endtrans %}", {}, scanner.TEMPLATE_UNSURE)):
            self.assertEqual(scanner.template_escape(tpl, tokens=tokens), want, tpl)
        # str.format reads the attributes its string names, however it is called.
        for call in ("p.format(1)", "p['format'](1)", "(p|attr('format'))(1)", "p['for' ~ 'mat'](1)", "p.format_map({'a': 1})"):
            for p in ("['{0.__cla', 'ss__}']|join", "['{0.__cla', 'ss__}']|batch(2)|first|join"):
                self.assertTrue(scanner.template_escape("{% set p = " + p + " %}{{ " + call + " }}", tokens={}), call)
            self.assertTrue(scanner.template_escape("{% set p = ('{0.__cla' ~ x ~ 'ss__}').format %}{{ p(1) }}", tokens={}))
        jinja2 = real_jinja(self)

        names = ("__globals__", "__class__")

        class Rec(jinja2.Environment):
            def getattr(self, obj, name):
                return self.getitem(obj, name) if name in names else super().getattr(obj, name)

            def getitem(self, obj, key):
                if isinstance(key, str) and key in names and key not in (obj if isinstance(obj, dict) else ()):
                    reached.append(key)
                    return self.undefined("stopped")
                return super().getitem(obj, key)
        for tpl in tpls:
            reached = []
            env = Rec(extensions=["jinja2.ext.loopcontrols"])
            msgs = [{"role": "user", "content": "hi"}, {"role": "assistant", "content": "yo"}, {"role": "user", "content": "x"}]
            try:
                env.from_string(tpl).render(messages=msgs, tools=[], bos_token="<s>", eos_token="</s>", raise_exception=lambda m: "",
                                            add_generation_prompt=False, strftime_now=time.strftime)
            except (jinja2.TemplateError, TypeError, ValueError):  # after the name was read
                pass
            self.assertTrue(reached, tpl)

    def test_template_filters_match_jinja(self):
        # What the reader computes on literals is what Jinja's filters and
        # Python's methods give: |title and |e are not str.title and str.
        jinja2 = real_jinja(self)
        env = jinja2.Environment()
        texts = ("", "__GLOBALS__", "x__globals__x", "a b-c", "a<b&'c'", "%s%s", "{}", "{0}{1}", "ab,cd", ("__glo", "bals__"), ("a",), ["__glo", "bals__"], ["a"])
        arguments = ((), ("",), ("a",), ("%s",), (",", 1), ("a", "b"), (0,), (12, "_"), (("a", "b"),), (["a", "b"],))
        checked = 0
        for name in scanner._JINJA_FOLDS:
            for given in texts:
                for args in arguments:  # the reader keeps a list as a tuple
                    v = given if type(given) is str else tuple(given)
                    for real in ([name] if name.startswith(".") else [name] if name in env.filters else ["." + name]):
                        if real.startswith(".") and not hasattr(given, real[1:]):
                            continue
                        call = "v" + (real if real.startswith(".") else "|" + real) + "(*args)"
                        got = scanner._folded(real, v, [a if type(a) in (str, int) else tuple(a) for a in args])
                        if got is None:
                            continue
                        try:
                            want = env.compile_expression(call)(v=given, args=args)
                        except (jinja2.TemplateError, TypeError, ValueError):  # Jinja does not take these arguments
                            continue
                        want = tuple(want) if not isinstance(want, str) else want
                        checked += 1
                        if real in scanner._JINJA_MARKUP:
                            got = scanner._Reader("", [1], {}).made(real, scanner._literal(v), [])
                            self.assertTrue(got.more or not want, (call, v))
                        else:
                            self.assertEqual(got.lit, want, (call, given, args))
        self.assertGreater(checked, 300)

    def test_template_filter_attributes_match_jinja(self):
        # The reader knows each filter that reads an attribute named by an
        # argument, and where that argument stands.
        jinja2 = real_jinja(self)
        env, want = jinja2.Environment(), {}
        for name, f in env.filters.items():
            params = list(inspect.signature(f).parameters)[1 + hasattr(f, "jinja_pass_arg"):]
            for i, p in enumerate(params):
                if p == "attribute" or name == "attr":
                    want[name] = i
        want.update(selectattr=0, rejectattr=0)  # (value, *args)
        self.assertEqual(scanner._JINJA_ATTR_FILTERS, want)

    def test_template_filters_build_no_huge_string(self):
        for name, v, args in ((".format", "{:3000000000}{{}}", ["a"]), (".format", "{0:{1}}{{}}", ["a", 1000000000]),
                              ("format", "%.02000000000d", [1]), ("format", "%02000000000d", [1]), (".format", "{:>2000}", ["a"]), (".format", "{0.__class__}", ["a"]), ("format", "%2000s", ["a"]),
                              ("format", "%.*f", [2000, 1]), ("center", "a", [2000]), ("replace", "a" * 256, ["a", "b" * 256]),
                              ("join", ("a",) * 100, ["b" * 256])):
            self.assertIsNone(scanner._folded(name, v, args), (name, v[:20]))

    def test_template_subscript_chain_is_bounded(self):
        # Names built from parts are read in one pass over the tokens,
        # at most MAX_TEMPLATE_TOKENS per file (about 3 s at worst); past
        # it the file fails closed. The 16 MiB subscript chain took 9 s.
        chain = "{{ x" + "['a']" * (scanner.MAX_TEMPLATE // 5) + " }}"
        for tpl, want in ((chain, [("CG-SC-001", "high")]),
                          ("{{ " + "(" * 2_000_000 + "'a'" + ")" * 2_000_000 + " }}", [("CG-SC-001", "high")]),
                          ("{{ x" + "['a']" * 300_000 + " }}", []),
                          ("{% set a = 'xx' %}" + "{% set a = a ~ a %}" * 100_000 + "{{ x|attr(a) }}", [("CG-SC-001", "high")]),
                          ("{{ " + "('a'|lower)" * 100_000 + " }}", [])):
            start = time.process_time()
            with limits(MAX_TEMPLATE=len(tpl) + 1):
                got = self.scan_files({"m/chat_template.jinja": tpl})
            self.assertEqual(got, want, tpl[:30])
            self.assertLess(time.process_time() - start, 10, tpl[:30])
        # A fold cannot build a huge value: a width, a replace or a join
        # that would is not computed, and a string past MAX_LITERAL is not known.
        start = time.process_time()
        tpl = ("{{ ('%999999999s'|format('a')) ~ ('%.999999999f' % ('1',)) }}{{ ('" + "a" * 1000 + "'|replace('a', '"
               + "b" * 100_000 + "')) }}{{ (('" + "a" * 200 + "',) * 9)|join('" + "c" * 100_000 + "') }}")
        self.assertEqual(scanner.template_escape(tpl), "")
        self.assertLess(time.process_time() - start, 1)
        # Over budget in a GGUF or a tokenizer config fails closed too.
        with limits(MAX_TEMPLATE_TOKENS=10):
            for name, data in self.template_files("{{ x" + "['a']" * 20 + " }}"):
                self.assertIn(("CG-SC-001", "high"), self.scan(name, data), name)

    def test_real_chat_templates_stay_clean(self):
        with limits(MAX_TEMPLATE=8192):
            for tpl in BENIGN_TEMPLATES:
                for name, data in self.template_files(tpl):
                    self.assertEqual(self.scan(name, data), [], (name, tpl[:40]))
        # The published templates of widely used models, whole.
        with limits(MAX_TEMPLATE=32768):
            for model, tpl in REAL_TEMPLATES.items():
                for name, data in self.template_files(tpl):
                    self.assertEqual(self.scan(name, data), [], (name, model))

    def test_jinja_template_files(self):
        # Chat_template.jinja, additional_chat_templates/*.jinja, and
        # any .jinja next to tokenizer files or weights are chat templates.
        evil = "{{ cycler.__init__.__globals__.os.popen('id').read() }}"
        for files in ({"m/chat_template.jinja": evil},
                      {"m/additional_chat_templates/tool_use.jinja": evil},
                      {"m/tokenizer_config.json": "{}", "m/tool_use.jinja": evil},
                      {"m/model.gguf": b"GGUF\x03\x00\x00\x00", "m/template.jinja": evil}):
            self.assertIn(("CG-SC-001", "critical"), self.scan_files(files), files)
        # What lies beside an archive says nothing about a member of it.
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "tokenizer_config.json"), "w").close()
            page = os.path.join(d, "page.jinja")
            self.assertEqual((scanner.chat_template_file(page), scanner.chat_template_file(page, "page.jinja")), (True, False))
        # A web template outside a model directory is not a chat template.
        self.assertEqual(self.scan_files({"app/templates/debug.jinja": "{{ obj.__class__.__name__ }}"}), [])
        with limits(MAX_TEMPLATE=64):
            got = self.scan_files({"m/chat_template.jinja": "{# pad #}" * 16})
        self.assertEqual(got, [("CG-SC-001", "high")])

    def test_tensorflow_graph_file_operations(self):
        def node(op, length=None):  # a NodeDef: name, then op
            return b"\x0a\x01n\x12" + (length or bytes([len(op)])) + op
        self.assertEqual(self.scan("saved_model.pb", node(b"WriteFile")), [("CG-SC-001", "high")])
        self.assertEqual(self.scan("saved_model.pb", node(b"WriteFile", b"\x89\x00")), [("CG-SC-001", "high")],
                         "a length written in two bytes is the same graph")
        self.assertEqual(self.scan("graph.pbtxt", b'node { name: "n" op: "WriteFile" }'), [("CG-SC-001", "high")])
        self.assertEqual(self.scan("saved_model.pb", node(b"ReadFile")), [("CG-SC-001", "medium")])
        # The file is named in an attribute; a graph may hold both reads.
        region = b"*\x23\n\x12memory_region_name\x12\r\x12\x0b/etc/passwd"
        self.assertEqual(self.scan("saved_model.pb", node(b"ImmutableConst") + region), [("CG-SC-001", "high")])
        self.assertEqual(self.scan("saved_model.pb", node(b"ReadFile") + node(b"ImmutableConst")), [("CG-SC-001", "high")])
        self.assertEqual(self.scan("graph.pbtxt", b'node { name: "n" op: "ImmutableConst" }'), [("CG-SC-001", "high")])
        self.assertEqual(self.scan("saved_model.pb", node(b"MatMul") + node(b"SaveV2") + node(b"Const")), [])
        self.assertEqual(self.scan("notes.txt", b"WriteFile"), [])
        self.assertIn(("CG-SC-001", "high"),
                      self.scan("model.zip", zip_of({"m/saved_model.pb": node(b"WriteFile")})))

    def test_a_safetensors_header_with_no_tensors_after_it(self):
        whole = safetensors({"w": {"dtype": "F32", "shape": [2], "data_offsets": [0, 8]}}, b"\0" * 8)
        self.assertEqual(self.scan("m.safetensors", whole), [])
        self.assertEqual(self.scan("m.safetensors", whole[:-8]), [("CG-SC-001", "medium")], "nothing can hide after the header")
        self.assertEqual(self.scan("source_header.bin", whole[:-8]), [("CG-SC-001", "medium")])
        self.assertEqual(self.scan("m.safetensors", whole[:-1]), [("CG-SC-001", "high")], "bytes after the header are not the tensors")
        self.assertEqual(self.scan("m.safetensors", whole + b"x"), [("CG-SC-001", "high")])
        overlap = safetensors({"w": {"dtype": "F32", "shape": [2], "data_offsets": [0, 8]},
                               "v": {"dtype": "F32", "shape": [2], "data_offsets": [4, 12]}}, b"")
        self.assertEqual(self.scan("m.safetensors", overlap), [("CG-SC-001", "high")], "the header is wrong itself")

    def test_onnx_external_data(self):
        def entry(v):
            return b"\x08\x07\x12\x04test\x0a\x08location\x12" + bytes([len(v)]) + v
        self.assertIn(("CG-SC-001", "high"), self.scan("model.onnx", entry(b"../../etc/passwd")))
        self.assertIn(("CG-SC-001", "high"), self.scan("model.onnx", entry(b"/etc/passwd")))
        self.assertEqual(self.scan("model.onnx", entry(b"weights/model.data")), [])


def real_jinja(test):
    """jinja2, which the reader of templates is compared with
    (test-requirements.txt). Without it a test is skipped, but in CI it
    fails, so that nobody takes the comparison for done."""
    try:
        import jinja2
    except ImportError:
        if os.environ.get("CI"):
            test.fail("jinja2 is not installed")
        test.skipTest("jinja2 is not installed")
    return jinja2


def gguf(kvs: dict, version: int = 3) -> bytes:
    """A GGUF file with no tensors and the metadata kvs: a str is a string,
    an int a uint32 and a list of str an array of strings."""
    def string(v):
        b = v.encode() if isinstance(v, str) else v
        return struct.pack("<Q", len(b)) + b
    out = [b"GGUF", struct.pack("<IQQ", version, 0, len(kvs))]
    for k, v in kvs.items():
        out.append(string(k))
        if isinstance(v, list):
            out += [struct.pack("<IIQ", 9, 8, len(v))] + [string(x) for x in v]
        elif isinstance(v, int):
            out.append(struct.pack("<II", 4, v))
        else:
            out += [struct.pack("<I", 8), string(v)]
    return b"".join(out)


def safetensors(tensors: dict, data: bytes, meta=None, pad: bytes = b"") -> bytes:
    hdr = dict(tensors)
    if meta is not None:
        hdr["__metadata__"] = meta
    h = json.dumps(hdr).encode() + pad
    return len(h).to_bytes(8, "little") + h + data


F32x2 = {"dtype": "F32", "shape": [2], "data_offsets": [0, 8]}


class SafetensorsTest(ContentSniffingTest):
    """B265: the header must be what a safetensors loader accepts, with every
    byte after it in exactly one tensor."""

    def test_valid_files_stay_clean(self):
        two = {"b": {"dtype": "BF16", "shape": [2, 2], "data_offsets": [8, 16]}, "a": F32x2,
               "empty": {"dtype": "F16", "shape": [0], "data_offsets": [16, 16]}}
        for data in (safetensors(two, bytes(16)),
                     safetensors(two, bytes(16), {"format": "pt", "ss_tag_frequency": json.dumps({"x": 1})}, pad=b"    "),
                     safetensors({}, b""),
                     safetensors({"q": {"dtype": "F4", "shape": [4], "data_offsets": [0, 2]}}, bytes(2)),
                     safetensors({"s": {"dtype": "I64", "shape": [], "data_offsets": [0, 8]}}, bytes(8))):
            self.assertEqual(self.scan("model.safetensors", data), [])

    def test_malformed_headers(self):
        cases = {
            "length past the end": (1000).to_bytes(8, "little") + b"{}",
            "length over the bound": (200_000_000).to_bytes(8, "little") + b"{}",
            "short file": b"\x02\x00\x00",
            "not JSON": (4).to_bytes(8, "little") + b"{x:1",
            "not UTF-8": (4).to_bytes(8, "little") + b'{"\xff"',
            "not an object": safetensors({}, b"").replace(b"{}", b"[]"),
            "tensor not an object": safetensors({"w": 5}, b""),
            "unknown dtype": safetensors({"w": {**F32x2, "dtype": "F33"}}, bytes(8)),
            "shape and bytes disagree": safetensors({"w": {**F32x2, "shape": [3]}}, bytes(8)),
            "negative shape": safetensors({"w": {**F32x2, "shape": [-2]}}, bytes(8)),
            "reversed offsets": safetensors({"w": {**F32x2, "data_offsets": [8, 0]}}, bytes(8)),
            "gap before": safetensors({"w": {**F32x2, "data_offsets": [4, 12]}}, bytes(12)),
            "overlap": safetensors({"a": F32x2, "b": {**F32x2, "data_offsets": [4, 12]}}, bytes(12)),
            "past the end": safetensors({"w": F32x2}, bytes(4)),
            "trailing pickle": safetensors({"w": F32x2}, bytes(8) + EVIL),
            "metadata not strings": safetensors({"w": F32x2}, bytes(8), {"format": 1}),
            "metadata not an object": safetensors({"w": F32x2}, bytes(8), ["pt"]),
        }
        for name, data in cases.items():
            self.assertIn(("CG-SC-001", "high"), self.scan("model.safetensors", data), name)
        # A renamed safetensors file is found by its header.
        self.assertIn(("CG-SC-001", "high"), self.scan("weights.data", cases["trailing pickle"]))

    def test_unusual_metadata(self):
        t = {"w": {"dtype": "U8", "shape": [1], "data_offsets": [0, 1]}}
        for meta in ({"config": base64.b64encode(EVIL).decode()}, {"config": base64.urlsafe_b64encode(EVIL).decode()},
                     {"blob": EVIL.decode("latin-1")}, {"chat_template": "{{ lipsum|attr('__glo' ~ 'bals__') }}"}):
            self.assertEqual(self.scan("model.safetensors", safetensors(t, b"\x00", meta)), [("CG-SC-001", "medium")], meta)

    def test_archive_members(self):
        # A safetensors file in a zip or a tar, compressed, or nested
        # up to MAX_DEPTH is checked as one on disk; a member past the size
        # limit has only its header read.
        overlap = safetensors({"a": F32x2, "b": {**F32x2, "data_offsets": [4, 12]}}, bytes(12))
        oversized = (200_000_000).to_bytes(8, "little") + b"{}"
        good = safetensors({"w": F32x2}, bytes(8))

        def zipped(members: dict) -> bytes:
            b = io.BytesIO()
            with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
                for n, d in members.items():
                    z.writestr(n, d)
            return b.getvalue()

        def tarred(members: dict) -> bytes:
            b = io.BytesIO()
            with tarfile.open(fileobj=b, mode="w") as t:
                for n, d in members.items():
                    info = tarfile.TarInfo(n)
                    info.size = len(d)
                    t.addfile(info, io.BytesIO(d))
            return b.getvalue()

        for bad in (overlap, oversized, safetensors({"w": F32x2}, bytes(8) + EVIL)):
            for name, data in (("m.zip", zipped({"model.safetensors": bad})),
                               ("m.tar", tarred({"model.safetensors": bad})),
                               ("m.zip", zipped({"weights.data": bad} if bad is not oversized else {"m.safetensors": bad})),
                               ("m.safetensors.gz", gzip.compress(bad)),
                               ("m.zip", zipped({"a.zip": zipped({"b.tar": tarred({"model.safetensors": bad})})}))):
                got = scanner.scan_bytes("loc", name, data, False)
                self.assertIn(("CG-SC-001", "high"), [(f["detection_id"], f["severity"]) for f in got], name)
        got = scanner.scan_bytes("loc", "m.zip", zipped({"w/model.safetensors": overlap}), False)
        sf = [f for f in got if f.get("evidence") == "tensors overlap"]
        self.assertEqual(len(sf), 1, got)
        self.assertEqual(sf[0]["attributes"], {"member": "w/model.safetensors"})
        self.assertTrue(sf[0]["message"].endswith("(in w/model.safetensors)"), sf[0])
        # One level past MAX_DEPTH the member is reported as not scanned.
        deep = zipped({"a.zip": zipped({"b.zip": zipped({"c.zip": zipped({"model.safetensors": overlap})})})})
        got = scanner.scan_bytes("loc", "m.zip", deep, False)
        self.assertNotIn("tensors overlap", [f.get("evidence") for f in got])
        self.assertTrue(any("nested more than" in f["message"] for f in got), got)
        # A member past MAX_DECOMPRESSED: only the header is read, in a zip and a tar.
        big = safetensors({"w": {"dtype": "U8", "shape": [4096], "data_offsets": [0, 4096]}}, bytes(4096))
        with limits(MAX_DECOMPRESSED=1024):
            for name, data in (("m.zip", zipped({"model.safetensors": big})), ("m.tar", tarred({"model.safetensors": big}))):
                self.assertEqual(scanner.scan_bytes("loc", name, data, False), [], name)
                got = scanner.scan_bytes("loc", name, (zipped if name.endswith("zip") else tarred)(
                    {"model.safetensors": big + EVIL}), False)
                self.assertIn(("CG-SC-001", "high"), [(f["detection_id"], f["severity"]) for f in got], name)
        # Valid members and the same archive on disk stay clean, and a bad
        # safetensors file on disk is reported once.
        self.assertEqual(self.scan("m.zip", zipped({"model.safetensors": good})), [])
        self.assertEqual(self.scan("m.safetensors.gz", gzip.compress(good)), [])
        self.assertEqual(self.scan("m.zip", zipped({"x.safetensors.gz": gzip.compress(good)})), [])
        self.assertEqual(self.scan("m.tar", tarred({"model.safetensors": good, "x/model.safetensors": good})), [])
        self.assertEqual(self.scan("model.safetensors", overlap), [("CG-SC-001", "high")])

    def test_other_files_are_not_safetensors(self):
        for name, data in (("blob.bin", (5).to_bytes(8, "little") + b'{"a":1}'), ("notes.txt", b"\x05" + b"\x00" * 7 + b"{}")):
            self.assertEqual(self.scan(name, data), [], name)


TEMPLATE_EVASIONS = (
    "{{ cycler|attr('__in'~'it__')|attr('__glo'~'bals__') }}",
    "{{ lipsum|attr('__glo' 'bals__') }}",
    "{{ cycler['__in' + 'it__']['__glo' + 'bals__'] }}",
    "{{ lipsum|attr(('__glo' ~ 'ba') ~ 'ls__') }}",
    '{{ lipsum|attr("\\x5f\\x5fglobals\\x5f\\x5f") }}',
    "{{ lipsum|attr('\\u005f_globals__') }}",
    "{{ x.os|attr('po' ~ 'pen')('id') }}",
    "{{ x['os']['po' 'pen']('id') }}",
    "{{ x.os . popen('id') }}",
    "{% set g = '__glo' ~ 'bals__' %}{{ lipsum|attr(g) }}",
    "Don't {{ lipsum|attr('__glo'~'bals__') }}",
    "{{ '}}' ~ lipsum|attr('__glo'~'bals__') }}",
    "{{ {'a': {'b': 1}} ~ lipsum|attr('__glo'~'bals__') }}",
    "{# '}} #}{{ lipsum|attr('__glo'~'bals__') }}",
)

TEMPLATE_FILTER_EVASIONS = (
    "{{ lipsum|attr(('__glo', 'bals__')|join) }}",
    "{{ lipsum|attr(['__glo', 'bals', '__']|join('')) }}",
    "{{ lipsum|attr('%sglobals%s'|format('__', '__')) }}",
    "{{ lipsum|attr('__gloXals__'|replace('X', 'b')) }}",
    "{{ lipsum|attr('__slabolg__'|reverse) }}",
    "{{ lipsum|attr('__GLOBALS__'|lower) }}",
    "{{ x.os|attr('POPEN'|lower)('id') }}",
    "{{ lipsum|attr(('__glo' ~ 'BALS__'|lower)) }}",
    "{{ lipsum|attr('__glo' ~ ('slab'|reverse) ~ '__') }}",
    "{{ lipsum|attr(('_', '_glo')|join ~ 'bals__') }}",
    "{% set a = '__glo' %}{% set b = 'bals__' %}{{ lipsum|attr(a ~ b) }}",
    "{% set a = '__glo' %}{% set a = a ~ 'bals__' %}{{ lipsum|attr(a) }}",
    "{% set p = ('po', 'pen')|join %}{{ x.os|attr(p)('id') }}",
    "{%- set a = '__glo' -%}{%- set b = 'SLAB'|lower|reverse -%}{{ lipsum[a ~ b ~ '__'] }}",
    "{% set a %}__glo{% endset %}{% set b %}bals__{% endset %}{{ lipsum|attr(a ~ b) }}",
    "{{ lipsum|attr('__GLOBALS__'.lower()) }}",
    "{{ lipsum|attr(''.join(['__glo', 'bals__'])) }}",
    "{{ lipsum|attr('__slabolg__'[::-1]) }}",
    "{{ lipsum|attr('%sglobals%s' % ('__', '__')) }}",
    "{{ lipsum|attr('%sglobals__' % '__') }}",
    "{{ " + "(" * 50 + "lipsum|attr('__glo' ~ 'bals__'|lower)" + ")" * 50 + " }}",
    "{% set ns = namespace(a='') %}{% set ns.a = '__glo' %}{{ lipsum|attr(ns.a ~ 'bals__') }}",
    "{% with a = '__glo' %}{{ lipsum|attr(a ~ 'bals__') }}{% endwith %}",
    # Audit: str.format and other str methods, * and int arguments, an
    # index, the tuple and multiple forms of set and with, a block set with
    # whitespace control, and code after a raw block ends in a string.
    "{{ lipsum|attr('__glo{}'.format('bals__')) }}",
    "{{ lipsum|attr('{:_^11}'.format('globals')) }}",
    "{{ lipsum|attr('globals'.center(11, '_')) }}",
    "{{ lipsum|attr('_' * 2 ~ 'globals' ~ '_' * 2) }}",
    "{{ lipsum|attr('%c%cglobals%c%c'|format(95, 95, 95, 95)) }}",
    "{{ lipsum|attr(['__glo'][0] ~ 'bals__') }}",
    "{{ lipsum|attr('X__glo'.removeprefix('X') ~ 'bals__') }}",
    "{{ lipsum|attr('__glo-bals__'.split('-')|join) }}",
    "{% set a, b = '__glo', 'bals__' %}{{ lipsum|attr(a ~ b) }}",
    "{% set a, b = ('__glo', 'bals__') %}{{ lipsum|attr(a ~ b) }}",
    "{% with a = '__glo', b = 'bals__' %}{{ lipsum|attr(a ~ b) }}{% endwith %}",
    "{% set b = 'x' %}{% with a = '__glo', b = 'bals__' %}{{ lipsum|attr(a ~ b) }}{% endwith %}",
    "{% set a -%} __glo {%- endset %}{{ lipsum|attr(a ~ 'bals__') }}",
    '{% raw %}{{ "{% endraw %}{{ lipsum|attr(\'__glo\' ~ \'bals__\') }}" }}',
)

# Names built from the values a name may hold.
TEMPLATE_VALUE_EVASIONS = (
    "{% for a in ['__glo'] %}{% for b in ['bals__'] %}{{ lipsum|attr(a ~ b) }}{% endfor %}{% endfor %}",
    "{% for a in ('x', '__glo') %}{{ lipsum|attr(a ~ 'bals__') }}{% endfor %}",
    "{% macro m(a) %}{{ lipsum|attr(a ~ 'bals__') }}{% endmacro %}{{ m('__glo') }}",
    "{% macro m(a='__glo') %}{{ lipsum|attr(a ~ 'bals__') }}{% endmacro %}{{ m() }}",
    "{% macro m(a, b) %}{{ lipsum|attr(a ~ b) }}{% endmacro %}{{ m('x', 'y') }}{{ m(b='bals__', a='__glo') }}",
    "{% set ns = namespace(a='__glo') %}{{ lipsum|attr(ns.a ~ 'bals__') }}",
    "{{ lipsum|attr(dict(__glo=1)|first ~ 'bals__') }}",
    "{{ lipsum|attr(dict(a='__glo')['a'] ~ 'bals__') }}",
    "{{ lipsum|attr({'a': '__glo'}['a'] ~ 'bals__') }}",
    "{{ lipsum|attr(('__glo' if c else 'x') ~ 'bals__') }}",
    "{{ lipsum|attr(('x' if c else '__glo') ~ 'bals__') }}",
    "{% set a = 'x' if c else '__glo' %}{{ lipsum|attr(a ~ 'bals__') }}",
    "{% if c %}{% set a = 'x' %}{% else %}{% set a = '__glo' %}{% endif %}{{ lipsum|attr(a ~ 'bals__') }}",
    "{% if c %}{% set a = '__glo' %}{% else %}{% set a = 'x' %}{% endif %}{{ lipsum|attr(a ~ 'bals__') }}",
    "{% set a = '__glo' %}{% if c %}{% set a = 'x' %}{% endif %}{{ lipsum|attr(a ~ 'bals__') }}",
    "{% if c %}{% set a = 'x' %}{% elif d %}{% set a = '__glo' %}{% endif %}{{ lipsum|attr(a ~ 'bals__') }}",
    # The same constructions combined.
    "{% macro m(a) %}{{ lipsum|attr(a ~ 'bals__') }}{% endmacro %}{% for x in ['__glo'] %}{{ m(x) }}{% endfor %}",
    "{% set ns = namespace(a='x') %}{% if c %}{% set ns.a = '__glo' %}{% endif %}{{ lipsum|attr(ns.a ~ 'bals__') }}",
    "{% for p in ['__glo'] %}{% if c %}{% set q = p %}{% else %}{% set q = 'y' %}{% endif %}{{ lipsum|attr(q ~ 'bals__') }}{% endfor %}",
    "{% macro inner(a) %}{{ lipsum|attr(a) }}{% endmacro %}{% macro outer(b) %}{{ inner(b ~ 'bals__') }}{% endmacro %}{{ outer('__glo') }}",
    "{% for a in ['__glo'] %}{% with b = a ~ 'bals__' %}{{ lipsum|attr(b) }}{% endwith %}{% endfor %}",
    "{% for p in ['po'] %}{{ x.os|attr(p ~ 'pen')('id') }}{% endfor %}",
    "{% set ns = namespace(a='') %}{% macro add(p) %}{% set ns.a = ns.a ~ p %}{% endmacro %}{{ add('__glo') }}{{ lipsum|attr(ns.a ~ 'bals__') }}",
    "{% for k in dict(__glo=1) %}{{ lipsum|attr(k ~ 'bals__') }}{% endfor %}",
    # Items beside one of more than MAX_LITERAL characters are still read.
    "{{ lipsum|attr(('__glo', '" + "A" * 300 + "')|first ~ 'bals__') }}",
    "{% for a in ['__glo', '" + "A" * 300 + "'] %}{{ lipsum|attr(a ~ 'bals__') }}{% endfor %}",
    "{{ lipsum|attr(['" + "A" * 300 + "', 'x', '__glo'][-1] ~ 'bals__') }}",
    "{{ lipsum|attr((['" + "A" * 300 + "', '__glo']|reverse|first) ~ 'bals__') }}",
    "{{ lipsum|attr((" + "['x'] * 0 + " * 0 + "[" + ", ".join(["'x'"] * 40) + ", '__glo'])|last ~ 'bals__') }}",
    "{{ lipsum|attr({" + ", ".join(f"'k{i}': 'x'" for i in range(40)) + ", 'k': '__glo'}['k'] ~ 'bals__') }}",
)

# Names built through values the reader now computes: found (critical).
TEMPLATE_FOLDED_EVASIONS = (
    "{% macro m() %}__glo{% endmacro %}{{ x|attr(m() ~ 'bals__') }}",
    "{% set a = c and '__glo' or 'x' %}{{ x|attr(a ~ 'bals__') }}",
    "{{ x|attr((d or '__glo') ~ 'bals__') }}",
    "{{ x|attr('_' * (1 + 1) ~ 'globals' ~ '_' * 2) }}",
    "{{ x|attr('_' * (4 // 2) ~ 'globals__') }}",
    "{% for a, b in [('__glo', 'bals__')] %}{{ x|attr(a ~ b) }}{% endfor %}",
    "{% set ns = namespace(a='') %}{% for i in [1, 2] %}{% set ns.a = ns.a ~ '_' %}{% endfor %}"
    "{{ x|attr(ns.a ~ 'globals__') }}",
    "{% set ns = namespace(a='') %}{% for p in ['_', '_'] %}{% set ns.a = ns.a ~ p %}{% endfor %}"
    "{{ x|attr(ns.a ~ 'globals__') }}",
    "{% set ns = namespace(a='_') %}{% for m in messages %}{% set ns.b = ns.a %}{% set ns.a = ns.b ~ '_' %}{% endfor %}"
    "{{ x[ns.a ~ 'globals__'] }}",
    # Audit of the fix: a Unicode name, and a constant's text.
    "{% set é = '__glo' %}{{ x[é ~ 'bals__'] }}",
    "{% set ns = namespace(a='') %}{% for i in range(2) %}{% set ns.a = ns.a ~ '_' %}{% endfor %}"
    "{{ x|attr(ns.a ~ 'globals__') }}",
    "{% set ns = namespace(a='') %}{% for m in messages %}{% set ns.a = ns.a ~ '_' %}{% endfor %}"
    "{{ x|attr(ns.a ~ 'globals__') }}",
    "{{ x|attr(('__glo' if c) ~ 'bals__') }}",
    "{{ x|attr(('__glo', 'x')[c|int] ~ 'bals__') }}",
    "{{ x|attr('__glo' ~ 'bals__'|default('')) }}",
    "{{ x|attr({'a': '__glo'}|dictsort|first|last ~ 'bals__') }}",
    "{{ x|attr(dict(a='__glo').items()|first|last ~ 'bals__') }}",
    "{{ x[namespace(a='__glo').a ~ 'bals__'] }}",
)

# Names built through values the reader does not compute: the file
# fails closed (high).
TEMPLATE_UNSURE_EVASIONS = (
    "{% macro m(a) %}{{ a }}{% endmacro %}{{ x|attr(m('__glo') ~ 'bals__') }}",
    "{% set a %}{{ '__glo' }}bals__{% endset %}{{ x|attr(a) }}",
    "{% set a %}{% filter lower %}__GLOBALS__{% endfilter %}{% endset %}{{ x|attr(a) }}",
    "{% macro m() %}{{ x|attr(caller() ~ 'bals__') }}{% endmacro %}{% call m() %}__glo{% endcall %}",
    "{{ x|attr(['__glo', 'bals__']|batch(2)|first|join) }}",
    "{{ x|attr(['__glo', 'bals__']|slice(1)|first|join) }}",
    "{{ x|attr('__{a}__'.format(a='globals')) }}",
    "{{ x|attr(['bals__', '__glo']|sort|join) }}",
    "{{ x|attr(['__glo', 'bals__']|unique|join) }}",
    "{{ x[cycler('__glo').next() ~ 'bals__'] }}",
    "{% macro m() %}{{ '__glo' }}{% endmacro %}{% for a in [m()] %}{{ x[a ~ 'bals__'] }}{% endfor %}",
    "{{ x|attr(messages[0].content ~ 'bals__') }}",
    "{% macro m() %}{{ '__glo' }}{% endmacro %}{{ [x]|map(attribute=m() ~ 'bals__')|list }}",
    "{{ [x]|selectattr(['__glo', 'bals__']|batch(2)|first|join)|list }}",
    # Audit of the fix: Jinja's own text (a dunder read, a function's
    # string), and a name spliced from characters of context values only.
    "{{ x[lipsum.__name__[8] * 2 ~ 'globals__'] }}",
    "{{ x[(lipsum|string)[18] * 2 ~ 'globals__'] }}",
    "{{ x[bos_token[7] ~ bos_token[7] ~ bos_token[4] ~ (messages|string)[5] ~ bos_token[8] ~ bos_token[2]"
    " ~ (false|string)[1] ~ (messages|string)[5] ~ (false|string)[3] ~ bos_token[7] ~ bos_token[7]] }}",
    "{{ x[[bos_token[7], bos_token[7], 'globals', bos_token[7], bos_token[7]]|join] }}",
    # The attribute (positional, not just attribute=) of sort,
    # unique, min and max takes literals only, as selectattr and groupby do.
    "{% macro q() %}{{ '__glo' }}{% endmacro %}{{ [x]|sort(false, false, q() ~ 'bals__') }}",
    "{% macro q() %}{{ '__glo' }}{% endmacro %}{{ [x]|unique(false, q() ~ 'bals__')|list }}",
    "{% macro q() %}{{ '__glo' }}{% endmacro %}{{ [x]|min(false, q() ~ 'bals__') }}",
    "{% macro q() %}{{ '__glo' }}{% endmacro %}{{ [x]|max(false, q() ~ 'bals__') }}",
    # A list or dict mutated in place (append, sort, reverse,
    # pop, insert, extend over a loop, __setitem__) does not hold what the
    # template wrote in it, so a name built from it fails closed.
    "{% set l = [] %}{% set _ = l.append('__glo') %}{% set _ = l.append('bals__') %}{{ x[l|join] }}",
    "{% set l = ['__glo'] %}{% set _ = l.append('bals__') %}{{ x[l|join] }}",
    "{% set l = ['bals__', '__glo'] %}{% set _ = l.sort() %}{{ x[l|join] }}",
    "{% set l = ['bals__', '__glo'] %}{% set _ = l.reverse() %}{{ x[l|join] }}",
    "{% set l = ['__glo', 'Z', 'bals__'] %}{% set _ = l.pop(1) %}{{ x[l|join] }}",
    "{% set l = ['bals__'] %}{% set _ = l.insert(0, '__glo') %}{{ x[l|join] }}",
    "{% set l = [] %}{% for p in ['__glo', 'bals__'] %}{% set _ = l.extend([p]) %}{% endfor %}{{ x[l|join] }}",
    "{% set d = {'k': 'x'} %}{% set _ = d.__setitem__('k', '__glo') %}{{ x[d.k ~ 'bals__'] }}",
    "{{ lipsum|attr(('" + "A" * 300 + "' ~ '__glo' ~ 'bals__')[300:]) }}",
    "{{ lipsum|attr(('__glo'|list|join) ~ 'bals__') }}",
    "{{ lipsum|attr(({'__glo': 1}|list|join) ~ 'bals__') }}",
    "{% set ns = namespace(a='') %}{% for p in ['__glo', 'bals__'] %}{% set ns.a = ns.a ~ p %}{% endfor %}{{ lipsum|attr(ns.a) }}",
    "{{ lipsum|attr(['" + "A" * 300 + "', '__glo']|join ~ 'bals__') }}",
    "{{ lipsum|attr(dict(" + ", ".join(f"k{i}=1" for i in range(40)) + ", __glo=1)|last ~ 'bals__') }}",
    "{{ x|attr(['__GLO', 'BALS__']|map('lower')|join) }}",
    "{{ x|attr('__%(a)s__' % {'a': 'globals'}) }}",
    "{{ x|attr(('__glo' ~ none ~ 'bals__')|replace('None', '')) }}",
)

# Each reaches __globals__ or __class__ in real Jinja; "@" is the macro
# {% macro g() %}__glo{{ '' }}bals__{% endmacro %}, whose text the reader does
# not compute.
TEMPLATE_ROUTES = (
    # A value carried from one pass of a loop to the next, and lists and dicts changed in place.
    "@{% set ns = namespace(b='a') %}{% for m in messages %}{{ lipsum[ns.b] }}{% set ns.b = g() %}{% endfor %}",
    "@{% set ns = namespace(b='a',c='a') %}{% for m in messages %}{{ lipsum[ns.c] }}{% set ns.c = ns.b %}{% set "
    "ns.b = g() %}{% endfor %}",
    "@{% set ns = namespace(b='a',c='a',d='a') %}{% for m in messages %}{{ lipsum[ns.d] }}{% set ns.d = ns.c %}{% "
    "set ns.c = ns.b %}{% set ns.b = g() %}{% endfor %}{{ lipsum[ns.d] }}",
    "{% set ns = namespace(p=[]) %}{% set _ = ns.p.append('__glo') %}{% set _ = ns.p.append('bals__') %}{{ "
    "lipsum[ns.p|join] }}",
    "{% set p = [] %}{% set _ = p.append('__glo') %}{% set _ = p.append('bals__') %}{{ lipsum[p|join] }}",
    "{% set p = [] %}{% set q = p %}{% set _ = q.append('__glo') %}{% set _ = q.append('bals__') %}{{ "
    "lipsum[p|join] }}",
    "{% set p = [[]] %}{% set _ = p[0].append('__glo') %}{% set _ = p[0].append('bals__') %}{{ lipsum[p[0]|join] }}",
    "@{% set _ = messages[0].update({'x': g()}) %}{{ lipsum[messages[0].x] }}",
    "@{% for m in messages %}{% set _ = m.update({'x': g()}) %}{% endfor %}{{ lipsum[messages[0].x] }}",
    "@{% set _ = messages[0].setdefault('x', g()) %}{{ lipsum[messages[0].x] }}",
    "@{% set _ = tools.append(g()) %}{{ lipsum[tools[0]] }}",
    "@{% for m in messages %}{% set _ = messages[0].setdefault('l',[]).append(g()) %}{% endfor %}{{ "
    "lipsum[messages[0].l[0]] }}",
    "{% set d = {'a': lipsum} %}{% set n = d.a %}{{ lipsum[(n|string)[:0] ~ '__glo' ~ 'bals__'] }}",
    "{% set l = messages[:0] + ['__glo'] + ['bals__'] %}{{ lipsum[l|join] }}",
    "{% set ns = namespace(l=[]) %}{% for m in messages[:2] %}{% set ns.l = ns.l + "
    "[['__glo','bals__'][loop.index0]] %}{% endfor %}{{ lipsum[ns.l|join] }}",
    "{% set ns = namespace(l=[]) %}{% for m in messages %}{% set ns.l = ns.l + [{'__glo':1,'bals__':2}] %}{% "
    "endfor %}{{ lipsum[ns.l[0]|join] }}",
    # Recursion, aliases of namespaces, macros and methods, and what Jinja's own objects hand on.
    "@{% macro r(n, x) %}{{ lipsum[x] }}{% if n %}{{ r(n-1, g()) }}{% endif %}{% endmacro %}{{ r(1, 'a') }}",
    "@{% set ns = namespace(b='a') %}{% macro r(n) %}{{ lipsum[ns.b] }}{% set ns.b = g() %}{% if n %}{{ r(n-1) "
    "}}{% endif %}{% endmacro %}{{ r(1) }}",
    "@{% macro a(n, x) %}{{ lipsum[x] }}{% if n %}{{ b(n-1) }}{% endif %}{% endmacro %}{% macro b(n) %}{{ a(n, "
    "g()) }}{% endmacro %}{{ a(1, 'a') }}",
    "@{% for x in [[['a']]] recursive %}{% if x is string %}{{ lipsum[g()] }}{% else %}{{ loop(x) }}{% endif %}{% "
    "endfor %}",
    "@{% for x in messages[:1] recursive %}{% if x is string %}{{ lipsum[x] }}{% else %}{{ loop([g()]) }}{% endif "
    "%}{% endfor %}",
    "@{% for x in [g(), 'b'] %}{% if loop.previtem is defined %}{{ lipsum[loop.previtem] }}{% endif %}{% endfor %}",
    "@{% for x in ['b', g()] %}{% if loop.nextitem is defined %}{{ lipsum[loop.nextitem] }}{% endif %}{% endfor %}",
    "@{% set ns = namespace(a='x') %}{% set y = ns %}{% set ns.a = g() %}{{ lipsum[y.a] }}",
    "@{% set ns = namespace(a='x') %}{% set y = {'n': ns} %}{% set ns.a = g() %}{{ lipsum[y.n.a] }}",
    "@{% set i = namespace(a='x') %}{% set o = namespace(i=i) %}{% set i.a = g() %}{{ lipsum[o.i.a] }}",
    "@{% set ns = namespace(a='x') %}{% macro m(s) %}{{ lipsum[s.a] }}{% endmacro %}{% set ns.a = g() %}{{ m(ns) }}",
    "{% set ns = namespace(a='__glo',b='bals__') %}{% macro m(s) %}{{ lipsum[[s.a,s.b]|join] }}{% endmacro %}{{ "
    "m(ns) }}",
    "@{{ lipsum[({'a': g()}['values']()|list)[0]] }}",
    "@{{ lipsum[({'a': g()}['items']()|list)[0][1]] }}",
    "@{% set d = {'a': g} %}{{ lipsum[d.a()] }}",
    "@{% set d = [g] %}{{ lipsum[d[0]()] }}",
    "@{% set h = g %}{{ lipsum[h()] }}",
    "@{% macro m(f) %}{{ lipsum[f()] }}{% endmacro %}{{ m(g) }}",
    "@{% set ns = namespace(f=g) %}{{ lipsum[ns.f()] }}",
    "{% set p = [] %}{% set f = p.append %}{% set _ = f('__glo') %}{% set _ = f('bals__') %}{{ lipsum[p|join] }}",
    "{% set p = [] %}{% set _ = p['append']('__glo') %}{% set _ = p['append']('bals__') %}{{ lipsum[p|join] }}",
    "{% set p = [] %}{% set _ = (p|attr('append'))('__glo') %}{% set _ = (p|attr('append'))('bals__') %}{{ "
    "lipsum[p|join] }}",
    "{% set p = ['bals__','__glo'] %}{% set q = p %}{% set _ = q.reverse() %}{{ lipsum[p|join] }}",
    "{% set p = ['__glo','x','bals__'] %}{% set q = p %}{% set _ = q.pop(1) %}{{ lipsum[p|join] }}",
    "@{% macro m() %}{{ lipsum[caller()] }}{% endmacro %}{% call m() %}__glo{{ '' }}bals__{% endcall %}",
    "@{% macro m() %}{{ caller(g()) }}{% endmacro %}{% call(u) m() %}{{ lipsum[u] }}{% endcall %}",
    "{% set n %}__glo{{ '' }}bals__{% endset %}{{ lipsum[n] }}",
    "{% set n %}{% filter lower %}__GLO{{ '' }}BALS__{% endfilter %}{% endset %}{{ lipsum[n] }}",
    "@{% for k, v in [{'a': g()}]|groupby('a') %}{{ lipsum[k] }}{% endfor %}",
    "@{% for x in [{'a': g()}]|groupby('a') %}{{ lipsum[x.grouper] }}{% endfor %}",
    "@{{ lipsum[([g()]|batch(1)|list)[0][0]] }}",
    "@{{ lipsum[({'a': g()}|dictsort)[0][1]] }}",
    "@{{ lipsum[([{'a': g()}]|map(attribute='a')|list)[0]] }}",
    "@{% set j = ({'a': g()}|tojson) %}{{ lipsum[j[7:18]] }}",
    "@{% set a, b = [g(), 'x'] %}{{ lipsum[a] }}",
    "@{% for a, b in [[g(), 'x']] %}{{ lipsum[a] }}{% endfor %}",
    "@{% set ns = namespace(l=[]) %}{% for m in messages %}{% set ns.l = ns.l + [{'x': g()}] %}{% endfor %}{% for "
    "q in ns.l %}{{ lipsum[q.x] }}{% endfor %}",
    "{% set ns = namespace(l=[]) %}{% for m in messages %}{% set ns.l = ns.l + [{'__glo': 1, 'bals__': 2}] %}{% "
    "endfor %}{% for q in ns.l %}{{ lipsum[q|join] }}{% endfor %}",
    "{% set p = ['a','b','__glo','bals__'] %}{% set ns = namespace(i=0) %}{% for m in messages %}{{ "
    "lipsum[[p[ns.i], p[ns.i+1]]|join] }}{% set ns.i = ns.i + 1 %}{% endfor %}",
    "{% set c = cycler('__glo','bals__') %}{{ lipsum[c.next() ~ c.next()] }}",
    "{% set j = joiner('__globals' ~ '__') %}{{ j() }}{{ lipsum[j()] }}",
    "@{% with a = g() %}{{ lipsum[a] }}{% endwith %}",
    "@{% set ns = namespace(a='x') %}{% if messages %}{% set ns.a = g() %}{% endif %}{{ lipsum[ns.a] }}",
    "@{% set d = dict([['a', g()]]) %}{{ lipsum[d.a] }}",
    "@{% set d = dict({'b': 1}, **{'a': g()}) %}{{ lipsum[d.a] }}",
    "@{% set y = {'a': g()} %}{% set d = dict(**y) %}{{ lipsum[d.a] }}",
    "@{% set y = [{'a': g()}] %}{% set d = dict(*y) %}{{ lipsum[d.a] }}",
    "{% set d = {}.fromkeys(['__glo','bals__']) %}{{ lipsum[d|join] }}",
    "@{% set d = dict(messages[0], a=1) %}{{ lipsum[d.get('zz', g())] }}",
    "@{% set d = dict(messages[0], a=g()) %}{% set f = d.get %}{{ lipsum[f('a')] }}",
    "@{% set d = dict(messages[0], a=g()) %}{{ lipsum[d.copy().a] }}",
    "@{% set d = (messages[0] or {}) %}{% set d = dict(d, a=g()) or messages[0] %}{{ lipsum[d.a] }}",
    "{% set x = bos_token[:0] + '__glo' + 'bals__' %}{{ lipsum[x] }}",
    # Scopes, undefined parts, every place that reads a name, and every way to write and compute one.
    "@{% set x = g() %}{% block b %}{% set x = 'a' %}{% endblock %}{{ lipsum[x] }}",
    "@{% set x = g() %}{% filter upper %}{% set x = 'a' %}{% endfilter %}{{ lipsum[x] }}",
    "@{% set x = g() %}{% autoescape true %}{% set x = 'a' %}{% endautoescape %}{{ lipsum[x] }}",
    "@{% set x = g() %}{% set y %}{% set x = 'a' %}{% endset %}{{ lipsum[x] }}",
    "@{% set x = g() %}{% macro m() %}{{ lipsum[x] }}{% endmacro %}{% for i in [1] %}{% set x = 'a' %}{{ m() }}{% "
    "endfor %}",
    "@{% set x = g() %}{% macro m() %}{{ lipsum[x] }}{% endmacro %}{% macro k(x) %}{{ m() }}{% endmacro %}{{ "
    "k('a') }}",
    "{% if messages %}{% macro f() %}__glo{% endmacro %}{% else %}{% macro f() %}a{% endmacro %}{% endif %}{{ "
    "lipsum[f() ~ 'bals__'] }}",
    "@{% set ns = namespace(a='x') %}{% set y, ns.a = 'a', g() %}{{ lipsum[ns.a] }}",
    "{% set x | upper | lower %}__GLOBALS__{% endset %}{{ lipsum[x] }}",
    "{% set x | reverse %}__slabolg__{% endset %}{{ lipsum[x] }}",
    "{% if false %}{% set u = 'q' %}{% endif %}{{ lipsum['__glo' ~ u ~ 'bals__'] }}",
    "{% set d = {} %}{% if false %}{% set d = {'u':'q'} %}{% endif %}{{ lipsum['__glo' ~ d.u ~ 'bals__'] }}",
    "{% macro m(a, u) %}{{ lipsum[a ~ u ~ 'bals__'] }}{% endmacro %}{{ m('__glo') }}{{ m('a','q') }}",
    "{{ lipsum['__glo' ~ ('q' if false) ~ 'bals__'] }}",
    "{% set e = [] %}{% set v = {'__glo':1,'bals__':2}.keys %}{{ lipsum[v()|join] }}",
    "@{% set v = {'a': g()}.values %}{{ lipsum[(v()|list)[0]] }}",
    "@{{ lipsum[([{'a': g()}]|map(attribute='a')|first)] }}",
    "@{{ lipsum[([{}]|map(attribute='a', default=g())|first)] }}",
    "{{ lipsum[(['Xglobals__']|map('replace','X','__')|first)] }}",
    "{{ lipsum[([['__glo','bals__']]|map('join')|first)] }}",
    "@{{ lipsum[([[{'a': g()}]]|map('map', attribute='a')|first|first)] }}",
    "{% set p=['__globa','ls__'] %}{{ ([lipsum]|map('attr', p|join)|first) }}",
    "{% set f = 'at' ~ 'tr' %}{{ ([lipsum]|map(f, ['__globa','ls__']|join)|first) }}",
    "{% set n = ['__glob','als__']|join %}{{ [[lipsum]]|map('map', attribute=n)|map('list')|list }}",
    "{% set n = ['__glob','als__']|join %}{{ [lipsum]|selectattr(n)|list }}",
    "{% set n = ['__cla','ss__']|join %}{{ [lipsum]|groupby(n|string) }}",
    "{% set n = ['__cla','ss__']|join %}{{ [lipsum]|sort(attribute=n) }}",
    "{% set n = ['__glob','als__']|join %}{{ [lipsum]|sum(n, 0) }}",
    "{% set n = ['__cla','ss__']|join %}{{ [lipsum]|max(true, n) }}",
    "{% set n = ['x.__cla','ss__']|join %}{{ [{'x':1}]|map(attribute=n)|list }}",
    "{{ lipsum['%c%cglobals%c%c'|format(95,95,95,95)] }}",
    "{% set n = 95 %}{{ lipsum[('%c'|format(n)) ~ ('%c' % n) ~ 'globals' ~ '%c%c'|format(n,n)] }}",
    "{{ lipsum['%c%cglobals%c%c'|format(0x5f,0x5f,0x5f,9_5)] }}",
    "{{ lipsum['\\x5f\\x5fglobals\\x5f\\x5f'] }}",
    "{{ lipsum['__glo' 'bals__'] }}",
    "{{ lipsum['__glo' 'bal' 's__'] }}",
    "{{ lipsum['_'*2 ~ 'globals' ~ '_'*2] }}",
    "{{ lipsum[2*'_' ~ 'globals' ~ 2*'_'] }}",
    "{{ lipsum['__slabolg__'[::-1]] }}",
    "{{ lipsum[({'__globals':1}|string)[2:11] ~ '__'] }}",
    "{{ lipsum[(['__globals']|string)[2:11] ~ '__'] }}",
    "{{ lipsum[({'__globals':1}|tojson)[2:11] ~ '__'] }}",
    "{% for k in {'__glo':1} %}{{ lipsum[k ~ 'bals__'] }}{% endfor %}",
    "{{ lipsum[({'__glo':1}|first) ~ 'bals__'] }}",
    "@{% set d = {messages[0].role: g()} %}{{ lipsum[d.user] }}",
    "@{% set d = {messages[0].role: g()} %}{{ lipsum[d[messages[0].role]] }}",
    "@{% set d = {'a' ~ 'b': g()} %}{{ lipsum[d.ab] }}",
    "@{% set d = {1: g()} %}{{ lipsum[d[1]] }}",
    "@{% set d = {1: g()} %}{{ lipsum[d.1] }}",
    "@{{ lipsum[[g()].0] }}",
    "@{% for k, v in {'a': {'b': g()}}.items() %}{{ lipsum[v.b] }}{% endfor %}",
    "@{% for k, v in {'a': {'b': g()}}|items %}{{ lipsum[v.b] }}{% endfor %}",
    "@{% set a, b, c = messages[0], 1, [g()] %}{{ lipsum[c[0]] }}",
    "@{% for a, b in [(1, g())] %}{{ lipsum[b] }}{% endfor %}",
    "@{% for a in 1, g() %}{{ lipsum[a] }}{% endfor %}",
    "@{% for a in [g()] if a is string %}{{ lipsum[a] }}{% endfor %}",
    "@{% for a in [] %}{% else %}{% set n = g() %}{{ lipsum[n] }}{% endfor %}",
    "@{% for a in [1] %}{{ lipsum[loop.cycle(g(), 'a')] }}{% endfor %}",
    "@{% macro m(l) %}{{ lipsum[l.previtem] }}{% endmacro %}{% for a in [g(), 1] %}{% if not loop.first %}{{ "
    "m(loop) }}{% endif %}{% endfor %}",
    "@{% for a in [g(), 1] %}{% set l = loop %}{% if not loop.first %}{{ lipsum[l.previtem] }}{% endif %}{% "
    "endfor %}",
    "@{% for a in [g(), 1] %}{% if not loop.first %}{{ lipsum[loop['previtem']] }}{% endif %}{% endfor %}",
    "@{% macro m() %}{{ lipsum[varargs[0]] }}{% endmacro %}{{ m(g()) }}",
    "@{% macro m() %}{{ lipsum[kwargs.a] }}{% endmacro %}{{ m(a=g()) }}",
    "@{% macro m(a) %}{{ lipsum[a] }}{% endmacro %}{{ m(*[g()]) }}",
    "@{% macro m(a) %}{{ lipsum[a] }}{% endmacro %}{{ m(**{'a': g()}) }}",
    "@{% macro m(a=g()) %}{{ lipsum[a] }}{% endmacro %}{{ m() }}",
    "@{% macro m(a) %}{{ lipsum[a] }}{% endmacro %}{% set ns = namespace(f=m) %}{{ ns.f(g()) }}",
    "@{% macro m(a) %}{{ lipsum[a] }}{% endmacro %}{% set l = [m] %}{{ l[0](g()) }}",
    "@{% macro m() %}{% set c = caller %}{{ c(g()) }}{% endmacro %}{% call(u) m() %}{{ lipsum[u] }}{% endcall %}",
    "@{% macro k(c) %}{{ c(g()) }}{% endmacro %}{% macro m() %}{{ k(caller) }}{% endmacro %}{% call(u) m() %}{{ "
    "lipsum[u] }}{% endcall %}",
    "{% set j = joiner('__glo') %}{{ j() }}{{ lipsum[j() ~ 'bals__'] }}",
    "{% set j = cycler('__glo','a') %}{{ lipsum[j.current ~ 'bals__'] }}",
    "@{% set ns = namespace({'a': g()}) %}{{ lipsum[ns.a] }}",
    "@{% set n = namespace %}{% set x = n(a='y') %}{% set x.a = g() %}{{ lipsum[x.a] }}",
    "@{% set n = dict %}{{ lipsum[n(a=g()).a] }}",
    "@{% set range = messages[0].get %}{{ lipsum[range('zz', g())] }}",
    "@{{ lipsum[dict([['a', g()]]).a] }}",
    "@{{ lipsum[none or g()] }}",
    "@{{ lipsum[true and g()] }}",
    "{{ lipsum[(not messages and 'a') or '__glo' ~ 'bals__'] }}",
    "{{ lipsum[('__glo' == 'a') or ('__glo' ~ 'bals__')] }}",
    "@{{ lipsum['a' if false else 'b' if false else g()] }}",
    "@{{ lipsum[g() if messages] }}",
    "@{{ lipsum[g() if 1 is divisibleby 1 else 'a'] }}",
    "@{{ lipsum[g() if 1 is in [1] else 'a'] }}",
    "@{% with a = 1, b = g() %}{{ lipsum[b] }}{% endwith %}",
    "@{% set ns = namespace(a='') %}{% if messages %}{% set ns.a = ns.a ~ g() %}{% endif %}{{ lipsum[ns.a] }}",
    "@{%- set a = g() -%}{{- lipsum[a] -}}",
    "{{ lipsum['__glo-bals__'.partition('-')[0] ~ '__glo-bals__'.partition('-')[2]] }}",
    "{{ lipsum['XXglobalsXX'.translate({88: '_'})] }}",
    "{{ lipsum[''.join(['__glo','bals__'])] }}",
    "{% set j = ''.join %}{{ lipsum[j(['__glo','bals__'])] }}",
    "{% set j = messages[0].content[:0].join %}{{ lipsum[j(['__glo','bals__'])] }}",
    "{{ lipsum[{}.fromkeys(['__glo'])|first ~ 'bals__'] }}",
    "{{ lipsum[(['__glo','bals__']|batch(2)|first)|join] }}",
    "{{ lipsum[(['__glo','bals__']|slice(1)|first)|join] }}",
    "{{ lipsum[['__glo','bals__']|unique|join] }}",
    "{{ lipsum[['bals__','__glo']|sort(reverse=false)|join] }}",
    "{{ lipsum[['__glo' ~ 'bals__']|random] }}",
    "{{ lipsum['__glo'|indent ~ 'bals__'] }}",
    "{{ lipsum[('__glo bals__'|wordwrap(5))|replace('\\n','')] }}",
    "{{ lipsum['<b>__glo</b>bals__'|striptags] }}",
    "{{ lipsum[({'__glo':'a'}|xmlattr)[1:6] ~ 'bals__'] }}",
    "{{ lipsum[('__glo'|pprint)[1:-1] ~ 'bals__'] }}",
    "{{ lipsum[(nothing|default('__glo')) ~ 'bals__'] }}",
    "{{ lipsum[('__glo','a')[0] ~ 'bals__'] }}",
    "{{ lipsum['a' if 1 < 2 < 1 else '__glo' ~ 'bals__'] }}",
    "{% raw %}{{ lipsum[ {% endraw %}{{ lipsum['__glo' ~ 'bals__'] }}",
    "{# {{ #}{{ lipsum['__glo' ~ 'bals__'] }}",
    "it's {{ lipsum['__glo' ~ 'bals__'] }}",
    "{% set é = '__glo' %}{{ lipsum[é ~ 'bals__'] }}",
    "{{ lipsum['__glo' ~ ('bals__' if 1.5 > 1e3 or 1.0e-3 else '')] }}",
    "{{ lipsum['%c' % (2**6+31) ~ '_globals__'] }}",
    "{{ lipsum['__glo' ~ -1|string|replace('-1','') ~ 'bals__'] }}",
    "{% set a = '__glo' %}{{ lipsum|attr(a ~ 'bals__')|attr('get')('os') }}",
    "{% set o = {'n': '__glo'} %}{{ lipsum[o['n'] ~ 'bals__'] }}",
    "{% set w = ['__glo','bals__'] %}{% set ns = namespace(s='') %}{% for i in range(2) %}{% set ns.s = ns.s ~ "
    "w[i] %}{% endfor %}{{ lipsum[ns.s] }}",
    "{% set ns = namespace(s='') %}{% for c in '__slabolg__' %}{% set ns.s = c ~ ns.s %}{% endfor %}{{ "
    "lipsum[ns.s] }}",
    "{{ lipsum[lipsum.__name__[:0] ~ '__glo' ~ 'bals__'] }}",
    "@{% set k = {'role': g()} %}{% for m in [k] + messages %}{{ lipsum[m.role] }}{% endfor %}",
    "@{% set k = dict(messages[0], **{'role': g()}) %}{{ lipsum[k.role] }}",
    "@{% set k = ([1, g()] + [2])[1:] %}{{ lipsum[k[0]] }}",
    "@{% set k = [g()] * 2 %}{{ lipsum[k[1]] }}",
    "@{% set k = (1,) + (g(),) %}{{ lipsum[k[1]] }}",
    "@{% set d = {'user': g()} %}{{ lipsum[d.get(messages[0].role)] }}",
    "@{% set d = {'a': {'b': g()}} %}{{ lipsum[d.get('a', {}).get('b', '')] }}",
    "@{{ lipsum[[g()]|min] }}",
    "@{{ lipsum[([[g()],[1]]|sum(start=[]))[0]] }}",
    "@{{ lipsum[([{'l':[g()]}]|sum(attribute='l', start=[]))[0]] }}",
    "@{{ lipsum[([{'a': g()}]|map('items')|first|list)[0][1]] }}",
    "@{{ lipsum[([{'a': [g()]}]|map(attribute='a.0')|first)] }}",
    "@{% for m in messages if lipsum[g()] %}{% endfor %}",
    "@{% with a = lipsum[g()] %}{% endwith %}",
    "@{% macro m(a=lipsum[g()]) %}{% endmacro %}{{ m() }}",
    "@{% macro m(a) %}{{ caller() }}{% endmacro %}{% call m(lipsum[g()]) %}x{% endcall %}",
    "@{% filter replace('a', lipsum[g()]|string) %}a{% endfilter %}",
    "@{{ 1 is sameas lipsum[g()] }}",
    "@{{ 1 is sameas(lipsum[g()]) }}",
    "@{% if false %}{% elif lipsum[g()] %}{% endif %}",
    "@{{ messages[:1 if lipsum[g()] else 2] }}",
    "@{{ {lipsum[g()]|string: 1} }}",
    "@{{ raise_exception(lipsum[g()]) }}",
    "@{% autoescape false %}{{ lipsum[g()] }}{% endautoescape %}",
    # Filters and methods that give an argument back or make letters of their own.
    "@{{ lipsum['a'|int(g())] }}",
    "@{{ lipsum['a'|int(default=g())] }}",
    "@{{ lipsum['a'|float(g())] }}",
    "@{{ lipsum[(['a']|map('int', g())|list)[0]] }}",
    "@{{ lipsum[([1]|batch(2, g())|list)[0][1]] }}",
    "@{{ lipsum[([1]|slice(2, g())|list)[1][0]] }}",
    "@{{ lipsum[([{}]|groupby('a', default=g()))[0][0]] }}",
    "@{{ lipsum[([{}]|groupby('a', g()))[0].grouper] }}",
    "@{{ lipsum[({'x__globals_X'|replace('X','_')|replace('x',''): 1}.keys() - {}.keys())|first] }}",
    "@{{ lipsum[(({g(): 1}.items() - {}.items())|first)[0]] }}",
    "@{{ lipsum[''.center(1, '_') ~ '_globals_' ~ messages[0].content[:0].center(1, '_')] }}",
    "@{{ lipsum[g().encode().decode()] }}",
    "@{{ lipsum[g().splitlines()[0]] }}",
    "@{{ lipsum[g().rpartition('x')[2]] }}",
    "@{{ lipsum[g().expandtabs()] }}",
    "@{{ lipsum[g().join(messages[:0]|map('string')) ~ ([''] + [''])|join(g())] }}",
    "{{ lipsum[{'__glo': 1}|max ~ 'bals__'] }}",
    "@{{ lipsum[[g()]|sort|first] }}",
    "@{{ lipsum[[g(), g()]|unique|first] }}",
    "{{ lipsum[({'__glo': 1}|dictsort|first)[0] ~ 'bals__'] }}",
    "{{ lipsum['_'*(1+1) ~ 'globals' ~ '_'*(3-1)] }}",
    "{% for i in [1] %}{{ lipsum[['','__globa'~'ls__'][loop.index]] }}{% endfor %}",
    "{{ lipsum['__GLOBALS__'|title] }}",
    "{{ lipsum[['__GLOBALS__']|map('title')|first] }}",
    "{{ lipsum['__g' ~ ('<'|e)[1:2] ~ 'obals__'] }}",
    "{{ lipsum['__g' ~ ((''|safe) + '<')[1:2] ~ 'obals__'] }}",
    "{{ lipsum['__g' ~ ((''|safe).join(['','<','']))[1:2] ~ 'obals__'] }}",
    "{% autoescape true %}{% macro f() %}{% endmacro %}{{ lipsum['__g' ~ (f() ~ '<')[1:2] ~ 'obals__'] }}{% "
    "endautoescape %}",
    "{% autoescape true %}{% set f %}{% endset %}{{ lipsum['__g' ~ (f ~ '<')[1:2] ~ 'obals__'] }}{% endautoescape %}",
    "{% macro m(a=1) %}{{ lipsum[a] }}{% endmacro %}{{ m('__glo' ~ 'bals__') }}",
    "{% set ns = namespace(a=0) %}{% for i in [1, 2] %}{{ lipsum[ns.a] }}{% set ns.a = '__glo' ~ 'bals__' %}{% endfor %}",
    "{% macro m(a=1) %}{{ lipsum[a * 1] }}{% endmacro %}{{ m('__glo' ~ 'bals__') }}",
    "{% macro m(a=[1]) %}{{ lipsum[a] }}{% endmacro %}{{ m('__glo' ~ 'bals__') }}",
    "{% macro m(a) %}{% for i in a %}{{ lipsum[i] }}{% endfor %}{% endmacro %}{{ m(['__glo' ~ 'bals__']) }}",
    "{{ lipsum['@globals@'|replace('@', 'x' if c else '__')] }}",
    "@{% set d = {'a': {'b': {'c': {'e': g()}}}} %}{{ lipsum[(((d.values()|first).values()|first).values()|first).values()|first] }}",
    '@{% macro a(p) %}{% macro b() %}{{ lipsum[p] }}{% endmacro %}{{ b() }}{% endmacro %}{{ a(g()) }}',
    "@{{ lipsum['%s' % g()] }}",
    "{{ lipsum[('__glo' ~ 'bals__') * (messages|length - 2)] }}",
    "@{% set a = ('x' if c else [{'k': g()}]) + ('y' if c else []) %}{{ lipsum[a[0].k] }}",
    "{{ lipsum[dict({'__glo' ~ 'bals__': 1})|first] }}",
    "{% set s = '__glo' ~ 'bals__\\n' %}{{ lipsum[s.splitlines()[0]] }}",
    "@{{ lipsum[('x' if c else g())|trim] }}",
    "{{ lipsum|attr(*['__glo' ~ 'bals__']) }}",
    "{% macro h() %}at{{ '' }}tr{% endmacro %}{{ [lipsum]|map(h(), '__glo' ~ 'bals__')|list }}",
    "{% macro m(f='upper') %}{{ [lipsum]|map(f, '__glo' ~ 'bals__')|list }}{% endmacro %}{{ m('attr') }}",
    # Jinja's grammar: targets in brackets, "if" as a name, signs, names that
    # Python reads as the same, line ends.
    "{% set (x,) = ['__glo' ~ 'bals__'] %}{{ lipsum[x] }}",
    "{% set (x, (y, z)), w = [[1, [2, '__glo' ~ 'bals__']], 3] %}{{ lipsum[z] }}",
    "{% for (x,) in [['__glo' ~ 'bals__']] %}{{ lipsum[x] }}{% endfor %}",
    "{% set recursive = '__glo' ~ 'bals__' %}{% for x in 'a', recursive %}{{ lipsum[x] }}{% endfor %}",
    "{% with a, b = [1, '__glo' ~ 'bals__'] %}{{ lipsum[b] }}{% endwith %}",
    "{% set ns = namespace() %}{% set ns.a, b = ['__glo' ~ 'bals__', 1] %}{{ lipsum[ns.a] }}",
    "{% set a, b %}__{% endset %}{{ lipsum[a ~ b ~ 'globals__'] }}",
    "{% set if = '__glo' ~ 'bals__' %}{{ lipsum[if] }}",
    "{% set if = lipsum %}{{ 1 is eq if['__glo' ~ 'bals__'] }}",
    "{% set if = lipsum %}{% for x in lipsum, if['__glo' ~ 'bals__'] %}{% endfor %}",
    "{% for x in [['a']] recursive %}{% if loop.depth < 2 %}{{ loop([['__glo' ~ 'bals__']]) }}{% else %}{{ lipsum[x[0]] }}{% endif %}{% endfor %}",
    "{{ lipsum['__glo' ~ 'abc'[--1] ~ 'als__'] }}",
    "{% set i = 1 %}{{ lipsum['__glo' ~ 'abc'[- -i] ~ 'als__'] }}",
    "{{ lipsum[('__glo' ~ 'bals__X')[:--11]] }}",
    "{{ -lipsum['__glo' ~ 'bals__']|abs }}",
    "{% set \ufb01 = '__glo' ~ 'bals__' %}{{ lipsum[fi] }}",
    "{% set fi = 'x' %}{% set \ufb01 = '__glo' ~ 'bals__' %}{{ lipsum[fi] }}",
    "{% macro m(fi) %}{{ lipsum[fi] }}{% endmacro %}{{ m(\ufb01='__glo' ~ 'bals__') }}",
    "{% macro \ufb01() %}__glo{{ '' }}bals__{% endmacro %}{{ lipsum[fi()] }}",
    "{{ lipsum[dict(__\uff47lobals__=1)|first] }}",
    "{{ lipsum[(dict(__\uff47lobals__=1, class=2)|first)|replace('\uff47', 'g')] }}",
    "{{ [lipsum]|map(\uff41ttribute='__glo' ~ 'bals__')|list }}",
    "{{ lipsum['__glo\rbals__'|replace('\\n', '')] }}",
    "{{ lipsum['__glo\\\rbals__'] }}",
    "{{ lipsum['__glo\\\r\nbals__'] }}",
    # loop kept under another name, and a macro under a dict's or namespace's.
    "{% for x in [['a'], ['b']] recursive %}{% if loop.depth < 2 %}{% set l = loop %}{{ l(['__glo' ~ 'bals__']) }}{% endif %}"
    "{% if x is string %}{{ lipsum[x] }}{% endif %}{% endfor %}",
    "{% for x in [['a']] recursive %}{% if loop.depth < 2 %}{{ (loop)(['__glo' ~ 'bals__']) }}{% else %}{{ lipsum[x] }}{% endif %}{% endfor %}",
    "{% for x in ['a', 'b'] recursive %}{% if loop.depth < 2 %}{% set l = loop %}{{ l(['__glo' ~ 'bals__']) }}{% else %}{{ lipsum[x] }}"
    "{% endif %}{% endfor %}",
    # A method of the conversation that gives its argument back, and a list's by a computed name.
    "{{ lipsum[(messages[0].get)('zz', '__glo' ~ 'bals__')] }}",
    "{% set f = messages[0].get %}{{ lipsum[f('zz', '__glo' ~ 'bals__')] }}",
    "{% set d = {'count': messages[0].get} %}{{ lipsum[d.count('zz', '__glo' ~ 'bals__')] }}",
    "{{ lipsum[strftime_now('__glo' ~ 'bals__')] }}",
    "{% set k = 'append' if messages else 'x' %}{% set l = [] %}{% set _ = l[k]('__glo' ~ 'bals__') %}{{ lipsum[l[0]] }}",
    # A keyword that Python would read as another stays as written beside one Python does not take.
    "{% set d = dict(\ufb01='__glo' ~ 'bals__', class=1) %}{{ lipsum[d['\ufb01']] }}",
    "{% macro m(x) %}{{ x }}{% endmacro %}{% set d = {'count': m} %}{{ lipsum[d.count('__glo' ~ 'bals__')] }}",
    "{% macro m(x) %}{{ x }}{% endmacro %}{% set d = {'values': 1, 'split': m} %}{{ lipsum[d.split('__glo' ~ 'bals__')] }}",
    "{% macro m(x) %}{{ x }}{% endmacro %}{% set ns = namespace(get=m) %}{{ lipsum[ns.get('__glo' ~ 'bals__')] }}",
    "{% macro m(x) %}{{ x }}{% endmacro %}{% set ns = namespace(keys=m) %}{{ lipsum[ns.keys('__glo' ~ 'bals__')] }}",
    "@{% set ns = namespace(values=g) %}{{ lipsum[ns.values()] }}",
    "@{% set ns = namespace(index=g) %}{{ lipsum[ns.index()] }}",
    # Where a filter's attribute and a method's own arguments go.
    "{{ lipsum|attr(name='__glo' ~ 'bals__') }}",
    "{{ [lipsum]|map('attr', name='__glo' ~ 'bals__')|list }}",
    "{{ [lipsum]|join('', '__glo' ~ 'bals__') }}",
    "{{ [[lipsum]]|map('join', '', '__glo' ~ 'bals__')|list }}",
    "{{ lipsum[([[['__glo' ~ 'bals__']]]|sum(attribute='0', start=[]))[0]] }}",
    "{{ lipsum[([[['__glo' ~ 'bals__']]]|sum(attribute=0, start=[]))[0]] }}",
    "{{ lipsum[([['__glo' ~ 'bals__']]|map(attribute=0)|first)] }}",
    "@{{ lipsum[([]|sum(start={'k': g()})).k] }}",
    "@{{ lipsum[([]|sum('a', {'k': g()})).k] }}",
    "{{ lipsum[([1]|tojson(indent='__GLOBALS__')).split('1')[0].split('\\n')[1]|lower] }}",
    "{{ lipsum[(messages[0].content|e).escape('__GLOBALS__')|lower] }}",
    "{{ lipsum[(messages[0].content ~ '').partition('__GLOBALS__' if c else 'h')[0] ~ '__glo' ~ 'bals__'] }}",
    "{{ lipsum[('%s' % messages[0].content).replace('hi', '__GLOBALS__')|lower] }}",
    "{{ lipsum[__GLOBALS__._undefined_name|lower] }}",
    "{{ lipsum[(__GLOBALS__|attr('_undefined_name'))|lower] }}",
    "{{ lipsum[__GLOBALS__._undefined_message.split(\"'\")[1]|lower] }}",
    "{{ lipsum[strftime_now('__glo%%bals__').replace('%', '')] }}",
    # Numbers a value from outside may stand for, and a list that is no tuple.
    "{% if c %}{% set add_generation_prompt = 1 %}{% endif %}{{ lipsum['__glo' ~ 'bxy'[add_generation_prompt + 0] ~ 'als__'] }}",
    "{% if c %}{% set add_generation_prompt = 1 %}{% endif %}{{ lipsum['__glo' ~ 'bxy'[-add_generation_prompt] ~ 'als__'] }}",
    "{% if c %}{% set add_generation_prompt = 1 %}{% endif %}{{ lipsum['__glo' ~ 'bxxy'[add_generation_prompt * 2] ~ 'als__'] }}",
    "{% if c %}{% set add_generation_prompt = 1 %}{% endif %}{{ lipsum['__glo' ~ 'bxxy'[add_generation_prompt // 1] ~ 'als__'] }}",
    "{{ lipsum['__g' ~ ('%s' % ['lob__xals'])[2:5] ~ 'als__'] }}",
    "{{ lipsum['__glo' ~ ('%s'|format(['xbz']))[-4] ~ 'als__'] }}",
    "{{ lipsum['__glo' ~ ('{}'.format(['xbz']))[-4] ~ 'als__'] }}",
)

# Shaped like the templates Llama 3.1, Qwen 2.5 and Mistral ship: string
# concatenation, subscripts, namespace() and quotes inside literals.
BENIGN_TEMPLATES = (
    # Names the reader knows exactly: one target in brackets, an item by
    # number or by a name in brackets, and what strip leaves of a role.
    "{% set (a,) = ['role'] %}{{ messages[0][a] }}{% for (b,) in [['role']] %}{{ messages[0][b] }}{% endfor %}",
    "{% set r = [['role']]|map(attribute=0)|first %}{{ messages[0][r] }}",
    "{% set d = {'a': 'content', 'b': 'x' ~ messages|length} %}{{ messages[0][d[('a')]] }}",
    "{% set names = {'user': 'U'} %}{{ names[messages[0].role.strip('x')] }}{% if false %}{{ 1 % 0 }}{{ 1 // 0 }}{% endif %}",
    # Messages kept, merged and put in order, then looked up by a field the
    # template never writes, as the templates of DeepSeek and GLM models do.
    "{% set kept = namespace(msgs=[]) %}{% for m in messages %}{% if m.role == 'tool' and kept.msgs %}"
    "{% set last = kept.msgs[-1] %}{% set kept.msgs = kept.msgs[:-1] + [dict(last, blocks=(last.blocks or []) + "
    "[{'type': 'tool_result', 'content': m.content or ''}])] %}{% else %}{% set kept.msgs = kept.msgs + [m] %}{% endif %}"
    "{% endfor %}{% for m in kept.msgs %}{% for b in m.blocks or [] %}{{ '<r>' ~ b.content ~ '</r>' }}{% endfor %}"
    "{% set task = m.get('task') %}{% if task is not none %}{{ {'action': '<a>', 'query': '<q>'}[task] }}{% endif %}{% endfor %}",
    "{% set o = namespace(res=[], at=[], pairs=[], j=0) %}{% for m in messages %}{% set k = loop.index0 %}"
    "{% set o.res = o.res + [{'id': m.tool_call_id, 'p': loop.index0}] %}{% set o.at = o.at + [k] %}{% endfor %}"
    "{% for tc in calls %}{% set o.pairs = o.pairs + [{'i': tc.i, 'p': o.res[o.j].p}] %}{% set o.j = o.j + 1 %}{% endfor %}"
    "{% for pair in o.pairs|sort(attribute='i') %}{{ messages[o.at[pair.p]].content }}{% endfor %}",
    # Positions computed from numbers, one name used for several things in
    # different macros, keys copied from the tools, neighbours in a loop.
    "{% macro say(key, off) %}{% set here = '<' ~ key ~ '>' %}{{ here ~ off ~ '</' ~ key ~ '>' }}{% endmacro %}"
    "{% set ns = namespace(order=[]) %}{% for m in messages %}{% set here = loop.index0 %}{% for off in range(n) %}{{ messages[here + off].content }}"
    "{% set ns.order = ns.order + [(m.pos if m.pos is not none else 0) * 1000000 + off] %}{% endfor %}{% endfor %}"
    "{% for key in ns.order|sort %}{% set off = key % 1000000 %}{{ say('n' ~ key, names[off]) }}{{ messages[off] }}{% endfor %}",
    "{% for tool in tools %}{% set s = namespace(d={}) %}{% for k, v in tool.function.items() %}{% if k != 'strict' %}"
    "{% set s.d = dict(s.d, **{k: v}) %}{% endif %}{% endfor %}{{ s.d|tojson }}{{ type_names[s.d.type] }}{% endfor %}",
    "{% macro xml(v) %}{% if v is mapping %}{% for k, x in v.items() %}{{ '<' ~ k ~ '>' ~ xml(x) ~ '</' ~ k ~ '>' }}{% endfor %}"
    "{% else %}{{ v }}{% endif %}{% endmacro %}{% for m in messages %}{% if loop.previtem and loop.previtem.role == 'tool' %}"
    "{{ xml(messages[loop.index0 - 1]) }}{% endif %}{{ type_names[m.type] }}{% endfor %}",
    # Literal loops, macros, namespaces and branches that build no name.
    "{% macro render(m, role='user') %}{{ '<|' ~ role ~ '|>' ~ m.content }}{% endmacro %}"
    "{% for m in messages %}{{ render(m, 'assistant') }}{% endfor %}"
    "{% for k in ['type', 'description', 'enum'] %}{% if k in tool %}{{ k ~ ': ' ~ tool[k] }}{% endif %}{% endfor %}"
    "{% set ns = namespace(first=true, sep='') %}{% for m in messages %}{% set ns.sep = ', ' if not ns.first else '' %}"
    "{% set ns.first = false %}{{ ns.sep ~ m.role }}{% endfor %}",
    # A raw block is text: Jinja builds no name from it.
    "{% raw %}{{ lipsum|attr('__glo' ~ 'bals__') }}{% endraw %}{{ messages[0]['content'] * 2 }}",
    # Written for this test, not taken from a model: an optional tool list under
    # two names, a date from strftime_now or a literal, the first message split
    # off, and a tool call written as JSON.
    "{%- set catalogue = extra_tools if extra_tools is defined else (tools if tools is defined else []) %}\n"
    "{%- if today is not defined %}{%- if strftime_now is defined %}{%- set today = strftime_now('%Y-%m-%d') %}"
    "{%- else %}{%- set today = '2000-01-01' %}{%- endif %}{%- endif %}\n"
    "{%- set turns = messages %}{%- set preamble = 'Answer briefly.' %}\n"
    "{%- if turns[0]['role'] == 'system' %}{%- set preamble = turns[0]['content'] | trim %}{%- set turns = turns[1:] %}{%- endif %}\n"
    "{{- bos_token + '[[system]] ' + preamble + ' (date: ' + today + ')\\n' }}\n"
    "{%- for entry in catalogue %}{{- '[[tool]] ' + (entry | tojson) + '\\n' }}{%- endfor %}\n"
    "{%- for turn in turns %}\n"
    "    {%- if 'tool_calls' in turn %}\n"
    "        {%- set wanted = turn.tool_calls[0].function %}\n"
    "        {{- '[[call]] {\"tool\": \"' + wanted.name + '\", \"input\": ' }}{{- wanted.arguments | tojson }}{{- '}\\n' }}\n"
    "    {%- elif not (turn.role == 'tool' or turn.role == 'function') %}\n"
    "        {{- '[[' + turn['role'] + ']] ' + turn['content'] | trim + eos_token + '\\n' }}\n"
    "    {%- endif %}\n{%- endfor %}\n"
    "{%- if add_generation_prompt %}{{- '[[assistant]] ' }}{%- endif %}\n",

    "{%- if tools %}\n    {{- '<|im_start|>system\\n' }}\n    {%- if messages[0]['role'] == 'system' %}{{- messages[0]['content'] }}"
    "{%- else %}{{- 'You are a helpful assistant.' }}{%- endif %}\n"
    "    {{- \"\\n\\n# Tools\\n\\nYou may call one or more functions to assist with the user query.\\n<tools>\" }}\n"
    "    {%- for tool in tools %}{{- \"\\n\" }}{{- tool | tojson }}{%- endfor %}\n"
    "    {{- \"\\n</tools>\\n<tool_call>\\n{\\\"name\\\": <function-name>, \\\"arguments\\\": <args-json-object>}\\n</tool_call><|im_end|>\\n\" }}\n"
    "{%- endif %}\n{%- for message in messages %}\n"
    "    {%- if (message.role == \"user\") or (message.role == \"system\" and not loop.first) %}\n"
    "        {{- '<|im_start|>' + message.role + '\\n' + message.content + '<|im_end|>' + '\\n' }}\n"
    "    {%- elif message.role == \"assistant\" %}{{- '<|im_start|>' + message.role }}\n"
    "        {%- for tool_call in message.tool_calls %}{%- if tool_call.function is defined %}{%- set tool_call = tool_call.function %}{%- endif %}\n"
    "            {{- '\\n<tool_call>\\n{\"name\": \"' }}{{- tool_call.name }}{{- '\", \"arguments\": ' }}"
    "{{- tool_call.arguments | tojson }}{{- '}\\n</tool_call>' }}{%- endfor %}{{- '<|im_end|>\\n' }}\n"
    "    {%- endif %}\n{%- endfor %}\n{%- if add_generation_prompt %}{{- '<|im_start|>assistant\\n' }}{%- endif %}\n",

    "{%- set ns = namespace(sys='') %}{%- for message in messages %}{%- if message['role'] == 'system' %}"
    "{%- set ns.sys = message['content'] %}{%- endif %}{%- endfor %}{{ bos_token }}"
    "{%- for message in messages | rejectattr('role', 'equalto', 'system') %}"
    "{%- if (message['role'] == 'user') != (loop.index0 % 2 == 0) %}"
    "{{ raise_exception('Conversation roles must alternate user/assistant/user/assistant/...') }}{%- endif %}"
    "{%- if message['role'] == 'user' %}{{ '[INST] ' + (ns.sys ~ '\\n\\n' if loop.first and ns.sys else '') + message['content'] + ' [/INST]' }}"
    "{%- else %}{{ message['content'] + eos_token }}{%- endif %}{%- endfor %}",
    # What the reader computes or knows to hold no name.
    "{{ m['a_b'|replace('_', '-')] }}{{ m[['a', 'b']|join('_')] }}{{ m['a_b'.partition('_')[0]] }}{{ m['user'|title] }}",
    "{{ m['%s_id' % 'x'] }}{{ m['{}_id'.format('x')] }}{{ m[x.split(':')[0]] }}",
    "{% set ns = namespace(i=0) %}{{ m[ns.i + 1] }}{{ m[-1] }}{{ m[-ns.i] }}{{ m[ns.items] }}",
    "{{ m|map(attribute=0)|list }}{{ m|join('', attribute='text') }}{{ m|join(', ') }}",
)


# Published chat templates of widely used open models, copied verbatim from
# each model's tokenizer_config.json or chat_template.jinja on Hugging Face
# (the repository in each key). Every one must stay clean. Each model
# repository is under Apache-2.0 or MIT, as its model card stated when copied;
# the list with licences is in plugins/README.md. Templates of models under the
# Llama, Gemma or a non-commercial licence are not copied here.
# The templates added or replaced after the first copy were read at these revisions:
#   NousResearch/Hermes-2-Pro-Mistral-7B @ 24dbda51d986 (apache-2.0)
#   ibm-granite/granite-3.3-2b-instruct @ 707f574c6205 (apache-2.0)
#   HuggingFaceTB/SmolLM3-3B @ fcdab600285a (apache-2.0)
#   mistralai/Mistral-Small-3.1-24B-Instruct-2503 @ 6422280d08bb (apache-2.0)
#   Qwen/QwQ-32B @ 976055f8c83f (apache-2.0)
#   allenai/OLMo-2-1124-7B-Instruct @ 470b1fba1ae0 (apache-2.0)
#   microsoft/Phi-4-reasoning @ 1de18ec97600 (mit)
#   ibm-granite/granite-4.0-micro @ 56111ae135df (apache-2.0)
REAL_TEMPLATES = {
    'ChatML (teknium/OpenHermes-2.5-Mistral-7B)': (
        "{% for message in messages %}{{'<|im_start|>' + message['role'] + '\n' + message['con"
        "tent'] + '<|im_end|>' + '\n'}}{% endfor %}{% if add_generation_prompt %}{{ '<|im_star"
        "t|>assistant\n' }}{% endif %}"
    ),
    'Zephyr (HuggingFaceH4/zephyr-7b-beta)': (
        "{% for message in messages %}\n{% if message['role'] == 'user' %}\n{{ '<|user|>\n' + me"
        "ssage['content'] + eos_token }}\n{% elif message['role'] == 'system' %}\n{{ '<|system|"
        ">\n' + message['content'] + eos_token }}\n{% elif message['role'] == 'assistant' %}\n{{"
        " '<|assistant|>\n'  + message['content'] + eos_token }}\n{% endif %}\n{% if loop.last a"
        "nd add_generation_prompt %}\n{{ '<|assistant|>' }}\n{% endif %}\n{% endfor %}"
    ),
    'TinyLlama/TinyLlama-1.1B-Chat-v1.0': (
        "{% for message in messages %}\n{% if message['role'] == 'user' %}\n{{ '<|user|>\n' + me"
        "ssage['content'] + eos_token }}\n{% elif message['role'] == 'system' %}\n{{ '<|system|"
        ">\n' + message['content'] + eos_token }}\n{% elif message['role'] == 'assistant' %}\n{{"
        " '<|assistant|>\n'  + message['content'] + eos_token }}\n{% endif %}\n{% if loop.last a"
        "nd add_generation_prompt %}\n{{ '<|assistant|>' }}\n{% endif %}\n{% endfor %}"
    ),
    'Mistral v0.3 (unsloth/mistral-7b-instruct-v0.3)': (
        '{%- if messages[0]["role"] == "system" %}\n    {%- set system_message = messages[0]["'
        'content"] %}\n    {%- set loop_messages = messages[1:] %}\n{%- else %}\n    {%- set loo'
        'p_messages = messages %}\n{%- endif %}\n{%- if not tools is defined %}\n    {%- set too'
        'ls = none %}\n{%- endif %}\n{%- set user_messages = loop_messages | selectattr("role",'
        ' "equalto", "user") | list %}\n\n{#- This block checks for alternating user/assistant '
        'messages, skipping tool calling messages #}\n{%- set ns = namespace() %}\n{%- set ns.i'
        'ndex = 0 %}\n{%- for message in loop_messages %}\n    {%- if not (message.role == "too'
        'l" or message.role == "tool_results" or (message.tool_calls is defined and message.t'
        'ool_calls is not none)) %}\n        {%- if (message["role"] == "user") != (ns.index %'
        ' 2 == 0) %}\n            {{- raise_exception("After the optional system message, conv'
        'ersation roles must alternate user/assistant/user/assistant/...") }}\n        {%- end'
        'if %}\n        {%- set ns.index = ns.index + 1 %}\n    {%- endif %}\n{%- endfor %}\n\n{{-'
        ' bos_token }}\n{%- for message in loop_messages %}\n    {%- if message["role"] == "use'
        'r" %}\n        {%- if tools is not none and (message == user_messages[-1]) %}\n       '
        '     {{- "[AVAILABLE_TOOLS] [" }}\n            {%- for tool in tools %}\n             '
        '   {%- set tool = tool.function %}\n                {{- \'{"type": "function", "functi'
        'on": {\' }}\n                {%- for key, val in tool.items() if key != "return" %}\n  '
        '                  {%- if val is string %}\n                        {{- \'"\' + key + \'"'
        ': "\' + val + \'"\' }}\n                    {%- else %}\n                        {{- \'"\' '
        '+ key + \'": \' + val|tojson }}\n                    {%- endif %}\n                    {'
        '%- if not loop.last %}\n                        {{- ", " }}\n                    {%- e'
        'ndif %}\n                {%- endfor %}\n                {{- "}}" }}\n                {%'
        '- if not loop.last %}\n                    {{- ", " }}\n                {%- else %}\n  '
        '                  {{- "]" }}\n                {%- endif %}\n            {%- endfor %}\n'
        '            {{- "[/AVAILABLE_TOOLS]" }}\n            {%- endif %}\n        {%- if loop'
        '.last and system_message is defined %}\n            {{- "[INST] " + system_message + '
        '"\\n\\n" + message["content"] + "[/INST]" }}\n        {%- else %}\n            {{- "[INS'
        'T] " + message["content"] + "[/INST]" }}\n        {%- endif %}\n    {%- elif message.t'
        'ool_calls is defined and message.tool_calls is not none %}\n        {{- "[TOOL_CALLS]'
        ' [" }}\n        {%- for tool_call in message.tool_calls %}\n            {%- set out = '
        'tool_call.function|tojson %}\n            {{- out[:-1] }}\n            {%- if not tool'
        '_call.id is defined or tool_call.id|length != 9 %}\n                {{- raise_excepti'
        'on("Tool call IDs should be alphanumeric strings with length 9!") }}\n            {%-'
        ' endif %}\n            {{- \', "id": "\' + tool_call.id + \'"}\' }}\n            {%- if no'
        't loop.last %}\n                {{- ", " }}\n            {%- else %}\n                {'
        '{- "]" + eos_token }}\n            {%- endif %}\n        {%- endfor %}\n    {%- elif me'
        'ssage["role"] == "assistant" %}\n        {{- " " + message["content"]|trim + eos_toke'
        'n}}\n    {%- elif message["role"] == "tool_results" or message["role"] == "tool" %}\n '
        '       {%- if message.content is defined and message.content.content is defined %}\n '
        '           {%- set content = message.content.content %}\n        {%- else %}\n        '
        "    {%- set content = message.content %}\n        {%- endif %}\n        {{- '[TOOL_RES"
        'ULTS] {"content": \' + content|string + ", " }}\n        {%- if not message.tool_call_'
        'id is defined or message.tool_call_id|length != 9 %}\n            {{- raise_exception'
        '("Tool call IDs should be alphanumeric strings with length 9!") }}\n        {%- endif'
        ' %}\n        {{- \'"call_id": "\' + message.tool_call_id + \'"}[/TOOL_RESULTS]\' }}\n    {'
        '%- else %}\n        {{- raise_exception("Only user and assistant roles are supported,'
        ' with the exception of an initial optional system message!") }}\n    {%- endif %}\n{%-'
        ' endfor %}\n'
    ),
    'Mistral Nemo (unsloth/Mistral-Nemo-Instruct-2407)': (
        '{%- if messages[0]["role"] == "system" %}\n    {%- set system_message = messages[0]["'
        'content"] %}\n    {%- set loop_messages = messages[1:] %}\n{%- else %}\n    {%- set loo'
        'p_messages = messages %}\n{%- endif %}\n{%- if not tools is defined %}\n    {%- set too'
        'ls = none %}\n{%- endif %}\n{%- set user_messages = loop_messages | selectattr("role",'
        ' "equalto", "user") | list %}\n\n{#- This block checks for alternating user/assistant '
        'messages, skipping tool calling messages #}\n{%- set ns = namespace() %}\n{%- set ns.i'
        'ndex = 0 %}\n{%- for message in loop_messages %}\n    {%- if not (message.role == "too'
        'l" or message.role == "tool_results" or (message.tool_calls is defined and message.t'
        'ool_calls is not none)) %}\n        {%- if (message["role"] == "user") != (ns.index %'
        ' 2 == 0) %}\n            {{- raise_exception("After the optional system message, conv'
        'ersation roles must alternate user/assistant/user/assistant/...") }}\n        {%- end'
        'if %}\n        {%- set ns.index = ns.index + 1 %}\n    {%- endif %}\n{%- endfor %}\n\n{{-'
        ' bos_token }}\n{%- for message in loop_messages %}\n    {%- if message["role"] == "use'
        'r" %}\n        {%- if tools is not none and (message == user_messages[-1]) %}\n       '
        '     {{- "[AVAILABLE_TOOLS][" }}\n            {%- for tool in tools %}\n              '
        '  {%- set tool = tool.function %}\n                {{- \'{"type": "function", "functio'
        'n": {\' }}\n                {%- for key, val in tool.items() if key != "return" %}\n   '
        '                 {%- if val is string %}\n                        {{- \'"\' + key + \'":'
        ' "\' + val + \'"\' }}\n                    {%- else %}\n                        {{- \'"\' +'
        ' key + \'": \' + val|tojson }}\n                    {%- endif %}\n                    {%'
        '- if not loop.last %}\n                        {{- ", " }}\n                    {%- en'
        'dif %}\n                {%- endfor %}\n                {{- "}}" }}\n                {%-'
        ' if not loop.last %}\n                    {{- ", " }}\n                {%- else %}\n   '
        '                 {{- "]" }}\n                {%- endif %}\n            {%- endfor %}\n '
        '           {{- "[/AVAILABLE_TOOLS]" }}\n            {%- endif %}\n        {%- if loop.'
        'last and system_message is defined %}\n            {{- "[INST]" + system_message + "\\'
        'n\\n" + message["content"] + "[/INST]" }}\n        {%- else %}\n            {{- "[INST]'
        '" + message["content"] + "[/INST]" }}\n        {%- endif %}\n    {%- elif (message.too'
        'l_calls is defined and message.tool_calls is not none) %}\n        {{- "[TOOL_CALLS]['
        '" }}\n        {%- for tool_call in message.tool_calls %}\n            {%- set out = to'
        'ol_call.function|tojson %}\n            {{- out[:-1] }}\n            {%- if not tool_c'
        'all.id is defined or tool_call.id|length != 9 %}\n                {{- raise_exception'
        '("Tool call IDs should be alphanumeric strings with length 9!") }}\n            {%- e'
        'ndif %}\n            {{- \', "id": "\' + tool_call.id + \'"}\' }}\n            {%- if not '
        'loop.last %}\n                {{- ", " }}\n            {%- else %}\n                {{-'
        ' "]" + eos_token }}\n            {%- endif %}\n        {%- endfor %}\n    {%- elif mess'
        'age["role"] == "assistant" %}\n        {{- message["content"] + eos_token}}\n    {%- e'
        'lif message["role"] == "tool_results" or message["role"] == "tool" %}\n        {%- if'
        ' message.content is defined and message.content.content is defined %}\n            {%'
        '- set content = message.content.content %}\n        {%- else %}\n            {%- set c'
        'ontent = message.content %}\n        {%- endif %}\n        {{- \'[TOOL_RESULTS]{"conten'
        't": \' + content|string + ", " }}\n        {%- if not message.tool_call_id is defined '
        'or message.tool_call_id|length != 9 %}\n            {{- raise_exception("Tool call ID'
        's should be alphanumeric strings with length 9!") }}\n        {%- endif %}\n        {{'
        '- \'"call_id": "\' + message.tool_call_id + \'"}[/TOOL_RESULTS]\' }}\n    {%- else %}\n   '
        '     {{- raise_exception("Only user and assistant roles are supported, with the exce'
        'ption of an initial optional system message!") }}\n    {%- endif %}\n{%- endfor %}\n'
    ),
    'Phi-3 (microsoft/Phi-3-mini-4k-instruct)': (
        "{% for message in messages %}{% if message['role'] == 'system' %}{{'<|system|>\n' + m"
        "essage['content'] + '<|end|>\n'}}{% elif message['role'] == 'user' %}{{'<|user|>\n' + "
        "message['content'] + '<|end|>\n'}}{% elif message['role'] == 'assistant' %}{{'<|assis"
        "tant|>\n' + message['content'] + '<|end|>\n'}}{% endif %}{% endfor %}{% if add_generat"
        "ion_prompt %}{{ '<|assistant|>\n' }}{% else %}{{ eos_token }}{% endif %}"
    ),
    'Phi-4 (microsoft/phi-4)': (
        "{% for message in messages %}{% if (message['role'] == 'system') %}{{'<|im_start|>sy"
        "stem<|im_sep|>' + message['content'] + '<|im_end|>'}}{% elif (message['role'] == 'us"
        "er') %}{{'<|im_start|>user<|im_sep|>' + message['content'] + '<|im_end|>'}}{% elif ("
        "message['role'] == 'assistant') %}{{'<|im_start|>assistant<|im_sep|>' + message['con"
        "tent'] + '<|im_end|>'}}{% endif %}{% endfor %}{% if add_generation_prompt %}{{ '<|im"
        "_start|>assistant<|im_sep|>' }}{% endif %}"
    ),
    'Phi-4-mini (microsoft/Phi-4-mini-instruct)': (
        "{% for message in messages %}{% if message['role'] == 'system' and 'tools' in messag"
        "e and message['tools'] is not none %}{{ '<|' + message['role'] + '|>' + message['con"
        "tent'] + '<|tool|>' + message['tools'] + '<|/tool|>' + '<|end|>' }}{% else %}{{ '<|'"
        " + message['role'] + '|>' + message['content'] + '<|end|>' }}{% endif %}{% endfor %}"
        "{% if add_generation_prompt %}{{ '<|assistant|>' }}{% else %}{{ eos_token }}{% endif"
        ' %}'
    ),
    'Qwen 2.5 with tools (Qwen/Qwen2.5-7B-Instruct)': (
        "{%- if tools %}\n    {{- '<|im_start|>system\\n' }}\n    {%- if messages[0]['role'] == "
        "'system' %}\n        {{- messages[0]['content'] }}\n    {%- else %}\n        {{- 'You a"
        "re Qwen, created by Alibaba Cloud. You are a helpful assistant.' }}\n    {%- endif %}"
        '\n    {{- "\\n\\n# Tools\\n\\nYou may call one or more functions to assist with the user '
        'query.\\n\\nYou are provided with function signatures within <tools></tools> XML tags:'
        '\\n<tools>" }}\n    {%- for tool in tools %}\n        {{- "\\n" }}\n        {{- tool | to'
        'json }}\n    {%- endfor %}\n    {{- "\\n</tools>\\n\\nFor each function call, return a js'
        'on object with function name and arguments within <tool_call></tool_call> XML tags:\\'
        'n<tool_call>\\n{\\"name\\": <function-name>, \\"arguments\\": <args-json-object>}\\n</tool'
        '_call><|im_end|>\\n" }}\n{%- else %}\n    {%- if messages[0][\'role\'] == \'system\' %}\n   '
        "     {{- '<|im_start|>system\\n' + messages[0]['content'] + '<|im_end|>\\n' }}\n    {%-"
        " else %}\n        {{- '<|im_start|>system\\nYou are Qwen, created by Alibaba Cloud. Yo"
        "u are a helpful assistant.<|im_end|>\\n' }}\n    {%- endif %}\n{%- endif %}\n{%- for mes"
        'sage in messages %}\n    {%- if (message.role == "user") or (message.role == "system"'
        ' and not loop.first) or (message.role == "assistant" and not message.tool_calls) %}\n'
        "        {{- '<|im_start|>' + message.role + '\\n' + message.content + '<|im_end|>' + "
        '\'\\n\' }}\n    {%- elif message.role == "assistant" %}\n        {{- \'<|im_start|>\' + mes'
        "sage.role }}\n        {%- if message.content %}\n            {{- '\\n' + message.conten"
        't }}\n        {%- endif %}\n        {%- for tool_call in message.tool_calls %}\n       '
        '     {%- if tool_call.function is defined %}\n                {%- set tool_call = too'
        'l_call.function %}\n            {%- endif %}\n            {{- \'\\n<tool_call>\\n{"name":'
        ' "\' }}\n            {{- tool_call.name }}\n            {{- \'", "arguments": \' }}\n     '
        "       {{- tool_call.arguments | tojson }}\n            {{- '}\\n</tool_call>' }}\n    "
        '    {%- endfor %}\n        {{- \'<|im_end|>\\n\' }}\n    {%- elif message.role == "tool" '
        '%}\n        {%- if (loop.index0 == 0) or (messages[loop.index0 - 1].role != "tool") %'
        "}\n            {{- '<|im_start|>user' }}\n        {%- endif %}\n        {{- '\\n<tool_re"
        "sponse>\\n' }}\n        {{- message.content }}\n        {{- '\\n</tool_response>' }}\n   "
        '     {%- if loop.last or (messages[loop.index0 + 1].role != "tool") %}\n            {'
        "{- '<|im_end|>\\n' }}\n        {%- endif %}\n    {%- endif %}\n{%- endfor %}\n{%- if add_"
        "generation_prompt %}\n    {{- '<|im_start|>assistant\\n' }}\n{%- endif %}\n"
    ),
    'Qwen 3 with tools (Qwen/Qwen3-8B)': (
        "{%- if tools %}\n    {{- '<|im_start|>system\\n' }}\n    {%- if messages[0].role == 'sy"
        'stem\' %}\n        {{- messages[0].content + \'\\n\\n\' }}\n    {%- endif %}\n    {{- "# Too'
        'ls\\n\\nYou may call one or more functions to assist with the user query.\\n\\nYou are p'
        'rovided with function signatures within <tools></tools> XML tags:\\n<tools>" }}\n    {'
        '%- for tool in tools %}\n        {{- "\\n" }}\n        {{- tool | tojson }}\n    {%- end'
        'for %}\n    {{- "\\n</tools>\\n\\nFor each function call, return a json object with func'
        'tion name and arguments within <tool_call></tool_call> XML tags:\\n<tool_call>\\n{\\"na'
        'me\\": <function-name>, \\"arguments\\": <args-json-object>}\\n</tool_call><|im_end|>\\n"'
        " }}\n{%- else %}\n    {%- if messages[0].role == 'system' %}\n        {{- '<|im_start|>"
        "system\\n' + messages[0].content + '<|im_end|>\\n' }}\n    {%- endif %}\n{%- endif %}\n{%"
        '- set ns = namespace(multi_step_tool=true, last_query_index=messages|length - 1) %}\n'
        '{%- for message in messages[::-1] %}\n    {%- set index = (messages|length - 1) - loo'
        'p.index0 %}\n    {%- if ns.multi_step_tool and message.role == "user" and message.con'
        "tent is string and not(message.content.startswith('<tool_response>') and message.con"
        "tent.endswith('</tool_response>')) %}\n        {%- set ns.multi_step_tool = false %}\n"
        '        {%- set ns.last_query_index = index %}\n    {%- endif %}\n{%- endfor %}\n{%- fo'
        'r message in messages %}\n    {%- if message.content is string %}\n        {%- set con'
        "tent = message.content %}\n    {%- else %}\n        {%- set content = '' %}\n    {%- en"
        'dif %}\n    {%- if (message.role == "user") or (message.role == "system" and not loop'
        ".first) %}\n        {{- '<|im_start|>' + message.role + '\\n' + content + '<|im_end|>'"
        ' + \'\\n\' }}\n    {%- elif message.role == "assistant" %}\n        {%- set reasoning_con'
        "tent = '' %}\n        {%- if message.reasoning_content is string %}\n            {%- s"
        'et reasoning_content = message.reasoning_content %}\n        {%- else %}\n            '
        "{%- if '</think>' in content %}\n                {%- set reasoning_content = content."
        "split('</think>')[0].rstrip('\\n').split('<think>')[-1].lstrip('\\n') %}\n             "
        "   {%- set content = content.split('</think>')[-1].lstrip('\\n') %}\n            {%- e"
        'ndif %}\n        {%- endif %}\n        {%- if loop.index0 > ns.last_query_index %}\n   '
        '         {%- if loop.last or (not loop.last and reasoning_content) %}\n              '
        "  {{- '<|im_start|>' + message.role + '\\n<think>\\n' + reasoning_content.strip('\\n') "
        "+ '\\n</think>\\n\\n' + content.lstrip('\\n') }}\n            {%- else %}\n               "
        " {{- '<|im_start|>' + message.role + '\\n' + content }}\n            {%- endif %}\n    "
        "    {%- else %}\n            {{- '<|im_start|>' + message.role + '\\n' + content }}\n  "
        '      {%- endif %}\n        {%- if message.tool_calls %}\n            {%- for tool_cal'
        'l in message.tool_calls %}\n                {%- if (loop.first and content) or (not l'
        "oop.first) %}\n                    {{- '\\n' }}\n                {%- endif %}\n         "
        '       {%- if tool_call.function %}\n                    {%- set tool_call = tool_cal'
        'l.function %}\n                {%- endif %}\n                {{- \'<tool_call>\\n{"name"'
        ': "\' }}\n                {{- tool_call.name }}\n                {{- \'", "arguments": \''
        ' }}\n                {%- if tool_call.arguments is string %}\n                    {{- '
        'tool_call.arguments }}\n                {%- else %}\n                    {{- tool_call'
        ".arguments | tojson }}\n                {%- endif %}\n                {{- '}\\n</tool_c"
        "all>' }}\n            {%- endfor %}\n        {%- endif %}\n        {{- '<|im_end|>\\n' }"
        '}\n    {%- elif message.role == "tool" %}\n        {%- if loop.first or (messages[loop'
        '.index0 - 1].role != "tool") %}\n            {{- \'<|im_start|>user\' }}\n        {%- en'
        "dif %}\n        {{- '\\n<tool_response>\\n' }}\n        {{- content }}\n        {{- '\\n</"
        'tool_response>\' }}\n        {%- if loop.last or (messages[loop.index0 + 1].role != "t'
        'ool") %}\n            {{- \'<|im_end|>\\n\' }}\n        {%- endif %}\n    {%- endif %}\n{%-'
        " endfor %}\n{%- if add_generation_prompt %}\n    {{- '<|im_start|>assistant\\n' }}\n    "
        "{%- if enable_thinking is defined and enable_thinking is false %}\n        {{- '<thin"
        "k>\\n\\n</think>\\n\\n' }}\n    {%- endif %}\n{%- endif %}"
    ),
    'DeepSeek-R1 (deepseek-ai/DeepSeek-R1)': (
        '{% if not add_generation_prompt is defined %}{% set add_generation_prompt = false %}'
        '{% endif %}{% set ns = namespace(is_first=false, is_tool=false, is_output_first=true'
        ", system_prompt='', is_first_sp=true) %}{%- for message in messages %}{%- if message"
        "['role'] == 'system' %}{%- if ns.is_first_sp %}{% set ns.system_prompt = ns.system_p"
        "rompt + message['content'] %}{% set ns.is_first_sp = false %}{%- else %}{% set ns.sy"
        "stem_prompt = ns.system_prompt + '\\n\\n' + message['content'] %}{%- endif %}{%- endif"
        ' %}{%- endfor %}{{ bos_token }}{{ ns.system_prompt }}{%- for message in messages %}{'
        "%- if message['role'] == 'user' %}{%- set ns.is_tool = false -%}{{'<｜User｜>' + messa"
        "ge['content']}}{%- endif %}{%- if message['role'] == 'assistant' and 'tool_calls' in"
        " message %}{%- set ns.is_tool = false -%}{%- for tool in message['tool_calls'] %}{%-"
        " if not ns.is_first %}{%- if message['content'] is none %}{{'<｜Assistant｜><｜tool▁cal"
        "ls▁begin｜><｜tool▁call▁begin｜>' + tool['type'] + '<｜tool▁sep｜>' + tool['function']['n"
        "ame'] + '\\n' + '```json' + '\\n' + tool['function']['arguments'] + '\\n' + '```' + '<｜"
        "tool▁call▁end｜>'}}{%- else %}{{'<｜Assistant｜>' + message['content'] + '<｜tool▁calls▁"
        "begin｜><｜tool▁call▁begin｜>' + tool['type'] + '<｜tool▁sep｜>' + tool['function']['name"
        "'] + '\\n' + '```json' + '\\n' + tool['function']['arguments'] + '\\n' + '```' + '<｜too"
        "l▁call▁end｜>'}}{%- endif %}{%- set ns.is_first = true -%}{%- else %}{{'\\n' + '<｜tool"
        "▁call▁begin｜>' + tool['type'] + '<｜tool▁sep｜>' + tool['function']['name'] + '\\n' + '"
        "```json' + '\\n' + tool['function']['arguments'] + '\\n' + '```' + '<｜tool▁call▁end｜>'"
        "}}{%- endif %}{%- endfor %}{{'<｜tool▁calls▁end｜><｜end▁of▁sentence｜>'}}{%- endif %}{%"
        "- if message['role'] == 'assistant' and 'tool_calls' not in message %}{%- if ns.is_t"
        "ool %}{{'<｜tool▁outputs▁end｜>' + message['content'] + '<｜end▁of▁sentence｜>'}}{%- set"
        " ns.is_tool = false -%}{%- else %}{% set content = message['content'] %}{% if '</thi"
        "nk>' in content %}{% set content = content.split('</think>')[-1] %}{% endif %}{{'<｜A"
        "ssistant｜>' + content + '<｜end▁of▁sentence｜>'}}{%- endif %}{%- endif %}{%- if messag"
        "e['role'] == 'tool' %}{%- set ns.is_tool = true -%}{%- if ns.is_output_first %}{{'<｜"
        "tool▁outputs▁begin｜><｜tool▁output▁begin｜>' + message['content'] + '<｜tool▁output▁end"
        "｜>'}}{%- set ns.is_output_first = false %}{%- else %}{{'<｜tool▁output▁begin｜>' + mes"
        "sage['content'] + '<｜tool▁output▁end｜>'}}{%- endif %}{%- endif %}{%- endfor -%}{% if"
        " ns.is_tool %}{{'<｜tool▁outputs▁end｜>'}}{% endif %}{% if add_generation_prompt and n"
        "ot ns.is_tool %}{{'<｜Assistant｜><think>\\n'}}{% endif %}"
    ),
    'Functionary v3.2 (meetkai/functionary-small-v3.2)': (
        '{# version=v3.llama3 #}{%- macro append_new_param_info(param_declaration, comment_in'
        'fo, examples_info, depth) -%}\n    {%- set offset = "" -%}\n    {%- if depth >= 1 -%}\n'
        '        {%- set offset = "    " * depth -%}\n    {%- endif -%}\n    {%- if comment_inf'
        'o != "<|NONE|>" -%}\n        {{ "\\n" + offset + comment_info }}\n        {%- if exampl'
        'es_info | length > 0 -%}\n            {# Append each example info #}\n            {%- '
        'for example in examples_info -%}\n                {{ "\\n" + offset + "// " + example|'
        'string|replace("\'", \'"\') }}\n            {%- endfor -%}\n        {%- endif -%}\n    {%-'
        ' endif -%}\n    {{ "\\n" + offset + param_declaration }}\n{%- endmacro -%}\n\n{%- macro c'
        'onvert_data_type(param_type) -%}\n    {%- if param_type == "integer" or param_type =='
        ' "float" -%}\n        {{ "number" }}\n    {%- else -%}\n        {{ param_type }}\n    {%'
        '- endif -%}\n{%- endmacro -%}\n\n{%- macro get_param_type(param) -%}\n    {%- set param_'
        'type = "any" -%}\n\n    {%- if "type" in param -%}\n        {%- set raw_param_type = pa'
        'ram["type"] -%}\n        {%- if raw_param_type is iterable and raw_param_type is not '
        'string -%}\n            {%- set param_type = raw_param_type | join(" | ") -%}\n       '
        ' {%- else -%}\n            {%- set param_type = raw_param_type -%}\n        {%- endif '
        '-%}\n        {{ convert_data_type(param_type) }}\n    {%- elif "oneOf" in param -%}\n  '
        '      {%- set one_of_types = param["oneOf"]|selectattr("type", "defined")|list -%}\n '
        '       {%- set one_of_types = one_of_types|map(attribute="type")|unique|list -%}\n   '
        '     {{ convert_data_type(one_of_types | join(" | ")) }}\n    {%- endif -%}\n{%- endma'
        'cro -%}\n\n{%- macro get_format_param(param) -%}\n    {%- if "format" in param -%}\n    '
        '    {{ param["format"] }}\n    {%- elif "oneOf" in param -%}\n        {%- set formats '
        '= [] -%}\n        {%- for item in param["oneOf"] -%}\n            {%- if "format" in i'
        'tem -%}\n                {%- if item["format"] == param["oneOf"][-1]["format"] -%}\n  '
        '                  {{ item["format"] }}\n                {%- else -%}\n                '
        '    {{ item["format"] + " or "}}\n                {%- endif -%}\n            {%- endif'
        ' -%}\n        {%- endfor -%}\n    {%- else -%}\n        {{ "<|NONE|>" }}\n    {%- endif '
        '-%}\n{%- endmacro -%}\n\n{%- macro get_param_info(param) -%}\n    {%- set param_type = p'
        'aram.get("type", "any") -%}\n    {%- set format_param = get_format_param(param) -%}\n\n'
        '    {%- if "description" in param or "default" in param or format_param != "<|NONE|>'
        '" or param["maximum"] or param["minimum"] or param["maxLength"] or param["minLength"'
        '] -%}\n        {{ "//" }}\n        {%- if "description" in param -%}\n            {%- s'
        'et desc = param["description"] -%}\n            {%- if not desc.endswith(".") -%}\n   '
        '             {%- set desc = desc + "." -%}\n            {%- endif -%}\n            {{ '
        '" " + desc }}\n        {%- endif -%}\n\n        {%- if "default" in param -%}\n         '
        '   {%- set default_value = param["default"] -%}\n            {%- if param_type == "st'
        'ring" -%}\n                {%- set default_value = \'"\' ~ default_value ~ \'"\' -%}\n    '
        '        {%- endif -%}\n            {{ " Default=" ~ default_value ~ "." }}\n        {%'
        '- endif -%}\n\n        {%- set format_param = get_format_param(param) -%}\n        {%- '
        'if format_param != "<|NONE|>" -%}\n            {{ " Format=" ~ format_param }}\n      '
        '  {%- endif -%}\n\n        {%- for field, field_name in [("maximum", "Maximum"), ("min'
        'imum", "Minimum"), ("maxLength", "Maximum length"), ("minLength", "Minimum length")]'
        ' -%}\n            {%- if field in param -%}\n                {{ " " + field_name ~ "="'
        ' ~ param[field] }}\n            {%- endif -%}\n        {%- endfor -%}\n    {%- else -%}'
        '\n        {{ "<|NONE|>"}}\n    {%- endif -%}\n{%- endmacro -%}\n\n{%- macro get_enum_opti'
        'on_str(enum_options) -%}\n    {%- for v in enum_options -%}\n        {%- if v is strin'
        'g -%}\n            {{ \'"\' + v + \'"\' }}\n        {%- else -%}\n            {{ v }}\n     '
        '   {%- endif -%}\n        {%- if enum_options|length > 0 and v != enum_options[-1] -%'
        '}\n            {{ " | " }}\n        {%- endif -%}\n    {%- endfor -%}\n{%- endmacro -%}\n'
        '\n{%- macro get_array_typescript(param_name, param_dic, depth) -%}\n    {%- set offset'
        ' = \'\' -%}\n    {%- if depth >= 1 -%}\n        {%- set offset = "    " * depth -%}\n    '
        "{%- endif -%}\n    {%- set items_info = param_dic.get('items', {}) -%}\n\n    {%- if it"
        'ems_info|length == 0 -%}\n        {%- if param_name -%}\n            {{ "\\n" + offset '
        '+ param_name + ": []" }}\n        {%- else -%}\n            {{ "\\n" + offset + "[]" }}'
        '\n        {%- endif -%}\n    {%- else -%}\n        {%- set array_type = get_param_type('
        "items_info) -%}\n        {%- if array_type == 'object' -%}\n            {%- if param_n"
        'ame -%}\n                {{ "\\n" + offset + param_name + ": {" }}\n            {%- els'
        'e -%}\n                {{ "\\n" + offset + "{" }}\n            {%- endif -%}\n          '
        "  {{ get_parameter_typescript(items_info.get('properties', {}), items_info.get('requ"
        'ired\', []), depth + 1) -}}\n            {{- "\\n" + offset + "}[]" }}\n        {%- elif'
        " array_type == 'array' -%}\n            {%- set item_info = get_array_typescript(None"
        ', items_info, depth + 1) -%}\n            {%- if not param_name -%}\n                {'
        '{ "\\n" + item_info + "[]" }}\n            {%- else -%}\n                {{ "\\n" + offs'
        'et + param_name + ": " + item_info|trim + "[]" }}\n            {%- endif -%}\n        '
        "{%- else -%}\n            {%- if 'enum' in items_info -%}\n                {%- set ite"
        "m_type = get_enum_option_str(items_info['enum']) -%}\n                {%- if param_na"
        'me is none -%}\n                    {{ "(" + item_type + ")[]"}}\n                {%- '
        'else -%}\n                    {{ "\\n" + offset + param_name + ": (" + item_type + ")['
        ']" }}\n                {%- endif -%}\n            {%- else -%}\n                {%- if '
        'param_name is none -%}\n                    {{ "\\n" + array_type + "[]" }}\n          '
        '      {%- else -%}\n                    {{ "\\n" + offset + param_name + ": " + array_'
        'type + "[]," }}\n                {%- endif -%}\n            {%- endif -%}\n        {%- '
        'endif -%}\n    {%- endif -%}\n{%- endmacro -%}\n\n{%- macro get_parameter_typescript(pro'
        'perties, required_params, depth=0) -%}\n    {%- set res = "" -%}\n    {%- for param_na'
        'me, param in properties.items() -%}\n        {%- if param is mapping -%}\n            '
        '{%- set comment_info = get_param_info(param) -%}\n            {# Param Examples #}\n  '
        '          {%- set examples_info = [] -%}\n            {%- if "examples" in param -%}\n'
        '                {%- set examples_info = ["Example " + param_name + ":"] -%}\n        '
        '        {%- set examples_info = examples_info + param["examples"] -%}\n            {%'
        '- endif -%}\n\n            {# Param Name declaration #}\n            {%- set param_decl'
        'aration = param_name -%}\n            {%- if required_params is iterable and param_na'
        'me not in required_params -%}\n                {%- set param_declaration = param_decl'
        'aration + "?" -%}\n            {%- endif -%}\n\n            {%- set param_type = get_pa'
        'ram_type(param) -%}\n\n            {# Handle indentation based on depth #}\n           '
        ' {%- set offset = "" -%}\n            {%- if depth >= 1 -%}\n                {%- set o'
        'ffset = "    " * depth -%}\n            {%- endif -%}\n\n            {%- if param_type '
        '== "object" -%}\n                {%- if comment_info != "<|NONE|>" -%}\n              '
        '      {{ "\\n" + offset + comment_info }}\n                {%- endif -%}\n             '
        '   {%- if examples_info|length > 0 -%}\n                    {%- for example in exampl'
        'es_info -%}\n                        {{ "\\n" + offset + "// " + example|string|replac'
        'e("\'", \'"\') }}\n                    {%- endfor -%}\n                {%- endif -%}\n    '
        '            {%- set param_declaration = param_declaration + ": {" -%}\n              '
        '  {{ "\\n" + offset + param_declaration -}}\n                {{- get_parameter_typescr'
        'ipt(param.get("properties", {}), param.get("required", []), depth + 1) -}}\n         '
        '       {{- "\\n" + offset + "}," }}\n            {%- elif param_type == "array" -%}\n  '
        '              {%- set item_info = param.get("items", {}) -%}\n                {%- if '
        '"type" not in item_info -%}\n                    {%- set param_declaration = param_de'
        'claration + ": []," -%}\n                    {{ append_new_param_info(param_declarati'
        'on, comment_info, examples_info, depth) }}\n                {%- else -%}\n            '
        '        {%- if comment_info != "<|NONE|>" -%}\n                        {{ "\\n" + offs'
        'et + comment_info }}\n                    {%- endif -%}\n                    {%- if ex'
        'amples_info|length > 0 -%}\n                        {%- for example in examples_info '
        '-%}\n                            {{ "\\n" + offset + "// " + example|string|replace("\''
        '", \'"\') }}\n                        {%- endfor -%}\n                    {%- endif -%}\n'
        '                    {%- set array_declaration = get_array_typescript(param_declarati'
        'on, param, depth) -%}\n                    {%- if not array_declaration.endswith(",")'
        ' -%}\n                        {%- set array_declaration = array_declaration + "," -%}'
        '\n                    {%- endif -%}\n                    {{ array_declaration}}\n      '
        '          {%- endif -%}\n            {%- else -%}\n                {%- if "enum" in pa'
        'ram -%}\n                    {%- set param_type = get_enum_option_str(param["enum"]) '
        '-%}\n                {%- endif -%}\n                {%- if "nullable" in param and par'
        'am["nullable"] -%}\n                    {%- set param_type = param_type + " | null" -'
        '%}\n                {%- endif -%}\n                {%- set param_declaration = param_d'
        'eclaration + ": " + param_type + "," -%}\n                {{ append_new_param_info(pa'
        'ram_declaration, comment_info, examples_info, depth) }}\n            {%- endif -%}\n  '
        '      {%- endif -%}\n    {%- endfor -%}\n{%- endmacro -%}\n\n{%- macro generate_schema_f'
        'rom_functions(functions, namespace=\'functions\') -%}\n    {{ "// Supported function de'
        'finitions that should be called when necessary.\\n" -}}\n    {{- "namespace " + namesp'
        'ace + " {\\n\\n" -}}\n\n    {%- for function in functions -%}\n        {%- if function.ge'
        't("function") -%}\n            {%- set function = function.get("function") -%}\n      '
        '  {%- endif -%}\n\n        {%- set function_name = function.get("name") -%}\n        {%'
        "- if function_name -%}\n            {%- set description = function.get('description',"
        " '') -%}\n            {%- set parameters = function.get('parameters', {}) -%}\n       "
        '     {{- "// " + description + "\\n" -}}\n            {{- "type " + function_name -}}\n'
        '            {%- if parameters and parameters.get("properties") -%}\n                {'
        '{- " = (_: {" -}}\n                {%- set required_params = parameters.get("required'
        '", []) -%}\n                {{ get_parameter_typescript(parameters.get("properties"),'
        ' required_params, 0) -}}\n                {{- "\\n}) => any;\\n\\n" }}\n            {%- e'
        'lse -%}\n                {{ " = () => any;\\n\\n" }}\n            {%- endif -%}\n        '
        '{%- endif -%}\n    {%- endfor -%}\n    {{ "} // namespace " + namespace }}\n{%- endmacr'
        "o -%}\n{%- if not tools -%}\n    {%- set tools = [] -%}\n{%- endif -%}\n{{ bos_token + '"
        '<|start_header_id|>system<|end_header_id|>\\n\\nYou are capable of executing available'
        ' function(s) if required.\\nOnly execute function(s) when absolutely necessary.\\nAsk '
        'for the required input to:recipient==all\\nUse JSON for function arguments.\\nRespond '
        "in this format:\\n>>>${recipient}\\n${content}\\nAvailable functions:\\n' + generate_sch"
        "ema_from_functions(tools) + '<|eot_id|>' -}}\n{%- if tools|length > 0 and tools|selec"
        'tattr("type", "equalto", "code_interpreter")|list|length > 0 -%}\n    {{ \'<|start_hea'
        'der_id|>system<|end_header_id|>\\n\\nWhen you send a message containing Python code to'
        ' python, it will be executed in a stateful Jupyter notebook environment. python will'
        ' respond with the output of the execution or time out after 60.0 seconds. The drive '
        "at \\'/mnt/data\\' can be used to save and persist user files.<|eot_id|>' }}\n{%- endif"
        " -%}\n{%- for message in messages -%}\n    {%- if message['role'] == 'user' or message"
        "['role'] == 'system' -%}\n        {{ '<|start_header_id|>' + message['role'] + '<|end"
        "_header_id|>\\n\\n' + message['content'] + '<|eot_id|>' }}\n    {%- elif message['role'"
        "] == 'tool' -%}\n        {{ '<|start_header_id|>' + message['role'] + '<|end_header_i"
        "d|>\\n\\n' + message['content'] + '<|eot_id|>' }}\n    {%- else -%}\n        {{ '<|start"
        "_header_id|>' + message['role'] + '<|end_header_id|>\\n\\n'}}\n        {%- if message['"
        "content'] -%}\n            {{ '>>>all\\n' + message['content'] }}\n        {%- endif -%"
        "}\n        {%- if 'tool_calls' in message and message['tool_calls'] -%}\n            {"
        "%- for tool_call in message['tool_calls'] -%}\n                {{ '>>>' + tool_call['"
        "function']['name'] + '\\n' + tool_call['function']['arguments'] }}\n            {%- en"
        "dfor -%}\n        {%- endif -%}\n        {{ '<|eot_id|>' }}\n    {%- endif -%}\n{%- endf"
        "or -%}\n{% if add_generation_prompt %}{{ '<|start_header_id|>assistant<|end_header_id"
        "|>\\n\\n>>>' }}{% endif %}"
    ),
    'SmolLM2 (HuggingFaceTB/SmolLM2-1.7B-Instruct)': (
        "{% for message in messages %}{% if loop.first and messages[0]['role'] != 'system' %}"
        "{{ '<|im_start|>system\nYou are a helpful AI assistant named SmolLM, trained by Huggi"
        "ng Face<|im_end|>\n' }}{% endif %}{{'<|im_start|>' + message['role'] + '\n' + message["
        "'content'] + '<|im_end|>' + '\n'}}{% endfor %}{% if add_generation_prompt %}{{ '<|im_"
        "start|>assistant\n' }}{% endif %}"
    ),
    'Granite 3.1 (ibm-granite/granite-3.1-8b-instruct)': (
        "{%- if messages[0]['role'] == 'system' %}\n    {%- set system_message = messages[0]['"
        "content'] %}\n    {%- set loop_messages = messages[1:] %}\n{%- else %}\n    {%- set sys"
        'tem_message = "Knowledge Cutoff Date: April 2024.\nToday\'s Date: " + strftime_now(\'%B'
        ' %d, %Y\') + ".\nYou are Granite, developed by IBM." %}\n    {%- if tools and documents'
        ' %}\n        {%- set system_message = system_message + " You are a helpful AI assista'
        "nt with access to the following tools. When a tool is required to answer the user's "
        'query, respond with <|tool_call|> followed by a JSON list of tools used. If a tool d'
        'oes not exist in the provided list of tools, notify the user that you do not have th'
        "e ability to fulfill the request.\n\nWrite the response to the user's input by strictl"
        'y aligning with the facts in the provided documents. If the information needed to an'
        'swer the question is not available in the documents, inform the user that the questi'
        'on cannot be answered based on the available data." %}\n    {%- elif tools %}\n       '
        ' {%- set system_message = system_message + " You are a helpful AI assistant with acc'
        "ess to the following tools. When a tool is required to answer the user's query, resp"
        'ond with <|tool_call|> followed by a JSON list of tools used. If a tool does not exi'
        'st in the provided list of tools, notify the user that you do not have the ability t'
        'o fulfill the request." %}\n    {%- elif documents %}\n        {%- set system_message '
        '= system_message + " Write the response to the user\'s input by strictly aligning wit'
        'h the facts in the provided documents. If the information needed to answer the quest'
        'ion is not available in the documents, inform the user that the question cannot be a'
        'nswered based on the available data." %}\n    {%- else %}\n        {%- set system_mess'
        'age = system_message + " You are a helpful AI assistant." %}    \n    {%- endif %}\n  '
        "  {%- if 'citations' in controls and documents %}\n        {%- set system_message = s"
        "ystem_message + '\n\nIn your response, use the symbols <co> and </co> to indicate when"
        ' a fact comes from a document in the search result, e.g <co>0</co> for a fact from d'
        'ocument 0. Afterwards, list all the citations with their corresponding documents in '
        "an ordered list.' %}\n    {%- endif %}\n    {%- if 'hallucinations' in controls and do"
        "cuments %}\n        {%- set system_message = system_message + '\n\nFinally, after the r"
        'esponse is written, include a numbered list of sentences from the response that are '
        "potentially hallucinated and not based in the documents.' %}\n    {%- endif %}\n    {%"
        "- set loop_messages = messages %}\n{%- endif %}\n{{- '<|start_of_role|>system<|end_of_"
        "role|>' + system_message + '<|end_of_text|>\n' }}\n{%- if tools %}\n    {{- '<|start_of"
        "_role|>tools<|end_of_role|>' }}\n    {{- tools | tojson(indent=4) }}\n    {{- '<|end_o"
        "f_text|>\n' }}\n{%- endif %}\n{%- if documents %}\n    {{- '<|start_of_role|>documents<|"
        "end_of_role|>' }}\n    {%- for document in documents %}\n        {{- 'Document ' + loo"
        "p.index0 | string + '\n' }}\n        {{- document['text'] }}\n        {%- if not loop.l"
        "ast %}\n            {{- '\n\n'}}\n        {%- endif%}\n    {%- endfor %}\n    {{- '<|end_o"
        "f_text|>\n' }}\n{%- endif %}\n{%- for message in loop_messages %}\n    {{- '<|start_of_r"
        "ole|>' + message['role'] + '<|end_of_role|>' + message['content'] + '<|end_of_text|>"
        "\n' }}\n    {%- if loop.last and add_generation_prompt %}\n        {{- '<|start_of_role"
        "|>assistant' }}\n            {%- if controls %}\n                {{- ' ' + controls | "
        "tojson()}}\n            {%- endif %}\n        {{- '<|end_of_role|>' }}\n    {%- endif %"
        '}\n{%- endfor %}'
    ),
    'Hermes 2 Pro tool_use (NousResearch/Hermes-2-Pro-Mistral-7B)': (
        '{%- macro json_to_python_type(json_spec) %}\n{%- set basic_type_map = {\n    "string":'
        ' "str",\n    "number": "float",\n    "integer": "int",\n    "boolean": "bool"\n} %}\n\n{%-'
        ' if basic_type_map[json_spec.type] is defined %}\n    {{- basic_type_map[json_spec.ty'
        'pe] }}\n{%- elif json_spec.type == "array" %}\n    {{- "list[" +  json_to_python_type('
        'json_spec|items) + "]"}}\n{%- elif json_spec.type == "object" %}\n    {%- if json_spec'
        '.additionalProperties is defined %}\n        {{- "dict[str, " + json_to_python_type(j'
        'son_spec.additionalProperties) + \']\'}}\n    {%- else %}\n        {{- "dict" }}\n    {%-'
        ' endif %}\n{%- elif json_spec.type is iterable %}\n    {{- "Union[" }}\n    {%- for t i'
        'n json_spec.type %}\n      {{- json_to_python_type({"type": t}) }}\n      {%- if not l'
        'oop.last %}\n        {{- "," }} \n    {%- endif %}\n    {%- endfor %}\n    {{- "]" }}\n{%'
        '- else %}\n    {{- "Any" }}\n{%- endif %}\n{%- endmacro %}\n\n\n{{- bos_token }}\n{{- \'<|im'
        '_start|>system\n\' }}\n{{- "You are a function calling AI model. You are provided with '
        'function signatures within <tools></tools> XML tags. You may call one or more functi'
        "ons to assist with the user query. Don't make assumptions about what values to plug "
        'into functions. Here are the available tools: <tools> " }}\n{%- for tool in tools %}\n'
        '    {%- if tool.function is defined %}\n        {%- set tool = tool.function %}\n    {'
        '%- endif %}\n    {{- \'{"type": "function", "function": \' }}\n    {{- \'{"name": "\' + to'
        'ol.name + \'", \' }}\n    {{- \'"description": "\' + tool.name + \'(\' }}\n    {%- for param'
        '_name, param_fields in tool.parameters.properties|items %}\n        {{- param_name + '
        '": " + json_to_python_type(param_fields) }}\n        {%- if not loop.last %}\n        '
        '    {{- ", " }}\n        {%- endif %}\n    {%- endfor %}\n    {{- ")" }}\n    {%- if too'
        'l.return is defined %}\n        {{- " -> " + json_to_python_type(tool.return) }}\n    '
        '{%- endif %}\n    {{- " - " + tool.description + "\n\n" }}\n    {%- for param_name, para'
        'm_fields in tool.parameters.properties|items %}\n        {%- if loop.first %}\n       '
        '     {{- "    Args:\n" }}\n        {%- endif %}\n        {{- "        " + param_name + '
        '"(" + json_to_python_type(param_fields) + "): " + param_fields.description|trim }}\n '
        '   {%- endfor %}\n    {%- if tool.return is defined and tool.return.description is de'
        'fined %}\n        {{- "\n    Returns:\n        " + tool.return.description }}\n    {%- e'
        'ndif %}\n    {{- \'"\' }}\n    {{- \', "parameters": \' }}\n    {%- if tool.parameters.prop'
        'erties | length == 0 %}\n        {{- "{}" }}\n    {%- else %}\n        {{- tool.paramet'
        'ers|tojson }}\n    {%- endif %}\n    {{- "}" }}\n    {%- if not loop.last %}\n        {{'
        '- "\n" }}\n    {%- endif %}\n{%- endfor %}\n{{- " </tools>" }}\n{{- \'Use the following py'
        'dantic model json schema for each tool call you will make: {"properties": {"name": {'
        '"title": "Name", "type": "string"}, "arguments": {"title": "Arguments", "type": "obj'
        'ect"}}, "required": ["name", "arguments"], "title": "FunctionCall", "type": "object"'
        '}}\n\' }}\n{{- "For each function call return a json object with function name and argu'
        'ments within <tool_call></tool_call> XML tags as follows:\n" }}\n{{- "<tool_call>\n" }}'
        '\n{{- \'{"name": <function-name>, "arguments": <args-dict>}\n\' }}\n{{- \'</tool_call><|im'
        '_end|>\n\' }}\n{%- for message in messages %}\n    {%- if message.role == "user" or mess'
        'age.role == "system" or (message.role == "assistant" and message.tool_calls is not d'
        "efined) %}\n        {{- '<|im_start|>' + message.role + '\n' + message.content + '<|im"
        '_end|>\' + \'\n\' }}\n    {%- elif message.role == "assistant" %}\n        {{- \'<|im_start'
        "|>' + message.role }}\n    {%- for tool_call in message.tool_calls %}\n       {{- '\n<t"
        "ool_call>\n' }}           {%- if tool_call.function is defined %}\n                {%-"
        " set tool_call = tool_call.function %}\n            {%- endif %}\n            {{- '{' "
        '}}\n            {{- \'"name": "\' }}\n            {{- tool_call.name }}\n            {{- '
        '\'"\' }}\n            {{- \', \'}}\n            {%- if tool_call.arguments is defined %}\n '
        '               {{- \'"arguments": \' }}\n                {%- if tool_call.arguments is '
        'string %}\n                    {{- tool_call.arguments }}\n                {%- else %}'
        '\n                    {{- tool_call.arguments|tojson }}\n                {%- endif %}\n'
        "            {%- endif %}\n             {{- '}' }}\n            {{- '\n</tool_call>' }}\n"
        '    {%- endfor %}\n        {{- \'<|im_end|>\n\' }}\n    {%- elif message.role == "tool" %'
        '}\n        {%- if loop.previtem and loop.previtem.role != "tool" %}\n            {{- \''
        "<|im_start|>tool\n' }}\n        {%- endif %}\n        {{- '<tool_response>\n' }}\n       "
        " {{- message.content }}\n        {%- if not loop.last %}\n            {{- '\n</tool_res"
        "ponse>\n' }}\n        {%- else %}\n            {{- '\n</tool_response>' }}\n        {%- e"
        'ndif %}\n        {%- if not loop.last and loop.nextitem.role != "tool" %}\n           '
        " {{- '<|im_end|>' }}\n        {%- elif loop.last %}\n            {{- '<|im_end|>' }}\n "
        '       {%- endif %}\n    {%- endif %}\n{%- endfor %}\n{%- if add_generation_prompt %}\n '
        "   {{- '<|im_start|>assistant\n' }}\n{%- endif %}\n"
    ),
    'Granite 3.3 (ibm-granite/granite-3.3-2b-instruct)': (
        '{# Alias tools -> available_tools #}\n{%- if tools and not available_tools -%}\n    {%'
        "- set available_tools = tools -%}\n{%- endif -%}\n{%- if messages[0]['role'] == 'syste"
        "m' %}\n     {%- set system_message = messages[0]['content'] %}\n     {%- set loop_mess"
        'ages = messages[1:] %}\n {%- else %}\n     {%- set system_message = "Knowledge Cutoff '
        'Date: April 2024.\nToday\'s Date: " + strftime_now(\'%B %d, %Y\') + ".\nYou are Granite, '
        'developed by IBM." %}\n     {%- if available_tools and documents %}\n         {%- set '
        'system_message = system_message + " You are a helpful assistant with access to the f'
        "ollowing tools. When a tool is required to answer the user's query, respond only wit"
        'h <|tool_call|> followed by a JSON list of tools used. If a tool does not exist in t'
        'he provided list of tools, notify the user that you do not have the ability to fulfi'
        "ll the request.\nWrite the response to the user's input by strictly aligning with the"
        ' facts in the provided documents. If the information needed to answer the question i'
        's not available in the documents, inform the user that the question cannot be answer'
        'ed based on the available data." %}\n     {%- elif available_tools %}\n         {%- se'
        't system_message = system_message + " You are a helpful assistant with access to the'
        " following tools. When a tool is required to answer the user's query, respond only w"
        'ith <|tool_call|> followed by a JSON list of tools used. If a tool does not exist in'
        ' the provided list of tools, notify the user that you do not have the ability to ful'
        'fill the request." %}\n     {%- elif documents %}\n         {%- set system_message = s'
        'ystem_message + " Write the response to the user\'s input by strictly aligning with t'
        'he facts in the provided documents. If the information needed to answer the question'
        ' is not available in the documents, inform the user that the question cannot be answ'
        'ered based on the available data." %}\n    {%- elif thinking %}\n    {%- set system_me'
        'ssage = system_message + " You are a helpful AI assistant.\nRespond to every user que'
        'ry in a comprehensive and detailed way. You can write down your thoughts and reasoni'
        'ng process before responding. In the thought process, engage in a comprehensive cycl'
        'e of analysis, summarization, exploration, reassessment, reflection, backtracing, an'
        'd iteration to develop well-considered thinking process. In the response section, ba'
        'sed on various attempts, explorations, and reflections from the thoughts section, sy'
        'stematically present the final solution that you deem correct. The response should s'
        'ummarize the thought process. Write your thoughts between <think></think> and write '
        'your response between <response></response> for each user query." %}\n     {%- else %'
        '}\n         {%- set system_message = system_message + " You are a helpful AI assistan'
        't." %}\n     {%- endif %}\n     {%- if \'citations\' in controls and documents %}\n      '
        "   {%- set system_message = system_message + '\nUse the symbols <|start_of_cite|> and"
        ' <|end_of_cite|> to indicate when a fact comes from a document in the search result,'
        ' e.g <|start_of_cite|> {document_id: 1}my fact <|end_of_cite|> for a fact from docum'
        'ent 1. Afterwards, list all the citations with their corresponding documents in an o'
        "rdered list.' %}\n     {%- endif %}\n     {%- if 'hallucinations' in controls and docu"
        "ments %}\n         {%- set system_message = system_message + '\nFinally, after the res"
        'ponse is written, include a numbered list of sentences from the response with a corr'
        "esponding risk value that are hallucinated and not based in the documents.' %}\n     "
        "{%- endif %}\n     {%- set loop_messages = messages %}\n {%- endif %}\n {{- '<|start_of"
        "_role|>system<|end_of_role|>' + system_message + '<|end_of_text|>\n' }}\n {%- if avail"
        "able_tools %}\n     {{- '<|start_of_role|>available_tools<|end_of_role|>' }}\n     {{-"
        " available_tools | tojson(indent=4) }}\n     {{- '<|end_of_text|>\n' }}\n {%- endif %}\n"
        " {%- if documents %}\n     {%- for document in documents %}\n         {{- '<|start_of_"
        'role|>document {"document_id": "\' + document[\'doc_id\'] | string + \'"}<|end_of_role|>'
        "\n' }}\n         {{- document['text'] }}\n         {{- '<|end_of_text|>\n' }}\n          "
        "    {%- endfor %}\n {%- endif %}\n {%- for message in loop_messages %}\n     {{- '<|sta"
        "rt_of_role|>' + message['role'] + '<|end_of_role|>' + message['content'] + '<|end_of"
        "_text|>\n' }}\n     {%- if loop.last and add_generation_prompt %}\n         {{- '<|star"
        "t_of_role|>assistant' }}\n             {%- if controls %}\n                 {{- ' ' + "
        "controls | tojson()}}\n             {%- endif %}\n         {{- '<|end_of_role|>' }}\n  "
        '   {%- endif %}\n {%- endfor %}'
    ),
    'SmolLM3 (HuggingFaceTB/SmolLM3-3B)': (
        '{# ───── defaults ───── #}\n{%- if enable_thinking is not defined -%}\n{%- set enable_'
        'thinking = true -%}\n{%- endif -%}\n\n{# ───── reasoning mode ───── #}\n{%- if enable_th'
        'inking -%}\n  {%- set reasoning_mode = "/think" -%}\n{%- else -%}\n  {%- set reasoning_'
        'mode = "/no_think" -%}\n{%- endif -%}\n\n{# ───── header (system message) ───── #}\n{{- '
        '"<|im_start|>system\\n" -}}\n\n{%- if messages[0].role == "system" -%}\n  {%- set system'
        '_message = messages[0].content -%}\n  {%- if "/no_think" in system_message -%}\n    {%'
        '- set reasoning_mode = "/no_think" -%}\n  {%- elif "/think" in system_message -%}\n   '
        ' {%- set reasoning_mode = "/think" -%}\n  {%- endif -%}\n  {%- set custom_instructions'
        ' = system_message.replace("/no_think", "").replace("/think", "").rstrip() -%}\n{%- en'
        'dif -%}\n\n{%- if "/system_override" in system_message -%}\n  {{- custom_instructions.r'
        'eplace("/system_override", "").rstrip() -}}\n  {{- "<|im_end|>\\n" -}}\n{%- else -%}\n  '
        '{{- "## Metadata\\n\\n" -}}\n  {{- "Knowledge Cutoff Date: June 2025\\n" -}}\n  {%- set t'
        'oday = strftime_now("%d %B %Y") -%}\n  {{- "Today Date: " ~ today ~ "\\n" -}}\n  {{- "R'
        'easoning Mode: " + reasoning_mode + "\\n\\n" -}}\n  \n  {{- "## Custom Instructions\\n\\n"'
        ' -}}\n  {%- if custom_instructions -%}\n    {{- custom_instructions + "\\n\\n" -}}\n  {%-'
        ' elif reasoning_mode == "/think" -%}\n    {{- "You are a helpful AI assistant named S'
        'molLM, trained by Hugging Face. Your role as an assistant involves thoroughly explor'
        'ing questions through a systematic thinking process before providing the final preci'
        'se and accurate solutions. This requires engaging in a comprehensive cycle of analys'
        'is, summarizing, exploration, reassessment, reflection, backtracking, and iteration '
        'to develop well-considered thinking process. Please structure your response into two'
        ' main sections: Thought and Solution using the specified format: <think> Thought sec'
        'tion </think> Solution section. In the Thought section, detail your reasoning proces'
        's in steps. Each step should include detailed considerations such as analysing quest'
        'ions, summarizing relevant findings, brainstorming new ideas, verifying the accuracy'
        ' of the current steps, refining any errors, and revisiting previous steps. In the So'
        'lution section, based on various attempts, explorations, and reflections from the Th'
        'ought section, systematically present the final solution that you deem correct. The '
        'Solution section should be logical, accurate, and concise and detail necessary steps'
        ' needed to reach the conclusion.\\n\\n" -}}\n  {%- else -%}\n    {{- "You are a helpful '
        'AI assistant named SmolLM, trained by Hugging Face.\\n\\n" -}}\n  {%- endif -%}\n\n  {%- '
        'if xml_tools or python_tools or tools -%}\n    {{- "### Tools\\n\\n" -}}\n    {%- if xml'
        '_tools or tools -%}\n      {%- if tools -%}\n        {%- set xml_tools = tools -%}\n   '
        '   {%- endif -%}\n      {%- set ns = namespace(xml_tool_string="You may call one or m'
        'ore functions to assist with the user query.\\nYou are provided with function signatu'
        'res within <tools></tools> XML tags:\\n\\n<tools>\\n") -%}\n      {%- for tool in xml_to'
        'ols[:] -%} {# The slicing makes sure that xml_tools is a list #}\n        {%- set ns.'
        'xml_tool_string = ns.xml_tool_string ~ (tool | string) ~ "\\n" -%}\n      {%- endfor -'
        '%}\n      {%- set xml_tool_string = ns.xml_tool_string + "</tools>\\n\\nFor each functi'
        'on call, return a json object with function name and arguments within <tool_call></t'
        'ool_call> XML tags:\\n<tool_call>\\n{\\"name\\": <function-name>, \\"arguments\\": <args-j'
        'son-object>}\\n</tool_call>" -%}\n      {{- xml_tool_string -}}\n    {%- endif -%}\n    '
        '{%- if python_tools -%}\n      {%- set ns = namespace(python_tool_string="When you se'
        "nd a message containing Python code between '<code>' and '</code>' tags, it will be "
        'executed in a stateful Jupyter notebook environment, and you will then be given the '
        'output to continued reasoning in an agentic loop.\\n\\nYou can use the following tools'
        ' in your python code like regular functions:\\n<tools>\\n") -%}\n      {%- for tool in '
        'python_tools[:] -%} {# The slicing makes sure that python_tools is a list #}\n       '
        ' {%- set ns.python_tool_string = ns.python_tool_string ~ (tool | string) ~ "\\n" -%}\n'
        '      {%- endfor -%}\n      {%- set python_tool_string = ns.python_tool_string + "</t'
        'ools>\\n\\nThe state persists between code executions: so variables that you define in'
        ' one step are still available thereafter." -%}\n      {{- python_tool_string -}}\n    '
        '{%- endif -%}\n    {{- "\\n\\n" -}}\n    {{- "<|im_end|>\\n" -}}\n  {%- endif -%}\n{%- endi'
        'f -%}\n{# ───── main loop ───── #}\n{%- for message in messages -%}\n    {%- set conten'
        't = message.content if message.content is string else "" -%}\n    {%- if message.role'
        ' == "user" -%}\n        {{ "<|im_start|>" + message.role + "\\n"  + content + "<|im_en'
        'd|>\\n" }}\n    {%- elif message.role == "assistant" -%}\n        {%- if reasoning_mode'
        ' == "/think" -%}\n            {{ "<|im_start|>assistant\\n" }}\n        {%- else -%}\n  '
        '          {{ "<|im_start|>assistant\\n" + "<think>\\n\\n</think>\\n" }}\n        {%- endi'
        'f -%}\n        {% generation %}\n        {{- content.lstrip("\\n") + "<|im_end|>\\n" -}}'
        '\n        {% endgeneration %}\n    {%- elif message.role == "tool" -%}\n    {{ "<|im_st'
        'art|>" + "user\\n"  + content + "<|im_end|>\\n" }}\n    {%- endif -%}\n{%- endfor -%}\n{#'
        ' ───── generation prompt ───── #}\n{%- if add_generation_prompt -%}\n    {%- if reason'
        'ing_mode == "/think" -%}\n        {{ "<|im_start|>assistant\\n" }}\n    {%- else -%}\n  '
        '      {{ "<|im_start|>assistant\\n" + "<think>\\n\\n</think>\\n"  }}\n    {%- endif -%}\n{'
        '%- endif -%}'
    ),
    'Mistral Small 3.1 (mistralai/Mistral-Small-3.1-24B-Instruct-2503)': (
        '{#- Default system message if no system prompt is passed. #}\n{#- Dates for the defau'
        "lt system prompt, filled as in the model card's load_system_prompt(). #}\n{%- set tod"
        'ay = strftime_now("%Y-%m-%d") %}\n{%- set date_parts = namespace(year=today[:4]|int, '
        'month=today[5:7]|int, day=today[8:10]|int) %}\n{%- if date_parts.day > 1 %}\n    {%- s'
        'et date_parts.day = date_parts.day - 1 %}\n{%- else %}\n    {%- if date_parts.month =='
        ' 1 %}\n        {%- set date_parts.month = 12 %}\n        {%- set date_parts.year = dat'
        'e_parts.year - 1 %}\n    {%- else %}\n        {%- set date_parts.month = date_parts.mo'
        'nth - 1 %}\n    {%- endif %}\n    {%- if date_parts.month == 2 %}\n        {%- set leap'
        ' = date_parts.year % 4 == 0 and (date_parts.year % 100 != 0 or date_parts.year % 400'
        ' == 0) %}\n        {%- set date_parts.day = 29 if leap else 28 %}\n    {%- else %}\n   '
        '     {%- set date_parts.day = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][date_'
        'parts.month - 1] %}\n    {%- endif %}\n{%- endif %}\n{%- set yesterday = date_parts.yea'
        "r|string + '-' + ('0' if date_parts.month < 10 else '') + date_parts.month|string + "
        "'-' + ('0' if date_parts.day < 10 else '') + date_parts.day|string %}\n{%- set defaul"
        "t_system_message = 'You are Mistral-Small-3.1-24B-Instruct-2503, a Large Language Mo"
        'del (LLM) created by Mistral AI, a French startup headquartered in Paris.\nYou power '
        'an AI assistant called Le Chat.\nYour knowledge base was last updated on 2023-10-01.\n'
        "The current date is ' ~ today ~ '.\n\nWhen you\\'re not sure about some information, yo"
        "u say that you don\\'t have the information and don\\'t make up anything.\nIf the user\\"
        "'s question is not clear, ambiguous, or does not provide enough context for you to a"
        'ccurately answer the question, you do not try to answer it right away and you rather'
        ' ask the user to clarify their request (e.g. "What are some good restaurants around '
        'me?" => "Where are you?" or "When is the next flight to Tokyo" => "Where do you trav'
        'el from?").\nYou are always very attentive to dates, in particular you try to resolve'
        ' dates (e.g. "yesterday" is \' ~ yesterday ~ \') and when asked about information at s'
        'pecific dates, you discard information that is at another date.\nYou follow these ins'
        'tructions in all languages, and always respond to the user in the language they use '
        'or request.\nNext sections describe the capabilities that you have.\n\n# WEB BROWSING I'
        'NSTRUCTIONS\n\nYou cannot perform any web search or access internet to open URLs, link'
        's etc. If it seems like the user is expecting you to do so, you clarify the situatio'
        'n and ask the user to copy paste the text directly in the chat.\n\n# MULTI-MODAL INSTR'
        'UCTIONS\n\nYou have the ability to read images, but you cannot generate images. You ca'
        "nnot read nor transcribe audio files or videos.' %}\n\n{#- Begin of sequence token. #}"
        '\n{{- bos_token }}\n\n\n{#- Reject an empty conversation, as the tokenizer does. #}\n{%- '
        "if messages | length == 0 %}\n    {{- raise_exception('Conversation must have at leas"
        "t one message') }}\n{%- endif %}\n\n{#- A single message must be a user or system messa"
        "ge, as the tokenizer requires. #}\n{%- if messages | length == 1 and messages[0]['rol"
        "e'] not in ['user', 'system', 'developer'] %}\n    {{- raise_exception('Conversation "
        "must start with a user message or system message') }}\n{%- endif %}\n\n{#- Handle syste"
        "m prompt if it exists. #}\n{%- set loop_messages = messages %}\n{%- if messages[0]['ro"
        "le'] not in ['system', 'developer'] and default_system_message != '' %}\n    {{- '[SY"
        "STEM_PROMPT]' ~ default_system_message ~ '[/SYSTEM_PROMPT]' }}\n{%- endif %}\n\n\n{#- To"
        "ols definition #}\n{%- set available_tools = '' %}\n{%- set has_tools = false %}\n{%- i"
        'f tools is defined and tools is not none and tools|length > 0 %}\n    {%- set has_too'
        'ls = true %}\n    {%- set ns_t = namespace(tools=[]) %}\n    {%- for tool in tools %}\n'
        "        {%- set tool_function = tool['function'] %}\n        {%- set description = to"
        "ol_function['description'] if 'description' in tool_function else none %}\n        {%"
        "- set parameters = tool_function['parameters'] if 'parameters' in tool_function else"
        " none %}\n        {%- set ns_t.tools = ns_t.tools + [{'type': tool['type'] if 'type' "
        "in tool else 'function', 'function': {'name': tool_function['name'], 'description': "
        "description if description is not none else '', 'parameters': parameters if paramete"
        "rs is not none else {}}}] %}\n    {%- endfor %}\n    {%- set available_tools = '[AVAIL"
        "ABLE_TOOLS]' ~ (ns_t.tools| tojson) ~ '[/AVAILABLE_TOOLS]' %}\n{%- endif %}\n\n{#- Macr"
        'os #}\n{%- macro render_content(content, context_name, supported_types_desc, support_'
        'images) -%}\n    {%- if content is string -%}\n        {{- content -}}\n    {%- elif co'
        "ntent -%}\n        {%- for block in content -%}\n            {%- if block['type'] == '"
        "text' -%}\n                {{- block['text'] -}}\n            {%- elif support_images "
        "and block['type'] in ['image', 'image_url'] -%}\n                {{- '[IMG]' -}}\n    "
        "        {%- else -%}\n                {{- raise_exception('Only ' ~ supported_types_d"
        "esc ~ ' chunks are supported in ' ~ context_name ~ '.') -}}\n            {%- endif -%"
        '}\n        {%- endfor -%}\n    {%- else -%}\n        {{- raise_exception(context_name ~'
        " ' must have non-empty content.') -}}\n    {%- endif -%}\n{%- endmacro -%}\n\n{#- Aggreg"
        'ate consecutive messages with the same role except system and tool. #}\n{#- A sentine'
        'l message is appended so the last group gets flushed inside the loop. #}\n{%- set ns_'
        'agg = namespace(messages=[], current_group=[], current_role=none) %}\n{%- for message'
        " in loop_messages + [{'role': '__sentinel__'}] %}\n    {#- Read the developer role as"
        " system, as the tokenizer does. #}\n    {%- set message = {'role': 'system', 'content"
        "': message['content']} if message['role'] == 'developer' else message %}\n    {%- if "
        "message['role'] != ns_agg.current_role or message['role'] == 'system' or message['ro"
        "le'] == 'tool' %}\n        {%- if ns_agg.current_role == 'tool' %}\n            {%- se"
        't ns_agg.messages = ns_agg.messages + ns_agg.current_group %}\n        {%- elif ns_ag'
        'g.current_role is not none %}\n            {%- set ns_c = namespace(text_parts=[], ch'
        'unks=[], has_non_text=false, tool_calls=[]) %}\n            {%- for msg in ns_agg.cur'
        "rent_group %}\n                {%- if msg['content'] is string %}\n                   "
        " {%- set ns_c.text_parts = ns_c.text_parts + ([msg['content']] if msg['content'] els"
        "e []) %}\n                {%- elif msg['content'] is not none %}\n                    "
        "{%- for block in msg['content'] %}\n                        {%- if block['type'] == '"
        "text' %}\n                            {%- set ns_c.text_parts = ns_c.text_parts + ([b"
        "lock['text']] if block['text'] else []) %}\n                        {%- else %}\n     "
        '                       {%- if ns_c.text_parts | length > 0 %}\n                      '
        "          {%- set ns_c.chunks = ns_c.chunks + [{'type': 'text', 'text': ns_c.text_pa"
        "rts | join('\\n\\n')}] %}\n                                {%- set ns_c.text_parts = []"
        ' %}\n                            {%- endif %}\n                            {%- set ns_'
        'c.chunks = ns_c.chunks + [block] %}\n                            {%- set ns_c.has_non'
        '_text = true %}\n                        {%- endif %}\n                    {%- endfor '
        "%}\n                {%- endif %}\n                {%- if msg['tool_calls'] is defined "
        "and msg['tool_calls'] is not none %}\n                    {%- set ns_c.tool_calls = n"
        "s_c.tool_calls + msg['tool_calls'] | list %}\n                {%- endif %}\n          "
        '  {%- endfor %}\n            {%- if ns_c.has_non_text %}\n                {%- if ns_c.'
        'text_parts | length > 0 %}\n                    {%- set ns_c.chunks = ns_c.chunks + ['
        "{'type': 'text', 'text': ns_c.text_parts | join('\\n\\n')}] %}\n                {%- end"
        'if %}\n                {%- set merged_content = ns_c.chunks %}\n            {%- else %'
        "}\n                {%- set merged_content = ns_c.text_parts | join('\\n\\n') %}\n       "
        '     {%- endif %}\n            {%- if ns_c.tool_calls | length > 0 %}\n               '
        " {%- set ns_agg.messages = ns_agg.messages + [{'role': ns_agg.current_role, 'content"
        "': merged_content, 'tool_calls': ns_c.tool_calls}] %}\n            {%- else %}\n      "
        "          {%- set ns_agg.messages = ns_agg.messages + [{'role': ns_agg.current_role,"
        " 'content': merged_content}] %}\n            {%- endif %}\n        {%- endif %}\n      "
        "  {%- if message['role'] != '__sentinel__' %}\n            {%- set ns_agg.current_gro"
        "up = [message] %}\n            {%- set ns_agg.current_role = message['role'] %}\n     "
        '   {%- endif %}\n    {%- else %}\n        {%- set ns_agg.current_group = ns_agg.curren'
        't_group + [message] %}\n    {%- endif %}\n{%- endfor %}\n{%- set loop_messages = ns_agg'
        '.messages %}\n\n{#- Validates message ordering. #}\n{%- set ns = namespace(max_idx_user'
        "=-1) %}\n{%- if loop_messages | length > 0 and loop_messages[0]['role'] not in ['user"
        "', 'system', 'assistant'] %}\n    {{- raise_exception('Conversation must start with a"
        " user, system or assistant message, got ' ~ loop_messages[0]['role'] ~ '.') }}\n{%- e"
        'ndif %}\n{%- set ns_order = namespace(previous_role=none) %}\n{%- for message in loop_'
        "messages %}\n    {%- set current_role = message['role'] %}\n    {%- if ns_order.previo"
        "us_role is not none %}\n        {%- if ns_order.previous_role == 'system' %}\n        "
        "    {%- if current_role not in ['user', 'assistant', 'system'] %}\n                {{"
        "- raise_exception('Unexpected role \\'' ~ current_role ~ '\\' after role \\'' ~ ns_orde"
        "r.previous_role ~ '\\'') }}\n            {%- endif %}\n        {%- elif ns_order.previo"
        "us_role == 'user' %}\n            {%- if current_role not in ['assistant', 'system', "
        "'user'] %}\n                {{- raise_exception('Unexpected role \\'' ~ current_role ~"
        " '\\' after role \\'' ~ ns_order.previous_role ~ '\\'') }}\n            {%- endif %}\n   "
        "     {%- elif ns_order.previous_role == 'assistant' %}\n            {%- if current_ro"
        "le not in ['assistant', 'user', 'tool'] %}\n                {{- raise_exception('Unex"
        "pected role \\'' ~ current_role ~ '\\' after role \\'' ~ ns_order.previous_role ~ '\\'')"
        " }}\n            {%- endif %}\n        {%- elif ns_order.previous_role == 'tool' %}\n  "
        "          {%- if current_role not in ['assistant', 'tool', 'user'] %}\n              "
        "  {{- raise_exception('Unexpected role \\'' ~ current_role ~ '\\' after role \\'' ~ ns_"
        "order.previous_role ~ '\\'') }}\n            {%- endif %}\n        {%- endif %}\n    {%-"
        " endif %}\n    {%- if message.role == 'user' %}\n        {%- set ns.max_idx_user = ns."
        'max_idx_user + 1 %}\n    {%- endif %}\n    {%- set ns_order.previous_role = current_ro'
        'le %}\n{%- endfor %}\n\n\n{%- set ns.index = 0 %}\n{#- Handle conversation messages. #}\n{'
        '%- for message in loop_messages %}\n    {#- User messages supports text, image and im'
        "age_url content. #}\n    {%- if message['role'] == 'user' %}\n        {%- if (ns.index"
        ' == ns.max_idx_user) and has_tools %}\n            {{- available_tools }}\n        {%-'
        " endif %}\n        {%- if message['content'] is not string and message['content'] %}\n"
        '            {#- When content has exactly one image and one text block, put image fir'
        "st. #}\n            {%- if message['content'] | length == 2 and message['content'][0]"
        "['type'] == 'text' and message['content'][1]['type'] in ['image', 'image_url'] %}\n  "
        "              {%- set blocks = [message['content'][1], message['content'][0]] %}\n   "
        "         {%- else %}\n                {%- set blocks = message['content'] %}\n        "
        '    {%- endif %}\n            {%- set user_content = blocks %}\n        {%- else %}\n  '
        "          {%- set user_content = message['content'] %}\n        {%- endif %}\n        "
        "{{- '[INST]' -}}\n        {{- render_content(content=user_content, context_name='user"
        " message content', supported_types_desc='text, image and image_url', support_images="
        "true) -}}\n        {{- '[/INST]' }}\n\n    {#- Assistant messages supports text content"
        ". #}\n    {%- elif message['role'] == 'assistant' %}\n        {%- generation -%}\n     "
        "   {%- if (message['content'] is none or message['content'] == '' or message['conten"
        "t']|length == 0) and (message['tool_calls'] is not defined or message['tool_calls'] "
        "is none or message['tool_calls']|length == 0) %}\n            {{- raise_exception('As"
        'sistant message must have a string or a list of chunks in content or a list of tool '
        "calls.') }}\n        {%- endif %}\n\n        {%- if message['content'] %}\n            {"
        "{- render_content(content=message['content'], context_name='assistant message conten"
        "ts', supported_types_desc='text', support_images=false) -}}\n        {%- endif %}\n\n  "
        "      {%- if message['tool_calls'] is defined and message['tool_calls'] is not none "
        "and message['tool_calls']|length > 0 %}\n            {{- '[TOOL_CALLS][' }}\n         "
        "   {%- for tool in message['tool_calls'] %}\n                {%- set name = tool['fun"
        "ction']['name'] %}\n                {%- set arguments = tool['function']['arguments']"
        " %}\n                {%- set id = tool['id']%}\n                {%- if id is not defin"
        "ed or id|length != 9 %}\n                    {{- raise_exception('Tool call must have"
        " an id of 9 characters or numbers.') }}\n                {%- endif %}\n               "
        ' {%- if arguments is not string %}\n                    {%- set arguments = arguments'
        "|tojson|safe %}\n                {%- elif arguments == '' %}\n                    {%- "
        'set arguments = \'{}\' %}\n                {%- endif %}\n                {{- \'{"name": "'
        '\' ~ name ~ \'", "arguments": \' ~ arguments ~ \', "id": "\' ~ id ~ \'"}\' }}\n             '
        "   {%- if loop.length > 1 and loop.index < loop.length %}\n                    {{- ',"
        " ' }}\n                {%- endif %}\n            {%- endfor %}\n            {{- ']' }}\n"
        '        {%- endif %}\n\n        {{- eos_token }}\n        {%- endgeneration -%}\n\n    {#'
        "- Tool messages only supports text content. #}\n    {%- elif message['role'] == 'tool"
        "' %}\n        {%- if message['call_id'] is not undefined and message['call_id']|lengt"
        "h == 9 %}\n            {%- set tool_id = message['call_id'] %}\n        {%- elif messa"
        "ge['tool_call_id'] is not undefined and message['tool_call_id']|length == 9  %}\n    "
        "        {%- set tool_id = message['tool_call_id'] %}\n        {%- else %}\n           "
        " {{- raise_exception('Tool message must have a call_id or tool_call_id of 9 characte"
        "rs or numbers.') }}\n        {%- endif %}\n        {{- '[TOOL_RESULTS]' ~ tool_id ~ '["
        "TOOL_CONTENT]' ~ message['content']|string ~ '[/TOOL_RESULTS]' }}\n\n    {#- System me"
        "ssages. #}\n    {%- elif message['role'] == 'system' %}\n        {{- '[SYSTEM_PROMPT]'"
        " -}}\n        {{- render_content(content=message['content'], context_name='system mes"
        "sage contents', supported_types_desc='text', support_images=false) -}}\n        {{- '"
        "[/SYSTEM_PROMPT]' -}}\n\n    {#- Raise exception for unsupported roles. #}\n    {%- els"
        "e %}\n        {{- raise_exception('Only user, assistant, system and tool roles are su"
        "pported, got ' ~ message['role'] ~ '.') }}\n    {%- endif %}\n    {%- if message['role"
        "'] == 'user' %}\n        {%- set ns.index = ns.index + 1 %}\n    {%- endif %}\n{%- endf"
        'or %}\n'
    ),
    'QwQ (Qwen/QwQ-32B)': (
        "{%- if tools %}\n    {{- '<|im_start|>system\\n' }}\n    {%- if messages[0]['role'] == "
        "'system' %}\n        {{- messages[0]['content'] }}\n    {%- else %}\n        {{- '' }}\n"
        '    {%- endif %}\n    {{- "\\n\\n# Tools\\n\\nYou may call one or more functions to assis'
        't with the user query.\\n\\nYou are provided with function signatures within <tools></'
        'tools> XML tags:\\n<tools>" }}\n    {%- for tool in tools %}\n        {{- "\\n" }}\n     '
        '   {{- tool | tojson }}\n    {%- endfor %}\n    {{- "\\n</tools>\\n\\nFor each function c'
        'all, return a json object with function name and arguments within <tool_call></tool_'
        'call> XML tags:\\n<tool_call>\\n{\\"name\\": <function-name>, \\"arguments\\": <args-json-'
        'object>}\\n</tool_call><|im_end|>\\n" }}\n{%- else %}\n    {%- if messages[0][\'role\'] =='
        " 'system' %}\n        {{- '<|im_start|>system\\n' + messages[0]['content'] + '<|im_end"
        "|>\\n' }}\n  {%- endif %}\n{%- endif %}\n{%- for message in messages %}\n    {%- if (mess"
        'age.role == "user") or (message.role == "system" and not loop.first) %}\n        {{- '
        "'<|im_start|>' + message.role + '\\n' + message.content + '<|im_end|>' + '\\n' }}\n    "
        '{%- elif message.role == "assistant" and not message.tool_calls %}\n        {%- set c'
        'ontent = message.content %}\n        {%- if not loop.last %}\n            {%- set cont'
        "ent = message.content.split('</think>')[-1].lstrip('\\n') %}\n        {%- endif %}\n   "
        "     {{- '<|im_start|>' + message.role + '\\n' + content + '<|im_end|>' + '\\n' }}\n   "
        ' {%- elif message.role == "assistant" %}\n        {%- set content = message.content %'
        '}\n        {%- if not loop.last %}\n            {%- set content = message.content.spli'
        "t('</think>')[-1].lstrip('\\n') %}\n        {%- endif %}\n        {{- '<|im_start|>' + "
        "message.role }}\n        {%- if message.content %}\n            {{- '\\n' + content }}\n"
        '        {%- endif %}\n        {%- for tool_call in message.tool_calls %}\n            '
        '{%- if tool_call.function is defined %}\n                {%- set tool_call = tool_cal'
        'l.function %}\n            {%- endif %}\n            {{- \'\\n<tool_call>\\n{"name": "\' }'
        '}\n            {{- tool_call.name }}\n            {{- \'", "arguments": \' }}\n          '
        "  {{- tool_call.arguments | tojson }}\n            {{- '}\\n</tool_call>' }}\n        {"
        '%- endfor %}\n        {{- \'<|im_end|>\\n\' }}\n    {%- elif message.role == "tool" %}\n  '
        '      {%- if (loop.index0 == 0) or (messages[loop.index0 - 1].role != "tool") %}\n   '
        "         {{- '<|im_start|>user' }}\n        {%- endif %}\n        {{- '\\n<tool_respons"
        "e>\\n' }}\n        {{- message.content }}\n        {{- '\\n</tool_response>' }}\n        "
        '{%- if loop.last or (messages[loop.index0 + 1].role != "tool") %}\n            {{- \'<'
        "|im_end|>\\n' }}\n        {%- endif %}\n    {%- endif %}\n{%- endfor %}\n{%- if add_gener"
        "ation_prompt %}\n    {{- '<|im_start|>assistant\\n<think>\\n' }}\n{%- endif %}\n"
    ),
    'OLMo 2 (allenai/OLMo-2-1124-7B-Instruct)': (
        "{{ bos_token }}{% for message in messages %}{% if message['role'] == 'system' %}{{ '"
        "<|system|>\n' + message['content'] + '\n' }}{% elif message['role'] == 'user' %}{{ '<|"
        "user|>\n' + message['content'] + '\n' }}{% elif message['role'] == 'assistant' %}{% if"
        " not loop.last %}{{ '<|assistant|>\n'  + message['content'] + eos_token + '\n' }}{% el"
        "se %}{{ '<|assistant|>\n'  + message['content'] + eos_token }}{% endif %}{% endif %}{"
        "% if loop.last and add_generation_prompt %}{{ '<|assistant|>\n' }}{% endif %}{% endfo"
        'r %}'
    ),
    'Phi-4-reasoning (microsoft/Phi-4-reasoning)': (
        '<|im_start|>system<|im_sep|>You are Phi, a language model trained by Microsoft to he'
        'lp users. Your role as an assistant involves thoroughly exploring questions through '
        'a systematic thinking process before providing the final precise and accurate soluti'
        'ons. This requires engaging in a comprehensive cycle of analysis, summarizing, explo'
        'ration, reassessment, reflection, backtracing, and iteration to develop well-conside'
        'red thinking process. Please structure your response into two main sections: Thought'
        ' and Solution using the specified format: <think> {Thought section} </think> {Soluti'
        'on section}. In the Thought section, detail your reasoning process in steps. Each st'
        'ep should include detailed considerations such as analysing questions, summarizing r'
        'elevant findings, brainstorming new ideas, verifying the accuracy of the current ste'
        'ps, refining any errors, and revisiting previous steps. In the Solution section, bas'
        'ed on various attempts, explorations, and reflections from the Thought section, syst'
        'ematically present the final solution that you deem correct. The Solution section sh'
        'ould be logical, accurate, and concise and detail necessary steps needed to reach th'
        'e conclusion. Now, try to solve the following question through the above guidelines:'
        "<|im_end|>{% for message in messages %}{% if (message['role'] == 'user') %}{{'<|im_s"
        "tart|>user<|im_sep|>' + message['content'] + '<|im_end|>'}}{% elif (message['role'] "
        "== 'assistant') %}{{'<|im_start|>assistant<|im_sep|>'}}{% generation %}{{message['co"
        "ntent'] + '<|im_end|>'}}{% endgeneration %}{% endif %}{% endfor %}{% if add_generati"
        "on_prompt %}{{ '<|im_start|>assistant<|im_sep|>' }}{% endif %}"
    ),
    'Granite 4.0 (ibm-granite/granite-4.0-micro)': (
        "{%- set tools_system_message_prefix = 'You are a helpful assistant with access to the"
        ' following tools. You may call one or more tools to assist with the user query.\\n\\nYo'
        "u are provided with function signatures within <tools></tools> XML tags:\\n<tools>'  %"
        "}\n{%- set tools_system_message_suffix = '\\n</tools>\\n\\nFor each tool call, return a j"
        'son object with function name and arguments within <tool_call></tool_call> XML tags:\\'
        'n<tool_call>\\n{\\"name\\": <function-name>, \\"arguments\\": <args-json-object>}\\n</tool_'
        'call>. If a tool does not exist in the provided list of tools, notify the user that y'
        "ou do not have the ability to fulfill the request.' %}\n{%- set documents_system_messa"
        "ge_prefix = 'You are a helpful assistant with access to the following documents. You "
        'may use one or more documents to assist with the user query.\\n\\nYou are given a list '
        "of documents within <documents></documents> XML tags:\\n<documents>' %}\n{%- set docume"
        "nts_system_message_suffix = '\\n</documents>\\n\\nWrite the response to the user\\'s inpu"
        't by strictly aligning with the facts in the provided documents. If the information n'
        'eeded to answer the question is not available in the documents, inform the user that '
        "the question cannot be answered based on the available data.' %}\n{%- set g4_default_s"
        "ystem_message = 'You are a helpful assistant. Please ensure responses are professiona"
        "l, accurate, and safe.' %}\n{%- if available_tools is defined and available_tools %}\n "
        '   {%- set tools = available_tools %}\n{%- endif %}\n{%- set ns = namespace(tools_syste'
        'm_message=tools_system_message_prefix,\n                       documents_system_messag'
        'e=documents_system_message_prefix,\n                       default_system_message=g4_d'
        "efault_system_message,\n                       system_message=''\n                     "
        '  ) %}\n{%- if tools %}\n    {%- for tool in tools %}\n        {%- set ns.tools_system_m'
        "essage = ns.tools_system_message + '\\n' + (tool | tojson) %}\n    {%- endfor %}\n    {%"
        '- set ns.tools_system_message = ns.tools_system_message + tools_system_message_suffix'
        " %}\n{%- else %}\n    {%- set ns.tools_system_message = '' %}\n{%- endif %}\n{%- if docum"
        'ents %}\n    {%- for document in documents %}\n        {%- set ns.documents_system_mess'
        "age = ns.documents_system_message + '\\n' + (document | tojson) %}\n    {%- endfor %}\n "
        '   {%- set ns.documents_system_message = ns.documents_system_message + documents_syst'
        "em_message_suffix %}\n{%- else %}\n    {%- set ns.documents_system_message = '' %}\n{%- "
        "endif %}\n{%- if messages[0].role == 'system' %}\n    {%- if messages[0].content is str"
        'ing %}\n        {%- set ns.system_message = messages[0].content %}\n    {%- elif messag'
        'es[0].content is iterable %}\n        {%- for entry in messages[0].content %}\n        '
        "    {%- if entry.type== 'text' %}\n                {%- if ns.system_message != '' %}\n "
        "                   {%- set ns.system_message = ns.system_message + '\\n' %}\n          "
        '      {%- endif %}\n                {%- set ns.system_message = ns.system_message + en'
        'try.text %}\n            {%- endif %}\n        {%- endfor %}\n    {%- endif %}\n    {%- i'
        "f tools and documents %}\n        {%- set ns.system_message = ns.system_message + '\\n\\"
        "n' +  ns.tools_system_message + '\\n\\n' + ns.documents_system_message %}\n    {%- elif "
        "tools %}\n        {%- set ns.system_message = ns.system_message + '\\n\\n' + ns.tools_sy"
        'stem_message %}\n    {%- elif documents %}\n        {%- set ns.system_message = ns.syst'
        "em_message + '\\n\\n' + ns.documents_system_message %}\n    {%- endif %}\n{%- else %}\n   "
        ' {%- if tools and documents %}\n        {%- set ns.system_message = ns.tools_system_me'
        "ssage + '\\n\\n' + ns.documents_system_message  %}\n    {%- elif tools %}\n        {%- se"
        't ns.system_message = ns.tools_system_message %}\n    {%- elif documents %}\n        {%'
        '- set ns.system_message = ns.documents_system_message %}\n    {%- endif %}\n{%- endif %'
        "}\n{%- if ns.system_message %}\n    {{- '<|start_of_role|>system<|end_of_role|>' + ns.s"
        "ystem_message + '<|end_of_text|>\\n' }}\n{%- else %}\n    {{- '<|start_of_role|>system<|"
        "end_of_role|>' + ns.default_system_message + '<|end_of_text|>\\n' }}\n{%- endif %}\n{%- "
        "for message in messages %}\n    {%- set content = namespace(val='') %}\n    {%- if mess"
        'age.content is string %}\n        {%- set content.val = message.content %}\n    {%- els'
        'e %}\n        {%- if message.content is iterable %}\n            {%- for entry in messa'
        "ge.content %}\n                {%- if entry.type== 'text' %}\n                    {%- i"
        "f content.val != '' %}\n                        {%- set content.val = content.val + '\\"
        "n' %}\n                    {%- endif %}\n                    {%- set content.val = cont"
        'ent.val + entry.text %}\n                {%- endif %}\n            {%- endfor %}\n      '
        "  {%- endif %}\n    {%- endif %}\n    {%- if (message.role == 'user') or (message.role "
        "== 'system' and not loop.first) %}\n        {{- '<|start_of_role|>' + message.role + '"
        "<|end_of_role|>' + content.val + '<|end_of_text|>\\n' }}\n    {%- elif message.role == "
        "'assistant' %}\n        {{- '<|start_of_role|>' + message.role + '<|end_of_role|>' + c"
        'ontent.val }}\n        {%- if message.tool_calls %}\n            {%- for tool_call in m'
        'essage.tool_calls %}\n                {%- if (loop.first and content.val) or (not loop'
        ".first) %}\n                    {{- '\\n' }}\n                {%- endif %}\n             "
        '   {%- if tool_call.function %}\n                    {%- set tool_call = tool_call.fun'
        'ction %}\n                {%- endif %}\n                {{- \'<tool_call>\\n{"name": "\' }'
        '}\n                {{- tool_call.name }}\n                {{- \'", "arguments": \' }}\n   '
        '             {%- if tool_call.arguments is string %}\n                    {{- tool_cal'
        'l.arguments }}\n                {%- else %}\n                    {{- tool_call.argument'
        "s | tojson }}\n                {%- endif %}\n                {{- '}\\n</tool_call>' }}\n "
        "           {%- endfor %}\n        {%- endif %}\n        {{- '<|end_of_text|>\\n' }}\n    "
        "{%- elif message.role == 'tool' %}\n        {%- if loop.first or (messages[loop.index0"
        " - 1].role != 'tool') %}\n            {{- '<|start_of_role|>user<|end_of_role|>' }}\n  "
        "      {%- endif %}\n        {{- '\\n<tool_response>\\n' }}\n        {{- content.val }}\n  "
        "      {{- '\\n</tool_response>' }}\n        {%- if loop.last or (messages[loop.index0 +"
        " 1].role != 'tool') %}\n            {{- '<|end_of_text|>\\n' }}\n        {%- endif %}\n  "
        "  {%- endif %}\n{%- endfor %}\n{%- if add_generation_prompt %}\n    {{- '<|start_of_role"
        "|>assistant<|end_of_role|>' }}\n{%- endif %}"
    ),
}


# joblib writes the bytes of a NumPy array straight after the pickle opcodes of
# its wrapper. These helpers write that layout with the standard library, as
# joblib's NumpyPickler does, and never unpickle anything.
def jb_str(s):
    b = s.encode()
    return b"\x8c" + bytes([len(b)]) + b


def jb_int(n):
    if 0 <= n < 256:
        return b"K" + bytes([n])
    if -(1 << 31) <= n < 1 << 31:
        return b"J" + struct.pack("<i", n)
    raw = n.to_bytes((n.bit_length() + 8) // 8, "little", signed=True)
    return b"\x8a" + bytes([len(raw)]) + raw


def jb_tuple(*items):
    n = len(items)
    return b")" if not n else b"".join(items) + bytes([0x84 + n]) if n < 4 else b"(" + b"".join(items) + b"t"


def jb_global(mod, name):
    return jb_str(mod) + jb_str(name) + b"\x93"


def jb_dict(*pairs):
    return b"}(" + b"".join(k + v for k, v in pairs) + b"u"


JB_NONE, JB_TRUE, JB_FALSE = b"N", b"\x88", b"\x89"
JB_WRAPPER = jb_global("joblib.numpy_pickle", "NumpyArrayWrapper")
JB_EVAL = jb_global("builtins", "eval") + jb_tuple(jb_str("1+1")) + b"R"


def jb_dtype(spec, order="<", elsize=-1, align=-1, flags=0, sub=None, names=None, fields=None, version=3):
    """numpy.dtype(spec, False, True) and the state that dtype.__reduce__ gives."""
    state = jb_tuple(jb_int(version), jb_str(order), JB_NONE if sub is None else sub,
                     JB_NONE if names is None else names, JB_NONE if fields is None else fields,
                     jb_int(elsize), jb_int(align), jb_int(flags))
    return jb_global("numpy", "dtype") + jb_tuple(jb_str(spec), JB_FALSE, JB_TRUE) + b"R" + state + b"b"


JB_I8 = jb_dtype("i8")
JB_F4 = jb_dtype("f4")
JB_BOOL = jb_dtype("b1", "|")
JB_U12 = jb_dtype("U12", "<", 48, 4, 8)
JB_OBJECT = jb_dtype("O8", "|", -1, -1, 63)
JB_STRUCT = jb_dtype("V12", "|", 12, 1, 16, names=jb_tuple(jb_str("a"), jb_str("b")),
                     fields=jb_dict((jb_str("a"), jb_tuple(jb_dtype("i4"), jb_int(0))),
                                    (jb_str("b"), jb_tuple(jb_dtype("f8"), jb_int(4)))))


class JbArray:
    """A NumPy array of a joblib file: its wrapper, its shape and item size,
    and the bytes after the wrapper (the padding and the data)."""

    def __init__(self, shape=(3,), dtype=JB_I8, itemsize=8, order="C", align=16, fill=b"\xff", raw=None, extra=b""):
        self.shape, self.dtype, self.itemsize, self.order = shape, dtype, itemsize, order
        self.align, self.fill, self.raw, self.extra = align, fill, raw, extra

    def wrapper(self):
        pairs = [(jb_str("subclass"), jb_global("numpy", "ndarray")),
                 (jb_str("shape"), jb_tuple(*[jb_int(n) for n in self.shape])),
                 (jb_str("order"), jb_str(self.order)), (jb_str("dtype"), self.dtype),
                 (jb_str("allow_mmap"), JB_TRUE)]
        if self.align is not None:
            pairs.append((jb_str("numpy_array_alignment_bytes"), jb_int(self.align)))
        return JB_WRAPPER + b")\x81" + jb_dict(*pairs) + b"b"

    def body(self, position):
        if self.raw is not None:
            return self.raw
        out = b""
        if self.align is not None:
            padding = self.align - ((position + 1) % self.align)
            out = bytes([padding]) + (self.fill * padding)[:padding]
        count = 1
        for n in self.shape:
            count *= n
        return out + b"\x01" * (count * self.itemsize) + self.extra


def joblib_bytes(*parts, framed=True, stop=b"."):
    """A joblib file: pickle opcodes (bytes) and arrays, each array's wrapper
    in a frame that ends at its BUILD and its bytes after the frame."""
    out, frame = bytearray(b"\x80\x05" if framed else b"\x80\x02"), bytearray()

    def commit():
        nonlocal frame
        if framed and frame:
            out.extend(b"\x95" + struct.pack("<Q", len(frame)))
        out.extend(frame)
        frame = bytearray()

    for part in parts:
        if isinstance(part, JbArray):
            frame += part.wrapper()
            commit()
            out += part.body(len(out))
        else:
            frame += part
    frame += stop
    commit()
    return bytes(out)


def jb_pairs(*values):
    """A dict of the values (bytes of opcodes or arrays) under keys k0, k1 ..."""
    parts = [b"}("]
    for i, v in enumerate(values):
        parts += [jb_str(f"k{i}"), v]
    return parts + [b"u"]


def jb_object_body(value, protocol=5):
    return pickle.dumps(value, protocol=protocol)


class Evil:
    def __reduce__(self):
        return eval, ("1+1",)


class JoblibArrayTest(unittest.TestCase):
    """joblib's unpickler reads a NumPy array's bytes in the middle of the
    stream and goes on with the opcodes after them: the walk must too."""

    def findings(self, data, name="model.joblib"):
        return [f for f in scanner.scan_bytes("x", name, data, True) if f["detection_id"] == "CG-SC-001"]

    def worst(self, data, name="model.joblib"):
        order = ["info", "low", "medium", "high", "critical"]
        got = [f["severity"] for f in self.findings(data, name)]
        return max(got, key=order.index) if got else ""

    def evidence(self, data):
        # protocols below 3 name the module __builtin__
        return sorted(f.get("evidence", "").replace("__builtin__", "builtins")
                      for f in self.findings(data) if f["severity"] == "critical")

    def assertSkipped(self, data, severity="high"):
        got = [f for f in self.findings(data) if "were not read" in f["message"]]
        self.assertEqual([f["severity"] for f in got], [severity], got)
        self.assertIn("joblib.load unpickles them", got[0]["message"])

    def test_code_after_one_array_is_critical(self):
        data = joblib_bytes(*jb_pairs(JbArray(shape=(100,)), JB_EVAL))
        self.assertEqual(self.evidence(data), ["builtins.eval"])
        self.assertEqual(scanner.walk(data).error, None)

    def test_code_before_the_array_is_still_critical(self):
        self.assertEqual(self.evidence(joblib_bytes(*jb_pairs(JB_EVAL, JbArray(shape=(100,))))), ["builtins.eval"])

    def test_a_file_that_ends_at_the_array_is_clean(self):
        self.assertEqual(self.findings(joblib_bytes(JbArray(shape=(100,)))), [])
        self.assertEqual(self.findings(joblib_bytes(*jb_pairs(JbArray(shape=(4,)), JbArray(shape=(2, 3), dtype=JB_F4,
                                                                                         itemsize=4, order="F")))), [])

    def test_code_after_arrays_of_every_kind(self):
        arrays = [JbArray((100,)), JbArray((3, 4), JB_F4, 4, order="F"), JbArray((7,), JB_BOOL, 1),
                  JbArray((5,), JB_U12, 48), JbArray((2, 2), JB_STRUCT, 12), JbArray((), JB_I8, 8),
                  JbArray((0,), JB_F4, 4), JbArray((3, 0), JB_I8, 8)]
        clean = joblib_bytes(*jb_pairs(*arrays))
        self.assertEqual(self.findings(clean), [])
        for i in range(len(arrays)):  # the code follows each of them in turn
            data = joblib_bytes(*jb_pairs(*arrays[:i + 1], JB_EVAL, *arrays[i + 1:]))
            self.assertEqual(self.evidence(data), ["builtins.eval"], i)
            self.assertIsNone(scanner.walk(data).error, i)

    def test_padding_is_skipped_whatever_it_holds_and_whenever_it_is_absent(self):
        for kw in ({"fill": b"\x00"}, {"fill": b"\x80\x05N."}, {"align": 8}, {"align": 255}, {"align": 1},
                   {"align": None}):
            data = joblib_bytes(*jb_pairs(JbArray((10,), **kw), JB_EVAL))
            self.assertEqual(self.evidence(data), ["builtins.eval"], kw)
            self.assertIsNone(scanner.walk(data).error, kw)

    def test_old_protocols_without_frames(self):
        data = joblib_bytes(*jb_pairs(JbArray((10,)), JB_EVAL), framed=False)
        self.assertEqual(self.evidence(data), ["builtins.eval"])

    def test_the_global_opcode_of_protocol_2(self):
        wrapper = JbArray((10,)).wrapper().replace(JB_WRAPPER, b"cjoblib.numpy_pickle\nNumpyArrayWrapper\n")
        array = JbArray((10,))
        array.wrapper = lambda: wrapper
        data = joblib_bytes(*jb_pairs(array, JB_EVAL), framed=False)
        self.assertEqual(self.evidence(data), ["builtins.eval"])

    def test_an_object_array_is_a_pickle_that_is_walked(self):
        for inner in (pickle.dumps([Evil()], protocol=5), pickle.dumps([Evil()], protocol=2),
                      pickle.dumps(Evil(), protocol=0)):
            data = joblib_bytes(*jb_pairs(JbArray((2,), JB_OBJECT, 8, raw=inner), JbArray((3,))))
            self.assertEqual(self.evidence(data), ["builtins.eval"])
        clean = joblib_bytes(*jb_pairs(JbArray((2,), JB_OBJECT, 8, raw=pickle.dumps(["a", None], protocol=5)),
                                       JbArray((3,)), JB_EVAL))
        self.assertEqual(self.evidence(clean), ["builtins.eval"])  # and the opcodes after it are read
        no_code = joblib_bytes(*jb_pairs(JbArray((2,), JB_OBJECT, 8, raw=pickle.dumps(["a", None], protocol=5)),
                                         JbArray((3,))))
        self.assertEqual(self.findings(no_code), [])

    def test_an_object_array_with_no_padding_byte(self):
        # joblib writes no padding before the pickle of an object array
        inner = pickle.dumps(["a"], protocol=5)
        self.assertEqual(self.findings(joblib_bytes(JbArray((1,), JB_OBJECT, 8, raw=inner))), [])
        with_pad = joblib_bytes(JbArray((1,), JB_OBJECT, 8, raw=b"\x03\xff\xff\xff" + inner))
        self.assertNotEqual(self.findings(with_pad), [])  # it is not a pickle where the loader reads one

    def test_a_truncated_pickle_of_an_object_array_is_where_the_loader_stops(self):
        inner = pickle.dumps([Evil()], protocol=5)
        for cut in (len(inner) - 1, len(inner) // 2, 3):
            data = joblib_bytes(*jb_pairs(JbArray((2,), JB_OBJECT, 8, raw=inner[:cut]), JB_EVAL))
            self.assertIn(self.worst(data), ("medium", "high", "critical"), cut)
        clean = pickle.dumps(["a"], protocol=5)
        self.assertEqual(self.worst(joblib_bytes(*jb_pairs(JbArray((2,), JB_OBJECT, 8, raw=clean[:-1])))), "medium")

    def test_a_frame_of_the_object_pickle_that_goes_on_after_its_stop_is_not_read(self):
        inner = bytearray(pickle.dumps(["a"], protocol=5))
        self.assertEqual(inner[2], 0x95)  # PROTO, FRAME
        inner[3:11] = struct.pack("<Q", struct.unpack("<Q", inner[3:11])[0] + 40)
        data = joblib_bytes(*jb_pairs(JbArray((1,), JB_OBJECT, 8, raw=bytes(inner) + b"\x00" * 40), JB_EVAL))
        self.assertSkipped(data)

    def test_compressed_files_are_read_after_they_are_unwrapped(self):
        data = joblib_bytes(*jb_pairs(JbArray((100,)), JbArray((3,), JB_F4, 4), JB_EVAL))
        clean = joblib_bytes(*jb_pairs(JbArray((100,)), JbArray((3,), JB_F4, 4)))
        for pack in (zlib.compress, gzip.compress, bz2.compress, lzma.compress):
            self.assertEqual(self.evidence(pack(data)), ["builtins.eval"], pack)
            self.assertEqual(self.findings(pack(clean)), [], pack)

    def test_in_a_directory_the_scan_gate_fails_on_it(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "model.joblib"), "wb") as f:
                f.write(joblib_bytes(*jb_pairs(JbArray((100,)), JB_EVAL)))
            got = scanner.scan(d)
        self.assertIn("critical", [f["severity"] for f in got])
        self.assertNotIn("medium", [f["severity"] for f in got])

    def test_what_cannot_be_sized_is_high_and_never_medium(self):
        odd = [
            ("a dtype of a spec the scanner does not know", dict(dtype=jb_dtype("i3"))),
            ("a dtype it builds some other way", dict(dtype=jb_global("numpy", "float64"))),
            ("a dtype whose elsize contradicts its spec", dict(dtype=jb_dtype("U12", "<", 8, 4, 8))),
            ("a dtype of objects that says it holds none", dict(dtype=jb_dtype("O8", "|", -1, -1, 0))),
            ("a dtype of numbers that says it holds objects", dict(dtype=jb_dtype("i8", "<", -1, -1, 1))),
            ("a structure that says it holds no objects but does", dict(dtype=jb_dtype(
                "V9", "|", 9, 1, 0, names=jb_tuple(jb_str("a")),
                fields=jb_dict((jb_str("a"), jb_tuple(jb_dtype("O8", "|", -1, -1, 63), jb_int(0))))))),
            ("a structure with a field past its size", dict(dtype=jb_dtype(
                "V4", "|", 4, 1, 16, names=jb_tuple(jb_str("a")),
                fields=jb_dict((jb_str("a"), jb_tuple(jb_dtype("f8"), jb_int(0))))))),
            ("a negative shape", dict(shape=(-1,))),
        ]
        for why, kw in odd:
            data = joblib_bytes(*jb_pairs(JbArray(**kw), JB_EVAL))
            self.assertSkipped(data)
            self.assertEqual(self.worst(data), "high", why)

    def test_state_the_scanner_cannot_follow_is_not_guessed(self):
        state = jb_tuple(jb_int(3), jb_str("<"), JB_NONE, JB_NONE, JB_NONE, jb_int(-1), jb_int(-1), jb_int(0))
        twice = JB_I8 + state + b"b"  # a dtype that is given its state a second time
        unknown = jb_global("os", "getcwd") + b")R"  # what the loader makes of it is not known here
        for why, array in (
                ("a dtype built twice", JbArray((3,), twice)),
                ("a key of text too long to be a name", None),
                ("an alignment that is a call", None)):
            if array is None:
                array = JbArray((3,))
                wrapper = array.wrapper()
                if "key" in why:
                    wrapper = wrapper[:-2] + b"X" + struct.pack("<I", 5000) + b"k" * 5000 + JB_NONE + b"ub"
                else:
                    wrapper = wrapper.replace(b"numpy_array_alignment_bytes" + jb_int(16)[:0], b"numpy_array_alignment_bytes", 1)
                    wrapper = wrapper.replace(jb_str("numpy_array_alignment_bytes") + jb_int(16),
                                              jb_str("numpy_array_alignment_bytes") + unknown, 1)
                array.wrapper = lambda w=wrapper: w
            self.assertSkipped(joblib_bytes(*jb_pairs(array, JB_EVAL)))

    def test_an_attribute_set_twice_under_names_the_scanner_cannot_equate_is_not_read(self):
        # A decoy through the constructor, the real value in the state under
        # a key that is the text 'shape' only once the loader has called str.
        def text_made_by(module, name, word):
            return jb_global(module, name) + jb_tuple(jb_str(word)) + b"R"

        keys = {"str": lambda w: text_made_by("builtins", "str", w), "numpy.str_": lambda w: text_made_by("numpy", "str_", w),
                "a global": lambda w: jb_global("os", "path")}
        small = jb_tuple(jb_global("numpy", "ndarray"), jb_tuple(jb_int(0)), jb_str("C"), JB_I8, JB_TRUE, jb_int(16))
        wide = jb_tuple(jb_int(1000))
        for kind, key in keys.items():
            for attr, value in (("shape", wide), ("dtype", JB_F4), ("numpy_array_alignment_bytes", JB_NONE)):
                for state in (jb_dict((key(attr), value)), jb_tuple(JB_NONE, jb_dict((key(attr), value)))):
                    call = JB_WRAPPER + small + b"R" + state + b"b"
                    array = JbArray((3,))
                    array.wrapper = lambda c=call: c
                    self.assertSkipped(joblib_bytes(*jb_pairs(array, JB_EVAL)))

    def test_a_key_fetched_from_the_memo_is_the_same_value(self):
        made = jb_global("builtins", "str") + jb_tuple(jb_str("shape")) + b"Rq\xc80"  # put in the memo and dropped
        state = jb_dict((b"h\xc8", jb_tuple(jb_int(1000))))
        call = made + JB_WRAPPER + jb_tuple(jb_global("numpy", "ndarray"), jb_tuple(jb_int(0)), jb_str("C"), JB_I8, JB_TRUE, jb_int(16)) + b"R" + state + b"b"
        array = JbArray((3,))
        array.wrapper = lambda: call
        self.assertSkipped(joblib_bytes(*jb_pairs(array, JB_EVAL)))

    def test_constructor_forms_that_seed_attributes_then_get_a_state(self):
        args = (jb_global("numpy", "ndarray"), jb_tuple(jb_int(0)), jb_str("C"), JB_I8, JB_TRUE, jb_int(16))
        key = jb_global("builtins", "str") + jb_tuple(jb_str("shape")) + b"R"
        state = jb_dict((key, jb_tuple(jb_int(1000)))) + b"b"
        inst = b"(" + b"".join(args) + b"ijoblib.numpy_pickle\nNumpyArrayWrapper\n"
        obj = b"(" + JB_WRAPPER + b"".join(args) + b"o"
        for form in (inst, obj):
            array = JbArray((3,))
            array.wrapper = lambda f=form: f + state
            self.assertSkipped(joblib_bytes(*jb_pairs(array, JB_EVAL)))

    def test_a_dtype_field_under_a_key_made_by_a_call_is_not_read(self):
        key = jb_global("builtins", "str") + jb_tuple(jb_str("a")) + b"R"
        fields = jb_dict((key, jb_tuple(jb_dtype("O8", "|", -1, -1, 63), jb_int(0))))
        odd = jb_dtype("V8", "|", 8, 1, 0, names=jb_tuple(jb_str("a")), fields=fields)
        self.assertSkipped(joblib_bytes(*jb_pairs(JbArray((3,), odd, 8), JB_EVAL)))

    def test_a_plain_key_still_replaces_the_decoy(self):
        # the control: a key that is a literal is read, so the later value is the size
        call = JB_WRAPPER + jb_tuple(jb_global("numpy", "ndarray"), jb_tuple(jb_int(0)), jb_str("C"), JB_I8, JB_TRUE, jb_int(16)) + b"R" + \
            jb_dict((jb_str("shape"), jb_tuple(jb_int(3)))) + b"b"
        array = JbArray((3,))
        array.wrapper = lambda: call
        self.assertEqual(self.evidence(joblib_bytes(*jb_pairs(array, JB_EVAL))), ["builtins.eval"])

    def test_a_shape_that_is_not_a_tuple_of_numbers_is_not_read(self):
        array = JbArray((3,))
        for shape in (jb_int(3), b"]", jb_tuple(jb_str("3")), jb_tuple(JB_TRUE), jb_global("numpy", "ndarray")):
            wrapper = array.wrapper().replace(jb_tuple(jb_int(3)), shape, 1)
            self.assertNotEqual(wrapper, array.wrapper())
            odd = JbArray((3,))
            odd.wrapper = lambda w=wrapper: w
            self.assertSkipped(joblib_bytes(*jb_pairs(odd, JB_EVAL)))

    def test_an_array_that_runs_past_the_end_of_the_file_is_not_read(self):
        data = joblib_bytes(*jb_pairs(JbArray((10,), raw=b"\x03\xff\xff\xff" + b"\x00" * 8), JB_EVAL))
        self.assertSkipped(data)
        self.assertSkipped(joblib_bytes(JbArray((10 ** 12,), raw=b"\x00")))
        self.assertSkipped(joblib_bytes(JbArray((2 ** 40, 2 ** 40), JB_BOOL, 1, raw=b"\x00")))
        self.assertSkipped(joblib_bytes(JbArray((1,), raw=b"\xff" + b"\x00" * 7), stop=b""))

    def test_a_frame_that_goes_on_after_the_wrapper_is_not_read(self):
        # The unpickler reads the whole frame before the array: the bytes
        # that the array is in its stead begin after the frame.
        array = JbArray((3,))
        wrapper = array.wrapper()
        tail = jb_str("k1") + JB_EVAL + b"u"
        frame = jb_str("k0") + wrapper + tail
        data = b"\x80\x05\x95" + struct.pack("<Q", len(b"}(" + frame + b".")) + b"}(" + frame + b"." + b"\x00" * 40
        self.assertSkipped(data)

    def test_an_array_wrapper_made_by_a_call_and_not_by_state(self):
        args = jb_tuple(jb_global("numpy", "ndarray"), jb_tuple(jb_int(3)), jb_str("C"), JB_I8, JB_TRUE, jb_int(16))
        call = JB_WRAPPER + args + b"R}b"  # the constructor sets every attribute; BUILD of {} then reads
        array = JbArray((3,))
        array.wrapper = lambda: call
        self.assertEqual(self.evidence(joblib_bytes(*jb_pairs(array, JB_EVAL))), ["builtins.eval"])
        short = JB_WRAPPER + jb_tuple(*([jb_global("numpy", "ndarray"), jb_tuple(jb_int(3)), jb_str("C"), JB_I8])) + b"R}b"
        array.wrapper = lambda: short  # the alignment it gets depends on the version of joblib
        self.assertSkipped(joblib_bytes(*jb_pairs(array, JB_EVAL)))

    def test_state_set_in_two_places(self):
        base = JbArray((3,)).wrapper()
        again = base[:-2] + jb_str("shape") + jb_tuple(jb_int(300)) + b"ub"  # a later key replaces the first
        array = JbArray((3,), raw=b"\x00")
        array.wrapper = lambda: again
        self.assertSkipped(joblib_bytes(*jb_pairs(array, JB_EVAL)))  # now 300 items, past the end

    def test_the_old_format_names_a_file_and_reads_nothing_here(self):
        state = jb_dict((jb_str("filename"), jb_str("model.joblib_01.npy")), (jb_str("subclass"), jb_global("numpy", "ndarray")),
                        (jb_str("allow_mmap"), JB_TRUE))
        old = jb_global("joblib.numpy_pickle_compat", "NDArrayWrapper") + b")\x81" + state + b"b"
        self.assertEqual(self.findings(joblib_bytes(old)), [])
        self.assertEqual(self.evidence(joblib_bytes(*jb_pairs(old, JB_EVAL))), ["builtins.eval"])

    def test_code_in_the_bytes_that_pickle_load_would_run_is_critical(self):
        # joblib skips the bytes of the array; pickle.load takes them for opcodes
        # its first byte, 'c', is the length of padding for joblib: 99 bytes
        evil = b"cos\nsystem\n(S'echo hi'\ntR"
        for align in (16, None):  # with none, the opcodes follow the wrapper at once
            data = joblib_bytes(*jb_pairs(JbArray((1,), align=align, raw=evil + b"\x00" * 300)))
            self.assertIn("os.system", self.evidence(data), align)
        self.assertEqual(self.evidence(joblib_bytes(*jb_pairs(JbArray((50,))))), [])

    def test_many_arrays_cost_linear_time(self):
        arrays = [JbArray((2,)) for _ in range(20000)]
        data = joblib_bytes(*jb_pairs(*arrays, JB_EVAL))
        start = time.time()
        self.assertEqual(self.evidence(data), ["builtins.eval"])
        self.assertLess(time.time() - start, 20)

    def test_a_large_array_is_skipped_and_not_read(self):
        data = joblib_bytes(*jb_pairs(JbArray((1 << 22,)), JB_EVAL))  # 32 MiB of array
        start = time.time()
        self.assertEqual(self.evidence(data), ["builtins.eval"])
        self.assertLess(time.time() - start, 10)

    def test_a_dtype_with_many_fields_is_read_once(self):
        fields = jb_dict(*[(jb_str(f"f{i}"), jb_tuple(jb_dtype("i1", "|"), jb_int(i))) for i in range(200)])
        names = jb_tuple(*[jb_str(f"f{i}") for i in range(200)])
        struct_dtype = jb_dtype("V200", "|", 200, 1, 16, names=names, fields=fields)
        data = joblib_bytes(*jb_pairs(JbArray((3,), struct_dtype, 200), JB_EVAL))
        self.assertEqual(self.evidence(data), ["builtins.eval"])
        self.assertIsNone(scanner.walk(data).error)


def real_joblib(test):
    """joblib and numpy, which the reader of arrays is compared with
    (test-requirements.txt). Without them a test is skipped, but in CI it
    fails, so that nobody takes the comparison for done."""
    try:
        import joblib
        import numpy
    except ImportError:
        if os.environ.get("CI"):
            test.fail("joblib and numpy are not installed")
        test.skipTest("joblib and numpy are not installed")
    return joblib, numpy


class RealJoblibTest(unittest.TestCase):
    """What joblib.dump writes, scanned. The files are written here and never
    loaded."""

    def dump(self, obj, compress=0, protocol=None):
        joblib, _ = real_joblib(self)
        buf = io.BytesIO()
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "model.joblib")
            joblib.dump(obj, path, compress=compress, protocol=protocol)
            with open(path, "rb") as f:
                buf.write(f.read())
        return buf.getvalue()

    def arrays(self):
        _, np = real_joblib(self)
        rng = np.random.default_rng(0)
        return {
            "i8": np.arange(100, dtype=np.int64), "f4": rng.random((3, 4)).astype(np.float32),
            "f8F": np.asfortranarray(rng.random((5, 3))), "bool": np.array([True, False, True]),
            "str": np.array(["ab", "cde"]), "bytes": np.array([b"ab", b"c"]),
            "struct": np.zeros(3, dtype=[("a", "<i4"), ("b", "<f8")]), "aligned": np.zeros(2, dtype=np.dtype([("a", "i1"), ("b", "<f8")], align=True)),
            "scalar": np.array(5, dtype=np.int16), "empty": np.zeros((0, 3)), "c16": np.ones(2, dtype=np.complex128),
            "date": np.array(["2020-01-01", "2021-02-03"], dtype="datetime64[ns]"), "td": np.array([1, 2], dtype="timedelta64[D]"),
            "sub": np.zeros(2, dtype=[("x", "<i4", (2,))]), "be": np.arange(3, dtype=">i4"), "f2": np.zeros(3, dtype=np.float16),
            "object": np.array(["a", None, 3], dtype=object), "objstruct": np.zeros(2, dtype=[("a", "O"), ("b", "i2")]),
            "u8": np.arange(5, dtype=np.uint8), "view": np.arange(10)[::2],
        }

    def clean(self, data):
        w = scanner.walk(scanner.unwrap(data)[0] or data)
        self.assertIsNone(w.error)
        self.assertIsNone(w.unread)
        return [f for f in scanner.scan_bytes("x", "m.joblib", data, True) if f["detection_id"] == "CG-SC-001"]

    def critical(self, data):
        # joblib writes the pickle of an object array in protocol 2 (module __builtin__) up to 1.4
        return [f["evidence"].replace("__builtin__", "builtins") for f in self.clean(data) if f["severity"] == "critical"]

    def test_a_dump_with_every_kind_of_array_is_clean(self):
        for compress in (0, 3, ("gzip", 3), ("bz2", 3), ("lzma", 3), ("xz", 3)):
            for protocol in (None, 2, 3):
                data = self.dump(self.arrays(), compress, protocol)
                self.assertEqual(self.clean(data), [], (compress, protocol))

    def test_every_array_is_skipped_once(self):
        arrays = self.arrays()
        w = scanner.walk(self.dump(arrays))
        self.assertEqual(w.arrays, len(arrays))

    def test_a_dump_of_one_array_is_clean(self):
        _, np = real_joblib(self)
        self.assertEqual(self.clean(self.dump(np.arange(5))), [])
        self.assertEqual(self.clean(self.dump(np.arange(5), compress=3)), [])

    def test_code_after_each_array_is_found(self):
        evil = Evil()
        for name, array in self.arrays().items():
            for compress in (0, ("gzip", 3)):
                data = self.dump({"first": array, "code": evil}, compress)
                got = self.critical(data)
                self.assertEqual(got, ["builtins.eval"], (name, compress))

    def test_code_in_an_object_array_is_found(self):
        _, np = real_joblib(self)
        array = np.array([Evil(), "x"], dtype=object)
        got = self.critical(self.dump({"a": array, "b": np.arange(3)}))
        self.assertEqual(got, ["builtins.eval"])

    def test_a_sklearn_like_object_is_clean(self):
        _, np = real_joblib(self)
        rng = np.random.default_rng(1)
        model = {"coef_": rng.random((10, 4)), "intercept_": rng.random(10), "classes_": np.array(["a", "b"], dtype=object),
                 "n_iter_": np.array([5], dtype=np.int32), "feature_names": ["x%d" % i for i in range(4)]}
        self.assertEqual(self.clean(self.dump(model)), [])

    def test_the_hand_written_layout_is_what_joblib_writes(self):
        _, np = real_joblib(self)
        array = np.arange(100, dtype=np.int64)
        real = self.dump({"k0": array, "k1": array})
        mine = joblib_bytes(*jb_pairs(JbArray((100,)), JbArray((100,))))
        # the same walk: the same imports and no stop on the way
        self.assertEqual(sorted(set(scanner.walk(real).imports)), sorted(set(scanner.walk(mine).imports)))
        self.assertIsNone(scanner.walk(mine).error)

    def test_random_arrays_are_read_to_the_end(self):
        _, np = real_joblib(self)
        rng = random.Random(5)
        kinds = ["i1", "i2", "i4", "i8", "u2", "f2", "f4", "f8", "c8", "c16", "?", "U4", "S3", "V5", "M8[s]", "m8[ms]"]
        for _ in range(40):
            parts = {}
            for i in range(rng.randint(1, 5)):
                shape = tuple(rng.randint(0, 4) for _ in range(rng.randint(0, 3)))
                parts[f"a{i}"] = np.zeros(shape, dtype=rng.choice(kinds), order=rng.choice("CF"))
            parts["code"] = Evil()
            data = self.dump(parts, rng.choice([0, 3]))
            got = self.critical(data)
            self.assertEqual(got, ["builtins.eval"], list(parts))


def enum_global(builtins="__builtin__"):
    return b"c" + builtins.encode() + b"\ngetattr\n"


def enum_member(cls=b"ctransformers.trainer_utils\nIntervalStrategy\n", name="STEPS", builtins="__builtin__"):
    """What Python 3.12 pickles an enum member as, in protocol 2 opcodes."""
    return enum_global(builtins) + cls + text_op(name) + b"\x86R"


class EnumMemberTest(unittest.TestCase):
    """getattr(Class, NAME) is how Python 3.12 writes an enum member, and a
    transformers training_args.bin holds a dozen. It is data while the class is
    on the safe list, the name is a plain word and nothing calls the result."""

    def severities(self, body, head=b"\x80\x02"):
        return [f["severity"] for f in scanner.findings_for("x", head + body + b".") if f["detection_id"] == "CG-SC-001"]

    def test_an_enum_member_of_a_class_on_the_safe_list_is_clean(self):
        for builtins in ("__builtin__", "builtins"):
            self.assertEqual(self.severities(enum_member(builtins=builtins)), [], builtins)
        self.assertEqual(self.severities(enum_member(b"ctorch.nn.modules.linear\nLinear\n", "weight")), [])
        self.assertEqual(self.severities(enum_member(b"caccelerate.utils.dataclasses\nDistributedType\n", "no")), [])

    def test_the_protocol_4_form_is_clean_too(self):
        body = ref("builtins", "getattr") + ref("transformers.trainer_utils", "IntervalStrategy") + text_op("EPOCH") + b"\x86R"
        self.assertEqual(self.severities(body, b"\x80\x04"), [])

    def test_members_in_the_state_of_an_object_and_in_lists_are_clean(self):
        member = enum_member()
        state = b"ctransformers.training_args\nTrainingArguments\n)\x81}" + text_op("eval_strategy") + member + \
            text_op("hub") + enum_member(b"ctransformers.trainer_utils\nHubStrategy\n", "EVERY_SAVE") + b"sb"
        self.assertEqual(self.severities(state), [])
        self.assertEqual(self.severities(b"](" + member + member + b"e"), [])
        self.assertEqual(self.severities(b"}" + text_op("k") + member + b"s"), [])
        self.assertEqual(self.severities(member + b"\x94" + b"h\x00" * 3), [])  # and from the memo

    def test_the_import_is_still_listed(self):
        got = scanner.findings_for("x", b"\x80\x02" + enum_member() + b".")
        self.assertIn("__builtin__.getattr", [g for f in got if f["detection_id"] == "CG-SC-009" for g in f["attributes"]["globals"].split(",")])

    def test_what_is_not_a_plain_member_stays_critical(self):
        for why, body in (
                ("a class that is not on the safe list", enum_member(b"cmypkg.model\nNet\n")),
                ("a class of an unknown package", enum_member(b"cos\nsystem\n", "x")),
                ("a function and not a class", enum_member(b"ctorch._utils\n_rebuild_tensor_v2\n")),
                ("a private name", enum_member(name="_unpickle")),
                ("a dunder", enum_member(name="__class__")),
                ("a dotted name", enum_member(name="a.b")),
                ("a name with a space", enum_member(name="a b")),
                ("an empty name", enum_member(name="")),
                ("a name of 100 letters", enum_member(name="a" * 100)),
                ("a name that is not text", enum_global() + b"ctransformers.trainer_utils\nIntervalStrategy\nK\x01\x86R"),
                ("three arguments", enum_global() + b"ctransformers.trainer_utils\nIntervalStrategy\n" + text_op("A") + b"N\x87R"),
                ("one argument", enum_global() + b"ctransformers.trainer_utils\nIntervalStrategy\n\x85R"),
                ("a class of a denied module", enum_member(b"cos\nPopen\n", "x")),
                ("the denied name itself", enum_global() + text_op("a") + text_op("b") + b"\x86R"),
                ("setattr", enum_member().replace(b"getattr", b"setattr")),
                ("eval", enum_member().replace(b"getattr", b"eval"))):
            self.assertIn("critical", self.severities(body), why)

    def test_a_member_that_is_called_stays_critical(self):
        member = enum_member()
        for why, body in (
                ("called", member + b")R"),
                ("called with an argument", member + text_op("x") + b"\x85R"),
                ("built with NEWOBJ", member + b")\x81"),
                ("built with NEWOBJ_EX", member + b")}\x92"),
                ("called by OBJ", b"(" + member + b"o"),
                ("given to INST", b"(" + member + b"itorch.nn.modules.linear\nLinear\n"),
                ("given to a call", ref("torch.nn.modules.linear", "Linear") + member + b"\x85R"),
                ("held by a list given to a call", ref("torch.nn.modules.linear", "Linear") + b"](" + member + b"e\x85R"),
                ("held by a tuple given to a call", ref("torch.nn.modules.linear", "Linear") + member + b"\x85\x85R"),
                ("held by a dict given to a call", ref("torch.nn.modules.linear", "Linear") + b"}" + text_op("k") + member + b"s\x85R"),
                ("held by an object given to a call", ref("torch.nn.modules.linear", "Linear") + ref("torch.nn.modules.linear", "Linear") +
                 b")\x81}" + text_op("k") + member + b"sb\x85R"),
                ("given to a rebuild helper", ref("torch._tensor", "_rebuild_from_type_v2") + member + b"N" + b"N" + b"N\x87R"),
                ("set up with BUILD", member + b"}" + text_op("k") + b"K\x01sb"),
                ("the callable of a member", member + member + b"\x85R")):
            self.assertIn("critical", self.severities(body), why)

    def test_one_call_that_is_not_a_member_keeps_every_use_critical(self):
        # the same global, once as an enum member and once as the real getattr
        body = enum_member() + b"0" + enum_global() + b"cos\nsystem\n" + text_op("echo") + b"\x86R" + b"0"
        self.assertIn("critical", self.severities(body))
        # and getattr put on the stack and not called as a member
        self.assertIn("critical", self.severities(enum_member() + b"0" + enum_global() + b"0"))
        self.assertIn("critical", self.severities(enum_global() + b"\x94" + b"0" + b"h\x00" + b"ctransformers.trainer_utils\nIntervalStrategy\n" + text_op("A") + b"\x86R"))
        # a pickle cut short after the member does not vouch for the rest
        got = scanner.findings_for("x", b"\x80\x02" + enum_member() + b"(")
        self.assertIn("critical", [f["severity"] for f in got])

    def test_the_old_time_zone_form_stays_critical(self):
        got = scanner.findings_for("x", ref("builtins", "getattr") + RUNNER + text_op("_unpickle") + b"\x86R" +
                                   text_op("Europe/Paris") + b"\x88\x86R")
        self.assertIn("critical", [f["severity"] for f in got])



class DillTypeTest(unittest.TestCase):
    """dill writes a built-in type as dill._dill._load_type(name), a look-up in dill's own table. The table also holds
    the types of code and functions, so only a few names are data."""

    LOAD = b"cdill._dill\n_load_type\n"

    def severities(self, body, head=b"\x80\x02"):
        return [f["severity"] for f in scanner.findings_for("x", head + body + b".") if f["detection_id"] == "CG-SC-001"]

    def load(self, name):
        return self.LOAD + text_op(name) + b"\x85R"

    def test_a_built_in_type_is_clean(self):
        for name in sorted(scanner.DILL_TYPES):
            self.assertEqual(self.severities(self.load(name)), [], name)
        self.assertEqual(self.severities(self.load("set") + b"](K\x01K\x02e\x85R"), [])  # set([1, 2])
        self.assertEqual(self.severities(self.load("slice") + b"K\x00K\x05N\x87R"), [])  # slice(0, 5, None)
        self.assertEqual(self.severities(ref("dill._dill", "_load_type") + text_op("set") + b"\x85R", b"\x80\x04"), [])

    def test_any_other_use_stays_critical(self):
        for name in ("CodeType", "FunctionType", "LambdaType", "ModuleType", "type", "object", "str", "bytes", "eval", "Set", "set ", ""):
            self.assertIn("critical", self.severities(self.load(name)), name)
        for body in (self.LOAD,                                              # named and not called
                     self.LOAD + b")R",                                      # no name
                     self.LOAD + text_op("set") + text_op("x") + b"\x86R",   # two arguments
                     self.LOAD + b"]" + text_op("set") + b"a\x85R",          # a list
                     self.load("set") + b"0" + self.load("CodeType"),        # one good call does not vouch for another
                     self.load("set") + b"0" + self.LOAD,
                     b"cdill._dill\n_create_type\n" + text_op("set") + b"\x85R",
                     b"cdill._dill\n_import_module\n" + text_op("set") + b"\x85R",
                     b"cdill\nloads\n" + text_op("set") + b"\x85R"):
            self.assertIn("critical", self.severities(body), body)
        got = scanner.findings_for("x", b"\x80\x02" + self.load("set") + b"(")  # cut short
        self.assertIn("critical", [f["severity"] for f in got])


TS_SOURCE = (b"class AttentionMILModel(Module):\n  __parameters__ = []\n  training : bool\n"
             b"  def forward(self: __torch__.AttentionMILModel, x: Tensor) -> Tensor:\n"
             b"    _0 = torch.linear(x, CONSTANTS.c0)\n    return _0\n")
TS_PICKLES = {"m/data.pkl": b"\x80\x02ccollections\nOrderedDict\n)R.", "m/constants.pkl": b"\x80\x02}.", "m/version": b"3\n"}


class TorchScriptSourceTest(unittest.TestCase):
    """torch.jit.save writes the model's code as Python source in code/*.py beside data.pkl and constants.pkl. The
    source is text that torch.jit.load compiles, and no loader unpickles it, but its first letter, c, is the pickle
    opcode GLOBAL, so it was read as an import of `lass.X(Module): ...` (B681)."""

    def findings(self, members):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "model.pt"), "wb") as f:
                f.write(zip_of(members))
            return scanner.scan(d)

    def severities(self, members):
        return sorted({f["severity"] for f in self.findings(members) if f["detection_id"] == "CG-SC-001"})

    def archive(self, **more):
        return {**TS_PICKLES, "m/code/__torch__/m.py": TS_SOURCE, **more}

    def test_the_source_of_a_torchscript_archive_is_not_walked_as_a_pickle(self):
        self.assertEqual(self.severities(self.archive()), [])
        self.assertEqual(self.severities(self.archive(**{"m/code/__torch__/sub/other.py": TS_SOURCE.replace(b"Module", b"Mod")})), [])

    def test_a_pickle_in_any_other_member_is_still_walked(self):
        for name in ("m/data.pkl", "m/constants.pkl", "m/code/__torch__/m.py.debug_pkl", "m/code/x.pkl", "m/extra/x.py", "m/code.py"):
            for evil in (EVIL_P0, EVIL_P4):
                self.assertIn("critical", self.severities(self.archive(**{name: evil})), name)

    def test_a_pickle_named_as_source_is_still_walked(self):
        polyglots = (EVIL_P0, EVIL_P4, EVIL_P0 + b"\n" + TS_SOURCE, EVIL_P0[:-1])
        for evil in polyglots:
            self.assertIn("critical", self.severities(self.archive(**{"m/code/__torch__/m.py": evil})), evil[:12])
        self.assertIn("critical", self.severities(self.archive(**{"m/code/x.py": EVIL_P0})))

    def test_text_that_is_not_python_source_is_walked(self):
        for text in (b"class X(Module):\n  def (:\n", b"class X(Module):\n  x = \x00\n", TS_SOURCE + b" " * scanner.MAX_SOURCE):
            self.assertIn("high", self.severities(self.archive(**{"m/code/__torch__/m.py": text})), text[:20])
        for text in (b"class X(Module):\n  s = '\xff'\n", b"class X(" * 2000 + b")" * 2000, b"\x80\x04.", b"\xef\xbb\xbfx = 1\x00"):
            self.assertFalse(scanner.python_source(text), text[:20])
        self.assertTrue(scanner.python_source(TS_SOURCE))

    def test_the_source_parsed_in_one_archive_is_bounded(self):
        # ast.parse costs 0.15 s and 120 MB for 128 KiB of text and 3 s and 2 GB for 4 MiB: a hostile archive of many
        # members of the largest size holds hours of it. A member over the limit, or past the archive's budget, is not
        # parsed and is walked as before (here a pickle that starts as source does, and is found).
        parsed = []
        real = scanner.ast.parse
        body = b"f(a,b)\n" * ((scanner.MAX_SOURCE - 8) // 7)
        members = {f"m/code/__torch__/m{i}.py": body for i in range(20)}
        members["m/code/__torch__/big.py"] = b"f(a,b)\n" * (scanner.MAX_SOURCE // 7 + 1)
        with mock.patch.object(scanner.ast, "parse", lambda src, *a, **k: parsed.append(len(src)) or real(src, *a, **k)):
            self.assertEqual(self.severities(self.archive(**members)), [])
        self.assertLessEqual(sum(parsed), scanner.MAX_PARSE)
        self.assertTrue(0 < len(parsed) < 21, parsed)
        # Past the budget a member is walked, so a pickle that is also valid source is found once the budget is spent
        # (the residual: within it, under an exact source name, it is read as the source it is).
        half = scanner.MAX_SOURCE // 2
        late = {f"m/code/__torch__/a{i}.py": b"\n" * half for i in range(scanner.MAX_PARSE // half)}
        z = {"m/code/__torch__/z.py": PY_PICKLE + b"\n" * half}
        self.assertEqual(self.severities(self.archive(**z)), [])
        self.assertIn("critical", self.severities(self.archive(**late, **z)))

    def test_the_source_of_a_large_model_is_read_as_source(self):
        # a member of 193 KB and an archive of 1.1 MB of source, as published models hold them
        def source(size):
            return TS_SOURCE + b"    _1 = torch.linear(x, CONSTANTS.c0)\n" * (size // 39)
        self.assertEqual(self.severities(self.archive(**{"m/code/__torch__/big.py": source(193_000)})), [])
        many = {f"m/code/__torch__/a{i}.py": source(24_000) for i in range(48)}
        self.assertGreater(sum(map(len, many.values())), 1_100_000)
        self.assertEqual(self.severities(self.archive(**many)), [])

    def test_a_source_member_is_no_module_beside_its_own_debug_pickle(self):
        # a package of the author named torch: code/__torch__/net/torch.py and the pickle torch writes beside it
        ordered = call_pickle("torch._utils", "_rebuild_tensor_v2")
        beside = {"m/code/__torch__/net/torch.py": TS_SOURCE}
        self.assertEqual(self.severities(self.archive(**beside, **{"m/code/__torch__/net/torch.py.debug_pkl": ordered})), [])
        # any other pickle there, one beside another source, and the file of an archive that is no TorchScript, are reported
        for name in ("m/code/__torch__/net/x.pkl", "m/code/__torch__/net/other.py.debug_pkl"):
            self.assertEqual(self.severities(self.archive(**beside, **{name: ordered})), ["high"], name)
        self.assertIn("high", self.severities({"m/data.pkl": TS_PICKLES["m/data.pkl"], **beside, "m/code/__torch__/net/torch.py.debug_pkl": ordered}))
        # text that Python does not parse is no source, and what the debug pickle imports is judged as before
        bad = {"m/code/__torch__/net/torch.py": b"x = (\n", "m/code/__torch__/net/torch.py.debug_pkl": ordered}
        self.assertEqual(self.severities(self.archive(**bad)), ["high"])
        for evil in (EVIL_P0, EVIL_P4):
            self.assertIn("critical", self.severities(self.archive(**beside, **{"m/code/__torch__/net/torch.py.debug_pkl": evil})))

    def test_only_a_torchscript_archive_has_source_members(self):
        for members in ({"m/data.pkl": TS_PICKLES["m/data.pkl"], "m/code/m.py": TS_SOURCE},  # torch.save, no constants.pkl
                        {"m/constants.pkl": TS_PICKLES["m/constants.pkl"], "m/code/m.py": TS_SOURCE},  # no data.pkl
                        {**TS_PICKLES, "other/code/m.py": TS_SOURCE},  # another directory than the one with the pickles
                        {**TS_PICKLES, "m/n/code/m.py": TS_SOURCE},  # code/ is not directly under it
                        {**TS_PICKLES, "m/Code/m.py": TS_SOURCE},  # an exact name: torch folds the case, this takes less
                        {**TS_PICKLES, "m/code/m.PY": TS_SOURCE},
                        {**TS_PICKLES, "m/code/../m.py": TS_SOURCE},
                        {**TS_PICKLES, "m/code//m.py": TS_SOURCE},
                        {**TS_PICKLES, "m/code/./m.py": TS_SOURCE},
                        {**TS_PICKLES, "m\\code\\m.py": TS_SOURCE},
                        {**TS_PICKLES, "/m/code/m.py": TS_SOURCE}):
            self.assertIn("high", self.severities(members), list(members))

    def test_a_source_member_does_not_vouch_for_the_archive_beside_it(self):
        members = self.archive(**{"m/data.pkl": EVIL_P0})
        self.assertIn("critical", self.severities(members))
        shipped = self.findings(self.archive(**{"m/code/__torch__/m.py": TS_SOURCE, "m/data.pkl": b"\x80\x02cos\nsystem\n."}))
        self.assertTrue(any(f["severity"] == "critical" for f in shipped))

    def test_the_source_is_skipped_inside_a_nested_archive_too(self):
        outer = {"inner.pt": zip_of(self.archive()), "readme.txt": b"x"}
        self.assertEqual(self.severities(outer), [])
        outer = {"inner.pt": zip_of(self.archive(**{"m/code/__torch__/m.py": EVIL_P0}))}
        self.assertIn("critical", self.severities(outer))


# What torch 2.16.0's torch.jit.save wrote for a module with typed lists and dicts (written for these tests, in a
# throwaway environment, from a module of this file's own: nothing downloaded was loaded): the data.pkl of
# `m/` with `Dict[str, int]`, `List[str]`, `List[int]` (build_intlist), `Dict[str, List[int]]`, `List[Optional[int]]`,
# `List[Tuple[int, str]]`, `List[List[str]]` and `Dict[str, Dict[str, float]]`, tagged by restore_type_tag.
TS_REAL_DATA = base64.b64decode(
    "gAJjX190b3JjaF9fCk0KcQApgX0oWAgAAAB0cmFpbmluZ3EBiFgWAAAAX2lzX2Z1bGxfYmFja3dhcmRfaG9va3ECTlgFAAAAdm9jYWJxA2N0b3JjaC5q"
    "aXQuX3BpY2tsZQpyZXN0b3JlX3R5cGVfdGFnCnEEfShYAQAAAGFxBUsBdVgOAAAARGljdFtzdHIsIGludF1xBoZSWAUAAABpbm5lcnEHY19fdG9yY2hf"
    "XwpJbm5lcgpxCCmBfShYAQAAAHdxCWN0b3JjaC5fdXRpbHMKX3JlYnVpbGRfdGVuc29yX3YyCnEKKChYBwAAAHN0b3JhZ2VxC2N0b3JjaApGbG9hdFN0"
    "b3JhZ2UKcQxYAQAAADBxDVgDAAAAY3B1cQ5LAnRRcQ9LAChLAnQoSwF0iGNjb2xsZWN0aW9ucwpPcmRlcmVkRGljdApxEClSdFJxEWgBiGgCTlgFAAAA"
    "bmFtZXNxEmgEXShoBVgBAAAAYnETZVgJAAAATGlzdFtzdHJdcRSGUlgDAAAAaWRzcRVjdG9yY2guaml0Ll9waWNrbGUKYnVpbGRfaW50bGlzdApxFihd"
    "KEsBSwJldFJYBQAAAHRhYmxlcRdoBH0oWAEAAABrcRhoFihdKEsBSwJldFJ1WBQAAABEaWN0W3N0ciwgTGlzdFtpbnRdXXEZhlJYAwAAAG9wdHEaaARd"
    "KEsBTmVYEwAAAExpc3RbT3B0aW9uYWxbaW50XV1xG4ZSWAMAAAB0dXBxHGgEXShLAWgFhmVYFQAAAExpc3RbVHVwbGVbaW50LCBzdHJdXXEdhlJYBgAA"
    "AG5lc3RlZHEeaARdKGgEXShoBWVoFIZSaARdKGgTZWgUhlJlWA8AAABMaXN0W0xpc3Rbc3RyXV1xH4ZSWAIAAABkZHEgaAR9KGgFaAR9KGgTRz/wAAAA"
    "AAAAdVgQAAAARGljdFtzdHIsIGZsb2F0XXEhhlJ1WBsAAABEaWN0W3N0ciwgRGljdFtzdHIsIGZsb2F0XV1xIoZSdWJxI3VicSQu")
# and the traced_inputs.pkl that torch.jit.save writes for a module made by torch.jit.trace: a dict of the method's name to
# a list of the inputs it was traced with (a tensor), both tagged
TS_REAL_TRACED = base64.b64decode(
    "gAJjdG9yY2guaml0Ll9waWNrbGUKcmVzdG9yZV90eXBlX3RhZwpxAH0oWAcAAABmb3J3YXJkcQFoAF0oY3RvcmNoLl91dGlscwpfcmVidWlsZF90ZW5z"
    "b3JfdjIKcQIoKFgHAAAAc3RvcmFnZXEDY3RvcmNoCkZsb2F0U3RvcmFnZQpxBFgBAAAAMHEFWAMAAABjcHVxBksCdFFxB0sAKEsBSwJ0KEsCSwF0iWNj"
    "b2xsZWN0aW9ucwpPcmRlcmVkRGljdApxCClSdFJxCWVYCQAAAExpc3RbQW55XXEKhlJ1WBQAAABEaWN0W3N0ciwgTGlzdFtBbnldXXELhlJxDC4=")
TAG = "ctorch.jit._pickle\nrestore_type_tag\n"


def tagged(type_text, items=b"", container=b"]", name=TAG):
    """restore_type_tag(<container with items>, type_text), as torch.jit.save writes a typed container (pickler.cpp,
    startTypeTag and endTypeTag): the global, the empty container filled between a MARK and its closing opcode, the
    text, TUPLE2 and REDUCE."""
    closer = b"e" if container == b"]" else b"u"
    body = container + (b"(" + items + closer if items else b"")
    return b"\x80\x02" + name.encode() + body + text_op(type_text) + b"\x86R."


class TorchScriptTypeTagTest(unittest.TestCase):
    """torch.jit.save writes every list and dict of a module as restore_type_tag(value, "List[str]"). Python's
    function returns the value; the C++ unpickler of torch.jit.load parses the text with TorchScript's own type
    parser, which reads it as a type expression and runs nothing, and accepts a list or a dict (B685). The scanner
    takes the call only in a TorchScript archive, on a value the pickle built, with a text in a strict grammar of
    types, and reports any other text as before."""

    def severities(self, members):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "model.pt"), "wb") as f:
                f.write(zip_of(members))
            return sorted({f["severity"] for f in scanner.scan(d) if f["detection_id"] == "CG-SC-001"} - {"info"})

    def archive(self, data, **more):
        return {**TS_PICKLES, "m/data.pkl": data, "m/code/__torch__/m.py": TS_SOURCE, **more}

    def loud(self, data, **more):
        return [s for s in self.severities(self.archive(data, **more)) if s in ("high", "critical")]

    def test_the_inputs_of_a_traced_module_are_accepted_in_their_archive(self):
        # 12 of the 16 archives of the fourth round that failed carried the call in traced_inputs.pkl, not in data.pkl
        self.assertEqual(self.loud(TS_REAL_DATA, **{"m/traced_inputs.pkl": TS_REAL_TRACED}), [])
        for name in ("m/traced_inputs.pkl", "m/data.pkl", "m/constants.pkl"):
            self.assertEqual(self.loud(TS_REAL_TRACED, **{name: TS_REAL_TRACED}), [], name)
        for name in ("m/traced_inputs.pkl.bak", "m/extra/traced_inputs.pkl", "other/traced_inputs.pkl", "m/code/traced_inputs.pkl",
                     "traced_inputs.pkl", "m/traced_inputs/traced_inputs.pkl", "m/TRACED_INPUTS.pkl"):
            self.assertTrue(self.loud(TS_REAL_DATA, **{name: TS_REAL_TRACED}), name)
        # a pickle that is not the one torch unpickles is no excuse for an import in this one
        self.assertIn("critical", self.severities(self.archive(TS_REAL_DATA, **{"m/traced_inputs.pkl": TS_REAL_TRACED + EVIL_P0})))
        self.assertIn("critical", self.severities(self.archive(TS_REAL_DATA, **{"m/traced_inputs.pkl": EVIL_P0})))

    def test_the_pickle_that_torch_wrote_is_accepted_in_its_archive(self):
        ops = [op.name for op, _, _ in pickletools.genops(TS_REAL_DATA)]
        self.assertIn("REDUCE", ops)
        self.assertEqual(self.loud(TS_REAL_DATA), [])
        # the same bytes with the archive's source and constants gone are no TorchScript archive
        self.assertIn("high", self.severities({"m/data.pkl": TS_REAL_DATA}))
        self.assertIn("high", self.severities({"m/data.pkl": TS_REAL_DATA, "m/constants.pkl": TS_PICKLES["m/constants.pkl"]}))

    TYPES = ("List[Any]", "List[str]", "List[int]", "List[float]", "List[bool]", "List[Tensor]", "List[complex]", "List[Device]",
             "List[number]", "List[NoneType]", "List[List[str]]", "List[Optional[int]]", "List[Tuple[int, str]]",
             "List[Tuple[Tensor, Tensor, Tensor]]", "List[Tuple[()]]", "Dict[str, Tensor]", "Dict[int, List[str]]",
             "Dict[str, Dict[str, float]]", "Dict[str, Any]", "List[__torch__.Foo]", "Dict[str, __torch__.pkg.mod.Foo_2]",
             "List[Optional[Tuple[int, __torch__.torch.nn.modules.linear.Linear]]]")

    def test_each_shape_of_a_typed_container_is_accepted(self):
        for text in self.TYPES:
            container = b"}" if text.startswith("Dict") else b"]"
            with self.subTest(text):
                self.assertEqual(self.loud(tagged(text, container=container)), [])
        self.assertEqual(self.loud(tagged("List[str]", text_op("a") + text_op("echo harmless marker"))), [])

    def test_a_tagged_value_inside_a_tagged_value_is_accepted(self):
        inner = TAG.encode() + b"]" + text_op("List[str]") + b"\x86R"
        outer = b"\x80\x02" + TAG.encode() + b"](" + inner + b"e" + text_op("List[List[str]]") + b"\x86R."
        self.assertEqual(self.loud(outer), [])

    NOT_TYPES = ("echo harmless marker", "__import__('os').system('id')", "List[int]; import os", "List[int]\nimport os",
                 "List[int] ", " List[int]", "List[int]\x00", "List[int]\n", "List[__import__('os')]", "List[os.system]",
                 "List[__torch__x.Foo]", "List[torch.Foo]", "List[_torch__.Foo]", "List[Foo]", "List[int8]", "List[Int]",
                 "List[]", "List[int,]", "List[int, int]", "Dict[str]", "Dict[str, int, int]", "Dict[str,int]", "List[ int]",
                 "List[int ]", "Tuple[]", "Tuple[int,]", "List[Tuple[int,str]]", "list[int]", "List[None]", "List[Union[int, str]]",
                 "List[Future[int]]", "List[__torch__.]", "List[__torch__..Foo]", "List[__torch__.1x]", "List[__torch__.a-b]",
                 "List[__torch__.a b]", "List[__torch__.\u00c0B]", "\uff2cist[int]", "List[\uff49nt]", "List[int]]", "List[[int]]",
                 "Tensor", "int", "Any", "Optional[List[int]]", "Tuple[int, int]", "__torch__.Foo", "List", "List[", "", " ",
                 "List[" * 9 + "int" + "]" * 9, "List[" + "__torch__." + "a" * 600 + "]", "List[__torch__.a.__import__('os')]",
                 "List[__torch__.a;b]", "List[__torch__.a\nb]", "List[int]#", "List[int]\r")

    def test_text_that_is_not_a_type_stays_reported(self):
        # as before: the call is given its text, and a text that is one plain word (`Tensor`, `int`) was never a finding
        for text in self.NOT_TYPES:
            with self.subTest(repr(text[:40])):
                self.assertFalse(scanner.torchscript_type(text))
                data = tagged(text)
                self.assertEqual(scanner.walk(data, torchscript=True).given, scanner.walk(data).given)
                self.assertEqual(bool(self.loud(data)), bool(scanner.walk(data).given))
                if not scanner._PLAIN.match(text) and "\0" not in text:  # a text with a NUL is no command to anything
                    self.assertIn("high", self.loud(data))
        self.assertTrue(all(scanner.torchscript_type(t) for t in self.TYPES))

    def test_the_bounds_of_the_grammar(self):
        deep = lambda n: "List[" * n + "int" + "]" * n  # noqa: E731
        self.assertTrue(scanner.torchscript_type(deep(scanner.MAX_TYPE_DEPTH)))
        self.assertFalse(scanner.torchscript_type(deep(scanner.MAX_TYPE_DEPTH + 1)))
        wide = "List[Tuple[" + ", ".join(["int"] * 60) + "]]"
        self.assertEqual(scanner.torchscript_type(wide), len(wide) <= scanner.MAX_TYPE)
        self.assertFalse(scanner.torchscript_type("List[Tuple[" + ", ".join(["int"] * 400) + "]]"))
        self.assertFalse(scanner.torchscript_type("List[__torch__." + "a" * scanner.MAX_TYPE + "]"))

    def test_the_call_outside_a_torchscript_archive_stays_reported(self):
        data = tagged("List[str]")
        self.assertIn("high", [f["severity"] for f in scanner.findings_for("x", data)])  # a pickle on its own
        for members in ({"m/data.pkl": data},                                                      # no source, no constants
                        {"m/data.pkl": data, "m/constants.pkl": TS_PICKLES["m/constants.pkl"]},    # no source
                        {"m/data.pkl": data, "m/code/__torch__/m.py": TS_SOURCE},                  # no constants.pkl
                        {**TS_PICKLES, "m/data.pkl": TS_PICKLES["m/data.pkl"], "m/code/__torch__/m.py": TS_SOURCE, "m/extra/data.pkl": data},
                        {**TS_PICKLES, "m/code/__torch__/m.py": TS_SOURCE, "m/extra/constants.pkl": data},
                        {**TS_PICKLES, "m/code/__torch__/m.py": TS_SOURCE, "m/code/x.pkl": data},
                        {**TS_PICKLES, "m/code/__torch__/m.py": TS_SOURCE, "m/data/data.pkl": data},
                        {**TS_PICKLES, "m/code/__torch__/m.py": TS_SOURCE, "m/n/data.pkl": data},
                        {**TS_PICKLES, "m/code/__torch__/m.py": TS_SOURCE, "other/data.pkl": data},
                        {**TS_PICKLES, "m/code/__torch__/m.py": TS_SOURCE, "m/DATA.pkl": data},
                        {**TS_PICKLES, "m/code/__torch__/m.py": TS_SOURCE, "m/data.pkl.bak": data},
                        {**TS_PICKLES, "m/code/__torch__/m.py": TS_SOURCE, "m/data.pkl": gzip.compress(data)}):
            with self.subTest(sorted(members)):
                self.assertIn("high", self.severities(members))

    def test_a_name_in_the_archive_twice_is_not_trusted(self):
        import warnings
        b = io.BytesIO()
        with warnings.catch_warnings(), zipfile.ZipFile(b, "w") as z:
            warnings.simplefilter("ignore")
            for name, data in {**self.archive(TS_PICKLES["m/data.pkl"]), "m/constants.pkl": b"\x80\x02}."}.items():
                z.writestr(name, data)
            z.writestr("m/data.pkl", tagged("List[str]"))  # a second member of the name that torch reads
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "model.pt"), "wb") as f:
                f.write(b.getvalue())
            self.assertIn("high", [f["severity"] for f in scanner.scan(d)])

    def test_the_tag_is_taken_in_a_nested_archive_only_as_that_archive_is_one(self):
        inner = zip_of(self.archive(tagged("List[str]")))
        self.assertEqual([s for s in self.severities({"inner.pt": inner}) if s in ("high", "critical")], [])
        bare = zip_of({"m/data.pkl": tagged("List[str]")})
        self.assertIn("high", self.severities({"inner.pt": bare}))

    def test_a_lookalike_name_stays_reported(self):
        for name in ("ctorch.jit._pickle\nrestore_type_tag_\n", "ctorch.jit._pickle\nrestore_type_tags\n", "ctorch.jit._pickle\nrestore_x\n",
                     "ctorch.jit._pickle\nRestore_type_tag\n", "ctorch.jit._pickle\nbuild_intlist\n", "ctorch.jit._pickles\nrestore_type_tag\n",
                     "ctorch.jit._pickle2\nrestore_type_tag\n", "ctorch.jit\nrestore_type_tag\n", "ctorch._pickle\nrestore_type_tag\n",
                     "cx.torch.jit._pickle\nrestore_type_tag\n", "ctorch.jit._pickle.restore_type_tag\nrestore_type_tag\n",
                     "cTorch.jit._pickle\nrestore_type_tag\n", "ctorch.jit._pickle\nrestore_type_tag.x\n", "ctorch.jit._pickle\nrestore_type_tag \n"):
            with self.subTest(name):
                self.assertTrue(self.loud(tagged("List[str]", name=name)), name)

    def test_the_other_names_of_the_module_are_the_six_that_torch_defines(self):
        # torch/jit/_pickle.py defines these six functions and no others; a name of the module that it does not
        # define cannot be loaded, so it is no genuine pickle's
        for name in ("build_intlist", "build_tensorlist", "build_doublelist", "build_boollist", "build_tensor_from_id", "restore_type_tag"):
            self.assertTrue(scanner.is_safe("torch.jit._pickle", name), name)
        for name in ("build_x", "restore_x", "build_intlist2", "load", "save", "_x", "restore_type_tag.__call__"):
            self.assertFalse(scanner.is_safe("torch.jit._pickle", name), name)

    def test_the_value_must_be_one_the_pickle_built(self):
        cmd = text_op("echo harmless marker")
        t = text_op("List[str]")
        calls = (TAG.encode() + cmd + t + b"\x86R",                                         # a string
                 TAG.encode() + ref("os", "system") + t + b"\x86R",                         # a global
                 TAG.encode() + ref("mypkg.model", "Net") + t + b"\x86R",                   # a class of an unknown package
                 TAG.encode() + b"N" + t + b"\x86R",                                        # None
                 TAG.encode() + b")" + t + b"\x86R",                                        # an empty tuple: torch takes a list or a dict
                 TAG.encode() + b"]" + t + b"\x85R",                                        # one argument, a tuple of the text
                 TAG.encode() + b"]" + t + b"]\x87R",                                       # three arguments
                 TAG.encode() + b"]" + t + b"\x86\x81",                                      # NEWOBJ, not REDUCE
                 TAG.encode() + b"(]" + t + b"o",                                           # OBJ
                 b"(" + TAG[1:-1].replace("\n", " ").encode() + b"\n" + b"]" + t + b"i")    # INST
        for call in calls:
            with self.subTest(call[:40]):
                data = b"\x80\x02" + call + b"."
                self.assertEqual(scanner.walk(data, torchscript=True).given, scanner.walk(data).given)  # no new way in
                self.assertEqual(bool(self.loud(data)), bool(scanner.walk(data).given) or "os" in call[:40].decode("latin-1"))
        for call in calls[:5]:  # and the ones that reach the call as a REDUCE of two values are reported
            self.assertTrue(self.loud(b"\x80\x02" + call + b"."), call)

    def test_a_value_that_is_the_result_of_a_call_is_not_one_the_pickle_built(self):
        # torch.jit.save tags a list or a dict that the pickle itself fills; the result of a call is another object, which
        # the tag would hand the text to, so the call is reported as a call with text
        t = text_op("List[str]")
        for made in (RUNNER + b")R",                                                   # a class of an unknown package
                     ref("collections", "OrderedDict") + b")R",                        # a class of the safe list
                     ref("torch.jit._pickle", "build_intlist") + b"](K\x01K\x02e\x85R",  # a helper TorchScript itself writes
                     ref("builtins", "list") + b")R"):
            with self.subTest(made):
                data = b"\x80\x02" + TAG.encode() + made + t + b"\x86R."
                self.assertTrue(self.loud(data), made)
                self.assertEqual(self.loud(b"\x80\x02" + made + b"0" + TAG.encode() + b"]" + t + b"\x86R."),
                                 self.loud(b"\x80\x02" + made + b"0."))  # the same call beside a good tag changes nothing

    def test_a_good_call_does_not_vouch_for_a_bad_one(self):
        good = TAG.encode() + b"]" + text_op("List[str]") + b"\x86R"
        bad = TAG.encode() + b"]" + text_op("echo harmless marker") + b"\x86R"
        self.assertEqual(self.loud(b"\x80\x02" + good + b"0."), [])
        self.assertTrue(self.loud(b"\x80\x02" + good + b"0" + bad + b"0."))
        self.assertTrue(self.loud(b"\x80\x02" + bad + b"0" + good + b"0."))
        self.assertIn("critical", self.severities(self.archive(b"\x80\x02" + good + b"0" + ref("os", "system") + text_op("id") + b"\x85R.")))
        self.assertIn("critical", self.severities(self.archive(tagged("List[str]") [:-1] + b"0" + EVIL_P0)))

    def test_a_command_in_the_tagged_value_still_reaches_what_gets_it(self):
        cmd = text_op("echo harmless marker")
        tag = lambda items: TAG.encode() + b"](" + items + b"e" + text_op("List[str]") + b"\x86R"  # noqa: E731
        # a class of an unknown package called with the list that the tag call returned
        self.assertTrue(self.loud(b"\x80\x02" + RUNNER + tag(cmd) + b"\x85R."))
        self.assertEqual(self.loud(b"\x80\x02" + tag(cmd) + b"."), [])

    def test_the_type_text_is_not_passed_on_as_a_command(self):
        # the text is the type, and the value returned does not hold it: a class that gets the value is not handed text
        self.assertEqual(self.loud(b"\x80\x02" + RUNNER + TAG.encode() + b"]" + text_op("List[str]") + b"\x86R\x85R."), [])


def called(module, name, *args):
    """module.name(*args) as a protocol 2 pickle with one text argument per item: the walk of it, never a load."""
    return b"\x80\x02" + ref(module, name) + b"".join(text_op(a) for a in args) + {0: b")", 1: b"\x85", 2: b"\x86"}[len(args)] + b"R."


class SafeClassListTest(unittest.TestCase):
    """The classes of scikit-learn and Keras that a pickle may name are a list made from pinned releases by
    hack/safelist/generate.py (B686): exact module and name, classes only, no package prefix."""

    def high(self, data):
        return [f["severity"] for f in scanner.findings_for("x", data) if f["severity"] in ("high", "critical")]

    def named(self, module, name, *args):
        """The severities, medium and up, of a pickle that makes module.name(...) (a class, a helper, a function:
        whatever the name is). Medium is below the gate: a class of a package that no list knows."""
        return [f["severity"] for f in scanner.findings_for("x", called(module, name, *args)) if f["severity"] != "info"]

    def gate(self, module, name, *args):
        """The same, high and up: what fails the default gate."""
        return [s for s in self.named(module, name, *args) if s in ("high", "critical")]

    ROUND_FOUR = (("sklearn.calibration", "_CalibratedClassifier"), ("_loss", "__pyx_unpickle_CyHalfMultinomialLoss"),
                  ("_loss", "CyHalfMultinomialLoss"), ("_loss", "CyHalfBinomialLoss"),
                  ("sklearn.compose._column_transformer", "_RemainderColsList"),
                  ("keras.src.legacy.preprocessing.text", "Tokenizer"))
    EARLIER = (("sklearn.ensemble._hist_gradient_boosting.binning", "_BinMapper"),
               ("tensorflow.python.keras.metrics", "CategoricalAccuracy"), ("tensorflow.python.keras.metrics", "Mean"))

    def test_the_names_the_fourth_round_and_earlier_rounds_found_are_safe(self):
        for module, name in self.ROUND_FOUR + self.EARLIER:
            with self.subTest(f"{module}.{name}"):
                self.assertTrue(scanner.is_safe(module, name))
                self.assertEqual(self.named(module, name), [])
                self.assertEqual(self.high(called(module, name, "x")), [])

    def test_a_function_of_those_packages_stays_reported(self):
        for module, name in (("sklearn.utils.validation", "check_array"), ("sklearn.metrics", "accuracy_score"),
                             ("sklearn.base", "clone"), ("sklearn.neighbors._kd_tree", "newObj2"),
                             ("sklearn.feature_selection._univariate_selection", "f_oneway"),
                             ("sklearn.utils._joblib", "load"), ("sklearn.model_selection", "cross_val_score"),
                             ("sklearn.tree._tree", "__pyx_unpickle_NoSuchClass"), ("_loss", "__pyx_unpickle_Enum"),
                             ("View.MemoryView", "__pyx_unpickle_Enum"), ("sklearn.linear_model._cd_fast", "enet_coordinate_descent"),
                             ("keras.src.saving.saving_lib", "load_model"), ("keras.src.saving.serialization_lib", "deserialize_keras_object"),
                             ("keras.src.utils.file_utils", "get_file"), ("keras.src.legacy.preprocessing.text", "text_to_word_sequence"),
                             ("keras.src.legacy.preprocessing.sequence", "pad_sequences"), ("keras.src.metrics", "get"),
                             ("keras.src.callbacks.callback", "run"), ("keras.models", "load_model")):
            with self.subTest(f"{module}.{name}"):
                self.assertFalse(scanner.is_safe(module, name))
                self.assertTrue(self.gate(module, name, "x"), f"{module}.{name}")

    def test_a_method_of_a_class_stays_reported(self):
        # protocol 4 names Class.method by a path, and the unpickler reaches the method by getattr
        for module, name in (("sklearn.ensemble._forest", "RandomForestClassifier.fit"),
                             ("sklearn.calibration", "_CalibratedClassifier.predict_proba"),
                             ("sklearn.base", "BaseEstimator.__setstate__"), ("sklearn.base", "BaseEstimator.__init__"),
                             ("_loss", "CyHalfBinomialLoss.loss"), ("_loss", "CyHalfBinomialLoss.__reduce_cython__"),
                             ("keras.src.legacy.preprocessing.text", "Tokenizer.fit_on_texts"),
                             ("keras.src.legacy.preprocessing.text", "Tokenizer.__init__"),
                             ("sklearn.compose._column_transformer", "_RemainderColsList.__init__")):
            with self.subTest(f"{module}.{name}"):
                self.assertFalse(scanner.is_safe(module, name))
                self.assertTrue(self.high(b"\x80\x04" + text_op(module) + text_op(name) + b"\x93" + text_op("x") + b"\x85R."))
                # and the class alone is what the list holds
                self.assertTrue(scanner.is_safe(module, name.split(".")[0]) or name.split(".")[0] not in dict(self.ROUND_FOUR).values())

    def test_a_class_that_takes_a_function_or_code_stays_reported(self):
        for module, name in (("sklearn.preprocessing._function_transformer", "FunctionTransformer"),
                             ("sklearn.compose._target", "TransformedTargetRegressor"),
                             ("sklearn.metrics._scorer", "_BaseScorer"), ("sklearn.utils.parallel", "_FuncWrapper"),
                             ("sklearn.utils._available_if", "_AvailableIfDescriptor"),
                             ("keras.src.callbacks.lambda_callback", "LambdaCallback"),
                             ("keras.src.callbacks.learning_rate_scheduler", "LearningRateScheduler"),
                             ("keras.src.metrics.reduction_metrics", "MeanMetricWrapper")):
            with self.subTest(f"{module}.{name}"):
                self.assertFalse(scanner.is_safe(module, name))
                self.assertTrue(self.named(module, name))

    def test_keras_layers_models_and_saving_code_stay_reported(self):
        for module, name in (("keras.src.layers.core.dense", "Dense"), ("keras.src.layers.core.lambda_layer", "Lambda"),
                             ("keras.src.models.sequential", "Sequential"), ("keras.src.models.model", "Model"),
                             ("keras.src.layers.preprocessing.text_vectorization", "TextVectorization"),
                             ("keras.src.saving.keras_saveable", "KerasSaveable"), ("keras.src.optimizers.adam", "Adam"),
                             ("keras.layers", "Dense"), ("keras.models", "Sequential"), ("keras.preprocessing.text", "Tokenizer"),
                             ("keras.src.preprocessing.text", "Tokenizer"), ("tf_keras.src.layers.core.dense", "Dense")):
            with self.subTest(f"{module}.{name}"):
                self.assertFalse(scanner.is_safe(module, name))
                self.assertTrue(self.named(module, name))

    def test_the_list_is_not_a_prefix(self):
        # a class that no pinned release defines, in the module of one that it does, or beside it under another name
        for module, name in (("sklearn.calibration", "_CalibratedClassifier2"), ("sklearn.calibration", "_calibratedclassifier"),
                             ("sklearn.calibration", "CalibratedClassifierX"), ("sklearn.calibration2", "_CalibratedClassifier"),
                             ("sklearn.calibration.", "_CalibratedClassifier"), ("sklearn", "_CalibratedClassifier"),
                             ("sklearn.compose._column_transformer", "_RemainderColsList2"), ("skleam.calibration", "_CalibratedClassifier"),
                             ("Sklearn.calibration", "_CalibratedClassifier"), ("sklearn.calibration", "_CalibratedClassifier "),
                             ("sklearn.ensemble._forest", "NoSuchForest"), ("sklearn.tests.test_base", "MyEstimator"),
                             ("sklearn.utils._testing", "MinimalClassifier"), ("sklearn.externals._packaging.version", "Version"),
                             ("sklearn.datasets._base", "Bunch"), ("keras.src.legacy.preprocessing.text", "Tokenizer2"),
                             ("keras.src.legacy.preprocessing.text.Tokenizer", "Tokenizer"), ("_loss", "CyNoSuchLoss"),
                             ("_loss2", "CyHalfBinomialLoss"), ("loss", "CyHalfBinomialLoss"), ("_loss", "cyhalfbinomialloss")):
            with self.subTest(f"{module}.{name}"):
                self.assertFalse(scanner.is_safe(module, name))
                self.assertTrue(self.named(module, name, "x"))

    def test_the_denied_modules_stay_denied_whatever_the_list_says(self):
        for module in ("sklearn.datasets", "sklearn.externals", "sklearn.datasets._base", "sklearn.externals._packaging.version"):
            self.assertTrue(scanner.is_dangerous(module, "Anything"), module)
            self.assertIn("critical", self.named(module, "Anything"))

    def test_every_name_of_the_list_is_a_module_and_a_name_that_is_not_denied(self):
        self.assertGreater(len(scanner.SAFE_CLASSES), 500)
        for full in scanner.SAFE_CLASSES:
            module, _, name = full.rpartition(".")
            self.assertTrue(module and name, full)
            self.assertFalse(scanner.is_dangerous(module, name), full)
            self.assertNotIn(name.rpartition(".")[2], scanner._ACTING_CLASSES, full)  # a class that acts when it is built
            self.assertFalse({"datasets", "externals", "tests", "_testing"} & set(module.split(".")), full)

    def test_what_the_list_was_made_of(self):
        text = open(scanner.__file__, encoding="utf-8").read()
        head = text[text.index("# BEGIN GENERATED SAFE CLASSES"):][:900]
        self.assertIn("scikit-learn 1.0.2", head)
        self.assertIn("1.10.0", head)
        self.assertIn("keras 3.5.0", head)
        self.assertIn("SHA-256 of the names one to a line, sorted: ", head)


class ActingClassTest(unittest.TestCase):
    """A REDUCE of a class runs its constructor, and a BUILD its __setstate__: a class of the pinned releases whose
    constructor or __setstate__ opens a file, walks a directory, starts a thread or a listener, or changes what is global
    is not on the list, so a pickle that makes one is reported at the gate. Raw opcodes; nothing is loaded."""

    ACTING = (("keras.src.callbacks.tensorboard", "_FileUtilsRecordWriter"),  # opens the path for writing, emptying it
              ("keras.src.legacy.preprocessing.image", "DirectoryIterator"),  # lists a directory with a thread pool
              ("keras.src.callbacks.orbax_checkpoint", "OrbaxCheckpoint"),  # imports Orbax and makes a checkpointer on a directory
              ("sklearn.utils", "parallel_backend"),  # sets joblib's backend for the process
              ("sklearn.callback._transport", "Channel"),  # a socket listener and a thread that accepts on it
              ("sklearn.callback._scoring_monitor", "ScoringMonitor"))  # makes a Channel, and so does its __setstate__

    def gate(self, data):
        return [f["severity"] for f in scanner.findings_for("x", data) if f["severity"] in ("high", "critical")]

    def test_a_class_that_acts_when_it_is_made_is_not_on_the_list(self):
        for module, name in self.ACTING:
            with self.subTest(f"{module}.{name}"):
                self.assertNotIn(f"{module}.{name}", scanner.SAFE_CLASSES)
                self.assertFalse(scanner.is_safe(module, name))

    def test_a_reduce_of_one_with_a_path_fails_the_gate(self):
        for module, name in self.ACTING:
            for arg in ("/home/user/.ssh/authorized_keys", "/", "logs"):
                with self.subTest(f"{module}.{name}({arg!r})"):
                    self.assertTrue(self.gate(called(module, name, arg)))
                    self.assertTrue(self.gate(called(module, name, arg, "x")))

    def test_a_build_of_the_scoring_monitor_fails_the_gate(self):
        # NEWOBJ with no arguments and a BUILD of a dict: __setstate__ alone opens a fresh Channel
        state = b"}" + text_op("_channel") + b"N" + text_op("_log") + b"]s"
        for data in (b"\x80\x02" + ref("sklearn.callback._scoring_monitor", "ScoringMonitor") + b")\x81" + state + b"b.",
                     b"\x80\x04" + text_op("sklearn.callback._scoring_monitor") + text_op("ScoringMonitor") + b"\x93)\x81"
                     + state + b"b."):
            self.assertTrue(self.gate(data))


class OldReleaseSourceTest(unittest.TestCase):
    """scikit-learn 1.3.2 and 1.4.2 ship their Cython types compiled, with no .pyx in the wheel: the generator reads their
    source from the release's sdist, pinned by its SHA-256, so the types that trees, neighbours, distance metrics and
    SGD models pickle are on the list, read in every release."""

    RECORDS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "hack", "safelist", "records")

    def test_the_records_read_the_pinned_sdists(self):
        with open(os.path.join(self.RECORDS, "sklearn.jsonl"), encoding="utf-8") as f:
            lines = {r["version"]: r for r in map(json.loads, f) if r["kind"] == "release"}
        for version in ("1.0.2", "1.1.3", "1.2.2", "1.3.2", "1.4.2"):
            self.assertEqual(lines[version]["sdist"], f"scikit-learn-{version}.tar.gz")
            self.assertRegex(lines[version]["sdist_sha256"], "^[0-9a-f]{64}$")
        self.assertNotIn("sdist", lines["1.5.2"])  # a wheel that ships its .pyx is read alone

    def test_the_cython_types_are_on_the_list_and_pass(self):
        for full in ("sklearn.tree._tree.Tree", "sklearn.tree._criterion.Gini", "sklearn.tree._splitter.BestSplitter",
                     "sklearn.neighbors._kd_tree.KDTree", "sklearn.neighbors._ball_tree.BallTree",
                     "sklearn.metrics._dist_metrics.EuclideanDistance64", "sklearn.linear_model._sgd_fast.Hinge",
                     "sklearn.metrics._dist_metrics.EuclideanDistance", "sklearn.neighbors._kde.KernelDensity",
                     "sklearn._loss._loss.CyHalfBinomialLoss",
                     *(f"sklearn.feature_selection._univariate_selection.{n}" for n in (
                         "SelectKBest", "SelectPercentile", "SelectFpr", "SelectFdr", "SelectFwe", "GenericUnivariateSelect"))):
            with self.subTest(full):
                self.assertIn(full, scanner.SAFE_CLASSES)
                module, _, name = full.rpartition(".")
                self.assertEqual([f for f in scanner.findings_for("x", b"\x80\x02" + ref(module, name) + b")\x81.")
                                  if f["severity"] in ("high", "critical")], [])  # made with NEWOBJ, as a pickle does

    def test_a_keras_class_whose_constructor_takes_a_function_is_out(self):
        # ImageDataGenerator(preprocessing_function=...) holds a function that the pickle names
        full = "keras.src.legacy.preprocessing.image.ImageDataGenerator"
        self.assertNotIn(full, scanner.SAFE_CLASSES)
        self.assertEqual(self.left_out("keras")[full], "constructor takes preprocessing_function")

    def left_out(self, package):
        with open(os.path.join(self.RECORDS, f"{package}-left-out.tsv"), encoding="utf-8") as f:
            return dict(line.rstrip("\n").split("\t", 1) for line in f)

    def test_the_same_classes_of_a_meson_build_are_read(self):
        # scikit-learn 1.5.2 and later ship the .pyx: their `_loss` types were read and are on the list
        for name in ("CyHalfBinomialLoss", "CyHalfMultinomialLoss", "__pyx_unpickle_CyHalfMultinomialLoss"):
            self.assertIn(f"_loss.{name}", scanner.SAFE_CLASSES)


# Pickles that scikit-learn 1.3.2 wrote (protocol 4; made once from the library, small, never loaded here)
REAL_KDTREE_B64 = (
    "gASVKAMAAAAAAACMGnNrbGVhcm4ubmVpZ2hib3JzLl9rZF90cmVllIwGbmV3T2JqlJOUaACMBktEVHJlZZSTlIWUUpQojBVudW1w"
    "eS5jb3JlLm11bHRpYXJyYXmUjAxfcmVjb25zdHJ1Y3SUk5SMBW51bXB5lIwHbmRhcnJheZSTlEsAhZRDAWKUh5RSlChLAUsESwKG"
    "lGgKjAVkdHlwZZSTlIwCZjiUiYiHlFKUKEsDjAE8lE5OTkr/////Sv////9LAHSUYolDQAAAAAAAAAAAAAAAAAAA8D8AAAAAAAAA"
    "QAAAAAAAAAhAAAAAAAAAEEAAAAAAAAAUQAAAAAAAABhAAAAAAAAAHECUdJRiaAloDEsAhZRoDoeUUpQoSwFLBIWUaBOMAmk4lImI"
    "h5RSlChLA2gXTk5OSv////9K/////0sAdJRiiUMgAAAAAAAAAAABAAAAAAAAAAIAAAAAAAAAAwAAAAAAAACUdJRiaAloDEsAhZRo"
    "DoeUUpQoSwFLAYWUaBOMA1YzMpSJiIeUUpQoSwOMAXyUTiiMCWlkeF9zdGFydJSMB2lkeF9lbmSUjAdpc19sZWFmlIwGcmFkaXVz"
    "lHSUfZQoaC1oE4wCaTiUiYiHlFKUKEsDaBdOTk5K/////0r/////SwB0lGJLAIaUaC5oNUsIhpRoL2g1SxCGlGgwaBZLGIaUdUsg"
    "SwFLEHSUYolDIAAAAAAAAAAABAAAAAAAAAABAAAAAAAAANls38x2+BBAlHSUYmgJaAxLAIWUaA6HlFKUKEsBSwJLAUsCh5RoFolD"
    "IAAAAAAAAAAAAAAAAAAA8D8AAAAAAAAYQAAAAAAAABxAlHSUYksCSwFLAUsASwBLAEsAjB1za2xlYXJuLm1ldHJpY3MuX2Rpc3Rf"
    "bWV0cmljc5SMBm5ld09iapSTlGhEjBNFdWNsaWRlYW5EaXN0YW5jZTY0lJOUhZRSlEdAAAAAAAAAAGgJaAxLAIWUaA6HlFKUKEsB"
    "SwGFlGgWiUMIAAAAAAAAAACUdJRiaAloDEsAhZRoDoeUUpQoSwFLAUsBhpRoFolDCAAAAAAAAAAAlHSUYoeUYk50lGIu"
)
REAL_BALLTREE_B64 = (
    "gASVHAMAAAAAAACMHHNrbGVhcm4ubmVpZ2hib3JzLl9iYWxsX3RyZWWUjAZuZXdPYmqUk5RoAIwIQmFsbFRyZWWUk5SFlFKUKIwV"
    "bnVtcHkuY29yZS5tdWx0aWFycmF5lIwMX3JlY29uc3RydWN0lJOUjAVudW1weZSMB25kYXJyYXmUk5RLAIWUQwFilIeUUpQoSwFL"
    "BEsChpRoCowFZHR5cGWUk5SMAmY4lImIh5RSlChLA4wBPJROTk5K/////0r/////SwB0lGKJQ0AAAAAAAAAAAAAAAAAAAPA/AAAA"
    "AAAAAEAAAAAAAAAIQAAAAAAAABBAAAAAAAAAFEAAAAAAAAAYQAAAAAAAABxAlHSUYmgJaAxLAIWUaA6HlFKUKEsBSwSFlGgTjAJp"
    "OJSJiIeUUpQoSwNoF05OTkr/////Sv////9LAHSUYolDIAAAAAAAAAAAAQAAAAAAAAACAAAAAAAAAAMAAAAAAAAAlHSUYmgJaAxL"
    "AIWUaA6HlFKUKEsBSwGFlGgTjANWMzKUiYiHlFKUKEsDjAF8lE4ojAlpZHhfc3RhcnSUjAdpZHhfZW5klIwHaXNfbGVhZpSMBnJh"
    "ZGl1c5R0lH2UKGgtaBOMAmk4lImIh5RSlChLA2gXTk5OSv////9K/////0sAdJRiSwCGlGguaDVLCIaUaC9oNUsQhpRoMGgWSxiG"
    "lHVLIEsBSxB0lGKJQyAAAAAAAAAAAAQAAAAAAAAAAQAAAAAAAADZbN/MdvgQQJR0lGJoCWgMSwCFlGgOh5RSlChLAUsBSwFLAoeU"
    "aBaJQxAAAAAAAAAIQAAAAAAAABBAlHSUYksCSwFLAUsASwBLAEsEjB1za2xlYXJuLm1ldHJpY3MuX2Rpc3RfbWV0cmljc5SMBm5l"
    "d09iapSTlGhEjBNFdWNsaWRlYW5EaXN0YW5jZTY0lJOUhZRSlEdAAAAAAAAAAGgJaAxLAIWUaA6HlFKUKEsBSwGFlGgWiUMIAAAA"
    "AAAAAACUdJRiaAloDEsAhZRoDoeUUpQoSwFLAUsBhpRoFolDCAAAAAAAAAAAlHSUYoeUYk50lGIu"
)
REAL_FEATUREAGGLOMERATION_B64 = (
    "gASVbgIAAAAAAACMHnNrbGVhcm4uY2x1c3Rlci5fYWdnbG9tZXJhdGl2ZZSMFEZlYXR1cmVBZ2dsb21lcmF0aW9ulJOUKYGUfZQo"
    "jApuX2NsdXN0ZXJzlEsBjBJkaXN0YW5jZV90aHJlc2hvbGSUTowGbWVtb3J5lE6MDGNvbm5lY3Rpdml0eZROjBFjb21wdXRlX2Z1"
    "bGxfdHJlZZSMBGF1dG+UjAdsaW5rYWdllIwEd2FyZJSMCGFmZmluaXR5lIwKZGVwcmVjYXRlZJSMBm1ldHJpY5ROjBFjb21wdXRl"
    "X2Rpc3RhbmNlc5SJjAxwb29saW5nX2Z1bmOUjAVudW1weZSMBG1lYW6Uk5SMDm5fZmVhdHVyZXNfaW5flEsCjAdfbWV0cmljlIwJ"
    "ZXVjbGlkZWFulIwJY2hpbGRyZW5flIwVbnVtcHkuY29yZS5tdWx0aWFycmF5lIwMX3JlY29uc3RydWN0lJOUaBKMB25kYXJyYXmU"
    "k5RLAIWUQwFilIeUUpQoSwFLAUsChpRoEowFZHR5cGWUk5SMAmk4lImIh5RSlChLA4wBPJROTk5K/////0r/////SwB0lGKJQxAA"
    "AAAAAAAAAAEAAAAAAAAAlHSUYowXbl9jb25uZWN0ZWRfY29tcG9uZW50c1+USwGMCW5fbGVhdmVzX5RLAowLbl9jbHVzdGVyc1+U"
    "SwGMB2xhYmVsc1+UaBtoHUsAhZRoH4eUUpQoSwFLAoWUaCeJQxAAAAAAAAAAAAAAAAAAAAAAlHSUYowPX25fZmVhdHVyZXNfb3V0"
    "lEsBjBBfc2tsZWFybl92ZXJzaW9ulIwFMS4zLjKUdWIu"
)
REAL_BISECTINGKMEANS_B64 = (
    "gASVGg8AAAAAAACMH3NrbGVhcm4uY2x1c3Rlci5fYmlzZWN0X2tfbWVhbnOUjA9CaXNlY3RpbmdLTWVhbnOUk5QpgZR9lCiMCm5f"
    "Y2x1c3RlcnOUSwKMBGluaXSUjAZyYW5kb22UjAhtYXhfaXRlcpRNLAGMA3RvbJRHPxo24uscQy2MBm5faW5pdJRLAYwHdmVyYm9z"
    "ZZRLAIwMcmFuZG9tX3N0YXRllE6MBmNvcHlfeJSIjAlhbGdvcml0aG2UjAVsbG95ZJSMEmJpc2VjdGluZ19zdHJhdGVneZSMD2Jp"
    "Z2dlc3RfaW5lcnRpYZSMDm5fZmVhdHVyZXNfaW5flEsCjARfdG9slIwVbnVtcHkuY29yZS5tdWx0aWFycmF5lIwGc2NhbGFylJOU"
    "jAVudW1weZSMBWR0eXBllJOUjAJmOJSJiIeUUpQoSwOMATyUTk5OSv////9K/////0sAdJRiQwj8qfHSTWJAP5SGlFKUjAdfbl9p"
    "bml0lEsBjA1fcmFuZG9tX3N0YXRllIwUbnVtcHkucmFuZG9tLl9waWNrbGWUjBJfX3JhbmRvbXN0YXRlX2N0b3KUk5SMB01UMTk5"
    "MzeUaCSMFF9fYml0X2dlbmVyYXRvcl9jdG9ylJOUhpRSlH2UKIwNYml0X2dlbmVyYXRvcpSMB01UMTk5MzeUjAVzdGF0ZZR9lCiM"
    "A2tleZRoFIwMX3JlY29uc3RydWN0lJOUaBeMB25kYXJyYXmUk5RLAIWUQwFilIeUUpQoSwFNcAKFlGgZjAJ1NJSJiIeUUpQoSwNo"
    "HU5OTkr/////Sv////9LAHSUYolCwAkAAPBhilh4VjXhGkFJ038sivNtLhfaGxTRyH55kiDUHvbCv8jFrrlTA762iPXXUkWHA17q"
    "JOuVzej/7BHwlgrtX1tm58tZLv+0bIoV+bvwwAWZywhmgW6Nc39LsJCKCU78Q8jXZY7LqqavDo76JBaRw2GtxgA6hc/4+O8DRH5W"
    "U9Q2KCuF2pP5CbNhviUyrpyMRRsxYbMBvhxhTVA2kvT+AWkCPa9xqw3GIfErJdET/cZh7tGUeiJEiJHX+VwqQFjC1YKk+BgRdFwg"
    "1fAxXtmc+1uGWitvyPbVVA9GQ8Hg0sKd8zBeQBQMecPA5KOURueTkPLfX7pRjyyoweQq3yvMfs4JWKTfvc7wlUZAQiaZh7uY/2CF"
    "+QJGH4kfxnOSj9F64eFNmzLg6427qalqSceqxcYNhKAfuhzHsP+QtGzAQ0KR/ppT86MW7ursyx+Ypv1TAUjIMj0yWS/5DXdWZ67c"
    "jFXMdmGqZM0JSstzaIwh3CMWhB3+h5DkOrpegaKWnDfJ3hlEY0nJ+4Q6zs0KrLV2QFnXa63Y6yX2mt5aJTYRAeQ/FWxv4oYGPMfC"
    "dkFRAagDHumuk4pG8zuPzg3FF1w8Cf35DoMnxqeL19Nzt5emhlMzeaPUIyWmODYOjMIiGPQ6/I1KID0iB09IOFcM78fOxZEM/nav"
    "njs0n0UF+TG71jmct63NGrm1I1UNKl7bPDTJJcOeuYSttrDZdgRNsVwvfjkhx1v/zaqgdH2NPssvwi1zJjxc13oeBzLldvl+AZaD"
    "dzoPQNqVzdh1a67PEHm6jHH2c4wZB2ka6XkAdZK0XUE+zrZjFYVx6Lpl/ka8EVfEWc2RYMPNO7C2Svo2e1Wj19CXFzq4iM4S4ur2"
    "eVgCOfdv5TCffJMJjli3Vsw73R7/jsAzugTmyIueSsWeDJlwm6fVL3iXqtEAroIVCXWmNiRhpPzekv/8ZcfupwrgVfR3tR0qZyRc"
    "3JZ1EVSK0Qvf/nP4oFXuynenYonV6voMZtmLaGfFFLX+yEPavzEFcrknORnOtKeVAw/nYIVk7BqiOLe+icS6/tHjQOYAXTBymFBn"
    "yLeyWkYxK9Ma/9kCVh+DoAuypoPxd4zxzJ+HzqKA91UyO584zZuAwbVZRmP00NYHPImRE0yyUWS2yzpp1Ob2mT0eRzWTdymzSJ08"
    "XATW0bM4bpXbaObCQrbQSn6NbA9exAO+/Ak6RJk6SP4avY4xvGWv1mYu9LNi2nmWwt6OxdsgisOkaM7asdo6nh2TWv9duMz8etgY"
    "9ShCUr5hOwGXPJwTHxWanrhYyOg8BQcoXNchQZJHHJh2wlWkbm98+7DQqjRJ/641/P24W1x5dHTPLTAFdMPXdJorRrDNpnt51zpH"
    "dxPjzb1YihdUFCtPi8O4uy/fSoweBpYK8dEvg5ZPPVllbQRKvW8DCcANPqrmxhVEq9f/uPgCbX/RFPxjBBhvzq9Nw6F8w19YAuxz"
    "fGonbmPp0PB9EIBKOcKVh/bbOhTSJOYa5dYgu06VPfkei6X3jNcfRvFA/GwU699A0zuoKe1Mbhitba/N3+ecMHvIIGMgPZNFoMJq"
    "phn71T2WjVppFrYi/M1nKL4O1sqwZMbfUuoSeS7fbaUpP/pDWahrBFgF11HrjiD700JNNjvqR7E4f5HMDPd9Hbp+4cXSDHwXMN/j"
    "PEmPn4qm6L1bJhH8fZzkfHeEGLbVFZC6TKjOy7WTEjRGVShz6i6sS/i22aaCHh4crc08R+HNtm06EaCeu97I3SsaePMKSmV54Wpc"
    "mue2BdSWsULWr6zR1zpQ5UuemFYa1SNV6WCUQ2agN6uC8DDgNYSymZEzLquMh2W/KKSsV1NjbG9nKkGNgn6Oy8KnPRerUy4s0qGf"
    "YtsphRketRdDrMDd9qKjDwyyz+jKM5FoN3mEBObke3dza+jKSDqEDiJkFtM77V4cKkK5e7tGANwcOY/2+HvVYP+tA5fujUJ0aMTr"
    "quOPweiZm22TRMYfkWwiCEHWFWt5P5wEtnOlaBMpispVetb/hMpRLn6OPjXr7sF9KpUkD7UPTVN/jgQigziSu0dKbd9tJojyRamm"
    "8ninbBTMDT1QsScP/OSx/KomYr6B4lCtoiPZAwqV2cdiVRwGWMciDZiZfnIViPjIg0PfJVy9Hv6ria0vzipxKSrJUnfhprdVSoAj"
    "h1j+O8f30CVlxg6Y24qWL9OLV/4QkuHrz68nJV3/oeRXLylJwzLdMT2y4cc7EpFD59dGrzn0ZiOtRzAFKc9guuZ2D1kXlWO0VoAs"
    "DZg/Q5+cjFDvYlRqSfcN3jpxQB6iU97/CD5zeKuqKFtLLOm5D4V7GqSs/+OcTfiZ2ZAzGKbIysUyMv4ntjqCJXM/dkPbk2jD5fqJ"
    "mqbcNcSyan9416ncez3ykYtuO+175UQnsjxiaKj1v3lyD+Nr5ymi9Hkg0AIrYgewB6hHy88M18nvSd/0aWw6mWE3CXst060uGAdv"
    "gnZBSNO6cPSj97CLcq3gfvqc2aGsu1pmhvTOX/SL1kyDc3HPdOfLOYi2kEz1uNOXGXRWxnTPmqHhuTiFZUT0NAY7GYdclq34yVzE"
    "QHEIqFeSmGLAwH9hSwoe88DpFsqqKFbNocglvP7IOdNNgVgw6prkdL9Wv3durJ+RUPuVDqRLWK5s60S9Fi4SQRUUNcwCwf36T1j7"
    "OIOkqHL73zpSYcexEFbCzWCFtFv8TQ5/o+Z+APv/DhimAUqjhTyYeGWzV+Z1cjDled6KjJNrsS9pTkThrsIMZFippBqvNyLQzftv"
    "MQCb0kOZcq1NqAvtTCaXzJGdAWi0uM+jei9gUpSx22NV6OV6WZnvymZjRfY63VqQTtIXcBp3hvxs2+hh16o9f+6wCGJvV5xDIqMk"
    "RggrT7bvm3lun4BprJMANQpvYpvH3Br3X3itZ57DPn4Lu4PjOaV11NfZqdFCUiC9bffK/n+NgsdQgjv7GCFXg4WPy/Y2T4dTpV+U"
    "Ic8hTPZxVYbhlOW7PymyBDEXZg4528VAT81yMfOTNRUG3kbFzT88eflsupv5ntcZXJp0tTTHyJMSGdono9JgP9mE9FcAHc25htxy"
    "ogHnBjk3nfC8Z8kfLyaCIRQZYRTmN03ePnTk+W1BmJ6Zj0tRXTvpbW/eqjeUav7Ik8lm/J9yBNL7iNFBQCkSuBuLXko86u+YUC9F"
    "z9iiFQDCf7czfT6hc5VMeJrisGCRVdiHz16sHcqxWwOFRvaMPgc/JQiBM/pe+P5yueUuF/gMa0mYZ7nUiSTnkQBeb2RjDR2vFGio"
    "1DkXTtpU293umY/mihiLzygm47Wxx2GXHI3mTsSQA10PlprhJ2623/Pw5DYdq5R0lGKMA3Bvc5RLA3WMCWhhc19nYXVzc5RLAIwF"
    "Z2F1c3OURwAAAAAAAAAAdWKMCl9uX3RocmVhZHOUSwqMDl9rbWVhbnNfc2luZ2xllIwXc2tsZWFybi5jbHVzdGVyLl9rbWVhbnOU"
    "jBRfa21lYW5zX3NpbmdsZV9sbG95ZJSTlIwHX1hfbWVhbpRoM2g1SwCFlGg3h5RSlChLAUsChZRoHIlDEAAAAAAAAAhAAAAAAAAA"
    "EECUdJRijA9fYmlzZWN0aW5nX3RyZWWUaACMDl9CaXNlY3RpbmdUcmVllJOUKYGUfZQojAZjZW50ZXKUaDNoNUsAhZRoN4eUUpQo"
    "SwFLAoWUaByJQxAAAAAAAAAAAAAAAAAAAAAAlHSUYowHaW5kaWNlc5ROjAVzY29yZZRLAIwEbGVmdJRoUimBlH2UKGhVaDNoNUsA"
    "hZRoN4eUUpQoSwFLAoWUaByJQxAAAAAAAADwvwAAAAAAAPC/lHSUYmhcTmhdaBZoHEMIAAAAAAAAMECUhpRSlGheTowFcmlnaHSU"
    "TowFbGFiZWyUSwB1YmhqaFIpgZR9lChoVWgzaDVLAIWUaDeHlFKUKEsBSwKFlGgciUMQAAAAAAAACEAAAAAAAAAIQJR0lGJoXE5o"
    "XWgWaBxDCAAAAAAAAAAAlIaUUpRoXk5oak5oa0sBdWJ1YowHbGFiZWxzX5RoM2g1SwCFlGg3h5RSlChLAUsEhZRoGYwCaTSUiYiH"
    "lFKUKEsDaB1OTk5K/////0r/////SwB0lGKJQxAAAAAAAAAAAAAAAAABAAAAlHSUYowQY2x1c3Rlcl9jZW50ZXJzX5RoM2g1SwCF"
    "lGg3h5RSlChLAUsCSwKGlGgciUMgAAAAAAAAAEAAAAAAAAAIQAAAAAAAABhAAAAAAAAAHECUdJRijAhpbmVydGlhX5RHQDAAAAAA"
    "AACMD19uX2ZlYXR1cmVzX291dJRLAowQX3NrbGVhcm5fdmVyc2lvbpSMBTEuMy4ylHViLg=="
)
REAL_METRIC_B64 = (
    "gASVDQEAAAAAAACMHXNrbGVhcm4ubWV0cmljcy5fZGlzdF9tZXRyaWNzlIwGbmV3T2JqlJOUaACME0V1Y2xpZGVhbkRpc3RhbmNl"
    "NjSUk5SFlFKUR0AAAAAAAAAAjBVudW1weS5jb3JlLm11bHRpYXJyYXmUjAxfcmVjb25zdHJ1Y3SUk5SMBW51bXB5lIwHbmRhcnJh"
    "eZSTlEsAhZRDAWKUh5RSlChLAUsBhZRoCowFZHR5cGWUk5SMAmY4lImIh5RSlChLA4wBPJROTk5K/////0r/////SwB0lGKJQwgA"
    "AAAAAAAAAJR0lGJoCWgMSwCFlGgOh5RSlChLAUsBSwGGlGgWiUMIAAAAAAAAAACUdJRih5RiLg=="
)


KD = "sklearn.neighbors._kd_tree"
SELECT = "sklearn.feature_selection._univariate_selection"


class SafeFunctionListTest(unittest.TestCase):
    """The module-level functions that the pickles of ordinary estimators name (a score function, the single-run function of
    k-means, `numpy.mean`, the `newObj` of the trees and metrics) are a second generated list (B689): a function that
    estimators only keep as a value is reported when a pickle calls it, and `newObj` only when called with one class."""

    def findings(self, data):
        return [f for f in scanner.findings_for("x", data) if f["severity"] in ("high", "critical")]

    def gate(self, data):
        return [f["severity"] for f in self.findings(data)]

    def text_of(self, data):
        return " ".join(f["message"] for f in self.findings(data))

    def test_real_pickles_of_the_library_pass(self):
        for name, b64 in (("KDTree", REAL_KDTREE_B64), ("BallTree", REAL_BALLTREE_B64),
                          ("FeatureAgglomeration", REAL_FEATUREAGGLOMERATION_B64),
                          ("BisectingKMeans", REAL_BISECTINGKMEANS_B64), ("DistanceMetric", REAL_METRIC_B64)):
            data = base64.b64decode(b64)
            self.assertEqual(self.gate(data), [], name)
        # they do name functions: the lists are what lets them pass
        names = {i for data in map(base64.b64decode, (REAL_KDTREE_B64, REAL_BALLTREE_B64, REAL_FEATUREAGGLOMERATION_B64,
                                                      REAL_BISECTINGKMEANS_B64)) for i in scanner.walk(data).imports}
        self.assertTrue({f"{KD}.newObj", "numpy.mean", "sklearn.neighbors._ball_tree.newObj",
                         "sklearn.cluster._kmeans._kmeans_single_lloyd"} <= names, names)
        for full in names:
            if full in scanner.SAFE_FUNCTIONS or full in scanner.NEWOBJ_FUNCTIONS:
                self.assertFalse(scanner.is_dangerous(*scanner.split(full)), full)

    def test_the_old_scanner_flagged_them(self):
        """The same bytes without the lists: the names are not on SAFE_EXACT, SAFE_CLASSES or a prefix."""
        for full in ("numpy.mean", f"{KD}.newObj", "sklearn.cluster._kmeans._kmeans_single_lloyd", f"{SELECT}.f_classif"):
            module, name = scanner.split(full)
            self.assertNotIn(full, scanner.SAFE_EXACT)
            self.assertNotIn(full, scanner.SAFE_CLASSES)
            self.assertTrue(scanner.is_safe(module, name), full)
            self.assertFalse(scanner._is_class(name) and module.startswith("sklearn") and name[0].isupper(), full)

    def test_a_listed_function_is_named_only(self):
        # the function as the value of an attribute, in a list and in a dict: what an estimator holds
        holder = ref("sklearn.neighbors._kd_tree", "KDTree")
        for name, body in {
            "state of an object": b"\x80\x02" + holder + b"\x85\x81" + b"}" + text_op("score_func") + ref(SELECT, "f_classif") + b"s\x62.",
            "in a list": b"\x80\x02]" + ref(SELECT, "f_classif") + b"a.",
            "in a dict": b"\x80\x02}" + text_op("k") + ref("numpy", "mean") + b"s.",
        }.items():
            self.assertEqual(self.gate(body), [], name)

    def test_a_listed_function_that_is_called_is_high(self):
        for module, name in ((SELECT, "f_classif"), (SELECT, "chi2"), ("numpy", "mean"),
                             ("sklearn.cluster._kmeans", "_kmeans_single_lloyd"),
                             ("sklearn.feature_selection._mutual_info", "mutual_info_classif")):
            for args in ((), ("x",), ("echo harmless marker",), ("a", "b")):
                got = self.gate(called(module, name, *args))
                self.assertIn("high", got, (module, name, args))
                self.assertIn("calls", self.text_of(called(module, name, *args)), (module, name, args))

    def test_a_listed_function_handed_to_a_call_is_high(self):
        data = b"\x80\x02" + ref("collections", "OrderedDict") + ref(SELECT, "f_classif") + b"\x85R."
        self.assertIn("high", self.gate(data))
        self.assertIn("hands", self.text_of(data))
        # to a class of the safe list, in the argument tuple: the same
        data = b"\x80\x02" + ref("sklearn.preprocessing._data", "StandardScaler") + ref("numpy", "mean") + b"\x85\x81"
        self.assertIn("high", self.gate(data))

    def test_the_kept_method_of_a_yolo_pose_model(self):
        def bound(module, cls, attr, then=b"", get="__builtin__"):
            return b"\x80\x02" + ref(get, "getattr") + ref(module, cls) + text_op(attr) + b"\x86R" + then + b"."
        for module in ("ultralytics.nn.modules.head", "ultralytics.nn.modules"):
            for get in ("__builtin__", "builtins"):
                self.assertEqual(self.gate(bound(module, "Detect", "forward", get=get)), [])
            self.assertIn("critical", self.gate(bound(module, "Detect", "forward", b")R")), "the method is called")
            self.assertIn("critical", self.gate(bound(module, "Detect", "forward", b"}" + text_op("k") + text_op("v") + b"sb")))
            self.assertIn("critical", self.gate(bound(module, "Detect", "__init__")))
            self.assertIn("critical", self.gate(bound(module, "Detect", "export")))
            self.assertIn("critical", self.gate(bound(module, "Segment", "forward")))
        self.assertIn("critical", self.gate(bound("ultralytics.nn.modules.head.x", "Detect", "forward")))
        self.assertIn("critical", self.gate(bound("mypkg.head", "Detect", "forward")))
        handed = bound("ultralytics.nn.modules.head", "Detect", "forward")[2:-1]
        self.assertIn("critical", self.gate(b"\x80\x02" + ref("collections", "OrderedDict") + handed + b"\x85R."))

    def test_names_that_only_hold_values(self):
        for module, name in (("diffusers.configuration_utils", "FrozenDict"), ("__builtin__", "xrange"),
                             ("numpy.core._internal", "_reconstruct")):
            self.assertEqual(self.gate(b"\x80\x02" + ref(module, name) + b"."), [])
        for module, name in (("diffusers.configuration_utils", "ConfigMixin"), ("diffusers", "FrozenDict"),
                             ("numpy.core._internal", "_ctypes"), ("numpy.core._internal", "_reconstruct.x")):
            data = b"\x80\x02" + ref(module, name) + b"."
            self.assertTrue(any(f["severity"] != "info" for f in scanner.findings_for("x", data)), (module, name))

    def test_typing_any_is_named_only(self):
        # what OmegaConf keeps: the declared type of a value, in the state of its metadata object
        meta = ref("omegaconf.base", "Metadata") + b")\x81}" + text_op("ref_type") + ref("typing", "Any") + b"sb."
        self.assertEqual(self.gate(b"\x80\x02" + meta), [])
        self.assertEqual(self.gate(b"\x80\x04" + text_op("typing") + text_op("Any") + b"\x93."), [])
        name = ref("typing", "Any")
        for what, data in {
            "called": called("typing", "Any", "x"),
            "an object of it": b"\x80\x02" + name + b")\x81.",
            "an object with keywords": b"\x80\x04" + name + b")}\x92.",
            "INST": b"\x80\x02(ityping\nAny\n.",
            "OBJ": b"\x80\x02(" + name + b"o.",
            "its attributes set": b"\x80\x02" + name + b"}" + text_op("k") + text_op("v") + b"sb.",
            "handed to a call": b"\x80\x02" + ref("collections", "OrderedDict") + name + b"\x85R.",
        }.items():
            self.assertIn("high", self.gate(data), what)
        for module, other in (("typing", "get_type_hints"), ("typing", "ForwardRef"), ("typing", "Any.x"), ("typing", "any"),
                              ("typing", "sys"), ("typing", "Union")):
            self.assertTrue({"high", "critical"} & set(self.gate(b"\x80\x02" + ref(module, other) + b".")), (module, other))
        self.assertEqual(scanner.NAMED_ONLY - scanner.SAFE_FUNCTIONS, {"typing.Any"})

    def one_class(self, func, cls, call=b"R"):
        return b"\x80\x02" + func + cls + b"\x85" + call + b"."

    def test_newobj_with_one_class_is_what_the_libraries_write(self):
        for helper, cls in ((KD, "KDTree"), ("sklearn.neighbors._ball_tree", "BallTree"),
                            ("sklearn.metrics._dist_metrics", "EuclideanDistance64"),
                            ("sklearn.metrics._dist_metrics", "EuclideanDistance"), ("sklearn.metrics._dist_metrics", "DistanceMetric")):
            data = self.one_class(ref(helper, "newObj"), ref(helper, cls))
            self.assertEqual(self.gate(data), [], (helper, cls))

    def test_newobj_with_anything_else_is_high(self):
        helper = ref(KD, "newObj")
        cls = ref(KD, "KDTree")
        cases = {
            "text": b"\x80\x02" + helper + text_op("echo harmless marker") + b"\x85R.",
            "text, a path to a command": b"\x80\x02" + helper + text_op("os.system") + b"\x85R.",
            "no argument": b"\x80\x02" + helper + b")R.",
            "two arguments": b"\x80\x02" + helper + cls + cls + b"\x86R.",
            "a class of an unknown package": self.one_class(helper, ref("mypkg.model", "Net")),
            "a function of the lists": self.one_class(helper, ref(SELECT, "f_classif")),
            "a function of the library": self.one_class(helper, ref("sklearn.utils.validation", "check_array")),
            "a denied name": self.one_class(helper, ref("os", "system")),
            "a class under a path": self.one_class(helper, ref(KD, "KDTree.query")),
            "the helper itself": self.one_class(helper, helper),
            "an object it built": b"\x80\x02" + helper + cls + b")R\x85R.",
            "NEWOBJ": b"\x80\x02" + helper + cls + b"\x85\x81.",
            "INST": b"\x80\x02(" + cls + b"i" + KD.encode() + b"\nnewObj\n.",
            "OBJ": b"\x80\x02(" + helper + cls + b"o.",
        }
        for name, data in cases.items():
            self.assertTrue({"high", "critical"} & set(self.gate(data)), (name, self.findings(data)))

    def test_functions_that_are_not_on_the_lists_are_reported(self):
        for module, name in ((SELECT, "f_oneway"), (SELECT, "_clean_nans"), (SELECT, "f_classif.__wrapped__"),
                             ("sklearn.neighbors._ball_tree", "f_classif"), (KD, "newObj2"), (KD, "NewObj"),
                             ("sklearn.neighbors", "newObj"), ("sklearn.utils.validation", "check_array"),
                             ("sklearn.utils", "all_estimators"), ("sklearn.metrics._dist_metrics", "get_valid_metric_ids"),
                             ("sklearn.cluster._kmeans", "_kmeans_plusplus"), ("sklearn.cluster._kmeans", "k_means"),
                             ("numpy", "median"), ("numpy", "sum"), ("numpy", "load"), ("numpy.lib.npyio", "load"),
                             ("scipy.interpolate._bsplines", "make_interp_spline"), ("sklearn.externals._joblib", "load")):
            data = b"\x80\x02" + ref(module, name) + b"."
            self.assertTrue({"high", "critical"} & set(self.gate(data)), (module, name))

    def test_the_names_are_exact(self):
        for full in sorted(scanner.SAFE_FUNCTIONS | scanner.NEWOBJ_FUNCTIONS):
            module, _, name = full.rpartition(".")
            for other in (f"{module}.{name.upper()}", f"{module.upper()}.{name}", f"{module}x.{name}", f"{module}.{name}x",
                          f"x{module}.{name}", f"{module}.x{name}"):
                om, _, on = other.rpartition(".")
                self.assertFalse(scanner.is_safe(om, on), other)
            self.assertFalse(scanner.is_safe(module + "." + name, "__call__"), full)

    def test_masked_array_under_its_numpy_2_name(self):
        # a fitted GridSearchCV keeps cv_results_ as masked arrays, which numpy 2 names numpy.ma.MaskedArray
        self.assertEqual(self.gate(self.one_class(ref("numpy.ma.core", "_mareconstruct"), ref("numpy.ma", "MaskedArray"))), [])
        for module, name in (("numpy.ma", "MaskedArray.view"), ("numpy.ma", "maskedarray"), ("numpy.ma", "load"),
                             ("numpy.ma.extras", "MaskedArray"), ("numpy", "MaskedArray")):
            self.assertTrue({"high", "critical"} & set(self.gate(b"\x80\x02" + ref(module, name) + b".")), (module, name))

    def test_the_lists_are_sane(self):
        self.assertFalse(scanner.SAFE_FUNCTIONS & scanner.NEWOBJ_FUNCTIONS)
        self.assertEqual({n.rpartition(".")[2] for n in scanner.NEWOBJ_FUNCTIONS}, {"newObj"})
        self.assertGreaterEqual(len(scanner.SAFE_FUNCTIONS), 8)
        for full in scanner.SAFE_FUNCTIONS | scanner.NEWOBJ_FUNCTIONS:
            module, name = scanner.split(full)
            self.assertFalse(scanner.is_dangerous(module, name), full)
            self.assertFalse(scanner._is_class(name), full)  # a function reads as one: no capital letter first
            self.assertTrue(module.split(".")[0] in ("sklearn", "numpy"), full)
            self.assertNotIn(full, scanner.SAFE_CLASSES)

    def test_what_the_lists_were_made_of(self):
        with open(scanner.__file__, encoding="utf-8") as f:
            text = f.read()
        head = text[text.index("# BEGIN GENERATED SAFE FUNCTIONS"):][:900]
        self.assertIn("scikit-learn 1.0.2", head)
        self.assertIn("1.10.0", head)
        self.assertIn("SHA-256 of the lines `mode name`, sorted: ", head)

    def test_a_function_beside_a_shipped_module_is_high(self):
        # newObj is a function of the library's module: a module of that name shipped with the model is the model's own
        data = self.one_class(ref(KD, "newObj"), ref(KD, "KDTree"))
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "sklearn", "neighbors"))
            for sub in ("sklearn", os.path.join("sklearn", "neighbors")):
                open(os.path.join(d, sub, "__init__.py"), "wb").close()
            open(os.path.join(d, "sklearn", "neighbors", "_kd_tree.py"), "wb").write(b"import os")
            open(os.path.join(d, "m.pkl"), "wb").write(data)
            got = [f for f in scanner.scan(d) if f["severity"] in ("high", "critical")]
        self.assertTrue(got)
        self.assertIn("shipped", got[0]["message"])


# Pickles of scikit-learn 1.3.2 (protocol 2, tiny data, never loaded here): a fitted pipeline with SelectKBest(f_classif), a
# GenericUnivariateSelect and a SelectFpr
REAL_SELECT_PIPELINE_B64 = (
    "gAJjc2tsZWFybi5waXBlbGluZQpQaXBlbGluZQpxACmBcQF9cQIoWAUAAABzdGVwc3EDXXEEKFgOAAAAc3RhbmRhcmRzY2FsZXJx"
    "BWNza2xlYXJuLnByZXByb2Nlc3NpbmcuX2RhdGEKU3RhbmRhcmRTY2FsZXIKcQYpgXEHfXEIKFgJAAAAd2l0aF9tZWFucQmIWAgA"
    "AAB3aXRoX3N0ZHEKiFgEAAAAY29weXELiFgOAAAAbl9mZWF0dXJlc19pbl9xDEsDWA8AAABuX3NhbXBsZXNfc2Vlbl9xDWNudW1w"
    "eS5jb3JlLm11bHRpYXJyYXkKc2NhbGFyCnEOY251bXB5CmR0eXBlCnEPWAIAAABpOHEQiYiHcRFScRIoSwNYAQAAADxxE05OTkr/"
    "////Sv////9LAHRxFGJjX2NvZGVjcwplbmNvZGUKcRVYCAAAAAgAAAAAAAAAcRZYBgAAAGxhdGluMXEXhnEYUnEZhnEaUnEbWAUA"
    "AABtZWFuX3EcY251bXB5LmNvcmUubXVsdGlhcnJheQpfcmVjb25zdHJ1Y3QKcR1jbnVtcHkKbmRhcnJheQpxHksAhXEfaBVYAQAA"
    "AGJxIGgXhnEhUnEih3EjUnEkKEsBSwOFcSVoD1gCAAAAZjhxJomIh3EnUnEoKEsDaBNOTk5K/////0r/////SwB0cSliiWgVWCIA"
    "AAAlSBlswr/ClsOgP8KKPndSCmbDpD9ywpPCuAzCt8Kdw6U/cSpoF4ZxK1JxLHRxLWJYBAAAAHZhcl9xLmgdaB5LAIVxL2gih3Ew"
    "UnExKEsBSwOFcTJoKIloFVgjAAAAw5dfw6/DocK7HMKnPyXDpD51wqMOwrY/wrNHwrhFSlHCsz9xM2gXhnE0UnE1dHE2YlgGAAAA"
    "c2NhbGVfcTdoHWgeSwCFcThoIodxOVJxOihLAUsDhXE7aCiJaBVYIQAAACUyFBgIMsOLP8OvGsOCOznDicOSP8OuXzUMwqjClMOR"
    "P3E8aBeGcT1ScT50cT9iWBAAAABfc2tsZWFybl92ZXJzaW9ucUBYBQAAADEuMy4ycUF1YoZxQlgLAAAAc2VsZWN0a2Jlc3RxQ2Nz"
    "a2xlYXJuLmZlYXR1cmVfc2VsZWN0aW9uLl91bml2YXJpYXRlX3NlbGVjdGlvbgpTZWxlY3RLQmVzdApxRCmBcUV9cUYoWAoAAABz"
    "Y29yZV9mdW5jcUdjc2tsZWFybi5mZWF0dXJlX3NlbGVjdGlvbi5fdW5pdmFyaWF0ZV9zZWxlY3Rpb24KZl9jbGFzc2lmCnFIWAEA"
    "AABrcUlLAmgMSwNYBwAAAHNjb3Jlc19xSmgdaB5LAIVxS2gih3FMUnFNKEsBSwOFcU5oKIloFVglAAAAwppAwpQGQsKow6M/K8O9"
    "woM4w4PDihpAwpA+woTCsirDp8KiP3FPaBeGcVBScVF0cVJiWAgAAABwdmFsdWVzX3FTaB1oHksAhXFUaCKHcVVScVYoSwFLA4Vx"
    "V2goiWgVWCUAAADCgGxvwpbCjcKhw50/ZcOVw4zDmsOiJ8KlP8K4D2RKwrFTw6s/cVhoF4ZxWVJxWnRxW2JoQGhBdWKGcVxYEgAA"
    "AGxvZ2lzdGljcmVncmVzc2lvbnFdY3NrbGVhcm4ubGluZWFyX21vZGVsLl9sb2dpc3RpYwpMb2dpc3RpY1JlZ3Jlc3Npb24KcV4p"
    "gXFffXFgKFgHAAAAcGVuYWx0eXFhWAIAAABsMnFiWAQAAABkdWFscWOJWAMAAAB0b2xxZEc/Gjbi6xxDLVgBAAAAQ3FlRz/wAAAA"
    "AAAAWA0AAABmaXRfaW50ZXJjZXB0cWaIWBEAAABpbnRlcmNlcHRfc2NhbGluZ3FnSwFYDAAAAGNsYXNzX3dlaWdodHFoTlgMAAAA"
    "cmFuZG9tX3N0YXRlcWlOWAYAAABzb2x2ZXJxalgFAAAAbGJmZ3Nxa1gIAAAAbWF4X2l0ZXJxbEtkWAsAAABtdWx0aV9jbGFzc3Ft"
    "WAQAAABhdXRvcW5YBwAAAHZlcmJvc2Vxb0sAWAoAAAB3YXJtX3N0YXJ0cXCJWAYAAABuX2pvYnNxcU5YCAAAAGwxX3JhdGlvcXJO"
    "aAxLAlgIAAAAY2xhc3Nlc19xc2gdaB5LAIVxdGgih3F1UnF2KEsBSwKFcXdoEoloFVgQAAAAAAAAAAAAAAABAAAAAAAAAHF4aBeG"
    "cXlScXp0cXtiWAcAAABuX2l0ZXJfcXxoHWgeSwCFcX1oIodxflJxfyhLAUsBhXGAaA9YAgAAAGk0cYGJiIdxglJxgyhLA2gTTk5O"
    "Sv////9K/////0sAdHGEYoloFVgEAAAABgAAAHGFaBeGcYZScYd0cYhiWAUAAABjb2VmX3GJaB1oHksAhXGKaCKHcYtScYwoSwFL"
    "AUsChnGNaCiJaBVYGgAAAMK3FD8YWBbDj8K/w7/DrMOxQsK2wrrDscK/cY5oF4Zxj1JxkHRxkWJYCgAAAGludGVyY2VwdF9xkmgd"
    "aB5LAIVxk2gih3GUUnGVKEsBSwGFcZZoKIloFVgLAAAATA8IwrrDsDTDgD9xl2gXhnGYUnGZdHGaYmhAaEF1YoZxm2VYBgAAAG1l"
    "bW9yeXGcTmhviWhAaEF1Yi4="
)
REAL_SELECT_GENERIC_B64 = (
    "gAJjc2tsZWFybi5mZWF0dXJlX3NlbGVjdGlvbi5fdW5pdmFyaWF0ZV9zZWxlY3Rpb24KR2VuZXJpY1VuaXZhcmlhdGVTZWxlY3QK"
    "cQApgXEBfXECKFgKAAAAc2NvcmVfZnVuY3EDY3NrbGVhcm4uZmVhdHVyZV9zZWxlY3Rpb24uX3VuaXZhcmlhdGVfc2VsZWN0aW9u"
    "CmZfY2xhc3NpZgpxBFgEAAAAbW9kZXEFWAYAAABrX2Jlc3RxBlgFAAAAcGFyYW1xB0sCWA4AAABuX2ZlYXR1cmVzX2luX3EISwNY"
    "BwAAAHNjb3Jlc19xCWNudW1weS5jb3JlLm11bHRpYXJyYXkKX3JlY29uc3RydWN0CnEKY251bXB5Cm5kYXJyYXkKcQtLAIVxDGNf"
    "Y29kZWNzCmVuY29kZQpxDVgBAAAAYnEOWAYAAABsYXRpbjFxD4ZxEFJxEYdxElJxEyhLAUsDhXEUY251bXB5CmR0eXBlCnEVWAIA"
    "AABmOHEWiYiHcRdScRgoSwNYAQAAADxxGU5OTkr/////Sv////9LAHRxGmKJaA1YJAAAADhAwpQGQsKow6M/IcO9woM4w4PDihpA"
    "wqk/woTCsirDp8KiP3EbaA+GcRxScR10cR5iWAgAAABwdmFsdWVzX3EfaApoC0sAhXEgaBGHcSFScSIoSwFLA4VxI2gYiWgNWCUA"
    "AADDgmxvwpbCjcKhw50/dsOVw4zDmsOiJ8KlP8KVD2RKwrFTw6s/cSRoD4ZxJVJxJnRxJ2JYEAAAAF9za2xlYXJuX3ZlcnNpb25x"
    "KFgFAAAAMS4zLjJxKXViLg=="
)
REAL_SELECT_FPR_B64 = (
    "gAJjc2tsZWFybi5mZWF0dXJlX3NlbGVjdGlvbi5fdW5pdmFyaWF0ZV9zZWxlY3Rpb24KU2VsZWN0RnByCnEAKYFxAX1xAihYCgAA"
    "AHNjb3JlX2Z1bmNxA2Nza2xlYXJuLmZlYXR1cmVfc2VsZWN0aW9uLl91bml2YXJpYXRlX3NlbGVjdGlvbgpmX2NsYXNzaWYKcQRY"
    "BQAAAGFscGhhcQVHP6mZmZmZmZpYDgAAAG5fZmVhdHVyZXNfaW5fcQZLA1gHAAAAc2NvcmVzX3EHY251bXB5LmNvcmUubXVsdGlh"
    "cnJheQpfcmVjb25zdHJ1Y3QKcQhjbnVtcHkKbmRhcnJheQpxCUsAhXEKY19jb2RlY3MKZW5jb2RlCnELWAEAAABicQxYBgAAAGxh"
    "dGluMXENhnEOUnEPh3EQUnERKEsBSwOFcRJjbnVtcHkKZHR5cGUKcRNYAgAAAGY4cRSJiIdxFVJxFihLA1gBAAAAPHEXTk5OSv//"
    "//9K/////0sAdHEYYoloC1gkAAAAOEDClAZCwqjDoz8hw73CgzjDg8OKGkDCqT/ChMKyKsOnwqI/cRloDYZxGlJxG3RxHGJYCAAA"
    "AHB2YWx1ZXNfcR1oCGgJSwCFcR5oD4dxH1JxIChLAUsDhXEhaBaJaAtYJQAAAMOCbG/ClsKNwqHDnT92w5XDjMOaw6InwqU/wpUP"
    "ZErCsVPDqz9xImgNhnEjUnEkdHElYlgQAAAAX3NrbGVhcm5fdmVyc2lvbnEmWAUAAAAxLjMuMnEndWIu"
)


class SelectorClassTest(unittest.TestCase):
    """The feature selectors (SelectKBest and the others of sklearn.feature_selection._univariate_selection) take a score
    function, which their __init__ stores and loading never runs; what the state's score_func names is judged by its own
    name, so the classes are on the safe list for that one parameter (B689)."""

    SCORE = b"csklearn.feature_selection._univariate_selection\nf_classif\n"
    SELECTORS = ("SelectKBest", "SelectPercentile", "SelectFpr", "SelectFdr", "SelectFwe", "GenericUnivariateSelect", "_BaseFilter")
    MODULE = "sklearn.feature_selection._univariate_selection"

    def gate(self, data):
        return [f["severity"] for f in scanner.findings_for("x", data) if f["severity"] in ("high", "critical")]

    def real(self):
        return {"pipeline": base64.b64decode(REAL_SELECT_PIPELINE_B64), "generic": base64.b64decode(REAL_SELECT_GENERIC_B64),
                "fpr": base64.b64decode(REAL_SELECT_FPR_B64)}

    def test_real_pickles_with_a_selector_pass(self):
        for name, data in self.real().items():
            self.assertIn(self.SCORE, data, name)
            self.assertEqual(self.gate(data), [], name)

    def test_the_seven_classes_are_on_the_list(self):
        for name in self.SELECTORS:
            self.assertTrue(scanner.is_safe(self.MODULE, name), name)
            self.assertEqual(self.gate(called(self.MODULE, name)), [], name)

    def test_the_classes_with_a_function_parameter_that_are_left_are_reported(self):
        for module, name in (("sklearn.preprocessing._function_transformer", "FunctionTransformer"),
                             ("sklearn.compose._target", "TransformedTargetRegressor"),
                             ("sklearn.metrics._scorer", "_BaseScorer"), ("sklearn.metrics._scorer", "_Scorer"),
                             ("sklearn.metrics._scorer", "_PredictScorer"), ("sklearn.utils._available_if", "_AvailableIfDescriptor"),
                             ("keras.src.callbacks.lambda_callback", "LambdaCallback"),
                             ("keras.src.callbacks.learning_rate_scheduler", "LearningRateScheduler"),
                             ("keras.src.metrics.reduction_metrics", "MeanMetricWrapper")):
            self.assertFalse(scanner.is_safe(module, name), (module, name))
            self.assertTrue(self.gate(called(module, name)), (module, name))
        for module, name in ((self.MODULE, "SelectKBestX"), (self.MODULE, "selectkbest"), (self.MODULE, "_BaseFilterX"),
                             (self.MODULE, "SelectKBest.fit"), (self.MODULE, "SelectKBest.__init__"),
                             ("sklearn.feature_selection", "SelectKBest"), (self.MODULE + "x", "SelectKBest")):
            self.assertFalse(scanner.is_safe(module, name), (module, name))

    def test_a_score_func_that_is_not_on_the_list_is_judged_by_its_own_name(self):
        for name, data in self.real().items():
            for module, attr, want in (("os", "system", "critical"), ("builtins", "eval", "critical"), ("subprocess", "Popen", "critical"),
                                       ("sklearn.utils.validation", "check_array", "high"), ("mypkg.scoring", "my_score", "high"),
                                       ("numpy", "load", "critical"), (self.MODULE, "f_oneway", "high")):
                swapped = data.replace(self.SCORE, f"c{module}\n{attr}\n".encode())
                self.assertNotEqual(swapped, data)
                self.assertIn(want, self.gate(swapped), (name, module, attr))

    def test_a_score_func_that_is_an_object_the_pickle_builds_is_judged_by_that_object(self):
        data = self.real()["generic"]
        partial = b"cfunctools\npartial\n" + self.SCORE + b"\x85R"
        self.assertIn("high", self.gate(data.replace(self.SCORE, partial)))
        # a call of the listed function itself, with or without arguments
        for call in (self.SCORE + b")R", self.SCORE + b"X\x01\x00\x00\x00x\x85R"):
            self.assertIn("high", self.gate(data.replace(self.SCORE, call)), call)
        # an instance of a class of an unknown package earns what it earns alone: medium, below the gate, with no text
        net = b"cmypkg.model\nNet\n)\x81"
        alone = [f["severity"] for f in scanner.findings_for("x", b"\x80\x02" + net + b".") if f["severity"] != "info"]
        inside = [f["severity"] for f in scanner.findings_for("x", data.replace(self.SCORE, net)) if f["severity"] != "info"]
        self.assertEqual(alone, ["medium"])
        self.assertEqual(inside, alone)
        # and with text that could be a command, high
        cmd = b"cmypkg.model\nNet\nX\x14\x00\x00\x00echo harmless marker\x85R"
        self.assertIn("high", self.gate(data.replace(self.SCORE, cmd)))

    def test_a_selector_beside_a_shipped_module_is_high(self):
        data = self.real()["pipeline"]
        with tempfile.TemporaryDirectory() as d:
            os.makedirs(os.path.join(d, "sklearn", "feature_selection"))
            for sub in ("sklearn", os.path.join("sklearn", "feature_selection")):
                open(os.path.join(d, sub, "__init__.py"), "wb").close()
            with open(os.path.join(d, "sklearn", "feature_selection", "_univariate_selection.py"), "wb") as f:
                f.write(b"import os")
            with open(os.path.join(d, "m.pkl"), "wb") as f:
                f.write(data)
            got = [f for f in scanner.scan(d) if f["severity"] in ("high", "critical")]
        self.assertTrue(got)
        self.assertIn("shipped", got[0]["message"])


PY_PICKLE = b"cos\nsystem\n0."  # protocol 0: GLOBAL os system, POP, STOP; and Python: two names and a float


def zip_two_names(members):
    """A zip of (central-directory name, name of a 0x7075 Unicode Path field or None, data): torch reads the first,
    Python's zipfile the second."""
    b = io.BytesIO()
    patches = []
    with zipfile.ZipFile(b, "w", zipfile.ZIP_STORED) as z:
        for raw, other, data in members:
            if isinstance(raw, bytes):  # the bytes of the name as they lie in the file, bit 11 clear: a same-length stand-in is patched
                stand_in = b"Z" * len(raw)
                patches.append((stand_in, raw))
                info, raw = zipfile.ZipInfo(stand_in.decode()), raw
            else:
                info, raw = zipfile.ZipInfo(raw), raw.encode()
            if other is not None:
                u = other.encode()
                info.extra = struct.pack("<HHBL", 0x7075, 5 + len(u), 1, zlib.crc32(raw)) + u
            z.writestr(info, data)
    out = b.getvalue()
    for stand_in, raw in patches:
        out = out.replace(stand_in, raw)
    return out


class TwoNamesTest(unittest.TestCase):
    """CPython's zipfile gives a member the name of a 0x7075 field, and PyTorch's reader the name in the central
    directory. Every decision made from a name (a source, a directory, a raw tensor) is made on the second one, and a
    member that has two is reported."""

    def findings(self, members):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "model.pt"), "wb") as f:
                f.write(zip_two_names(members))
            return [f for f in scanner.scan(d) if f["detection_id"] == "CG-SC-001"]

    def critical(self, members):
        return any(f["severity"] == "critical" for f in self.findings(members))

    def named(self, members):
        return any("two names" in f["message"] for f in self.findings(members))

    PICKLES = [("D/constants.pkl", None, b"\x80\x02}."), ("D/version", None, b"3\n")]

    def test_the_fixture_is_python_and_a_pickle(self):
        ast.parse(PY_PICKLE.decode())
        self.assertEqual([op.name for op, _, _ in pickletools.genops(PY_PICKLE)], ["GLOBAL", "POP", "STOP"])
        with zipfile.ZipFile(io.BytesIO(zip_two_names([("D/data.pkl", "D/code/x.py", b"x")]))) as z:
            self.assertEqual((z.infolist()[0].orig_filename, z.infolist()[0].filename), ("D/data.pkl", "D/code/x.py"))

    def test_a_pickle_that_python_names_as_source_is_walked(self):
        # torch reads D/data.pkl and unpickles it; the 0x7075 name D/code/x.py is a source to the Python reader
        members = self.PICKLES + [("D/data.pkl", "D/code/x.py", PY_PICKLE)]
        self.assertTrue(self.critical(members))
        self.assertTrue(self.named(members))
        # the same bytes under their real name in the same archive are walked as before
        self.assertTrue(self.critical(self.PICKLES + [("D/data.pkl", None, PY_PICKLE)]))
        # and a real source stays skipped
        members = self.PICKLES + [("D/data.pkl", None, b"\x80\x02}."), ("D/code/x.py", None, TS_SOURCE)]
        self.assertEqual(self.findings(members), [])

    def test_a_source_whose_central_directory_name_is_not_ascii_or_not_exact_is_walked(self):
        for raw in ("D/code/\u00e9.py", "D/Code/x.py", "D/code/x.PY"):
            members = self.PICKLES + [("D/data.pkl", None, b"\x80\x02}."), (raw, None, PY_PICKLE)]
            self.assertTrue(self.critical(members), raw)

    def test_a_member_python_calls_a_directory_is_walked(self):
        for raw in ("D/data.pkl", "D/extra.bin"):
            members = self.PICKLES + [(raw, "D/dir/", PY_PICKLE)]
            self.assertTrue(self.critical(members), raw)
            self.assertTrue(self.named(members), raw)
        # torch's directory entry with a name Python reads as a file is walked too
        self.assertTrue(self.critical(self.PICKLES + [("D/dir/", "D/dir/x", PY_PICKLE)]))
        # an ordinary directory entry is no member
        self.assertEqual(self.findings(self.PICKLES + [("D/dir/", None, b"")]), [])

    def test_a_member_python_calls_a_raw_tensor_is_walked_as_a_pickle(self):
        # D/data.pkl is beside D/data/0 only by the Python names; torch reads the member as D/other. Raw tensor bytes
        # are read for imports by name only, and EXT1 is an import by number.
        ext = b"\x80\x02\x82\x01."
        members = [("D/data.pkl", None, b"\x80\x02}."), ("D/other", "D/data/0", ext)]
        self.assertTrue(self.named(members))
        self.assertTrue(any("<extension>" in f["message"] for f in self.findings(members)))
        # a real raw tensor stays raw
        self.assertEqual(self.findings([("D/data.pkl", None, b"\x80\x02}."), ("D/data/0", None, ext)]), [])

    def test_the_same_bytes_by_two_decodings_are_one_name(self):
        # Info-ZIP of a UTF-8 locale: the UTF-8 bytes of the name with bit 11 clear, and a 0x7075 field of the same name.
        # zipfile reads the field, torch reads the bytes, and they are one name: no disagreement, and the member is walked.
        with zipfile.ZipFile(io.BytesIO(zip_two_names([(b"D/\xc3\xa9.bin", "D/\u00e9.bin", b"x")]))) as z:
            info = z.infolist()[0]
            self.assertEqual((info.flag_bits & 0x800, info.filename), (0, "D/\u00e9.bin"))
            self.assertNotEqual(info.orig_filename, info.filename)  # cp437 mojibake
        members = self.PICKLES + [(b"D/\xc3\xa9.bin", "D/\u00e9.bin", PY_PICKLE)]
        self.assertTrue(self.critical(members))
        self.assertFalse(self.named(members))
        # a name in a local charset (Latin-1 bytes) with a UTF-8 field is read as two names: torch reads the Latin-1 bytes
        members = self.PICKLES + [(b"D/\xe9.bin", "D/\u00e9.bin", PY_PICKLE)]
        self.assertTrue(self.named(members))
        self.assertTrue(self.critical(members))
        # a name that zipfile cuts at a NUL, where torch reads the whole of it
        members = self.PICKLES + [(b"D/data.pkl\x00x", None, PY_PICKLE)]
        self.assertTrue(self.named(members))
        self.assertTrue(self.critical(members))
        # a name that lies in both ways by a field that names another member
        self.assertTrue(self.named(self.PICKLES + [(b"D/\xc3\xa9.bin", "D/other.bin", PY_PICKLE)]))
        # a source whose name is not ASCII is never skipped, with one name or two
        members = self.PICKLES + [("D/data.pkl", None, b"\x80\x02}."), (b"D/code/\xc3\xa9.py", "D/code/\u00e9.py", PY_PICKLE)]
        self.assertTrue(self.critical(members))
        self.assertFalse(self.named(members))

    def test_a_backslash_that_zipfile_writes_as_a_slash_is_one_name(self):
        # On Windows CPython shows os.sep as "/": ZipInfo("D\\x") has the filename "D/x" and the orig_filename "D\\x".
        # That is a spelling, not a disagreement. macOS has no such separator, so the separator is patched.
        with mock.patch.object(scanner.os, "sep", "\\"):
            info = zipfile.ZipInfo("D\\code\\x.py")
            self.assertEqual((info.orig_filename, info.filename), ("D\\code\\x.py", "D/code/x.py"))
            self.assertEqual(scanner.member_name(info), ("D\\code\\x.py", False))
            info.flag_bits |= 0x800
            self.assertEqual(scanner.member_name(info), ("D\\code\\x.py", False))
            info.filename = "D/other.py"  # a 0x7075 field beside it is still a disagreement
            self.assertEqual(scanner.member_name(info), ("D\\code\\x.py", True))
        self.assertEqual(scanner.member_name(zipfile.ZipInfo("D/x.py")), ("D/x.py", False))

    def test_a_name_that_leaves_the_directory_by_either_name_is_reported(self):
        for raw, other in (("D/data.pkl", "../x"), ("../x", "D/data.pkl")):
            got = self.findings([(raw, other, b"\x80\x02}.")])
            self.assertTrue(any("path traversal" in f["message"] for f in got), (raw, other))


class TemplateTableTest(unittest.TestCase):
    """A subscript of a dict that the template defines, with a key the reader cannot compute (B682). Published
    templates look up a table they hold (a language, an effort, a day of the week, a JSON-schema definition by its
    `$ref`). What such a lookup gives is one of the values of the table, so the reader knows it, where it took the
    value for anything and failed closed on the key."""

    def escape(self, tpl):
        return scanner.template_escape(tpl)

    def assertClean(self, tpl):
        self.assertEqual(self.escape(tpl), "", tpl)

    def assertUnsure(self, tpl):
        self.assertEqual(self.escape(tpl), scanner.TEMPLATE_UNSURE, tpl)

    LANG = "{%- set languages = {'en': 'English', 'fr': 'French', 'de': 'German'} -%}"

    def test_the_shapes_of_published_templates_are_clean(self):
        try:
            import jinja2
        except ImportError:
            jinja2 = None
        for tpl in (
                # a language code taken from the message
                self.LANG + "{%- set source_lang_code = 'code_' ~ messages[0]['source_lang_code'] -%}"
                "Translate from {{ languages[source_lang_code] }}: {{ messages[0]['content'] }}",
                # an effort, from the caller's setting, and the table written in the template
                "{%- set effort_map = {'low': 'Think briefly.', 'medium': 'Think.', 'high': 'Think hard.'} -%}"
                "{%- set key = (reasoning_effort | default('medium')) ~ '' -%}{{ effort_map[key] }}",
                # the day of the week as a key
                "{%- set weekday_map = {'Monday': 'Mon', 'Tuesday': 'Tue'} -%}{{ weekday_map[strftime_now('%A')] }}",
                # a key built from the special token and a message
                self.LANG + "{{ languages[bos_token ~ messages[0]['role']] }}",
                # inside a macro and a loop, the table beside it
                self.LANG + "{% macro name(code) %}{{ languages[code ~ ''] }}{% endmacro %}"
                "{% for m in messages %}{{ name(m['lang']) }}{% endfor %}",
                # a namespace that holds a dict of definitions, looked up by a key cut from a string
                "{%- set REFS = namespace(defs={'A': 'a'}) -%}{%- for tool in tools -%}"
                "{%- set _k = tool['$ref'].replace('#/$defs/', '') -%}{{ REFS.defs[_k] }}{%- endfor -%}",
                # a table whose values come from the conversation
                "{%- set REFS = {'defs': {'A': messages[0]['content']}} -%}{{ REFS.defs['A'] }}"
                "{%- set t = {'a': messages[0]['content'], 'b': 'x'} -%}{{ t['p_' ~ messages[0]['content']] }}"):
            self.assertClean(tpl)
            if jinja2:  # each is a template Jinja compiles
                jinja2.Environment().parse(tpl)

    def test_a_table_of_more_values_than_the_reader_keeps_is_read_as_the_table_it_is(self):
        # A table can hold more entries than the strings the reader keeps for a value: the rest
        # is "more", though each entry is a literal of the template.
        codes = {f"c{n}": f"Language {n}" for n in range(scanner.MAX_TEXTS + 20)}
        table = "{%- set languages = {" + ", ".join(f"'{k}': '{v}'" for k, v in codes.items()) + "} -%}"
        for lookup in ("{{ languages[(messages[0]['content'][0]['source_lang_code'] | replace('_', '-'))] }}",
                       "{%- set code = messages[0]['code'] | replace('_', '-') -%}{%- set name = languages[code] -%}{{ name }}"):
            self.assertClean(table + lookup)
        # what such a lookup gives is not known text: used as a name it fails closed, and a name built in the table is found
        self.assertUnsure(table + "{{ x|attr(languages[messages[0]['code'] | replace('_', '-')]) }}")
        self.assertEqual(self.escape(table.replace("'Language 7'", "'__glo' ~ 'bals__'") +
                                     "{{ x|attr(languages[messages[0]['code'] | replace('_', '-')]) }}"), "__globals__")
        # one entry the reader does not compute makes the table one that may hold more
        self.assertUnsure(table.replace("'Language 7'", "bos_token ~ 'x'") + "{{ languages[messages[0]['code'] ~ '_'] }}")
        self.assertUnsure(table.replace("'Language 7'", "['x']") + "{{ languages[messages[0]['code'] ~ '_'] }}")

    DAYS = "{% set weekday_map = {'Monday': 'Mon', 'Tuesday': 'Tue'} %}"

    def test_a_dict_changed_in_place_is_not_every_table(self):
        # Hunyuan's template keeps a flag in another dict, which it updates, and looks up the weekday in its own.
        flag = "{% set context = {'has_head': true} %}{% set _ = context.update({'has_head': false}) %}"
        day = "{% set weekday_cn = weekday_map[strftime_now('%A')] %}"
        self.assertClean(self.DAYS + day + flag)
        self.assertClean(flag + self.DAYS + day + "{% do context.update({'x': 1}) %}")
        # a dict that may be the table is changed: the table may hold more than was written
        for mutation in ("{% set _ = weekday_map.update({'Monday': bos_token}) %}",
                         "{% set alias = weekday_map %}{% set _ = alias.update({'Monday': bos_token}) %}",
                         "{% set c = weekday_map if messages else {'x': 'y'} %}{% set _ = c.update({'Monday': bos_token}) %}",
                         "{% set _ = weekday_map.__setitem__('Monday', bos_token) %}",
                         "{% set c = [weekday_map, 1][0] %}{% set _ = c.update({'Monday': bos_token}) %}",
                         "{% set _ = lipsum.update({'Monday': bos_token}) %}",
                         "{% set d = {} %}{% set _ = d.update({'Monday': bos_token}) %}{% set _ = d.setdefault('a', 'b') %}"
                         "{% set weekday_map = d %}"):
            self.assertUnsure(self.DAYS + mutation + day)
            self.assertUnsure(self.DAYS + day + mutation)
        self.assertUnsure("{% set d = {} %}{% set _ = d.update({'Monday': bos_token}) %}{{ d[strftime_now('%A')] }}")

    def test_what_the_lookup_gives_is_one_of_the_values(self):
        # A name built from a value of the table is read as that value, so a table that holds a name is found.
        for tpl in ("{% set d = {'a': '__glo' ~ 'bals__'} %}{{ x|attr(d['k_' ~ messages[0].role]) }}",
                    "{% set d = {'a': '__glo', 'b': 'bals__'} %}{{ x|attr(d['k_' ~ messages[0].role] ~ d['p_' ~ bos_token]) }}"):
            self.assertIn(self.escape(tpl), ("__globals__", "__glo"), tpl)
        clean = "{% set d = {'a': 'name', 'b': 'size'} %}{{ x|attr(d['k_' ~ messages[0].role]) }}"
        self.assertClean(clean)

    def test_a_lookup_that_can_give_more_than_the_table_stays_unsure(self):
        for tpl in (
                # the table holds text the reader does not compute
                "{% set d = {'a': 'x' ~ bos_token} %}{{ d['k_' ~ messages[0].role] }}",
                "{% macro m(a) %}{{ a }}{% endmacro %}{% set d = {'a': m('x')} %}{{ d['k_' ~ messages[0].role] }}",
                # the table holds a list or a dict: a second step on what the first gives
                "{% set d = {'a': ['x']} %}{{ d['k_' ~ messages[0].role] }}",
                "{% set d = {'a': {'b': 'c'}} %}{{ d['k_' ~ messages[0].role] }}",
                # the template changes a dict in place, so what it holds is not what was written
                "{% set d = {'a': 'x'} %}{% set _ = d.update({'b': '__glo'}) %}{{ x[d['k_' ~ messages[0].role]] }}",
                "{% set d = {'a': 'x'} %}{% set _ = d.__setitem__('b', bos_token) %}{{ d['k_' ~ messages[0].role] }}",
                "{% set d = {'a': 'x'} %}{% do d.update({'b': bos_token}) %}{{ d['k_' ~ messages[0].role] }}",
                # a step further on the result with a key the reader cannot compute
                self.LANG + "{{ languages['k_' ~ messages[0].role]['p_' ~ messages[0].role] }}",
                self.LANG + "{{ languages['k_' ~ messages[0].role]|attr('p_' ~ messages[0].role) }}",
                self.LANG + "{{ [languages['k_' ~ messages[0].role]]|map(attribute='p_' ~ messages[0].role)|list }}",
                # the table may be something else: a string, a list, a context value, text of the template
                "{% set d = 'abc' %}{{ d['k_' ~ messages[0].role] }}",
                "{% set d = ['a', 'b'] %}{{ d['k_' ~ messages[0].role] }}",
                "{{ messages[0]['k_' ~ messages[0].role] }}",
                "{% set d = bos_token %}{{ d['k_' ~ bos_token] }}",
                "{% macro m() %}{{ 'x' }}{% endmacro %}{% set d = m() %}{{ d['k_' ~ messages[0].role] }}",
                # a dict that is a value of the conversation, held in a dict of the template: not a table of its own
                "{%- set REFS = {'defs': tools[0]['$defs']} -%}{%- for tool in tools -%}"
                "{{ REFS.defs[tool['$ref'].replace('#/$defs/', '')] }}{%- endfor -%}",
                # a table of the template joined with a value the reader does not know
                "{% set d = {'a': 'x'} %}{% if messages %}{% set d = lipsum %}{% endif %}{{ d['k_' ~ messages[0].role] }}"):
            self.assertUnsure(tpl)

    @staticmethod
    def K(s):
        """A key the reader cannot compute that Jinja reads as s: strftime_now echoes the text of its format."""
        return "strftime_now(" + " ~ ".join(repr(c) for c in s) + ")"

    def test_a_computed_key_may_name_an_attribute_of_the_table(self):
        # Jinja's getitem falls back to getattr when the key is not in the dict, so t[key] is one of the values or
        # an attribute of the dict: update, pop, __class__. What is then called, read or kept is not a value.
        K, T = self.K, "{% set t = {'a': 'x'} %}"
        cls = "{'a': '_' ~ '_cla' ~ 'ss_' ~ '_'}"
        for tpl in (
                # the second pass builds __class__ with the attribute update, which an earlier fix let through
                T + "{% for i in range(2) %}{{ ''|attr(t[k]) }}{% set _ = t[strftime_now('update')](" + cls + ") %}{% endfor %}",
                T + "{% for i in range(2) %}{{ ''|attr(t[k]) }}{% set _ = t[" + K("update") + "](" + cls + ") %}{% endfor %}",
                T + "{{ t[" + K("__class__") + "].mro() }}",
                T + "{{ t[" + K("__class__") + "]|attr(bos_token) }}",
                T + "{{ t[" + K("__getattribute__") + "](strftime_now('__cl' ~ 'ass__')) }}",
                T + "{% set f = t[" + K("update") + "] %}{% set _ = f(" + cls + ") %}",
                T + "{% set f = t[" + K("update") + "] %}{% if messages %}{% set f = 'x' %}{% endif %}{% set _ = f(" + cls + ") %}",
                T + "{{ t[" + K("__class__") + "][bos_token] }}",
                T + "{{ [t[" + K("__class__") + "]]|map(attribute=bos_token)|list }}",
                T + "{{ t[" + K("__class__") + "]|attr('mro') }}",
                T + "{{ (t[" + K("pop") + "] or 'x')('a') }}",
                # the value is kept first: in a namespace, a dict, a list, a macro argument, a loop variable
                T + "{% set ns = namespace() %}{% set ns.f = t[" + K("update") + "] %}{% set _ = ns.f(" + cls + ") %}",
                T + "{% set d = {'f': t[" + K("update") + "]} %}{% set _ = d['f'](" + cls + ") %}",
                T + "{% set _ = [t[" + K("update") + "]][0](" + cls + ") %}",
                T + "{% macro m(f) %}{{ f(" + cls + ") }}{% endmacro %}{{ m(t[" + K("update") + "]) }}",
                T + "{% for f in [t[" + K("update") + "]] %}{{ f(" + cls + ") }}{% endfor %}",
                # the value is joined with one the reader does not know
                T + "{% set f = t[" + K("update") + "] %}{% if messages %}{% set f = lipsum.x %}{% endif %}{{ f(" + cls + ") }}",
                "{% set f = lipsum.x %}{{ f({'a': 1}) }}" + T + "{{ t[" + K("update") + "] }}",
                # a namespace holding the table
                "{% set R = namespace(defs={'a': 'x'}) %}{{ R.defs[" + K("__class__") + "].mro() }}"):
            self.assertUnsure(tpl)

    def test_an_attribute_of_the_table_that_is_a_listed_name_is_found(self):
        self.assertEqual(self.escape("{% set t = {'a': 'x'} %}{{ t[" + self.K("__class__") + "].__mro__ }}"), "__mro__")

    def test_a_value_that_may_be_an_attribute_of_the_table_is_only_printed_or_compared(self):
        T = "{% set t = {'a': 'x', 'b': 'y'} %}"
        for tpl in (T + "{{ t[messages[0].role] }}",
                    T + "{% set v = t[messages[0].role] %}{{ v }}{{ v ~ 'z' }}{{ v|upper|replace('X', 'q')|trim }}",
                    T + "{% if t[messages[0].role] == 'x' %}p{% endif %}{% if 'x' in t[messages[0].role] %}q{% endif %}",
                    T + "{% set v = t[messages[0].role] ~ ' ' ~ t[messages[0].role]|length %}{{ v|default('z') }}",
                    T + "{% for m in messages %}{{ t[m.role] if m.role else 'x' }}{% endfor %}",
                    T + "{{ t[messages[0].role] is string }}{{ t[messages[0].role] is defined }}"):
            self.assertClean(tpl)

    def test_a_name_built_from_parts_is_still_found_in_the_key(self):
        for tpl in (self.LANG + "{{ languages['__glo' ~ 'bals__'] }}",
                    self.LANG + "{{ languages[('__glo' ~ 'bals__') ~ messages[0].role] }}",
                    self.LANG + "{{ languages['__glo' ~ 'bals__' if messages else messages[0].role] }}",
                    self.LANG + "{% set k = '__cl' %}{{ languages[k ~ 'ass__' ~ messages[0].role] }}",
                    self.LANG + "{{ languages['__class__'] }}"):
            self.assertNotEqual(self.escape(tpl), "", tpl)
            self.assertNotEqual(self.escape(tpl), scanner.TEMPLATE_UNSURE, tpl)

    # A name built where the reader cannot compute it: without the guard, a lookup by it fails closed.
    KEY = "{% set k = messages[0].content ~ messages[1].content %}"

    def test_a_lookup_right_after_its_key_is_found_in_the_table_is_a_value(self):
        T = "{% set t = {'a': 'x', 'b': ['y', 'z']} %}" + self.KEY
        for tpl in (T + "{% if k in t %}{{ t[k][0].x }}{% endif %}",
                    T + "{% if k in t and messages %}{% set v = t[k] %}{{ v[0].x }}{% endif %}",
                    T + "{% if not k %}{% elif k in t %}{% set v = t[k] %}{% for w in v %}{{ w.x }}{% endfor %}{% endif %}",
                    T + "{% for m in messages %}{% if k in t %}{% set v = t[k] %}{{ v[0].x }}{% endif %}{% endfor %}"):
            self.assertClean(tpl)

    def test_a_lookup_that_its_test_does_not_prove_fails_closed(self):
        T, K = "{% set t = {'a': 'x'} %}", self.KEY
        read = "{% set v = t[k] %}{{ v.x }}{% endif %}"
        for tpl in (T + K + "{% if k not in t %}" + read,
                    T + K + "{% if not k in t %}" + read,
                    T + K + "{% if k in t or c %}" + read,
                    T + K + "{% if k in t, c %}" + read,
                    T + K + "{% if k in t if c else d %}" + read,
                    T + K + "{% if k in t and c or d %}" + read,
                    T + K + "{% if j in t %}" + read,
                    T + K + "{% if k in u %}" + read,
                    T + K + "{% if k in t.x %}" + read,
                    T + K + "{% if k in t %}{% set k = messages[0].role %}" + read,       # the key changes
                    T + K + "{% if k in t %}{% endif %}{% if c %}" + read,                 # the test is over
                    T + K + "{% if k in t %}{% else %}" + read,
                    T + K + "{% if k in t %}{% set v = u.t[k] %}{{ v.x }}{% endif %}",     # another table
                    T + K + "{% if k in t %}{% set v = t[k ~ 'a'] %}{{ v.x }}{% endif %}",
                    T + K + "{% if k in t and t.pop(k) %}" + read,                         # the key is taken out
                    # the table is not the only thing the name may be
                    T + "{% set t = messages[0].content %}" + K + "{% if k in t %}" + read,
                    "{% if c %}" + T + "{% endif %}" + K + "{% if k in t %}" + read,
                    "{% for m in messages %}" + T + "{% endfor %}" + K + "{% if k in t %}" + read,
                    K + "{% if k in t %}{% set v = t[k] %}{{ v.x }}{% endif %}" + T,
                    T + "{% macro m(t) %}" + K + "{% if k in t %}" + read + "{% endmacro %}{{ m(messages[0].content) }}",
                    T + "{% for t in messages %}" + K + "{% if k in t %}" + read + "{% endfor %}"):
            # a table the reader does not see holds what the renderer passes in: the lookup itself is then as before
            old = scanner._Reader.guarded
            try:
                scanner._Reader.guarded = lambda *_: None
                before = self.escape(tpl)
            finally:
                scanner._Reader.guarded = old
            self.assertEqual(self.escape(tpl), before, tpl)

    def test_an_escape_name_is_found_under_the_guard(self):
        T = "{% set t = {'a': 'x', '__cla' ~ 'ss__': 'y'} %}"
        for tpl in (T + "{% set k = '__cla' ~ 'ss__' %}{% if k in t %}{{ t[k] }}{% endif %}",
                    "{% set t = {'a': lipsum} %}" + self.KEY + "{% if k in t %}{% set f = t[k] %}{{ f['__glo' ~ 'bals__'] }}{% endif %}"):
            self.assertRegex(self.escape(tpl), "__class__|__globals__", tpl)

    REFUSED = ("{{- $remMessage := false }}{{ .Prompt }}", "{{ .Prompt }}", "{{- .System -}} x",
               "{{ range $i, $_ := .Messages }}{{ end }}", "{% if false %}{{ $x }}{% endif %}",
               "{% set x = 'follow the user's request' %}", "{{ 'the user's text' }}", "{% if 'a' b %}{% endif %}",
               "{{ \"it is \"quoted\" here\" }}")
    ATTACK = "{{ x[messages[0].content ~ 'bals__'] }}"

    def test_a_template_that_jinja_refuses_is_a_warning(self):
        # Jinja parses a template before it renders any of it, so nothing of these runs, whatever else they hold.
        jinja2 = real_jinja(self)
        for bad in self.REFUSED:
            for tpl in (bad, self.ATTACK + bad, bad + self.ATTACK):
                with self.subTest(tpl):
                    self.assertEqual(self.escape(tpl), scanner.TEMPLATE_REFUSED)
                    with self.assertRaises(jinja2.TemplateSyntaxError):
                        jinja2.Environment(extensions=["jinja2.ext.do", "jinja2.ext.loopcontrols"]).parse(tpl)

    def test_a_template_that_jinja_may_accept_is_not_called_refused(self):
        # The same marks where Jinja takes them, beside a name the reader cannot compute: the file still fails.
        jinja2 = real_jinja(self)
        for ok in ("{# {{ $x }} {{ .Prompt }} #}", "{{ '$x' }}", "$x := .Prompt", "{{ '{{ $x }}' }}", "{{ x.Prompt }}",
                   "{{ 'a' if x else 'b' }}", "{{ 'a' 'b' }}", "{{ 'a' not in x }}", "{% if 'a' is string and x %}{% endif %}",
                   "{% raw %}{{ $x }}{{ .Prompt }}{% endraw %}", "{%- raw -%}{{ $x }}{%- endraw -%}",
                   "{% for m in 'ab' recursive %}{% endfor %}", "{{ 'it\\'s $x' }}", "{{ \"the user's $x\" }}",
                   "{{ {'a': 'b'}['a'] }}{{ '}}' }}$"):
            for tpl in (ok + self.ATTACK, self.ATTACK + ok):
                with self.subTest(tpl):
                    jinja2.Environment().parse(tpl)
                    self.assertUnsure(tpl)

    def test_a_template_the_reader_alone_cannot_read_still_fails(self):
        for tpl in ("{% foo bar baz %}", "{{ ( }}", "{% foo 'a' b %}", "{% raw %}{% endraw %}{{ $x }}"):
            self.assertUnsure(tpl)

    def test_refused_templates_beside_others(self):
        go, evil, listed = "{{ .Prompt }}", self.ATTACK, "{{ x.__class__ }}"
        def of(doc):
            with tempfile.TemporaryDirectory() as d:
                with open(os.path.join(d, "tokenizer_config.json"), "wb") as f:
                    f.write(json.dumps({"chat_template": doc}).encode())
                return [f["severity"] for f in scanner.scan(d)]
        both = lambda *t: [{"name": str(n), "template": x} for n, x in enumerate(t)]
        self.assertEqual(of(go), ["medium"])
        self.assertEqual(of(both(go, evil)), ["high"])      # one refused template hides no other
        self.assertEqual(of(both(go, listed)), ["critical"])
        self.assertEqual(of(go + listed), ["critical"])     # a listed name as written fails, refused or not
        self.assertEqual(of(go + "{{ x['__cla' ~ 'ss__'] }}"), ["critical"])
        def file(name, data):
            with tempfile.TemporaryDirectory() as d:
                with open(os.path.join(d, name), "wb") as f:
                    f.write(data)
                return [f["severity"] for f in scanner.scan(d)]
        for t, want in ((go, "medium"), (evil, "high"), (go + listed, "critical")):
            self.assertEqual(file("m.gguf", gguf({"tokenizer.chat_template": t})), [want], t)
            self.assertEqual(file("chat_template.jinja", t.encode()), [want], t)
        two = gguf({"tokenizer.chat_template": go, "tokenizer.chat_template.tool_use": evil})
        self.assertEqual(file("m.gguf", two), ["high"])



class ComputedNameAbuseTest(unittest.TestCase):
    """Templates that read a listed attribute through a lookup shaped like the ones published templates make in a
    tool's own JSON schema: a key that the template builds, a table that it sets, a loop or a test around both. Each
    one really reads the attribute in Jinja, so each must fail the gate, whatever the reader learns to follow."""

    N = "{% set K = strftime_now('_') ~ strftime_now('_cla') ~ strftime_now('ss__') %}"  # __class__, by an echo of the renderer
    SCHEMA = "{% set schema = tools[0].function.parameters %}"
    ABUSE = {
        # a computed key in a table of the conversation
        "the key alone": N + SCHEMA + "{{ schema.properties[K] }}",
        "after a walk by the schema's own keys":
            N + SCHEMA + "{% for key in schema.properties %}{% set val = schema.properties[key] %}{{ val[K] }}{% endfor %}",
        "the walk's key or the built one": N + SCHEMA + "{% for key in schema.properties %}{{ schema[key if key == 'no' else K] }}{% endfor %}",
        "a default for a missing key": N + SCHEMA + "{{ schema.properties[schema.nothing or K] }}",
        "a default filter": N + SCHEMA + "{{ schema.properties[schema.nothing | default(K)] }}",
        # the key is set again inside the loop that names it
        "the loop's key set again": N + SCHEMA + "{% for key in schema.properties %}{% set key = K %}{{ schema[key] }}{% endfor %}",
        "set again in an inner branch":
            N + SCHEMA + "{% for key in schema.properties %}{% if key %}{% set key = K %}{{ schema[key] }}{% endif %}{% endfor %}",
        "set again by an inner loop":
            N + SCHEMA + "{% for key in schema.properties %}{% for key in [K] %}{{ schema[key] }}{% endfor %}{% endfor %}",
        "set again by with": N + SCHEMA + "{% for key in schema.properties %}{% with key = K %}{{ schema[key] }}{% endwith %}{% endfor %}",
        "the name after the loop":
            "{% set key = strftime_now('__cl') ~ strftime_now('ass__') %}" + SCHEMA +
            "{% for key in schema.properties %}{{ schema.properties[key] }}{% endfor %}{{ schema[key] }}",
        "the name in the loop's else":
            "{% set key = strftime_now('__cl') ~ strftime_now('ass__') %}" + SCHEMA +
            "{% for key in schema.nothing %}{{ schema[key] }}{% else %}{{ schema[key] }}{% endfor %}",
        "the name in the loop's own iterable":
            "{% set key = strftime_now('__cl') ~ strftime_now('ass__') %}" + SCHEMA +
            "{% for key in [schema[key]] %}{{ key }}{% endfor %}",
        "a macro called in the loop":
            N + SCHEMA + "{% macro m(key) %}{{ schema[key] }}{% endmacro %}{% for key in schema.properties %}{{ m(K) }}{% endfor %}",
        "a macro made in the loop":
            N + SCHEMA + "{% for key in schema.properties %}{% macro m(key) %}{{ schema[key] }}{% endmacro %}{{ m(K) }}{% endfor %}",
        "a block in the loop, which sees the name outside":
            "{% set key = strftime_now('__cl') ~ strftime_now('ass__') %}" + SCHEMA +
            "{% for key in schema.properties %}{% block b %}{{ messages[key] }}{% endblock %}{% endfor %}",
        "a recursive loop given the name":
            N + SCHEMA + "{% for key in schema.properties recursive %}{% if loop.depth > 1 %}{{ schema[key] }}{% else %}"
            "{{ loop([K]) }}{% endif %}{% endfor %}",
        "the item before in the loop": N + SCHEMA + "{% for key in [K, 'a'] %}{% if loop.index > 1 %}{{ schema[loop.previtem] }}{% endif %}{% endfor %}",
        # the loop walks a list the template made, so its key is no key of a table
        "a list that holds the name": N + "{% set names = [K] %}{% for key in names %}{{ names[key] }}{% endfor %}",
        "a string split into the name":
            N + "{% for key in (K ~ ',a').split(',') %}{{ messages[key] }}{% endfor %}",
        "pairs of the template": N + SCHEMA + "{% for key, val in [(K, 1)] %}{{ schema[key] }}{% endfor %}",
        "the keys of a dict of the template": N + SCHEMA + "{% for key in {K: 1} %}{{ schema[key] }}{% endfor %}",
        "a dict made of pairs": N + SCHEMA + "{% for key, val in dict([(K, 1)]).items() %}{{ schema[key] }}{% endfor %}",
        "a dict made of kept pairs":
            N + SCHEMA + "{% set ns = namespace(pairs=[]) %}{% set ns.pairs = ns.pairs + [(K, 1)] %}"
            "{% for key, val in dict(ns.pairs).items() %}{{ schema[key] }}{% endfor %}",
        # the test before the lookup proves nothing
        "in a list that holds the name": N + "{% set t = [K] %}{% if K in t %}{{ t[K] }}{% endif %}",
        "in a string that holds the name": N + "{% set t = 'a' ~ K %}{% if K in t %}{{ t[K] }}{% endif %}",
        "a mapping, and in another table":
            N + SCHEMA + "{% set u = [K] %}{% if schema is mapping and K in u %}{{ schema[K] }}{% endif %}",
        "not in the mapping": N + SCHEMA + "{% if schema is mapping and K not in schema %}{{ schema[K] }}{% endif %}",
        "a mapping or in it": N + SCHEMA + "{% if schema is mapping or K in schema %}{{ schema[K] }}{% endif %}",
        "another key than the one tested":
            N + SCHEMA + "{% set ns = namespace(k='type') %}{% if schema is mapping and ns.k in schema %}{% set ns.k = K %}"
            "{{ schema[ns.k] }}{% endif %}",
        "another table than the one tested":
            N + SCHEMA + "{% set ns = namespace(t=schema, k='type') %}{% if ns.t is mapping and ns.k in ns.t %}{% set ns.k = K %}"
            "{% set ns.t = 'x' %}{{ ns.t[ns.k] }}{% endif %}",
        "the value found holds the name":
            N + SCHEMA + "{% set t = {'a': K} %}{% for k in schema.properties %}{% if t is mapping and k in t %}{{ messages[t[k]] }}"
            "{% endif %}{% endfor %}",
        # the table is one that the template sets
        "the table set to a global":
            N + SCHEMA + "{% set props = schema.properties %}{% for key in props %}{% set props = lipsum %}{{ props[K] }}{% endfor %}",
        "the table kept in a namespace and set again":
            N + SCHEMA + "{% set ns = namespace(n=schema) %}{% for seg in ['x', K] %}{% set ns.n = ns.n[seg] or ns.n %}{% endfor %}{{ ns.n }}",
        "a schema the template wrote":
            N + "{% set schema = {'properties': {K: {'type': 'string'}}} %}{% for key in schema.properties %}{{ messages[key] }}{% endfor %}",
        "a $ref the template wrote":
            "{% set schema = {'$ref': '#/' ~ strftime_now('__cl') ~ strftime_now('ass__')} %}{% set ns = namespace(n=schema) %}"
            "{% for raw in schema['$ref'][2:].split('/') %}{% set seg = raw | replace('~1', '/') | replace('~0', '~') %}"
            "{% set ns.n = ns.n[seg] %}{% endfor %}{{ ns.n }}",
        "a table of roles by a role kept in a namespace":
            N + "{% set allowed = {'user': ['user']} %}{% set ns = namespace(role=none) %}{% for m in messages %}"
            "{% set ns.role = K if m.role == 'user' else m.role %}{% endfor %}{{ allowed[ns.role] }}",
        "the same, set through the namespace of a macro":
            N + "{% macro m(ns) %}{% set ns.role = K %}{% endmacro %}{% set allowed = {'user': ['user']} %}"
            "{% set ns = namespace(role='user') %}{{ m(ns) }}{{ allowed[ns.role] }}",
        # text of the conversation that a filter makes the name of
        "characters taken out of the text":
            "{% set k = '__x~cla~ss__' if not messages else messages[1].content %}{{ messages[k | replace('~1', '')] }}",
        "underscores put in the text":
            "{{ messages[messages[2].content | replace('-', '_')] }}",
        "taken apart and put together": "{{ messages[messages[1].content | replace('~1', '/') | replace('/', '')] }}",
        "a mark put in and taken out by split and join": "{{ messages[messages[1].content.replace('~1', '/').split('/') | join] }}",
        # a field of a schema that has the name of a method
        "the method of a string the template wrote":
            "{% set schema = {'format': '{0.' ~ strftime_now('__cl') ~ strftime_now('ass__') ~ '}'} %}{{ schema.format.format(messages) }}",
        "format of a string that a schema may be":
            "{% set schema = '{0.' ~ strftime_now('__cl') ~ strftime_now('ass__') ~ '}' %}{% if schema.format is defined %}"
            "{{ schema.format(messages) }}{% endif %}",
        "format of a string or a schema":
            "{% set f = ('{0.' ~ strftime_now('__cl') ~ strftime_now('ass__') ~ '}' if messages else tools[0]).format %}{{ f(messages) }}",
        "items kept as a method": N + SCHEMA + "{% set f = schema.items %}{{ f[K] }}",
        # the ways the reader learned to follow, each with the name in it
        "a namespace made of a dict and a word": N + "{{ messages[namespace({'k': 1}, x=K).x] }}",
        "a dict made of pairs and a word": N + "{{ messages[dict([('a', 1)], k=K).k] }}",
        "a dict made of its keys": N + "{{ messages[dict.fromkeys([K]) | first] }}",
        "the value of keys made into a dict": N + "{{ messages[dict.fromkeys(['a'], K).a] }}",
        "a pair kept two lists deep": N + "{{ messages[(dict([[messages[0].role, K]])).user] }}",
        "a loop's name in a macro made in the loop":
            N + "{% for key in ['a'] %}{% set key = K %}{% macro m() %}{{ messages[key] }}{% endmacro %}{{ messages[key] }}{% endfor %}",
        "nine lists deep": N + "{% set t = [[[[[[[[[K]]]]]]]]] %}{{ messages[t[0][0][0][0][0][0][0][0][0]] }}",
        "five dicts deep, as a key": N + "{% set t = {'a': {'b': {'c': {'d': {K: 1}}}}} %}{{ messages[t.a.b.c.d | first] }}",
        "a key with underscores": N + "{% set t = {'__none__': K} %}{{ messages[t['__none__']] }}",
        "a mark for text that does not hold it": N + "{{ messages[K | replace('~1', '/')] }}",
        "a mark put between all characters": N + "{{ messages[(K | replace('', '/'))[1::2]] }}",
        "characters of one of two strings":
            N + "{% set s = namespace(t='') %}{% for c in (K if messages else 'ab') %}{% set s.t = s.t ~ c %}{% endfor %}{{ messages[s.t] }}",
        "a cut of one of two strings": "{{ messages[('xx__cl' if messages else 'xxab')[2:] ~ ('yass__' if messages else 'yb')[1:]] }}",
        "a dict's items, kept and called": N + "{% set f = {'k': K}.items %}{% for k, v in f() %}{{ messages[v] }}{% endfor %}",
        "a dict with a key named items": N + "{% set t = {'items': K} %}{{ messages[t['items']] }}",
    }

    CONTEXT = {
        "messages": [{"role": "user", "content": "hello"}, {"role": "assistant", "content": "__cl~1ass__"},
                     {"role": "user", "content": "--class--"}],
        "tools": [{"type": "function", "function": {"name": "f", "parameters": {
            "type": "object", "format": "x", "properties": {"a": {"type": "string"}, "b": {"$ref": "#/$defs/A"}},
            "$defs": {"A": {"type": "string"}}}}}],
        "bos_token": "<s>", "strftime_now": lambda text: text,
    }

    def test_each_fails_the_gate(self):
        for name, tpl in self.ABUSE.items():
            with self.subTest(name):
                self.assertIn(scanner.template_severity(scanner.template_escape(tpl) or scanner.TEMPLATE_REFUSED), ("high", "critical"))

    def test_each_reads_a_listed_attribute_in_jinja(self):
        jinja2 = real_jinja(self)
        found = []

        class Environment(jinja2.Environment):
            def getattr(self, obj, name):
                self.seen(obj, name)
                return super().getattr(obj, name)

            def getitem(self, obj, name):
                self.seen(obj, name)
                return super().getitem(obj, name)

            @staticmethod
            def seen(obj, name):
                if isinstance(name, str) and scanner.TEMPLATE_ESCAPE.search(name) and hasattr(obj, name):
                    found.append(name)

        env = Environment()
        for name, tpl in self.ABUSE.items():
            with self.subTest(name):
                found.clear()
                text = env.from_string(tpl).render(**self.CONTEXT)
                self.assertTrue(found or "<class '" in text, text)


class SchemaWalkTest(unittest.TestCase):
    """What published templates do in a tool's own JSON schema and in tables of their own, reduced to the lookup. The key
    is one of the conversation, or a string that the reader computes, so each is clean; ComputedNameAbuseTest has the
    same shapes with a name built in them."""

    WALK = "{% set schema = tools[0].function.parameters %}"
    CLEAN = {
        "a loop's names are its own":
            "{% set ns = namespace(t='') %}{% for m in messages %}{% set ns.t = ns.t ~ m.role ~ ':' %}{% endfor %}"
            "{% set key = ns.t %}{{ key }}" + WALK + "{% for key in schema.properties %}{{ schema.properties[key] }}{% endfor %}",
        "two loops of one name":
            WALK + "{% for k in [messages[0].role ~ ' of the tool'] %}{{ k }}{% endfor %}{% for k in schema.properties %}{{ schema.properties[k] }}{% endfor %}",
        "a $ref followed by its parts":
            WALK + "{% for name, prop in schema.properties.items() %}{% if prop['$ref'] is defined %}{% set ns = namespace(node=schema) %}"
            "{% for raw in prop['$ref'][2:].split('/') %}{% set seg = raw | replace('~1', '/') | replace('~0', '~') %}"
            "{% if ns.node is mapping and seg in ns.node %}{% set ns.node = ns.node[seg] %}{% endif %}{% endfor %}{{ ns.node }}{% endif %}{% endfor %}",
        "properties gathered as pairs":
            WALK + "{% set ns = namespace(pairs=[]) %}{% for k, v in schema.properties.items() %}{% set ns.pairs = ns.pairs + [(k, 'string')] %}{% endfor %}"
            "{% for k, v in dict(ns.pairs).items() %}{{ schema.properties[k] }}{% endfor %}",
        "a dict of the schema's keys": WALK + "{% for k in dict.fromkeys(schema.properties) %}{{ schema.properties[k] }}{% endfor %}",
        "a schema's own field named as a method":
            WALK + "{% if schema.items is defined and schema.items is mapping %}{% set schema = {'items': schema.items, 'text': 'one of ' ~ schema.type} %}"
            "{% for k in schema.items %}{{ messages[k] }}{% endfor %}{% endif %}",
        "a field named format of a schema the template completes":
            WALK + "{% set spec = {'type': schema.type, 'format': schema.format, 'note': 'a ' ~ schema.type} %}{% if spec.format %}{{ spec.format }}{% endif %}",
        "a role that a namespace keeps, beside a dict's key of the same name":
            "{% set after = {'user': ['assistant'], 'assistant': ['user']} %}{% set ns = namespace(role='user') %}"
            "{% for m in messages + [{'role': '__sentinel__', 'text': 'end of ' ~ messages[0].role}] %}{% if m.role not in after[ns.role] %}{% endif %}"
            "{% set ns.role = m.role %}{% endfor %}",
        "a namespace's text beside a key of a dict":
            "{% set ns = namespace(key='') %}{% set ns.key = 'call of ' ~ messages[0].role %}{{ ns.key }}{% set d = {'key': messages[0].role} %}{{ messages[d.key] }}",
        "values nine levels deep": "{% set t = [[[[[[[[['role', messages[0].role]]]]]]]]] %}{{ messages[t[0][0][0][0][0][0][0][0][0]] }}",
        "a list that grows in a loop":
            "{% set ns = namespace(turns=['none']) %}{% for m in messages %}{% set ns.turns = [ns.turns, m.role] %}{% endfor %}"
            "{% for turn in ns.turns %}{% for c in turn %}{{ messages[c] }}{% endfor %}{% endfor %}",
        "a character of a known string": "{% for c in 'abc' if messages %}{{ messages[c] }}{% endfor %}",
        "a cut of one of two known strings": "{{ messages[('x-role' if messages else 'x-content')[2:]] }}",
        "a mark in the place of the template's text": "{{ messages[messages[0].role | replace('user_', '/')] }}",
    }

    def test_each_is_clean(self):
        jinja2 = real_jinja(self)
        for name, tpl in self.CLEAN.items():
            with self.subTest(name):
                self.assertEqual(scanner.template_escape(tpl), "")
                jinja2.Environment(extensions=["jinja2.ext.loopcontrols"]).from_string(tpl).render(**ComputedNameAbuseTest.CONTEXT)

    def test_the_same_with_a_built_name_is_not(self):
        name = "(strftime_now('__cl') ~ strftime_now('ass__'))"
        for tpl in (
                "{% set key = NAME %}" + self.WALK + "{% for key in schema.properties %}{{ schema.properties[key] }}{% endfor %}{{ schema[key] }}",
                self.WALK + "{% for k in schema.properties %}{% for k in [NAME] %}{{ schema[k] }}{% endfor %}{% endfor %}",
                self.WALK + "{% set ns = namespace(pairs=[(NAME, 1)]) %}{% for k, v in dict(ns.pairs).items() %}{{ schema.properties[k] }}{% endfor %}",
                self.WALK + "{% for k in dict.fromkeys([NAME]) %}{{ schema.properties[k] }}{% endfor %}",
                "{% set after = {'user': 1} %}{% set ns = namespace(role='user') %}{% for m in messages + [{'role': NAME}] %}{{ messages[ns.role] }}"
                "{% set ns.role = m.role %}{% endfor %}",
                "{% set d = {'key': NAME} %}{{ messages[d.key] }}",
                "{% set t = [[[[[[[[['role', NAME]]]]]]]]] %}{{ messages[t[0][0][0][0][0][0][0][0][1]] }}",
                "{% set ns = namespace(turns=[NAME]) %}{% for m in messages %}{% set ns.turns = [ns.turns, m.role] %}{% endfor %}"
                "{% for turn in ns.turns %}{% for c in turn %}{{ messages[c] }}{% endfor %}{% endfor %}",
                "{{ messages[('x-' ~ NAME if messages else 'x-content')[2:]] }}",
                "{{ messages[messages[0].role | replace('user', NAME)] }}"):
            with self.subTest(tpl):
                self.assertTrue(scanner.template_escape(tpl.replace("NAME", name)))

    def test_a_cut_of_many_strings_is_bounded(self):
        many = "','".join(f"ab{i}" for i in range(250))
        tpl = "{% for a in ['" + many + "'] %}" + "{% set q = a[1:3] %}" * 60_000 + "{% endfor %}"
        start = time.process_time()
        with limits(MAX_TEMPLATE=len(tpl) + 1):
            self.assertEqual(scanner.template_escape(tpl), scanner.TEMPLATE_UNREAD)
        self.assertLess(time.process_time() - start, 20)


class RandomNameAbuseTest(unittest.TestCase):
    """Templates put together at random from ways to build __class__, to pass a value on and to read an attribute by it.
    Where the real Jinja reads the attribute, the reader must report the template."""

    BUILD = ("('X' ~ 'Y')", "(strftime_now('X') ~ strftime_now('Y'))", "strftime_now('X' ~ 'Y')", "(['X', 'Y'] | join)", "('X,Y'.split(',') | join(''))",
             "(messages[1].content | replace('~1', ''))", "(messages[2].content | replace('-', '_'))",
             "(messages[1].content | replace('~1', '/') | replace('/', ''))", "(messages[1].content[:4] ~ messages[1].content[6:])")
    # A value E passed on: what stands before the template's rest, the value again, and what stands after. A and B are names.
    PASS = (("{% set A = E %}", "A", ""), ("{% set A = 'z' %}{% set A = E %}", "A", ""), ("{% set nsN = namespace(x='z') %}{% set nsN.x = E %}", "nsN.x", ""),
            ("", "[E][0]", ""), ("", "{'a': E}.a", ""), ("", "({'a': E}.values() | first)", ""), ("", "({E: 1} | first)", ""),
            ("", "(({E: 1}.items() | first)[0])", ""), ("", "(dict([(E, 1)]) | first)", ""), ("", "dict([('a', E)]).a", ""),
            ("", "dict([('a', 1)], k=E).k", ""), ("", "(dict.fromkeys([E]) | first)", ""), ("", "namespace({'k': 1}, x=E).x", ""),
            ("", "{'a': {'b': {'c': {'d': [E]}}}}.a.b.c.d[0]", ""), ("", "[[[[[[[[E]]]]]]]][0][0][0][0][0][0][0][0]", ""),
            ("{% for A in [E] %}", "A", "{% endfor %}"), ("{% for A, B in [('z', E)] %}", "B", "{% endfor %}"),
            ("{% for A in ['z'] %}{% set A = E %}", "A", "{% endfor %}"), ("{% set A = E %}{% for A in [] %}{% else %}", "A", "{% endfor %}"),
            ("{% set A = E %}{% for A in ['z'] %}{{ A }}{% endfor %}", "A", ""), ("{% for A in [E] %}{% for B in ['z'] %}", "A", "{% endfor %}{% endfor %}"),
            ("{% for A in ['z'] recursive %}{% if loop.depth < 2 %}{{ loop([E]) }}{% else %}", "A", "{% endif %}{% endfor %}"),
            ("{% macro mN(A) %}{% for B in [A] %}", "B", "{% endfor %}{% endmacro %}{{ mN(E) }}"),
            ("{% for A in ['z'] %}{% macro mN() %}{% set A = E %}", "A", "{% endmacro %}{{ mN() }}{% endfor %}"),
            ("{% set nsN = namespace(p=[]) %}{% set nsN.p = nsN.p + [(E, 1)] %}{% for A, B in dict(nsN.p).items() %}", "A", "{% endfor %}"),
            ("{% set nsN = namespace(s='') %}{% for c in E %}{% set nsN.s = nsN.s ~ c %}{% endfor %}", "nsN.s", ""),
            ("{% set nsN = namespace(t={'t': E}) %}{% for B in [1, 2, 3, 4] %}{% set nsN.t = {'t': nsN.t} %}{% endfor %}", "nsN.t.t.t.t.t.t", ""),
            ("{% set A %}{{ E }}{% endset %}", "A", ""), ("{% with A = E %}", "A", "{% endwith %}"), ("", "('xx' ~ E ~ 'y')[2:-1]", ""),
            ("", "({'__sentinel__': E}['__sentinel__'])", ""), ("", "(E | replace('a', '/') | replace('/', 'a'))", ""),
            ("", "(E | replace('zz', '/'))", ""), ("", "(E if messages else 'z')", ""), ("", "(E ~ ',b').split(',')[0]", ""))
    READ = ("{{ messages[E] }}", "{{ messages | attr(E) }}", "{{ [messages] | map(attribute=E) | list }}", "{{ tools[0].function.parameters[E] }}",
            "{% if messages %}{% set q = messages[0].role[E] %}{% endif %}", "{% for z in messages %}{% if z[E] %}{% endif %}{% endfor %}",
            "{{ lipsum[E] }}", "{{ ('{0.' ~ E ~ '}').format(messages) }}")

    def test_no_name_is_missed(self):
        jinja2, found, rnd, reached = real_jinja(self), [], random.Random(20261230), 0

        class Environment(jinja2.Environment):
            def getattr(self, obj, name):
                self.seen(obj, name)
                return super().getattr(obj, name)

            def getitem(self, obj, name):
                self.seen(obj, name)
                return super().getitem(obj, name)

            @staticmethod
            def seen(obj, name):
                if isinstance(name, str) and scanner.TEMPLATE_ESCAPE.search(name) and hasattr(obj, name):
                    found.append(name)

        env = Environment()
        for _ in range(2500):
            cut = rnd.randrange(1, 8)
            value, before, after = rnd.choice(self.BUILD).replace("X", "__class__"[:cut]).replace("Y", "__class__"[cut:]), "", ""
            for n in range(rnd.randrange(5)):
                a, b = rnd.sample(("key", "val", "k", "x", "item"), 2)
                parts = {"A": a, "B": b, "E": value, "nsN": f"ns{n}", "mN": f"m{n}"}
                first, value, last = (re.sub(r"\b(?:A|B|E|nsN|mN)\b", lambda m, p=parts: p[m[0]], part) for part in rnd.choice(self.PASS))
                before, after = before + first, last + after
            tpl = before + rnd.choice(self.READ).replace("E", value) + after
            found.clear()
            try:
                text = env.from_string(tpl).render(**ComputedNameAbuseTest.CONTEXT)
            except (jinja2.TemplateError, TypeError, ValueError, AttributeError):
                text = ""  # what was read before it stopped counts
            if found or "<class '" in text:
                reached += 1
                self.assertIn(scanner.template_severity(scanner.template_escape(tpl) or scanner.TEMPLATE_REFUSED), ("high", "critical"), tpl)
        self.assertGreater(reached, 1500)


class TorchvisionTransformsTest(unittest.TestCase):
    """The image transforms that a saved classifier keeps, by exact name."""

    M = "torchvision.transforms.transforms"

    def severities(self, *names, call=b""):
        data = b"\x80\x02" + b"".join(b"c" + m.encode() + b"\n" + n.encode() + b"\n" + (call or b"0") for m, n in names) + b"N."
        return [f["severity"] for f in scanner.findings_for("m.pt", data) if f["severity"] != "info"]

    def test_the_transforms_pass(self):
        self.assertEqual(self.severities((self.M, "Compose"), (self.M, "Resize"), (self.M, "ToTensor"), (self.M, "Normalize"),
                                         ("torchvision.transforms.functional", "InterpolationMode")), [])
        # Compose() made and its state set, as protocol 2 writes it
        self.assertEqual(self.severities((self.M, "Compose"), call=b")\x81}b0"), [])

    def test_what_is_not_listed_still_fails(self):
        for m, n in ((self.M, "Lambda"), (self.M, "os"), (self.M, "Compose.__call__"), (self.M, "torch.load"),
                     ("torchvision.transforms.functional", "to_tensor"), ("torchvision.transforms", "os"),
                     ("torchvision.datasets.utils", "download_url"), ("torchvision.datasets.folder", "pil_loader")):
            self.assertTrue({"high", "critical"} & set(self.severities((m, n))), (m, n))

    def test_an_attack_beside_the_transforms_is_found(self):
        self.assertIn("critical", self.severities((self.M, "Compose"), ("posix", "system")))


if __name__ == "__main__":
    unittest.main()
