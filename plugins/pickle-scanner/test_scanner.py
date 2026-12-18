import base64
import bz2
import collections
import gzip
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
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(__file__))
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
        got = [f["severity"] for f in scanner.findings_for("x", glob_pickle(mod, name)) if f["detection_id"] == "CG-SC-001"]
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
        for mod, name in (("builtins", "map"), ("builtins", "filter"), ("builtins", "print"), ("mypkg.model", "Net"),
                          ("torch.nn.functional", "relu"), ("sklearn.utils", "some_function"),
                          ("transformers.utils", "run_thing"), ("torch", "manual_seed")):
            self.assertEqual(self.sev(mod, name), "high", f"{mod}.{name}")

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

    def test_large_json_is_scanned(self):
        # Padding a Keras config past 16 MiB used to skip it without a record.
        pad = " " * (17 * 1024 * 1024)
        cfg = '{"class_name": "Sequential", "pad": "' + pad + '", "config": {"layers": [{"class_name": "Lambda"}]}}'
        self.assertCritical("config.json", cfg.encode())
        # Large tokenizer files have no Keras config and stay clean.
        vocab = ",".join(f'"tok{i}": {i}' for i in range(1_200_000))
        self.assertEqual(self.scan("tokenizer.json", ('{"model": {"vocab": {' + vocab + "}}}").encode()), [])

    def test_gguf_template(self):
        evil = b"GGUF\x03\x00\x00\x00tokenizer.chat_template\x00{{ cycler.__init__.__globals__.os.popen('id') }}"
        self.assertCritical("model.gguf", evil)
        ok = b"GGUF\x03\x00\x00\x00tokenizer.chat_template\x00{% for m in messages %}{{ m.content }}{% endfor %}"
        self.assertEqual(self.scan("model.gguf", ok), [])

    def test_tokenizer_chat_template(self):
        # B264: the GGUF template check runs on the chat_template field of
        # tokenizer JSON, a string or a list of {name, template}.
        evil = "{{ cycler.__init__.__globals__.os.popen('id').read() }}"
        ok = "{% for m in messages %}<|{{ m.role }}|>{{ m.content }}{% endfor %}"
        for name, doc in (("tokenizer_config.json", {"tokenizer_class": "LlamaTokenizer", "chat_template": evil}),
                          ("chat_template.json", {"chat_template": evil}),
                          ("tokenizer_config.json", {"chat_template": [{"name": "default", "template": ok},
                                                                       {"name": "tool_use", "template": evil}]})):
            self.assertCritical(name, json.dumps(doc).encode())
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
        writes (B329)."""
        return (("model.gguf", b"GGUF\x03\x00\x00\x00tokenizer.chat_template\x00" + tpl.encode()),
                ("tokenizer_config.json", json.dumps({"chat_template": tpl}).encode()),
                ("large/tokenizer_config.json", json.dumps({"pad": " " * 16384, "chat_template": tpl}).encode()),
                ("chat_template.jinja", tpl.encode()))

    def test_template_names_built_from_parts(self):
        # B330: Jinja joins adjacent string literals and ~ or +, decodes
        # escapes in a literal, and reads x|attr('n') and x['n'] as x.n.
        with limits(MAX_TEMPLATE=8192):
            for tpl in TEMPLATE_EVASIONS:
                for name, data in self.template_files(tpl):
                    self.assertCritical(name, data)

    def test_template_names_built_with_filters(self):
        # B376: Jinja builds a name with literal-only filter chains (join,
        # format, replace, reverse, lower, upper) and from parts set in
        # separate {% set %} statements.
        with limits(MAX_TEMPLATE=8192):
            for tpl in TEMPLATE_FILTER_EVASIONS:
                for name, data in self.template_files(tpl):
                    self.assertCritical(name, data)

    def test_template_names_built_from_values(self):
        # B565: a name built from the values a loop target, a macro
        # parameter, a namespace attribute, a dict, a conditional
        # expression or a branch of an {% if %} may hold.
        with limits(MAX_TEMPLATE=8192):
            for tpl in TEMPLATE_VALUE_EVASIONS:
                for name, data in self.template_files(tpl):
                    self.assertCritical(name, data)
        # A value from the template's context stays unknown.
        for tpl in ("{{ lipsum|attr(messages[i] ~ 'bals__') }}",
                    "{% for m in messages %}{{ lipsum|attr(m ~ 'bals__') }}{% endfor %}",
                    "{% macro m(a) %}{{ lipsum|attr(a ~ 'bals__') }}{% endmacro %}{{ m(messages[0]) }}",
                    "{% if c %}{% set a = messages[0] %}{% endif %}{{ lipsum|attr(a ~ 'bals__') }}"):
            self.assertEqual(scanner.template_escape(tpl), "", tpl)
        # Jinja's scopes: a {% set %} in a loop, a macro or a {% with %}
        # does not last past it; a namespace attribute does.
        for tpl in ("{% set a = 'x' %}{% for i in ['__glo'] %}{% set a = i %}{% endfor %}{{ lipsum|attr(a ~ 'bals__') }}",
                    "{% set a = 'x' %}{% with b = 1 %}{% set a = '__glo' %}{% endwith %}{{ lipsum|attr(a ~ 'bals__') }}",
                    "{% set a = 'x' %}{% for i in ['a', 'b'] %}{% set a = a ~ '__glo' %}{% endfor %}{{ lipsum|attr(a ~ 'bals__') }}"):
            self.assertEqual(scanner.template_escape(tpl), "", tpl)

    def test_template_values_match_jinja(self):
        # B565: each evasion builds the name in real Jinja (rendered with a
        # recorder for the objects it reads names on, both ways of each
        # condition), so the reader's values are the ones Jinja renders.
        try:
            import jinja2
        except ImportError:
            self.skipTest("jinja2 is not installed")
        for tpl in TEMPLATE_VALUE_EVASIONS:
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

            for c in (True, False):
                jinja2.Environment().from_string(tpl).render(lipsum=Rec(), x=Rec(), c=c, d=not c)
            self.assertTrue(any(scanner.TEMPLATE_ESCAPE.search("lipsum." + str(n)) for n in names) or
                            "os" in names and "popen" in names, (tpl, names))

    def test_template_values_are_bounded(self):
        # B565: a name holds at most MAX_TEMPLATE_VALUES values, and one
        # block is read at most that many times over the values it reads;
        # past either, and past MAX_TEMPLATE_DEPTH nested statements, the
        # file fails closed, as past the token budget.
        import time
        many = ", ".join(f"'{i}'" for i in range(scanner.MAX_TEMPLATE_VALUES + 1))
        branches = "".join(f"{{% elif d == {i} %}}{{% set a = '{i}' %}}" for i in range(scanner.MAX_TEMPLATE_VALUES))
        five = "{% if c %}{% set a = '1' %}{% elif d %}{% set a = '2' %}{% elif e %}{% set a = '3' %}{% elif f %}" \
            "{% set a = '4' %}{% else %}{% set a = '5' %}{% endif %}"
        for tpl in ("{% for a in [" + many + "] %}{{ lipsum|attr(a ~ 'bals__') }}{% endfor %}",
                    "{% if c %}{% set a = 'x' %}" + branches + "{% endif %}{{ lipsum|attr(a) }}",
                    five + five.replace("a =", "b =").replace("'5'", "'6'") + "{{ lipsum|attr(a ~ b ~ 'x') }}",
                    "{% macro m(a) %}{{ m(a) }}{{ n(a) }}{% endmacro %}" * 3 + "{% macro n(a) %}{{ a }}{% endmacro %}"
                    + "".join(f"{{% macro m{i}() %}}{{{{ m{i + 1}() }}}}{{% endmacro %}}" for i in range(200)) + "{{ m0() }}",
                    "{% if c %}" * (scanner.MAX_TEMPLATE_DEPTH + 1) + "x",
                    "{% for a in ['x', 'y'] %}" * 30 + "{{ a }}"):
            start = time.monotonic()
            with limits(MAX_TEMPLATE=len(tpl) + 1):
                got = self.scan_files({"m/chat_template.jinja": tpl})
            self.assertEqual(got, [("CG-SC-001", "high")], tpl[:60])
            self.assertLess(time.monotonic() - start, 10, tpl[:60])
        # Within the bounds, linear: many statements, each read once.
        tpl = "{% set ns = namespace(a='') %}" + "{% if c %}{% set ns.a = 'x' %}{% else %}{% set b = 'y' %}{% endif %}" * 50_000
        start = time.monotonic()
        self.assertEqual(scanner.template_escape(tpl), "")
        self.assertLess(time.monotonic() - start, 10)

    def test_template_subscript_chain_is_bounded(self):
        # B376: names built from parts are read in one pass over the tokens,
        # at most MAX_TEMPLATE_TOKENS per file (about 3 s at worst); past
        # it the file fails closed. The 16 MiB subscript chain took 9 s.
        import time
        chain = "{{ x" + "['a']" * (scanner.MAX_TEMPLATE // 5) + " }}"
        for tpl, want in ((chain, [("CG-SC-001", "high")]),
                          ("{{ " + "(" * 2_000_000 + "'a'" + ")" * 2_000_000 + " }}", [("CG-SC-001", "high")]),
                          ("{{ x" + "['a']" * 300_000 + " }}", []),
                          ("{% set a = 'xx' %}" + "{% set a = a ~ a %}" * 100_000 + "{{ x|attr(a) }}", []),
                          ("{{ " + "('a'|lower)" * 100_000 + " }}", [])):
            start = time.monotonic()
            with limits(MAX_TEMPLATE=len(tpl) + 1):
                got = self.scan_files({"m/chat_template.jinja": tpl})
            self.assertEqual(got, want, tpl[:30])
            self.assertLess(time.monotonic() - start, 10, tpl[:30])
        # A fold cannot build a huge value: a width, a replace or a join
        # past the bound is not folded, and a value is kept to MAX_LITERAL.
        start = time.monotonic()
        tpl = ("{{ ('%999999999s'|format('a')) ~ ('%.999999999f' % ('1',)) }}{{ ('" + "a" * 1000 + "'|replace('a', '"
               + "b" * 100_000 + "')) }}{{ (('" + "a" * 200 + "',) * 9)|join('" + "c" * 100_000 + "') }}")
        self.assertEqual(scanner.template_escape(tpl), "")
        self.assertLess(time.monotonic() - start, 1)
        # Over budget in a GGUF or a tokenizer config fails closed too.
        with limits(MAX_TEMPLATE_TOKENS=10):
            for name, data in self.template_files("{{ x" + "['a']" * 20 + " }}"):
                self.assertIn(("CG-SC-001", "high"), self.scan(name, data), name)

    def test_real_chat_templates_stay_clean(self):
        with limits(MAX_TEMPLATE=8192):
            for tpl in BENIGN_TEMPLATES:
                for name, data in self.template_files(tpl):
                    self.assertEqual(self.scan(name, data), [], (name, tpl[:40]))

    def test_jinja_template_files(self):
        # B329: chat_template.jinja, additional_chat_templates/*.jinja, and
        # any .jinja next to tokenizer files or weights are chat templates.
        evil = "{{ cycler.__init__.__globals__.os.popen('id').read() }}"
        for files in ({"m/chat_template.jinja": evil},
                      {"m/additional_chat_templates/tool_use.jinja": evil},
                      {"m/tokenizer_config.json": "{}", "m/tool_use.jinja": evil},
                      {"m/model.gguf": b"GGUF\x03\x00\x00\x00", "m/template.jinja": evil}):
            self.assertIn(("CG-SC-001", "critical"), self.scan_files(files), files)
        # A web template outside a model directory is not a chat template.
        self.assertEqual(self.scan_files({"app/templates/debug.jinja": "{{ obj.__class__.__name__ }}"}), [])
        with limits(MAX_TEMPLATE=64):
            got = self.scan_files({"m/chat_template.jinja": "{# pad #}" * 16})
        self.assertEqual(got, [("CG-SC-001", "high")])

    def test_onnx_external_data(self):
        def entry(v):
            return b"\x08\x07\x12\x04test\x0a\x08location\x12" + bytes([len(v)]) + v
        self.assertIn(("CG-SC-001", "high"), self.scan("model.onnx", entry(b"../../etc/passwd")))
        self.assertIn(("CG-SC-001", "high"), self.scan("model.onnx", entry(b"/etc/passwd")))
        self.assertEqual(self.scan("model.onnx", entry(b"weights/model.data")), [])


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
        # B377: a safetensors file in a zip or a tar, compressed, or nested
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
    "{{ lipsum|attr(('" + "A" * 300 + "' ~ '__glo' ~ 'bals__')[300:]) }}",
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
    "{{ lipsum|attr(('__glo'|list|join) ~ 'bals__') }}",
    "{{ lipsum|attr('__glo-bals__'.split('-')|join) }}",
    "{% set a, b = '__glo', 'bals__' %}{{ lipsum|attr(a ~ b) }}",
    "{% set a, b = ('__glo', 'bals__') %}{{ lipsum|attr(a ~ b) }}",
    "{% with a = '__glo', b = 'bals__' %}{{ lipsum|attr(a ~ b) }}{% endwith %}",
    "{% set b = 'x' %}{% with a = '__glo', b = 'bals__' %}{{ lipsum|attr(a ~ b) }}{% endwith %}",
    "{% set a -%} __glo {%- endset %}{{ lipsum|attr(a ~ 'bals__') }}",
    '{% raw %}{{ "{% endraw %}{{ lipsum|attr(\'__glo\' ~ \'bals__\') }}" }}',
)

# B565: names built from the values a name may hold.
TEMPLATE_VALUE_EVASIONS = (
    "{% for a in ['__glo'] %}{% for b in ['bals__'] %}{{ lipsum|attr(a ~ b) }}{% endfor %}{% endfor %}",
    "{% for a in ('x', '__glo') %}{{ lipsum|attr(a ~ 'bals__') }}{% endfor %}",
    "{% macro m(a) %}{{ lipsum|attr(a ~ 'bals__') }}{% endmacro %}{{ m('__glo') }}",
    "{% macro m(a='__glo') %}{{ lipsum|attr(a ~ 'bals__') }}{% endmacro %}{{ m() }}",
    "{% macro m(a, b) %}{{ lipsum|attr(a ~ b) }}{% endmacro %}{{ m('x', 'y') }}{{ m(b='bals__', a='__glo') }}",
    "{% set ns = namespace(a='__glo') %}{{ lipsum|attr(ns.a ~ 'bals__') }}",
    "{{ lipsum|attr(dict(__glo=1)|first ~ 'bals__') }}",
    "{{ lipsum|attr(dict(a='__glo')['a'] ~ 'bals__') }}",
    "{{ lipsum|attr(({'__glo': 1}|list|join) ~ 'bals__') }}",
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
    "{% set ns = namespace(a='') %}{% for p in ['__glo', 'bals__'] %}{% set ns.a = ns.a ~ p %}{% endfor %}{{ lipsum|attr(ns.a) }}",
    "{% set ns = namespace(a='x') %}{% if c %}{% set ns.a = '__glo' %}{% endif %}{{ lipsum|attr(ns.a ~ 'bals__') }}",
    "{% for p in ['__glo'] %}{% if c %}{% set q = p %}{% else %}{% set q = 'y' %}{% endif %}{{ lipsum|attr(q ~ 'bals__') }}{% endfor %}",
    "{% macro inner(a) %}{{ lipsum|attr(a) }}{% endmacro %}{% macro outer(b) %}{{ inner(b ~ 'bals__') }}{% endmacro %}{{ outer('__glo') }}",
    "{% for a in ['__glo'] %}{% with b = a ~ 'bals__' %}{{ lipsum|attr(b) }}{% endwith %}{% endfor %}",
    "{% for p in ['po'] %}{{ x.os|attr(p ~ 'pen')('id') }}{% endfor %}",
    "{% set ns = namespace(a='') %}{% macro add(p) %}{% set ns.a = ns.a ~ p %}{% endmacro %}{{ add('__glo') }}{{ lipsum|attr(ns.a ~ 'bals__') }}",
    "{% for k in dict(__glo=1) %}{{ lipsum|attr(k ~ 'bals__') }}{% endfor %}",
    # A tuple or a dict of more than MAX_LITERAL characters keeps its ends.
    "{{ lipsum|attr(('__glo', '" + "A" * 300 + "')|first ~ 'bals__') }}",
    "{% for a in ['__glo', '" + "A" * 300 + "'] %}{{ lipsum|attr(a ~ 'bals__') }}{% endfor %}",
    "{{ lipsum|attr(['" + "A" * 300 + "', '__glo']|join ~ 'bals__') }}",
    "{{ lipsum|attr(['" + "A" * 300 + "', 'x', '__glo'][-1] ~ 'bals__') }}",
    "{{ lipsum|attr((['" + "A" * 300 + "', '__glo']|reverse|first) ~ 'bals__') }}",
    "{{ lipsum|attr((" + "['x'] * 0 + " * 0 + "[" + ", ".join(["'x'"] * 40) + ", '__glo'])|last ~ 'bals__') }}",
    "{{ lipsum|attr(dict(" + ", ".join(f"k{i}=1" for i in range(40)) + ", __glo=1)|last ~ 'bals__') }}",
    "{{ lipsum|attr({" + ", ".join(f"'k{i}': 'x'" for i in range(40)) + ", 'k': '__glo'}['k'] ~ 'bals__') }}",
)

# Shaped like the templates Llama 3.1, Qwen 2.5 and Mistral ship: string
# concatenation, subscripts, namespace() and quotes inside literals.
BENIGN_TEMPLATES = (
    # B565: literal loops, macros, namespaces and branches that build no name.
    "{% macro render(m, role='user') %}{{ '<|' ~ role ~ '|>' ~ m.content }}{% endmacro %}"
    "{% for m in messages %}{{ render(m, 'assistant') }}{% endfor %}"
    "{% for k in ['type', 'description', 'enum'] %}{% if k in tool %}{{ k ~ ': ' ~ tool[k] }}{% endif %}{% endfor %}"
    "{% set ns = namespace(first=true, sep='') %}{% for m in messages %}{% set ns.sep = ', ' if not ns.first else '' %}"
    "{% set ns.first = false %}{{ ns.sep ~ m.role }}{% endfor %}",
    # A raw block is text: Jinja builds no name from it.
    "{% raw %}{{ lipsum|attr('__glo' ~ 'bals__') }}{% endraw %}{{ messages[0]['content'] * 2 }}",
    "{{- bos_token }}\n{%- if custom_tools is defined %}{%- set tools = custom_tools %}{%- endif %}\n"
    "{%- if not date_string is defined %}{%- if strftime_now is defined %}{%- set date_string = strftime_now(\"%d %b %Y\") %}"
    "{%- else %}{%- set date_string = \"26 Jul 2024\" %}{%- endif %}{%- endif %}\n"
    "{%- if messages[0]['role'] == 'system' %}{%- set system_message = messages[0]['content']|trim %}"
    "{%- set messages = messages[1:] %}{%- else %}{%- set system_message = \"\" %}{%- endif %}\n"
    "{{- \"<|start_header_id|>system<|end_header_id|>\\n\\n\" }}{{- \"Today Date: \" + date_string + \"\\n\\n\" }}\n"
    "{%- for message in messages %}\n"
    "    {%- if not (message.role == 'ipython' or message.role == 'tool' or 'tool_calls' in message) %}\n"
    "        {{- '<|start_header_id|>' + message['role'] + '<|end_header_id|>\\n\\n'+ message['content'] | trim + '<|eot_id|>' }}\n"
    "    {%- elif 'tool_calls' in message %}\n"
    "        {%- set tool_call = message.tool_calls[0].function %}\n"
    "        {{- '{\"name\": \"' + tool_call.name + '\", ' }}{{- '\"parameters\": ' }}{{- tool_call.arguments | tojson }}{{- \"}\" }}\n"
    "    {%- endif %}\n{%- endfor %}\n"
    "{%- if add_generation_prompt %}{{- '<|start_header_id|>assistant<|end_header_id|>\\n\\n' }}{%- endif %}\n",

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
)


if __name__ == "__main__":
    unittest.main()
