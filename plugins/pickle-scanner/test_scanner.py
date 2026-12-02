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
import pickle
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


def glob_pickle(mod, name, arg="x"):
    """Protocol 2 pickle calling mod.name(arg), written by hand (never loaded)."""
    return (b"\x80\x02c" + mod.encode() + b"\n" + name.encode() + b"\nX" +
            struct.pack("<I", len(arg)) + arg.encode() + b"\x85R.")


EVIL = glob_pickle("os", "system", "echo test")


class ContentSniffingTest(unittest.TestCase):
    def scan(self, name, data):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, name)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "wb") as f:
                f.write(data)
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

    def test_decompression_is_bounded(self):
        old = scanner.MAX_DECOMPRESSED
        scanner.MAX_DECOMPRESSED = 1024
        try:
            self.assertEqual(self.scan("bomb.gz", gzip.compress(b"\x00" * (1 << 20))), [])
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

    def test_gguf_template(self):
        evil = b"GGUF\x03\x00\x00\x00tokenizer.chat_template\x00{{ cycler.__init__.__globals__.os.popen('id') }}"
        self.assertCritical("model.gguf", evil)
        ok = b"GGUF\x03\x00\x00\x00tokenizer.chat_template\x00{% for m in messages %}{{ m.content }}{% endfor %}"
        self.assertEqual(self.scan("model.gguf", ok), [])

    def test_onnx_external_data(self):
        def entry(v):
            return b"\x08\x07\x12\x04test\x0a\x08location\x12" + bytes([len(v)]) + v
        self.assertIn(("CG-SC-001", "high"), self.scan("model.onnx", entry(b"../../etc/passwd")))
        self.assertIn(("CG-SC-001", "high"), self.scan("model.onnx", entry(b"/etc/passwd")))
        self.assertEqual(self.scan("model.onnx", entry(b"weights/model.data")), [])


if __name__ == "__main__":
    unittest.main()
