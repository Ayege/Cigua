import collections
import io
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
        self.assertIn(("TH-SC-001", "critical"), self.ids(EVIL_P0))

    def test_denylist_beats_safe_prefix(self):
        # numpy.* is safe-listed, but numpy.testing runstring executes code.
        evil = b"cnumpy.testing._private.utils\nrunstring\n(S'print(1)'\ntR."
        self.assertIn(("TH-SC-001", "critical"), self.ids(evil))
        for mod, name in (("cProfile", "run"), ("timeit", "timeit"), ("pip", "main")):
            data = f"c{mod}\n{name}\n(S'x'\ntR.".encode()
            self.assertIn(("TH-SC-001", "critical"), self.ids(data), mod)
        benign = b"cnumpy.core.multiarray\n_reconstruct\n(t."
        self.assertNotIn("TH-SC-001", [i for i, _ in self.ids(benign)])

    def test_stack_global(self):
        imports, err = scanner.pickle_globals(EVIL_P4)
        self.assertIsNone(err)
        self.assertEqual(imports, ["subprocess.Popen"])
        self.assertIn(("TH-SC-001", "critical"), self.ids(EVIL_P4))

    def test_safe_pickle(self):
        data = pickle.dumps(collections.OrderedDict(a=[1, 2.0, "x"]), protocol=4)
        got = self.ids(data)
        self.assertNotIn(("TH-SC-001", "critical"), got)
        self.assertNotIn(("TH-SC-001", "medium"), got)
        self.assertIn(("TH-SC-009", "info"), got)

    def test_plain_data_has_no_findings(self):
        self.assertEqual(self.ids(pickle.dumps({"a": [1, 2, 3]})), [])

    def test_truncated_is_suspicious(self):
        self.assertIn(("TH-SC-001", "medium"), self.ids(EVIL_P4[:20]))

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


if __name__ == "__main__":
    unittest.main()
