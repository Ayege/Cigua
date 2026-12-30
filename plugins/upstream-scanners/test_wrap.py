"""Tests for wrap.py. The upstream tools are not run: subprocess.run is replaced
by a fake that writes the report the pinned version would write."""

import contextlib
import io
import json
import os
import random
import re
import shutil
import string
import subprocess
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
import wrap  # noqa: E402

TARGET = ""  # a model directory; it exists, so report paths are joined to it


def setUpModule():
    global TARGET
    TARGET = tempfile.mkdtemp()


def tearDownModule():
    shutil.rmtree(TARGET, ignore_errors=True)


def npy(descr: str, data: bytes) -> bytes:
    """A version 1.0 .npy file of one element; the data of an object array
    ("|O") is a pickle."""
    header = f"{{'descr': '{descr}', 'fortran_order': False, 'shape': (1,), }}".encode().ljust(117) + b"\n"
    return b"\x93NUMPY\x01\x00v\x00" + header + data


EVIL_PICKLE = b"cos\nsystem\n(S'echo hi'\ntR."  # scanned, never loaded


def tree(test: unittest.TestCase, files: dict[str, bytes]) -> str:
    d = tempfile.mkdtemp()
    test.addCleanup(shutil.rmtree, d, True)
    for name, data in files.items():
        p = os.path.join(d, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data)
    return d


def modelscan_report(issues=(), errors=(), skipped=(), show_skipped=True):
    """A modelscan 0.8.8 JSON report (modelscan.py _generate_results)."""
    summary = {"total_issues": len(issues), "scanned": {"total_scanned": 1}}
    if show_skipped:  # reports.py deletes summary.skipped without --show-skipped
        summary["skipped"] = {"total_skipped": len(skipped), "skipped_files": list(skipped)}
    return {"summary": summary, "issues": list(issues), "errors": list(errors)}


class WrapTest(unittest.TestCase):
    def run_tool(self, tool, returncode=0, report=None, stdout="", target=None):
        """Runs a wrapper on target (default TARGET) with subprocess.run
        faked. The fake writes report where the command line names its report
        file (-o or --report-path); self.run_kwargs keeps the keyword
        arguments of the last call."""
        calls = []

        def fake_run(args, **kw):
            calls.append(args)
            self.run_kwargs = kw
            for flag in ("-o", "--report-path"):
                if report is not None and flag in args:
                    with open(args[args.index(flag) + 1], "w") as f:
                        json.dump(report, f)
            code = returncode(args) if callable(returncode) else returncode
            return subprocess.CompletedProcess(args, code, stdout=stdout, stderr="boom")

        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(wrap.subprocess, "run", fake_run), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = getattr(wrap, tool)(target or TARGET)
        findings = [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]
        return rc, findings, calls

    def not_scanned(self, findings):
        return [f for f in findings if f["severity"] == "high" and "not_scanned" in f.get("attributes", {})]


class ModelscanTest(WrapTest):
    def test_asks_for_the_skipped_list(self):
        _, _, calls = self.run_tool("modelscan", report=modelscan_report())
        self.assertIn("--show-skipped", calls[0])

    def test_skipped_files_are_not_scanned(self):
        skipped = [{"category": "MAGIC_NUMBER", "description": "Invalid magic number", "source": "evil.bin"},
                   {"category": "BAD_ZIP", "description": "Skipping zip file due to error: x", "source": "m.zip"},
                   {"category": "NOT_IMPLEMENTED", "description": "Scanning of .npz files is not implemented yet",
                    "source": "a.npz"}]
        rc, findings, _ = self.run_tool("modelscan", report=modelscan_report(skipped=skipped))
        self.assertEqual(rc, 0)
        got = self.not_scanned(findings)
        self.assertEqual(sorted(f["location"] for f in got),
                         [os.path.join(TARGET, n) for n in ("a.npz", "evil.bin", "m.zip")])
        self.assertEqual(got[0]["detection_id"], "CG-SC-001")

    def test_unsupported_file_types_are_info(self):
        # Every non-model file (README.md, tokenizer.json) is SCAN_NOT_SUPPORTED:
        # reported once, as info, so it does not fail the gate on its own.
        skipped = [{"category": "SCAN_NOT_SUPPORTED", "description": "Model Scan did not scan file", "source": n}
                   for n in ("README.md", "tokenizer.json")]
        _, findings, _ = self.run_tool("modelscan", report=modelscan_report(skipped=skipped))
        self.assertEqual([f["severity"] for f in findings], ["info"])
        self.assertEqual(findings[0]["attributes"]["count"], "2")

    def test_errors_fail_closed(self):
        # modelscan exits 3, not 2, when its only model raised: errors must fail on their own.
        errors = [{"category": "MODEL_SCAN", "description": "scanner raised", "source": "m.pkl"}]
        _, findings, _ = self.run_tool("modelscan", returncode=3, report=modelscan_report(errors=errors))
        got = self.not_scanned(findings)
        self.assertEqual([f["location"] for f in got], [os.path.join(TARGET, "m.pkl")])

    def test_unexpected_exit_codes(self):
        for code in (2, 4, -9):
            rc, findings, _ = self.run_tool("modelscan", returncode=code, report=modelscan_report())
            self.assertEqual(rc, 0, code)
            self.assertTrue(self.not_scanned(findings), code)
        for code in (0, 1):
            _, findings, _ = self.run_tool("modelscan", returncode=code, report=modelscan_report())
            self.assertEqual(findings, [], code)
        # 3: no file modelscan supports. Its skips and errors carry the verdict.
        _, findings, _ = self.run_tool("modelscan", returncode=3, report=modelscan_report())
        self.assertEqual([f["severity"] for f in findings], ["info"])
        # Marked as a note of what was not read, so Bench does not count it.
        self.assertIn("not_scanned", findings[0]["attributes"])

    def test_report_without_skipped_list_fails_closed(self):
        _, findings, _ = self.run_tool("modelscan", report=modelscan_report(show_skipped=False))
        self.assertTrue(self.not_scanned(findings))

    def test_no_report_is_a_scanner_failure(self):
        rc, findings, _ = self.run_tool("modelscan", returncode=2, report=None)
        self.assertEqual((rc, findings), (1, []))

    def test_issues_still_reported(self):
        issue = {"description": "Use of unsafe operator 'system' from module 'posix'", "operator": "system",
                 "module": "posix", "source": "m.pkl", "scanner": "modelscan.scanners.PickleUnsafeOpScan",
                 "severity": "CRITICAL"}
        _, findings, _ = self.run_tool("modelscan", returncode=1, report=modelscan_report(issues=[issue]))
        self.assertEqual([(f["severity"], f["evidence"]) for f in findings], [("critical", "posix.system")])


class PicklescanTest(WrapTest):
    def test_runs_strict(self):
        _, _, calls = self.run_tool("picklescan")
        self.assertIn("--strict", calls[0])

    def test_promoted_imports_are_high(self):
        # picklescan 1.0.5 scanner.py: dangerous imports, and (with --strict)
        # imports outside its safe list promoted to dangerous.
        stdout = ("/models/m/a.pkl: dangerous import 'posix system' FOUND\n"
                  "/models/m/b.pkl: dangerous import 'mypkg Net' FOUND (promoted by --strict)\n")
        rc, findings, _ = self.run_tool("picklescan", returncode=1, stdout=stdout)
        self.assertEqual(rc, 0)
        self.assertEqual([(f["location"], f["severity"], f["evidence"]) for f in findings],
                         [("/models/m/a.pkl", "critical", "posix.system"), ("/models/m/b.pkl", "high", "mypkg.Net")])

    def test_scan_error_is_a_scanner_failure(self):
        rc, _, _ = self.run_tool("picklescan", returncode=2)
        self.assertEqual(rc, 1)

    def test_files_the_directory_walk_skips_are_scanned_alone(self):
        # picklescan 1.0.5 walks a directory by the extension as written and
        # leaves .npy out: both would be passed over without a word.
        d = tree(self, {"a.npy": b"x", "sub/b.PKL": b"x", "c.pkl": b"x", "d.PT": b"x", "readme.md": b"x"})
        _, _, calls = self.run_tool("picklescan", target=d)
        self.assertEqual(calls[0][-1], d)
        self.assertEqual(sorted(os.path.relpath(c[-1], d) for c in calls[1:]), ["a.npy", "d.PT", "sub/b.PKL"])
        self.assertTrue(all("--strict" in c for c in calls))

    def test_a_file_that_cannot_be_scanned_alone_is_not_scanned(self):
        d = tree(self, {"a.npy": b"x"})
        rc, findings, _ = self.run_tool("picklescan", returncode=lambda args: 2 if args[-1].endswith(".npy") else 0,
                                        target=d)
        self.assertEqual(rc, 0)
        self.assertEqual([f["location"] for f in self.not_scanned(findings)], [os.path.join(d, "a.npy")])

    def write(self, name, data):
        p = os.path.join(TARGET, name)
        with open(p, "wb") as f:
            f.write(data)
        self.addCleanup(os.remove, p)
        return p

    def test_unparsable_pickles_are_not_scanned(self):
        # picklescan 1.0.5 scanner.py scan_pickle_bytes logs this and counts
        # the file as scanned and clean. A file a pickle loader reads (by
        # extension, or by a protocol 2+ header) fails closed; other .bin and
        # .data files (ONNX external data, GGML) are one info record.
        pkl = self.write("model.pkl", b"\x12junk")
        hdr = self.write("weights.bin", b"\x80\x04\xff\xff")
        onnx = self.write("model.onnx.data", b"\x00\x00\x80\x3f" * 4)
        ggml = self.write("ggml.bin", b"lmgg\x01\x00")
        pt = self.write("m.pt", b"PK\x03\x04")
        stdout = "".join(f"WARNING: could not parse {p} as pickle: at position 0, opcode b'\\x12' unknown\n"
                         for p in (pkl, hdr, onnx, ggml, f"{pt}:archive/data.pkl", f"{pt}:archive/data/0"))
        rc, findings, _ = self.run_tool("picklescan", stdout=stdout)
        self.assertEqual(rc, 0)
        got = [(f["location"], f.get("attributes", {}).get("member", "")) for f in self.not_scanned(findings)]
        self.assertEqual(got, [(pkl, ""), (hdr, ""), (pt, "archive/data.pkl")])
        info = [f for f in findings if f["severity"] == "info"]
        self.assertEqual(len(info), 1)
        self.assertEqual(info[0]["attributes"]["count"], "3")

    def test_unreadable_zip_members_are_not_scanned(self):
        # The line picklescan 1.0.5 prints for a member whose local header is
        # damaged (RealPicklescanTest makes one); it skips the member.
        pt = self.write("bad.pt", b"PK\x03\x04")
        stdout = f"Invalid file archive/data.pkl in zip archive {pt}: Bad magic number for file header\n"
        _, findings, _ = self.run_tool("picklescan", stdout=stdout)
        got = [(f["location"], f["attributes"]["member"]) for f in self.not_scanned(findings)]
        self.assertEqual(got, [(pt, "archive/data.pkl")])

    def test_number_the_loader_reads_fails_closed(self):
        # pickletools (and so picklescan) reads INT in base 10; pickle.loads
        # reads base 0, so after "I0x10" loading goes on where the scan
        # stopped. A literal no base parses (raw weights) stays info.
        hexint = self.write("hexint.bin", b"I0x10\n.")
        noise = self.write("noise.data", b"I\x8f\x12\n")
        stdout = (f"WARNING: could not parse {hexint} as pickle: invalid literal for int() with base 10: b'0x10'\n"
                  f"WARNING: could not parse {noise} as pickle: invalid literal for int() with base 10: "
                  "b'\\x8f\\x12'\n")
        _, findings, _ = self.run_tool("picklescan", stdout=stdout)
        self.assertEqual([f["location"] for f in self.not_scanned(findings)], [hexint])
        self.assertEqual([f["attributes"]["count"] for f in findings if f["severity"] == "info"], ["1"])


def modelaudit_issue(severity, location="", message="m"):
    return {"severity": severity, "message": message, "location": location}


class ModelauditTest(WrapTest):
    """ModelAudit 0.3.3 (`modelaudit scan --help`): exit 0 no warning or
    critical finding, 1 such a finding, 2 a scan error or an incomplete or
    empty scan."""

    def test_scans_statically_and_stays_home(self):
        _, _, calls = self.run_tool("modelaudit", report={"issues": []})
        self.assertEqual(calls[0][:6], ["modelaudit", "scan", "--no-cache", "--no-triage", "-f", "json"])
        env = self.run_kwargs["env"]
        self.assertEqual((env["PROMPTFOO_DISABLE_TELEMETRY"], env["NO_ANALYTICS"]), ("1", "1"))
        # Not the caller's directory: ModelAudit reads a configuration there.
        self.assertNotEqual(os.path.realpath(self.run_kwargs["cwd"]), os.path.realpath(os.getcwd()))

    def test_a_target_is_never_a_remote_name_or_a_flag(self):
        # ModelAudit downloads hf://, s3:// and models:/ targets.
        for target in ("hf://org/model", "--triage", "models:/m/1"):
            _, _, calls = self.run_tool("modelaudit", report={"issues": []}, target=target)
            self.assertEqual(calls[0][-1], os.path.abspath(target))

    def test_warnings_and_criticals_are_findings(self):
        # Bench counts a finding whatever its severity, so what ModelAudit
        # does not fail on (info, debug) is left out.
        issues = [modelaudit_issue("critical", "/m/a.pkl (pos 4)"), modelaudit_issue("warning", "/m/b.pkl"),
                  modelaudit_issue("info", "/m/c"), modelaudit_issue("debug", "/m/d")]
        rc, findings, _ = self.run_tool("modelaudit", returncode=1, report={"issues": issues})
        self.assertEqual(rc, 0)
        self.assertEqual([(f["severity"], f["location"]) for f in findings],
                         [("critical", "/m/a.pkl (pos 4)"), ("high", "/m/b.pkl")])
        self.assertEqual({f["detection_id"] for f in findings}, {"CG-SC-001"})
        self.assertEqual({f["attributes"]["upstream"] for f in findings}, {"modelaudit"})

    def test_a_scan_that_did_not_finish_is_not_clean(self):
        for code in (2, 70, -9):
            report = {"issues": [modelaudit_issue("info", "/m/a", "Tensor data does not cover entire file")]}
            _, findings, _ = self.run_tool("modelaudit", returncode=code, report=report)
            self.assertEqual(len(self.not_scanned(findings)), 1, code)

    def test_exit_1_without_a_finding_it_names_is_not_clean(self):
        report = {"issues": [modelaudit_issue("info")]}
        _, findings, _ = self.run_tool("modelaudit", returncode=1, report=report)
        self.assertEqual(len(self.not_scanned(findings)), 1)

    def test_an_unknown_severity_is_a_finding(self):
        _, findings, _ = self.run_tool("modelaudit", returncode=1,
                                       report={"issues": [modelaudit_issue("catastrophic", "/m/a")]})
        self.assertEqual([f["severity"] for f in findings], ["high"])

    def test_a_report_it_cannot_read_is_an_error(self):
        for report in (None, [], {}, {"issues": "none"}, {"issues": ["x"]}):
            rc, findings, _ = self.run_tool("modelaudit", report=report)
            self.assertEqual((rc, findings), (1, []), report)


@unittest.skipUnless(shutil.which("modelaudit"), "modelaudit is not installed (it is compared with Bench, not shipped)")
class RealModelauditTest(unittest.TestCase):
    """Runs ModelAudit for real, where a Bench comparison installed it."""

    def test_real_output(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        files = {"evil.pkl": b"cos\nsystem\n(S'echo hi'\ntR.",  # scanned, never loaded
                 "fine.pkl": b"\x80\x02}q\x00."}
        for name, data in files.items():
            with open(os.path.join(d, name), "wb") as f:
                f.write(data)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = wrap.modelaudit(d)
        self.assertEqual(rc, 0)
        findings = [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]
        self.assertTrue(findings)
        self.assertEqual({"evil.pkl"}, {os.path.basename(f["location"]).split(" ")[0] for f in findings})


def betterleaks_report():
    """A Betterleaks 1.10.1 JSON report of a `dir` scan run with --redact=100.
    The format is not documented apart from the code: the report is
    report.Finding (report/finding.go at tag v1.10.1) marshalled by
    report/json.go as one indented array, the shape Gitleaks 8 writes. The
    paths are those the container sees (/target)."""
    with open(os.path.join(os.path.dirname(__file__), "testdata", "betterleaks-1.10.1.json")) as f:
        return json.load(f)


class BetterleaksTest(WrapTest):
    def write(self, name, text):
        p = os.path.join(TARGET, name)
        with open(p, "w") as f:
            f.write(text)
        self.addCleanup(os.remove, p)

    def test_findings_are_cg_sc_005(self):
        rc, findings, _ = self.run_tool("betterleaks", report=betterleaks_report())
        self.assertEqual(rc, 0)
        self.assertEqual([(f["detection_id"], f["severity"], f["location"], f["line"], f["attributes"]["rule"])
                          for f in findings],
                         [("CG-SC-005", "high", "/target/.mcp.json", 6, "github-pat"),
                          ("CG-SC-005", "high", "/target/skills/deploy/.env", 3, "generic-api-key")])
        self.assertIn("GitHub Personal Access Token", findings[0]["message"])

    def test_secret_never_leaves_the_wrapper(self):
        # --redact=100 keeps it out of the report; the wrapper does not copy
        # Secret, Match or captures even when a report holds them.
        report = betterleaks_report()
        raw = "cigua-raw-value-1234567890"
        report[0].update(Secret=raw, Match="token=" + raw, CaptureGroups={"t": raw}, MatchContext=raw)
        _, findings, calls = self.run_tool("betterleaks", report=report)
        self.assertIn("--redact=100", calls[0])
        self.assertNotIn(raw, json.dumps(findings))

    def test_target_cannot_configure_the_scan(self):
        # The target is untrusted: no config from it (--unsafe-auto-load-config
        # stays off), no inline allow comments, no ignore file from the working
        # directory, which is the wrapper's own, and no live validation.
        _, _, calls = self.run_tool("betterleaks", report=[])
        args = calls[0]
        self.assertEqual(args[:3], ["betterleaks", "dir", TARGET])
        self.assertIn("--ignore-gitleaks-allow", args)
        self.assertNotIn("--unsafe-auto-load-config", args)
        self.assertFalse(any(a.startswith("--validation") for a in args))
        ignore = args[args.index("--gitleaks-ignore-path") + 1]
        self.assertEqual(self.run_kwargs.get("cwd"), ignore)
        self.assertFalse(os.path.realpath(ignore).startswith(os.path.realpath(TARGET)))

    def test_relative_target_is_made_absolute(self):
        # Betterleaks runs in the wrapper's own directory, where a relative
        # target (a command plugin's CIGUA_TARGET) would name an empty path.
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(os.path.dirname(TARGET))
        _, _, calls = self.run_tool("betterleaks", report=[], target=os.path.basename(TARGET))
        scanned = calls[0][2]
        self.assertTrue(os.path.isabs(scanned), scanned)
        self.assertEqual(os.path.realpath(scanned), os.path.realpath(TARGET))

    def test_ignore_file_in_the_target_is_reported(self):
        # Betterleaks always loads the first of these in the target root and
        # drops the fingerprints it lists; the wrapper cannot turn that off,
        # so it reports the suppression instead of passing it as clean.
        self.write(".betterleaksignore", "# reviewed\n\n/target/a.env:generic-api-key:3\n/target/b.env:aws:1\n")
        self.write(".gitleaksignore", "/target/c.env:aws:2\n")  # not loaded: the first one wins
        _, findings, _ = self.run_tool("betterleaks", report=[])
        got = self.not_scanned(findings)
        self.assertEqual([(f["location"], f["attributes"]["count"]) for f in got],
                         [(os.path.join(TARGET, ".betterleaksignore"), "2")])
        self.assertEqual(got[0]["detection_id"], "CG-SC-005")

    def test_empty_report_is_clean(self):
        rc, findings, _ = self.run_tool("betterleaks", report=[])
        self.assertEqual((rc, findings), (0, []))

    def test_partial_scan_fails_closed(self):
        # With --exit-code 0, Betterleaks exits 1 only when the scan had errors
        # (cmd/root.go findingSummaryAndExit); it still writes what it found.
        rc, findings, _ = self.run_tool("betterleaks", returncode=1, report=betterleaks_report())
        self.assertEqual(rc, 0)
        self.assertEqual(len([f for f in findings if f["attributes"].get("rule")]), 2)
        self.assertEqual([f["location"] for f in self.not_scanned(findings)], [TARGET])

    def test_no_report_is_a_scanner_failure(self):
        rc, findings, _ = self.run_tool("betterleaks", returncode=1, report=None)
        self.assertEqual((rc, findings), (1, []))

    def test_unknown_report_shape_is_a_scanner_failure(self):
        # Betterleaks 2 writes an object with schema_version and findings
        # (docs/v2_migration.md); the wrapper reads the 1.x array only.
        for report in ({"schema_version": "1", "findings": [], "scan": {}}, [{"rule_id": "x"}], ["x"]):
            rc, findings, _ = self.run_tool("betterleaks", report=report)
            self.assertEqual((rc, findings), (1, []), report)


def bad_header_zip() -> bytes:
    """A PyTorch-style zip whose member has a damaged local header (the
    central directory is intact), which picklescan 1.0.5 cannot open."""
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        z.writestr("archive/data.pkl", b"\x80\x02}q\x00.")
    data = bytearray(b.getvalue())
    data[:4] = b"PK\x00\x00"
    return bytes(data)


@unittest.skipUnless(shutil.which("picklescan"), "picklescan is not installed (CI installs the pinned version)")
class RealPicklescanTest(unittest.TestCase):
    """Runs the pinned picklescan for real, so a release that changes what it
    prints fails here rather than passing files silently."""

    def test_real_output(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        files = {
            "evil.pkl": b"cos\nsystem\n(S'echo hi'\ntR.",  # scanned, never loaded
            "junk.pkl": b"\x12junk",
            "hexint.bin": b"I0x10\n.",
            "model.onnx.data": b"\x00\x00\x80\x3f" * 4,
            "bad.pt": bad_header_zip(),
        }
        for name, data in files.items():
            with open(os.path.join(d, name), "wb") as f:
                f.write(data)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = wrap.picklescan(d)
        self.assertEqual(rc, 0)
        findings = [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]
        sev = {(os.path.basename(f["location"]), f.get("attributes", {}).get("member", "")): f["severity"]
               for f in findings if f["location"] != d}
        self.assertEqual(sev, {("evil.pkl", ""): "critical", ("junk.pkl", ""): "high", ("hexint.bin", ""): "high",
                               ("bad.pt", "archive/data.pkl"): "high"})
        info = [f for f in findings if f["location"] == d]
        self.assertEqual([(f["severity"], f["attributes"]["count"]) for f in info], [("info", "1")])


    def test_numpy_arrays_and_upper_case_names(self):
        d = tree(self, {"objects.npy": npy("|O", EVIL_PICKLE), "numbers.npy": npy("<f4", bytes(4)),
                        "sub/EVIL.PKL": EVIL_PICKLE})
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = wrap.picklescan(d)
        self.assertEqual(rc, 0)
        findings = [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]
        self.assertEqual(sorted((os.path.relpath(f["location"], d), f["severity"]) for f in findings),
                         [("objects.npy", "critical"), ("sub/EVIL.PKL", "critical")])


@unittest.skipUnless(shutil.which("modelscan"), "modelscan is not installed (the nightly Bench installs it)")
class RealModelscanTest(unittest.TestCase):
    def test_numpy_arrays_are_read(self):
        d = tree(self, {"objects.npy": npy("|O", EVIL_PICKLE), "numbers.npy": npy("<f4", bytes(4))})
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = wrap.modelscan(d)
        self.assertEqual(rc, 0)
        findings = [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]
        self.assertEqual([(os.path.basename(f["location"]), f["severity"]) for f in findings if f["severity"] != "info"],
                         [("objects.npy", "critical")])


class RequirementsTest(unittest.TestCase):
    """What the images install, read from the hashed requirements."""

    def pinned(self, tool: str, package: str) -> tuple[int, ...]:
        with open(os.path.join(os.path.dirname(__file__), tool, "requirements.txt")) as f:
            found = re.findall(rf"^{package}==([0-9.]+)", f.read(), re.MULTILINE)
        self.assertEqual(len(found), 1, f"{tool} pins {package} {len(found)} times")
        return tuple(int(n) for n in found[0].split("."))

    def test_modelscan_has_a_numpy_it_can_read_npy_with(self):
        # modelscan 0.8.8 calls numpy.lib.format._check_version and
        # ._read_array_header; NumPy 2.3 removed both.
        self.assertLess(self.pinned("modelscan", "numpy"), (2, 3))

    def test_picklescan_has_numpy(self):
        # picklescan imports NumPy to read a .npy file and does not require it.
        self.assertGreaterEqual(self.pinned("picklescan", "numpy"), (2, 0))


def fake_github_token(seed: int) -> str:
    """A token of GitHub's classic shape, made while the test runs, so no file
    of the repository holds one. The seed keeps a run's result repeatable."""
    return "gh" + "p_" + "".join(random.Random(seed).choices(string.ascii_letters + string.digits, k=36))


@unittest.skipUnless(shutil.which("betterleaks"), "betterleaks is not installed (CI takes it from the pinned image)")
class RealBetterleaksTest(unittest.TestCase):
    """Runs the pinned Betterleaks for real, so a release that changes its
    report or a flag the wrapper relies on fails here rather than passing
    secrets silently."""

    def test_real_report(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        in_config, allowed = fake_github_token(1), fake_github_token(2)
        everything = "[extend]\nuseDefault = true\n\n[allowlist]\npaths = ['''.*''']\n"
        files = {
            ".mcp.json": '{\n  "mcpServers": {"gh": {"command": "gh-mcp",\n'
                         f'    "env": {{"GITHUB_TOKEN": "{in_config}"}}}}}}\n}}\n',
            # The target's own comment and configuration must not hide a secret.
            "deploy.env": f"GITHUB_TOKEN={allowed} # betterleaks:allow gitleaks:allow\n",
            ".betterleaks.toml": everything,
            ".gitleaks.toml": everything,
            "README.md": "Set GITHUB_TOKEN to a token of your own.\n",
        }
        for name, text in files.items():
            with open(os.path.join(d, name), "w") as f:
                f.write(text)

        reports, run_report = [], wrap.run_report

        def keep_report(*args, **kw):
            ran = run_report(*args, **kw)
            reports.append(json.dumps(ran and ran[1]))
            return ran

        def scan() -> tuple[str, list[dict]]:
            out = io.StringIO()
            with mock.patch.object(wrap, "run_report", keep_report), contextlib.redirect_stdout(out):
                self.assertEqual(wrap.betterleaks(d), 0)
            return out.getvalue(), [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]

        text, findings = scan()
        rules = {(os.path.basename(f["location"]), f["line"], f["attributes"].get("rule")) for f in findings}
        self.assertLessEqual({(".mcp.json", 3, "github-pat"), ("deploy.env", 1, "github-pat")}, rules)
        self.assertEqual({r[0] for r in rules}, {".mcp.json", "deploy.env"})
        for f in findings:
            self.assertEqual((f["detection_id"], f["severity"]), ("CG-SC-005", "high"))
        # The description comes from the report, and the value is in neither:
        # --redact=100 keeps it out of the report itself.
        self.assertFalse([f for f in findings if f["message"].endswith(": possible secret")])
        for token in (in_config, allowed):
            self.assertNotIn(token[4:], text)
            self.assertNotIn(token[4:], reports[0])

        # An ignore file of the target's still hides what it lists, which the
        # wrapper says instead of passing the file as clean.
        with open(os.path.join(d, ".betterleaksignore"), "w") as f:
            f.write(f"{os.path.join(d, 'deploy.env')}:github-pat:1\n")
        _, after = scan()
        hidden = [f for f in after if f["attributes"].get("not_scanned")]
        self.assertEqual([(os.path.basename(f["location"]), f["attributes"]["count"]) for f in hidden],
                         [(".betterleaksignore", "1")])
        self.assertNotIn("deploy.env", {os.path.basename(f["location"]) for f in after})


if __name__ == "__main__":
    unittest.main()
