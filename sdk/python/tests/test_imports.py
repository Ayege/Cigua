"""The Scan API client and the framework hooks import without gRPC.

An evaluation harness or an app that only calls the Scan API should not need
grpcio. The plugin names on the package (Detector, serve, ...) are imported
on first use.
"""

import os
import subprocess
import sys
from pathlib import Path

SRC = str(Path(__file__).resolve().parents[1] / "src")

NO_GRPC = """
import sys
sys.modules["grpc"] = None  # any `import grpc` now raises ImportError
import cigua_sdk
import cigua_sdk.scan
import cigua_sdk.scanapi
import cigua_sdk.integrations.generic
from cigua_sdk.scan import CiguaScan, TOOL_RESULT
assert "grpc" not in [m for m in sys.modules if sys.modules[m] is not None]
try:
    cigua_sdk.Detector
except ImportError:
    pass
else:
    raise SystemExit("Detector imported without grpc")
print("ok")
"""


def _run(code: str) -> subprocess.CompletedProcess:
    env = dict(os.environ, PYTHONPATH=SRC)
    return subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, env=env, timeout=60)


def test_scan_client_imports_without_grpc():
    r = _run(NO_GRPC)
    assert r.returncode == 0 and r.stdout.strip() == "ok", r.stderr


def test_plugin_names_still_resolve():
    r = _run("import cigua_sdk; from cigua_sdk import Detector, serve, run_scanner, Extractor;"
             " assert 'Detector' in dir(cigua_sdk); print(Detector.__name__)")
    assert r.returncode == 0 and r.stdout.strip() == "Detector", r.stderr
