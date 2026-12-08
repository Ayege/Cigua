"""The hooks against the frameworks themselves (B119).

tests/ runs the hooks against stand-ins, with no framework installed. These
tests import the real packages, so they run on their own, with the versions
hack/e2e/sdk-frameworks.sh pins; each module is skipped when its framework is
not installed. The fake guard is the one tests/ uses.
"""

import os
import sys
import threading
from http.server import ThreadingHTTPServer

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tests"))

from test_integrations import Guard  # noqa: E402

from cigua_sdk.scan import CiguaScan  # noqa: E402


def serve(handler):
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


@pytest.fixture(scope="session")
def guard_url():
    srv = serve(Guard)
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


@pytest.fixture(scope="session")
def cigua(guard_url):
    return CiguaScan(guard_url, api_key="k", agent="spiffe://t/bot")
