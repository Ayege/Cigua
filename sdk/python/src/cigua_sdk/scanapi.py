"""The whole Scan API, generated from api/openapi.yaml (stdlib only).

    from cigua_sdk.scanapi import Client
    cigua = Client("https://cigua-guard.example", api_key=os.environ["CIGUA_API_KEY"])
    v = cigua.scan({"content": "user text", "direction": "PROMPT"})
    if v["action"] in ("block", "require_approval"): ...

cigua_sdk.scan.CiguaScan stays the client the framework hooks use (scan and
tool call, with Verdict.apply). This one covers every operation: approvals,
grants, quarantine, search, alerts, feedback. Both raise the same errors.
"""

from ._generated import *  # noqa: F401,F403 (the generated types and Client)
from ._generated import Client
from .scan import CiguaConfigError, CiguaUnavailable

__all__ = ["Client", "CiguaConfigError", "CiguaUnavailable"]
