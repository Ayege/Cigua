"""Transport of the generated Scan API client (standard library only).

The generated module (cigua_sdk._generated) has the types and one method per
operation; this is what they share. It raises the errors of cigua_sdk.scan:

- CiguaUnavailable: an outage. Network error, timeout, a connection closed or
  a reply cut short, HTTP 408, 429 or 5xx, or a reply that is not a verdict.
  With fail_open=True a verdict operation returns an allow verdict instead.
- CiguaConfigError: the guard refused the request (401, 403, another 4xx, a
  redirect, 501). Raised whatever fail_open is, so a misconfigured client
  never runs unguarded.

Each call opens its own connection, straight to the host (proxy settings of
the environment are not used), and a redirect is never followed.
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import urllib.parse
from typing import Any, Mapping

from .scan import CiguaConfigError, CiguaUnavailable, _detail, _transient

# A reply larger than this is not read (an export can be large).
MAX_REPLY = 256 << 20


def segment(value: str) -> str:
    """Escape one path segment."""
    return urllib.parse.quote(str(value), safe="")


def _loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class Transport:
    """Sends the requests of the generated client.

    api must be https, or http to a loopback host. allow_insecure_http lifts
    that: the API key and the content then cross the network in clear text,
    so use it only where the network encrypts for you (a service mesh with
    mTLS). approver names the approver on an API that has no keys configured.
    """

    approver_header = ""  # set by the generated client, from the spec

    def __init__(self, api: str, api_key: str | None = None, *, approver: str = "", timeout: float = 5.0,
                 fail_open: bool = False, allow_insecure_http: bool = False):
        try:
            u = urllib.parse.urlsplit(api)
            host, port = u.hostname, u.port
        except ValueError:
            host = None
        if not host:
            # The URL is not echoed: it may hold a credential.
            raise ValueError("the base URL is not a valid absolute URL")
        if u.username or u.password or u.query or u.fragment:
            raise ValueError("the base URL must not carry credentials, a query or a fragment")
        if u.scheme == "http":
            if not allow_insecure_http and not _loopback(host):
                raise ValueError(f"http is only allowed to loopback, use https for {host}")
        elif u.scheme != "https":
            raise ValueError("the base URL must be https (or http to loopback)")
        self._https, self._host, self._port, self._prefix = u.scheme == "https", host, port, u.path.rstrip("/")
        self._api_key = api_key or ""
        self._approver = approver
        self.timeout = timeout
        self.fail_open = fail_open

    def _request(self, method: str, path: str, *, body: Any = None, query: Mapping[str, Any] | None = None,
                 raw: bool = False, verdict: Mapping[str, tuple[str, ...]] | None = None) -> Any:
        """Send one request; the decoded JSON object of a 2xx reply, or its bytes when raw."""
        target = self._prefix + path
        pairs = [(k, "true" if v is True else str(v)) for k, v in (query or {}).items() if v not in (None, "", False)]
        if pairs:
            target += "?" + urllib.parse.urlencode(pairs)
        headers = {"Accept": "application/json"}
        data = None
        if body is not None:
            data, headers["Content-Type"] = json.dumps(body).encode(), "application/json"
        if self._api_key:
            headers["Authorization"] = "Bearer " + self._api_key
        if self._approver and self.approver_header:
            headers[self.approver_header] = self._approver
        kind = http.client.HTTPSConnection if self._https else http.client.HTTPConnection
        conn = kind(self._host, self._port, timeout=self.timeout)
        try:
            conn.request(method, target, body=data, headers=headers)
            r = conn.getresponse()
            status, reply = r.status, r.read(MAX_REPLY + 1)
        # OSError covers timeouts, resets and TLS errors; HTTPException a reply cut short or not HTTP.
        except (OSError, http.client.HTTPException) as e:
            return self._unavailable(verdict, f"{type(e).__name__}: {e}")
        finally:
            conn.close()
        if len(reply) > MAX_REPLY:
            return self._unavailable(verdict, "the reply is too large")
        if not 200 <= status < 300:
            if _transient(status):
                return self._unavailable(verdict, f"HTTP Error {status}: {http.client.responses.get(status, '')}")
            raise CiguaConfigError(status, self._scrub(_detail(status, reply)))  # 3xx is not followed
        if raw:
            return reply
        try:
            out = json.loads(reply)
        except ValueError:
            return self._unavailable(verdict, "the reply is not JSON")
        if not isinstance(out, dict):
            return self._unavailable(verdict, "the reply is not a JSON object")
        # A reply without a known action is not a verdict: never allow.
        for name, values in (verdict or {}).items():
            if not isinstance(out.get(name), str) or out[name] not in values:
                return self._unavailable(verdict, f"the reply has no known {name}")
        return out

    def _unavailable(self, verdict: Mapping[str, tuple[str, ...]] | None, reason: str) -> Any:
        """The outage path: an allow verdict when failing open on a verdict operation, an error otherwise."""
        reason = self._scrub(reason)
        if self.fail_open and verdict is not None:
            return {"action": "allow", "reasons": [f"cigua unavailable (fail open): {reason}"]}
        raise CiguaUnavailable(reason) from None

    def _scrub(self, text: str) -> str:
        """Keep the API key out of error text, wherever it came from."""
        return text.replace(self._api_key, "[redacted]") if self._api_key else text
