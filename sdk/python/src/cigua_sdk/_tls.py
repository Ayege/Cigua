"""Plugin mTLS from files (ADR-0046 decision 1).

The guard reaches a plugin that is not on loopback or a Unix socket over
mTLS only, and pins the plugin's identity. A plugin serves TLS when
``CIGUA_TLS_CERT`` is set:

* ``CIGUA_TLS_CERT``, ``CIGUA_TLS_KEY``: the plugin's certificate and key
  (an X.509-SVID from the SPIFFE CSI driver or spiffe-helper, or a
  cert-manager Certificate's ``tls.crt`` and ``tls.key``);
* ``CIGUA_TLS_BUNDLE``: the CA bundle that signs its clients' certificates;
* ``CIGUA_TLS_CLIENTS`` (optional): the client identities accepted, comma
  separated: SPIFFE ids (a trailing ``*`` allowed) or DNS names. Without it
  any client the bundle signs is accepted.

A client certificate is always required. The files are read again for each
new connection, so rotation needs no restart. The Go plugins read the same
variables (``sdk/go/pluginserve``).
"""

from __future__ import annotations

import logging
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

import grpc

log = logging.getLogger("cigua_sdk")

ENV_CERT, ENV_KEY, ENV_BUNDLE, ENV_CLIENTS = "CIGUA_TLS_CERT", "CIGUA_TLS_KEY", "CIGUA_TLS_BUNDLE", "CIGUA_TLS_CLIENTS"

# The SPIFFE ID standard (spiffe/spiffe standards/SPIFFE-ID.md, sections 2.1
# to 2.3): a lower-case scheme and trust domain of [a-z0-9.-_], path
# segments of [a-zA-Z0-9.-_], at most 2048 bytes. core/domain/spiffe.go
# checks the same.
_SPIFFE_ID = re.compile(r"spiffe://[a-z0-9._-]{1,255}(/[A-Za-z0-9._-]+)*")
_DNS_LABEL = re.compile(r"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?")


def _valid_spiffe_id(s: str) -> bool:
    return len(s) <= 2048 and _SPIFFE_ID.fullmatch(s) is not None and not any(
        seg in (".", "..") for seg in s[len("spiffe://"):].split("/")[1:])


def _dns_name(s: str) -> bool:
    return 0 < len(s) <= 253 and all(_DNS_LABEL.fullmatch(label) for label in s.removesuffix(".").split("."))


def check_identities(ids: list[str]) -> None:
    """Raise ValueError unless each id is a SPIFFE id, a SPIFFE id followed
    by ``*`` that does not match every id, or an exact DNS name."""
    for i in ids:
        if i.lower().startswith("spiffe:"):
            prefix = i.removesuffix("*")
            if "*" in prefix or prefix in ("spiffe://", "spiffe:/") or not _valid_spiffe_id(prefix.removesuffix("/")):
                raise ValueError(f"identity {i!r} is not a SPIFFE id or a SPIFFE id followed by '*' (naming one peer)")
        elif not _dns_name(i):
            raise ValueError(f"identity {i!r} is neither a SPIFFE id (spiffe://...) nor a DNS name")


def _matches(identities: list[str], auth: Mapping[str, list[bytes]]) -> bool:
    """Whether the peer in a gRPC auth context is one of identities: its
    SPIFFE id (one URI SAN, valid by the standard) matches a SPIFFE
    pattern, or one of its DNS names is a DNS name in identities."""
    spiffe = [v.decode() for v in auth.get("peer_spiffe_id", [])]
    sid = spiffe[0] if len(spiffe) == 1 and _valid_spiffe_id(spiffe[0]) else ""
    dns = {v.decode().lower().removesuffix(".") for v in auth.get("peer_dns", [])}
    for want in identities:
        if want.startswith("spiffe://"):
            if sid and (sid == want or want.endswith("*") and sid.startswith(want[:-1])):
                return True
        elif want.lower().removesuffix(".") in dns:
            return True
    return False


class _Files:
    """The certificate, key and bundle, read again for each new connection."""

    def __init__(self, cert: str, key: str, bundle: str) -> None:
        self._paths = (Path(key), Path(cert), Path(bundle))
        self._last = self._read()  # raises OSError: the plugin does not start

    def _read(self) -> tuple[bytes, bytes, bytes]:
        key, cert, bundle = (p.read_bytes() for p in self._paths)
        return key, cert, bundle

    @staticmethod
    def config(data: tuple[bytes, bytes, bytes]) -> grpc.ServerCertificateConfiguration:
        key, cert, bundle = data
        return grpc.ssl_server_certificate_configuration([(key, cert)], root_certificates=bundle)

    def initial(self) -> grpc.ServerCertificateConfiguration:
        return self.config(self._last)

    def fetch(self) -> grpc.ServerCertificateConfiguration | None:
        """gRPC calls this before each new handshake: new files, or None to keep the current ones."""
        try:
            data = self._read()
        except OSError as exc:  # mid-rotation: keep serving the current files
            log.warning("plugin TLS files unreadable, keeping the current ones: %s", exc)
            return None
        if data == self._last:
            return None
        self._last = data
        return self.config(data)


class _PinnedClients(grpc.ServerInterceptor):
    """Refuses a call from a client that is not one of CIGUA_TLS_CLIENTS."""

    def __init__(self, clients: list[str]) -> None:
        self._clients = clients

    def intercept_service(self, continuation, handler_call_details):
        handler = continuation(handler_call_details)
        if handler is None or handler.unary_unary is None:  # the plugin contract is unary only
            return handler
        inner, clients = handler.unary_unary, self._clients

        def guarded(request, context):
            if not _matches(clients, context.auth_context()):
                context.abort(grpc.StatusCode.PERMISSION_DENIED, "client identity is not in CIGUA_TLS_CLIENTS")
            return inner(request, context)

        return grpc.unary_unary_rpc_method_handler(guarded, request_deserializer=handler.request_deserializer,
                                                   response_serializer=handler.response_serializer)


@dataclass
class ServerTLS:
    """How a plugin server is reached: credentials (None: plaintext) and its interceptors."""

    credentials: grpc.ServerCredentials | None = None
    interceptors: list[grpc.ServerInterceptor] = field(default_factory=list)

    @property
    def mode(self) -> str:
        return "mTLS" if self.credentials is not None else "plaintext"

    def bind(self, server: grpc.Server, address: str) -> int:
        if self.credentials is None:
            return server.add_insecure_port(address)
        return server.add_secure_port(address, self.credentials)


def from_env(env: Mapping[str, str]) -> ServerTLS:
    """The plugin's server TLS from the CIGUA_TLS_* variables; plaintext
    without CIGUA_TLS_CERT (the guard accepts that on loopback and Unix
    sockets only). Raises ValueError for incomplete settings and OSError
    for files that cannot be read."""
    cert = env.get(ENV_CERT, "")
    if not cert:
        return ServerTLS()
    key, bundle = env.get(ENV_KEY, ""), env.get(ENV_BUNDLE, "")
    if not key or not bundle:
        raise ValueError(f"{ENV_CERT} is set: {ENV_KEY} and {ENV_BUNDLE} are required too")
    clients = [c.strip() for c in env.get(ENV_CLIENTS, "").split(",") if c.strip()]
    check_identities(clients)
    files = _Files(cert, key, bundle)
    creds = grpc.dynamic_ssl_server_credentials(files.initial(), files.fetch, require_client_authentication=True)
    return ServerTLS(creds, [_PinnedClients(clients)] if clients else [])
