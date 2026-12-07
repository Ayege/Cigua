"""Plugins serve mTLS from files (ADR-0046 decision 1).

The guard reaches a plugin that is not on loopback or a Unix socket over
mTLS only. The test PKI is built with the openssl command, so no key is
checked in.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import grpc
import pytest

from cigua.plugin.v1 import plugin_pb2 as pb
from cigua.plugin.v1 import plugin_pb2_grpc as pbg
from cigua_sdk import Detector, Result
from cigua_sdk._tls import check_identities
from cigua_sdk.detector import build_server
from cigua_sdk.extractor import build_extractor_server

pytestmark = pytest.mark.skipif(shutil.which("openssl") is None, reason="needs the openssl command for the test PKI")

PLUGIN = "spiffe://test.local/ns/cigua/sa/py-plugin"
GUARD = "spiffe://test.local/ns/cigua/sa/cigua-guard"


class PKI:
    """A CA and leaf certificates in a directory, made with openssl."""

    def __init__(self, d: Path, name: str = "ca") -> None:
        self.d, self.name = d, name
        self.ca = d / f"{name}.crt"
        self._run("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                  "-keyout", f"{name}.key", "-out", f"{name}.crt", "-days", "1", "-subj", f"/CN={name}",
                  "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign")

    def _run(self, *args: str) -> None:
        subprocess.run(["openssl", *args], cwd=self.d, check=True, capture_output=True)

    def leaf(self, name: str, san: str) -> tuple[Path, Path]:
        """A certificate for both server and client auth, and its key."""
        (self.d / f"{name}.ext").write_text(
            f"subjectAltName={san}\nextendedKeyUsage=serverAuth,clientAuth\nkeyUsage=critical,digitalSignature\n")
        self._run("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", f"{name}.key",
                  "-out", f"{name}.csr", "-subj", f"/CN={name}")
        self._run("x509", "-req", "-in", f"{name}.csr", "-CA", f"{self.name}.crt", "-CAkey", f"{self.name}.key",
                  "-set_serial", "7", "-days", "1", "-out", f"{name}.crt", "-extfile", f"{name}.ext")
        return self.d / f"{name}.crt", self.d / f"{name}.key"


class Named(Detector):
    name = "py-plugin"
    detection_ids = ["CG-PI-001"]

    def detect(self, request):
        return Result()


def describe(port: int, creds: grpc.ChannelCredentials | None) -> str:
    target = f"localhost:{port}"
    ch = grpc.secure_channel(target, creds) if creds else grpc.insecure_channel(target)
    with ch:
        return pbg.DetectorStub(ch).Describe(pb.DescribeRequest(), timeout=5).name


def client(ca: Path, cert: Path, key: Path) -> grpc.ChannelCredentials:
    return grpc.ssl_channel_credentials(ca.read_bytes(), key.read_bytes(), cert.read_bytes())


def test_serves_mtls_from_files_and_pins_its_clients(tmp_path):
    pki = PKI(tmp_path)
    cert, key = pki.leaf("plugin", f"URI:{PLUGIN},DNS:localhost")
    guard = pki.leaf("guard", f"URI:{GUARD}")
    other = pki.leaf("other", "URI:spiffe://test.local/ns/cigua/sa/intruder")
    env = {"CIGUA_TLS_CERT": str(cert), "CIGUA_TLS_KEY": str(key), "CIGUA_TLS_BUNDLE": str(pki.ca),
           "CIGUA_TLS_CLIENTS": GUARD}
    server, port = build_server(Named(), "127.0.0.1:0", env=env)
    server.start()
    try:
        assert describe(port, client(pki.ca, *guard)) == "py-plugin"
        # Another client the bundle signs is not one of CIGUA_TLS_CLIENTS.
        with pytest.raises(grpc.RpcError) as e:
            describe(port, client(pki.ca, *other))
        assert e.value.code() == grpc.StatusCode.PERMISSION_DENIED
        # Plaintext, and TLS without a client certificate, do not get in.
        for creds in (None, grpc.ssl_channel_credentials(pki.ca.read_bytes())):
            with pytest.raises(grpc.RpcError):
                describe(port, creds)
    finally:
        server.stop(0)


def test_files_are_read_again_for_new_connections(tmp_path):
    # Rotation needs no restart: after the certificate, key and bundle are
    # replaced (by a new CA here), a new connection uses the new files.
    old, new = PKI(tmp_path, "old"), PKI(tmp_path, "new")
    cert, key = old.leaf("plugin", f"URI:{PLUGIN},DNS:localhost")
    guard = old.leaf("guard", f"URI:{GUARD}")
    bundle = tmp_path / "bundle.pem"
    bundle.write_bytes(old.ca.read_bytes())
    env = {"CIGUA_TLS_CERT": str(cert), "CIGUA_TLS_KEY": str(key), "CIGUA_TLS_BUNDLE": str(bundle)}
    server, port = build_server(Named(), "127.0.0.1:0", env=env)
    server.start()
    try:
        assert describe(port, client(old.ca, *guard)) == "py-plugin"
        new_cert, new_key = new.leaf("plugin2", f"URI:{PLUGIN},DNS:localhost")
        new_guard = new.leaf("guard2", f"URI:{GUARD}")
        cert.write_bytes(new_cert.read_bytes())
        key.write_bytes(new_key.read_bytes())
        bundle.write_bytes(new.ca.read_bytes())
        assert describe(port, client(new.ca, *new_guard)) == "py-plugin"
        with pytest.raises(grpc.RpcError):
            describe(port, client(old.ca, *guard))
    finally:
        server.stop(0)


def test_extractors_serve_mtls_too(tmp_path):
    from test_extractor import Upper

    pki = PKI(tmp_path)
    cert, key = pki.leaf("plugin", f"URI:{PLUGIN},DNS:localhost")
    env = {"CIGUA_TLS_CERT": str(cert), "CIGUA_TLS_KEY": str(key), "CIGUA_TLS_BUNDLE": str(pki.ca)}
    server, port = build_extractor_server(Upper(), "127.0.0.1:0", env=env)
    server.start()
    try:
        with grpc.secure_channel(f"localhost:{port}", client(pki.ca, *pki.leaf("guard", f"URI:{GUARD}"))) as ch:
            assert pbg.ExtractorStub(ch).Describe(pb.DescribeRequest(), timeout=5).name == Upper.name
        with pytest.raises(grpc.RpcError), grpc.insecure_channel(f"localhost:{port}") as ch:
            pbg.ExtractorStub(ch).Describe(pb.DescribeRequest(), timeout=5)
    finally:
        server.stop(0)


def test_settings_are_checked_at_start(tmp_path):
    with pytest.raises(ValueError):  # a certificate without its key and bundle
        build_server(Named(), "127.0.0.1:0", env={"CIGUA_TLS_CERT": str(tmp_path / "c.pem")})
    with pytest.raises(OSError):  # files that do not exist
        build_server(Named(), "127.0.0.1:0", env={"CIGUA_TLS_CERT": "/nonexistent/c", "CIGUA_TLS_KEY": "/nonexistent/k",
                                                  "CIGUA_TLS_BUNDLE": "/nonexistent/b"})
    check_identities([GUARD, "spiffe://test.local/ns/cigua/*", "cigua-guard.cigua.svc"])
    for bad in ("*", "spiffe://*", "spiffe://Test.local/x", "spiffe://test.local/a/../b", "spiffe://test.local/a*/b",
                "https://cigua-guard", "-bad.example"):
        with pytest.raises(ValueError):
            check_identities([bad])
