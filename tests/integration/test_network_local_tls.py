"""Network collector against a real local TLS server (loopback only, ephemeral self-signed certificate)."""
from __future__ import annotations

import socket
import ssl
import threading
from types import SimpleNamespace
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


@pytest.fixture()
def tls_server(tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=10)).sign(key, hashes.SHA256()))
    (tmp_path / "c.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "k.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                       serialization.NoEncryption()))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(tmp_path / "c.pem", tmp_path / "k.pem")
    srv = socket.create_server(("127.0.0.1", 0))
    srv.settimeout(0.2)
    stop = threading.Event()

    def serve():
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except (TimeoutError, socket.timeout, OSError):
                continue
            try:
                conn.settimeout(2)
                with ctx.wrap_socket(conn, server_side=True) as s:
                    s.recv(1)
            except (OSError, ssl.SSLError):
                pass
            finally:
                conn.close()
    t = threading.Thread(target=serve, daemon=True)
    t.start()
    yield srv.getsockname()[1]
    stop.set()
    t.join(2)
    srv.close()


def test_local_tls_endpoint_is_inventoried(tls_server):
    from app.engine.assessment import assess
    from app.engine.findings.engine import evaluate
    from app.engine.findings.rules import EngineContext
    from app.scanners.base import CollectionContext
    from app.scanners.network.collector import NetworkCollector
    from app.schemas.enums import Provider
    col = NetworkCollector(settings={"targets": ["127.0.0.1"], "tls_ports": [tls_server], "ssh_ports": [],
                                     "timeout_seconds": 3, "enumerate_cipher_suites": False, "exposure": "internal"},
                           credentials=None, auth_method="none",
                           # loopback targets are denied by default since M1 (G-01); this test opts in explicitly
                           app_settings=SimpleNamespace(network_allow_loopback_targets=True))
    result = col.run(CollectionContext(provider=Provider.NETWORK, collector_name="network"))
    assert result.status.value in ("success", "partial"), result.message
    by_type = {a.asset_type.value if hasattr(a.asset_type, "value") else a.asset_type for a in result.assets}
    assert "certificate" in by_type and "protocol" in by_type
    cert = next(a for a in result.assets if (getattr(a.asset_type, "value", a.asset_type)) == "certificate")
    assert cert.algorithm and "RSA" in cert.algorithm.upper() and cert.key_size == 2048
    proto = [a for a in result.assets if getattr(a.asset_type, "value", a.asset_type) == "protocol"]
    accepted = proto[0].protocol.versions_accepted
    assert any("1.2" in v for v in accepted) and not any("1.3" in v for v in accepted)
    assert proto[0].location.port == tls_server
    assets = assess(result.assets)
    findings = evaluate(assets, result.resources, EngineContext(now=datetime.now(timezone.utc)))
    # self-signed RSA-2048 over TLS 1.2: quantum-vulnerable key exchange/authentication must be reported
    assert findings and any(f.status.value in ("confirmed_weakness", "potential_risk") for f in findings)
    assert all(f.location for f in findings)
