"""Knowledge base, assessment, PQ readiness, CBOM and report-output unit tests."""
from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone

import pytest

from app.cbom.generator import generate_cbom
from app.cbom.validator import validate_cbom
from app.engine.algorithms import _SSH_TABLE, identify, normalize_tls_version, parse_cipher_suite, tls_version_status
from app.engine.assessment import assess, in_pq_scope
from app.engine.findings.engine import evaluate
from app.engine.findings.rules import EngineContext
from app.engine.normalization import compute_asset_id, normalize
from app.engine.pq_readiness import compute_pq_readiness
from app.reports.exports import CSV_COLUMNS, findings_csv, findings_json
from app.scanners.base import ResourceRecord
from app.schemas.asset import AssetLocation, NormalizedAsset, ProtocolDetails
from app.schemas.enums import (AssetType, ClassicalStatus as CS, EvidenceStatus, Layer, Provider, QuantumClass as QC,
                               ResourceStatus)

NOW = datetime(2026, 12, 10, tzinfo=timezone.utc)


def mk(asset_type=AssetType.KEY, **kw):
    base = dict(asset_type=asset_type, asset_name=kw.pop("name", "x"), identity=kw.pop("identity", "x"),
                provider=Provider.GCP, affected_layer=Layer.CLOUD, source_collector="t",
                evidence_status=EvidenceStatus.OBSERVED, collection_time=NOW)
    base.update(kw)
    return NormalizedAsset(**base)


# ------------------------------------------------------------- knowledge base --
@pytest.mark.parametrize("name,kw,status,quantum", [
    ("RSA", {"key_size": 3072}, CS.RECOMMENDED, QC.QUANTUM_VULNERABLE),
    ("RSA", {"key_size": 2048}, CS.ACCEPTABLE, QC.QUANTUM_VULNERABLE),
    ("RSA", {"key_size": 1024}, CS.WEAK, QC.QUANTUM_VULNERABLE),
    ("AES-256-GCM", {}, CS.RECOMMENDED, QC.CLASSICAL),
    ("AES-128-ECB", {}, CS.WEAK, QC.CLASSICAL),
    ("ML-KEM-768", {}, CS.RECOMMENDED, QC.POST_QUANTUM),
    ("ML-DSA-65", {}, CS.RECOMMENDED, QC.POST_QUANTUM),
    ("X25519MLKEM768", {}, CS.RECOMMENDED, QC.POST_QUANTUM),
    ("secp256r1", {}, CS.RECOMMENDED, QC.QUANTUM_VULNERABLE),
    ("MD5", {}, CS.BROKEN, QC.CLASSICAL),
    ("SHA-1", {}, CS.DEPRECATED, QC.CLASSICAL),
    ("SHA1withRSA", {}, CS.BROKEN, QC.QUANTUM_VULNERABLE),
    ("ssh-rsa", {}, CS.DEPRECATED, QC.QUANTUM_VULNERABLE),
    ("3DES", {}, CS.DEPRECATED, QC.CLASSICAL),
    ("JWT-none", {}, CS.BROKEN, QC.CLASSICAL),
])
def test_identify(name, kw, status, quantum):
    p = identify(name, **kw)
    assert p.recognized and p.classical_status == status and p.quantum == quantum


def test_unknown_names_are_unknown_not_guessed():
    p = identify("totally-made-up-cipher")
    assert not p.recognized and p.classical_status == CS.UNKNOWN and p.quantum == QC.UNKNOWN


def test_every_ssh_table_entry_resolves_without_recursion():
    for name in _SSH_TABLE:
        assert identify(name).recognized or identify(name).family


def test_cipher_suite_parsing_regressions():
    assert parse_cipher_suite("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256").cipher == "AES-128-GCM"   # not AES-256
    exp = parse_cipher_suite("EXP-RC4-MD5")
    assert exp.key_exchange == "RSA" and "export" in exp.flags and "rc4" in exp.flags
    assert parse_cipher_suite("TLS_AES_256_GCM_SHA384").forward_secrecy is True


def test_tls_versions():
    assert normalize_tls_version("TLSv1") == "TLS1.0" and normalize_tls_version("tls1_3") == "TLS1.3"
    assert tls_version_status("TLS1.2") == CS.ACCEPTABLE and tls_version_status("SSL3.0") == CS.BROKEN


# ------------------------------------------------------------- assessment --
def test_tls13_without_group_is_unknown_and_tls12_is_vulnerable():
    t13 = assess([mk(AssetType.PROTOCOL, protocol=ProtocolDetails(name="tls", versions_accepted=["TLS1.3"]))])[0]
    assert t13.quantum_classification == QC.UNKNOWN
    t12 = assess([mk(AssetType.PROTOCOL, identity="b",
                     protocol=ProtocolDetails(name="tls", versions_accepted=["TLS1.2"]))])[0]
    assert t12.quantum_classification == QC.QUANTUM_VULNERABLE


def test_ssh_with_only_pq_kex_is_post_quantum_mixed_is_vulnerable():
    pq = assess([mk(AssetType.PROTOCOL, protocol=ProtocolDetails(name="ssh", key_exchange=["mlkem768x25519-sha256"]))])[0]
    assert pq.quantum_classification == QC.POST_QUANTUM
    mixed = assess([mk(AssetType.PROTOCOL, identity="m", protocol=ProtocolDetails(
        name="ssh", key_exchange=["mlkem768x25519-sha256", "curve25519-sha256"]))])[0]
    assert mixed.quantum_classification == QC.QUANTUM_VULNERABLE
    assert mixed.attributes["pq_key_exchange_offered"] == ["mlkem768x25519-sha256"]


def test_containers_out_of_scope_and_no_algorithm_not_assessed():
    kms = assess([mk(AssetType.KEY_MANAGEMENT_SERVICE)])[0]
    assert not in_pq_scope(kms) and kms.quantum_classification == QC.NOT_ASSESSED
    ks = assess([mk(AssetType.KEYSTORE, identity="k")])[0]
    assert in_pq_scope(ks) and ks.quantum_classification == QC.NOT_ASSESSED


def test_normalization_dedupes_and_ids_are_stable():
    a = mk(algorithm="AES-256", location=AssetLocation(file_path="a.py", line_number=1))
    b = mk(algorithm="AES-256", location=AssetLocation(file_path="b.py", line_number=2))
    out = normalize([a, b])
    assert len(out) == 1 and len(out[0].occurrences) == 2
    assert out[0].asset_id == compute_asset_id("gcp", "key", "x")


# ------------------------------------------------------------ PQ readiness --
def _res(n_ok, n_bad):
    return ([ResourceRecord("gcp", "r", f"ok{i}", None, ResourceStatus.INSPECTED) for i in range(n_ok)]
            + [ResourceRecord("gcp", "r", f"bad{i}", None, ResourceStatus.INACCESSIBLE) for i in range(n_bad)])


def test_pq_formulas():
    assets = assess([mk(algorithm="ML-KEM-768", identity="a"), mk(algorithm="RSA", key_size=3072, identity="b"),
                     mk(algorithm="RSA", key_size=3072, identity="c"), mk(algorithm="AES-256", identity="d")])
    r = compute_pq_readiness(assets, _res(9, 1))
    assert r["discovery_coverage"]["coverage_pct"] == 90.0
    o = r["overall"]
    assert o["status"] == "assessed" and o["classification_coverage_pct"] == 100.0
    assert o["pq_migration_readiness_pct"] == pytest.approx(33.3)      # 1 / (1 + 2)
    assert o["quantum_resistant_share_pct"] == 50.0                     # (1 + 1) / 4
    assert r["assets"]["confirmed_post_quantum"] == 1 and r["assets"]["known_quantum_vulnerable"] == 2


def test_pq_insufficient_data_never_shows_a_percentage():
    assets = assess([mk(algorithm="ML-KEM-768")])          # 100% PQ among classified ...
    r = compute_pq_readiness(assets, _res(1, 9))            # ... but only 10% discovery coverage
    assert r["overall"]["status"] == "insufficient_data"
    assert r["overall"]["pq_migration_readiness_pct"] is None and r["overall"]["label"] == "Insufficient data"


def test_pq_not_assessed_when_no_assets():
    r = compute_pq_readiness([], [])
    assert r["overall"]["status"] == "not_assessed" and r["overall"]["label"] == "Not assessed"


def test_pq_unclassified_assets_lower_classification_coverage():
    assets = assess([mk(algorithm="ML-KEM-768", identity="a")] +
                    [mk(AssetType.KEYSTORE, identity=f"k{i}") for i in range(3)])
    r = compute_pq_readiness(assets, _res(10, 0))
    assert r["overall"]["classification_coverage_pct"] == 25.0 and r["overall"]["status"] == "insufficient_data"


# --------------------------------------------------------------------- CBOM --
def _cbom(assets, findings=None):
    return generate_cbom(scan_id="5f0c3c1e-8d4b-4bb0-9a6f-3d1b2c4e5f60", tenant_name=None, assets=assets,
                         findings=findings or [], scan_started=NOW, scan_finished=NOW, scan_status="completed",
                         providers=["gcp"])


def test_cbom_valid_with_and_without_findings():
    assets = assess(normalize([mk(algorithm="RSA", key_size=1024), mk(algorithm="ML-DSA-65", identity="pq"),
                               mk(AssetType.LIBRARY, identity="lib", attributes={"library": "openssl",
                                                                               "version": "3.0.13"})]))
    findings = evaluate(assets, [], EngineContext(now=NOW))
    doc = _cbom(assets, findings)
    assert validate_cbom(doc).valid
    assert any(v["id"].startswith("CBOM-") for v in doc["vulnerabilities"])
    assert "rule_id" not in json.dumps(doc) and "QS-CRYPTO" not in json.dumps(doc)
    assert validate_cbom(_cbom([])).valid
    assert doc["metadata"]["timestamp"] == "2026-12-10T00:00:00Z"


def test_cbom_validator_detects_invalid_documents():
    doc = _cbom([])
    doc["components"] = [{"type": "not-a-type", "name": "x"}]
    res = validate_cbom(doc)
    assert not res.valid and res.errors


# ------------------------------------------------------------------ exports --
def test_empty_findings_exports_are_valid():
    data = findings_csv([])
    rows = list(csv.reader(io.StringIO(data.decode("utf-8-sig"))))
    assert rows == [CSV_COLUMNS]
    doc = json.loads(findings_json({"id": "s", "status": "completed"}, [], NOW))
    assert doc["finding_count"] == 0 and doc["findings"] == []


def test_csv_formula_injection_is_neutralised():
    row = {c: "" for c in CSV_COLUMNS}
    row.update(finding_id="CBOM-1", description="=HYPERLINK(\"http://x\")", location={}, references=[])
    rows = list(csv.reader(io.StringIO(findings_csv([row]).decode("utf-8-sig"))))
    assert rows[1][CSV_COLUMNS.index("description")].startswith("'=")


@pytest.mark.parametrize("raw,expected", [("dev", "development"), ("PROD", "production"), ("local", "development"),
                                          ("testing", "test"), ("development", "development")])
def test_environment_aliases(raw, expected):
    from app.core.config import Settings
    assert Settings(_env_file=None, environment=raw).environment == expected


def test_unknown_environment_still_rejected():
    from pydantic import ValidationError

    from app.core.config import Settings
    with pytest.raises(ValidationError):
        Settings(_env_file=None, environment="staging")
