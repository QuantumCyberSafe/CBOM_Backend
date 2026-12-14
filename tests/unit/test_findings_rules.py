"""Unit tests for every findings rule, the severity model and the threat registry."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.engine.assessment import assess
from app.engine.findings.engine import evaluate, finding_id_for
from app.engine.findings.rules import COVERAGE_RULE, RULES, RULES_BY_ID, EngineContext
from app.engine.findings.severity import SeverityContext, compute_severity
from app.engine.findings.threats import NOT_DIRECTLY_APPLICABLE, THREATS
from app.engine.normalization import normalize
from app.scanners.base import ResourceRecord
from app.schemas.asset import (AssetLocation, CertificateMetadata, EncryptionConfiguration, KeyMetadata,
                               NormalizedAsset, ProtocolDetails, RotationPolicy)
from app.schemas.enums import (AssetType, Confidence, CryptoPurpose, EvidenceStatus, Exposure, FindingStatus, Layer,
                               Provider, ResourceStatus, Severity)

NOW = datetime(2026, 12, 10, tzinfo=timezone.utc)
CTX = EngineContext(now=NOW)


def mk(asset_type=AssetType.KEY, **kw) -> NormalizedAsset:
    base = dict(asset_type=asset_type, asset_name=kw.pop("name", "x"), identity=kw.pop("identity", "id-x"),
                provider=Provider.AWS, affected_layer=Layer.CLOUD, source_collector="test",
                evidence_status=EvidenceStatus.OBSERVED, collection_time=NOW)
    base.update(kw)
    return NormalizedAsset(**base)


def run(*assets, resources=()):
    return evaluate(assess(normalize(list(assets))), list(resources), CTX)


def rules_of(findings):
    return {f.rule_id for f in findings}


def one(findings, rule_id):
    hits = [f for f in findings if f.rule_id == rule_id]
    assert len(hits) == 1, (rule_id, [f.rule_id for f in findings])
    return hits[0]


# ------------------------------------------------------------- algorithms --
def test_weak_rsa_1024_medium_and_2048_ok():
    f = one(run(mk(algorithm="RSA", key_size=1024)), "QS-CRYPTO-001")
    assert f.severity == Severity.MEDIUM and f.status == FindingStatus.CONFIRMED_WEAKNESS
    assert f.attack_name == "RSA factoring attack"
    assert "QS-CRYPTO-001" not in rules_of(run(mk(algorithm="RSA", key_size=2048)))


def test_weak_rsa_below_1024_high_and_internet_escalates():
    assert one(run(mk(algorithm="RSA", key_size=512)), "QS-CRYPTO-001").severity == Severity.HIGH
    f = one(run(mk(algorithm="RSA", key_size=1024, exposure=Exposure.INTERNET)), "QS-CRYPTO-001")
    assert f.severity == Severity.HIGH and any("internet" in r for r in f.severity_rationale)


def test_rsa_without_key_size_is_not_a_weakness():
    """'Do not treat an RSA algorithm as automatically weak.'"""
    fs = run(mk(algorithm="RSA"))
    assert not rules_of(fs) & {"QS-CRYPTO-001"}


def test_aes_256_is_not_a_vulnerability():
    fs = run(mk(algorithm="AES-256-GCM"))
    assert [f for f in fs if f.severity not in (Severity.INFORMATIONAL,)] == []


def test_weak_dh():
    assert one(run(mk(algorithm="DH", key_size=1024)), "QS-CRYPTO-002").severity == Severity.MEDIUM
    assert "QS-CRYPTO-002" not in rules_of(run(mk(algorithm="DH", key_size=2048)))


def test_weak_curve():
    assert one(run(mk(algorithm="ECDSA-P-192")), "QS-CRYPTO-003").severity == Severity.MEDIUM
    assert "QS-CRYPTO-003" not in rules_of(run(mk(algorithm="ECDSA-P-256")))


def test_dsa_deprecated():
    assert one(run(mk(algorithm="DSA", key_size=2048)), "QS-CRYPTO-004").severity == Severity.MEDIUM


@pytest.mark.parametrize("alg,sev", [("DES", Severity.HIGH), ("RC4", Severity.HIGH), ("3DES", Severity.MEDIUM),
                                     ("Blowfish", Severity.MEDIUM)])
def test_weak_symmetric_ciphers(alg, sev):
    assert one(run(mk(AssetType.ALGORITHM, algorithm=alg)), "QS-CRYPTO-005").severity == sev


def test_ecb_mode():
    assert one(run(mk(AssetType.ALGORITHM, algorithm="AES-128-ECB")), "QS-CRYPTO-006").severity == Severity.MEDIUM
    assert "QS-CRYPTO-006" not in rules_of(run(mk(AssetType.ALGORITHM, algorithm="AES-128-GCM")))


def test_weak_hash_static_analysis_is_potential():
    a = mk(AssetType.ALGORITHM, algorithm="MD5", evidence_status=EvidenceStatus.STATIC_ANALYSIS)
    f = one(run(a), "QS-CRYPTO-007")
    assert f.status == FindingStatus.POTENTIAL_RISK and f.severity == Severity.MEDIUM
    assert one(run(mk(AssetType.ALGORITHM, algorithm="SHA-1")), "QS-CRYPTO-007").severity == Severity.LOW
    assert "QS-CRYPTO-007" not in rules_of(run(mk(AssetType.ALGORITHM, algorithm="SHA-256")))


def test_legacy_hmac_is_informational():
    f = one(run(mk(AssetType.ALGORITHM, algorithm="HMAC-SHA1")), "QS-CRYPTO-008")
    assert f.severity == Severity.INFORMATIONAL and f.status == FindingStatus.INFORMATIONAL


def test_jwt_none():
    a = mk(AssetType.ALGORITHM, algorithm="JWT-none", evidence_status=EvidenceStatus.STATIC_ANALYSIS)
    f = one(run(a), "QS-CRYPTO-009")
    assert f.severity == Severity.HIGH and f.status == FindingStatus.POTENTIAL_RISK


def test_weak_password_hashing():
    a = mk(AssetType.ALGORITHM, algorithm="MD5", hash_algorithm="MD5",
           cryptographic_purpose=CryptoPurpose.PASSWORD_HASHING, provider=Provider.DATABASE,
           affected_layer=Layer.DATABASE)
    fs = run(a)
    assert one(fs, "QS-CRYPTO-010").severity == Severity.MEDIUM
    assert "QS-CRYPTO-007" not in rules_of(fs)      # no double counting as a generic weak hash


def test_weak_rng_low_confidence_is_downgraded():
    a = mk(AssetType.ALGORITHM, algorithm="NON-CSPRNG", evidence_status=EvidenceStatus.STATIC_ANALYSIS,
           attributes={"weak_random": True, "heuristic": True}, observed_values={"snippet": "random.random()"})
    f = one(run(a), "QS-CRYPTO-011")
    assert f.status == FindingStatus.POTENTIAL_RISK and f.evidence.confidence == Confidence.LOW
    assert f.severity == Severity.LOW


def test_unknown_algorithm_is_unknown_not_vulnerable():
    f = one(run(mk(AssetType.ALGORITHM, algorithm="FROBNICATE-9")), "QS-CRYPTO-012")
    assert f.status == FindingStatus.UNKNOWN and f.severity == Severity.UNKNOWN


# ------------------------------------------------------------ certificates --
def cert(**kw):
    cm = kw.pop("cm", {})
    return mk(AssetType.CERTIFICATE, algorithm=kw.pop("algorithm", "RSA"), key_size=kw.pop("key_size", 2048),
              certificate_metadata=CertificateMetadata(**cm), **kw)


def test_expired_certificate_in_use_high_unused_low():
    f = one(run(cert(cm={"not_after": NOW - timedelta(days=5), "in_use": True})), "QS-CERT-001")
    assert f.severity == Severity.HIGH
    f2 = one(run(cert(cm={"not_after": NOW - timedelta(days=5), "in_use": False})), "QS-CERT-001")
    assert f2.severity == Severity.LOW     # base medium, -1 not in use


def test_expiring_certificate_window():
    assert one(run(cert(cm={"not_after": NOW + timedelta(days=10), "in_use": True})),
               "QS-CERT-002").severity == Severity.MEDIUM
    assert "QS-CERT-002" not in rules_of(run(cert(cm={"not_after": NOW + timedelta(days=90)})))


def test_sha1_signature_and_self_signed_exception():
    f = one(run(cert(cm={"signature_algorithm": "sha1WithRSAEncryption", "not_after": NOW + timedelta(days=400)})),
            "QS-CERT-003")
    assert f.severity == Severity.MEDIUM and f.attack_name == "Hash collision attack"
    f2 = one(run(cert(cm={"signature_algorithm": "sha1WithRSAEncryption", "self_signed": True, "is_ca": True,
                          "not_after": NOW + timedelta(days=400)})), "QS-CERT-003")
    assert f2.severity == Severity.INFORMATIONAL


def test_untrusted_served_certificate():
    a = cert(cm={"not_after": NOW + timedelta(days=400)}, provider=Provider.NETWORK, affected_layer=Layer.NETWORK,
             attributes={"served_by_endpoint": True, "chain_trusted": False, "trust_error": "self-signed"})
    assert one(run(a), "QS-CERT-004").severity == Severity.MEDIUM
    b = cert(cm={"not_after": NOW + timedelta(days=400)}, identity="b",
             attributes={"served_by_endpoint": True, "chain_trusted": None})
    assert "QS-CERT-004" not in rules_of(run(b))   # unknown trust is not a finding


# ---------------------------------------------------------------- protocols --
def tls(**kw):
    return mk(AssetType.PROTOCOL, provider=Provider.NETWORK, affected_layer=Layer.NETWORK,
              protocol=ProtocolDetails(name="tls", **kw.pop("p", {})), **kw)


def test_deprecated_tls_accepted_and_configured_minimum():
    assert one(run(tls(p={"versions_accepted": ["TLS1.0", "TLS1.2"]})), "QS-TLS-001").severity == Severity.MEDIUM
    assert one(run(tls(p={"versions_accepted": ["SSL3.0"]})), "QS-TLS-001").severity == Severity.HIGH
    f = one(run(tls(p={"minimum_version": "TLS1_0"}, identity="m")), "QS-TLS-001")
    assert "configured minimum" in f.description
    assert "QS-TLS-001" not in rules_of(run(tls(p={"versions_accepted": ["TLS1.2", "TLS1.3"]})))


def test_not_tested_versions_are_not_findings():
    a = tls(p={"versions_accepted": ["TLS1.2"], "versions_not_tested": ["TLS1.0", "TLS1.1"]})
    assert "QS-TLS-001" not in rules_of(run(a))


def test_weak_suites_and_no_pfs():
    fs = run(tls(p={"versions_accepted": ["TLS1.2"], "cipher_suites": ["TLS_RSA_WITH_3DES_EDE_CBC_SHA"]}))
    assert one(fs, "QS-TLS-002").severity == Severity.MEDIUM
    assert one(fs, "QS-TLS-003").severity == Severity.LOW
    assert one(run(tls(p={"versions_accepted": ["TLS1.2"], "cipher_suites": ["RC4-MD5"]}, identity="r")),
               "QS-TLS-002").severity == Severity.HIGH
    ok = run(tls(p={"versions_accepted": ["TLS1.2"], "cipher_suites": ["ECDHE-RSA-AES128-GCM-SHA256"]}, identity="o"))
    assert not rules_of(ok) & {"QS-TLS-002", "QS-TLS-003"}


def test_tls_verification_disabled():
    a = mk(AssetType.PROTOCOL, provider=Provider.APPLICATION, affected_layer=Layer.APPLICATION,
           evidence_status=EvidenceStatus.STATIC_ANALYSIS, protocol=ProtocolDetails(name="tls"),
           attributes={"certificate_verification_disabled": True, "non_production_path": True})
    f = one(run(a), "QS-TLS-004")
    assert f.severity == Severity.MEDIUM          # high, -1 for non-production path
    assert any("non-production" in r for r in f.severity_rationale)


def test_transport_not_enforced_variants():
    https = mk(AssetType.PROTOCOL, protocol=ProtocolDetails(name="tls", minimum_version="TLS1.2"),
               encryption_configuration=EncryptionConfiguration(scope="in-transit", https_only=False))
    assert one(run(https), "QS-TLS-005").severity == Severity.MEDIUM
    off = mk(AssetType.ENCRYPTION_CONFIGURATION, identity="pg",
             encryption_configuration=EncryptionConfiguration(scope="in-transit", enabled=False))
    assert one(run(off), "QS-TLS-005").severity == Severity.HIGH
    mtls = mk(AssetType.PROTOCOL, identity="istio", exposure=Exposure.INTERNAL,
              protocol=ProtocolDetails(name="mtls", mode="PERMISSIVE"))
    assert one(run(mtls), "QS-TLS-005").severity == Severity.LOW
    ing = mk(AssetType.PROTOCOL, identity="ing", protocol=ProtocolDetails(name="tls"),
             attributes={"ingress_tls_configured": False})
    f = one(run(ing), "QS-TLS-005")
    assert f.status == FindingStatus.POTENTIAL_RISK


def test_ssh_v1_and_weak_ssh():
    a = mk(AssetType.PROTOCOL, protocol=ProtocolDetails(name="ssh", versions_accepted=["SSH1.99"],
                                                        key_exchange=["diffie-hellman-group1-sha1"],
                                                        host_key_algorithms=["ssh-ed25519"]))
    fs = run(a)
    assert one(fs, "QS-SSH-001").severity == Severity.HIGH
    assert one(fs, "QS-SSH-002").severity == Severity.MEDIUM
    good = mk(AssetType.PROTOCOL, identity="g", protocol=ProtocolDetails(
        name="ssh", versions_accepted=["SSH2.0"], key_exchange=["curve25519-sha256"],
        host_key_algorithms=["ssh-ed25519"], cipher_suites=["aes256-gcm@openssh.com"], macs=["hmac-sha2-256"]))
    assert not rules_of(run(good)) & {"QS-SSH-001", "QS-SSH-002"}


def test_ssh_v1_internet_exposed_is_the_critical_case():
    proto = dict(name="ssh", versions_accepted=["SSH1.99"], host_key_algorithms=["ssh-ed25519"])
    f = one(run(mk(AssetType.PROTOCOL, exposure=Exposure.INTERNET, protocol=ProtocolDetails(**proto))), "QS-SSH-001")
    assert f.severity == Severity.CRITICAL and f.status == FindingStatus.CONFIRMED_WEAKNESS
    # heuristic evidence lowers confidence -> not critical
    low = mk(AssetType.PROTOCOL, exposure=Exposure.INTERNET, attributes={"confidence": "low"},
             protocol=ProtocolDetails(**proto))
    assert one(run(low), "QS-SSH-001").severity != Severity.CRITICAL
    # only rules that explicitly allow it can ever reach critical
    assert {r.rule_id for r in RULES if r.allow_critical} == {"QS-SSH-001"}


# ------------------------------------------------------------------- keys --
def test_hardcoded_key_confirmed_high():
    a = mk(AssetType.KEY, provider=Provider.APPLICATION, affected_layer=Layer.APPLICATION,
           evidence_status=EvidenceStatus.STATIC_ANALYSIS, attributes={"hardcoded_key": True},
           observed_values={"pattern": "private key block", "value_length": 1675})
    f = one(run(a), "QS-KEY-001")
    assert f.severity == Severity.HIGH and f.status == FindingStatus.CONFIRMED_WEAKNESS


def test_private_key_file_permissions():
    def key(mode, readable, ident):
        return mk(AssetType.KEY, identity=ident, algorithm="RSA", key_size=2048, provider=Provider.HOST,
                  affected_layer=Layer.HOST, attributes={"private_key_file": True, "world_or_group_readable": readable},
                  key_metadata=KeyMetadata(key_type="private", storage="file", file_protection="unencrypted",
                                           file_permissions=mode))
    assert one(run(key("0644", True, "a")), "QS-KEY-002").severity == Severity.HIGH
    assert one(run(key("0600", False, "b")), "QS-KEY-002").severity == Severity.INFORMATIONAL
    assert one(run(key(None, False, "c")), "QS-KEY-002").severity == Severity.LOW


def test_rotation_disabled_and_disabled_key_skipped():
    a = mk(AssetType.KEY, algorithm="AES-256", rotation_policy=RotationPolicy(status="disabled"),
           key_metadata=KeyMetadata(key_state="enabled"))
    assert one(run(a), "QS-KEY-003").severity == Severity.LOW
    b = mk(AssetType.KEY, identity="d", algorithm="AES-256", rotation_policy=RotationPolicy(status="disabled"),
           key_metadata=KeyMetadata(key_state="disabled"))
    assert "QS-KEY-003" not in rules_of(run(b))
    c = mk(AssetType.KEY, identity="ns", algorithm="RSA", key_size=3072,
           rotation_policy=RotationPolicy(status="not_supported"))
    assert "QS-KEY-003" not in rules_of(run(c))


def test_vault_deletion_safeguards():
    a = mk(AssetType.KEY_MANAGEMENT_SERVICE, provider=Provider.AZURE,
           attributes={"soft_delete_enabled": True, "purge_protection_enabled": False})
    assert one(run(a), "QS-KEY-004").severity == Severity.LOW


def test_encryption_at_rest_disabled_and_optional_cmk():
    a = mk(AssetType.ENCRYPTION_CONFIGURATION, provider=Provider.AZURE,
           encryption_configuration=EncryptionConfiguration(enabled=False, scope="data-at-rest"))
    assert one(run(a), "QS-DATA-001").severity == Severity.HIGH
    b = mk(AssetType.ENCRYPTION_CONFIGURATION, identity="tss", provider=Provider.SNOWFLAKE,
           affected_layer=Layer.SNOWFLAKE, attributes={"optional_feature": True},
           encryption_configuration=EncryptionConfiguration(enabled=False, scope="composite-master-key"))
    fs = run(b)
    assert "QS-DATA-001" not in rules_of(fs)
    assert one(fs, "QS-DATA-002").severity == Severity.INFORMATIONAL


def test_pq_vulnerable_is_informational_not_a_weakness():
    f = one(run(mk(algorithm="ECDSA-P-256")), "QS-PQ-001")
    assert f.severity == Severity.INFORMATIONAL and f.status == FindingStatus.INFORMATIONAL
    assert "QS-PQ-001" not in rules_of(run(mk(algorithm="ML-DSA-65", identity="pq")))
    assert "QS-PQ-001" not in rules_of(run(mk(algorithm="AES-256", identity="aes")))


def test_coverage_findings_for_inaccessible_and_partial_resources():
    res = [ResourceRecord("aws", "kms_region", "aws://kms/eu-west-1", "eu-west-1", ResourceStatus.INACCESSIBLE, "403"),
           ResourceRecord("aws", "kms_region", "aws://kms/us-east-1", "us-east-1", ResourceStatus.INSPECTED)]
    fs = run(resources=res)
    f = one(fs, "QS-COV-001")
    assert f.status == FindingStatus.NOT_ASSESSED and f.severity == Severity.UNKNOWN
    assert f.attack_name == NOT_DIRECTLY_APPLICABLE


# ------------------------------------------------------------ engine-wide --
def test_every_rule_has_threat_and_recommendation_and_test_coverage():
    import inspect
    src = inspect.getsource(inspect.getmodule(test_every_rule_has_threat_and_recommendation_and_test_coverage))
    for r in RULES + [COVERAGE_RULE]:
        assert r.threat_id in THREATS
        assert len(r.recommendation) > 20 and len(r.security_impact) > 10
        assert f'"{r.rule_id}"' in src, f"no unit test references {r.rule_id}"


def test_finding_ids_are_deterministic_and_distinct():
    assert finding_id_for("R", "a") == finding_id_for("R", "a")
    assert finding_id_for("R", "a") != finding_id_for("R", "b") != finding_id_for("S", "a")
    a1 = run(mk(algorithm="RSA", key_size=1024))
    a2 = run(mk(algorithm="RSA", key_size=1024))
    assert [f.finding_id for f in a1] == [f.finding_id for f in a2]


def test_evidence_always_present_and_traceable():
    for f in run(mk(algorithm="RSA", key_size=1024, location=AssetLocation(account="111122223333", region="us-east-1"))):
        assert f.evidence.collector_name == "test" and f.evidence.collection_time == NOW
        assert f.evidence.evidence_id.startswith("EV-")
        assert f.location["account"] == "111122223333" and f.location["host"] is None   # never invented


# ------------------------------------------------------------- severity --
def test_severity_status_gates():
    ctx = SeverityContext()
    assert compute_severity(Severity.HIGH, FindingStatus.UNKNOWN, ctx, exposure_sensitive=True)[0] == Severity.UNKNOWN
    assert compute_severity(Severity.HIGH, FindingStatus.NOT_ASSESSED, ctx,
                            exposure_sensitive=True)[0] == Severity.UNKNOWN
    assert compute_severity(Severity.HIGH, FindingStatus.INFORMATIONAL, ctx,
                            exposure_sensitive=True)[0] == Severity.INFORMATIONAL


def test_severity_never_reaches_critical_without_rule_permission():
    ctx = SeverityContext(exposure=Exposure.INTERNET, confidence=Confidence.HIGH)
    assert compute_severity(Severity.HIGH, FindingStatus.CONFIRMED_WEAKNESS, ctx,
                            exposure_sensitive=True)[0] == Severity.HIGH
    assert compute_severity(Severity.HIGH, FindingStatus.CONFIRMED_WEAKNESS, ctx, exposure_sensitive=True,
                            allow_critical=True)[0] == Severity.CRITICAL


def test_severity_floor_is_low_and_potential_capped():
    ctx = SeverityContext(exposure=Exposure.INTERNAL, confidence=Confidence.LOW, non_production=True, inactive=True)
    assert compute_severity(Severity.MEDIUM, FindingStatus.CONFIRMED_WEAKNESS, ctx,
                            exposure_sensitive=True)[0] == Severity.LOW
    ctx2 = SeverityContext(exposure=Exposure.INTERNET)
    assert compute_severity(Severity.HIGH, FindingStatus.POTENTIAL_RISK, ctx2, exposure_sensitive=True,
                            allow_critical=True)[0] == Severity.HIGH


def test_registry_ids_unique():
    assert len(RULES_BY_ID) == len(RULES) + 1
