"""Threat detection engine, risk dimensions and threat policy (pure unit tests, no I/O)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from pydantic import ValidationError

from app.engine.risk_dimensions import compute_risk_dimensions, level
from app.engine.threat_detection import ThreatDetectionPolicy, analyze, load_policy
from app.scanners.threat_common import normalize_severity, to_dt
from app.schemas.asset import AssetLocation, KeyMetadata, NormalizedAsset
from app.schemas.enums import AssetType, EvidenceStatus, Layer, Provider, QuantumClass, Severity
from app.schemas.security import DetectionClass, SecurityEvent, TelemetryState, TelemetryStatus, event_id_for

T0 = datetime(2026, 12, 10, 10, 0, tzinfo=timezone.utc)
KEY_ARN = "arn:aws:kms:us-east-1:123456789012:key/k-1"


def ev(native: str, *, kind="audit", op=None, actor="arn:aws:iam::1:user/alice", ip="203.0.113.9", outcome="success",
       error=None, resource=None, minutes=0, provider="aws", source="aws.cloudtrail", cls=None, sev=Severity.UNKNOWN,
       **attrs) -> SecurityEvent:
    return SecurityEvent(event_id=event_id_for(provider, source, native), provider=provider, source=source,
                         native_id=native, kind=kind, event_time=T0 + timedelta(minutes=minutes), event_type=op,
                         title=op, operation=op, actor=actor, source_ip=ip, outcome=outcome, error_code=error,
                         resource_id=resource, provider_classification=cls, severity=sev, attributes=attrs)


def collected(source="aws.cloudtrail", provider="aws") -> TelemetryStatus:
    return TelemetryStatus(provider=provider, source=source, scope="us-east-1", state=TelemetryState.COLLECTED,
                           window_start=T0 - timedelta(hours=24), window_end=T0 + timedelta(hours=1))


def kms_asset(quantum=QuantumClass.CLASSICAL) -> NormalizedAsset:
    return NormalizedAsset(asset_id="ast-kms-1", asset_type=AssetType.KEY, asset_name="kms key", identity="aws|k",
                           algorithm="AES-256-GCM", provider=Provider.AWS, affected_layer=Layer.CLOUD,
                           location=AssetLocation(resource=KEY_ARN), key_metadata=KeyMetadata(key_id="k-1"),
                           source_collector="aws", evidence_status=EvidenceStatus.OBSERVED, collection_time=T0,
                           quantum_classification=quantum)


def by_detector(analysis, detector_id):
    return [d for d in analysis.detections if d.detector_id == detector_id]


# ------------------------------------------------------------------- normalisation --
@pytest.mark.parametrize("raw,expected", [(8.0, Severity.HIGH), (9.1, Severity.CRITICAL), (5, Severity.MEDIUM),
                                          (2.0, Severity.LOW), ("HIGH", Severity.HIGH), ("Medium", Severity.MEDIUM),
                                          ("Severity.CRITICAL", Severity.CRITICAL), ("Informational",
                                                                                     Severity.INFORMATIONAL),
                                          ("SEVERITY_UNSPECIFIED", Severity.UNKNOWN), (None, Severity.UNKNOWN)])
def test_provider_severity_normalisation(raw, expected):
    assert normalize_severity(raw) == expected


def test_timestamp_parsing_handles_provider_formats():
    assert to_dt("2026-12-10T10:00:00.1234567Z") == datetime(2026, 12, 10, 10, 0, 0, 123456, tzinfo=timezone.utc)
    assert to_dt(1765360800000).tzinfo is not None
    assert to_dt("not a date") is None


# ---------------------------------------------------------------------- classification --
def test_provider_alerts_and_posture_keep_distinct_classifications():
    events = [ev("gd", kind="alert", op="UnauthorizedAccess", cls=DetectionClass.CONFIRMED_ALERT, sev=Severity.HIGH,
                 source="aws.guardduty"),
              ev("sh", kind="finding", op="KMS.4", cls=DetectionClass.CONFIGURATION_WEAKNESS, sev=Severity.MEDIUM,
                 source="aws.securityhub", actor=None, resource=KEY_ARN)]
    a = analyze(events, [collected("aws.guardduty"), collected("aws.securityhub")], [kms_asset()])
    alert = by_detector(a, "TD-PROVIDER-ALERT")[0]
    weak = by_detector(a, "TD-PROVIDER-POSTURE")[0]
    assert alert.classification == DetectionClass.CONFIRMED_ALERT and alert.severity == Severity.HIGH
    assert any("not by itself proof of compromise" in x for x in alert.explanation)
    assert weak.classification == DetectionClass.CONFIGURATION_WEAKNESS
    assert any("not evidence of an attack" in x for x in weak.explanation)
    assert weak.related_asset_ids == ["ast-kms-1"]
    assert a.summary["attack_assessment"] == "alerts_present"


def test_informational_provider_findings_are_skipped_by_default_and_configurable():
    e = [ev("i", kind="finding", cls=DetectionClass.CONFIGURATION_WEAKNESS, sev=Severity.INFORMATIONAL)]
    assert analyze(e, [collected()], []).detections == []
    pol = ThreatDetectionPolicy(include_provider_informational=True)
    assert len(analyze(e, [collected()], [], pol).detections) == 1


def test_quantum_vulnerable_assets_never_create_threat_detections():
    a = analyze([], [collected()], [kms_asset(QuantumClass.QUANTUM_VULNERABLE)])
    assert a.detections == []
    assert a.summary["attack_assessment"] == "no_indicators_in_collected_telemetry"


# ----------------------------------------------------------------------- detectors --
def test_key_destruction_severity_scales_with_distinct_keys_and_links_crypto_assets():
    one = analyze([ev("d1", op="ScheduleKeyDeletion", resource=KEY_ARN)], [collected()], [kms_asset()])
    d = by_detector(one, "TD-KEY-DESTRUCTION")[0]
    assert d.severity == Severity.MEDIUM and d.classification == DetectionClass.SUSPICIOUS_INDICATOR
    assert d.related_asset_ids == ["ast-kms-1"] and d.mitre_attack == ["T1485", "T1490"]
    many = analyze([ev(f"d{i}", op="ScheduleKeyDeletion", resource=f"{KEY_ARN}{i}") for i in range(3)],
                   [collected()], [])
    assert by_detector(many, "TD-KEY-DESTRUCTION")[0].severity == Severity.HIGH


def test_failed_attempts_are_low_severity():
    a = analyze([ev("x", op="StopLogging", outcome="failure", error="AccessDenied")], [collected()], [])
    d = by_detector(a, "TD-AUDIT-TAMPERING")[0]
    assert d.severity == Severity.LOW and any("All attempts failed" in x for x in d.explanation)


@pytest.mark.parametrize("op,detector,severity", [
    ("StopLogging", "TD-AUDIT-TAMPERING", Severity.HIGH),
    ("Microsoft.Insights/diagnosticSettings/delete", "TD-AUDIT-TAMPERING", Severity.HIGH),
    ("PutKeyPolicy", "TD-KEY-POLICY-CHANGE", Severity.MEDIUM),
    ("Microsoft.Authorization/roleAssignments/write", "TD-PRIVILEGE-CHANGE", Severity.LOW),
    ("CreateServiceAccountKey", "TD-CREDENTIAL-CREATION", Severity.LOW),
    ("DestroyCryptoKeyVersion", "TD-KEY-DESTRUCTION", Severity.MEDIUM),
])
def test_single_operation_detectors(op, detector, severity):
    a = analyze([ev("e", op=op)], [collected()], [])
    d = by_detector(a, detector)
    assert d and d[0].severity == severity and d[0].classification == DetectionClass.SUSPICIOUS_INDICATOR


def test_gcp_set_iam_policy_on_kms_is_a_key_policy_change_not_a_privilege_grant():
    a = analyze([ev("e", op="SetIamPolicy", service="cloudkms.googleapis.com")], [collected()], [])
    assert by_detector(a, "TD-KEY-POLICY-CHANGE") and not by_detector(a, "TD-PRIVILEGE-CHANGE")
    b = analyze([ev("e", op="SetIamPolicy", service="cloudresourcemanager.googleapis.com")], [collected()], [])
    assert by_detector(b, "TD-PRIVILEGE-CHANGE") and not by_detector(b, "TD-KEY-POLICY-CHANGE")


def test_root_activity():
    e = ev("r", kind="signin", op="ConsoleLogin", actor="arn:aws:iam::1:root")
    e.actor_type = "Root"
    assert by_detector(analyze([e], [collected()], []), "TD-ROOT-ACTIVITY")[0].severity == Severity.MEDIUM


def test_bulk_key_access_threshold_uses_aggregated_counts_and_window():
    pol = ThreatDetectionPolicy(bulk_key_access_threshold=100, correlation_window_minutes=60)
    below = [ev(f"b{i}", op="SecretGet", count=40, minutes=i * 31) for i in range(3)]       # max 80 per 60 minutes
    assert not by_detector(analyze(below, [collected()], [], pol), "TD-BULK-KEY-ACCESS")
    above = [ev(f"a{i}", op="SecretGet", count=60, minutes=i * 10) for i in range(2)]       # 120 in 10 minutes
    d = by_detector(analyze(above, [collected()], [], pol), "TD-BULK-KEY-ACCESS")[0]
    assert d.event_count == 120 and "policy threshold 100" in d.explanation[0]


def test_access_denied_burst():
    pol = ThreatDetectionPolicy(access_denied_threshold=5)
    events = [ev(f"d{i}", op="ListKeys", outcome="failure", error="AccessDenied", minutes=i) for i in range(5)]
    assert by_detector(analyze(events, [collected()], [], pol), "TD-ACCESS-DENIED-BURST")[0].severity == Severity.LOW
    assert not by_detector(analyze(events[:4], [collected()], [], pol), "TD-ACCESS-DENIED-BURST")


def test_signin_brute_force_spray_and_risky_signins():
    pol = ThreatDetectionPolicy(failed_signin_threshold=10, password_spray_user_threshold=3)
    brute = [ev("b", kind="signin", op="SignIn", actor="bob@x", outcome="failure", count=12)]
    assert by_detector(analyze(brute, [collected()], [], pol), "TD-SIGNIN-BRUTE-FORCE")
    spray = [ev(f"s{i}", kind="signin", op="SignIn", actor=f"user{i}@x", ip="198.51.100.1", outcome="failure")
             for i in range(3)]
    d = by_detector(analyze(spray, [collected()], [], pol), "TD-PASSWORD-SPRAY")[0]
    assert d.severity == Severity.HIGH and d.mitre_attack == ["T1110.003"]
    risky = [ev("r", kind="signin", op="SignIn", actor="eve@x", outcome="success", risk_level="high")]
    assert by_detector(analyze(risky, [collected()], [], pol), "TD-RISKY-SIGNIN")[0].severity == Severity.HIGH


# ------------------------------------------------------------------ telemetry coverage --
def test_missing_telemetry_is_never_reported_as_no_attack():
    gap = TelemetryStatus(provider="aws", source="aws.guardduty", scope="us-east-1",
                          state=TelemetryState.PERMISSION_DENIED, detail="denied")
    a = analyze([], [gap], [])
    assert a.summary["attack_assessment"] == "not_assessed"
    d = a.detections[0]
    assert d.classification == DetectionClass.TELEMETRY_GAP and d.severity == Severity.UNKNOWN
    assert any("not evidence that no attack occurred" in x for x in d.explanation)
    assert analyze([], [], []).summary["attack_assessment"] == "not_configured"


def test_disabled_detection_service_is_a_configuration_weakness_without_duplicates():
    off = TelemetryStatus(provider="azure", source="azure.keyvault_diagnostics", scope="ws",
                          state=TelemetryState.NOT_ENABLED, detail="table missing")
    a = analyze([], [off, collected()], [])
    assert [d.classification for d in a.detections] == [DetectionClass.CONFIGURATION_WEAKNESS]
    posture = ev("p", kind="posture", cls=DetectionClass.CONFIGURATION_WEAKNESS, sev=Severity.MEDIUM,
                 source="aws.guardduty", actor=None)
    posture.scope = {"region": "us-east-1"}
    gd_off = TelemetryStatus(provider="aws", source="aws.guardduty", scope="us-east-1",
                             state=TelemetryState.NOT_ENABLED)
    b = analyze([posture], [gd_off], [])
    assert len(b.detections) == 1 and b.detections[0].detector_id == "TD-PROVIDER-POSTURE"


# ------------------------------------------------------------------------ correlation --
def test_correlation_links_alert_and_indicators_sharing_a_principal():
    alert = ev("gd", kind="alert", op="Exfil", actor="alice", cls=DetectionClass.CONFIRMED_ALERT, sev=Severity.MEDIUM,
               source="aws.guardduty", ip="192.0.2.1")
    tamper = ev("st", op="StopLogging", actor="arn:aws:iam::1:user/alice", minutes=5, ip="192.0.2.2")
    a = analyze([alert, tamper], [collected()], [])
    corr = by_detector(a, "TD-CORRELATED")
    assert len(corr) == 1
    c = corr[0]
    assert c.classification == DetectionClass.CONFIRMED_ALERT
    assert c.severity == Severity.HIGH          # max member (high) cannot exceed high without a critical member
    members = [d for d in a.detections if d.detector_id != "TD-CORRELATED"]
    assert all(c.detection_id not in m.correlated_detection_ids for m in members)
    assert {m.detection_id for m in members} == set(c.correlated_detection_ids)
    assert "alice" in c.title


def test_no_correlation_outside_window_or_without_shared_entity():
    pol = ThreatDetectionPolicy(correlation_window_minutes=10)
    a1 = ev("a", op="StopLogging", actor="alice", ip="192.0.2.1")
    far = ev("b", op="PutKeyPolicy", actor="alice", minutes=600, ip="192.0.2.2")
    other = ev("c", op="PutKeyPolicy", actor="bob", ip="192.0.2.3")
    assert not by_detector(analyze([a1, far], [collected()], [], pol), "TD-CORRELATED")
    assert not by_detector(analyze([a1, other], [collected()], [], pol), "TD-CORRELATED")


def test_root_short_name_does_not_link_different_accounts():
    r1 = ev("r1", op="StopLogging", actor="arn:aws:iam::111111111111:root", ip="192.0.2.1")
    r2 = ev("r2", op="PutKeyPolicy", actor="arn:aws:iam::222222222222:root", ip="192.0.2.2")
    assert not by_detector(analyze([r1, r2], [collected()], []), "TD-CORRELATED")


def test_analysis_is_deterministic():
    events = [ev("a", op="StopLogging"), ev("b", op="ScheduleKeyDeletion", resource=KEY_ARN, minutes=1),
              ev("c", kind="alert", op="X", cls=DetectionClass.CONFIRMED_ALERT, sev=Severity.HIGH)]
    one = analyze(events, [collected()], [kms_asset()])
    two = analyze(list(reversed(events)), [collected()], [kms_asset()])
    assert [d.model_dump() for d in one.detections] == [d.model_dump() for d in two.detections]


# ----------------------------------------------------------------------- risk dimensions --
def test_risk_dimension_formula_and_levels():
    findings = [{"finding_id": "F1", "category": "Cryptographic Weakness", "severity": "high",
                 "status": "confirmed_weakness", "provider": "aws"},
                {"finding_id": "F2", "category": "Cryptographic Weakness", "severity": "medium",
                 "status": "potential_risk", "provider": "aws"},
                {"finding_id": "F3", "category": "Assessment Coverage", "severity": "unknown",
                 "status": "not_assessed", "provider": "aws"},
                {"finding_id": "F4", "category": "Certificate Management", "severity": "medium",
                 "status": "informational", "provider": "aws"}]
    assets = [{"quantum_classification": "quantum_vulnerable"}, {"quantum_classification": "classical"},
              {"quantum_classification": "not_assessed"}, {"quantum_classification": "post_quantum"}]
    r = compute_risk_dimensions(findings=findings, assets=assets)
    d = r["dimensions"]
    # 1 - (1 - 0.25)(1 - 0.05) = 0.2875
    assert d["cryptographic_weakness"]["score"] == 29 and d["cryptographic_weakness"]["level"] == "moderate"
    assert d["certificate_lifecycle"]["score"] == 0 and d["certificate_lifecycle"]["level"] == "none"
    assert d["quantum_vulnerability"]["score"] == 33           # 1 of 3 classified
    assert d["attack_indicators"]["score"] is None and d["attack_indicators"]["level"] == "not_assessed"
    assert "composite" in r["method"] and "score" not in r


def test_attack_dimension_counts_alerts_and_indicators_only():
    dets = [{"detection_id": "A", "classification": "confirmed_alert", "severity": "high", "category": "x"},
            {"detection_id": "B", "classification": "suspicious_indicator", "severity": "medium", "category": "x"},
            {"detection_id": "C", "classification": "suspicious_indicator", "severity": "high",
             "category": "Correlated Activity"},
            {"detection_id": "D", "classification": "configuration_weakness", "severity": "high", "category": "x"}]
    summary = {"attack_assessment": "alerts_present", "telemetry": {"sources_readable": 1}}
    r = compute_risk_dimensions(findings=[], assets=[], detections=dets, threat_summary=summary)
    att = r["dimensions"]["attack_indicators"]
    assert att["score"] == round(100 * (1 - 0.75 * 0.95)) and att["items_contributing"] == 2
    cfg = r["dimensions"]["cloud_configuration"]
    assert cfg["top_contributors"][0]["id"] == "D"
    assert r["dimensions"]["quantum_vulnerability"]["score"] is None


@pytest.mark.parametrize("score,lvl", [(None, "not_assessed"), (0, "none"), (1, "low"), (25, "moderate"),
                                       (50, "elevated"), (75, "high")])
def test_levels(score, lvl):
    assert level(score) == lvl


# --------------------------------------------------------------------------- policy --
def test_policy_rejects_unknown_keys_and_invalid_thresholds():
    assert load_policy({"failed_signin_threshold": 25}).failed_signin_threshold == 25
    with pytest.raises(ValidationError):
        load_policy({"unknown": 1})
    with pytest.raises(ValidationError):
        load_policy({"failed_signin_threshold": 0})


def test_settings_validate_threat_policy(monkeypatch):
    from app.core.config import Settings
    with pytest.raises(ValidationError):
        Settings(threat_detection_policy={"nope": 1})
    assert Settings(threat_detection_policy={"access_denied_threshold": 7}).threat_detection_policy == {
        "access_denied_threshold": 7}


def test_sdk_enums_render_as_provider_values():
    import enum

    from app.scanners.threat_common import text

    class AlertStatus(str, enum.Enum):          # Azure SDK style (str mixin)
        RESOLVED = "Resolved"

    class FindingSeverity(enum.IntEnum):         # GCP proto-plus style
        SEVERITY_UNSPECIFIED = 0
        HIGH = 2

    assert text(AlertStatus.RESOLVED) == "Resolved"
    assert text(FindingSeverity.HIGH) == "HIGH"
    assert normalize_severity(FindingSeverity.HIGH) == Severity.HIGH
    assert normalize_severity(FindingSeverity.SEVERITY_UNSPECIFIED) == Severity.UNKNOWN
    assert text({"localized_value": "x"}) is None
