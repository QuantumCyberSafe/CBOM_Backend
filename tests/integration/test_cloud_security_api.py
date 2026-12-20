"""End-to-end: threat telemetry through the scan pipeline, persisted detections/events, risk dimensions and the
enterprise security reports (offline fixture providers, inline job backend)."""
from __future__ import annotations

import csv
import io

from tests.conftest import fixture_provider_payload, register

S = "/api/v1/scans"
AWS_THREAT = {"provider": "aws", "label": "aws-threat", "auth_method": "fixture",
              "settings": {"regions": ["us-east-1"], "components": ["kms"], "fixture_name": "threat",
                           "threat_sources": ["guardduty", "securityhub", "cloudtrail", "kms_audit"]}}
REPORTS = ["crypto_inventory", "crypto_inventory_csv", "pqc_readiness", "cloud_vulnerability", "threat_detection",
           "enterprise_json", "enterprise_html"]


def _scan(client, auth, providers) -> str:
    cfg = client.post(f"{S}/configurations", headers=auth, json={"name": "c", "providers": providers})
    assert cfg.status_code == 201, cfg.text
    r = client.post(S, headers=auth, json={"configuration_id": cfg.json()["id"]})
    assert r.status_code == 202, r.text
    return r.json()["id"]


def test_threat_scan_end_to_end(client, auth):
    sid = _scan(client, auth, [AWS_THREAT])
    scan = client.get(f"{S}/{sid}", headers=auth).json()
    assert scan["status"] == "completed", scan

    # detections: classified, explained, filterable
    body = client.get(f"{S}/{sid}/threat-detections", headers=auth, params={"page_size": 100}).json()
    items = body["items"]
    assert body["total"] == len(items) >= 7
    assert all("detector_id" not in d for d in items)                       # internal rule id not exposed
    classes = {d["classification"] for d in items}
    assert {"confirmed_alert", "suspicious_indicator", "configuration_weakness"} <= classes
    sev_rank = ["critical", "high", "medium", "low", "informational", "unknown"]
    assert [sev_rank.index(d["severity"]) for d in items] == sorted(sev_rank.index(d["severity"]) for d in items)
    for d in items:
        assert d["explanation"] and d["recommendation"] and d["provider"] == "aws"
    corr = next(d for d in items if d["category"] == "Correlated Activity")
    assert len(corr["correlated_detection_ids"]) >= 3 and corr["related_asset_ids"]
    alerts = client.get(f"{S}/{sid}/threat-detections", headers=auth,
                        params={"classification": "confirmed_alert"}).json()["items"]
    assert alerts and all(d["classification"] == "confirmed_alert" for d in alerts)
    one = client.get(f"{S}/{sid}/threat-detections/{corr['detection_id']}", headers=auth)
    assert one.status_code == 200 and one.json()["detection_id"] == corr["detection_id"]
    assert client.get(f"{S}/{sid}/threat-detections/THR-000000000000", headers=auth).status_code == 404

    # events: normalised, whitelisted, filterable
    ev = client.get(f"{S}/{sid}/security-events", headers=auth, params={"page_size": 100}).json()
    assert ev["total"] == 9
    assert "SHOULD-NEVER-BE-STORED" not in str(ev)
    kms = client.get(f"{S}/{sid}/security-events", headers=auth, params={"source": "aws.kms_audit"}).json()
    assert kms["total"] == 3 and {e["source"] for e in kms["items"]} == {"aws.kms_audit"}
    failed = client.get(f"{S}/{sid}/security-events", headers=auth, params={"outcome": "failure"}).json()
    assert [e["operation"] for e in failed["items"]] == ["DisableKey"]

    # risk dimensions: five separate scores, attack dimension assessed from readable telemetry
    risk = client.get(f"{S}/{sid}/risk-dimensions", headers=auth).json()
    dims = risk["dimensions"]
    assert set(dims) == {"cryptographic_weakness", "quantum_vulnerability", "attack_indicators",
                         "cloud_configuration", "certificate_lifecycle"}
    assert dims["attack_indicators"]["assessed"] and dims["attack_indicators"]["score"] > 0
    assert risk["threat_detection"]["attack_assessment"] == "alerts_present"
    assert "policy" not in risk["threat_detection"]
    assert {t["source"] for t in risk["threat_detection"]["telemetry_sources"]} == {
        "aws.guardduty", "aws.securityhub", "aws.cloudtrail", "aws.kms_audit"}

    # reports
    for rt in REPORTS:
        r = client.get(f"{S}/{sid}/reports/security/{rt}", headers=auth)
        assert r.status_code in (200, 403), (rt, r.status_code)       # 403 only for licence-gated HTML
        if r.status_code == 200:
            assert len(r.headers["X-Content-SHA256"]) == 64 and r.content
    thr = client.get(f"{S}/{sid}/reports/security/threat_detection", headers=auth).json()
    assert thr["confirmed_alerts"] and thr["suspicious_indicators"] and thr["configuration_weaknesses"]
    assert "not evidence that no attack occurred" in thr["classification_definitions"]["telemetry_gap"]
    vuln = client.get(f"{S}/{sid}/reports/security/cloud_vulnerability", headers=auth).json()
    item = vuln["providers"]["aws"]["items"][0]
    for k in ("evidence", "affected_resource", "severity", "observed_at", "remediation", "source_provider"):
        assert k in item
    pqc = client.get(f"{S}/{sid}/reports/security/pqc_readiness", headers=auth).json()
    assert "does not mean the asset is compromised" in pqc["note"]
    inv = client.get(f"{S}/{sid}/reports/security/crypto_inventory", headers=auth).json()
    assert inv["totals"]["keys"] == 1 and inv["keys"][0]["rotation"] == "disabled"
    assert inv["totals"]["customer_managed_keys"] == 1
    rows = list(csv.reader(io.StringIO(client.get(f"{S}/{sid}/reports/security/crypto_inventory_csv",
                                                  headers=auth).text)))
    assert rows[0][0] == "asset_id" and len(rows) == 2
    ent = client.get(f"{S}/{sid}/reports/security/enterprise_json", headers=auth).json()
    assert ent["threat_detection"]["attack_assessment"] == "alerts_present" and ent["top_detections"]
    assert client.get(f"{S}/{sid}/reports/security/pdf", headers=auth).status_code == 422

    # report catalogue lists the new reports with working download links
    listing = client.get("/api/v1/reports", headers=auth, params={"scan_id": sid, "page_size": 50}).json()
    types = {i["report_type"]: i for i in listing["items"]}
    assert set(REPORTS) <= set(types)
    assert types["threat_detection"]["download_url"].endswith(f"/scans/{sid}/reports/security/threat_detection")
    only = client.get("/api/v1/reports", headers=auth, params={"report_type": "pqc_readiness"}).json()
    assert only["total"] == 1


def test_scan_without_threat_sources_reports_attack_not_assessed(client, auth):
    sid = _scan(client, auth, fixture_provider_payload(["aws"]))
    risk = client.get(f"{S}/{sid}/risk-dimensions", headers=auth).json()
    att = risk["dimensions"]["attack_indicators"]
    assert att["score"] is None and att["level"] == "not_assessed"
    assert risk["threat_detection"]["attack_assessment"] == "not_configured"
    assert risk["dimensions"]["cryptographic_weakness"]["assessed"] is True
    assert client.get(f"{S}/{sid}/threat-detections", headers=auth).json()["total"] == 0
    thr = client.get(f"{S}/{sid}/reports/security/threat_detection", headers=auth).json()
    assert thr["assessment"]["attack_assessment"] == "not_configured"


def test_cloud_security_endpoints_enforce_auth_and_tenant_isolation(client, auth):
    sid = _scan(client, auth, [AWS_THREAT])
    other = register(client, email="other@example.org", org="Other")
    for path in (f"{S}/{sid}/threat-detections", f"{S}/{sid}/security-events", f"{S}/{sid}/risk-dimensions",
                 f"{S}/{sid}/reports/security/threat_detection"):
        assert client.get(path).status_code == 401
        assert client.get(path, headers=other).status_code == 404
    assert client.get("/api/v1/cloud-security/capabilities").status_code == 401
    cap = client.get("/api/v1/cloud-security/capabilities", headers=auth).json()
    assert {s["id"] for s in cap["threat_sources"]} >= {"aws.guardduty", "azure.defender", "gcp.scc"}
    assert "sts:GetCallerIdentity" in cap["read_only_permissions"]["aws"]["identity"]
    latest = client.get(f"{S}/latest/risk-dimensions", headers=auth)
    assert latest.status_code == 200 and latest.json()["scan_id"] == sid


def test_invalid_threat_configuration_is_rejected(client, auth):
    bad = {**AWS_THREAT, "settings": {**AWS_THREAT["settings"], "threat_sources": ["inspector"]}}
    r = client.post(f"{S}/configurations", headers=auth, json={"name": "x", "providers": [bad]})
    assert r.status_code == 422
