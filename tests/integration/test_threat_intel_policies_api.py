"""/api/v1/threat-intelligence and /api/v1/policies."""
from __future__ import annotations

import json
from collections import Counter

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.session import get_engine
from app.engine.findings.rules import RULES_BY_ID
from app.models.finding import Finding
from app.models.policy import SecurityPolicy, SecurityPolicyVersion
from app.models.user import AuditLog
from app.services.threat_intel_service import CATALOGUE
from tests.conftest import register
from tests.integration.test_dashboard import _config, _scan, clock  # noqa: F401
from tests.integration.test_risk_tls_api import _viewer

TI, POL = "/api/v1/threat-intelligence", "/api/v1/policies"


# ========================================================== threat intelligence ==
def test_catalogue_entries_are_sourced_and_never_invented():
    cat = json.loads(CATALOGUE.read_text(encoding="utf-8"))
    assert cat["version"] and cat["advisories"]
    ids = [a["id"] for a in cat["advisories"]]
    assert len(ids) == len(set(ids))
    for a in cat["advisories"]:
        assert a["source"] and a["source_url"].startswith("https://") and a["published"] and a["match"]
        assert "severity" not in a                                           # severity comes from tenant evidence


def test_empty_tenant_lists_catalogue_without_impact(client, auth):
    assert client.get(TI).status_code == 401
    body = client.get(TI, headers=auth).json()
    cat = json.loads(CATALOGUE.read_text(encoding="utf-8"))
    assert body["total"] == len(cat["advisories"]) and body["catalogue_version"] == cat["version"]
    assert body["scan"] is None
    assert all(i["severity"] is None and i["impact"]["affected_assets"] == 0 for i in body["items"])
    assert client.get(f"{TI}?affected_only=true", headers=auth).json()["total"] == 0


def test_impact_and_severity_come_from_scan_evidence(client, auth, clock):
    sid = _scan(client, auth, _config(client, auth)["id"])
    body = client.get(f"{TI}?page_size=500", headers=auth).json()
    assert body["scan"]["id"] == sid
    with Session(get_engine()) as db:
        fs = db.scalars(select(Finding).where(Finding.scan_id == sid)).all()
    sev_by_asset = {}
    rank = ["unknown", "informational", "low", "medium", "high", "critical"]
    for f in fs:
        if f.asset_id and rank.index(f.severity) >= rank.index(sev_by_asset.get(f.asset_id, "unknown")):
            sev_by_asset[f.asset_id] = f.severity
    fn = next(i for i in body["items"] if i["id"] == "QCS-TI-0001")          # quantum-vulnerable inventory
    stats = client.get("/api/v1/dashboard/statistics", headers=auth).json()
    assert fn["impact"]["affected_assets"] == stats["risk"]["quantum_vulnerable_assets"] > 0
    for i in body["items"]:
        hit = i["impact"]["asset_ids"]
        sevs = [sev_by_asset[a] for a in hit if a in sev_by_asset]
        expected = max(sevs, key=rank.index) if sevs else None
        if i["impact"]["affected_assets"] <= 20:
            assert i["severity"] == expected, i["id"]
        assert set(i["impact"]["finding_ids"]) <= {f.finding_id for f in fs}
    ranks = [(-rank.index(i["severity"]) if i["severity"] else 1) for i in body["items"]]
    assert ranks == sorted(ranks)
    aff = client.get(f"{TI}?affected_only=true", headers=auth).json()
    assert aff["total"] == sum(1 for i in body["items"] if i["impact"]["affected_assets"])
    assert client.get(f"{TI}/advisories?affected_only=true", headers=auth).json()["items"] == aff["items"]   # alias
    assert client.get(f"{TI}?q=sweet32", headers=auth).json()["items"][0]["id"] == "QCS-TI-0008"
    assert {i["category"] for i in client.get(f"{TI}?category=vulnerability", headers=auth).json()["items"]} == \
        {"vulnerability"}
    other = register(client, email="b@other.example", org="Other")
    assert all(i["impact"]["affected_assets"] == 0 for i in client.get(TI, headers=other).json()["items"])


def test_threat_intel_validation(client, auth):
    for bad in ("?severity=extreme", "?category=Bad-Cat", "?page_size=0", "?q=" + "x" * 201):
        assert client.get(TI + bad, headers=auth).status_code == 422, bad


# ==================================================================== policies ==
def test_policies_seeded_from_rule_catalogue(client, auth):
    assert client.get(POL).status_code == 401
    body = client.get(f"{POL}?page_size=500", headers=auth).json()
    assert body["total"] == len(RULES_BY_ID)
    assert {p["policy_key"] for p in body["items"]} == set(RULES_BY_ID)
    assert all(p["mode"] == "audit" and p["enabled"] and p["violations"] is None for p in body["items"])
    client.get(POL, headers=auth)                                              # idempotent seeding
    with Session(get_engine()) as db:
        assert len(db.scalars(select(SecurityPolicy)).all()) == len(RULES_BY_ID)


def test_violations_equal_findings_of_the_latest_scan(client, auth, clock):
    sid = _scan(client, auth, _config(client, auth)["id"])
    with Session(get_engine()) as db:
        counts = Counter(f.rule_id for f in db.scalars(select(Finding).where(Finding.scan_id == sid)))
    for p in client.get(f"{POL}?page_size=500", headers=auth).json()["items"]:
        assert p["violations"] == counts.get(p["policy_key"], 0) and p["evaluated_scan_id"] == sid


def test_update_put_patch_versions_and_audit(client, auth, clock):
    _scan(client, auth, _config(client, auth, ["azure"])["id"])
    pol = client.get(f"{POL}?q=QS-TLS-001", headers=auth).json()["items"][0]
    r = client.put(f"{POL}/{pol['id']}", headers=auth, json={"enabled": False})
    assert r.status_code == 200 and r.json()["enabled"] is False and r.json()["violations"] is None
    assert r.json()["version"] == 2
    r = client.patch(f"{POL}/{pol['id']}", headers=auth, json={"enabled": True, "mode": "audit"})
    assert r.status_code == 200 and r.json()["enabled"] is True and r.json()["version"] == 3
    same = client.patch(f"{POL}/{pol['id']}", headers=auth, json={"enabled": True})
    assert same.json()["version"] == 3                                         # no-op: no new version
    enforce = client.put(f"{POL}/{pol['id']}", headers=auth, json={"mode": "enforce"})
    assert enforce.status_code == 422 and enforce.json()["error"]["code"] == "mode_not_supported"
    with Session(get_engine()) as db:
        versions = db.scalars(select(SecurityPolicyVersion.version).where(
            SecurityPolicyVersion.policy_id == pol["id"]).order_by(SecurityPolicyVersion.version)).all()
        audits = db.scalars(select(AuditLog).where(AuditLog.action == "policy.update")).all()
    assert versions == [2, 3] and len(audits) == 2
    assert audits[0].details["before"] == {"enabled": True, "mode": "audit"}
    assert client.get(f"{POL}?enabled=false", headers=auth).json()["total"] == 0


def test_policy_validation_roles_and_isolation(client, auth):
    pol = client.get(POL, headers=auth).json()["items"][0]
    for body in ({}, {"enabled": "maybe"}, {"enabled": True, "extra": 1}):
        assert client.put(f"{POL}/{pol['id']}", headers=auth, json=body).status_code == 422, body
    assert client.put(f"{POL}/nope", headers=auth, json={"enabled": False}).status_code == 404
    viewer = _viewer(client, auth)
    assert client.get(POL, headers=viewer).status_code == 200
    assert client.put(f"{POL}/{pol['id']}", headers=viewer, json={"enabled": False}).status_code == 403
    analyst_r = client.post("/api/v1/users", headers=auth, json={"email": "an@example.com", "role": "analyst",
                                                                 "password": "Sup3r-Secret-Passw0rd!"})
    assert analyst_r.status_code == 201
    tok = client.post("/api/v1/auth/login", json={"email": "an@example.com",
                                                  "password": "Sup3r-Secret-Passw0rd!"}).json()["access_token"]
    assert client.patch(f"{POL}/{pol['id']}", headers={"Authorization": f"Bearer {tok}"},
                        json={"enabled": False}).status_code == 403           # admin only
    other = register(client, email="b@other.example", org="Other")
    assert client.put(f"{POL}/{pol['id']}", headers=other, json={"enabled": False}).status_code == 404
    theirs = client.get(POL, headers=other).json()["items"]
    assert pol["id"] not in {p["id"] for p in theirs} and len(theirs) == len(client.get(POL, headers=auth)
                                                                              .json()["items"])
