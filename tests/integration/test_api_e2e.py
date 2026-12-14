"""End-to-end: register -> configure all fixture providers -> scan (inline) -> every result endpoint."""
from __future__ import annotations

import csv
import io
import json

from tests.conftest import fixture_provider_payload


def _scan(client, auth, providers=None, name="e2e"):
    r = client.post("/api/v1/scans/configurations", headers=auth,
                    json={"name": name, "providers": providers or fixture_provider_payload()})
    assert r.status_code == 201, r.text
    cfg = r.json()
    r = client.post("/api/v1/scans", headers=auth, json={"configuration_id": cfg["id"]})
    assert r.status_code == 202, r.text
    return cfg, r.json()


def test_full_scan_and_all_outputs(client, auth):
    cfg, scan = _scan(client, auth)
    sid = scan["id"]
    st = client.get(f"/api/v1/scans/{sid}/status", headers=auth).json()
    assert st["status"] == "partial", st          # fixtures deliberately include inaccessible resources
    assert len(st["provider_runs"]) == 10
    assert {r["status"] for r in st["provider_runs"]} <= {"success", "partial"}
    assert st["started_at"] and st["finished_at"] and st["duration_seconds"] is not None

    assets = client.get(f"/api/v1/scans/{sid}/assets?page_size=500", headers=auth).json()
    assert assets["total"] > 100
    a0 = assets["items"][0]
    assert "rule_id" not in a0["attributes"]
    one = client.get(f"/api/v1/scans/{sid}/assets/{a0['asset_id']}", headers=auth)
    assert one.status_code == 200

    findings = client.get(f"/api/v1/scans/{sid}/findings?page_size=500", headers=auth).json()
    assert findings["total"] > 50
    f0 = findings["items"][0]
    assert f0["severity"] == "high"                # sorted by severity
    for key in ("finding_id", "finding_name", "category", "attack_name", "threat_scenario", "affected_layer",
                "location", "affected_asset", "severity", "status", "description", "evidence", "security_impact",
                "recommendation", "references"):
        assert key in f0
    assert "rule_id" not in f0 and "severity_rationale" not in f0
    assert f0["finding_id"].startswith("CBOM-")
    assert client.get(f"/api/v1/scans/{sid}/findings/{f0['finding_id']}", headers=auth).status_code == 200
    hi = client.get(f"/api/v1/scans/{sid}/findings?severity=high&page_size=5", headers=auth).json()
    assert all(f["severity"] == "high" for f in hi["items"]) and hi["page_size"] == 5

    cbom = client.get(f"/api/v1/scans/{sid}/cbom", headers=auth)
    assert cbom.status_code == 200 and cbom.headers["x-cbom-validation"] == "valid"
    doc = cbom.json()
    assert doc["specVersion"] == "1.6" and doc["bomFormat"] == "CycloneDX"

    summary = client.get(f"/api/v1/scans/{sid}/reports/summary", headers=auth).json()
    assert summary["totals"]["findings"] == findings["total"]
    assert summary["cbom"]["valid"] is True

    rcsv = client.get(f"/api/v1/scans/{sid}/reports/findings.csv", headers=auth)
    rows = list(csv.reader(io.StringIO(rcsv.content.decode("utf-8-sig"))))
    assert rows[0][0] == "finding_id" and len(rows) == findings["total"] + 1

    rjson = client.get(f"/api/v1/scans/{sid}/reports/findings.json", headers=auth).json()
    assert rjson["finding_count"] == findings["total"]

    html = client.get(f"/api/v1/scans/{sid}/reports/html", headers=auth)
    assert html.status_code == 200 and "Executive summary" in html.text
    assert "Content-Security-Policy" in html.headers

    pq = client.get(f"/api/v1/scans/{sid}/pq-readiness", headers=auth).json()
    assert pq["overall"]["status"] in ("assessed", "insufficient_data")
    assert pq["assets"]["confirmed_post_quantum"] >= 1

    gen = client.post(f"/api/v1/scans/{sid}/recommendations/generate", headers=auth, json={})
    assert gen.status_code == 200, gen.text
    recs = client.get(f"/api/v1/scans/{sid}/recommendations?page_size=500", headers=auth).json()
    assert recs["total"] == findings["total"]
    assert all(r["source"] == "deterministic_fallback" for r in recs["items"])   # AI not configured in tests


def test_deterministic_finding_ids_across_scans(client, auth):
    providers = fixture_provider_payload(["network", "database"])
    _, s1 = _scan(client, auth, providers, "a")
    _, s2 = _scan(client, auth, providers, "b")
    ids = [sorted(f["finding_id"] for f in client.get(f"/api/v1/scans/{s}/findings?page_size=500",
                                                       headers=auth).json()["items"]) for s in (s1["id"], s2["id"])]
    assert ids[0] == ids[1] and ids[0]


def test_adhoc_scan_ephemeral_credentials_removed(client, auth, settings):
    r = client.post("/api/v1/scans", headers=auth, json={"providers": [{
        "provider": "database", "auth_method": "password",
        "settings": {"engine": "postgresql", "host": "127.0.0.1", "port": 1, "username": "u"},
        "credentials": {"password": "pa55-word-not-real"}}]})
    assert r.status_code == 202, r.text
    sid = r.json()["id"]
    assert client.get(f"/api/v1/scans/{sid}/status", headers=auth).json()["status"] == "failed"
    from sqlalchemy import select
    from app.database.session import get_sessionmaker
    from app.models.configuration import CredentialReference
    with get_sessionmaker()() as db:
        assert db.scalars(select(CredentialReference).where(CredentialReference.scan_job_id == sid)).all() == []
    # the password never appears in any output
    for path in ("status", "reports/summary", "reports/findings.json"):
        assert "pa55-word-not-real" not in client.get(f"/api/v1/scans/{sid}/{path}", headers=auth).text
