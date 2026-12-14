"""GET /api/v1/dashboard/statistics (and overview compatibility). Offline fixture providers, inline job backend."""
from __future__ import annotations

from collections import Counter

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.session import get_engine
from app.models.asset import CryptoAsset
from app.models.finding import Finding
from app.models.scan import ScanJob
from tests.conftest import register
from tests.integration.test_dashboard import _config, _scan, clock  # noqa: F401  (clock is a fixture)

STATS = "/api/v1/dashboard/statistics"
OVERVIEW = "/api/v1/dashboard/overview"
PW = "Sup3r-Secret-Passw0rd!"
SCAN_STATUSES = {"queued", "running", "completed", "partial", "failed", "cancelled"}
QUANTUM = {"post_quantum", "classical", "quantum_vulnerable", "unknown", "not_assessed"}
SEVERITIES = {"critical", "high", "medium", "low", "informational", "unknown"}


def _viewer(client, auth) -> dict[str, str]:
    r = client.post("/api/v1/users", headers=auth, json={"email": "viewer@example.com", "password": PW,
                                                         "role": "viewer"})
    assert r.status_code == 201, r.text
    tok = client.post("/api/v1/auth/login", json={"email": "viewer@example.com", "password": PW}).json()
    return {"Authorization": f"Bearer {tok['access_token']}"}


def test_requires_authentication(client):
    assert client.get(STATS).status_code == 401
    assert client.get(STATS, headers={"Authorization": "Bearer not-a-token"}).status_code == 401
    assert client.get(STATS, headers={"Authorization": "Basic abc"}).status_code == 401


def test_empty_tenant_returns_zeroes_not_errors(client, auth):
    r = client.get(STATS, headers=auth)
    assert r.status_code == 200
    body = r.json()
    assert body["scan"] is None and body["assets"] is None and body["findings"] is None and body["risk"] is None
    assert body["scans"] == {"total": 0, "by_status": {s: 0 for s in SCAN_STATUSES}, "in_progress": 0,
                             "last_finished_at": None}
    assert body["connectors"] == {"total": 0, "connected": 0, "attention": 0, "not_connected": 0, "disabled": 0}
    assert body["trend"] == []


def test_statistics_equal_the_stored_rows_and_summary(client, auth, clock):
    cfg = _config(client, auth)
    sid = _scan(client, auth, cfg["id"])
    body = client.get(STATS, headers=auth).json()
    assert body["scan"]["id"] == sid

    with Session(get_engine()) as db:
        assets = db.scalars(select(CryptoAsset).where(CryptoAsset.scan_id == sid)).all()
        findings = db.scalars(select(Finding).where(Finding.scan_id == sid)).all()
        summary = db.get(ScanJob, sid).summary
    assert assets and findings

    a = body["assets"]
    assert a["total"] == len(assets) == summary["totals"]["assets"]
    assert set(a["by_quantum_classification"]) >= QUANTUM
    assert {k: v for k, v in a["by_quantum_classification"].items() if v} == \
        dict(Counter(x.quantum_classification for x in assets))
    assert a["by_provider"] == dict(Counter(x.provider for x in assets))
    assert a["by_type"] == dict(Counter(x.asset_type for x in assets))
    assert a["by_layer"] == dict(Counter(x.affected_layer for x in assets))
    assert a["by_exposure"] == dict(Counter(x.exposure for x in assets))
    assert a["with_findings"] == len({f.asset_id for f in findings if f.asset_id})

    f = body["findings"]
    assert f["total"] == len(findings)
    assert set(f["by_severity"]) >= SEVERITIES
    assert {k: v for k, v in f["by_severity"].items() if v} == dict(Counter(x.severity for x in findings))
    assert {k: v for k, v in f["by_severity"].items() if v} == \
        {k: v for k, v in summary["totals"]["findings_by_severity"].items() if v}
    assert f["by_category"] == dict(Counter(x.category for x in findings))
    assert f["by_provider"] == dict(Counter(x.provider for x in findings))
    assert sum(f["by_status"].values()) == len(findings)

    # risk numbers are the same values the overview (stored summary) reports - no new formula
    ov = client.get(OVERVIEW, headers=auth).json()
    risk = body["risk"]
    assert risk["quantum_vulnerable_assets"] == ov["kpis"]["quantum_vulnerable_assets"]["value"]
    assert risk["critical_and_high_findings"] == \
        (ov["kpis"]["critical_findings"]["value"] or 0) + (ov["kpis"]["high_findings"]["value"] or 0)
    assert risk["readiness"] == ov["readiness"]
    assert risk["unclassified_assets"] == sum(1 for x in assets if x.quantum_classification in
                                              ("unknown", "not_assessed"))

    assert body["scans"]["total"] == 1 and body["scans"]["by_status"][client.get(
        f"/api/v1/scans/{sid}", headers=auth).json()["status"]] == 1
    assert body["connectors"]["total"] == len(cfg["providers"])
    assert body["connectors"]["total"] == ov["connectors"]["total"]
    assert [t["scan_id"] for t in body["trend"]] == [sid]
    assert body["trend"][0]["total_assets"] == len(assets)


def test_trend_is_oldest_first_and_limited(client, auth, clock):
    cfg = _config(client, auth, ["azure", "network"])
    first, second = _scan(client, auth, cfg["id"]), _scan(client, auth, cfg["id"])
    body = client.get(STATS, headers=auth).json()
    assert [t["scan_id"] for t in body["trend"]] == [first, second]
    assert body["scan"]["id"] == second and body["risk"]["readiness"]["delta_pct_points"] is not None
    assert [t["scan_id"] for t in client.get(STATS + "?trend_limit=1", headers=auth).json()["trend"]] == [second]
    explicit = client.get(STATS + f"?scan_id={first}", headers=auth).json()
    assert explicit["scan"]["id"] == first and explicit["assets"]["total"] == body["trend"][0]["total_assets"]


def test_unfinished_and_non_full_scans_are_counted_but_have_no_breakdown(client, auth, clock, monkeypatch):
    import app.workers.dispatcher as dispatcher
    cfg = _config(client, auth, ["azure"])
    done = _scan(client, auth, cfg["id"])
    monkeypatch.setattr(dispatcher, "dispatch_scan", lambda _sid: None)        # next scan stays queued
    queued = client.post("/api/v1/scans", headers=auth, json={"configuration_id": cfg["id"]}).json()["id"]
    body = client.get(STATS, headers=auth).json()
    assert body["scan"]["id"] == done                                         # queued scan is never "latest"
    assert body["scans"]["by_status"]["queued"] == 1 and body["scans"]["in_progress"] == 1
    assert body["scans"]["total"] == 2
    q = client.get(STATS + f"?scan_id={queued}", headers=auth).json()
    assert q["scan"]["status"] == "queued" and q["assets"] is None and q["findings"] is None and q["risk"] is None
    assert [t["scan_id"] for t in q["trend"]] == [done]


def test_tenant_isolation(client, auth, clock):
    cfg = _config(client, auth)
    sid = _scan(client, auth, cfg["id"])
    mine = client.get(STATS, headers=auth).json()
    other = register(client, email="other@example.org", org="Other Org")
    theirs = client.get(STATS, headers=other).json()
    assert theirs["scan"] is None and theirs["scans"]["total"] == 0 and theirs["connectors"]["total"] == 0
    assert theirs["trend"] == [] and theirs["assets"] is None
    assert client.get(STATS + f"?scan_id={sid}", headers=other).status_code == 404   # other tenant = missing
    # the other tenant's activity never changes this tenant's numbers
    other_cfg = _config(client, other, ["azure"])
    _scan(client, other, other_cfg["id"])
    assert client.get(STATS, headers=auth).json() == mine


def test_viewer_and_admin_can_read(client, auth, clock):
    cfg = _config(client, auth, ["azure"])
    _scan(client, auth, cfg["id"])
    viewer = _viewer(client, auth)
    a, v = client.get(STATS, headers=auth), client.get(STATS, headers=viewer)
    assert a.status_code == v.status_code == 200 and a.json() == v.json()
    assert client.get(OVERVIEW, headers=viewer).status_code == 200


def test_input_validation_and_errors(client, auth):
    for bad in ("?scan_id=../../etc", "?scan_id=" + "a" * 65, "?trend_limit=0", "?trend_limit=51",
                "?trend_limit=abc"):
        r = client.get(STATS + bad, headers=auth)
        assert r.status_code == 422, bad
        assert r.json()["error"]["code"] and "request_id" in r.json()["error"]
    r = client.get(STATS + "?scan_id=00000000-0000-0000-0000-000000000000", headers=auth)
    assert r.status_code == 404 and r.json()["error"]["message"] == "Scan not found."
    assert client.get(STATS + "?scan_id=latest", headers=auth).json()["scan"] is None   # alias, empty tenant


def test_overview_contract_is_unchanged(client, auth, clock):
    empty = client.get(OVERVIEW, headers=auth).json()
    keys = {"scan", "previous_scan_id", "readiness", "kpis", "severity_distribution", "algorithm_preview",
            "connectors", "compliance", "migration", "limitations", "scans_in_progress"}
    assert set(empty) == keys
    cfg = _config(client, auth, ["azure"])
    _scan(client, auth, cfg["id"])
    full = client.get(OVERVIEW, headers=auth).json()
    assert set(full) == keys
    assert set(full["kpis"]) == {"total_assets", "quantum_vulnerable_assets", "pq_migration_readiness_pct",
                                 "critical_findings", "high_findings", "last_scan_finished_at"}
    assert [r["severity"] for r in full["severity_distribution"]] == \
        ["critical", "high", "medium", "low", "informational", "unknown"]
