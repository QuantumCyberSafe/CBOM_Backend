"""M2: dashboard overview, system status and the read-only ``latest`` scan alias. Offline (fixture providers)."""
from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone

import pytest

from tests.conftest import fixture_provider_payload, register

CFG = "/api/v1/scans/configurations"
OVERVIEW = "/api/v1/dashboard/overview"
STATUS = "/api/v1/system/status"


def _config(client, auth, only=None, name="cfg"):
    return client.post(CFG, headers=auth, json={"name": name,
                                                "providers": copy.deepcopy(fixture_provider_payload(only))}).json()


def _scan(client, auth, cfg_id) -> str:
    r = client.post("/api/v1/scans", headers=auth, json={"configuration_id": cfg_id})
    assert r.status_code == 202, r.text
    return r.json()["id"]


@pytest.fixture()
def clock(monkeypatch):
    """Strictly increasing scan clock so 'latest' and 'previous' are well defined."""
    import app.services.scan_runner as runner
    t = {"now": datetime(2026, 12, 1, 9, tzinfo=timezone.utc)}

    def now():
        t["now"] += timedelta(minutes=1)
        return t["now"]
    monkeypatch.setattr(runner, "_now", now)
    return t


# ------------------------------------------------------------------ empty state --
def test_overview_empty_tenant_returns_200_empty_state(client, auth):
    r = client.get(OVERVIEW, headers=auth)
    assert r.status_code == 200
    body = r.json()
    assert body["scan"] is None and body["kpis"] is None and body["readiness"] is None
    assert body["severity_distribution"] == [] and body["algorithm_preview"] == []
    assert body["connectors"] == {"total": 0, "connected": 0, "attention": 0, "not_connected": 0, "disabled": 0,
                                  "items": []}
    assert body["compliance"] is None and body["migration"] is None


def test_overview_with_configuration_but_no_scan(client, auth):
    _config(client, auth, ["azure", "network"])
    body = client.get(OVERVIEW, headers=auth).json()
    assert body["scan"] is None
    assert body["connectors"]["total"] == 2 and body["connectors"]["not_connected"] == 2


# ------------------------------------------------------------- populated state --
def test_overview_matches_existing_summary_numbers(client, auth, clock):
    cfg = _config(client, auth)
    sid = _scan(client, auth, cfg["id"])
    body = client.get(OVERVIEW, headers=auth).json()
    summary = client.get(f"/api/v1/scans/{sid}/reports/summary", headers=auth).json()
    pq = client.get(f"/api/v1/scans/{sid}/pq-readiness", headers=auth).json()["overall"]
    assert body["scan"]["id"] == sid and body["scan"]["status"] in ("completed", "partial")
    k = body["kpis"]
    assert k["total_assets"]["value"] == summary["totals"]["assets"]
    assert k["critical_findings"]["value"] == summary["totals"]["findings_by_severity"]["critical"]
    assert k["high_findings"]["value"] == summary["totals"]["findings_by_severity"]["high"]
    assert k["quantum_vulnerable_assets"]["value"] == \
        summary["distribution"]["assets_by_quantum_classification"].get("quantum_vulnerable", 0)
    assert k["pq_migration_readiness_pct"]["value"] == pq["pq_migration_readiness_pct"]
    assert body["readiness"]["pq_migration_readiness_pct"] == pq["pq_migration_readiness_pct"]
    assert body["readiness"]["status"] == pq["status"]
    assert all(v["delta"] is None for key, v in k.items() if isinstance(v, dict))     # no previous scan
    assert body["previous_scan_id"] is None
    # severity distribution: counts equal the findings endpoint, percentages sum to ~100
    dist = {d["severity"]: d for d in body["severity_distribution"]}
    for sev, n in summary["totals"]["findings_by_severity"].items():
        assert dist[sev]["findings"] == n
    assert abs(sum(d["pct"] for d in dist.values() if d["pct"] is not None) - 100) < 0.5
    assert body["limitations"] == summary["limitations"]


def test_algorithm_preview_rows_are_consistent_with_assets(client, auth, clock):
    cfg = _config(client, auth)
    sid = _scan(client, auth, cfg["id"])
    body = client.get(OVERVIEW + "?algorithm_limit=50", headers=auth).json()
    assets = client.get(f"/api/v1/scans/{sid}/assets?page_size=500", headers=auth).json()["items"]
    rows = body["algorithm_preview"]
    assert rows and len(rows) <= 50
    for row in rows:
        n = sum(1 for a in assets if a["algorithm"] == row["algorithm"] and a["key_size"] == row["key_size"]
                and a["quantum_classification"] == row["quantum_classification"])
        assert n == row["asset_count"]
        assert row["risk_level"] in ("critical", "high", "medium", "low", "none", "unknown")
    ranks = {"critical": 5, "high": 4, "medium": 3, "low": 2, "informational": 1, "unknown": 0, None: -1}
    order = [(-ranks[r["max_finding_severity"]], -r["asset_count"]) for r in rows]
    assert order == sorted(order)
    assert len(client.get(OVERVIEW, headers=auth).json()["algorithm_preview"]) <= 6


def test_connector_status_from_last_provider_run(client, auth, clock):
    cfg = _config(client, auth, ["azure", "network"])
    disabled = _config(client, auth, ["aws"], name="off")
    body = copy.deepcopy({"name": "off", "providers": fixture_provider_payload(["aws"])})
    body["providers"][0]["enabled"] = False
    body["providers"].append(copy.deepcopy(fixture_provider_payload(["gcp"])[0]))
    client.put(f"{CFG}/{disabled['id']}", headers=auth, json=body)
    _scan(client, auth, cfg["id"])
    c = client.get(OVERVIEW, headers=auth).json()["connectors"]
    by_label = {i["label"]: i for i in c["items"]}
    assert by_label["aws"]["status"] == "disabled"
    assert by_label["gcp"]["status"] == "not_connected"
    assert by_label["azure"]["status"] in ("connected", "attention")
    assert by_label["azure"]["last_run_status"] is not None
    assert c["total"] == 4 == c["connected"] + c["attention"] + c["not_connected"] + c["disabled"]
    for item in c["items"]:          # never any secret material
        assert set(item) == {"id", "configuration_id", "configuration_name", "provider", "label", "enabled",
                             "status", "last_run_status", "last_run_finished_at"}


# ---------------------------------------------------------------- scan selection --
def test_latest_full_scan_selection_and_deltas(client, auth, clock):
    full = _config(client, auth)
    small = _config(client, auth, ["azure"], name="small")
    first = _scan(client, auth, full["id"])
    second = _scan(client, auth, small["id"])
    body = client.get(OVERVIEW, headers=auth).json()
    assert body["scan"]["id"] == second and body["previous_scan_id"] == first
    prev = client.get(OVERVIEW + f"?scan_id={first}", headers=auth).json()
    for key in ("total_assets", "high_findings", "critical_findings"):
        assert body["kpis"][key]["delta"] == body["kpis"][key]["value"] - prev["kpis"][key]["value"]
    assert prev["previous_scan_id"] is None and prev["kpis"]["total_assets"]["delta"] is None
    assert client.get(OVERVIEW + "?scan_id=latest", headers=auth).json()["scan"]["id"] == second


def test_latest_ignores_unfinished_failed_cancelled_and_tls_scanner_scans(client, auth, clock, monkeypatch):
    from sqlalchemy.orm import Session

    from app.database.session import get_engine
    from app.models.scan import ScanJob
    cfg = _config(client, auth, ["azure"])
    good = _scan(client, auth, cfg["id"])
    others = [_scan(client, auth, cfg["id"]) for _ in range(4)]
    with Session(get_engine()) as db:
        for sid, (status, kind) in zip(others, [("failed", None), ("cancelled", None), ("running", None),
                                                ("completed", "tls_scanner")]):
            s = db.get(ScanJob, sid)
            s.status = status
            s.options = {**(s.options or {}), **({"kind": kind} if kind else {})}
        db.commit()
    assert client.get(OVERVIEW, headers=auth).json()["scan"]["id"] == good
    assert client.get(f"/api/v1/scans/latest", headers=auth).json()["id"] == good
    st = client.get(STATUS, headers=auth).json()
    assert st["scans_running"] == 1


def test_explicit_unfinished_scan_returns_status_without_results(client, auth, monkeypatch):
    import app.workers.dispatcher as dispatcher
    monkeypatch.setattr(dispatcher, "dispatch_scan", lambda _sid: None)      # scan stays queued
    cfg = _config(client, auth, ["azure"])
    sid = client.post("/api/v1/scans", headers=auth, json={"configuration_id": cfg["id"]}).json()["id"]
    body = client.get(OVERVIEW + f"?scan_id={sid}", headers=auth).json()
    assert body["scan"]["id"] == sid and body["scan"]["status"] == "queued"
    assert body["kpis"] is None and body["severity_distribution"] == [] and body["scans_in_progress"] == 1
    assert client.get(OVERVIEW, headers=auth).json()["scan"] is None          # queued scan is never "latest"


# ------------------------------------------------------------ latest alias (read) --
def test_latest_alias_on_read_endpoints(client, auth, clock):
    assert client.get("/api/v1/scans/latest", headers=auth).status_code == 404    # no full scan yet
    cfg = _config(client, auth, ["azure", "network"])
    sid = _scan(client, auth, cfg["id"])
    for path in ("", "/status", "/assets", "/findings", "/cbom", "/reports/summary", "/pq-readiness"):
        a = client.get(f"/api/v1/scans/latest{path}", headers=auth)
        b = client.get(f"/api/v1/scans/{sid}{path}", headers=auth)
        assert a.status_code == b.status_code == 200, path
        assert a.json() == b.json() or path == "/status", path


def test_latest_alias_is_never_accepted_by_state_changing_endpoints(client, auth, clock):
    cfg = _config(client, auth, ["azure"])
    sid = _scan(client, auth, cfg["id"])
    assert client.delete("/api/v1/scans/latest", headers=auth).status_code == 404
    assert client.post("/api/v1/scans/latest/cancel", headers=auth).status_code == 404
    assert client.post("/api/v1/scans/latest/recommendations/generate", headers=auth, json={}).status_code == 404
    assert client.get(f"/api/v1/scans/{sid}", headers=auth).status_code == 200       # untouched


# ------------------------------------------------------------- tenant isolation --
def test_tenant_isolation(client, auth, clock):
    cfg = _config(client, auth)
    sid = _scan(client, auth, cfg["id"])
    other = register(client, email="other@example.org", org="Other Org")
    body = client.get(OVERVIEW, headers=other).json()
    assert body["scan"] is None and body["connectors"]["total"] == 0          # sees nothing of tenant A
    assert client.get(OVERVIEW + f"?scan_id={sid}", headers=other).status_code == 404
    assert client.get("/api/v1/scans/latest", headers=other).status_code == 404
    assert client.get(STATUS, headers=other).json()["last_scan_finished_at"] is None
    assert client.get(STATUS, headers=auth).json()["last_scan_finished_at"] is not None


def test_auth_required_and_viewer_allowed(client, auth):
    for path in (OVERVIEW, STATUS):
        assert client.get(path).status_code == 401
        assert client.get(path, headers={"Authorization": "Bearer nope"}).status_code == 401
    r = client.post("/api/v1/users", headers=auth, json={"email": "v@example.com", "password": "Sup3r-Secret-Passw0rd!",
                                                         "role": "viewer"})
    assert r.status_code == 201, r.text
    tok = client.post("/api/v1/auth/login", json={"email": "v@example.com",
                                                  "password": "Sup3r-Secret-Passw0rd!"}).json()["access_token"]
    viewer = {"Authorization": f"Bearer {tok}"}
    assert client.get(OVERVIEW, headers=viewer).status_code == 200
    assert client.get(STATUS, headers=viewer).status_code == 200


def test_input_validation(client, auth):
    assert client.get(OVERVIEW + "?scan_id=../../etc", headers=auth).status_code == 422
    assert client.get(OVERVIEW + "?scan_id=" + "a" * 65, headers=auth).status_code == 422
    assert client.get(OVERVIEW + "?algorithm_limit=0", headers=auth).status_code == 422
    assert client.get(OVERVIEW + "?algorithm_limit=51", headers=auth).status_code == 422
    assert client.get(OVERVIEW + "?scan_id=00000000-0000-0000-0000-000000000000", headers=auth).status_code == 404


def test_system_status_shape(client, auth):
    body = client.get(STATUS, headers=auth).json()
    assert body["api"] == "ok" and body["app_version"]
    assert body["scans_running"] == 0 and body["last_scan_finished_at"] is None
    assert set(body) == {"app_version", "api", "last_scan_finished_at", "scans_running"}   # licensing removed


def test_timestamps_are_timezone_aware_utc(client, auth, clock):
    cfg = _config(client, auth, ["azure"])
    _scan(client, auth, cfg["id"])
    body = client.get(OVERVIEW, headers=auth).json()
    stamps = [body["scan"]["started_at"], body["scan"]["finished_at"], body["kpis"]["last_scan_finished_at"],
              client.get(STATUS, headers=auth).json()["last_scan_finished_at"]]
    stamps += [i["last_run_finished_at"] for i in body["connectors"]["items"] if i["last_run_finished_at"]]
    for ts in stamps:
        assert datetime.fromisoformat(ts.replace("Z", "+00:00")).utcoffset() == timedelta(0), ts
