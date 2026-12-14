"""/api/v1/compliance/nist — evidence-based control alignment (never pass without evidence)."""
from __future__ import annotations

from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from app.database.session import get_engine
from app.models.finding import Finding
from app.models.scan import ScanJob
from app.services.compliance_service import CONTROLS
from tests.conftest import register
from tests.integration.test_dashboard import _config, _scan, clock  # noqa: F401
from tests.integration.test_risk_tls_api import _viewer

URL = "/api/v1/compliance/nist"
STATUSES = {"pass", "fail", "insufficient_evidence", "not_applicable"}


def test_auth_and_empty_state(client, auth):
    assert client.get(URL).status_code == 401
    body = client.get(URL, headers=auth).json()
    assert body["scan"] is None and body["summary"]["score"] is None
    assert len(body["controls"]) == len(CONTROLS)
    assert {c["status"] for c in body["controls"]} == {"insufficient_evidence"}
    assert all(c["coverage_pct"] is None and not c["evidence"]["asset_ids"] for c in body["controls"])
    assert client.get(URL, headers=_viewer(client, auth)).status_code == 200
    assert client.get(f"{URL}?status=bogus", headers=auth).status_code == 422
    assert client.get(f"{URL}?scan_id=nope", headers=auth).status_code == 404


def test_statuses_derive_from_findings_and_assets(client, auth, clock):
    sid = _scan(client, auth, _config(client, auth)["id"])
    body = client.get(URL, headers=auth).json()
    assert body["scan"]["id"] == sid
    with Session(get_engine()) as db:
        rules = {f.rule_id: f.finding_id for f in db.scalars(select(Finding).where(Finding.scan_id == sid))}
    s = body["summary"]
    assert sum(s[k] for k in STATUSES) == s["controls"] == len(body["controls"])
    for c in body["controls"]:
        assert c["status"] in STATUSES
        fired = [r for r in c["rule_ids"] if r in rules]
        if fired:
            assert c["status"] == "fail" and c["evidence"]["finding_ids"]
        else:
            assert c["status"] != "fail" and not c["evidence"]["finding_ids"]
        if c["status"] == "pass":
            assert c["in_scope_assets"] > 0 and c["evidence"]["asset_ids"] and c["coverage_pct"] == 100.0
        if c["status"] == "not_applicable":
            assert c["in_scope_assets"] == 0
    assert s["fail"] > 0
    assessable = s["pass"] + s["fail"]
    assert s["score"] == round(100.0 * s["pass"] / assessable, 1)
    only_fail = client.get(f"{URL}?status=fail", headers=auth).json()["controls"]
    assert len(only_fail) == s["fail"] and {c["status"] for c in only_fail} == {"fail"}
    # tenant isolation
    other = register(client, email="b@other.example", org="Other")
    assert client.get(URL, headers=other).json()["scan"] is None
    assert client.get(f"{URL}?scan_id={sid}", headers=other).status_code == 404


def test_no_pass_without_sufficient_coverage(client, auth, clock):
    sid = _scan(client, auth, _config(client, auth)["id"])
    with Session(get_engine()) as db:
        db.execute(delete(Finding).where(Finding.scan_id == sid))
        scan = db.get(ScanJob, sid)
        summ = dict(scan.summary)
        summ["pq_readiness"] = {**summ.get("pq_readiness", {}), "status": "insufficient_data"}
        db.execute(update(ScanJob).where(ScanJob.id == sid).values(summary=summ))
        db.commit()
    body = client.get(URL, headers=auth).json()
    assert body["summary"]["pass"] == 0 and body["summary"]["fail"] == 0 and body["summary"]["score"] is None
    assert body["summary"]["insufficient_evidence"] > 0
    with Session(get_engine()) as db:
        summ["pq_readiness"]["status"] = "assessed"
        db.execute(update(ScanJob).where(ScanJob.id == sid).values(summary=summ))
        db.commit()
    body = client.get(URL, headers=auth).json()
    assert body["summary"]["fail"] == 0 and body["summary"]["pass"] > 0 and body["summary"]["score"] == 100.0


# ======================================================= audit-log filters (M9) ==
def test_audit_log_filters(client, auth):
    from datetime import datetime, timedelta, timezone
    _viewer(client, auth)  # creates a user -> audit entries
    url = "/api/v1/audit-logs"
    rows = client.get(url, headers=auth).json()["items"]
    assert rows
    uid = rows[-1]["user_id"]
    by_user = client.get(url, headers=auth, params={"user_id": uid}).json()
    assert by_user["items"] and all(r["user_id"] == uid for r in by_user["items"])
    tt = next(r["target_type"] for r in rows if r["target_type"])
    by_tt = client.get(url, headers=auth, params={"target_type": tt}).json()["items"]
    assert by_tt and all(r["target_type"] == tt for r in by_tt)
    now = datetime.now(timezone.utc)
    future = client.get(url, headers=auth, params={"date_from": (now + timedelta(hours=1)).isoformat()}).json()
    assert future["total"] == 0
    past = client.get(url, headers=auth, params={"date_from": (now - timedelta(hours=1)).isoformat(),
                                                 "date_to": (now + timedelta(hours=1)).isoformat()}).json()
    assert past["total"] == len(rows)
    bad = client.get(url, headers=auth, params={"date_from": now.isoformat(),
                                                "date_to": (now - timedelta(days=1)).isoformat()})
    assert bad.status_code == 422
    assert client.get(url, headers=auth, params={"target_type": "Bad Type"}).status_code == 422
    other = register(client, email="b@other.example", org="Other")
    assert client.get(url, headers=other, params={"user_id": uid}).json()["total"] == 0


def test_summary_and_controls_aliases(client, auth, clock):
    assert client.get("/api/v1/compliance/summary").status_code == 401
    empty = client.get("/api/v1/compliance/summary", headers=auth).json()
    assert empty["score"] is None and empty["label"] == "No evidence" and empty["next_audit_date"] is None
    _scan(client, auth, _config(client, auth)["id"])
    full = client.get(URL, headers=auth).json()
    s = client.get("/api/v1/compliance/summary", headers=auth).json()
    assert s["score"] == full["summary"]["score"] and len(s["items"]) == len(full["controls"])
    assert [i["status"] for i in s["items"]] == [c["status"] for c in full["controls"]]
    c = client.get("/api/v1/compliance/controls", headers=auth, params={"page_size": 5}).json()
    assert c["total"] == len(full["controls"]) and len(c["items"]) == 5
    assert all(isinstance(i["evidence"], str) and i["evidence"] for i in c["items"])
    f = client.get("/api/v1/compliance/controls", headers=auth, params={"status": "fail"}).json()
    assert f["total"] == full["summary"]["fail"]
    tls = client.get("/api/v1/compliance/controls", headers=auth, params={"framework": "800-52"}).json()
    assert tls["total"] == 3 and all("800-52" in i["framework"] for i in tls["items"])
