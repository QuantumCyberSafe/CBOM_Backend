"""M3: scan list isolation, stable paging and lifecycle visibility (existing endpoints)."""
from __future__ import annotations

from sqlalchemy import update
from sqlalchemy.orm import Session

from app.database.session import get_engine
from app.models.scan import ScanJob
from tests.conftest import register
from tests.integration.test_dashboard import _config, _scan

PW = "Sup3r-Secret-Passw0rd!"


def test_scan_list_is_tenant_scoped(client, auth):
    cfg = _config(client, auth, ["azure"])
    mine = _scan(client, auth, cfg["id"])
    other = register(client, email="b@other.example", org="Other")
    theirs = _scan(client, other, _config(client, other, ["azure"])["id"])
    a = client.get("/api/v1/scans", headers=auth).json()
    b = client.get("/api/v1/scans", headers=other).json()
    assert [s["id"] for s in a["items"]] == [mine] and a["total"] == 1
    assert [s["id"] for s in b["items"]] == [theirs] and b["total"] == 1
    assert client.get(f"/api/v1/scans/{theirs}/assets", headers=auth).status_code == 404


def test_scan_list_pages_are_stable_with_identical_timestamps(client, auth):
    cfg = _config(client, auth, ["azure"])
    ids = {_scan(client, auth, cfg["id"]) for _ in range(5)}
    with Session(get_engine()) as db:                     # force identical created_at values (worst case)
        db.execute(update(ScanJob).values(created_at=db.get(ScanJob, next(iter(ids))).created_at))
        db.commit()
    seen = []
    for page in (1, 2, 3):
        seen += [s["id"] for s in client.get(f"/api/v1/scans?page={page}&page_size=2", headers=auth).json()["items"]]
    assert len(seen) == 5 and set(seen) == ids


def test_lifecycle_states_and_viewer_permissions(client, auth, monkeypatch):
    import app.workers.dispatcher as dispatcher
    cfg = _config(client, auth, ["azure"])
    done = _scan(client, auth, cfg["id"])
    assert client.get(f"/api/v1/scans/{done}", headers=auth).json()["status"] in ("completed", "partial")
    monkeypatch.setattr(dispatcher, "dispatch_scan", lambda _sid: None)      # stays queued
    queued = client.post("/api/v1/scans", headers=auth, json={"configuration_id": cfg["id"]}).json()
    assert queued["status"] == "queued" and queued["progress_pct"] == 0.0
    assert [s["id"] for s in client.get("/api/v1/scans?status=queued", headers=auth).json()["items"]] == [queued["id"]]
    client.post("/api/v1/users", headers=auth, json={"email": "v@example.com", "password": PW, "role": "viewer"})
    tok = client.post("/api/v1/auth/login", json={"email": "v@example.com", "password": PW}).json()["access_token"]
    viewer = {"Authorization": f"Bearer {tok}"}
    assert client.get(f"/api/v1/scans/{queued['id']}", headers=viewer).status_code == 200
    assert client.post(f"/api/v1/scans/{queued['id']}/cancel", headers=viewer).status_code == 403
    assert client.post("/api/v1/scans", headers=viewer, json={"configuration_id": cfg["id"]}).status_code == 403
    r = client.post(f"/api/v1/scans/{queued['id']}/cancel", headers=auth)
    assert r.status_code == 200 and r.json()["cancel_requested"] is True
    assert client.post(f"/api/v1/scans/{done}/cancel", headers=auth).status_code == 409    # already finished
    hist = client.get(f"/api/v1/scans/{queued['id']}/status", headers=auth).json()["history"]
    assert [h["message"] for h in hist] == ["Scan queued", "Cancellation requested"]
