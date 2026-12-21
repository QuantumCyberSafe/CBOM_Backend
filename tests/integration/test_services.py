"""Licence removal, AI recommendation service (mocked Groq), cancellation and redaction."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone

import httpx
import pytest
from pydantic import SecretStr
from sqlalchemy import select

from tests.conftest import fixture_provider_payload


# ------------------------------------------------------- licensing removed --
def test_licence_endpoints_removed(client, auth):
    assert client.get("/api/v1/license", headers=auth).status_code == 404
    assert client.post("/api/v1/license/activate", headers=auth, json={"license_key": "x" * 30}).status_code == 404
    status = client.get("/api/v1/system/status", headers=auth).json()
    assert "license" not in status


def test_no_licence_gates_on_users_scans_or_reports(client, auth):
    for i in range(3):     # no licence-based user limit
        r = client.post("/api/v1/users", headers=auth, json={"email": f"u{i}@example.com", "password": "Another-Passw0rd-1"})
        assert r.status_code == 201, r.text
    sid = _scan(client, auth)
    for path in ("cbom", "reports/html", "reports/summary"):
        assert client.get(f"/api/v1/scans/{sid}/{path}", headers=auth).status_code == 200, path
    assert client.post(f"/api/v1/scans/{sid}/recommendations/generate", headers=auth, json={}).status_code == 200


# ------------------------------------------------------ AI recommendations --
def _scan(client, auth, only=("database-mysql",)):
    cfg = client.post("/api/v1/scans/configurations", headers=auth,
                      json={"name": "c", "providers": fixture_provider_payload(list(only))}).json()
    return client.post("/api/v1/scans", headers=auth, json={"configuration_id": cfg["id"]}).json()["id"]


def _session():
    from app.database.session import get_sessionmaker
    return get_sessionmaker()()


def test_ai_recommendations_with_mocked_groq(client, auth, settings):
    from app.ai.groq_client import GroqClient
    from app.models.finding import Finding
    from app.models.scan import ScanJob
    from app.services.recommendation_service import generate_recommendations
    sid = _scan(client, auth)
    sent = []

    def handler(req):
        body = json.loads(req.content)
        user = body["messages"][1]["content"]
        sent.append(user)
        ids = [f["finding_id"] for f in json.loads(user.split("\n", 1)[1])["findings"]]
        recs = [{"finding_id": i, "explanation": "Explanation of the finding for testing.", "threat_analysis": "t a",
                 "security_impact": "imp", "recommendations": [{"priority": "high", "action": "Do the fix"}],
                 "severity": "critical"} for i in ids]
        return httpx.Response(200, json={"choices": [{"message": {"content": json.dumps({"recommendations": recs})}}]})
    s = settings.model_copy(update={"groq_api_key": SecretStr("gsk_test")})
    with _session() as db:
        before = [(f.finding_id, f.severity, f.status) for f in db.scalars(select(Finding).where(Finding.scan_id == sid))]
        scan = db.get(ScanJob, sid)
        stats = generate_recommendations(db, scan, settings=s,
                                         client=GroqClient(s, transport=httpx.MockTransport(handler), sleep=lambda x: 0))
        after = [(f.finding_id, f.severity, f.status) for f in db.scalars(select(Finding).where(Finding.scan_id == sid))]
    assert before == after                          # AI never changes deterministic findings / severity
    assert stats["groq"] >= 1 and stats["groq"] + stats["fallback"] == stats["total"]
    assert "mysql-legacy-01" not in "".join(sent)   # no hostnames sent to the AI
    recs = client.get(f"/api/v1/scans/{sid}/recommendations?page_size=100", headers=auth).json()["items"]
    groq = [r for r in recs if r["source"] == "groq"]
    assert groq and all("severity" not in r["content"] for r in groq) and groq[0]["model"] == s.groq_model


def test_ai_outage_falls_back_without_losing_findings(client, auth, settings):
    from app.ai.groq_client import GroqClient
    from app.models.scan import ScanJob
    from app.services.recommendation_service import generate_recommendations
    sid = _scan(client, auth)
    s = settings.model_copy(update={"groq_api_key": SecretStr("gsk_test"), "groq_max_retries": 1})
    with _session() as db:
        stats = generate_recommendations(db, db.get(ScanJob, sid), settings=s, client=GroqClient(
            s, transport=httpx.MockTransport(lambda r: httpx.Response(503)), sleep=lambda x: 0))
    assert stats["groq"] == 0 and stats["fallback"] == stats["total"] > 0
    assert client.get(f"/api/v1/scans/{sid}/findings", headers=auth).json()["total"] == stats["total"]


# ------------------------------------------------------------ cancellation --
def test_cancel_before_start_and_after_finish(client, auth, settings, monkeypatch):
    import app.workers.dispatcher as d
    monkeypatch.setattr(d, "dispatch_scan", lambda sid: None, raising=True)
    import app.api.v1.scans  # noqa: F401  (route imports dispatcher lazily)
    cfg = client.post("/api/v1/scans/configurations", headers=auth,
                      json={"name": "c", "providers": fixture_provider_payload(["database"])}).json()
    sid = client.post("/api/v1/scans", headers=auth, json={"configuration_id": cfg["id"]}).json()["id"]
    assert client.get(f"/api/v1/scans/{sid}", headers=auth).json()["status"] == "queued"
    assert client.post(f"/api/v1/scans/{sid}/cancel", headers=auth).json()["cancel_requested"] is True
    from app.services.scan_runner import run_scan
    assert run_scan(sid) == "cancelled"
    assert client.post(f"/api/v1/scans/{sid}/cancel", headers=auth).status_code == 409


def test_cancel_during_collection(settings):
    from app.scanners.base import CollectionContext, ScanCancelled
    from app.schemas.enums import Provider
    ctx = CollectionContext(provider=Provider.AWS, collector_name="t", cancel_check=lambda: True)
    with pytest.raises(ScanCancelled):
        ctx.check_cancelled()


# --------------------------------------------------------------- redaction --
@pytest.mark.parametrize("text,leak", [
    ("-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg\n-----END PRIVATE KEY-----", "MIIEvQIBADANBg"),
    ("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig", "eyJhbGciOiJIUzI1NiJ9"),
    ("aws key AKIAIOSFODNN7EXAMPLE", "AKIAIOSFODNN7EXAMPLE"),
    ("password=hunter22", "hunter22"),
    ("postgresql://user:s3cr3tpw@db:5432/x", "s3cr3tpw"),
    ("DefaultEndpointsProtocol=https;AccountKey=abc123def456==;", "abc123def456"),
])
def test_redaction(text, leak):
    from app.core.redaction import redact_text
    assert leak not in redact_text(text)


def test_collection_errors_are_sanitised():
    from app.scanners.base import CollectionContext
    from app.schemas.enums import Provider
    ctx = CollectionContext(provider=Provider.AWS, collector_name="t", secrets_for_redaction=["my-very-secret-value"])
    rec = ctx.error("op", RuntimeError("failed with my-very-secret-value and AKIAIOSFODNN7EXAMPLE"))
    assert "my-very-secret-value" not in rec.message and "AKIAIOSFODNN7EXAMPLE" not in rec.message


# ------------------------------------------------------ deletion/retention --
def _row_counts(sid):
    from sqlalchemy import func

    from app.database.base import Base
    with _session() as db:
        return {n: db.scalar(select(func.count()).select_from(t).where(t.c.scan_id == sid))
                for n, t in Base.metadata.tables.items() if "scan_id" in t.c}


def test_delete_scan_removes_all_derived_data_and_is_tenant_scoped(client, auth):
    from tests.conftest import register
    sid = _scan(client, auth, only=("database",))
    assert sum(_row_counts(sid).values()) > 0
    other = register(client, email="other@example.org", org="Other Org")
    assert client.delete(f"/api/v1/scans/{sid}", headers=other).status_code == 404     # cross-tenant
    assert client.delete(f"/api/v1/scans/{sid}", headers=auth).status_code == 204
    assert sum(_row_counts(sid).values()) == 0
    assert client.get(f"/api/v1/scans/{sid}", headers=auth).status_code == 404


def test_retention_purge_only_removes_expired_finished_scans(client, auth):
    from app.models.scan import ScanJob
    from app.services.retention import purge_expired_scans
    old, new = _scan(client, auth, only=("database",)), _scan(client, auth, only=("database",))
    with _session() as db:
        db.get(ScanJob, old).created_at = datetime.now(timezone.utc) - timedelta(days=400)
        db.commit()
        assert purge_expired_scans(db, 0) == 0                   # 0 = disabled
        assert purge_expired_scans(db, 365) == 1
    assert client.get(f"/api/v1/scans/{old}", headers=auth).status_code == 404
    assert client.get(f"/api/v1/scans/{new}", headers=auth).status_code == 200


def test_cli_create_tenant_when_self_registration_disabled(client, settings, monkeypatch):
    monkeypatch.setattr(settings, "allow_self_registration", False)
    r = client.post("/api/v1/auth/register", json={"organization": "Org", "email": "a@example.com",
                                                    "password": "Another-Passw0rd-1"})
    assert r.status_code == 403
    monkeypatch.setenv("QSAFE_ADMIN_PASSWORD", "Provisioned-Passw0rd-1")
    from app.cli import main
    assert main(["create-tenant", "--organization", "Provisioned Org", "--email", "Ops@Example.com"]) == 0
    r = client.post("/api/v1/auth/login", json={"email": "ops@example.com", "password": "Provisioned-Passw0rd-1"})
    assert r.status_code == 200
    me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {r.json()['access_token']}"}).json()
    assert me["role"] == "admin"
    with pytest.raises(SystemExit):
        main(["create-tenant", "--organization", "Dup", "--email", "ops@example.com"])
