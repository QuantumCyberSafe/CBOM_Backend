"""/api/v1/reports, /api/v1/contact/enquiries and /api/v1/feedback (M10)."""
from __future__ import annotations

import httpx
import pytest
from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.session import get_engine
from app.models.feedback import ContactEnquiry, CustomerFeedback
from app.services import public_forms_service as pf
from tests.conftest import register
from tests.integration.test_dashboard import _config, _scan, clock  # noqa: F401
from tests.integration.test_risk_tls_api import _viewer

CONTACT, FEEDBACK, REPORTS = "/api/v1/contact/enquiries", "/api/v1/feedback", "/api/v1/reports"
ENQ = {"full_name": "Ada Lovelace", "work_email": "ada@example.com", "inquiry_type": "Demo Request",
       "message": "Please show me the CBOM scanner."}
FB = {"name": "Grace", "role": "CISO", "organisation": "Acme", "category": "General Platform", "rating": 5,
      "comment": "Clear inventory of our cryptography."}


# ===================================================================== reports ==
def test_reports_list(client, auth, clock):
    assert client.get(REPORTS).status_code == 401
    assert client.get(REPORTS, headers=auth).json()["items"] == []
    sid = _scan(client, auth, _config(client, auth)["id"])
    body = client.get(REPORTS, headers=auth).json()
    types = {i["report_type"] for i in body["items"]}
    assert body["total"] == len(body["items"]) and {"summary", "findings_json", "findings_csv"} <= types
    for i in body["items"]:
        assert i["scan_id"] == sid and i["size_bytes"] > 0 and len(i["sha256"]) == 64
        r = client.get(i["download_url"], headers=auth)
        assert r.status_code in (200, 403), i  # 403 only for licence-gated html
        if r.status_code == 200:
            assert r.headers["X-Content-SHA256"] == i["sha256"]
    only = client.get(REPORTS, headers=auth, params={"report_type": "summary", "scan_id": sid}).json()
    assert only["total"] == 1 and only["items"][0]["download_url"].endswith(f"/scans/{sid}/reports/summary")
    assert client.get(REPORTS, headers=auth, params={"report_type": "pdf"}).status_code == 422
    assert client.get(REPORTS, headers=_viewer(client, auth)).json()["total"] == body["total"]
    other = register(client, email="b@other.example", org="Other")
    assert client.get(REPORTS, headers=other).json()["total"] == 0
    assert client.get(REPORTS, headers=other, params={"scan_id": sid}).status_code == 404


# ===================================================================== contact ==
@pytest.fixture()
def resend(settings, monkeypatch):
    settings.resend_api_key = SecretStr("re_test_key")
    settings.contact_from_email = "web@quantumcybersafe.com"
    settings.contact_to_email = "team@quantumcybersafe.com"
    sent = []

    def fake_post(url, headers, payload):
        sent.append((url, headers, payload))
        return httpx.Response(200, json={"id": "email-123"}, request=httpx.Request("POST", url))
    monkeypatch.setattr(pf, "_post", fake_post)
    return sent


def test_contact_delivers_via_resend(client, resend):
    r = client.post(CONTACT, json=ENQ)
    assert r.status_code == 200
    assert r.json() == {"success": True, "message": "Your enquiry has been submitted successfully.",
                        "email_id": "email-123"}
    url, headers, payload = resend[0]
    assert url == pf.RESEND_API_URL and headers["Authorization"] == "Bearer re_test_key"
    assert payload["to"] == ["team@quantumcybersafe.com"] and payload["reply_to"] == "ada@example.com"
    assert "Demo Request" in payload["subject"] and ENQ["message"] in payload["text"]
    with Session(get_engine()) as db:
        row = db.scalar(select(ContactEnquiry))
    assert (row.full_name, row.work_email, row.delivery_status, row.email_id) == \
        ("Ada Lovelace", "ada@example.com", "delivered", "email-123")
    assert row.delivered_at is not None and row.submitter_ip_hash and len(row.submitter_ip_hash) == 64


def test_contact_validation(client, resend):
    for bad in ({**ENQ, "work_email": "nope"}, {**ENQ, "message": "short"}, {**ENQ, "full_name": "A"},
                {k: v for k, v in ENQ.items() if k != "inquiry_type"}):
        assert client.post(CONTACT, json=bad).status_code == 422
    assert resend == []
    with Session(get_engine()) as db:
        assert db.scalar(select(ContactEnquiry)) is None       # invalid input is never stored


def test_contact_unconfigured_or_failing_is_503(client, settings, monkeypatch, caplog):
    r = client.post(CONTACT, json=ENQ)
    assert r.status_code == 503 and r.json()["error"]["code"] == "service_unavailable"
    settings.resend_api_key = SecretStr("re_secret_value")
    settings.contact_from_email, settings.contact_to_email = "a@x.com", "b@x.com"

    def rejected(url, headers, payload):
        return httpx.Response(401, text="secret provider body", request=httpx.Request("POST", url))
    monkeypatch.setattr(pf, "_post", rejected)
    r = client.post(CONTACT, json=ENQ)
    assert r.status_code == 503 and "secret provider body" not in r.text

    def down(url, headers, payload):
        raise httpx.ConnectError("boom")
    monkeypatch.setattr(pf, "_post", down)
    assert client.post(CONTACT, json=ENQ).status_code == 503
    assert "re_secret_value" not in caplog.text and "secret provider body" not in caplog.text
    assert ENQ["message"] not in caplog.text
    with Session(get_engine()) as db:                         # every attempt is kept, marked undelivered
        statuses = list(db.scalars(select(ContactEnquiry.delivery_status)))
    assert statuses == ["delivery_failed"] * 3


# ==================================================================== feedback ==
def test_feedback_is_stored_pending_review(client):
    r = client.post(FEEDBACK, json=FB, headers={"X-Forwarded-For": "203.0.113.9"})
    assert r.status_code == 201
    body = r.json()
    assert body["status"] == "pending_review" and body["verified"] is False and body["helpful_count"] == 0
    assert {k: body[k] for k in FB} == FB and body["id"] and body["created_at"]
    with Session(get_engine()) as db:
        row = db.scalar(select(CustomerFeedback).where(CustomerFeedback.id == body["id"]))
        assert row.submitter_ip_hash and "testclient" not in row.submitter_ip_hash and len(row.submitter_ip_hash) == 64
    blank = client.post(FEEDBACK, json={**FB, "role": "  ", "organisation": None}).json()
    assert blank["role"] is None and blank["organisation"] is None


def test_feedback_validation(client):
    for bad in ({**FB, "rating": 0}, {**FB, "rating": 6}, {**FB, "comment": "too short"}, {**FB, "name": "x"},
                {**FB, "verified": True}, {**FB, "status": "published"}, {**FB, "organisation": "o" * 161}):
        assert client.post(FEEDBACK, json=bad).status_code == 422, bad
    with Session(get_engine()) as db:
        assert db.scalar(select(CustomerFeedback)) is None


def test_public_forms_rate_limited_per_ip(settings, resend):
    from fastapi.testclient import TestClient

    import app.models  # noqa: F401
    from app.database.base import Base
    from app.database.session import get_engine as ge
    from app.main import create_app
    settings.rate_limit_enabled = True
    settings.rate_limit_public_forms_per_minute = 2
    application = create_app(settings)
    Base.metadata.create_all(ge())
    with TestClient(application) as c:
        codes = [c.post(FEEDBACK, json=FB).status_code for _ in range(3)]
        assert codes == [201, 201, 429]
        assert c.post(CONTACT, json=ENQ).status_code == 429  # shared public-form budget per IP
        assert c.post("/api/v1/auth/login", json={"email": "a@b.co", "password": "x" * 12}).status_code != 429
