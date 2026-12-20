"""GET /scans/{scan_id}/reports/html: download headers, content, auth, tenant isolation and error paths.

Offline only: fixture providers, SQLite, inline jobs (see tests/conftest.py).
"""
from __future__ import annotations

import csv
import io
import re

import pytest

from tests.conftest import fixture_provider_payload, register
from tests.integration.test_api_e2e import _scan

API = "/api/v1"


@pytest.fixture()
def scan_id(client, auth):
    _, scan = _scan(client, auth, providers=fixture_provider_payload(["aws", "network", "host"]), name="html-report")
    return scan["id"]


def _html(client, auth, sid, query=""):
    return client.get(f"{API}/scans/{sid}/reports/html{query}", headers=auth)


def _set_report(sid, **values):
    from sqlalchemy import select

    from app.database.session import session_scope
    from app.models.report import ReportRecord
    with session_scope() as db:
        rec = db.scalar(select(ReportRecord).where(ReportRecord.scan_id == sid, ReportRecord.report_type == "html"))
        for k, v in values.items():
            setattr(rec, k, v)
        db.commit()


def test_html_report_downloads_as_attachment_by_default(client, auth, scan_id):
    r = _html(client, auth, scan_id)
    assert r.status_code == 200, r.text
    assert r.headers["content-type"] == "text/html; charset=utf-8"
    assert r.headers["content-disposition"] == 'attachment; filename="cbom-report.html"'
    assert r.headers["x-content-sha256"]
    assert "default-src 'none'" in r.headers["content-security-policy"]


def test_html_report_download_flag_still_supported(client, auth, scan_id):
    assert _html(client, auth, scan_id, "?download=true").headers["content-disposition"] == \
        'attachment; filename="cbom-report.html"'
    inline = _html(client, auth, scan_id, "?download=false")
    assert inline.status_code == 200
    assert "content-disposition" not in inline.headers
    assert inline.content == _html(client, auth, scan_id).content


def test_html_report_content_is_standalone_and_complete(client, auth, scan_id):
    body = _html(client, auth, scan_id).text
    assert body.lstrip().lower().startswith("<!doctype html>")
    assert body.rstrip().lower().endswith("</html>")
    for section in ("Executive summary", "Security findings dashboard", "Detailed findings",
                    "Cryptographic asset inventory", "Post-quantum readiness", "Scan coverage and limitations"):
        assert section in body, section
    assert scan_id in body
    assert "@media print" in body
    # standalone: no external scripts, stylesheets, images or fonts
    assert not re.search(r"""(src|href)\s*=\s*["']?(https?:)?//""", body, re.I)
    assert "<link" not in body.lower()


def test_html_report_contains_no_secrets(client, auth, scan_id):
    body = _html(client, auth, scan_id).text
    assert auth["Authorization"].split()[1] not in body
    assert "-----BEGIN" not in body and "PRIVATE KEY" not in body
    assert '"rule_id"' not in body   # internal detection metadata is stripped


def test_html_report_requires_authentication(client, auth, scan_id):
    assert client.get(f"{API}/scans/{scan_id}/reports/html").status_code == 401
    bad = {"Authorization": "Bearer not-a-token"}
    assert client.get(f"{API}/scans/{scan_id}/reports/html", headers=bad).status_code == 401


@pytest.mark.parametrize("sid", ["00000000-0000-0000-0000-000000000000", "not-a-scan-id"])
def test_html_report_unknown_scan_is_404(client, auth, sid):
    r = _html(client, auth, sid)
    assert r.status_code == 404
    assert r.json()["error"]["code"] == "not_found"


def test_html_report_other_organization_is_404(client, auth, scan_id):
    # existing tenant-isolation policy: another tenant's scan is indistinguishable from a missing one
    other = register(client, email="other@example.org", org="Other Org")
    r = _html(client, other, scan_id)
    assert r.status_code == 404
    assert scan_id not in r.text


def test_html_report_not_ready_while_scan_running(client, auth, scan_id):
    from app.database.session import session_scope
    from app.models.scan import ScanJob
    with session_scope() as db:
        db.get(ScanJob, scan_id).status = "running"
        db.commit()
    r = _html(client, auth, scan_id)
    assert r.status_code == 409
    assert r.json()["error"]["code"] == "conflict"


def test_html_report_missing_record_is_404(client, auth, scan_id):
    from sqlalchemy import delete

    from app.database.session import session_scope
    from app.models.report import ReportRecord
    with session_scope() as db:
        db.execute(delete(ReportRecord).where(ReportRecord.scan_id == scan_id, ReportRecord.report_type == "html"))
        db.commit()
    assert _html(client, auth, scan_id).status_code == 404


def test_html_report_empty_record_is_500(client, auth, scan_id, caplog):
    _set_report(scan_id, content=b"")
    with caplog.at_level("ERROR", logger="qsafe.api.scans"):
        r = _html(client, auth, scan_id)
    assert r.status_code == 500
    assert r.json()["error"]["code"] == "report_generation_failed"
    assert any("empty" in rec.getMessage() for rec in caplog.records)


def test_html_report_failure_is_meaningful_500(client, auth, scan_id, monkeypatch, caplog):
    from app.api.v1 import scans

    def boom(*_a, **_k):
        raise RuntimeError("db password=hunter2 leaked?")
    monkeypatch.setattr(scans, "_report", boom)
    with caplog.at_level("ERROR", logger="qsafe.api.scans"):
        r = _html(client, auth, scan_id)
    assert r.status_code == 500
    err = r.json()["error"]
    assert err["code"] == "report_generation_failed"
    assert "hunter2" not in r.text
    assert any("HTML report retrieval failed" in rec.getMessage() for rec in caplog.records)


def test_html_report_latest_alias(client, auth, scan_id):
    r = _html(client, auth, "latest")
    assert r.status_code == 200
    assert scan_id in r.text


def test_other_report_endpoints_unchanged(client, auth, scan_id):
    s = client.get(f"{API}/scans/{scan_id}/reports/summary", headers=auth)
    assert s.status_code == 200 and s.headers["content-type"] == "application/json"
    assert "content-disposition" not in s.headers
    assert s.json()["scan"]["scan_id"] == scan_id
    assert client.get(f"{API}/scans/{scan_id}/reports/summary?download=true",
                      headers=auth).headers["content-disposition"] == 'attachment; filename="summary.json"'

    c = client.get(f"{API}/scans/{scan_id}/reports/findings.csv", headers=auth)
    assert c.status_code == 200 and c.headers["content-type"] == "text/csv; charset=utf-8"
    assert c.headers["content-disposition"] == 'attachment; filename="cbom-findings.csv"'
    rows = list(csv.DictReader(io.StringIO(c.text)))

    j = client.get(f"{API}/scans/{scan_id}/reports/findings.json", headers=auth)
    assert j.status_code == 200 and "content-disposition" not in j.headers
    assert j.json()["finding_count"] == len(rows)

    for path in ("summary", "findings.csv", "findings.json"):
        assert client.get(f"{API}/scans/{scan_id}/reports/{path}").status_code == 401
