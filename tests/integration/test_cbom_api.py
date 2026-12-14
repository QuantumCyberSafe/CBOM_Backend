"""/api/v1/cbom: inventory, detail and export of stored CycloneDX documents."""
from __future__ import annotations

import json

from sqlalchemy import select

from app.database.session import get_sessionmaker
from app.models.user import AuditLog
from tests.conftest import register
from tests.integration.test_dashboard import _config, _scan, clock  # noqa: F401
from tests.integration.test_qcs_m3_scans import PW

CB = "/api/v1/cbom"


def _scan_with_cbom(client, auth, only=("azure",)):
    return _scan(client, auth, _config(client, auth, list(only))["id"])


def test_list_detail_and_export_match_the_stored_document(client, auth, clock):
    sid = _scan_with_cbom(client, auth)
    original = client.get(f"/api/v1/scans/{sid}/cbom?download=true", headers=auth)
    lst = client.get(CB, headers=auth)
    assert lst.status_code == 200 and lst.json()["total"] == 1
    item = lst.json()["items"][0]
    doc = json.loads(original.content)
    assert item["scan_id"] == sid and item["spec_version"] == "1.6" and item["validation_status"] == "valid"
    assert item["component_count"] == len(doc["components"]) and item["sha256"] == original.headers["x-content-sha256"]
    assert "document" not in item                                             # list = metadata only

    d = client.get(f"{CB}/{item['id']}", headers=auth)
    assert d.status_code == 200 and d.json()["document"] == doc and d.json()["validation_errors"] == []

    for body in ({"cbom_id": item["id"]}, {"scan_id": sid}, {"scan_id": "latest"}):
        e = client.post(f"{CB}/export", headers=auth, json=body)
        assert e.status_code == 200, body
        assert e.content == original.content                                   # byte-identical to existing route
        assert e.headers["content-type"].startswith("application/vnd.cyclonedx+json")
        assert e.headers["content-disposition"] == 'attachment; filename="cbom.cdx.json"'
        assert e.headers["x-content-sha256"] == original.headers["x-content-sha256"]
    with get_sessionmaker()() as db:
        assert len(db.scalars(select(AuditLog).where(AuditLog.action == "cbom.export")).all()) == 3


def test_empty_filters_and_paging(client, auth, clock):
    assert client.get(CB, headers=auth).json() == {"items": [], "page": 1, "page_size": 50, "total": 0, "pages": 0}
    first, second = _scan_with_cbom(client, auth), _scan_with_cbom(client, auth)
    items = client.get(CB, headers=auth).json()["items"]
    assert [i["scan_id"] for i in items] == [second, first]                   # newest first
    assert [i["scan_id"] for i in client.get(f"{CB}?scan_id={first}", headers=auth).json()["items"]] == [first]
    assert client.get(f"{CB}?validation_status=invalid", headers=auth).json()["total"] == 0
    assert client.get(f"{CB}?generated_from=2999-01-01T00:00:00Z", headers=auth).json()["total"] == 0
    assert client.get(f"{CB}?page_size=1&page=2", headers=auth).json()["items"][0]["scan_id"] == first


def test_validation_and_errors(client, auth, monkeypatch):
    assert client.get(f"{CB}?validation_status=bogus", headers=auth).status_code == 422
    assert client.get(f"{CB}?scan_id=../x", headers=auth).status_code == 422
    assert client.get(f"{CB}/nope", headers=auth).status_code == 404
    for body in ({}, {"cbom_id": "a", "scan_id": "b"}, {"scan_id": "x", "format": "cyclonedx-xml"},
                 {"scan_id": "x", "extra": 1}):
        assert client.post(f"{CB}/export", headers=auth, json=body).status_code == 422, body
    assert client.post(f"{CB}/export", headers=auth, json={"scan_id": "latest"}).status_code == 404
    import app.workers.dispatcher as dispatcher
    monkeypatch.setattr(dispatcher, "dispatch_scan", lambda _sid: None)           # queued: no CBOM yet
    sid = client.post("/api/v1/scans", headers=auth, json={"configuration_id": _config(client, auth, ["azure"])["id"]}
                      ).json()["id"]
    assert client.post(f"{CB}/export", headers=auth, json={"scan_id": sid}).status_code == 409


def test_tenant_isolation_roles_and_auth(client, auth, clock):
    sid = _scan_with_cbom(client, auth)
    cid = client.get(CB, headers=auth).json()["items"][0]["id"]
    other = register(client, email="b@other.example", org="Other")
    assert client.get(CB, headers=other).json()["total"] == 0
    assert client.get(f"{CB}/{cid}", headers=other).status_code == 404
    assert client.post(f"{CB}/export", headers=other, json={"cbom_id": cid}).status_code == 404
    assert client.post(f"{CB}/export", headers=other, json={"scan_id": sid}).status_code == 404
    client.post("/api/v1/users", headers=auth, json={"email": "v@example.com", "password": PW, "role": "viewer"})
    tok = client.post("/api/v1/auth/login", json={"email": "v@example.com", "password": PW}).json()["access_token"]
    viewer = {"Authorization": f"Bearer {tok}"}
    assert client.get(f"{CB}/{cid}", headers=viewer).status_code == 200
    assert client.post(f"{CB}/export", headers=viewer, json={"cbom_id": cid}).status_code == 200
    assert client.get(CB).status_code == 401 and client.post(f"{CB}/export", json={"cbom_id": cid}).status_code == 401


def test_licence_gate_matches_existing_cbom_route(client, auth, settings, clock, monkeypatch):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    sid = _scan_with_cbom(client, auth)
    cid = client.get(CB, headers=auth).json()["items"][0]["id"]
    pem = Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    monkeypatch.setattr(settings, "license_public_key_pem", pem)
    monkeypatch.setattr(settings, "license_enforcement", True)                  # enforced, no licence activated
    expected = client.get(f"/api/v1/scans/{sid}/cbom", headers=auth).status_code
    assert expected in (402, 403)
    assert client.get(f"{CB}/{cid}", headers=auth).status_code == expected
    assert client.post(f"{CB}/export", headers=auth, json={"cbom_id": cid}).status_code == expected
    assert client.get(CB, headers=auth).status_code == 200                      # metadata listing is not an export
