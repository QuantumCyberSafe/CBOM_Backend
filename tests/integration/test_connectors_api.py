"""/api/v1/connectors: CRUD + test over the existing scan configurations. Offline; provider SDKs are never called."""
from __future__ import annotations

from sqlalchemy import select

from app.database.session import get_sessionmaker
from app.models.configuration import CredentialReference, ProviderConfiguration
from app.models.user import AuditLog
from tests.conftest import register

C = "/api/v1/connectors"
PW = "Sup3r-Secret-Passw0rd!"
SECRET = "Sup3r-S3cret-Value-For-Connector-Tests-1a2b"


def _aws(label="aws-prod", secret=SECRET, **extra):
    return {"provider": "aws", "label": label, "auth_method": "access_keys", "settings": {"regions": ["us-east-1"]},
            "credentials": {"access_key_id": "AKIAIOSFODNN7EXAMPLE", "secret_access_key": secret}, **extra}


def _fixture(provider="azure", label="azure"):
    from tests.conftest import fixture_provider_payload
    return next(p for p in fixture_provider_payload() if p["label"] == label and p["provider"] == provider)


def _viewer(client, auth):
    client.post("/api/v1/users", headers=auth, json={"email": "v@example.com", "password": PW, "role": "viewer"})
    tok = client.post("/api/v1/auth/login", json={"email": "v@example.com", "password": PW}).json()["access_token"]
    return {"Authorization": f"Bearer {tok}"}


def _refs():
    with get_sessionmaker()() as db:
        return db.scalars(select(CredentialReference)).all()


def test_create_list_get_never_expose_secrets(client, auth):
    r = client.post(C, headers=auth, json=_aws())
    assert r.status_code == 201, r.text
    c = r.json()
    assert SECRET not in r.text and "AKIAIOSFODNN7EXAMPLE" not in r.text
    assert c["provider"] == "aws" and c["credentials_configured"] is True and c["status"] == "not_connected"
    assert c["credential_identifiers"]["access_key_id"] == "AKIA…MPLE"
    assert c["configuration_name"] == "QuantumCyberSafe connectors"
    listed = client.get(C, headers=auth)
    assert listed.status_code == 200 and SECRET not in listed.text
    assert [i["id"] for i in listed.json()["items"]] == [c["id"]] and listed.json()["total"] == 1
    # the row is the same one the existing configuration API shows (UI-managed configuration)
    cfg = client.get(f"/api/v1/scans/configurations/{c['configuration_id']}", headers=auth).json()
    assert cfg["options"] == {"managed_by": "qsafe-ui"} and [p["id"] for p in cfg["providers"]] == [c["id"]]
    ref = _refs()[0]
    assert SECRET.encode() not in ref.encrypted_bundle                       # encrypted at rest


def test_second_connector_reuses_managed_configuration_and_explicit_configuration(client, auth):
    a = client.post(C, headers=auth, json=_aws("a")).json()
    b = client.post(C, headers=auth, json=_aws("b")).json()
    assert a["configuration_id"] == b["configuration_id"]
    own = client.post("/api/v1/scans/configurations", headers=auth, json={"name": "own", "providers": [_fixture()]}).json()
    c = client.post(f"{C}?configuration_id={own['id']}", headers=auth, json=_aws("c")).json()
    assert c["configuration_id"] == own["id"]
    assert client.get(f"{C}?provider=aws", headers=auth).json()["total"] == 3
    assert client.get(f"{C}?provider=gcp", headers=auth).json()["total"] == 0


def test_duplicate_label_and_validation_errors(client, auth):
    assert client.post(C, headers=auth, json=_aws("dup")).status_code == 201
    assert client.post(C, headers=auth, json=_aws("dup")).status_code == 409
    bad = [{"provider": "nope", "label": "x"}, {**_aws(), "unexpected": 1}, _aws(keep_credentials=True)]
    for body in bad:
        r = client.post(C, headers=auth, json=body)
        assert r.status_code == 422, body
        assert SECRET not in r.text
    nocreds = {k: v for k, v in _aws("x").items() if k != "credentials"}
    assert client.post(C, headers=auth, json=nocreds).status_code == 422
    assert client.post(f"{C}?configuration_id=00000000-0000-0000-0000-000000000000", headers=auth,
                       json=_aws("y")).status_code == 404


def test_update_in_place_keep_and_replace_credentials(client, auth):
    c = client.post(C, headers=auth, json=_aws()).json()
    old_ref = _refs()[0].id
    keep = {**{k: v for k, v in _aws().items() if k != "credentials"}, "keep_credentials": True, "enabled": False}
    r = client.put(f"{C}/{c['id']}", headers=auth, json=keep)
    assert r.status_code == 200 and r.json()["id"] == c["id"] and r.json()["enabled"] is False
    assert r.json()["status"] == "disabled" and [x.id for x in _refs()] == [old_ref]
    r = client.put(f"{C}/{c['id']}", headers=auth, json=_aws(secret="An0ther-Secret-Value-xyz-123"))
    assert r.status_code == 200 and r.json()["id"] == c["id"]
    refs = _refs()
    assert len(refs) == 1 and refs[0].id != old_ref                          # old reference cleaned up
    assert client.put(f"{C}/{c['id']}", headers=auth, json={**_fixture(), "label": "x"}).status_code == 422
    missing = {k: v for k, v in _aws().items() if k != "credentials"}
    assert client.put(f"{C}/{c['id']}", headers=auth, json=missing).status_code == 422


def test_delete_removes_row_and_credentials_only(client, auth):
    a = client.post(C, headers=auth, json=_aws("a")).json()
    b = client.post(C, headers=auth, json=_aws("b")).json()
    assert client.delete(f"{C}/{a['id']}", headers=auth).status_code == 204
    assert client.delete(f"{C}/{a['id']}", headers=auth).status_code == 404
    assert [i["id"] for i in client.get(C, headers=auth).json()["items"]] == [b["id"]]
    assert len(_refs()) == 1
    with get_sessionmaker()() as db:
        actions = db.scalars(select(AuditLog.action).where(AuditLog.action.startswith("connector."))).all()
    assert sorted(actions) == ["connector.create", "connector.create", "connector.delete"]


def test_test_endpoint_stored_inline_and_generic_failures(client, auth, monkeypatch):
    stored = client.post(C, headers=auth, json=_fixture()).json()
    r = client.post(f"{C}/test", headers=auth, json={"connector_id": stored["id"]})
    assert r.status_code == 200 and r.json()["valid"] is True
    assert client.get(f"{C}", headers=auth).json()["items"][0]["credentials_last_validated_at"] is None  # no secrets
    inline = client.post(f"{C}/test", headers=auth, json={"provider_config": _fixture()})
    assert inline.status_code == 200 and inline.json()["provider"] == "azure"

    class Leaky:                                     # provider boundary: SDK error text contains the secret
        def __init__(self, **_):
            pass

        def validate_credentials(self):
            raise PermissionError(f"AccessDenied for key {SECRET}")
    import app.services.configuration_service as cfgsvc
    monkeypatch.setattr(cfgsvc, "get_collector_class", lambda _p: Leaky)
    r = client.post(f"{C}/test", headers=auth, json={"provider_config": _aws()})
    assert r.status_code == 200 and r.json()["valid"] is False and SECRET not in r.text
    for body in ({}, {"connector_id": stored["id"], "provider_config": _fixture()}):
        assert client.post(f"{C}/test", headers=auth, json=body).status_code == 422
    assert client.post(f"{C}/test", headers=auth, json={"connector_id": "nope"}).status_code == 404


def test_tenant_isolation_and_roles(client, auth):
    c = client.post(C, headers=auth, json=_aws()).json()
    other = register(client, email="b@other.example", org="Other")
    assert client.get(C, headers=other).json()["total"] == 0
    assert client.put(f"{C}/{c['id']}", headers=other, json=_aws()).status_code == 404
    assert client.delete(f"{C}/{c['id']}", headers=other).status_code == 404
    assert client.post(f"{C}/test", headers=other, json={"connector_id": c["id"]}).status_code == 404
    viewer = _viewer(client, auth)
    assert client.get(C, headers=viewer).status_code == 200
    assert client.post(C, headers=viewer, json=_aws("v")).status_code == 403
    assert client.put(f"{C}/{c['id']}", headers=viewer, json=_aws()).status_code == 403
    assert client.delete(f"{C}/{c['id']}", headers=viewer).status_code == 403
    assert client.post(f"{C}/test", headers=viewer, json={"connector_id": c["id"]}).status_code == 403
    assert client.get(C).status_code == 401


def test_connector_status_after_scan(client, auth):
    c = client.post(C, headers=auth, json=_fixture()).json()
    assert client.post("/api/v1/scans", headers=auth, json={"configuration_id": c["configuration_id"]}).status_code \
        == 202
    item = client.get(C, headers=auth).json()["items"][0]
    assert item["status"] in ("connected", "attention") and item["last_run_status"] is not None
    with get_sessionmaker()() as db:
        assert db.get(ProviderConfiguration, c["id"]) is not None
