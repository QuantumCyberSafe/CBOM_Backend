"""Connector management used by the web UI: keeping stored credentials on update, and the audit-log endpoint.

Offline only (SQLite). Credentials are syntactically valid but fake; nothing calls a cloud API.
"""
from __future__ import annotations

from tests.conftest import register

CFG = "/api/v1/scans/configurations"

AWS_KEYS = {"access_key_id": "AKIAFAKEFAKEFAKE1234", "secret_access_key": "fake-secret-not-real-0000000000"}


def _aws(label="aws-prod", *, creds=True, keep=False, enabled=True, auth_method="access_keys", regions=("us-east-1",)):
    p = {"provider": "aws", "label": label, "auth_method": auth_method, "enabled": enabled,
         "settings": {"regions": list(regions)}}
    if creds:
        p["credentials"] = dict(AWS_KEYS)
    if keep:
        p["keep_credentials"] = True
    return p


def _net(label="net"):
    return {"provider": "network", "label": label, "auth_method": "none", "settings": {"targets": ["10.0.0.1"]}}


def _ref_id(cfg_id: str) -> str | None:
    from sqlalchemy.orm import Session

    from app.database.session import get_engine
    from app.models.configuration import ProviderConfiguration
    with Session(get_engine()) as db:
        row = db.query(ProviderConfiguration).filter_by(configuration_id=cfg_id, provider="aws").one()
        return row.credential_ref_id


def test_update_without_secrets_is_rejected_unless_keep_credentials(client, auth):
    cfg = client.post(CFG, headers=auth, json={"name": "c", "providers": [_aws()]}).json()
    r = client.put(f"{CFG}/{cfg['id']}", headers=auth, json={"name": "c", "providers": [_aws(creds=False)]})
    assert r.status_code == 422


def test_keep_credentials_preserves_encrypted_reference(client, auth):
    cfg = client.post(CFG, headers=auth, json={"name": "c", "providers": [_aws()]}).json()
    ref_before = _ref_id(cfg["id"])
    assert ref_before
    body = {"name": "c", "providers": [_aws(creds=False, keep=True, enabled=False, regions=("eu-west-1",)), _net()]}
    r = client.put(f"{CFG}/{cfg['id']}", headers=auth, json=body)
    assert r.status_code == 200, r.text
    aws = next(p for p in r.json()["providers"] if p["provider"] == "aws")
    assert aws["enabled"] is False
    assert aws["settings"]["regions"] == ["eu-west-1"]
    assert aws["credentials_configured"] is True
    assert aws["id"] == cfg["providers"][0]["id"]
    assert _ref_id(cfg["id"]) == ref_before
    assert "fake-secret" not in r.text


def test_keep_credentials_requires_existing_matching_reference(client, auth):
    cfg = client.post(CFG, headers=auth, json={"name": "c", "providers": [_aws()]}).json()
    # unknown label -> nothing stored to keep
    r = client.put(f"{CFG}/{cfg['id']}", headers=auth,
                   json={"name": "c", "providers": [_aws(label="other", creds=False, keep=True)]})
    assert r.status_code == 422
    # stored for access_keys, not for assume_role
    r = client.put(f"{CFG}/{cfg['id']}", headers=auth, json={"name": "c", "providers": [
        {**_aws(creds=False, keep=True, auth_method="assume_role"),
         "settings": {"regions": ["us-east-1"], "role_arn": "arn:aws:iam::123456789012:role/QSafeReadOnly"}}]})
    assert r.status_code == 422


def test_keep_credentials_cannot_be_combined_with_credentials(client, auth):
    cfg = client.post(CFG, headers=auth, json={"name": "c", "providers": [_aws()]}).json()
    r = client.put(f"{CFG}/{cfg['id']}", headers=auth, json={"name": "c", "providers": [_aws(keep=True)]})
    assert r.status_code == 422


def test_keep_credentials_rejected_outside_updates(client, auth):
    assert client.post(CFG, headers=auth, json={"name": "c", "providers": [_aws(creds=False, keep=True)]}
                       ).status_code == 422
    assert client.post("/api/v1/scans", headers=auth, json={"providers": [_aws(creds=False, keep=True)]}
                       ).status_code == 422
    assert client.post("/api/v1/scans/validate-credentials", headers=auth,
                       json={"provider_config": _aws(creds=False, keep=True)}).status_code == 422


def test_audit_logs_are_admin_only_tenant_scoped_and_filterable(client, auth):
    client.post(CFG, headers=auth, json={"name": "c", "providers": [_net()]})
    r = client.get("/api/v1/audit-logs", headers=auth)
    assert r.status_code == 200, r.text
    actions = [i["action"] for i in r.json()["items"]]
    assert actions[0] == "configuration.create"                 # newest first
    assert "tenant.register" in actions
    assert r.json()["items"][0]["user_email"] == "admin@example.com"

    only = client.get("/api/v1/audit-logs", headers=auth, params={"action": "configuration."}).json()
    assert {i["action"] for i in only["items"]} == {"configuration.create"}

    other = register(client, email="other@example.org", org="Other Org")
    assert all(i["action"] != "configuration.create"
               for i in client.get("/api/v1/audit-logs", headers=other).json()["items"])

    viewer = {"email": "viewer@example.com", "password": "Viewer-Passw0rd-123", "role": "viewer"}
    assert client.post("/api/v1/users", headers=auth, json=viewer).status_code == 201
    tok = client.post("/api/v1/auth/login", json={"email": viewer["email"], "password": viewer["password"]}).json()
    assert client.get("/api/v1/audit-logs", headers={"Authorization": f"Bearer {tok['access_token']}"}
                      ).status_code == 403
    assert client.get("/api/v1/audit-logs").status_code == 401
