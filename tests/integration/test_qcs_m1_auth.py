"""QuantumCyberSafe M1: authentication, authorisation and tenant-aware tokens (POST /auth/login, POST /auth/register).

Complements the existing coverage (contract snapshot: register ok/duplicate/short password/extra field, login ok/bad
password/unknown/deactivated; security suite: tampered tokens, viewer mutations, login rate limit).
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import jwt
from sqlalchemy import select

from app.core.security import create_access_token, hash_password, verify_password
from app.database.session import get_sessionmaker
from app.models.user import AuditLog, Tenant, User
from tests.conftest import register

PW = "Sup3r-Secret-Passw0rd!"
LOGIN = "/api/v1/auth/login"
REGISTER = "/api/v1/auth/register"


def _user(email: str) -> User:
    with get_sessionmaker()() as db:
        return db.scalars(select(User).where(User.email == email)).one()


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _forge(settings, **claims) -> str:
    now = datetime.now(timezone.utc)
    payload = {"iat": now, "exp": now + timedelta(minutes=5), "typ": "access", **claims}
    return jwt.encode(payload, settings.jwt_secret_key.get_secret_value(), algorithm=settings.jwt_algorithm)


# ------------------------------------------------------------------ responses --
def test_login_returns_token_and_user(client, auth, settings):
    r = client.post(LOGIN, json={"email": "admin@example.com", "password": PW})
    assert r.status_code == 200
    body = r.json()
    assert body["token_type"] == "bearer" and body["expires_in"] == settings.access_token_minutes * 60
    me = client.get("/api/v1/auth/me", headers=_bearer(body["access_token"])).json()
    assert body["user"] == me                                   # same shape and values as /auth/me
    assert body["user"]["role"] == "admin" and body["user"]["is_active"] is True
    assert "password" not in r.text and "scrypt" not in r.text


def test_register_returns_user_and_creates_tenant_admin(client):
    r = client.post(REGISTER, json={"organization": "Acme Ltd", "email": "Founder@Acme.example", "password": PW,
                                    "full_name": "Ada Founder"})
    assert r.status_code == 201
    user = r.json()["user"]
    assert user["email"] == "founder@acme.example" and user["role"] == "admin" and user["full_name"] == "Ada Founder"
    with get_sessionmaker()() as db:
        assert db.get(Tenant, user["tenant_id"]).name == "Acme Ltd"
        assert db.scalars(select(AuditLog.action).where(AuditLog.tenant_id == user["tenant_id"])).all() == \
            ["tenant.register"]


# ------------------------------------------------------------------ passwords --
def test_passwords_are_salted_scrypt_hashes(client):
    register(client, email="a@one.example", org="One")
    register(client, email="b@two.example", org="Two")              # same password, different user
    a, b = _user("a@one.example").password_hash, _user("b@two.example").password_hash
    assert a.startswith("scrypt$") and b.startswith("scrypt$")
    assert PW not in a and a != b                                    # per-user random salt
    assert verify_password(PW, a) and not verify_password(PW + "x", a)
    assert not verify_password(PW, "md5$abc") and not verify_password(PW, "garbage")
    assert hash_password(PW) != hash_password(PW)


def test_email_is_case_insensitive_for_login_and_duplicates(client, auth):
    assert client.post(LOGIN, json={"email": "ADMIN@Example.COM", "password": PW}).status_code == 200
    r = client.post(REGISTER, json={"organization": "Other", "email": "Admin@EXAMPLE.com", "password": PW})
    assert r.status_code == 409


# --------------------------------------------------------------------- tokens --
def test_expired_token_is_rejected(client, auth, settings):
    u = _user("admin@example.com")
    past = datetime.now(timezone.utc) - timedelta(hours=2)
    token = jwt.encode({"sub": u.id, "tid": u.tenant_id, "role": u.role, "typ": "access", "iat": past,
                        "exp": past + timedelta(minutes=60)},
                       settings.jwt_secret_key.get_secret_value(), algorithm=settings.jwt_algorithm)
    r = client.get("/api/v1/auth/me", headers=_bearer(token))
    assert r.status_code == 401 and "expired" in r.json()["error"]["message"].lower()


def test_token_lifetime_follows_setting(client, settings):
    settings.access_token_minutes = 5
    token, expires_in = create_access_token(user_id="u", tenant_id="t", role="viewer")
    claims = jwt.decode(token, settings.jwt_secret_key.get_secret_value(), algorithms=[settings.jwt_algorithm])
    assert expires_in == 300 and claims["exp"] - claims["iat"] == 300


def test_token_must_match_users_tenant_and_type(client, auth, settings):
    u = _user("admin@example.com")
    other = client.post(REGISTER, json={"organization": "Other", "email": "o@other.example", "password": PW}).json()
    wrong_tenant = _forge(settings, sub=u.id, tid=other["user"]["tenant_id"], role="admin")
    wrong_type = _forge(settings, sub=u.id, tid=u.tenant_id, role="admin", typ="refresh")
    missing_tid = _forge(settings, sub=u.id, role="admin")
    for token in (wrong_tenant, wrong_type, missing_tid):
        assert client.get("/api/v1/auth/me", headers=_bearer(token)).status_code == 401


def test_role_comes_from_database_not_token(client, auth, settings):
    r = client.post("/api/v1/users", headers=auth, json={"email": "v@example.com", "password": PW, "role": "viewer"})
    assert r.status_code == 201
    viewer = r.json()
    forged_admin = _forge(settings, sub=viewer["id"], tid=viewer["tenant_id"], role="admin")
    assert client.get("/api/v1/users", headers=_bearer(forged_admin)).status_code == 403


def test_deactivated_users_token_stops_working(client, auth):
    r = client.post("/api/v1/users", headers=auth, json={"email": "x@example.com", "password": PW, "role": "analyst"})
    token = client.post(LOGIN, json={"email": "x@example.com", "password": PW}).json()["access_token"]
    assert client.get("/api/v1/auth/me", headers=_bearer(token)).status_code == 200
    assert client.delete(f"/api/v1/users/{r.json()['id']}", headers=auth).status_code == 204
    assert client.get("/api/v1/auth/me", headers=_bearer(token)).status_code == 401


def test_users_are_tenant_isolated(client, auth):
    other = register(client, email="b@other.example", org="Other")
    emails_a = {u["email"] for u in client.get("/api/v1/users", headers=auth).json()}
    emails_b = {u["email"] for u in client.get("/api/v1/users", headers=other).json()}
    assert emails_a == {"admin@example.com"} and emails_b == {"b@other.example"}


# --------------------------------------------------------------- registration --
def test_registration_can_be_disabled(client, settings):
    settings.allow_self_registration = False
    r = client.post(REGISTER, json={"organization": "Nope", "email": "n@nope.example", "password": PW})
    assert r.status_code == 403
    with get_sessionmaker()() as db:
        assert db.scalars(select(Tenant)).all() == [] and db.scalars(select(User)).all() == []


def test_registration_validation_never_echoes_password(client):
    secret = "Leaky-Passw0rd-Value-123"
    cases = [
        {"organization": "Acme", "email": "not-an-email", "password": secret},
        {"organization": "A", "email": "a@acme.example", "password": secret},          # org too short
        {"email": "a@acme.example", "password": secret},                                # org missing
        {"organization": "Acme", "email": "a@acme.example", "password": "short"},       # < 12 chars
        {"organization": "Acme", "email": "a@acme.example", "password": secret, "role": "admin"},  # extra field
    ]
    for body in cases:
        r = client.post(REGISTER, json=body)
        assert r.status_code == 422, body
        assert secret not in r.text and '"short"' not in r.text        # submitted values are never echoed


def test_login_validation(client):
    assert client.post(LOGIN, json={"email": "a@acme.example"}).status_code == 422
    assert client.post(LOGIN, json={"email": "nope", "password": "x"}).status_code == 422
    assert client.post(LOGIN, json={"email": "a@acme.example", "password": "x" * 257}).status_code == 422


# ---------------------------------------------------------------------- audit --
def test_failed_logins_are_audited_without_secrets(client, auth):
    u = _user("admin@example.com")
    wrong = client.post(LOGIN, json={"email": "admin@example.com", "password": "Wrong-Passw0rd-999"})
    unknown = client.post(LOGIN, json={"email": "ghost@example.com", "password": "Wrong-Passw0rd-999"})
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json()["error"]["message"] == unknown.json()["error"]["message"]   # no account enumeration
    with get_sessionmaker()() as db:
        rows = db.scalars(select(AuditLog).where(AuditLog.action == "auth.login_failed")).all()
    assert len(rows) == 1                                   # unknown emails are not recorded
    assert rows[0].user_id == u.id and rows[0].tenant_id == u.tenant_id
    assert rows[0].details == {"reason": "invalid_credentials"}
    assert "Wrong-Passw0rd-999" not in str(rows[0].details)


def test_login_of_deactivated_user_is_audited_as_inactive(client, auth):
    r = client.post("/api/v1/users", headers=auth, json={"email": "gone@example.com", "password": PW})
    client.delete(f"/api/v1/users/{r.json()['id']}", headers=auth)
    assert client.post(LOGIN, json={"email": "gone@example.com", "password": PW}).status_code == 401
    logs = client.get("/api/v1/audit-logs?action=auth.login_failed", headers=auth).json()["items"]
    assert [(i["user_email"], i["details"]) for i in logs] == [("gone@example.com", {"reason": "inactive"})]


def test_registration_is_rate_limited_per_ip(settings):
    from fastapi.testclient import TestClient

    from app.main import create_app
    settings.rate_limit_enabled = True
    settings.rate_limit_auth_per_minute = 2
    with TestClient(create_app(settings)) as c:
        codes = [c.post(REGISTER, json={"organization": "Acme", "email": "bad"}).status_code for _ in range(4)]
    assert codes == [422, 422, 429, 429]
