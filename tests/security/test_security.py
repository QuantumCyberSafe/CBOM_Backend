"""Security tests: authentication everywhere, tenant isolation, credential handling, read-only enforcement."""
from __future__ import annotations

import ast
import re
from pathlib import Path

import pytest
from sqlalchemy import select

from tests.conftest import fixture_provider_payload, register

ROOT = Path(__file__).resolve().parents[2]
SECRET = "Sup3r-S3cret-Value-For-Tests-9f8e7d"


def test_every_api_endpoint_requires_authentication(client):
    spec = client.get("/api/v1/openapi.json").json()
    public = {("/api/v1/auth/register", "post"), ("/api/v1/auth/login", "post"),
              ("/api/v1/contact/enquiries", "post"), ("/api/v1/feedback", "post")}
    checked = 0
    for path, ops in spec["paths"].items():
        for method in ops:
            if (path, method) in public:
                continue
            url = re.sub(r"\{[^}]+\}", "00000000-0000-0000-0000-000000000000", path)
            r = client.request(method.upper(), url, json={})
            assert r.status_code == 401, (method, path, r.status_code)
            checked += 1
    assert checked >= 24


def test_invalid_and_tampered_tokens_rejected(client, auth):
    token = auth["Authorization"].split()[1]
    tampered = token[:-2] + ("aa" if not token.endswith("aa") else "bb")
    for t in ("garbage", tampered):
        assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {t}"}).status_code == 401


def test_tenant_isolation(client):
    a = register(client, "a@example.com", "Org A")
    b = register(client, "b@example.com", "Org B")
    cfg = client.post("/api/v1/scans/configurations", headers=a,
                      json={"name": "a", "providers": fixture_provider_payload(["database"])}).json()
    scan = client.post("/api/v1/scans", headers=a, json={"configuration_id": cfg["id"]}).json()
    sid = scan["id"]
    f = client.get(f"/api/v1/scans/{sid}/findings", headers=a).json()["items"][0]["finding_id"]
    for path in (f"/scans/{sid}", f"/scans/{sid}/status", f"/scans/{sid}/assets", f"/scans/{sid}/findings",
                 f"/scans/{sid}/findings/{f}", f"/scans/{sid}/cbom", f"/scans/{sid}/reports/summary",
                 f"/scans/{sid}/reports/html", f"/scans/{sid}/pq-readiness", f"/scans/configurations/{cfg['id']}"):
        assert client.get(f"/api/v1{path}", headers=b).status_code == 404, path
    assert client.post(f"/api/v1/scans/{sid}/cancel", headers=b).status_code == 404
    assert client.post("/api/v1/scans", headers=b, json={"configuration_id": cfg["id"]}).status_code == 404
    assert client.get("/api/v1/scans", headers=b).json()["total"] == 0


def test_viewer_cannot_modify(client, auth):
    r = client.post("/api/v1/users", headers=auth, json={"email": "v@example.com", "password": "Viewer-Passw0rd-123",
                                                         "role": "viewer"})
    assert r.status_code == 201
    tok = client.post("/api/v1/auth/login", json={"email": "v@example.com", "password": "Viewer-Passw0rd-123"})
    v = {"Authorization": f"Bearer {tok.json()['access_token']}"}
    assert client.post("/api/v1/scans/configurations", headers=v,
                       json={"name": "x", "providers": fixture_provider_payload(["database"])}).status_code == 403
    assert client.get("/api/v1/users", headers=v).status_code == 403


def _aws_with_secret():
    return {"provider": "aws", "label": "aws-prod", "auth_method": "access_keys",
            "settings": {"regions": ["us-east-1"]},
            "credentials": {"access_key_id": "AKIAIOSFODNN7EXAMPLE", "secret_access_key": SECRET}}


def test_credentials_encrypted_at_rest_and_never_returned(client, auth):
    r = client.post("/api/v1/scans/configurations", headers=auth, json={"name": "c", "providers": [_aws_with_secret()]})
    assert r.status_code == 201
    body = r.text
    assert SECRET not in body and "AKIAIOSFODNN7EXAMPLE" not in body
    p = r.json()["providers"][0]
    assert p["credentials_configured"] is True and p["credential_identifiers"]["access_key_id"] == "AKIA…MPLE"
    assert SECRET not in client.get(f"/api/v1/scans/configurations/{r.json()['id']}", headers=auth).text
    from app.database.session import get_sessionmaker
    from app.models.configuration import CredentialReference, ProviderConfiguration
    with get_sessionmaker()() as db:
        ref = db.scalars(select(CredentialReference)).one()
        assert SECRET.encode() not in ref.encrypted_bundle
        assert SECRET not in str(db.scalars(select(ProviderConfiguration)).one().settings)


def test_validation_errors_never_echo_submitted_secrets(client, auth):
    bad = _aws_with_secret()
    bad["settings"]["regions"] = "not-a-list"
    r = client.post("/api/v1/scans/configurations", headers=auth, json={"name": "c", "providers": [bad]})
    assert r.status_code == 422 and SECRET not in r.text
    r2 = client.post("/api/v1/scans/validate-credentials", headers=auth, json={"provider_config": _aws_with_secret()})
    assert SECRET not in r2.text


def test_fixture_providers_blocked_when_disabled(client, auth, settings, monkeypatch):
    monkeypatch.setattr(settings, "enable_fixture_providers", False)
    r = client.post("/api/v1/scans/configurations", headers=auth,
                    json={"name": "x", "providers": fixture_provider_payload(["database"])})
    assert r.status_code == 403


def test_error_responses_do_not_leak_internals(client, auth):
    r = client.get("/api/v1/scans/does-not-exist", headers=auth)
    assert r.status_code == 404 and set(r.json()["error"]) == {"code", "message", "details", "request_id"}
    assert "Traceback" not in r.text and "sqlalchemy" not in r.text.lower()
    assert "x-request-id" in r.headers and "server" not in {k.lower() for k in r.headers if k.lower() == "server"}


def test_rate_limiting(settings):
    from fastapi.testclient import TestClient
    from app.main import create_app
    settings.rate_limit_enabled = True
    settings.rate_limit_auth_per_minute = 3
    with TestClient(create_app(settings)) as c:
        codes = [c.post("/api/v1/auth/login", json={"email": "x@example.com", "password": "wrong"}).status_code
                 for _ in range(5)]
    assert codes[:3] == [401, 401, 401] and codes[3:] == [429, 429]


# --------------------------------------------------------- read-only guarantees --
MUTATING = re.compile(r"^(create|update|delete|put|post|set|modify|rotate|enable|disable|schedule|import|"
                      r"tag|untag|purge|restore|recover|begin_create|begin_update|begin_delete|replace|patch|"
                      r"attach|detach|cancel_key_deletion|revoke|disable_key|encrypt|decrypt|sign|generate|"
                      r"get_secret|get_parameter|export|backup)", re.I)
ALLOWED_CALL_NAMES = {"replace", "update", "setdefault", "set",
                      "create_default_context", "create_connection"}  # ssl/socket (TLS probes)   # exact str/dict builtins; SDK verbs are longer


def _sdk_calls(path: Path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            yield node.func.attr, node.lineno


@pytest.mark.parametrize("collector", sorted((ROOT / "app" / "scanners").glob("*/collector.py")),
                         ids=lambda p: p.parent.name)
def test_collectors_contain_no_mutating_sdk_calls(collector):
    bad = [(n, ln) for n, ln in _sdk_calls(collector) if MUTATING.match(n) and n not in ALLOWED_CALL_NAMES
           and not n.startswith(("settimeout", "set_ciphers", "set_missing_host_key_policy", "set_ecdh"))]
    assert bad == [], f"possible mutating / secret-reading call in {collector.name}: {bad}"


def test_snowflake_and_database_sql_allow_lists_reject_writes():
    from app.scanners.database.collector import ReadOnlyViolation as DbRO, _read_only_execute as db_exec
    from app.scanners.snowflake.collector import ReadOnlyViolation as SfRO, _read_only_execute as sf_exec

    class Cur:
        def execute(self, sql):
            raise AssertionError("must not execute")
    for sql in ("DROP TABLE x", "ALTER ACCOUNT SET X=1", "SELECT * FROM customers", "SHOW PARAMETERS IN ACCOUNT; DROP x"):
        with pytest.raises(SfRO):
            sf_exec(Cur(), sql)
    for sql in ("UPDATE pg_settings SET x=1", "SELECT * FROM users", "SET GLOBAL require_secure_transport=OFF"):
        with pytest.raises(DbRO):
            db_exec(Cur(), sql)


def test_kubernetes_never_requests_secret_data():
    src = (ROOT / "app/scanners/kubernetes/collector.py").read_text(encoding="utf-8")
    assert "PartialObjectMetadataList" in src
    assert "read_namespaced_secret" not in src and "tls.key" not in src.replace("including ``tls.key``", "")


def test_fixture_scan_records_only_read_verbs():
    from pydantic import TypeAdapter
    from app.scanners.base import CollectionContext
    from app.scanners.fakes import READ_VERB_PREFIXES, FixtureFactory, load_fixture
    from app.scanners.registry import get_collector_class
    from app.schemas.enums import Provider
    from app.schemas.providers import ProviderConfigIn, split_credentials
    from tests.conftest import FIXTURE_PROVIDERS
    for label, prov, s in FIXTURE_PROVIDERS:
        if prov not in ("azure", "aws", "gcp", "kubernetes"):
            continue
        cfg = TypeAdapter(ProviderConfigIn).validate_python({"provider": prov, "auth_method": "fixture", "settings": s})
        st, _, _ = split_credentials(cfg)
        factory = FixtureFactory(load_fixture(prov, None))
        cls = get_collector_class(prov)
        cls(settings=st, credentials={}, auth_method="fixture", client_factory=factory).run(
            CollectionContext(provider=Provider(prov), collector_name=cls.collector_name))
        verbs = {c.split(".")[-1] for c in factory.calls}
        assert verbs, prov
        assert all(v.lower().startswith(READ_VERB_PREFIXES) for v in verbs), (prov, verbs)


def test_security_headers_and_hsts(client):
    r = client.get("/health")
    assert r.headers["X-Content-Type-Options"] == "nosniff" and "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]
    assert "Strict-Transport-Security" not in r.headers                  # plain http
    from fastapi.testclient import TestClient
    https = TestClient(client.app, base_url="https://testserver")
    assert "max-age=" in https.get("/health").headers["Strict-Transport-Security"]
    assert "cdn.jsdelivr.net" in client.get("/docs").headers["Content-Security-Policy"]
