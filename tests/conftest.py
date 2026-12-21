"""Test configuration: offline only (SQLite, inline jobs, fixture providers). No live credentials are used."""
from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

# Must be set before app settings are first read. Environment variables override any local .env.
os.environ.update({
    "ENVIRONMENT": "test",
    "DATABASE_URL": "sqlite://",
    "JOB_BACKEND": "inline",
    "ENABLE_FIXTURE_PROVIDERS": "true",
    "JWT_SECRET_KEY": "test-only-jwt-secret-key-0123456789abcdef",
    "CREDENTIAL_ENCRYPTION_KEY": Fernet.generate_key().decode(),
    "GROQ_API_KEY": "",
    # never use a developer's real e-mail provider from .env (tests must not send mail)
    "RESEND_API_KEY": "",
    "CONTACT_FROM_EMAIL": "",
    "CONTACT_TO_EMAIL": "",
    "AI_AUTO_GENERATE": "false",
    "RATE_LIMIT_ENABLED": "false",
    "API_DOCS_MODE": "public",
    "LOG_JSON": "false",
    "LOG_LEVEL": "WARNING",
    "MAX_PARALLEL_COLLECTORS": "4",
})

# (label, provider, settings) for every offline fixture provider
FIXTURE_PROVIDERS = [
    ("azure", "azure", {"subscription_ids": ["00000000-1111-2222-3333-444444444444"]}),
    ("aws", "aws", {"regions": ["us-east-1", "eu-west-1"]}),
    ("gcp", "gcp", {"project_ids": ["qsafe-demo-prod", "qsafe-demo-analytics"], "locations": ["global", "us-east1"]}),
    ("snowflake", "snowflake", {"account": "qsafe_demo"}),
    ("network", "network", {"targets": ["10.20.0.10", "10.20.0.11", "10.20.0.12:8443", "10.20.0.20:22", "10.20.0.30"],
                            "tls_ports": [443], "ssh_ports": [22], "exposure": "internal"}),
    ("host", "host", {"host": "bastion-01.internal",
                      "paths": ["/etc/ssl", "/etc/pki", "/etc/ssh", "/etc/nginx", "/etc/postgresql", "/opt/app"]}),
    ("application", "application", {}),
    ("kubernetes", "kubernetes", {"cluster_name": "aks-prod-eastus"}),
    ("database", "database", {"engine": "postgresql", "host": "pg-prod-01.internal.example", "database": "payments",
                              "username": "cbom_reader"}),
    ("database-mysql", "database", {"engine": "mysql", "host": "mysql-legacy-01.internal.example",
                                    "username": "cbom_reader", "fixture_name": "mysql"}),
]


def fixture_provider_payload(only: list[str] | None = None) -> list[dict]:
    return [{"provider": p, "label": label, "auth_method": "fixture", "settings": s}
            for label, p, s in FIXTURE_PROVIDERS if only is None or label in only]


@pytest.fixture()
def settings(tmp_path, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{(tmp_path / 'test.db').as_posix()}")
    from app.core.config import get_settings
    get_settings.cache_clear()
    s = get_settings()
    yield s
    get_settings.cache_clear()


@pytest.fixture()
def app(settings):
    import app.models  # noqa: F401
    from app.database.base import Base
    from app.database.session import get_engine
    from app.main import create_app
    application = create_app(settings)
    Base.metadata.create_all(get_engine())
    yield application
    get_engine().dispose()


@pytest.fixture()
def client(app):
    from fastapi.testclient import TestClient
    with TestClient(app) as c:
        yield c


def register(client, email="admin@example.com", org="Example Org", password="Sup3r-Secret-Passw0rd!"):
    r = client.post("/api/v1/auth/register", json={"organization": org, "email": email, "password": password})
    assert r.status_code == 201, r.text
    return {"Authorization": f"Bearer {r.json()['access_token']}"}


@pytest.fixture()
def auth(client):
    return register(client)
