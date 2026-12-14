"""Database configuration, connection/session lifecycle and persistence across sessions, workers and restarts.

Always runs on an isolated SQLite file database. The PostgreSQL-specific parts (TLS, server version) run only when
``QSAFE_PG_TEST_URL`` points at a dedicated test database; production RDS is never touched by the test suite.
"""
from __future__ import annotations

import os
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.database import session as dbs
from app.models.asset import CryptoAsset
from app.models.finding import Finding
from app.models.report import ReportRecord
from app.models.scan import ScanJob
from app.models.user import Tenant
from tests.conftest import fixture_provider_payload, register

ROOT = Path(__file__).resolve().parents[2]
PG_URL = os.environ.get("QSAFE_PG_TEST_URL", "").strip()
PW = "Sup3r-Secret-Passw0rd!"


def _bare(**kw) -> Settings:
    """Settings from explicit values only (no .env file, no DATABASE_URL from the test environment)."""
    saved = os.environ.pop("DATABASE_URL", None)
    try:
        return Settings(_env_file=None, **kw)
    finally:
        if saved is not None:
            os.environ["DATABASE_URL"] = saved


# ============================================================= configuration ==
def test_no_database_credentials_in_source():
    pattern = re.compile(r"postgres(?:ql)?(?:\+\w+)?://[^:/\s\"']+:(?!CHANGE_ME|PASSWORD|pw@|\*)[^@\s\"']+@")
    hits = []
    for path in [*ROOT.glob("app/**/*.py"), *ROOT.glob("migrations/**/*.py"), ROOT / "alembic.ini",
                 ROOT / ".env.example", ROOT / "docker-compose.yml"]:
        if path.is_file() and pattern.search(path.read_text(encoding="utf-8", errors="ignore")):
            hits.append(str(path.relative_to(ROOT)))
    assert hits == []


def test_database_url_sources_and_missing_configuration():
    assert _bare(database_url="postgresql+psycopg://u:p@db:5432/x").DATABASE_URL == "postgresql+psycopg://u:p@db:5432/x"
    parts = _bare(db_host="localhost", db_port=5433, db_user="admin", db_password="p@ss:/w#rd")
    url = make_url(parts.DATABASE_URL)
    assert (url.host, url.port, url.database, url.username, url.password) == \
        ("localhost", 5433, "postgres", "admin", "p@ss:/w#rd")          # special characters are escaped
    with pytest.raises(ValueError, match="not configured") as exc:
        _bare().DATABASE_URL
    assert "p@ss" not in str(exc.value)


def test_postgres_engine_options_require_tls_and_pool_health():
    s = _bare(database_url="x")
    opts = dbs.engine_options("postgresql+psycopg://u:p@localhost:5433/postgres", s)
    assert opts["connect_args"]["sslmode"] == "require"
    assert opts["connect_args"]["connect_timeout"] == 10
    assert opts["pool_pre_ping"] is True and opts["pool_recycle"] == 1800 and opts["pool_size"] == 10
    # an explicit sslmode in the URL wins; verify-full with a CA bundle is supported for EC2
    explicit = dbs.engine_options("postgresql+psycopg://u:p@h/db?sslmode=verify-full", s)
    assert "sslmode" not in explicit["connect_args"]
    ca = dbs.engine_options("postgresql+psycopg://u:p@h/db", _bare(database_url="x", db_sslrootcert="/ca.pem"))
    assert ca["connect_args"]["sslrootcert"] == "/ca.pem"
    assert "connect_args" in dbs.engine_options("sqlite:///x.db", s)


def test_safe_url_masks_password():
    masked = dbs.safe_url("postgresql+psycopg://admin:TopSecret!@db.example:5432/postgres")
    assert "TopSecret" not in masked and "***" in masked and "db.example" in masked
    assert dbs.safe_url("::not a url::") == "<unparsable database url>"


# ================================================== sessions and transactions ==
def test_get_db_rolls_back_and_closes_on_error(app):
    gen = dbs.get_db()
    db = next(gen)
    db.add(Tenant(name="never-committed"))
    db.flush()
    with pytest.raises(RuntimeError):
        gen.throw(RuntimeError("request failed"))
    with Session(dbs.get_engine()) as other:
        assert other.scalar(select(func.count()).select_from(Tenant).where(Tenant.name == "never-committed")) == 0


def test_commit_is_visible_to_a_new_session_and_rollback_is_not(app):
    with dbs.session_scope() as db:
        db.add(Tenant(name="committed-org"))
    with pytest.raises(ValueError), dbs.session_scope() as db:
        db.add(Tenant(name="rolled-back-org"))
        db.flush()
        raise ValueError("boom")
    with Session(dbs.get_engine()) as db:
        names = set(db.scalars(select(Tenant.name)))
    assert "committed-org" in names and "rolled-back-org" not in names


def test_check_database_reports_without_credentials(app):
    info = dbs.check_database()
    assert info["dialect"] == "sqlite" and info["ssl"] is False
    assert not any("Passw" in str(v) for v in info.values())


@pytest.mark.skipif(not PG_URL, reason="set QSAFE_PG_TEST_URL to a dedicated PostgreSQL test database")
def test_check_database_postgresql():
    engine = dbs._make_engine(PG_URL)
    try:
        info = dbs.check_database(engine)
    finally:
        engine.dispose()
    assert info["dialect"] == "postgresql" and info["database"] and info["server_version"]
    if make_url(PG_URL).query.get("sslmode", "require") in ("require", "verify-ca", "verify-full"):
        assert info["ssl"] is True


# ================================================================ health / 503 ==
def test_health_readiness_and_database_outage(client, app, tmp_path, monkeypatch):
    assert client.get("/health").json() == {"status": "ok"}
    assert client.get("/health?db=true").json() == {"status": "ok", "database": "ok"}

    import app.main as main_mod

    def down(*_a, **_k):
        raise RuntimeError("connection to db.internal:5432 failed")
    monkeypatch.setattr(main_mod, "check_database", down)
    r = client.get("/health?db=true")
    assert r.status_code == 503 and r.json() == {"status": "unavailable", "database": "unavailable"}

    # an unreachable database answers 503 database_unavailable, never the driver message (it names the host)
    dead = create_engine(f"sqlite:///{(tmp_path / 'missing-dir' / 'x.db').as_posix()}")

    def broken_db():
        with Session(dead) as s:
            yield s
    app.dependency_overrides[dbs.get_db] = broken_db
    try:
        r = client.post("/api/v1/auth/login", json={"email": "a@example.com", "password": PW})
    finally:
        app.dependency_overrides.clear()
        dead.dispose()
    assert r.status_code == 503 and r.json()["error"]["code"] == "database_unavailable"
    assert "missing-dir" not in r.text and r.headers["Retry-After"] == "5"


# ================================================= persistence across restarts ==
def _counts(db: Session, scan_id: str) -> tuple[int, int, int]:
    return (db.scalar(select(func.count()).select_from(CryptoAsset).where(CryptoAsset.scan_id == scan_id)),
            db.scalar(select(func.count()).select_from(Finding).where(Finding.scan_id == scan_id)),
            db.scalar(select(func.count()).select_from(ReportRecord).where(ReportRecord.scan_id == scan_id)))


def test_data_survives_application_restart(settings, app, client):
    auth = register(client, email="persist@example.com", org="Persist Org")
    cfg = client.post("/api/v1/scans/configurations", headers=auth,
                      json={"name": "cfg", "providers": fixture_provider_payload(["aws", "network"])}).json()
    sid = client.post("/api/v1/scans", headers=auth, json={"configuration_id": cfg["id"]}).json()["id"]
    with Session(dbs.get_engine()) as db:
        before = _counts(db, sid)
    assert all(before), before                                   # assets, findings and reports were stored
    other = register(client, email="other@example.com", org="Other Org")
    client.post("/api/v1/feedback", json={"name": "Grace", "category": "General Platform", "rating": 5,
                                          "comment": "Persisted across restarts."})

    # "restart": drop every pooled connection and build a brand-new application on the same database file
    dbs.get_engine().dispose()
    from app.main import create_app
    with TestClient(create_app(settings)) as c2:
        tok = c2.post("/api/v1/auth/login", json={"email": "persist@example.com", "password": PW})
        assert tok.status_code == 200
        h = {"Authorization": f"Bearer {tok.json()['access_token']}"}
        scans = c2.get("/api/v1/scans", headers=h).json()
        assert [s["id"] for s in scans["items"]] == [sid] and scans["items"][0]["status"] in ("completed", "partial")
        assert c2.get(f"/api/v1/scans/{sid}/assets", headers=h).json()["total"] == before[0]
        assert c2.get(f"/api/v1/scans/{sid}/findings", headers=h).json()["total"] == before[1]
        assert c2.get("/api/v1/reports", headers=h).json()["total"] == before[2]
        assert c2.get("/api/v1/cbom", headers=h).json()["total"] == 1
        assert c2.get("/api/v1/dashboard/overview", headers=h).json()["scan"]["id"] == sid
        # tenant isolation still holds after the restart
        oh = {"Authorization": other["Authorization"]}
        assert c2.get(f"/api/v1/scans/{sid}", headers=oh).status_code == 404
        assert c2.get("/api/v1/scans", headers=oh).json()["total"] == 0
    with Session(dbs.get_engine()) as db:
        assert _counts(db, sid) == before
        from app.models.feedback import CustomerFeedback
        assert db.scalar(select(func.count()).select_from(CustomerFeedback)) == 1


# ================================================================ worker path ==
def test_celery_worker_task_persists_scan_state(settings, app, client, monkeypatch):
    """The Celery task (run in-process, no broker) uses the shared engine and writes the scan outcome."""
    from app.workers import tasks
    queued = []
    monkeypatch.setattr(tasks.run_scan_task, "delay", lambda scan_id: queued.append(scan_id) or type("R", (), {"id": "t1"})())
    settings.job_backend = "celery"
    auth = register(client)
    cfg = client.post("/api/v1/scans/configurations", headers=auth,
                      json={"name": "cfg", "providers": fixture_provider_payload(["aws"])}).json()
    r = client.post("/api/v1/scans", headers=auth, json={"configuration_id": cfg["id"]})
    assert r.status_code == 202
    sid = r.json()["id"]
    assert queued == [sid]
    with Session(dbs.get_engine()) as db:
        assert db.get(ScanJob, sid).status == "queued"
    engine_before = dbs.get_engine()
    tasks.run_scan_task(sid)                                       # what the worker process executes
    assert dbs.get_engine() is engine_before                       # no per-task engine churn
    with Session(dbs.get_engine()) as db:                          # a fresh session sees the committed outcome
        job = db.get(ScanJob, sid)
        assert job.status in ("completed", "partial") and job.finished_at is not None
        assert _counts(db, sid)[0] > 0
    assert client.get(f"/api/v1/scans/{sid}/status", headers=auth).json()["status"] == job.status


# ====================================================================== CLI ==
def test_cli_db_check(app, capsys):
    from app.cli import main
    assert main(["db-check"]) == 0
    out = capsys.readouterr().out
    assert "dialect: sqlite" in out and "tables:" in out and "Passw" not in out
