"""Engine / session management.

PostgreSQL (production, and local development through the SSH tunnel to RDS) is the system of record; SQLite is
only used by tests and offline demos. Connection URLs are never logged with their password.
"""
from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import Settings, get_settings

_engine: Engine | None = None
_SessionLocal: sessionmaker | None = None


def safe_url(url: str) -> str:
    """The URL with its password masked — the only form that may appear in logs or errors."""
    try:
        return make_url(url).render_as_string(hide_password=True)
    except Exception:  # noqa: BLE001 - unparsable URL: reveal nothing
        return "<unparsable database url>"


def engine_options(url: str, settings: Settings | None = None) -> dict[str, Any]:
    """create_engine() keyword arguments for ``url`` (shared by the API, the workers and Alembic)."""
    s = settings or get_settings()
    u = make_url(url)
    if u.get_backend_name() == "sqlite":
        opts: dict[str, Any] = {"connect_args": {"check_same_thread": False}}
        if u.database in (None, "", ":memory:"):
            opts["poolclass"] = StaticPool
        return opts
    connect_args: dict[str, Any] = {}
    if u.get_backend_name() == "postgresql":
        if "sslmode" not in u.query:
            connect_args["sslmode"] = s.db_sslmode
        if s.db_sslrootcert and "sslrootcert" not in u.query:
            connect_args["sslrootcert"] = s.db_sslrootcert
        if "connect_timeout" not in u.query:
            connect_args["connect_timeout"] = s.db_connect_timeout_seconds
        connect_args.setdefault("application_name", "quantumcybersafe-api")
    return {"connect_args": connect_args, "pool_pre_ping": True, "pool_size": s.db_pool_size,
            "max_overflow": s.db_max_overflow, "pool_recycle": s.db_pool_recycle_seconds,
            "pool_timeout": s.db_pool_timeout_seconds}


def _make_engine(url: str, echo: bool = False, settings: Settings | None = None) -> Engine:
    engine = create_engine(url, echo=echo, **engine_options(url, settings))
    if engine.dialect.name == "sqlite":
        @event.listens_for(engine, "connect")
        def _fk_on(dbapi_conn, _):  # enforce FK constraints on SQLite as PostgreSQL does
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            cur.close()
    return engine


def init_engine(url: str | None = None) -> Engine:
    global _engine, _SessionLocal
    s = get_settings()
    if _engine is not None:
        _engine.dispose()   # re-initialisation (tests, worker processes) must not leak pooled connections
    _engine = _make_engine(url or s.DATABASE_URL, s.database_echo, s)
    _SessionLocal = sessionmaker(bind=_engine, autoflush=False, expire_on_commit=False)
    return _engine


def get_engine() -> Engine:
    if _engine is None:
        init_engine()
    return _engine  # type: ignore[return-value]


def get_sessionmaker() -> sessionmaker:
    if _SessionLocal is None:
        init_engine()
    return _SessionLocal  # type: ignore[return-value]


def get_db() -> Iterator[Session]:
    """FastAPI dependency: one session per request, rolled back on error and always closed."""
    db = get_sessionmaker()()
    try:
        yield db
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


@contextmanager
def session_scope() -> Iterator[Session]:
    db = get_sessionmaker()()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def check_database(engine: Engine | None = None) -> dict[str, Any]:
    """Connectivity check: round trip, transaction, server version, database name and TLS state.

    Returns no host, user or URL. Raises on failure (callers decide how to report it).
    """
    eng = engine or get_engine()
    with eng.connect() as conn:
        with conn.begin():
            conn.execute(text("SELECT 1"))
        out: dict[str, Any] = {"dialect": eng.dialect.name}
        if eng.dialect.name == "postgresql":
            row = conn.execute(text("SELECT current_database(), current_setting('server_version'), "
                                    "(SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid())")).one()
            out.update(database=row[0], server_version=row[1], ssl=bool(row[2]))
        else:
            out.update(database=None, server_version=conn.execute(text("select sqlite_version()")).scalar(),
                       ssl=False)
        try:
            out["migration_revision"] = conn.execute(text("SELECT version_num FROM alembic_version")).scalar()
        except Exception:  # noqa: BLE001 - table absent (create_all dev/test databases)
            out["migration_revision"] = None
    return out
