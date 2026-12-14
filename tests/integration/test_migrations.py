"""The Alembic migration chain reproduces the ORM schema exactly (no drift) and downgrades cleanly.

Runs on SQLite always. Runs on PostgreSQL too when ``QSAFE_PG_TEST_URL`` points at a **dedicated, empty** database,
e.g. ``postgresql+psycopg://user:pw@localhost:5432/quantumcybersafe_test``. The test downgrades to ``base``, so it
refuses to touch a database that already contains tables.
"""
from __future__ import annotations

import os
from pathlib import Path

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from sqlalchemy import create_engine, inspect

import app.models  # noqa: F401
from app.database.base import Base

ROOT = Path(__file__).resolve().parents[2]
PG_URL = os.environ.get("QSAFE_PG_TEST_URL", "").strip()


def _cfg(url: str) -> Config:
    cfg = Config(str(ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(ROOT / "migrations"))
    cfg.attributes["database_url"] = url
    return cfg


def _assert_round_trip(url: str) -> None:
    cfg = _cfg(url)
    command.upgrade(cfg, "head")
    engine = create_engine(url)
    try:
        with engine.connect() as conn:
            diff = compare_metadata(MigrationContext.configure(conn, opts={"compare_type": True}), Base.metadata)
        assert diff == [], diff
        assert set(Base.metadata.tables) <= set(inspect(engine).get_table_names())
        command.downgrade(cfg, "base")
        assert set(inspect(engine).get_table_names()) <= {"alembic_version"}
    finally:
        engine.dispose()


def test_upgrade_matches_models_and_downgrades(tmp_path):
    _assert_round_trip(f"sqlite:///{(tmp_path / 'm.db').as_posix()}")


@pytest.mark.skipif(not PG_URL, reason="set QSAFE_PG_TEST_URL to a dedicated empty PostgreSQL database")
def test_upgrade_matches_models_and_downgrades_postgresql():
    engine = create_engine(PG_URL)
    try:
        existing = set(inspect(engine).get_table_names()) - {"alembic_version"}
    finally:
        engine.dispose()
    if existing:
        pytest.fail(f"QSAFE_PG_TEST_URL database is not empty ({len(existing)} tables); refusing to run a downgrade "
                    "against it. Point it at a dedicated test database.")
    _assert_round_trip(PG_URL)
