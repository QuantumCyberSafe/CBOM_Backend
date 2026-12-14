"""Celery tasks. Only identifiers are passed through the broker — never credentials or results."""
from __future__ import annotations

from app.core.config import get_settings
from app.core.logging import configure_logging
from app.database.session import get_engine
from app.workers.celery_app import celery_app


@celery_app.task(name="qsafe.run_scan")
def run_scan_task(scan_id: str) -> str:
    s = get_settings()
    configure_logging(s.log_level, s.log_json)
    get_engine()   # one pooled engine per worker process, same DATABASE_URL/SSL settings as the API
    from app.services.scan_runner import run_scan
    return run_scan(scan_id)


@celery_app.task(name="qsafe.purge_expired_scans")
def purge_expired_scans_task() -> int:
    s = get_settings()
    get_engine()   # one pooled engine per worker process, same DATABASE_URL/SSL settings as the API
    from app.database.session import get_sessionmaker
    from app.services.retention import purge_expired_scans
    with get_sessionmaker()() as db:
        return purge_expired_scans(db, s.data_retention_days)
