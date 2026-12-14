"""Celery application (broker/backend = Redis). Workers run: celery -A app.workers.celery_app worker"""
from __future__ import annotations

from celery import Celery
from celery.signals import worker_process_init

from app.core.config import get_settings

_s = get_settings()
celery_app = Celery("qsafe", broker=_s.redis_url, backend=_s.redis_url, include=["app.workers.tasks"])
celery_app.conf.update(
    task_serializer="json", accept_content=["json"], result_serializer="json",
    task_acks_late=True, worker_prefetch_multiplier=1, task_track_started=True,
    task_time_limit=6 * 3600, task_soft_time_limit=6 * 3600 - 60, result_expires=86400,
    worker_hijack_root_logger=False,
    # Retention purge (DATA_RETENTION_DAYS) once a day; requires `celery beat` to be running.
    beat_schedule={"qsafe-retention-purge": {"task": "qsafe.purge_expired_scans", "schedule": 24 * 3600}},
)


@worker_process_init.connect
def _fresh_engine_per_process(**_):
    """Prefork children must not share pooled database connections inherited from the parent process."""
    from app.database import session
    if session._engine is not None:
        session._engine.dispose(close=False)
        session._engine = session._SessionLocal = None
