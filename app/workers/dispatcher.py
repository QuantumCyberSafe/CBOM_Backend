"""Dispatch scan jobs to the configured backend (celery | thread | inline)."""
from __future__ import annotations

import threading

from app.core.config import get_settings


def dispatch_scan(scan_id: str) -> str | None:
    backend = get_settings().job_backend
    if backend == "celery":
        from app.workers.tasks import run_scan_task
        return run_scan_task.delay(scan_id).id
    from app.services.scan_runner import run_scan
    if backend == "thread":
        t = threading.Thread(target=run_scan, args=(scan_id,), name=f"scan-{scan_id[:8]}", daemon=True)
        t.start()
        return f"thread:{t.name}"
    run_scan(scan_id)   # inline (tests / CLI)
    return "inline"
