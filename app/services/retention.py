"""Customer data deletion and retention.

* ``delete_scan`` removes a scan and every row derived from it (assets, findings, evidence, AI
  recommendations, CBOM, reports, resources, collection errors, status history, provider runs).
  Rows whose ``scan_id`` FK is ``ON DELETE SET NULL`` (migration plans) are kept and detached.
* ``purge_expired_scans`` applies ``DATA_RETENTION_DAYS`` to finished scans (0 disables purging).
Audit log entries are kept (they contain no scan content) so deletions remain accountable.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

import app.models  # noqa: F401  (register tables)
from app.database.base import Base
from app.models.scan import ScanJob
from app.schemas.enums import TERMINAL_SCAN_STATUSES

_TERMINAL = {s.value for s in TERMINAL_SCAN_STATUSES}


def _keeps_rows(table) -> bool:
    """Tables whose ``scan_id`` FK is ``ON DELETE SET NULL`` (e.g. migration plans) outlive the scan."""
    return any(fk.ondelete == "SET NULL" for fk in table.c.scan_id.foreign_keys)


def _child_tables():
    return [t for name, t in Base.metadata.tables.items()
            if name != "scan_jobs" and "scan_id" in t.c and not _keeps_rows(t)]


def _detached_tables():
    return [t for name, t in Base.metadata.tables.items()
            if name != "scan_jobs" and "scan_id" in t.c and _keeps_rows(t)]


def delete_scan(db: Session, scan: ScanJob) -> dict[str, int]:
    """Delete a scan and all derived data. Explicit deletes (not only FK cascades) so behaviour is identical
    on every database backend."""
    counts: dict[str, int] = {}
    for table in _child_tables():
        n = db.execute(delete(table).where(table.c.scan_id == scan.id)).rowcount or 0
        if n:
            counts[table.name] = n
    for table in _detached_tables():            # same result as the FK rule, on every backend
        db.execute(update(table).where(table.c.scan_id == scan.id).values(scan_id=None))
    db.delete(scan)
    db.flush()
    return counts


def purge_expired_scans(db: Session, retention_days: int, *, now: datetime | None = None) -> int:
    if retention_days <= 0:
        return 0
    cutoff = (now or datetime.now(timezone.utc)) - timedelta(days=retention_days)
    expired = db.scalars(select(ScanJob).where(ScanJob.created_at < cutoff, ScanJob.status.in_(_TERMINAL))).all()
    from app.services.audit import audit
    for scan in expired:
        delete_scan(db, scan)
        audit(db, tenant_id=scan.tenant_id, user_id=None, action="scan.purged_retention", target_type="scan",
              target_id=scan.id, details={"retention_days": retention_days})
    db.commit()
    return len(expired)
