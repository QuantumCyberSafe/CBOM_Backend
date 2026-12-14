"""CBOM inventory: read-only views over the stored CycloneDX documents (one ``CbomRecord`` per finished scan).

Nothing is regenerated: detail and export return the document persisted by the scan runner, byte-for-byte the same
content as ``GET /scans/{id}/cbom``.
"""
from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from fastapi import Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.exceptions import NotFoundError
from app.models.report import CbomRecord
from app.models.scan import ScanJob
from app.services.dashboard_service import utc

MEDIA_TYPE = "application/vnd.cyclonedx+json"


def _meta(rec: CbomRecord, scan: ScanJob) -> dict[str, Any]:
    doc = rec.document or {}
    return {"id": rec.id, "scan_id": rec.scan_id, "scan_name": scan.name, "scan_status": scan.status,
            "scan_finished_at": utc(scan.finished_at), "serial_number": rec.serial_number,
            "spec_version": rec.spec_version, "validation_status": rec.validation_status,
            "validation_error_count": len(rec.validation_errors or []), "sha256": rec.sha256,
            "generated_at": utc(rec.generated_at), "component_count": len(doc.get("components") or []),
            "vulnerability_count": len(doc.get("vulnerabilities") or []),
            "dependency_count": len(doc.get("dependencies") or [])}


def list_cboms(db: Session, tenant_id: str, *, scan_id: str | None, validation_status: str | None,
               generated_from: datetime | None, generated_to: datetime | None,
               offset: int, limit: int) -> tuple[list[dict[str, Any]], int]:
    q = (select(CbomRecord, ScanJob).join(ScanJob, ScanJob.id == CbomRecord.scan_id)
         .where(CbomRecord.tenant_id == tenant_id, ScanJob.tenant_id == tenant_id))
    if scan_id:
        q = q.where(CbomRecord.scan_id == scan_id)
    if validation_status:
        q = q.where(CbomRecord.validation_status == validation_status)
    if generated_from:
        q = q.where(CbomRecord.generated_at >= generated_from)
    if generated_to:
        q = q.where(CbomRecord.generated_at <= generated_to)
    total = int(db.scalar(select(func.count()).select_from(q.subquery())) or 0)
    rows = db.execute(q.order_by(CbomRecord.generated_at.desc(), CbomRecord.id.desc()).offset(offset).limit(limit))
    return [_meta(r, s) for r, s in rows], total


def get_record(db: Session, tenant_id: str, cbom_id: str) -> tuple[CbomRecord, ScanJob]:
    rec = db.get(CbomRecord, cbom_id)
    if rec is None or rec.tenant_id != tenant_id:
        raise NotFoundError("CBOM not found.")
    return rec, db.get(ScanJob, rec.scan_id)


def record_for_scan(db: Session, tenant_id: str, scan: ScanJob) -> CbomRecord:
    rec = db.scalar(select(CbomRecord).where(CbomRecord.scan_id == scan.id, CbomRecord.tenant_id == tenant_id))
    if rec is None:
        raise NotFoundError("CBOM not available for this scan.")
    return rec


def detail(rec: CbomRecord, scan: ScanJob) -> dict[str, Any]:
    return {**_meta(rec, scan), "validation_errors": list(rec.validation_errors or []), "document": rec.document}


def download(rec: CbomRecord) -> Response:
    """Same body and headers as ``GET /scans/{id}/cbom?download=true``."""
    headers = {"X-CBOM-Validation": rec.validation_status, "X-Content-SHA256": rec.sha256,
               "Content-Disposition": 'attachment; filename="cbom.cdx.json"'}
    return Response(json.dumps(rec.document, indent=2), media_type=MEDIA_TYPE, headers=headers)
