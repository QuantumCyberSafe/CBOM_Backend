"""Report catalogue: metadata of the stored per-scan reports with links to the existing download routes."""
from __future__ import annotations

from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Query
from sqlalchemy import func, select

from app.api.deps import DB, CurrentUser, Paging, get_scan_for_tenant, paged

from app.models.report import ReportRecord
from app.models.scan import ScanJob
from app.services.dashboard_service import utc

router = APIRouter(tags=["reports"])
_PATHS = {"summary": "summary", "findings_json": "findings.json", "findings_csv": "findings.csv", "html": "html",
          **{t: f"security/{t}" for t in ("crypto_inventory", "crypto_inventory_csv", "pqc_readiness",
                                         "cloud_vulnerability", "threat_detection", "enterprise_json",
                                         "enterprise_html")}}


@router.get("/reports", summary="Stored scan reports (metadata and download links), newest first")
def list_reports(p: CurrentUser, db: DB, pg: Paging,
                 scan_id: Annotated[str | None, Query(max_length=64, pattern=r"^[A-Za-z0-9-]+$")] = None,
                 report_type: Literal["summary", "findings_json", "findings_csv", "html", "crypto_inventory",
                                      "crypto_inventory_csv", "pqc_readiness", "cloud_vulnerability",
                                      "threat_detection", "enterprise_json", "enterprise_html"] | None = None,
                 generated_from: datetime | None = None, generated_to: datetime | None = None) -> dict:
    q = select(ReportRecord, ScanJob.name).join(ScanJob, ScanJob.id == ReportRecord.scan_id) \
        .where(ReportRecord.tenant_id == p.tenant_id, ScanJob.tenant_id == p.tenant_id)
    if scan_id:
        q = q.where(ReportRecord.scan_id == get_scan_for_tenant(db, scan_id, p, allow_latest=False).id)
    if report_type:
        q = q.where(ReportRecord.report_type == report_type)
    if generated_from:
        q = q.where(ReportRecord.generated_at >= generated_from)
    if generated_to:
        q = q.where(ReportRecord.generated_at <= generated_to)
    total = db.scalar(select(func.count()).select_from(q.subquery()))
    rows = db.execute(q.order_by(ReportRecord.generated_at.desc(), ReportRecord.id.desc())
                      .offset(pg.offset).limit(pg.page_size)).all()
    return paged([{"id": r.id, "scan_id": r.scan_id, "scan_name": name, "report_type": r.report_type,
                   "file_name": r.file_name, "content_type": r.content_type, "size_bytes": r.size_bytes,
                   "sha256": r.sha256, "generated_at": utc(r.generated_at),
                   "download_url": f"/api/v1/scans/{r.scan_id}/reports/{_PATHS.get(r.report_type, r.report_type)}"}
                  for r, name in rows], total, pg)
