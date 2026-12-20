"""Cloud threat detection, risk dimensions and enterprise security reports of one scan (read-only)."""
from __future__ import annotations

from typing import Annotated, Literal

from fastapi import APIRouter, Path, Query, Response
from sqlalchemy import func, select

from app.api.deps import DB, CurrentUser, Paging, get_scan_for_tenant, paged
from app.core.exceptions import ConflictError, NotFoundError
from app.models.report import ReportRecord
from app.models.scan import ScanJob
from app.models.threat import SecurityEventRecord, ThreatDetectionRecord
from app.reports.security_reports import SECURITY_REPORT_TYPES
from app.scanners.auth import AWS_READ_ONLY_PERMISSIONS, AZURE_READ_ONLY_ROLES, GCP_READ_ONLY_ROLES
from app.schemas.enums import TERMINAL_SCAN_STATUSES
from app.schemas.security import TELEMETRY_SOURCES
from app.services.licensing import get_entitlement, require_feature

router = APIRouter(tags=["cloud-security"])
TERMINAL = {s.value for s in TERMINAL_SCAN_STATUSES}
_ID = r"^[A-Za-z0-9-]+$"
SecurityReportType = Literal["crypto_inventory", "crypto_inventory_csv", "pqc_readiness", "cloud_vulnerability",
                             "threat_detection", "enterprise_json", "enterprise_html"]
assert set(SecurityReportType.__args__) == set(SECURITY_REPORT_TYPES)  # type: ignore[attr-defined]


def _finished(db, scan_id: str, p) -> ScanJob:
    s = get_scan_for_tenant(db, scan_id, p, allow_latest=True)
    if s.status not in TERMINAL:
        raise ConflictError("Results are available when the scan has finished.")
    return s


@router.get("/cloud-security/capabilities",
            summary="Supported threat telemetry sources, authentication methods and read-only permissions")
def capabilities(p: CurrentUser) -> dict:
    return {
        "threat_sources": [{"id": k, "provider": k.split(".")[0], "setting": k.split(".", 1)[1], "name": v}
                           for k, v in TELEMETRY_SOURCES.items()],
        "authentication": {
            "azure": ["service_principal", "managed_identity", "azure_cli", "default"],
            "aws": ["assume_role", "default_chain", "profile", "access_keys"],
            "gcp": ["workload_identity", "service_account", "application_default"],
        },
        "read_only_permissions": {"aws": AWS_READ_ONLY_PERMISSIONS, "azure": AZURE_READ_ONLY_ROLES,
                                  "gcp": GCP_READ_ONLY_ROLES},
        "classifications": ["confirmed_alert", "suspicious_indicator", "configuration_weakness", "telemetry_gap"],
    }


@router.get("/scans/{scan_id}/risk-dimensions",
            summary="Separate risk scores: cryptographic weakness, quantum vulnerability, attack indicators, "
                    "cloud configuration and certificate lifecycle")
def risk_dimensions(scan_id: str, p: CurrentUser, db: DB) -> dict:
    s = _finished(db, scan_id, p)
    summary = s.summary or {}
    if not summary.get("risk_dimensions"):
        raise NotFoundError("Risk dimensions are not available for this scan.")
    threat = dict(summary.get("threat_detection") or {})
    threat.pop("policy", None)
    return {"scan_id": s.id, "scan_status": s.status, **summary["risk_dimensions"], "threat_detection": threat}


@router.get("/scans/{scan_id}/threat-detections", summary="Explainable threat detections of a scan")
def list_detections(scan_id: str, p: CurrentUser, db: DB, pg: Paging,
                    classification: Literal["confirmed_alert", "suspicious_indicator", "configuration_weakness",
                                            "telemetry_gap"] | None = None,
                    severity: Literal["critical", "high", "medium", "low", "informational", "unknown"] | None = None,
                    provider: Annotated[str | None, Query(max_length=20, pattern=r"^[a-z]+$")] = None) -> dict:
    s = _finished(db, scan_id, p)
    q = select(ThreatDetectionRecord).where(ThreatDetectionRecord.scan_id == s.id,
                                            ThreatDetectionRecord.tenant_id == p.tenant_id)
    if classification:
        q = q.where(ThreatDetectionRecord.classification == classification)
    if severity:
        q = q.where(ThreatDetectionRecord.severity == severity)
    if provider:
        q = q.where(ThreatDetectionRecord.provider == provider)
    total = db.scalar(select(func.count()).select_from(q.subquery()))
    rows = db.scalars(q).all()
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4, "unknown": 5}
    rows = sorted(rows, key=lambda r: (order.get(r.severity, 9), r.classification, r.detection_id))
    return paged([r.data for r in rows[pg.offset:pg.offset + pg.page_size]], total, pg)


@router.get("/scans/{scan_id}/threat-detections/{detection_id}", summary="One threat detection with evidence")
def get_detection(scan_id: str, detection_id: Annotated[str, Path(max_length=20, pattern=_ID)], p: CurrentUser,
                  db: DB) -> dict:
    s = _finished(db, scan_id, p)
    r = db.scalar(select(ThreatDetectionRecord).where(ThreatDetectionRecord.scan_id == s.id,
                                                      ThreatDetectionRecord.tenant_id == p.tenant_id,
                                                      ThreatDetectionRecord.detection_id == detection_id))
    if r is None:
        raise NotFoundError("Detection not found.")
    return r.data


@router.get("/scans/{scan_id}/security-events", summary="Normalised security events collected by a scan")
def list_events(scan_id: str, p: CurrentUser, db: DB, pg: Paging,
                source: Annotated[str | None, Query(max_length=40, pattern=r"^[a-z_.]+$")] = None,
                kind: Literal["alert", "finding", "audit", "signin", "posture"] | None = None,
                outcome: Literal["success", "failure", "unknown"] | None = None) -> dict:
    s = _finished(db, scan_id, p)
    q = select(SecurityEventRecord).where(SecurityEventRecord.scan_id == s.id,
                                          SecurityEventRecord.tenant_id == p.tenant_id)
    if source:
        q = q.where(SecurityEventRecord.source == source)
    if kind:
        q = q.where(SecurityEventRecord.kind == kind)
    if outcome:
        q = q.where(SecurityEventRecord.outcome == outcome)
    total = db.scalar(select(func.count()).select_from(q.subquery()))
    rows = db.scalars(q.order_by(SecurityEventRecord.event_time.desc(), SecurityEventRecord.event_id)
                      .offset(pg.offset).limit(pg.page_size)).all()
    return paged([r.data for r in rows], total, pg)


@router.get("/scans/{scan_id}/reports/security/{report_type}", tags=["reports"],
            summary="Enterprise security reports: crypto inventory, PQC readiness, cloud vulnerability, threat "
                    "detection and the combined enterprise report",
            responses={200: {"content": {"application/json": {}, "text/csv": {}, "text/html": {}}}})
def security_report(scan_id: str, report_type: SecurityReportType, p: CurrentUser, db: DB,
                    download: bool = False) -> Response:
    if report_type == "enterprise_html":
        require_feature(get_entitlement(db, p.tenant_id), "html_reports")
    s = _finished(db, scan_id, p)
    rec = db.scalar(select(ReportRecord).where(ReportRecord.scan_id == s.id, ReportRecord.tenant_id == p.tenant_id,
                                               ReportRecord.report_type == report_type))
    if rec is None:
        raise NotFoundError("Report not available for this scan.")
    headers = {"X-Content-SHA256": rec.sha256}
    if download or report_type == "crypto_inventory_csv":
        headers["Content-Disposition"] = f'attachment; filename="{rec.file_name}"'
    return Response(rec.content, media_type=rec.content_type, headers=headers)
