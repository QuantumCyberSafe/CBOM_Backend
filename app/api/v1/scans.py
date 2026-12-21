"""Scan configuration, credential validation, scan execution and scan result endpoints."""
from __future__ import annotations

import logging
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Response, status
from sqlalchemy import Select, case, func, or_, select

from app.api.deps import DB, Admin, Analyst, CurrentUser, Paging, get_scan_for_tenant, paged
from app.core.config import get_settings
from app.core.exceptions import (AppError, ConflictError, NotFoundError, ReportGenerationError, ServiceUnavailableError,
                                 ValidationFailedError)
from app.models.asset import CryptoAsset
from app.models.finding import Finding
from app.models.recommendation import AIRecommendation
from app.models.report import CbomRecord, ReportRecord
from app.models.scan import ProviderRun, ScanJob, ScanStatusHistory
from app.schemas.api import (ConfigurationIn, ConfigurationOut, GenerateRecommendationsIn, ProviderRunOut,
                             RecommendationOut, ScanCreateIn, ScanOut, ScanStatusOut, ValidateCredentialsIn,
                             ValidateCredentialsOut)
from app.schemas.enums import TERMINAL_SCAN_STATUSES, ScanStatus
from app.schemas.finding import FindingOut
from app.schemas.providers import split_credentials
from app.services import configuration_service as cfgsvc
from app.services.audit import audit
from app.services.outputs import public_attributes

log = logging.getLogger("qsafe.api.scans")
router = APIRouter()
TERMINAL = {s.value for s in TERMINAL_SCAN_STATUSES}


# ============================================================ configurations ==
@router.post("/scans/configurations", response_model=ConfigurationOut, status_code=201, tags=["configurations"],
             summary="Create a scan configuration (credentials are encrypted and never returned)")
def create_configuration(body: ConfigurationIn, p: Analyst, db: DB) -> ConfigurationOut:
    c = cfgsvc.create_configuration(db, p.tenant_id, p.user_id, body)
    audit(db, tenant_id=p.tenant_id, user_id=p.user_id, action="configuration.create", target_type="configuration",
          target_id=c.id, details={"providers": [x.provider for x in c.providers]})
    db.commit()
    return cfgsvc.configuration_out(c, db)


@router.get("/scans/configurations", tags=["configurations"], summary="List scan configurations")
def list_configurations(p: CurrentUser, db: DB, pg: Paging) -> dict:
    from app.models.configuration import ScanConfiguration
    q = select(ScanConfiguration).where(ScanConfiguration.tenant_id == p.tenant_id)
    total = db.scalar(select(func.count()).select_from(q.subquery()))
    items = db.scalars(q.order_by(ScanConfiguration.created_at.desc()).offset(pg.offset).limit(pg.page_size))
    return paged([cfgsvc.configuration_out(c, db).model_dump(mode="json") for c in items], total, pg)


@router.get("/scans/configurations/{configuration_id}", response_model=ConfigurationOut, tags=["configurations"])
def get_configuration(configuration_id: str, p: CurrentUser, db: DB) -> ConfigurationOut:
    return cfgsvc.configuration_out(cfgsvc.get_configuration(db, p.tenant_id, configuration_id), db)


@router.put("/scans/configurations/{configuration_id}", response_model=ConfigurationOut, tags=["configurations"],
            summary="Replace a configuration (omitted credentials keep the stored encrypted reference)")
def update_configuration(configuration_id: str, body: ConfigurationIn, p: Analyst, db: DB) -> ConfigurationOut:
    c = cfgsvc.update_configuration(db, p.tenant_id, configuration_id, body)
    audit(db, tenant_id=p.tenant_id, user_id=p.user_id, action="configuration.update", target_type="configuration",
          target_id=c.id)
    db.commit()
    return cfgsvc.configuration_out(c, db)


@router.delete("/scans/configurations/{configuration_id}", status_code=204, tags=["configurations"])
def delete_configuration(configuration_id: str, p: Analyst, db: DB) -> Response:
    cfgsvc.delete_configuration(db, p.tenant_id, configuration_id)
    audit(db, tenant_id=p.tenant_id, user_id=p.user_id, action="configuration.delete", target_type="configuration",
          target_id=configuration_id)
    db.commit()
    return Response(status_code=204)


@router.post("/scans/validate-credentials", response_model=ValidateCredentialsOut, tags=["configurations"],
             summary="Validate provider credentials with read-only calls (no secrets are echoed)")
def validate_credentials(body: ValidateCredentialsIn, p: Analyst, db: DB) -> ValidateCredentialsOut:
    settings = get_settings()
    if body.provider_config is not None:
        cfg = body.provider_config
        cfgsvc._check_allowed(cfg, settings)
        cfgsvc.reject_keep_credentials(cfg)
        s, secrets, _ = split_credentials(cfg)
        result = cfgsvc.validate_provider(cfg.provider, cfg.auth_method, s, secrets, settings)
    elif body.configuration_id and body.provider_config_id:
        result = cfgsvc.validate_stored(db, p.tenant_id, body.configuration_id, body.provider_config_id, settings)
    else:
        raise ValidationFailedError("Provide provider_config, or configuration_id and provider_config_id.")
    audit(db, tenant_id=p.tenant_id, user_id=p.user_id, action="credentials.validate",
          details={"provider": result.provider, "status": result.status})
    db.commit()
    return ValidateCredentialsOut(provider=result.provider, status=result.status, valid=result.valid,
                                  message=result.message, identity=result.identity,
                                  checks=[{"check": c.check, "passed": c.passed, "detail": c.detail}
                                          for c in result.checks])


# ===================================================================== scans ==
def _scan_out(s: ScanJob) -> ScanOut:
    providers = sorted({e.get("provider") for e in (s.configuration_snapshot or {}).get("providers", [])})
    return ScanOut(id=s.id, name=s.name, configuration_id=s.configuration_id, status=s.status, phase=s.phase,
                   progress_pct=s.progress_pct or 0.0, cancel_requested=s.cancel_requested, created_at=s.created_at,
                   started_at=s.started_at, finished_at=s.finished_at, duration_seconds=s.duration_seconds,
                   error_summary=s.error_summary, providers=providers,
                   totals=(s.summary or {}).get("totals") if s.summary else None)


@router.post("/scans", response_model=ScanOut, status_code=status.HTTP_202_ACCEPTED, tags=["scans"],
             summary="Start a read-only scan from a stored configuration or ad-hoc providers")
def create_scan(body: ScanCreateIn, p: Analyst, db: DB) -> ScanOut:
    settings = get_settings()
    if bool(body.configuration_id) == bool(body.providers):
        raise ValidationFailedError("Provide exactly one of configuration_id or providers.")
    if (body.options or {}).get("kind") == "sample" or "data_classification" in (body.options or {}):
        # sample scans are created only by POST /connectors/sample-scan (server-pinned synthetic fixtures)
        raise ValidationFailedError("Sample scans are started from POST /api/v1/connectors/sample-scan.")
    scan = ScanJob(tenant_id=p.tenant_id, created_by=p.user_id, name=body.name, status=ScanStatus.QUEUED.value,
                   options=body.options, phase="queued", progress_pct=0.0)
    db.add(scan)
    db.flush()
    if body.configuration_id:
        c = cfgsvc.get_configuration(db, p.tenant_id, body.configuration_id)
        scan.configuration_id = c.id
        entries = [cfgsvc.snapshot_entry(x) for x in sorted(c.providers, key=lambda x: x.position)]
        scan.name = scan.name or c.name
    else:
        entries = []
        for i, cfg in enumerate(body.providers or []):
            cfgsvc._check_allowed(cfg, settings)
            cfgsvc.reject_keep_credentials(cfg)
            s, secrets, public = split_credentials(cfg)
            ref = cfgsvc.store_credentials(db, p.tenant_id, cfg.provider, cfg.auth_method, secrets, public,
                                           ephemeral=True, scan_job_id=scan.id)
            entries.append({"provider_config_id": None, "provider": cfg.provider, "label": cfg.label or
                            f"{cfg.provider}-{i + 1}", "enabled": cfg.enabled, "auth_method": cfg.auth_method,
                            "settings": s, "credential_ref_id": ref.id if ref else None})
    cfgsvc.ensure_valid_snapshot(entries)
    scan.configuration_snapshot = {"providers": entries}
    db.add(ScanStatusHistory(scan_id=scan.id, status="queued", phase="queued", message="Scan queued"))
    audit(db, tenant_id=p.tenant_id, user_id=p.user_id, action="scan.create", target_type="scan", target_id=scan.id,
          details={"providers": [e["provider"] for e in entries]})
    db.commit()
    return dispatch_and_out(db, scan)


def dispatch_and_out(db, scan: ScanJob) -> ScanOut:
    """Queue a committed scan job and return it (shared with the sample-scan endpoint)."""
    from app.workers.dispatcher import dispatch_scan
    try:
        task_id = dispatch_scan(scan.id)
    except Exception:  # noqa: BLE001
        scan = db.get(ScanJob, scan.id)
        scan.status, scan.phase, scan.error_summary = "failed", "failed", "The scan could not be queued."
        db.add(ScanStatusHistory(scan_id=scan.id, status="failed", phase="failed", message=scan.error_summary))
        db.commit()
        raise ServiceUnavailableError("The scan queue is temporarily unavailable. Please retry.") from None
    db.expire_all()
    scan = db.get(ScanJob, scan.id)
    if task_id and not scan.task_id:
        scan.task_id = task_id[:100]
        db.commit()
    return _scan_out(scan)


def _sample_filter(sample: Annotated[bool, Query(description="true = only SYNTHETIC / DEMO sample scans; "
                                                               "default lists customer scans only")] = False) -> bool:
    """Additive filter as a dependency so it follows the existing parameters in the OpenAPI order."""
    return sample


@router.get("/scans", tags=["scans"], summary="List scans")
def list_scans(p: CurrentUser, db: DB, pg: Paging,
               status_: Annotated[str | None, Query(alias="status")] = None,
               sample: Annotated[bool, Depends(_sample_filter)] = False) -> dict:
    kind = ScanJob.options["kind"].as_string()
    q = select(ScanJob).where(ScanJob.tenant_id == p.tenant_id,
                              kind == "sample" if sample else or_(kind.is_(None), kind != "sample"))
    if status_:
        q = q.where(ScanJob.status == status_)
    total = db.scalar(select(func.count()).select_from(q.subquery()))
    items = db.scalars(q.order_by(ScanJob.created_at.desc(), ScanJob.id.desc())   # total order: stable pages
                      .offset(pg.offset).limit(pg.page_size))
    return paged([_scan_out(s).model_dump(mode="json") for s in items], total, pg)


@router.get("/scans/{scan_id}", response_model=ScanOut, tags=["scans"])
def get_scan(scan_id: str, p: CurrentUser, db: DB) -> ScanOut:
    return _scan_out(get_scan_for_tenant(db, scan_id, p, allow_latest=True))


@router.get("/scans/{scan_id}/status", response_model=ScanStatusOut, tags=["scans"])
def scan_status(scan_id: str, p: CurrentUser, db: DB) -> ScanStatusOut:
    s = get_scan_for_tenant(db, scan_id, p, allow_latest=True)
    runs = db.scalars(select(ProviderRun).where(ProviderRun.scan_id == s.id).order_by(ProviderRun.started_at))
    hist = db.scalars(select(ScanStatusHistory).where(ScanStatusHistory.scan_id == s.id)
                      .order_by(ScanStatusHistory.at))
    return ScanStatusOut(id=s.id, status=s.status, phase=s.phase, progress_pct=s.progress_pct or 0.0,
                         cancel_requested=s.cancel_requested, started_at=s.started_at, finished_at=s.finished_at,
                         duration_seconds=s.duration_seconds,
                         provider_runs=[ProviderRunOut.model_validate(r) for r in runs],
                         history=[{"status": h.status, "phase": h.phase, "message": h.message, "at": h.at}
                                  for h in hist])


@router.post("/scans/{scan_id}/cancel", response_model=ScanOut, tags=["scans"], summary="Request cancellation")
def cancel_scan(scan_id: str, p: Analyst, db: DB) -> ScanOut:
    s = get_scan_for_tenant(db, scan_id, p)
    if s.status in TERMINAL:
        raise ConflictError(f"The scan has already finished ({s.status}).")
    s.cancel_requested = True
    db.add(ScanStatusHistory(scan_id=s.id, status=s.status, phase=s.phase, message="Cancellation requested"))
    audit(db, tenant_id=p.tenant_id, user_id=p.user_id, action="scan.cancel", target_type="scan", target_id=s.id)
    db.commit()
    return _scan_out(s)


@router.delete("/scans/{scan_id}", status_code=status.HTTP_204_NO_CONTENT, tags=["scans"],
               summary="Permanently delete a finished scan and all of its results (admin)")
def delete_scan(scan_id: str, p: Admin, db: DB) -> Response:
    s = get_scan_for_tenant(db, scan_id, p)
    if s.status not in TERMINAL:
        raise ConflictError("Cancel the scan and wait for it to finish before deleting it.")
    from app.services.retention import delete_scan as _delete
    counts = _delete(db, s)
    audit(db, tenant_id=p.tenant_id, user_id=p.user_id, action="scan.delete", target_type="scan", target_id=scan_id,
          details={"rows_deleted": sum(counts.values())})
    db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# ==================================================================== assets ==
_ASSET_OUT_FIELDS = ("asset_id", "asset_type", "asset_name", "algorithm", "algorithm_family", "key_size", "curve",
                     "hash_algorithm", "signature_algorithm", "mode", "cryptographic_purpose", "provider",
                     "affected_layer", "location", "certificate_metadata", "validity_start", "validity_end",
                     "rotation_policy", "encryption_configuration", "protocol", "key_metadata", "occurrences",
                     "exposure", "source_collector", "evidence_status", "evidence_source", "collection_time",
                     "classical_status", "quantum_classification", "nist_quantum_level", "classical_security_bits",
                     "raw_metadata_reference", "observed_values")


def _asset_out(a: CryptoAsset) -> dict[str, Any]:
    d = {k: getattr(a, k) for k in _ASSET_OUT_FIELDS}
    d["attributes"] = public_attributes(a.attributes or {})
    return d


@router.get("/scans/{scan_id}/assets", tags=["assets"], summary="Cryptographic asset inventory")
def list_assets(scan_id: str, p: CurrentUser, db: DB, pg: Paging,
                asset_type: str | None = None, provider: str | None = None, layer: str | None = None,
                quantum_classification: str | None = None, algorithm: str | None = None,
                q: Annotated[str | None, Query(max_length=200)] = None) -> dict:
    s = get_scan_for_tenant(db, scan_id, p, allow_latest=True)
    stmt: Select = select(CryptoAsset).where(CryptoAsset.scan_id == s.id, CryptoAsset.tenant_id == p.tenant_id)
    for col, val in ((CryptoAsset.asset_type, asset_type), (CryptoAsset.provider, provider),
                     (CryptoAsset.affected_layer, layer), (CryptoAsset.quantum_classification, quantum_classification),
                     (CryptoAsset.algorithm, algorithm)):
        if val:
            stmt = stmt.where(col == val)
    if q:
        like = f"%{q}%"
        stmt = stmt.where(or_(CryptoAsset.asset_name.ilike(like), CryptoAsset.algorithm.ilike(like)))
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    # asset_id is unique per scan (uq_asset_scan_asset): a total order, so pages never skip/repeat rows (G-09)
    rows = db.scalars(stmt.order_by(CryptoAsset.asset_type, CryptoAsset.asset_name, CryptoAsset.asset_id)
                      .offset(pg.offset)
                      .limit(pg.page_size))
    return paged([_asset_out(a) for a in rows], total, pg)


@router.get("/scans/{scan_id}/assets/{asset_id}", tags=["assets"])
def get_asset(scan_id: str, asset_id: str, p: CurrentUser, db: DB) -> dict:
    s = get_scan_for_tenant(db, scan_id, p, allow_latest=True)
    a = db.scalar(select(CryptoAsset).where(CryptoAsset.scan_id == s.id, CryptoAsset.asset_id == asset_id,
                                            CryptoAsset.tenant_id == p.tenant_id))
    if a is None:
        raise NotFoundError("Asset not found.")
    return _asset_out(a)


# ================================================================== findings ==
_SEV_ORDER = case({"critical": 5, "high": 4, "medium": 3, "low": 2, "informational": 1}, value=Finding.severity,
                  else_=0)


@router.get("/scans/{scan_id}/findings", tags=["findings"], summary="Security findings (customer view)")
def list_findings(scan_id: str, p: CurrentUser, db: DB, pg: Paging,
                  severity: str | None = None, status_: Annotated[str | None, Query(alias="status")] = None,
                  layer: str | None = None, provider: str | None = None, category: str | None = None,
                  asset_id: str | None = None, q: Annotated[str | None, Query(max_length=200)] = None) -> dict:
    s = get_scan_for_tenant(db, scan_id, p, allow_latest=True)
    stmt: Select = select(Finding).where(Finding.scan_id == s.id, Finding.tenant_id == p.tenant_id)
    for col, val in ((Finding.severity, severity), (Finding.status, status_), (Finding.affected_layer, layer),
                     (Finding.provider, provider), (Finding.category, category), (Finding.asset_id, asset_id)):
        if val:
            stmt = stmt.where(col == val)
    if q:
        like = f"%{q}%"
        stmt = stmt.where(or_(Finding.finding_name.ilike(like), Finding.description.ilike(like),
                              Finding.finding_id.ilike(like)))
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    rows = db.scalars(stmt.order_by(_SEV_ORDER.desc(), Finding.finding_id).offset(pg.offset).limit(pg.page_size))
    return paged([FindingOut.model_validate(f).model_dump(mode="json") for f in rows], total, pg)


@router.get("/scans/{scan_id}/findings/{finding_id}", tags=["findings"])
def get_finding(scan_id: str, finding_id: str, p: CurrentUser, db: DB) -> dict:
    s = get_scan_for_tenant(db, scan_id, p, allow_latest=True)
    f = db.scalar(select(Finding).where(Finding.scan_id == s.id, Finding.finding_id == finding_id,
                                        Finding.tenant_id == p.tenant_id))
    if f is None:
        raise NotFoundError("Finding not found.")
    return FindingOut.model_validate(f).model_dump(mode="json")


# =========================================================== recommendations ==
def _rec_out(r: AIRecommendation) -> RecommendationOut:
    return RecommendationOut(finding_id=r.finding_id, source=r.source, status=r.status, model=r.model,
                             generated_at=r.generated_at, content=r.content or {})


@router.get("/scans/{scan_id}/recommendations", tags=["recommendations"],
            summary="AI / deterministic remediation recommendations (with provenance)")
def list_recommendations(scan_id: str, p: CurrentUser, db: DB, pg: Paging, finding_id: str | None = None) -> dict:
    s = get_scan_for_tenant(db, scan_id, p, allow_latest=True)
    stmt = select(AIRecommendation).where(AIRecommendation.scan_id == s.id, AIRecommendation.tenant_id == p.tenant_id)
    if finding_id:
        stmt = stmt.where(AIRecommendation.finding_id == finding_id)
    total = db.scalar(select(func.count()).select_from(stmt.subquery()))
    rows = db.scalars(stmt.order_by(AIRecommendation.finding_id).offset(pg.offset).limit(pg.page_size))
    return paged([_rec_out(r).model_dump(mode="json") for r in rows], total, pg)


@router.post("/scans/{scan_id}/recommendations/generate", tags=["recommendations"],
             summary="Generate recommendations (AI when configured, deterministic fallback otherwise)")
def generate_recs(scan_id: str, body: GenerateRecommendationsIn, p: Analyst, db: DB) -> dict:
    s = get_scan_for_tenant(db, scan_id, p)
    if s.status not in TERMINAL or s.status == "cancelled":
        raise ConflictError("Recommendations can be generated once the scan has completed.")
    from app.services.recommendation_service import generate_recommendations
    stats = generate_recommendations(db, s, finding_ids=body.finding_ids)
    audit(db, tenant_id=p.tenant_id, user_id=p.user_id, action="recommendations.generate", target_type="scan",
          target_id=s.id, details=stats)
    db.commit()
    return {"scan_id": s.id, "generated": stats}


# ======================================================== CBOM / reports / PQ ==
def _require_finished(s: ScanJob) -> None:
    if s.status not in TERMINAL:
        raise ConflictError("Results are available when the scan has finished.")


@router.get("/scans/{scan_id}/cbom", tags=["cbom"], summary="CycloneDX 1.6 CBOM (cbom.cdx.json)")
def get_cbom(scan_id: str, p: CurrentUser, db: DB, download: bool = False) -> Response:
    s = get_scan_for_tenant(db, scan_id, p, allow_latest=True)
    _require_finished(s)
    rec = db.scalar(select(CbomRecord).where(CbomRecord.scan_id == s.id, CbomRecord.tenant_id == p.tenant_id))
    if rec is None:
        raise NotFoundError("CBOM not available for this scan.")
    import json
    headers = {"X-CBOM-Validation": rec.validation_status, "X-Content-SHA256": rec.sha256}
    if download:
        headers["Content-Disposition"] = 'attachment; filename="cbom.cdx.json"'
    return Response(json.dumps(rec.document, indent=2), media_type="application/vnd.cyclonedx+json", headers=headers)


def _report(db, s: ScanJob, tenant_id: str, rtype: str, download: bool) -> Response:
    _require_finished(s)
    rec = db.scalar(select(ReportRecord).where(ReportRecord.scan_id == s.id, ReportRecord.tenant_id == tenant_id,
                                               ReportRecord.report_type == rtype))
    if rec is None:
        raise NotFoundError("Report not available for this scan.")
    headers = {"X-Content-SHA256": rec.sha256}
    if download or rtype == "findings_csv":
        headers["Content-Disposition"] = f'attachment; filename="{rec.file_name}"'
    return Response(rec.content, media_type=rec.content_type, headers=headers)


@router.get("/scans/{scan_id}/reports/summary", tags=["reports"], summary="summary.json")
def report_summary(scan_id: str, p: CurrentUser, db: DB, download: bool = False) -> Response:
    return _report(db, get_scan_for_tenant(db, scan_id, p, allow_latest=True), p.tenant_id, "summary", download)


@router.get("/scans/{scan_id}/reports/findings.csv", tags=["reports"], summary="cbom-findings.csv")
def report_csv(scan_id: str, p: CurrentUser, db: DB) -> Response:
    return _report(db, get_scan_for_tenant(db, scan_id, p, allow_latest=True), p.tenant_id, "findings_csv", True)


@router.get("/scans/{scan_id}/reports/findings.json", tags=["reports"], summary="Detailed findings JSON")
def report_json(scan_id: str, p: CurrentUser, db: DB, download: bool = False) -> Response:
    return _report(db, get_scan_for_tenant(db, scan_id, p, allow_latest=True), p.tenant_id, "findings_json", download)


@router.get("/scans/{scan_id}/reports/html", tags=["reports"], summary="Standalone cbom-report.html",
            description="Downloads the standalone report as an attachment (cbom-report.html). "
                        "Pass download=false to display it inline instead.",
            responses={200: {"content": {"text/html": {}}}})
def report_html(scan_id: str, p: CurrentUser, db: DB, download: bool = True) -> Response:
    s = get_scan_for_tenant(db, scan_id, p, allow_latest=True)
    try:
        resp = _report(db, s, p.tenant_id, "html", download)
    except AppError:
        raise
    except Exception as exc:  # noqa: BLE001 - logged with type only; never leak internals to the client
        log.error("HTML report retrieval failed", extra={"scan_id": s.id, "error_type": type(exc).__name__})
        raise ReportGenerationError("The HTML report could not be produced for this scan.") from exc
    if not resp.body:
        log.error("stored HTML report is empty", extra={"scan_id": s.id})
        raise ReportGenerationError("The HTML report could not be produced for this scan.")
    return resp


@router.get("/scans/{scan_id}/pq-readiness", tags=["pq-readiness"],
            summary="Post-quantum readiness (discovery coverage, classification coverage, readiness)")
def pq_readiness(scan_id: str, p: CurrentUser, db: DB) -> dict:
    s = get_scan_for_tenant(db, scan_id, p, allow_latest=True)
    _require_finished(s)
    detail = (s.summary or {}).get("pq_readiness_detail")
    if not detail:
        raise NotFoundError("Post-quantum readiness is not available for this scan.")
    return {"scan_id": s.id, "scan_status": s.status, **detail}
