"""Assemble every scan output (PQ readiness, CBOM, summary, findings JSON/CSV, HTML) from engine results.

Shared by the scan runner (persisted to the database) and the offline demo script (written to files).
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from app.cbom.generator import generate_cbom
from app.cbom.validator import validate_cbom
from app.engine.pq_readiness import compute_pq_readiness
from app.reports.exports import findings_csv, findings_json
from app.reports.html import render_html
from app.reports.summary import build_summary
from app.scanners.base import ErrorRecord, ResourceRecord
from app.schemas.asset import NormalizedAsset
from app.schemas.finding import FindingRecord


@dataclass
class ScanOutputs:
    pq: dict[str, Any]
    cbom: dict[str, Any]
    cbom_validation: dict[str, Any]
    summary: dict[str, Any]
    files: dict[str, tuple[str, str, bytes]]   # report_type -> (file_name, content_type, bytes)
    risk_dimensions: dict[str, Any] | None = None
    threat_summary: dict[str, Any] | None = None


def resource_dict(r: ResourceRecord) -> dict[str, Any]:
    return {"provider": r.provider, "resource_type": r.resource_type, "resource_id": r.resource_id, "name": r.name,
            "status": r.status.value, "detail": r.detail, "location": r.location}


def error_dict(e: ErrorRecord) -> dict[str, Any]:
    return {"provider": e.provider, "operation": e.operation, "error_type": e.error_type, "message": e.message,
            "resource_id": e.resource_id, "retryable": e.retryable}


INTERNAL_ATTRIBUTE_KEYS = {"rule_id", "heuristic", "pq_out_of_scope"}


def public_attributes(attrs: dict[str, Any]) -> dict[str, Any]:
    """Drop internal detection metadata (detector ids etc.) before data leaves the backend."""
    return {k: v for k, v in (attrs or {}).items() if k not in INTERNAL_ATTRIBUTE_KEYS}


def asset_public_dict(a: NormalizedAsset) -> dict[str, Any]:
    d = a.model_dump(mode="json", by_alias=True)
    d["location"] = a.location.model_dump(mode="json", by_alias=True)
    d["attributes"] = public_attributes(d.get("attributes") or {})
    return d


def sha256(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def build_outputs(*, scan: dict[str, Any], assets: list[NormalizedAsset], findings: list[FindingRecord],
                  provider_runs: list[dict[str, Any]], resources: list[ResourceRecord], errors: list[ErrorRecord],
                  app_settings: Any, organization: str | None = None,
                  generated_at: datetime | None = None, threat: Any = None) -> ScanOutputs:
    """``threat`` is an :class:`app.engine.threat_detection.ThreatAnalysis` (None = no threat telemetry)."""
    generated_at = generated_at or datetime.now(timezone.utc)
    pq = compute_pq_readiness(assets, resources, min_discovery_pct=app_settings.pq_min_discovery_coverage_pct,
                              min_classification_pct=app_settings.pq_min_classification_coverage_pct)
    cbom = generate_cbom(scan_id=scan["id"], tenant_name=organization, assets=assets, findings=findings,
                         scan_started=scan.get("started_at"), scan_finished=scan.get("finished_at"),
                         scan_status=scan["status"], providers=[p["provider"] for p in provider_runs],
                         data_classification=scan.get("data_classification"))
    v = validate_cbom(cbom)
    cbom_validation = {"valid": v.valid, "validator": v.validator, "errors": v.errors, "spec_version": "1.6"}
    customer_findings = [f.customer_view() for f in findings]
    asset_dicts = [asset_public_dict(a) for a in assets]
    res_dicts = [resource_dict(r) for r in resources]
    err_dicts = [error_dict(e) for e in errors]
    summary = build_summary(scan=scan, assets=asset_dicts, findings=customer_findings, provider_runs=provider_runs,
                            resources=res_dicts, errors=err_dicts, pq=pq, cbom_validation=cbom_validation,
                            generated_at=generated_at)
    files = {
        "cbom": ("cbom.cdx.json", "application/vnd.cyclonedx+json",
                 json.dumps(cbom, indent=2).encode("utf-8")),
        "summary": ("summary.json", "application/json", json.dumps(summary, indent=2, default=str).encode("utf-8")),
        "findings_json": ("cbom-findings.json", "application/json",
                          findings_json(scan, customer_findings, generated_at)),
        "findings_csv": ("cbom-findings.csv", "text/csv; charset=utf-8",
                         findings_csv(customer_findings, data_classification=scan.get("data_classification"))),
        "html": ("cbom-report.html", "text/html; charset=utf-8",
                 render_html(summary=summary, findings=customer_findings, assets=asset_dicts, pq=pq,
                             resources=res_dicts, errors=err_dicts, organization=organization)),
    }
    # ---- enterprise security views (additive; existing outputs above are unchanged) ----
    from app.engine.risk_dimensions import compute_risk_dimensions
    from app.engine.threat_detection import analyze
    from app.reports.security_reports import build_security_reports
    threat = threat if threat is not None else analyze([], [], assets)
    detections = [d.customer_view() for d in threat.detections]
    telemetry = [t.model_dump(mode="json") for t in threat.telemetry]
    threat_summary = json.loads(json.dumps(threat.summary, default=str))
    risk = compute_risk_dimensions(findings=customer_findings, assets=asset_dicts, detections=detections,
                                   threat_summary=threat_summary)
    files.update(build_security_reports(
        scan=scan, generated_at=generated_at, organization=organization, assets=asset_dicts,
        findings=customer_findings, pq=pq, provider_runs=provider_runs, risk=risk, threat_summary=threat_summary,
        detections=detections, telemetry=telemetry))
    return ScanOutputs(pq=pq, cbom=cbom, cbom_validation=cbom_validation, summary=summary, files=files,
                       risk_dimensions=risk, threat_summary=threat_summary)
