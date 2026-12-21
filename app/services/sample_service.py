"""Connectors "Try Sample Scan": the real scan pipeline over the bundled SYNTHETIC fixtures.

A sample scan is an ordinary ``ScanJob`` so every existing result endpoint (status, assets, findings, CBOM,
reports, recommendations) serves it unchanged. What makes it safe to offer next to live customer scans:

* provider entries are built here, server-side, from :data:`SAMPLE_PROVIDERS` only. Callers choose provider
  names, never settings, fixture names or auth methods, so no file path or credential reaches the collector;
* the snapshot entries carry ``sample_fixture: True``, which only this module sets. The scan runner allows the
  fixture collectors for such entries when ``SAMPLE_SCANS_ENABLED`` is on, even though
  ``ENABLE_FIXTURE_PROVIDERS`` (fixture *connectors*) stays false in production;
* ``options.kind = "sample"`` excludes the scan from every "full scan" view (dashboard, ``latest``, risk,
  compliance, agility, migration, policies, threat intelligence) and from ``GET /scans`` unless asked for;
* every generated output (CBOM, summary, findings JSON/CSV, HTML) is labelled SYNTHETIC / DEMO DATA.
"""
from __future__ import annotations

from typing import Any

from pydantic import TypeAdapter
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.exceptions import PermissionDeniedError, ValidationFailedError
from app.models.scan import ScanJob, ScanStatusHistory
from app.schemas.enums import ScanStatus
from app.schemas.providers import ProviderConfigIn, split_credentials

SAMPLE_KIND = "sample"
DATA_CLASSIFICATION = "synthetic-demo"
SAMPLE_LABEL = "SYNTHETIC / DEMO DATA"
KEEP_SAMPLE_SCANS = 5                      # older sample scans of a tenant are deleted when a new one starts

# provider -> [(label, settings)]. Settings match the identifiers inside samples/fixtures/<provider>/*.json.
SAMPLE_PROVIDERS: dict[str, list[tuple[str, dict[str, Any]]]] = {
    "azure": [("azure-sample", {"subscription_ids": ["00000000-1111-2222-3333-444444444444"]})],
    "aws": [("aws-sample", {"regions": ["us-east-1", "eu-west-1"]}),
            ("aws-sample-threat", {"regions": ["us-east-1"], "components": ["kms"], "fixture_name": "threat",
                                   "threat_sources": ["guardduty", "securityhub", "cloudtrail", "kms_audit"]})],
    "gcp": [("gcp-sample", {"project_ids": ["qsafe-demo-prod", "qsafe-demo-analytics"],
                            "locations": ["global", "us-east1"]})],
    "snowflake": [("snowflake-sample", {"account": "qsafe_demo"})],
}
_PROVIDER_NAMES = {"azure": "Azure", "aws": "AWS", "gcp": "GCP", "snowflake": "Snowflake"}
_ADAPTER = TypeAdapter(ProviderConfigIn)


def is_sample(scan: ScanJob | None) -> bool:
    return scan is not None and (scan.options or {}).get("kind") == SAMPLE_KIND


def sample_entries(providers: list[str]) -> list[dict[str, Any]]:
    """Snapshot entries (same shape as configuration_service.snapshot_entry) for the chosen providers."""
    unknown = sorted(set(providers) - set(SAMPLE_PROVIDERS))
    if unknown or not providers:
        raise ValidationFailedError("Choose one or more sample providers.",
                                    details={"supported": sorted(SAMPLE_PROVIDERS), "unknown": unknown})
    entries = []
    for provider in [p for p in SAMPLE_PROVIDERS if p in set(providers)]:          # stable order
        for label, raw in SAMPLE_PROVIDERS[provider]:
            cfg = _ADAPTER.validate_python({"provider": provider, "label": label, "auth_method": "fixture",
                                            "settings": raw})
            settings, _, _ = split_credentials(cfg)                                 # schema defaults applied
            entries.append({"provider_config_id": None, "provider": provider, "label": label, "enabled": True,
                            "auth_method": "fixture", "settings": settings, "credential_ref_id": None,
                            "sample_fixture": True})
    return entries


def _prune(db: Session, tenant_id: str) -> None:
    from app.services.retention import delete_scan
    old = [s for s in db.scalars(select(ScanJob).where(ScanJob.tenant_id == tenant_id)
                                 .order_by(ScanJob.created_at.desc(), ScanJob.id.desc()))
           if is_sample(s) and s.status in ("completed", "partial", "failed", "cancelled")]
    for s in old[KEEP_SAMPLE_SCANS - 1:]:
        delete_scan(db, s)


def create_sample_scan(db: Session, tenant_id: str, user_id: str, providers: list[str],
                       settings: Settings | None = None) -> ScanJob:
    settings = settings or get_settings()
    if not settings.sample_scans_enabled:
        raise PermissionDeniedError("Sample scans are disabled on this server.")
    entries = sample_entries(providers)
    _prune(db, tenant_id)
    names = ", ".join(_PROVIDER_NAMES[p] for p in SAMPLE_PROVIDERS if p in set(providers))
    scan = ScanJob(tenant_id=tenant_id, created_by=user_id, name=f"[{SAMPLE_LABEL}] Sample scan: {names}",
                   status=ScanStatus.QUEUED.value, phase="queued", progress_pct=0.0,
                   options={"kind": SAMPLE_KIND, "data_classification": DATA_CLASSIFICATION},
                   configuration_snapshot={"providers": entries})
    db.add(scan)
    db.flush()
    db.add(ScanStatusHistory(scan_id=scan.id, status="queued", phase="queued", message="Sample scan queued"))
    return scan
