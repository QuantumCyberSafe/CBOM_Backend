"""Self-service TLS scanner: a single-endpoint read-only network scan run through the normal scan pipeline.

``POST /tls/scan`` creates an ordinary scan job (kind ``tls_scanner``) with one network provider entry, so lifecycle,
licensing, audit, worker dispatch, cancellation and result persistence are exactly those of ``POST /scans``. The
network collector's target policy (resolved + pinned addresses, metadata/link-local always denied) applies; TLS
scanner scans additionally deny private ranges unless ``TLS_SCANNER_ALLOW_PRIVATE_TARGETS`` is set. Results are
read back from the persisted assets and findings.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.exceptions import NotFoundError, RateLimitedError, ValidationFailedError
from app.models.asset import CryptoAsset
from app.models.finding import Finding
from app.models.scan import ScanJob
from app.scanners.network.target_policy import TargetDenied, TargetPolicy
from app.services.dashboard_service import utc

KIND = "tls_scanner"
_TERMINAL = {"completed", "partial", "failed", "cancelled"}


def network_settings(host: str, port: int, settings: Settings) -> dict[str, Any]:
    return {"targets": [host], "tls_ports": [port], "ssh_ports": [], "exposure": "unknown", "enumerate_cipher_suites": True,
            "deny_private_targets": not settings.tls_scanner_allow_private_targets}


def precheck_target(host: str, settings: Settings) -> None:
    """Fail fast (422) for targets the collector would refuse. The collector re-checks at connection time."""
    policy = TargetPolicy.from_settings(settings)
    if not settings.tls_scanner_allow_private_targets:
        import dataclasses
        policy = dataclasses.replace(policy, allow_private=False)
    try:
        policy.resolve(host)
    except TargetDenied as exc:
        raise ValidationFailedError(f"Target not allowed: {exc}", code="target_not_allowed") from None
    except (OSError, UnicodeError):
        raise ValidationFailedError("The host name could not be resolved.", code="target_unresolvable") from None


def enforce_rate_limit(db: Session, tenant_id: str, settings: Settings) -> None:
    since = datetime.now(timezone.utc) - timedelta(minutes=1)
    recent = [s for s in db.scalars(select(ScanJob).where(ScanJob.tenant_id == tenant_id,
                                                          ScanJob.created_at >= since))
              if (s.options or {}).get("kind") == KIND]
    if len(recent) >= settings.tls_scanner_scans_per_minute:
        raise RateLimitedError("Too many TLS scans. Please wait a minute and try again.")


def get_tls_scan(db: Session, tenant_id: str, scan_id: str) -> ScanJob:
    s = db.get(ScanJob, scan_id)
    if s is None or s.tenant_id != tenant_id or (s.options or {}).get("kind") != KIND:
        raise NotFoundError("TLS scan not found.")
    return s


def _cert(a: CryptoAsset) -> dict[str, Any]:
    m = a.certificate_metadata or {}
    attrs = a.attributes or {}
    return {"asset_id": a.asset_id, "subject": m.get("subject"), "issuer": m.get("issuer"),
            "serial_number": m.get("serial_number"), "not_before": m.get("not_before"),
            "not_after": m.get("not_after"), "chain_position": m.get("chain_position"),
            "self_signed": m.get("self_signed"), "san": m.get("subject_alternative_names") or [], "fingerprint_sha256": m.get("fingerprint_sha256"),
            "public_key_algorithm": a.algorithm, "key_size": a.key_size, "curve": a.curve,
            "signature_algorithm": a.signature_algorithm, "classical_status": a.classical_status,
            "quantum_classification": a.quantum_classification, "chain_trusted": attrs.get("chain_trusted"),
            "trust_error": attrs.get("trust_error")}


def results(db: Session, scan: ScanJob) -> dict[str, Any]:
    entry = next(iter((scan.configuration_snapshot or {}).get("providers") or []), {})
    cfg = entry.get("settings") or {}
    out: dict[str, Any] = {
        "id": scan.id, "status": scan.status, "phase": scan.phase, "progress_pct": scan.progress_pct or 0.0,
        "cancel_requested": scan.cancel_requested, "created_at": utc(scan.created_at),
        "started_at": utc(scan.started_at), "finished_at": utc(scan.finished_at), "error_summary": scan.error_summary,
        "target": {"host": (cfg.get("targets") or [None])[0], "port": (cfg.get("tls_ports") or [None])[0]},
        "endpoint": None, "certificates": [], "findings": [], "finding_counts": {}}
    if scan.status not in _TERMINAL:
        return out                                    # queued / running: lifecycle only, no partial results
    assets = list(db.scalars(select(CryptoAsset).where(CryptoAsset.scan_id == scan.id,
                                                       CryptoAsset.tenant_id == scan.tenant_id)
                             .order_by(CryptoAsset.asset_type, CryptoAsset.asset_name, CryptoAsset.asset_id)))
    ep = next((a for a in assets if a.asset_type == "protocol" and (a.protocol or {}).get("name") == "tls"), None)
    if ep is not None:
        pr = ep.protocol or {}
        out["endpoint"] = {"asset_id": ep.asset_id, "name": ep.asset_name,
                           "versions_accepted": pr.get("versions_accepted") or [],
                           "versions_rejected": pr.get("versions_rejected") or [],
                           "versions_not_tested": pr.get("versions_not_tested") or [],
                           "cipher_suites": pr.get("cipher_suites") or [], "key_exchange": pr.get("key_exchange") or [],
                           "classical_status": ep.classical_status,
                           "quantum_classification": ep.quantum_classification}
    out["certificates"] = sorted((_cert(a) for a in assets if a.asset_type == "certificate"),
                                 key=lambda c: (c["chain_position"] is None, c["chain_position"] or 0))
    findings = list(db.scalars(select(Finding).where(Finding.scan_id == scan.id, Finding.tenant_id == scan.tenant_id)
                               .order_by(Finding.finding_id)))
    out["findings"] = [{"finding_id": f.finding_id, "rule_id": f.rule_id, "name": f.finding_name,
                        "category": f.category, "severity": f.severity, "status": f.status, "asset_id": f.asset_id,
                        "description": f.description, "recommendation": f.recommendation} for f in findings]
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    out["finding_counts"] = counts
    return out

