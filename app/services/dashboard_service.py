"""Dashboard (Overview page) and system-status views.

Read-only composition of results that already exist. No new security calculations:

* KPI values, readiness and coverage come from the scan's stored ``summary`` (built by the existing report
  generator at scan time) — the same numbers as ``summary.json`` and the HTML report.
* Severity distribution and the algorithm preview are counts over the scan's persisted findings / assets.
  ``risk_level`` is the highest existing finding severity of the assets in a row (no re-rating).
* Deltas are plain differences between the same KPI in this scan and the previous comparable scan.

Scan selection (approved decision D-1): one scan per view, default = the tenant's latest *full* scan, i.e.
the newest scan with status ``completed`` or ``partial`` that is not an ad-hoc TLS-scanner scan. Results are
never merged across scans. Every query is filtered by tenant.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import __version__
from app.core.exceptions import NotFoundError
from app.models.asset import CryptoAsset
from app.models.configuration import ProviderConfiguration, ScanConfiguration
from app.models.finding import Finding
from app.models.scan import ProviderRun, ScanJob

FULL_SCAN_STATUSES = ("completed", "partial")
EXCLUDED_KINDS = frozenset({"tls_scanner"})     # ad-hoc single-endpoint scans (module M4) are not "full" scans
SEVERITIES = ("critical", "high", "medium", "low", "informational", "unknown")
_SEV_RANK = {s: i for i, s in enumerate(reversed(SEVERITIES))}           # unknown=0 … critical=5
_RISK_FROM_SEVERITY = {"critical": "critical", "high": "high", "medium": "medium", "low": "low",
                       "informational": "low", "unknown": "unknown"}
_CANDIDATE_WINDOW = 200


# ---------------------------------------------------------------- scan selection --
def _is_full(scan: ScanJob) -> bool:
    return scan.status in FULL_SCAN_STATUSES and (scan.options or {}).get("kind") not in EXCLUDED_KINDS


def _full_scans(db: Session, tenant_id: str, *, before: ScanJob | None = None) -> list[ScanJob]:
    stmt = select(ScanJob).where(ScanJob.tenant_id == tenant_id, ScanJob.status.in_(FULL_SCAN_STATUSES))
    if before is not None and before.finished_at is not None:
        stmt = stmt.where(ScanJob.finished_at < before.finished_at)
    stmt = stmt.order_by(ScanJob.finished_at.desc(), ScanJob.created_at.desc(), ScanJob.id.desc())
    return [s for s in db.scalars(stmt.limit(_CANDIDATE_WINDOW)) if _is_full(s) and s is not before]


def latest_full_scan(db: Session, tenant_id: str) -> ScanJob | None:
    scans = _full_scans(db, tenant_id)
    return scans[0] if scans else None


def previous_full_scan(db: Session, scan: ScanJob) -> ScanJob | None:
    """The full scan immediately before ``scan`` in the same total order used for ``latest``."""
    ordered = _full_scans(db, scan.tenant_id)
    ids = [s.id for s in ordered]
    if scan.id in ids:
        i = ids.index(scan.id)
        return ordered[i + 1] if i + 1 < len(ordered) else None
    older = _full_scans(db, scan.tenant_id, before=scan)
    return older[0] if older else None


def resolve_scan(db: Session, tenant_id: str, scan_id: str | None) -> ScanJob | None:
    """``None``/``"latest"`` -> latest full scan (or None). Explicit ID -> that scan of this tenant, else 404.

    An explicit scan that is still running / failed / cancelled is returned as is; callers report its status.
    """
    if scan_id in (None, "", "latest"):
        return latest_full_scan(db, tenant_id)
    scan = db.get(ScanJob, scan_id)
    if scan is None or scan.tenant_id != tenant_id:
        raise NotFoundError("Scan not found.")
    return scan


def utc(dt: datetime | None) -> datetime | None:
    """Timestamps are always returned as timezone-aware UTC (SQLite hands back naive values)."""
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def scan_block(scan: ScanJob | None) -> dict[str, Any] | None:
    if scan is None:
        return None
    return {"id": scan.id, "name": scan.name, "status": scan.status, "started_at": utc(scan.started_at),
            "finished_at": utc(scan.finished_at)}


# ------------------------------------------------------------------- helpers --
def _num(v: Any) -> float | int | None:
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) else None


def _delta(cur: Any, prev: Any, digits: int | None = None) -> float | int | None:
    c, p = _num(cur), _num(prev)
    if c is None or p is None:
        return None
    d = c - p
    return round(d, digits) if digits is not None else d


def _kpi_values(scan: ScanJob | None) -> dict[str, Any]:
    """KPI values read from the stored scan summary (existing calculations, unchanged)."""
    if scan is None or not scan.summary:
        return {}
    s = scan.summary
    totals, dist, pq = s.get("totals", {}), s.get("distribution", {}), s.get("pq_readiness", {})
    by_sev = totals.get("findings_by_severity", {})
    by_qc = dist.get("assets_by_quantum_classification", {})
    total_assets = totals.get("assets")
    return {
        "total_assets": total_assets,
        # the summary's Counter omits zero buckets; with a known asset total, absence means zero
        "quantum_vulnerable_assets": by_qc.get("quantum_vulnerable", 0 if total_assets is not None else None),
        "pq_migration_readiness_pct": pq.get("pq_migration_readiness_pct"),
        "critical_findings": by_sev.get("critical"),
        "high_findings": by_sev.get("high"),
    }


# ----------------------------------------------------------------- sections --
def _readiness(scan: ScanJob, prev: ScanJob | None) -> dict[str, Any]:
    pq = (scan.summary or {}).get("pq_readiness", {})
    prev_pq = (prev.summary or {}).get("pq_readiness", {}) if prev else {}
    return {
        "status": pq.get("status"), "label": pq.get("label"),
        "pq_migration_readiness_pct": pq.get("pq_migration_readiness_pct"),
        "quantum_resistant_share_pct": pq.get("quantum_resistant_share_pct"),
        "classification_coverage_pct": pq.get("classification_coverage_pct"),
        "discovery_coverage_pct": pq.get("discovery_coverage_pct"),
        "delta_pct_points": _delta(pq.get("pq_migration_readiness_pct"),
                                   prev_pq.get("pq_migration_readiness_pct"), 1) if prev else None,
        "reasons": list(pq.get("reasons") or []),
    }


def _severity_distribution(db: Session, scan: ScanJob) -> list[dict[str, Any]]:
    rows = db.execute(select(Finding.severity, func.count(Finding.id), func.count(func.distinct(Finding.asset_id)))
                      .where(Finding.scan_id == scan.id, Finding.tenant_id == scan.tenant_id)
                      .group_by(Finding.severity)).all()
    counts = {sev: (n, assets) for sev, n, assets in rows}
    total = sum(n for n, _ in counts.values())
    return [{"severity": sev, "findings": counts.get(sev, (0, 0))[0],
             "pct": round(100.0 * counts.get(sev, (0, 0))[0] / total, 1) if total else None,
             "assets": counts.get(sev, (0, 0))[1]} for sev in SEVERITIES]


def _algorithm_preview(db: Session, scan: ScanJob, limit: int) -> list[dict[str, Any]]:
    worst: dict[str, str] = {}
    for asset_id, sev in db.execute(select(Finding.asset_id, Finding.severity).where(
            Finding.scan_id == scan.id, Finding.tenant_id == scan.tenant_id, Finding.asset_id.is_not(None))):
        if asset_id not in worst or _SEV_RANK.get(sev, 0) > _SEV_RANK.get(worst[asset_id], 0):
            worst[asset_id] = sev
    groups: dict[tuple, dict[str, Any]] = {}
    group_worst: dict[tuple, str | None] = defaultdict(lambda: None)
    for a in db.scalars(select(CryptoAsset).where(CryptoAsset.scan_id == scan.id,
                                                   CryptoAsset.tenant_id == scan.tenant_id,
                                                   CryptoAsset.algorithm.is_not(None))):
        key = (a.algorithm, a.key_size, a.quantum_classification)
        g = groups.setdefault(key, {"algorithm": a.algorithm, "key_size": a.key_size,
                                    "quantum_classification": a.quantum_classification, "asset_count": 0})
        g["asset_count"] += 1
        sev = worst.get(a.asset_id)
        cur = group_worst[key]
        if sev is not None and (cur is None or _SEV_RANK.get(sev, 0) > _SEV_RANK.get(cur, 0)):
            group_worst[key] = sev
    out = []
    for key, g in groups.items():
        sev = group_worst[key]
        g["max_finding_severity"] = sev
        g["risk_level"] = _RISK_FROM_SEVERITY.get(sev, "unknown") if sev else "none"
        out.append(g)
    out.sort(key=lambda g: (-_SEV_RANK.get(g["max_finding_severity"] or "", -1), -g["asset_count"],
                            str(g["algorithm"]), g["key_size"] or 0, str(g["quantum_classification"])))
    return out[:limit]


def connector_status(db: Session, tenant_id: str) -> dict[str, Any]:
    """Status of every configured provider entry, from its most recent provider run (read-only)."""
    rows = db.execute(select(ProviderConfiguration, ScanConfiguration.name)
                      .join(ScanConfiguration, ScanConfiguration.id == ProviderConfiguration.configuration_id)
                      .where(ProviderConfiguration.tenant_id == tenant_id, ScanConfiguration.tenant_id == tenant_id)
                      .order_by(ScanConfiguration.created_at, ScanConfiguration.id, ProviderConfiguration.position)).all()
    ids = [p.id for p, _ in rows]
    last: dict[str, ProviderRun] = {}
    if ids:
        for run in db.scalars(select(ProviderRun).where(ProviderRun.tenant_id == tenant_id,
                                                        ProviderRun.provider_config_id.in_(ids))
                              .order_by(ProviderRun.finished_at.desc(), ProviderRun.id.desc())):
            last.setdefault(run.provider_config_id, run)
    counts = {"connected": 0, "attention": 0, "not_connected": 0, "disabled": 0}
    items = []
    for p, cfg_name in rows:
        run = last.get(p.id)
        if not p.enabled:
            status = "disabled"
        elif run is None:
            status = "not_connected"
        elif run.status == "success":
            status = "connected"
        else:
            status = "attention"          # partial / failed / cancelled / skipped
        counts[status] += 1
        items.append({"id": p.id, "configuration_id": p.configuration_id, "configuration_name": cfg_name,
                      "provider": p.provider, "label": p.label, "enabled": p.enabled, "status": status,
                      "last_run_status": run.status if run else None,
                      "last_run_finished_at": utc(run.finished_at) if run else None})
    return {"total": len(items), **counts, "items": items}


# --------------------------------------------------------------------- views --
def overview(db: Session, tenant_id: str, scan_id: str | None = None, algorithm_limit: int = 6) -> dict[str, Any]:
    scan = resolve_scan(db, tenant_id, scan_id)
    connectors = connector_status(db, tenant_id)
    running = _scans_in_progress(db, tenant_id)
    empty = {"scan": scan_block(scan), "previous_scan_id": None, "readiness": None, "kpis": None,
             "severity_distribution": [], "algorithm_preview": [], "connectors": connectors,
             "compliance": None, "migration": None, "limitations": [], "scans_in_progress": running}
    if scan is None or not _is_full(scan):
        # no finished full scan yet (or an explicit scan that has not produced results): empty state, still 200
        return empty
    prev = previous_full_scan(db, scan)
    cur_k, prev_k = _kpi_values(scan), _kpi_values(prev)
    kpis = {k: {"value": v, "delta": _delta(v, prev_k.get(k), 1 if k.endswith("_pct") else None) if prev else None}
            for k, v in cur_k.items()}
    kpis["last_scan_finished_at"] = utc(scan.finished_at)
    return {**empty,
            "previous_scan_id": prev.id if prev else None,
            "readiness": _readiness(scan, prev),
            "kpis": kpis,
            "severity_distribution": _severity_distribution(db, scan),
            "algorithm_preview": _algorithm_preview(db, scan, algorithm_limit),
            "limitations": list((scan.summary or {}).get("limitations") or [])}


def _scans_in_progress(db: Session, tenant_id: str) -> int:
    return int(db.scalar(select(func.count(ScanJob.id)).where(ScanJob.tenant_id == tenant_id,
                                                               ScanJob.status.in_(("queued", "running")))) or 0)


def system_status(db: Session, tenant_id: str, entitlement: dict[str, Any]) -> dict[str, Any]:
    latest = latest_full_scan(db, tenant_id)
    return {"app_version": __version__, "api": "ok",
            "last_scan_finished_at": utc(latest.finished_at) if latest else None,
            "scans_running": _scans_in_progress(db, tenant_id),
            "license": {"plan": entitlement.get("plan"), "status": entitlement.get("status"),
                        "expires_at": entitlement.get("expires_at")}}


# ---------------------------------------------------------------- statistics --
def _grouped_counts(db: Session, column, *where) -> dict[str, int]:
    rows = db.execute(select(column, func.count()).where(*where).group_by(column)).all()
    return {str(k) if k is not None else "unknown": int(n) for k, n in sorted(rows, key=lambda r: str(r[0]))}


def _zero_filled(counts: dict[str, int], keys) -> dict[str, int]:
    """Every known bucket present (0 when empty); unexpected stored values are kept, never dropped."""
    return {**{k: 0 for k in keys}, **counts}


def _trend(db: Session, tenant_id: str, limit: int) -> list[dict[str, Any]]:
    """KPI values of the tenant's last ``limit`` full scans, oldest first, read from each stored summary."""
    rows = []
    for s in reversed(_full_scans(db, tenant_id)[:limit]):
        k = _kpi_values(s)
        rows.append({"scan_id": s.id, "finished_at": utc(s.finished_at),
                     "total_assets": k.get("total_assets"),
                     "quantum_vulnerable_assets": k.get("quantum_vulnerable_assets"),
                     "critical_findings": k.get("critical_findings"), "high_findings": k.get("high_findings"),
                     "pq_migration_readiness_pct": k.get("pq_migration_readiness_pct")})
    return rows


def statistics(db: Session, tenant_id: str, scan_id: str | None = None, trend_limit: int = 10) -> dict[str, Any]:
    """Dashboard statistics: plain counts over persisted rows plus values from stored scan summaries.

    Tenant-wide: scan counts by status, connector status counts, KPI trend over recent full scans.
    Per selected scan (default: latest full scan, same rule as the overview): asset and finding breakdowns and the
    stored PQ-readiness block. No new scoring: every number is either a row count or a stored summary value.
    """
    from app.schemas.enums import FindingStatus, QuantumClass, ScanStatus

    scan = resolve_scan(db, tenant_id, scan_id)
    by_status = _zero_filled(_grouped_counts(db, ScanJob.status, ScanJob.tenant_id == tenant_id),
                             [s.value for s in ScanStatus])
    last_finished = db.scalar(select(func.max(ScanJob.finished_at)).where(ScanJob.tenant_id == tenant_id))
    conn = connector_status(db, tenant_id)
    result: dict[str, Any] = {
        "scan": scan_block(scan),
        "scans": {"total": sum(by_status.values()), "by_status": by_status,
                  "in_progress": by_status.get("queued", 0) + by_status.get("running", 0),
                  "last_finished_at": utc(last_finished)},
        "connectors": {k: conn[k] for k in ("total", "connected", "attention", "not_connected", "disabled")},
        "assets": None, "findings": None, "risk": None,
        "trend": _trend(db, tenant_id, trend_limit),
    }
    if scan is None or not _is_full(scan):
        return result     # no finished full scan (or a selected scan without results): tenant-wide parts only

    a_where = (CryptoAsset.scan_id == scan.id, CryptoAsset.tenant_id == tenant_id)
    f_where = (Finding.scan_id == scan.id, Finding.tenant_id == tenant_id)
    by_qc = _zero_filled(_grouped_counts(db, CryptoAsset.quantum_classification, *a_where),
                         [q.value for q in QuantumClass])
    by_sev = _zero_filled(_grouped_counts(db, Finding.severity, *f_where), SEVERITIES)
    assets_with_findings = int(db.scalar(select(func.count(func.distinct(Finding.asset_id)))
                                         .where(*f_where, Finding.asset_id.is_not(None))) or 0)
    result["assets"] = {
        "total": sum(by_qc.values()),
        "by_quantum_classification": by_qc,
        "by_provider": _grouped_counts(db, CryptoAsset.provider, *a_where),
        "by_type": _grouped_counts(db, CryptoAsset.asset_type, *a_where),
        "by_layer": _grouped_counts(db, CryptoAsset.affected_layer, *a_where),
        "by_exposure": _grouped_counts(db, CryptoAsset.exposure, *a_where),
        "with_findings": assets_with_findings,
    }
    result["findings"] = {
        "total": sum(by_sev.values()),
        "by_severity": by_sev,
        "by_status": _zero_filled(_grouped_counts(db, Finding.status, *f_where), [s.value for s in FindingStatus]),
        "by_category": _grouped_counts(db, Finding.category, *f_where),
        "by_provider": _grouped_counts(db, Finding.provider, *f_where),
    }
    result["risk"] = {
        "quantum_vulnerable_assets": by_qc.get(QuantumClass.QUANTUM_VULNERABLE.value, 0),
        "post_quantum_assets": by_qc.get(QuantumClass.POST_QUANTUM.value, 0),
        "unclassified_assets": by_qc.get(QuantumClass.UNKNOWN.value, 0) + by_qc.get(QuantumClass.NOT_ASSESSED.value, 0),
        "critical_and_high_findings": by_sev["critical"] + by_sev["high"],
        "readiness": _readiness(scan, previous_full_scan(db, scan)),
    }
    return result
