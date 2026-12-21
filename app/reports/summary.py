"""summary.json builder (schema ``qsafe-summary/1.x`` — fields are only ever added, never removed or renamed)."""
from __future__ import annotations

from collections import Counter
from datetime import datetime
from typing import Any

from app.schemas.enums import SEVERITY_ORDER, AssetType, FindingStatus, QuantumClass

SUMMARY_SCHEMA_VERSION = "qsafe-summary/1.0"


def _iso(dt: datetime | None) -> str | None:
    return dt.isoformat() if dt else None


def build_summary(*, scan: dict[str, Any], assets: list[dict[str, Any]], findings: list[dict[str, Any]],
                  provider_runs: list[dict[str, Any]], resources: list[dict[str, Any]], errors: list[dict[str, Any]],
                  pq: dict[str, Any], cbom_validation: dict[str, Any] | None, generated_at: datetime) -> dict[str, Any]:
    """All inputs are plain dicts (customer-safe projections)."""
    sev = Counter(f["severity"] for f in findings)
    status = Counter(f["status"] for f in findings)
    algs = sorted({a["algorithm"] for a in assets if a.get("algorithm")
                   and a.get("asset_type") not in (AssetType.LIBRARY.value,)
                   and a.get("quantum_classification") != QuantumClass.UNKNOWN.value})
    qv = sorted({a["algorithm"] for a in assets if a.get("algorithm")
                 and a.get("quantum_classification") == QuantumClass.QUANTUM_VULNERABLE.value})
    pqa = sorted({a["algorithm"] for a in assets if a.get("algorithm")
                  and a.get("quantum_classification") == QuantumClass.POST_QUANTUM.value})
    res = Counter(r["status"] for r in resources)
    prov_ok = [p for p in provider_runs if p["status"] == "success"]
    prov_failed = [p for p in provider_runs if p["status"] == "failed"]
    prov_partial = [p for p in provider_runs if p["status"] == "partial"]
    overall = pq.get("overall", {})
    zero_findings_reason = None
    if not findings:
        zero_findings_reason = ("No findings were produced, but scanning was incomplete — see coverage."
                                if (prov_failed or prov_partial or res.get("inaccessible")) else
                                "No findings were produced for the inspected resources.")
    return {
        "schema_version": SUMMARY_SCHEMA_VERSION,
        "generated_at": _iso(generated_at),
        "scan": {
            "scan_id": scan["id"], "name": scan.get("name"), "status": scan["status"],
            "started_at": _iso(scan.get("started_at")), "finished_at": _iso(scan.get("finished_at")),
            "duration_seconds": scan.get("duration_seconds"),
            **({"data_classification": scan["data_classification"], "data_label": "SYNTHETIC / DEMO DATA"}
               if scan.get("data_classification") else {}),
            "providers": sorted({p["provider"] for p in provider_runs}),
        },
        "totals": {
            "assets": len(assets),
            "findings": len(findings),
            "findings_by_severity": {s.value: sev.get(s.value, 0) for s in reversed(SEVERITY_ORDER)},
            "findings_by_status": {s.value: status.get(s.value, 0) for s in FindingStatus},
            "collection_errors": len(errors),
        },
        "zero_findings_explanation": zero_findings_reason,
        "algorithms": {
            "detected": algs, "detected_count": len(algs),
            "quantum_vulnerable": qv, "post_quantum": pqa,
        },
        "pq_readiness": {
            "status": overall.get("status"), "label": overall.get("label"),
            "pq_migration_readiness_pct": overall.get("pq_migration_readiness_pct"),
            "quantum_resistant_share_pct": overall.get("quantum_resistant_share_pct"),
            "classification_coverage_pct": overall.get("classification_coverage_pct"),
            "discovery_coverage_pct": pq.get("discovery_coverage", {}).get("coverage_pct"),
            "assessment_coverage_pct": pq.get("assets", {}).get("assessment_coverage_pct"),
            "reasons": overall.get("reasons", []),
        },
        "coverage": {
            "providers_succeeded": [p.get("label") or p["provider"] for p in prov_ok],
            "providers_partial": [p.get("label") or p["provider"] for p in prov_partial],
            "providers_failed": [p.get("label") or p["provider"] for p in prov_failed],
            "resources": {k: res.get(k, 0) for k in ("inspected", "partial", "inaccessible", "unsupported", "skipped")},
            "provider_runs": [{k: p.get(k) for k in ("provider", "label", "status", "resources_discovered",
                                                      "resources_inspected", "resources_partial",
                                                      "resources_inaccessible", "resources_unsupported",
                                                      "assets_found", "message")} for p in provider_runs],
        },
        "distribution": {
            "findings_by_provider": dict(Counter(f["provider"] for f in findings).most_common()),
            "findings_by_layer": dict(Counter(f["affected_layer"] for f in findings).most_common()),
            "findings_by_category": dict(Counter(f["category"] for f in findings).most_common()),
            "findings_by_attack": dict(Counter(f["attack_name"] for f in findings).most_common()),
            "assets_by_type": dict(Counter(a["asset_type"] for a in assets).most_common()),
            "assets_by_quantum_classification": dict(Counter(a["quantum_classification"] for a in assets).most_common()),
            "assets_by_provider": dict(Counter(a["provider"] for a in assets).most_common()),
        },
        "cbom": cbom_validation,
        "limitations": sorted({l for p in provider_runs for l in (p.get("limitations") or [])}),
    }
