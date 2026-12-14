"""Post-quantum readiness metrics (formulas documented in docs/PQ_READINESS.md).

Three separate measures — never collapsed into one score:

1. Discovery coverage  = (inspected + partial resources) / (inspected + partial + inaccessible resources)
   * ``fully_inspected_pct`` = inspected / same denominator is reported alongside.
   * unsupported / skipped resources are excluded from the denominator and listed separately.
2. Classification coverage = classified in-scope assets / all in-scope assets
   * classified = quantum_classification in {post_quantum, classical, quantum_vulnerable}
   * in-scope   = every asset except KMS containers, secret metadata, libraries and non-algorithm usages
3. Readiness (only when 1 and 2 meet the configured thresholds and the denominator is non-zero):
   * ``pq_migration_readiness_pct`` = post_quantum / (post_quantum + quantum_vulnerable)
       share of *public-key* usages that already use PQ / hybrid algorithms
   * ``quantum_resistant_share_pct`` = (post_quantum + classical) / classified
       share of classified assets not broken by Shor's algorithm (symmetric / hash / PQ)

Asset totals: assessment_coverage_pct = (in-scope assets not "not_assessed") / in-scope assets — i.e. assets for
which *some* classification (including "unknown") was possible.

Otherwise readiness is reported as ``insufficient_data`` (coverage below threshold) or ``not_assessed``
(no relevant assets at all). Classical weaknesses (e.g. TLS 1.0) do not change quantum metrics and vice versa.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable
from typing import Any

from app.engine.assessment import in_pq_scope
from app.scanners.base import ResourceRecord
from app.schemas.asset import NormalizedAsset
from app.schemas.enums import QuantumClass as QC, ResourceStatus

CLASSIFIED = {QC.POST_QUANTUM, QC.CLASSICAL, QC.QUANTUM_VULNERABLE}
FORMULA_VERSION = "pq-readiness/1.0"



def _ranked(counts: Counter, n: int) -> list[dict]:
    """Top-n by count; ties broken by algorithm name so the ranking (and the cut-off) never depends on the
    order in which assets were collected (G-10). Counts are unchanged."""
    return [{"algorithm": k, "count": v} for k, v in sorted(counts.items(), key=lambda kv: (-kv[1], str(kv[0])))[:n]]

def _pct(num: int, den: int) -> float | None:
    return round(100.0 * num / den, 1) if den else None


def _quantum_counts(assets: list[NormalizedAsset]) -> dict[str, int]:
    c = Counter(a.quantum_classification.value for a in assets)
    return {q.value: c.get(q.value, 0) for q in QC}


def _readiness_block(assets: list[NormalizedAsset], disc_pct: float | None, min_disc: float, min_cls: float
                     ) -> dict[str, Any]:
    counts = _quantum_counts(assets)
    total = len(assets)
    classified = sum(counts[q.value] for q in CLASSIFIED)
    cls_pct = _pct(classified, total)
    pq, qv, cl = counts[QC.POST_QUANTUM.value], counts[QC.QUANTUM_VULNERABLE.value], counts[QC.CLASSICAL.value]
    reasons: list[str] = []
    if total == 0:
        status = "not_assessed"
        reasons.append("No in-scope cryptographic assets were discovered.")
    else:
        if disc_pct is None or disc_pct < min_disc:
            reasons.append(f"Discovery coverage {disc_pct if disc_pct is not None else 'n/a'}% is below the "
                           f"{min_disc}% threshold.")
        if cls_pct is None or cls_pct < min_cls:
            reasons.append(f"Classification coverage {cls_pct}% is below the {min_cls}% threshold.")
        status = "insufficient_data" if reasons else "assessed"
    migration = _pct(pq, pq + qv) if status == "assessed" else None
    resistant = _pct(pq + cl, classified) if status == "assessed" else None
    if status == "assessed" and pq + qv == 0:
        reasons.append("No public-key cryptography observed; PQ migration readiness is not applicable.")
    return {
        "status": status,
        "label": {"assessed": "Assessed", "insufficient_data": "Insufficient data",
                  "not_assessed": "Not assessed"}[status],
        "in_scope_assets": total, "classified_assets": classified, "classification_coverage_pct": cls_pct,
        "counts": counts, "pq_migration_readiness_pct": migration, "quantum_resistant_share_pct": resistant,
        "reasons": reasons,
    }


def compute_pq_readiness(assets: list[NormalizedAsset], resources: Iterable[ResourceRecord], *,
                         min_discovery_pct: float = 70.0, min_classification_pct: float = 70.0) -> dict[str, Any]:
    resources = list(resources)
    rc = Counter(r.status for r in resources)
    inspected, partial, inacc = (rc.get(ResourceStatus.INSPECTED, 0), rc.get(ResourceStatus.PARTIAL, 0),
                                 rc.get(ResourceStatus.INACCESSIBLE, 0))
    den = inspected + partial + inacc
    disc_pct = _pct(inspected + partial, den)
    in_scope = [a for a in assets if in_pq_scope(a)]
    overall = _readiness_block(in_scope, disc_pct, min_discovery_pct, min_classification_pct)
    qc = overall["counts"]
    asset_totals = {
        "total_discovered_assets": len(assets),
        "in_scope_assets": len(in_scope),
        "assessed_assets": len(in_scope) - qc[QC.NOT_ASSESSED.value],   # any classification incl. unknown
        "not_assessed_assets": qc[QC.NOT_ASSESSED.value],
        "known_classical": qc[QC.CLASSICAL.value],
        "known_quantum_vulnerable": qc[QC.QUANTUM_VULNERABLE.value],
        "confirmed_post_quantum": qc[QC.POST_QUANTUM.value],
        "unknown_classification": qc[QC.UNKNOWN.value],
        "assessment_coverage_pct": _pct(len(in_scope) - qc[QC.NOT_ASSESSED.value], len(in_scope)),
    }

    by_layer: dict[str, list[NormalizedAsset]] = defaultdict(list)
    by_provider: dict[str, list[NormalizedAsset]] = defaultdict(list)
    for a in in_scope:
        by_layer[a.affected_layer.value].append(a)
        by_provider[a.provider.value].append(a)
    prov_disc: dict[str, float | None] = {}
    for prov in {r.provider for r in resources} | set(by_provider):
        pr = Counter(r.status for r in resources if r.provider == prov)
        d = pr.get(ResourceStatus.INSPECTED, 0) + pr.get(ResourceStatus.PARTIAL, 0) + pr.get(
            ResourceStatus.INACCESSIBLE, 0)
        prov_disc[prov] = _pct(pr.get(ResourceStatus.INSPECTED, 0) + pr.get(ResourceStatus.PARTIAL, 0), d)

    vulnerable_algs = Counter((a.algorithm or (a.protocol.name.upper() if a.protocol else a.asset_type.value))
                              for a in in_scope if a.quantum_classification == QC.QUANTUM_VULNERABLE)
    pq_algs = Counter((a.algorithm or "unknown") for a in in_scope if a.quantum_classification == QC.POST_QUANTUM)
    return {
        "formula_version": FORMULA_VERSION,
        "thresholds": {"min_discovery_coverage_pct": min_discovery_pct,
                       "min_classification_coverage_pct": min_classification_pct},
        "discovery_coverage": {
            "resources_discovered": len(resources), "inspected": inspected, "partial": partial,
            "inaccessible": inacc, "unsupported": rc.get(ResourceStatus.UNSUPPORTED, 0),
            "skipped": rc.get(ResourceStatus.SKIPPED, 0), "coverage_pct": disc_pct,
            "fully_inspected_pct": _pct(inspected, den),
        },
        "assets": asset_totals,
        "overall": overall,
        "by_layer": {k: _readiness_block(v, disc_pct, min_discovery_pct, min_classification_pct)
                     for k, v in sorted(by_layer.items())},
        "by_provider": {k: _readiness_block(v, prov_disc.get(k), min_discovery_pct, min_classification_pct)
                        for k, v in sorted(by_provider.items())},
        "out_of_scope_assets": sum(1 for a in assets if not in_pq_scope(a)),
        "top_quantum_vulnerable_algorithms": _ranked(vulnerable_algs, 10),
        "post_quantum_algorithms": _ranked(pq_algs, 10),
    }
