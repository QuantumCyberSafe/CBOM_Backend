"""Quantum risk: evidence-backed projections of the existing classification engine. No composite score (D-2).

* overview: stored asset classifications, quantum-vulnerable inventory and post-quantum findings of one scan
  (default: latest full scan) plus the stored PQ-readiness block.
* analyze: classify algorithm descriptors with ``engine.algorithms.identify`` (the catalogue the scanners use), or
  return the stored classification and finding evidence of selected scan assets.
"""
from __future__ import annotations

from collections import Counter
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.engine.algorithms import identify
from app.models.asset import CryptoAsset
from app.models.finding import Finding
from app.schemas.enums import CryptoPurpose, QuantumClass
from app.services import dashboard_service as dash

PQ_CATEGORY = "Post-Quantum Readiness"          # finding category of the existing PQ rules
_EXPOSURE_ORDER = {"internet": 0, "internal": 1, "unknown": 2}
_SEV_ORDER = {s: i for i, s in enumerate(dash.SEVERITIES)}


def overview(db: Session, tenant_id: str, scan_id: str | None, asset_limit: int = 20) -> dict[str, Any]:
    scan = dash.resolve_scan(db, tenant_id, scan_id)
    out: dict[str, Any] = {"scan": dash.scan_block(scan), "total_assets": 0, "classification": None,
                           "quantum_vulnerable": None, "pq_findings": None, "readiness": None}
    if scan is None or not dash._is_full(scan):
        return out
    assets = list(db.scalars(select(CryptoAsset).where(CryptoAsset.scan_id == scan.id,
                                                       CryptoAsset.tenant_id == tenant_id)))
    by_qc = dash._zero_filled(dict(Counter(a.quantum_classification for a in assets)), [q.value for q in QuantumClass])
    qv = [a for a in assets if a.quantum_classification == QuantumClass.QUANTUM_VULNERABLE.value]
    findings = list(db.scalars(select(Finding).where(Finding.scan_id == scan.id, Finding.tenant_id == tenant_id,
                                                     Finding.category == PQ_CATEGORY)))
    qv_sorted = sorted(qv, key=lambda a: (_EXPOSURE_ORDER.get(a.exposure, 3), a.provider, a.asset_name, a.asset_id))
    algs = Counter((a.algorithm or "unknown", a.algorithm_family) for a in qv)
    out.update({
        "total_assets": len(assets),
        "classification": by_qc,
        "quantum_vulnerable": {
            "total": len(qv),
            "by_algorithm": [{"algorithm": alg, "family": fam, "assets": n}
                             for (alg, fam), n in sorted(algs.items(), key=lambda kv: (-kv[1], str(kv[0])))],
            "by_purpose": dict(sorted(Counter(a.cryptographic_purpose or "unknown" for a in qv).items())),
            "by_provider": dict(sorted(Counter(a.provider for a in qv).items())),
            "by_exposure": dict(sorted(Counter(a.exposure for a in qv).items())),
            "assets": [{"asset_id": a.asset_id, "asset_name": a.asset_name, "asset_type": a.asset_type,
                        "provider": a.provider, "algorithm": a.algorithm, "key_size": a.key_size, "curve": a.curve,
                        "cryptographic_purpose": a.cryptographic_purpose, "exposure": a.exposure}
                       for a in qv_sorted[:asset_limit]],
        },
        "pq_findings": {
            "total": len(findings),
            "by_severity": dash._zero_filled(dict(Counter(f.severity for f in findings)), dash.SEVERITIES),
            "items": [{"finding_id": f.finding_id, "rule_id": f.rule_id, "name": f.finding_name,
                       "severity": f.severity, "asset_id": f.asset_id, "threat_mapping_id": f.threat_mapping_id}
                      for f in sorted(findings, key=lambda f: (_SEV_ORDER.get(f.severity, 99), f.finding_id))
                      [:asset_limit]],
        },
        "readiness": dash._readiness(scan, dash.previous_full_scan(db, scan)),
    })
    return out


def _profile_dict(raw: str, key_size: int | None, curve: str | None, purpose: CryptoPurpose) -> dict[str, Any]:
    p = identify(raw, key_size=key_size, curve=curve, purpose=purpose)
    return {"input": raw, "name": p.name, "family": p.family, "primitive": p.primitive,
            "recognized": p.recognized, "classical_status": p.classical_status.value,
            "quantum_classification": p.quantum.value, "nist_quantum_level": p.nist_quantum_level,
            "classical_security_bits": p.classical_bits, "key_size": p.key_size, "curve": p.curve,
            "notes": p.notes or None}


def analyze_algorithms(items: list[Any]) -> dict[str, Any]:
    results = [_profile_dict(i.name, i.key_size, i.curve, i.purpose) for i in items]
    return {"source": "algorithm_catalogue", "results": results,
            "summary": dict(sorted(Counter(r["quantum_classification"] for r in results).items()))}


def analyze_scan_assets(db: Session, tenant_id: str, scan_id: str, asset_ids: list[str], principal) -> dict[str, Any]:
    from app.api.deps import get_scan_for_tenant
    scan = get_scan_for_tenant(db, scan_id, principal, allow_latest=True)
    rows = {a.asset_id: a for a in db.scalars(select(CryptoAsset).where(
        CryptoAsset.scan_id == scan.id, CryptoAsset.tenant_id == tenant_id, CryptoAsset.asset_id.in_(asset_ids)))}
    evidence: dict[str, list[dict[str, Any]]] = {}
    for f in db.scalars(select(Finding).where(Finding.scan_id == scan.id, Finding.tenant_id == tenant_id,
                                              Finding.asset_id.in_(list(rows))).order_by(Finding.finding_id)):
        evidence.setdefault(f.asset_id, []).append({"finding_id": f.finding_id, "rule_id": f.rule_id,
                                                    "severity": f.severity, "evidence_id": f.evidence_id})
    results = [{"asset_id": a.asset_id, "asset_name": a.asset_name, "algorithm": a.algorithm, "key_size": a.key_size,
                "curve": a.curve, "cryptographic_purpose": a.cryptographic_purpose,
                "classical_status": a.classical_status, "quantum_classification": a.quantum_classification,
                "nist_quantum_level": a.nist_quantum_level, "classical_security_bits": a.classical_security_bits,
                "evidence_status": a.evidence_status, "evidence_source": a.evidence_source,
                "findings": evidence.get(a.asset_id, [])}
               for aid in dict.fromkeys(asset_ids) if (a := rows.get(aid)) is not None]
    return {"source": "scan_assets", "scan_id": scan.id, "results": results,
            "not_found": [aid for aid in dict.fromkeys(asset_ids) if aid not in rows],
            "summary": dict(sorted(Counter(r["quantum_classification"] for r in results).items()))}
