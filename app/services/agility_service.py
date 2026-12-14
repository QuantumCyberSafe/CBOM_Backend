"""Crypto-agility overview: indicator counts over the stored inventory of one scan (D-5: no composite score).

Every indicator is a count of persisted assets classified by the existing engine (algorithm catalogue, TLS version
status, rotation-policy status). Percentages are plain ratios with their denominators returned alongside.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.engine.algorithms import identify, normalize_tls_version, tls_version_status
from app.models.asset import CryptoAsset
from app.schemas.enums import ClassicalStatus, QuantumClass
from app.services import dashboard_service as dash

_WEAK_TLS = {ClassicalStatus.DEPRECATED, ClassicalStatus.WEAK, ClassicalStatus.BROKEN}


def _pct(n: int, d: int) -> float | None:
    return round(100.0 * n / d, 1) if d else None


def _tls_indicators(assets: list[CryptoAsset]) -> dict[str, Any]:
    eps = [a for a in assets if a.asset_type == "protocol" and (a.protocol or {}).get("name") == "tls"]
    tls13 = weak = hybrid = 0
    for a in eps:
        versions = [normalize_tls_version(v) for v in (a.protocol or {}).get("versions_accepted") or []]
        tls13 += any(v == "TLS1.3" for v in versions)
        weak += any(tls_version_status(v) in _WEAK_TLS for v in versions if v)
        kx = (a.protocol or {}).get("key_exchange") or []
        hybrid += any(identify(k).quantum == QuantumClass.POST_QUANTUM for k in kx if k and k != "unknown")
    n = len(eps)
    return {"endpoints": n, "accepting_tls13": tls13, "accepting_tls13_pct": _pct(tls13, n),
            "accepting_deprecated_versions": weak, "accepting_deprecated_versions_pct": _pct(weak, n),
            "post_quantum_key_exchange": hybrid, "post_quantum_key_exchange_pct": _pct(hybrid, n)}


def _key_indicators(assets: list[CryptoAsset]) -> dict[str, Any]:
    keys = [a for a in assets if a.asset_type == "key"]
    statuses = Counter(((a.rotation_policy or {}).get("status") or "unknown") for a in keys)
    enabled = statuses.get("enabled", 0)
    return {"keys": len(keys), "rotation_enabled": enabled, "rotation_enabled_pct": _pct(enabled, len(keys)),
            "rotation_status": dict(sorted(statuses.items()))}


def overview(db: Session, tenant_id: str, scan_id: str | None) -> dict[str, Any]:
    scan = dash.resolve_scan(db, tenant_id, scan_id)
    out: dict[str, Any] = {"scan": dash.scan_block(scan), "total_assets": 0, "algorithm_distribution": None,
                           "indicators": None, "by_provider": [], "readiness": None}
    if scan is None or not dash._is_full(scan):
        return out
    assets = list(db.scalars(select(CryptoAsset).where(CryptoAsset.scan_id == scan.id,
                                                       CryptoAsset.tenant_id == tenant_id)))
    with_alg = [a for a in assets if a.algorithm]
    fam = Counter(a.algorithm_family or "unknown" for a in with_alg)
    algs = Counter((a.algorithm, a.quantum_classification) for a in with_alg)
    qc = dash._zero_filled(dict(Counter(a.quantum_classification for a in assets)), [q.value for q in QuantumClass])
    pq = qc.get(QuantumClass.POST_QUANTUM.value, 0)
    groups: dict[str, Counter] = defaultdict(Counter)
    for a in assets:
        g = groups[a.provider]
        g["assets"] += 1
        g[a.quantum_classification] += 1
    out.update({
        "total_assets": len(assets),
        "algorithm_distribution": {
            "distinct_algorithms": len({a.algorithm for a in with_alg}),
            "distinct_families": len(fam),
            "by_family": dict(sorted(fam.items(), key=lambda kv: (-kv[1], kv[0]))),
            "by_quantum_classification": qc,
            "top_algorithms": [{"algorithm": alg, "quantum_classification": q, "assets": n}
                               for (alg, q), n in sorted(algs.items(), key=lambda kv: (-kv[1], kv[0]))[:15]],
        },
        "indicators": {
            "tls": _tls_indicators(assets),
            "keys": _key_indicators(assets),
            "post_quantum_assets": pq, "post_quantum_assets_pct": _pct(pq, len(assets)),
            "quantum_vulnerable_assets": qc.get(QuantumClass.QUANTUM_VULNERABLE.value, 0),
        },
        "by_provider": [{"provider": p, "assets": c["assets"],
                         "quantum_vulnerable": c[QuantumClass.QUANTUM_VULNERABLE.value],
                         "post_quantum": c[QuantumClass.POST_QUANTUM.value],
                         "classical": c[QuantumClass.CLASSICAL.value]} for p, c in sorted(groups.items())],
        "readiness": dash._readiness(scan, dash.previous_full_scan(db, scan)),
    })
    return out
