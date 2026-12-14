"""Threat intelligence from a curated, versioned catalogue of public publications (D-7; no live feed, no invented
items). Each advisory names its publisher and URL. Tenant impact is computed at read time against the tenant's
latest full scan, and ``severity`` is the worst existing finding severity on the matched assets (null when the
tenant has no matching evidence) — the catalogue itself assigns no severity.
"""
from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.engine.algorithms import normalize_tls_version
from app.models.asset import CryptoAsset
from app.models.finding import Finding
from app.services import dashboard_service as dash

CATALOGUE = Path(__file__).resolve().parents[1] / "data" / "threat_intel_catalogue.json"
_RANK = {s: i for i, s in enumerate(reversed(dash.SEVERITIES))}            # unknown=0 … critical=5


@lru_cache(maxsize=1)
def catalogue() -> dict[str, Any]:
    return json.loads(CATALOGUE.read_text(encoding="utf-8"))


def _flat(s: str | None) -> str:
    return re.sub(r"[-_ /]", "", (s or "").upper())


def _matches(a: CryptoAsset, rule: dict[str, Any]) -> bool:
    if a.quantum_classification in (rule.get("quantum_classification") or []):
        return True
    alg = _flat(a.algorithm)
    if alg and any(_flat(t) in alg for t in rule.get("algorithm_contains") or []):
        return True
    proto = a.protocol or {}
    suites = [_flat(s) for s in proto.get("cipher_suites") or []]
    if any(_flat(t) in s for t in rule.get("cipher_suite_contains") or [] for s in suites):
        return True
    wanted = set(rule.get("tls_versions") or [])
    if wanted and any(normalize_tls_version(v) in wanted for v in proto.get("versions_accepted") or []):
        return True
    limit = rule.get("dh_max_bits")
    return bool(limit and a.algorithm_family == "DH" and a.key_size and a.key_size <= limit)


def list_advisories(db: Session, tenant_id: str, *, q: str | None, category: str | None, severity: str | None,
                    affected_only: bool) -> dict[str, Any]:
    cat = catalogue()
    scan = dash.latest_full_scan(db, tenant_id)
    assets: list[CryptoAsset] = []
    worst: dict[str, str] = {}
    findings_by_asset: dict[str, list[str]] = {}
    if scan is not None:
        assets = list(db.scalars(select(CryptoAsset).where(CryptoAsset.scan_id == scan.id,
                                                           CryptoAsset.tenant_id == tenant_id)
                                 .order_by(CryptoAsset.asset_id)))
        for aid, fid, sev in db.execute(select(Finding.asset_id, Finding.finding_id, Finding.severity).where(
                Finding.scan_id == scan.id, Finding.tenant_id == tenant_id, Finding.asset_id.is_not(None))
                .order_by(Finding.finding_id)):
            findings_by_asset.setdefault(aid, []).append(fid)
            if aid not in worst or _RANK.get(sev, 0) > _RANK.get(worst[aid], 0):
                worst[aid] = sev
    items = []
    for adv in cat["advisories"]:
        hit = [a.asset_id for a in assets if _matches(a, adv.get("match") or {})]
        sevs = [worst[a] for a in hit if a in worst]
        fids = [f for a in hit for f in findings_by_asset.get(a, [])]
        items.append({k: adv.get(k) for k in ("id", "category", "title", "summary", "mitigation", "source",
                                              "source_url", "cvss_score")}
                     | {"published_at": adv.get("published"),
                        "severity": max(sevs, key=lambda s: _RANK.get(s, 0)) if sevs else None,
                        "affected": f"{len(hit)} asset(s)" if hit else None,
                        "impact": {"scan_id": scan.id if scan else None, "affected_assets": len(hit),
                                   "asset_ids": hit[:20], "finding_ids": fids[:50]}})
    if q:
        needle = q.lower()
        items = [i for i in items if any(needle in (i.get(k) or "").lower()
                                         for k in ("id", "title", "summary", "source", "category"))]
    if category:
        items = [i for i in items if i["category"] == category]
    if severity:
        items = [i for i in items if i["severity"] == severity]
    if affected_only:
        items = [i for i in items if i["impact"]["affected_assets"]]
    items.sort(key=lambda i: i["id"])
    items.sort(key=lambda i: i["published_at"] or "", reverse=True)                     # newest first
    items.sort(key=lambda i: (-_RANK.get(i["severity"] or "", -1), -i["impact"]["affected_assets"]))  # stable
    return {"catalogue_version": cat["version"], "catalogue_updated": cat["updated"], "scan": dash.scan_block(scan),
            "categories": sorted({a["category"] for a in cat["advisories"]}), "items": items}
