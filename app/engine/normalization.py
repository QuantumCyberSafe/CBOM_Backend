"""Asset normalisation: deterministic IDs, de-duplication and field consistency."""
from __future__ import annotations

import hashlib
from collections import OrderedDict

from app.schemas.asset import NormalizedAsset


def compute_asset_id(provider: str, asset_type: str, identity: str) -> str:
    """Deterministic: the same resource/facet yields the same ID in every scan."""
    digest = hashlib.sha256(f"{provider}|{asset_type}|{identity}".encode()).hexdigest()
    return f"ast-{digest[:20]}"


def finalize(asset: NormalizedAsset) -> NormalizedAsset:
    asset.asset_id = compute_asset_id(asset.provider.value, asset.asset_type.value, asset.identity)
    if asset.certificate_metadata:
        cm = asset.certificate_metadata
        asset.validity_start = asset.validity_start or cm.not_before
        asset.validity_end = asset.validity_end or cm.not_after
        asset.signature_algorithm = asset.signature_algorithm or cm.signature_algorithm
        asset.key_size = asset.key_size or cm.public_key_size
        asset.curve = asset.curve or cm.public_key_curve
    if asset.asset_name:
        asset.asset_name = asset.asset_name[:500]
    return asset


def normalize(assets: list[NormalizedAsset]) -> list[NormalizedAsset]:
    """Assign IDs and merge duplicates (same asset observed in several places)."""
    merged: OrderedDict[str, NormalizedAsset] = OrderedDict()
    for a in assets:
        finalize(a)
        existing = merged.get(a.asset_id)  # type: ignore[arg-type]
        if existing is None:
            if not a.occurrences:
                a.occurrences = [a.location.compact()]
            merged[a.asset_id] = a  # type: ignore[index]
            continue
        occ = a.location.compact()
        if occ and occ not in existing.occurrences:
            existing.occurrences.append(occ)
        for k, v in a.observed_values.items():
            existing.observed_values.setdefault(k, v)
    return list(merged.values())
