"""Evidence construction and confidence rules.

Confidence reflects how directly the fact was observed:

* ``high``    — read live from the target's API / handshake / server settings (evidence_status=observed)
* ``medium``  — declared in configuration files, provider documentation of default behaviour, or a
                specific static-analysis pattern (configured / provider_documented / static_analysis)
* ``low``     — heuristic static analysis (e.g. weak RNG near a security identifier) or explicitly marked low
* ``unknown`` — the value could not be read (evidence_status=unavailable)

A collector may lower (never raise) the confidence via ``attributes["confidence"]``.
"""
from __future__ import annotations

import hashlib
from typing import Any

from app.schemas.asset import NormalizedAsset
from app.schemas.enums import Confidence, EvidenceStatus
from app.schemas.finding import FindingEvidence

_BASE = {
    EvidenceStatus.OBSERVED: Confidence.HIGH,
    EvidenceStatus.CONFIGURED: Confidence.MEDIUM,
    EvidenceStatus.PROVIDER_DOCUMENTED: Confidence.MEDIUM,
    EvidenceStatus.STATIC_ANALYSIS: Confidence.MEDIUM,
    EvidenceStatus.UNAVAILABLE: Confidence.UNKNOWN,
}
_ORDER = [Confidence.UNKNOWN, Confidence.LOW, Confidence.MEDIUM, Confidence.HIGH]


def asset_confidence(asset: NormalizedAsset) -> Confidence:
    conf = _BASE.get(asset.evidence_status, Confidence.UNKNOWN)
    if asset.attributes.get("heuristic"):
        conf = Confidence.LOW
    hint = asset.attributes.get("confidence")
    if hint in {c.value for c in Confidence}:
        hinted = Confidence(hint)
        if _ORDER.index(hinted) < _ORDER.index(conf):
            conf = hinted
    return conf


def evidence_id(finding_id: str, source: str | None) -> str:
    return "EV-" + hashlib.sha256(f"{finding_id}|{source or ''}".encode()).hexdigest()[:12].upper()


def build_evidence(finding_id: str, asset: NormalizedAsset | None, *, observed: Any, expected: Any,
                   confidence: Confidence, source: str | None = None, collector: str | None = None,
                   related_resource: str | None = None, collection_time=None,
                   collection_status: str = "collected") -> FindingEvidence:
    src = source or (asset.evidence_source if asset else None)
    return FindingEvidence(
        evidence_id=evidence_id(finding_id, src), collector_name=collector or (asset.source_collector if asset else None),
        source=src, observed_value=observed, expected_value=expected,
        collection_time=collection_time or (asset.collection_time if asset else None), confidence=confidence,
        related_resource=related_resource or (asset.location.resource if asset else None),
        collection_status=collection_status)
