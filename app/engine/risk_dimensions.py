"""Separate, explainable risk dimensions (version ``risk-dimensions/1.0``).

These scores are *additional views* derived from existing engine outputs; they do not change any existing
classification, severity, finding or PQ-readiness calculation, and they are deliberately **not** combined into a
single composite number (each dimension answers a different question).

Dimensions
----------
cryptographic_weakness    findings in categories "Cryptographic Weakness" and "Protocol Configuration"
quantum_vulnerability     share of *classified* cryptographic assets that are quantum-vulnerable (Shor-breakable
                          public-key algorithms). Quantum vulnerability is not a compromise indicator.
attack_indicators         threat detections classified ``confirmed_alert`` / ``suspicious_indicator``
                          (correlation summaries excluded to avoid double counting). Not assessed (``null``) when
                          no threat telemetry could be read — never reported as zero.
cloud_configuration       findings in "Data Protection" and "Key Management" on cloud / SaaS / platform layers
                          plus detections classified ``configuration_weakness``
certificate_lifecycle     findings in category "Certificate Management"

Finding-based formula (cryptographic_weakness, attack_indicators, cloud_configuration, certificate_lifecycle)::

    score = round(100 * (1 - Π (1 - w_i)))

where each counted item i contributes a weight by severity — critical 0.40, high 0.25, medium 0.10, low 0.03,
informational / unknown 0 — multiplied by 1.0 for confirmed items (``confirmed_weakness``, ``confirmed_alert``)
and 0.5 for potential ones (``potential_risk``, ``suspicious_indicator``, ``configuration_weakness``). Items that
are ``not_assessed`` / ``unknown`` / ``informational`` never add risk. The product form saturates towards 100 and
is independent of item order.

Quantum formula::

    score = round(100 * quantum_vulnerable_assets / classified_assets)

Levels: 0 = none, 1-24 low, 25-49 moderate, 50-74 elevated, 75-100 high.
"""
from __future__ import annotations

from collections import Counter
from typing import Any

VERSION = "risk-dimensions/1.0"
SEVERITY_WEIGHTS = {"critical": 0.40, "high": 0.25, "medium": 0.10, "low": 0.03, "informational": 0.0,
                    "unknown": 0.0}
CONFIRMED = {"confirmed_weakness", "confirmed_alert"}
POTENTIAL = {"potential_risk", "suspicious_indicator", "configuration_weakness"}

CRYPTO_CATEGORIES = {"Cryptographic Weakness", "Protocol Configuration"}
CLOUD_CONFIG_CATEGORIES = {"Data Protection", "Key Management"}
CERT_CATEGORIES = {"Certificate Management"}
CLOUD_PROVIDERS = {"azure", "aws", "gcp", "snowflake", "kubernetes", "database"}


def level(score: int | None) -> str:
    if score is None:
        return "not_assessed"
    if score == 0:
        return "none"
    return "low" if score < 25 else "moderate" if score < 50 else "elevated" if score < 75 else "high"


def _weight(item: dict[str, Any]) -> float:
    status = item.get("status") or item.get("classification")
    if status in CONFIRMED:
        factor = 1.0
    elif status in POTENTIAL:
        factor = 0.5
    else:
        return 0.0
    return SEVERITY_WEIGHTS.get(str(item.get("severity")), 0.0) * factor


def _score(items: list[dict[str, Any]], id_key: str) -> dict[str, Any]:
    remaining = 1.0
    contributing = []
    for it in items:
        w = _weight(it)
        if w > 0:
            remaining *= (1 - w)
            contributing.append((w, it))
    score = round(100 * (1 - remaining))
    contributing.sort(key=lambda x: (-x[0], str(x[1].get(id_key))))
    return {
        "score": score, "level": level(score), "items_considered": len(items),
        "items_contributing": len(contributing),
        "by_severity": dict(sorted(Counter(str(it.get("severity")) for _, it in contributing).items())),
        "top_contributors": [{"id": it.get(id_key), "title": it.get("finding_name") or it.get("title"),
                              "severity": it.get("severity"),
                              "status": it.get("status") or it.get("classification"),
                              "weight": round(w, 3)} for w, it in contributing[:10]],
    }


def compute_risk_dimensions(*, findings: list[dict[str, Any]], assets: list[dict[str, Any]],
                            detections: list[dict[str, Any]] | None = None,
                            threat_summary: dict[str, Any] | None = None) -> dict[str, Any]:
    """Inputs are customer-view dicts (findings / assets / detections) so the function also works on stored data."""
    detections = detections or []
    crypto = [f for f in findings if f.get("category") in CRYPTO_CATEGORIES]
    certs = [f for f in findings if f.get("category") in CERT_CATEGORIES]
    cloud = [f for f in findings if f.get("category") in CLOUD_CONFIG_CATEGORIES
             and f.get("provider") in CLOUD_PROVIDERS]
    config_dets = [d for d in detections if d.get("classification") == "configuration_weakness"]
    attack_dets = [d for d in detections if d.get("classification") in ("confirmed_alert", "suspicious_indicator")
                   and d.get("category") != "Correlated Activity"]

    dims: dict[str, Any] = {}
    dims["cryptographic_weakness"] = {**_score(crypto, "finding_id"), "assessed": True,
                                      "basis": "Cryptographic Weakness and Protocol Configuration findings"}
    dims["certificate_lifecycle"] = {**_score(certs, "finding_id"), "assessed": True,
                                     "basis": "Certificate Management findings (expired, expiring, weak signature, "
                                              "untrusted)"}
    cfg = _score([*cloud, *({**d, "finding_id": d.get("detection_id")} for d in config_dets)], "finding_id")
    dims["cloud_configuration"] = {**cfg, "assessed": True,
                                   "basis": "Data Protection / Key Management findings on cloud and platform "
                                            "layers plus configuration-weakness detections"}

    classified = [a for a in assets if a.get("quantum_classification") in
                  ("post_quantum", "classical", "quantum_vulnerable")]
    qv = [a for a in classified if a.get("quantum_classification") == "quantum_vulnerable"]
    q_score = round(100 * len(qv) / len(classified)) if classified else None
    dims["quantum_vulnerability"] = {
        "score": q_score, "level": level(q_score), "assessed": bool(classified),
        "items_considered": len(classified), "items_contributing": len(qv),
        "by_purpose": dict(sorted(Counter(a.get("cryptographic_purpose") or "unknown" for a in qv).items())),
        "by_exposure": dict(sorted(Counter(a.get("exposure") or "unknown" for a in qv).items())),
        "basis": "Share of classified cryptographic assets using quantum-vulnerable public-key algorithms. "
                 "Not an indicator of compromise.",
    }

    attack_status = (threat_summary or {}).get("attack_assessment")
    readable = ((threat_summary or {}).get("telemetry") or {}).get("sources_readable", 0)
    if readable:
        dims["attack_indicators"] = {**_score(attack_dets, "detection_id"), "assessed": True,
                                     "attack_assessment": attack_status,
                                     "basis": "Provider alerts and suspicious indicators from readable telemetry"}
    else:
        dims["attack_indicators"] = {
            "score": None, "level": "not_assessed", "assessed": False, "items_considered": 0,
            "items_contributing": 0, "by_severity": {}, "top_contributors": [],
            "attack_assessment": attack_status or "not_configured",
            "basis": "No threat telemetry could be read; attack activity was not assessed (not a zero score)."}
    return {"version": VERSION, "dimensions": dims,
            "method": {"severity_weights": SEVERITY_WEIGHTS, "confirmed_factor": 1.0, "potential_factor": 0.5,
                       "formula": "100 * (1 - prod(1 - weight))",
                       "quantum_formula": "100 * quantum_vulnerable / classified_assets",
                       "levels": {"none": 0, "low": "1-24", "moderate": "25-49", "elevated": "50-74",
                                  "high": "75-100"},
                       "composite": "Not computed by design; dimensions are reported separately."}}
