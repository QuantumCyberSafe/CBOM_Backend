"""Sanitise findings before they are sent to the external AI service.

Only the minimum needed to explain a finding leaves the server:
  finding id/name/category/attack/threat/severity/status/description/impact/recommendation/CWE,
  the affected asset *type, algorithm, key size and purpose*, the evidence confidence and a heavily
  filtered observed/expected value.
Never sent: locations (accounts, subscriptions, projects, hosts, IPs, file paths, repositories, clusters),
asset names, resource identifiers, credentials, tokens, keys, secret values, personal data, raw snippets.
"""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from app.core.redaction import redact_text

_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b|\b[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}\b", re.I)
_EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
_URL = re.compile(r"\b[a-z][a-z0-9+.-]*://\S+", re.I)
_ARN = re.compile(r"\barn:[\w-]+:[^\s\"']+", re.I)
_AZ_ID = re.compile(r"/subscriptions/[^\s\"']+", re.I)
_UUID = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
_HOST = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|internal|local|corp|cloud|azure|"
                   r"windows|amazonaws|googleapis|svc|cluster|[a-z]{2})\b", re.I)
_PATH = re.compile(r"(?:[A-Za-z]:\\|/)[\w .\\/-]{3,}")
_LONG_TOKEN = re.compile(r"\b[A-Za-z0-9+/=_-]{32,}\b")
_ALLOWED_OBSERVED_KEYS = {"versions", "minimum_version", "rotation", "https_only", "mtls_mode", "protection", "mode",
                          "in_use", "self_signed", "algorithm", "quantum_classification", "require_secure_transport",
                          "tls_optional", "soft_delete_enabled", "purge_protection_enabled", "enabled", "ssl",
                          "password_encryption", "value_length"}


def scrub(text: str) -> str:
    t = redact_text(str(text))
    for rx, rep in ((_URL, "[url]"), (_ARN, "[resource-id]"), (_AZ_ID, "[resource-id]"), (_EMAIL, "[email]"),
                    (_UUID, "[id]"), (_IP, "[ip]"), (_PATH, "[path]"), (_HOST, "[host]"), (_LONG_TOKEN, "[redacted]")):
        t = rx.sub(rep, t)
    return t[:400]


def _filter_value(v: Any, depth: int = 0) -> Any:
    if depth > 2:
        return None
    if isinstance(v, bool) or v is None or isinstance(v, (int, float)):
        return v
    if isinstance(v, str):
        return scrub(v)[:160]
    if isinstance(v, list):
        return [_filter_value(x, depth + 1) for x in v[:20]]
    if isinstance(v, dict):
        return {k: _filter_value(x, depth + 1) for k, x in v.items() if k in _ALLOWED_OBSERVED_KEYS}
    return None


def sanitize_finding(f: dict[str, Any]) -> dict[str, Any]:
    a = f.get("affected_asset") or {}
    ev = f.get("evidence") or {}
    return {
        "finding_id": f["finding_id"],
        "finding_name": f["finding_name"], "category": f["category"], "attack_name": f["attack_name"],
        "threat_scenario": f["threat_scenario"], "severity": f["severity"], "status": f["status"],
        "affected_layer": f["affected_layer"], "provider_type": f["provider"],
        "description": scrub(f["description"]), "security_impact": f["security_impact"],
        "baseline_recommendation": f["recommendation"], "cwe": f.get("cwe") or [],
        "asset": {"asset_type": a.get("asset_type"), "algorithm": scrub(a["algorithm"]) if a.get("algorithm") else None,
                  "key_size": a.get("key_size"), "cryptographic_purpose": a.get("cryptographic_purpose")},
        "evidence": {"confidence": ev.get("confidence"), "observed_value": _filter_value(ev.get("observed_value")),
                     "expected_value": _filter_value(ev.get("expected_value"))},
    }


def input_hash(items: list[dict[str, Any]]) -> str:
    return hashlib.sha256(json.dumps(items, sort_keys=True, default=str).encode()).hexdigest()
