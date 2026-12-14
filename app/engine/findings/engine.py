"""The single, deterministic findings engine.

``evaluate(assets, resources, ctx)`` -> list[FindingRecord], sorted by severity then finding id.
Same inputs always produce the same findings and the same finding IDs:

    finding_id = "CBOM-" + upper(sha256(rule_id | asset_id-or-resource_id | hit.key)[:12])
"""
from __future__ import annotations

import hashlib
from collections.abc import Iterable
from typing import Any

from app.engine.findings.evidence import asset_confidence, build_evidence
from app.engine.findings.rules import COVERAGE_RULE, RULES, EngineContext, Hit, Rule, default_status
from app.engine.findings.severity import SeverityContext, compute_severity
from app.engine.findings.threats import get_threat
from app.scanners.base import ResourceRecord
from app.schemas.asset import AssetLocation, NormalizedAsset
from app.schemas.enums import (PROVIDER_LAYER, SEVERITY_RANK, Confidence, FindingStatus as FS, Provider,
                               ResourceStatus)
from app.schemas.finding import AffectedAsset, FindingRecord

_LOCATION_KEYS = list(AssetLocation.model_fields.keys())


def finding_id_for(rule_id: str, subject_id: str, key: str = "") -> str:
    return "CBOM-" + hashlib.sha256(f"{rule_id}|{subject_id}|{key}".encode()).hexdigest()[:12].upper()


def full_location(loc: AssetLocation | dict[str, Any] | None) -> dict[str, Any]:
    """All location keys (null when not identified by the collector) — never invented."""
    if isinstance(loc, AssetLocation):
        return loc.model_dump(by_alias=True)
    base = AssetLocation().model_dump(by_alias=True)
    for k, v in (loc or {}).items():
        if k in base:
            base[k] = v
    return base


def _inactive(asset: NormalizedAsset) -> bool:
    km = asset.key_metadata
    if km and km.key_state in ("disabled", "pending_deletion", "pendingdeletion", "destroyed"):
        return True
    cm = asset.certificate_metadata
    return bool(cm and cm.in_use is False)


def _build(rule: Rule, hit: Hit, asset: NormalizedAsset) -> FindingRecord:
    fid = finding_id_for(rule.rule_id, asset.asset_id or asset.identity, hit.key)
    status = hit.status or (FS.INFORMATIONAL if rule.base_severity.value == "informational" else default_status(asset))
    conf = asset_confidence(asset)
    if hit.confidence is not None and [Confidence.UNKNOWN, Confidence.LOW, Confidence.MEDIUM,
                                       Confidence.HIGH].index(hit.confidence) < [
            Confidence.UNKNOWN, Confidence.LOW, Confidence.MEDIUM, Confidence.HIGH].index(conf):
        conf = hit.confidence
    sctx = SeverityContext(exposure=asset.exposure, confidence=conf,
                           non_production=bool(asset.attributes.get("non_production_path")),
                           inactive=_inactive(asset))
    severity, rationale = compute_severity(hit.base or rule.base_severity, status, sctx,
                                           exposure_sensitive=rule.exposure_sensitive,
                                           allow_critical=rule.allow_critical)
    threat = get_threat(rule.threat_id)
    return FindingRecord(
        finding_id=fid, rule_id=rule.rule_id, finding_name=rule.name, category=rule.category,
        attack_name=threat.attack_name, threat_scenario=threat.threat_scenario, threat_mapping_id=threat.threat_id,
        affected_layer=asset.affected_layer.value, provider=asset.provider.value,
        location=full_location(asset.location),
        affected_asset=AffectedAsset(asset_id=asset.asset_id, asset_type=asset.asset_type.value,
                                     asset_name=asset.asset_name, algorithm=asset.algorithm, key_size=asset.key_size,
                                     cryptographic_purpose=asset.cryptographic_purpose.value),
        severity=severity, status=status, description=hit.description,
        evidence=build_evidence(fid, asset, observed=hit.observed, expected=hit.expected, confidence=conf),
        security_impact=rule.security_impact, recommendation=rule.recommendation,
        references=list(threat.references), cwe=list(rule.cwe), severity_rationale=rationale)


def _coverage_findings(resources: Iterable[ResourceRecord]) -> list[FindingRecord]:
    out = []
    rule = COVERAGE_RULE
    threat = get_threat(rule.threat_id)
    for r in resources:
        if r.status not in (ResourceStatus.INACCESSIBLE, ResourceStatus.PARTIAL):
            continue
        fid = finding_id_for(rule.rule_id, f"{r.provider}|{r.resource_type}|{r.resource_id}")
        status = FS.NOT_ASSESSED if r.status == ResourceStatus.INACCESSIBLE else FS.UNKNOWN
        severity, rationale = compute_severity(rule.base_severity, status, SeverityContext(),
                                               exposure_sensitive=False)
        provider = Provider(r.provider)
        what = "could not be inspected" if r.status == ResourceStatus.INACCESSIBLE else "was only partially inspected"
        out.append(FindingRecord(
            finding_id=fid, rule_id=rule.rule_id, finding_name=rule.name, category=rule.category,
            attack_name=threat.attack_name, threat_scenario=threat.threat_scenario,
            threat_mapping_id=threat.threat_id, affected_layer=PROVIDER_LAYER[provider].value,
            provider=provider.value, location=full_location(r.location),
            affected_asset=AffectedAsset(asset_type=r.resource_type, asset_name=r.name or r.resource_id),
            severity=severity, status=status,
            description=f"{r.resource_type.replace('_', ' ').capitalize()} '{r.name or r.resource_id}' {what}"
                        + (f": {r.detail}." if r.detail else "."),
            evidence=build_evidence(fid, None, observed={"resource_status": r.status.value, "detail": r.detail},
                                    expected="Resource fully inspected", confidence=Confidence.HIGH,
                                    source="collector resource inventory", collector=f"{r.provider}-collector",
                                    related_resource=r.resource_id, collection_time=r.observed_at,
                                    collection_status="unavailable" if r.status == ResourceStatus.INACCESSIBLE
                                    else "partial"),
            security_impact=rule.security_impact, recommendation=rule.recommendation, references=[],
            cwe=[], severity_rationale=rationale))
    return out


def evaluate(assets: list[NormalizedAsset], resources: Iterable[ResourceRecord], ctx: EngineContext,
             rules: list[Rule] | None = None) -> list[FindingRecord]:
    findings: dict[str, FindingRecord] = {}
    for asset in assets:
        for rule in rules or RULES:
            if rule.asset_types is not None and asset.asset_type not in rule.asset_types:
                continue
            for hit in rule.check(asset, ctx):
                f = _build(rule, hit, asset)
                findings.setdefault(f.finding_id, f)
    for f in _coverage_findings(resources):
        findings.setdefault(f.finding_id, f)
    return sorted(findings.values(), key=lambda f: (-SEVERITY_RANK[f.severity], f.category, f.finding_id))
