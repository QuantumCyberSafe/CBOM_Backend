"""Finding / evidence schemas.

``FindingRecord`` is the internal, complete representation produced by the findings engine (includes the
rule id and severity rationale, which are confidential implementation details). ``FindingOut`` is the
customer-facing projection used by the API and reports.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.enums import Confidence, FindingStatus, Severity


class Reference(BaseModel):
    title: str
    url: str | None = None


class FindingEvidence(BaseModel):
    evidence_id: str
    collector_name: str | None = None
    source: str | None = None
    observed_value: Any = None
    expected_value: Any = None
    collection_time: datetime | None = None
    confidence: Confidence = Confidence.UNKNOWN
    related_resource: str | None = None
    collection_status: str = "collected"          # collected | partial | unavailable


class AffectedAsset(BaseModel):
    asset_id: str | None = None
    asset_type: str | None = None
    asset_name: str | None = None
    algorithm: str | None = None
    key_size: int | None = None
    cryptographic_purpose: str | None = None


class FindingRecord(BaseModel):
    finding_id: str
    rule_id: str                                   # internal
    finding_name: str
    category: str
    attack_name: str
    threat_scenario: str
    threat_mapping_id: str | None = None
    affected_layer: str
    provider: str
    location: dict[str, Any] = Field(default_factory=dict)
    affected_asset: AffectedAsset = Field(default_factory=AffectedAsset)
    severity: Severity
    status: FindingStatus
    description: str
    evidence: FindingEvidence
    security_impact: str
    recommendation: str
    references: list[Reference] = Field(default_factory=list)
    cwe: list[str] = Field(default_factory=list)
    severity_rationale: list[str] = Field(default_factory=list)  # internal

    def customer_view(self) -> dict[str, Any]:
        return FindingOut.model_validate(self.model_dump()).model_dump(mode="json")


class FindingOut(BaseModel):
    """Customer-facing finding (no rule internals, no severity calculation rationale)."""

    model_config = ConfigDict(from_attributes=True, extra="ignore")
    finding_id: str
    finding_name: str
    category: str
    attack_name: str
    threat_scenario: str
    affected_layer: str
    provider: str
    location: dict[str, Any]
    affected_asset: dict[str, Any] | AffectedAsset
    severity: str
    status: str
    description: str
    evidence: dict[str, Any] | FindingEvidence
    security_impact: str
    recommendation: str
    references: list[dict[str, Any]] | list[Reference]
    cwe: list[str] = Field(default_factory=list)
