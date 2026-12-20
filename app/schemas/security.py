"""Normalised cloud security telemetry: events, telemetry coverage and threat detections.

Three distinct classifications are used everywhere (never merged):

* ``confirmed_alert``        - a detection raised by a provider-native security service (GuardDuty, Defender for
                               Cloud, Security Command Center threat findings, Security Hub threat findings). It is a
                               provider-confirmed *alert* that requires triage; it is not proof of compromise.
* ``suspicious_indicator``   - activity in audit / sign-in logs that matched a documented detection rule
                               (e.g. audit logging stopped, key scheduled for deletion, failed sign-in burst).
* ``configuration_weakness`` - a security posture weakness (provider misconfiguration finding, detection service
                               not enabled). It is not evidence of an attack.

``telemetry_gap`` marks a telemetry source that could not be read. Missing telemetry is never treated as evidence
that no attack happened.
"""
from __future__ import annotations

import hashlib
from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field

from app.schemas.enums import Confidence, Severity


class DetectionClass(str, Enum):
    CONFIRMED_ALERT = "confirmed_alert"
    SUSPICIOUS_INDICATOR = "suspicious_indicator"
    CONFIGURATION_WEAKNESS = "configuration_weakness"
    TELEMETRY_GAP = "telemetry_gap"


class TelemetryState(str, Enum):
    COLLECTED = "collected"              # read successfully (possibly zero events)
    PARTIAL = "partial"                  # read, but truncated by max-events or some scopes failed
    NOT_ENABLED = "not_enabled"          # the provider service is not enabled (posture weakness)
    NOT_CONFIGURED = "not_configured"    # the scan was not given what it needs (e.g. no workspace id)
    PERMISSION_DENIED = "permission_denied"
    SDK_MISSING = "sdk_missing"
    ERROR = "error"


READABLE_TELEMETRY = {TelemetryState.COLLECTED, TelemetryState.PARTIAL}

# Every supported telemetry source: (provider, source) -> human name
TELEMETRY_SOURCES: dict[str, str] = {
    "aws.guardduty": "Amazon GuardDuty",
    "aws.securityhub": "AWS Security Hub",
    "aws.cloudtrail": "AWS CloudTrail (management events)",
    "aws.kms_audit": "AWS KMS audit events (CloudTrail)",
    "azure.defender": "Microsoft Defender for Cloud alerts",
    "azure.activity_log": "Azure Activity Log",
    "azure.entra_signin": "Microsoft Entra sign-in logs (Log Analytics)",
    "azure.entra_audit": "Microsoft Entra audit logs (Log Analytics)",
    "azure.keyvault_diagnostics": "Key Vault diagnostic logs (Log Analytics)",
    "gcp.scc": "Security Command Center findings",
    "gcp.cloud_audit_logs": "Cloud Audit Logs (Cloud Logging)",
    "gcp.kms_audit": "Cloud KMS audit events (Cloud Logging)",
    "snowflake.login_history": "Snowflake login history (ACCOUNT_USAGE)",
}


def event_id_for(provider: str, source: str, native_id: str) -> str:
    return "EVT-" + hashlib.sha256(f"{provider}|{source}|{native_id}".encode()).hexdigest()[:16].upper()


class SecurityEvent(BaseModel):
    """One provider alert, provider finding, audit record or sign-in record (whitelisted, non-secret fields)."""

    event_id: str
    provider: str
    source: str                                      # key of TELEMETRY_SOURCES
    native_id: str
    kind: str                                        # alert | finding | audit | signin
    event_time: datetime | None = None
    event_type: str | None = None                    # provider-native type / operation name
    title: str | None = None
    description: str | None = None
    provider_classification: DetectionClass | None = None   # set for provider alerts / posture findings only
    provider_severity: str | None = None             # raw provider value
    severity: Severity = Severity.UNKNOWN            # normalised provider severity (alerts / findings)
    actor: str | None = None                         # principal (user / role / service account / app)
    actor_type: str | None = None                    # e.g. Root, IAMUser, AssumedRole, ServicePrincipal
    source_ip: str | None = None
    user_agent: str | None = None
    operation: str | None = None                     # API operation (audit) / alert type
    outcome: str = "unknown"                         # success | failure | unknown
    error_code: str | None = None
    resource_id: str | None = None
    resource_type: str | None = None
    scope: dict[str, Any] = Field(default_factory=dict)   # account / subscription / project / region
    attributes: dict[str, Any] = Field(default_factory=dict)
    collection_time: datetime | None = None

    def evidence_view(self) -> dict[str, Any]:
        return {"event_id": self.event_id, "source": self.source, "event_time": self.event_time,
                "event_type": self.event_type, "operation": self.operation, "actor": self.actor,
                "source_ip": self.source_ip, "resource_id": self.resource_id, "outcome": self.outcome,
                "error_code": self.error_code, "provider_severity": self.provider_severity}


class TelemetryStatus(BaseModel):
    provider: str
    source: str
    scope: str | None = None                         # region / subscription / workspace / project
    state: TelemetryState
    window_start: datetime | None = None
    window_end: datetime | None = None
    events_collected: int = 0
    truncated: bool = False
    detail: str | None = None


class DetectionRecord(BaseModel):
    detection_id: str
    detector_id: str                                  # internal rule id
    detector: str                                     # human-readable detector name
    classification: DetectionClass
    title: str
    category: str                                     # tactic-style category
    mitre_attack: list[str] = Field(default_factory=list)
    severity: Severity
    confidence: Confidence = Confidence.MEDIUM
    provider: str
    sources: list[str] = Field(default_factory=list)
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    event_count: int = 0
    event_ids: list[str] = Field(default_factory=list)
    actors: list[str] = Field(default_factory=list)
    source_ips: list[str] = Field(default_factory=list)
    affected_resources: list[str] = Field(default_factory=list)
    related_asset_ids: list[str] = Field(default_factory=list)   # crypto inventory assets on affected resources
    correlated_detection_ids: list[str] = Field(default_factory=list)
    explanation: list[str] = Field(default_factory=list)
    evidence: list[dict[str, Any]] = Field(default_factory=list)
    recommendation: str
    scope: dict[str, Any] = Field(default_factory=dict)

    def customer_view(self) -> dict[str, Any]:
        d = self.model_dump(mode="json")
        d.pop("detector_id", None)
        return d
