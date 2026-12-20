"""Configurable, documented threat-detection policy.

Defaults are conservative starting points. Override them server-wide with the ``THREAT_DETECTION_POLICY``
environment variable (JSON object with any subset of the fields below).

Thresholds are evaluated over a sliding window of ``correlation_window_minutes`` using event timestamps.
Aggregated telemetry rows (e.g. hourly Log Analytics summaries) contribute their event ``count``.
"""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class ThreatDetectionPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    correlation_window_minutes: int = Field(
        60, ge=1, le=10080,
        description="Sliding window for volume thresholds and for correlating detections that share a principal "
                    "or resource.")
    failed_signin_threshold: int = Field(
        10, ge=2, description="Failed sign-ins for one principal within the window -> brute-force indicator.")
    password_spray_user_threshold: int = Field(
        5, ge=2, description="Distinct principals with failed sign-ins from one source IP within the window -> "
                             "password-spray indicator.")
    access_denied_threshold: int = Field(
        20, ge=2, description="Authorization failures for one principal within the window -> permission "
                              "enumeration indicator.")
    bulk_key_access_threshold: int = Field(
        200, ge=2, description="Decrypt / unwrap / secret-read operations by one principal within the window -> "
                               "bulk key or secret access indicator.")
    mass_key_destruction_threshold: int = Field(
        3, ge=2, description="Distinct keys disabled / scheduled for deletion by one principal -> severity raised "
                             "to high.")
    include_provider_informational: bool = Field(
        False, description="Also report provider alerts / findings whose provider severity is informational.")


def load_policy(overrides: dict[str, Any] | None = None) -> ThreatDetectionPolicy:
    return ThreatDetectionPolicy(**(overrides or {}))
