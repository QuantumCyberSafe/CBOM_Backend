"""Connector API schemas. A connector is one provider entry (``ProviderConfiguration``) of a scan configuration."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.providers import ProviderConfigIn


class ConnectorOut(BaseModel):
    id: str
    configuration_id: str
    configuration_name: str
    provider: str
    label: str | None
    enabled: bool
    auth_method: str | None
    settings: dict[str, Any]
    credentials_configured: bool
    credential_identifiers: dict[str, Any]           # masked, non-secret identifiers only
    credentials_last_validated_at: datetime | None
    status: str                                      # connected | attention | not_connected | disabled
    last_run_status: str | None
    last_run_finished_at: datetime | None
    created_at: datetime


class ConnectorTestIn(BaseModel):
    """Test a stored connector (``connector_id``) or an unsaved configuration (``provider_config``)."""

    model_config = ConfigDict(extra="forbid")
    connector_id: str | None = None
    provider_config: ProviderConfigIn | None = None


class SampleScanIn(BaseModel):
    """Try Sample Scan: provider names only. Settings, fixtures and auth are pinned server-side."""

    model_config = ConfigDict(extra="forbid")
    providers: list[Literal["azure", "aws", "gcp", "snowflake"]] = Field(min_length=1, max_length=4)
    name: str | None = Field(None, max_length=120)          # accepted for symmetry; the label is always prefixed
