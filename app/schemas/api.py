"""API request / response models (customer-facing contract)."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, EmailStr, Field, SecretStr

from app.schemas.providers import ProviderConfigIn


# ------------------------------------------------------------------- auth --
class RegisterIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    organization: str = Field(min_length=2, max_length=200)
    email: EmailStr
    password: SecretStr = Field(min_length=12, max_length=256)
    full_name: str | None = Field(None, max_length=200)


class LoginIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: EmailStr
    password: SecretStr = Field(max_length=256)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    email: str
    full_name: str | None
    role: str
    is_active: bool
    tenant_id: str
    created_at: datetime


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    # Additive (D-14): the signed-in user, so clients need no extra /auth/me round trip. Older clients ignore it.
    user: UserOut | None = None


class UserCreateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: EmailStr
    password: SecretStr = Field(min_length=12, max_length=256)
    full_name: str | None = Field(None, max_length=200)
    role: str = Field("analyst", pattern="^(admin|analyst|viewer)$")


class LicenseActivateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    license_key: str = Field(min_length=20, max_length=10000)


# --------------------------------------------------------- configurations --
class ConfigurationIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=200)
    description: str | None = Field(None, max_length=2000)
    options: dict[str, Any] = Field(default_factory=dict)
    providers: list[ProviderConfigIn] = Field(min_length=1, max_length=50)


class ProviderConfigOut(BaseModel):
    id: str
    provider: str
    label: str | None
    enabled: bool
    auth_method: str | None
    settings: dict[str, Any]
    credentials_configured: bool
    credential_identifiers: dict[str, Any] = Field(default_factory=dict)   # non-secret, masked
    credentials_last_validated_at: datetime | None = None


class ConfigurationOut(BaseModel):
    id: str
    name: str
    description: str | None
    options: dict[str, Any]
    providers: list[ProviderConfigOut]
    created_at: datetime
    updated_at: datetime | None


class ValidateCredentialsIn(BaseModel):
    """Either an inline provider configuration, or a reference to a stored one."""

    model_config = ConfigDict(extra="forbid")
    provider_config: ProviderConfigIn | None = None
    configuration_id: str | None = None
    provider_config_id: str | None = None


class ValidationCheckOut(BaseModel):
    check: str
    passed: bool
    detail: str | None = None


class ValidateCredentialsOut(BaseModel):
    provider: str
    status: str
    valid: bool
    message: str | None
    checks: list[ValidationCheckOut]
    identity: dict[str, Any]


# ------------------------------------------------------------------- scans --
class ScanCreateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str | None = Field(None, max_length=200)
    configuration_id: str | None = None
    # ad-hoc scan: credentials are held as an *ephemeral* encrypted reference deleted when the scan ends
    providers: list[ProviderConfigIn] | None = Field(None, max_length=50)
    options: dict[str, Any] = Field(default_factory=dict)


class ProviderRunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    provider: str
    label: str | None
    status: str
    started_at: datetime | None
    finished_at: datetime | None
    resources_discovered: int
    resources_inspected: int
    resources_partial: int
    resources_inaccessible: int
    resources_unsupported: int
    assets_found: int
    message: str | None
    limitations: list[str]


class ScanOut(BaseModel):
    id: str
    name: str | None
    configuration_id: str | None
    status: str
    phase: str | None
    progress_pct: float
    cancel_requested: bool
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    duration_seconds: float | None
    error_summary: str | None
    providers: list[str]
    totals: dict[str, Any] | None = None


class ScanStatusOut(BaseModel):
    id: str
    status: str
    phase: str | None
    progress_pct: float
    cancel_requested: bool
    started_at: datetime | None
    finished_at: datetime | None
    duration_seconds: float | None
    provider_runs: list[ProviderRunOut]
    history: list[dict[str, Any]]


class RecommendationOut(BaseModel):
    finding_id: str
    source: str
    status: str
    model: str | None
    generated_at: datetime
    content: dict[str, Any]


class GenerateRecommendationsIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    finding_ids: list[str] | None = Field(None, max_length=500)
