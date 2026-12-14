"""Common normalised cryptographic asset model emitted by every collector."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.enums import (AssetType, ClassicalStatus, CryptoPurpose, EvidenceStatus, Exposure, Layer,
                               Provider, QuantumClass)


class AssetLocation(BaseModel):
    """Where an asset was observed. Only fields backed by collector evidence are populated."""

    account: str | None = None
    subscription: str | None = None
    project: str | None = None
    region: str | None = None
    resource_group: str | None = None
    service: str | None = None
    resource: str | None = None          # canonical resource identifier (ARN, Azure resource id, …)
    resource_name: str | None = None
    vault: str | None = None
    key_ring: str | None = None
    database: str | None = None
    schema_: str | None = Field(default=None, alias="schema")
    table: str | None = None
    account_parameter: str | None = None
    repository: str | None = None
    file_path: str | None = None
    line_number: int | None = None
    function: str | None = None
    module: str | None = None
    library: str | None = None
    host: str | None = None
    ip_address: str | None = None
    port: int | None = None
    endpoint: str | None = None
    cluster: str | None = None
    namespace: str | None = None
    kubernetes_resource: str | None = None

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    def compact(self) -> dict[str, Any]:
        return {k: v for k, v in self.model_dump(by_alias=True).items() if v not in (None, "")}

    def display(self) -> str:
        parts = [f"{k}={v}" for k, v in self.compact().items()]
        return "; ".join(parts) if parts else "not available"


class CertificateMetadata(BaseModel):
    subject: str | None = None
    issuer: str | None = None
    serial_number: str | None = None
    not_before: datetime | None = None
    not_after: datetime | None = None
    self_signed: bool | None = None
    is_ca: bool | None = None
    subject_alternative_names: list[str] = Field(default_factory=list)
    fingerprint_sha256: str | None = None
    public_key_algorithm: str | None = None
    public_key_size: int | None = None
    public_key_curve: str | None = None
    signature_algorithm: str | None = None
    signature_hash_algorithm: str | None = None
    chain_position: int | None = None   # 0 = leaf as presented by the endpoint
    issuer_type: str | None = None      # e.g. Azure "Self", "DigiCert"; ACM "AMAZON_ISSUED"
    in_use: bool | None = None


class RotationPolicy(BaseModel):
    # enabled | disabled | not_configured | not_supported | unknown
    status: str = "unknown"
    rotation_interval_days: float | None = None
    next_rotation: datetime | None = None
    last_rotated: datetime | None = None
    expiry_time: str | None = None
    source: str | None = None


class EncryptionConfiguration(BaseModel):
    enabled: bool | None = None                   # None = not determined
    scope: str | None = None                      # e.g. "data-at-rest", "in-transit", "staged-files"
    key_management: str | None = None             # provider_managed | customer_managed | unknown
    https_only: bool | None = None
    minimum_tls_version: str | None = None
    details: dict[str, Any] = Field(default_factory=dict)


class ProtocolDetails(BaseModel):
    name: str                                     # tls | ssh | mtls
    versions_accepted: list[str] = Field(default_factory=list)
    versions_rejected: list[str] = Field(default_factory=list)
    versions_not_tested: list[str] = Field(default_factory=list)
    minimum_version: str | None = None            # configured minimum (policies/configs)
    cipher_suites: list[str] = Field(default_factory=list)
    key_exchange: list[str] = Field(default_factory=list)
    host_key_algorithms: list[str] = Field(default_factory=list)
    macs: list[str] = Field(default_factory=list)
    mode: str | None = None                       # e.g. Istio STRICT / PERMISSIVE / DISABLE
    policy_name: str | None = None


class KeyMetadata(BaseModel):
    key_id: str | None = None                     # provider key identifier (never key material)
    key_type: str | None = None                   # RSA / EC / oct / RSA-HSM …
    key_state: str | None = None                  # enabled | disabled | pending_deletion | …
    key_manager: str | None = None                # customer | provider
    key_usage: list[str] = Field(default_factory=list)
    protection_level: str | None = None           # software | hsm | external
    created: datetime | None = None
    expires: datetime | None = None
    storage: str | None = None                    # kms | file | source_code | k8s_secret
    file_protection: str | None = None            # encrypted | unencrypted | unknown
    file_permissions: str | None = None           # e.g. 0644
    fingerprint: str | None = None                # SHA-256 of public key only


class NormalizedAsset(BaseModel):
    """Normalised cryptographic asset. ``asset_id`` is deterministic (see engine.normalization)."""
    model_config = ConfigDict(use_enum_values=False)

    asset_id: str | None = None
    asset_type: AssetType
    asset_name: str
    identity: str                                  # stable identity used for asset_id (resource id + facet)
    algorithm: str | None = None
    algorithm_family: str | None = None
    key_size: int | None = None
    curve: str | None = None
    hash_algorithm: str | None = None
    signature_algorithm: str | None = None
    mode: str | None = None
    cryptographic_purpose: CryptoPurpose = CryptoPurpose.UNKNOWN
    provider: Provider
    affected_layer: Layer
    location: AssetLocation = Field(default_factory=AssetLocation)
    certificate_metadata: CertificateMetadata | None = None
    validity_start: datetime | None = None
    validity_end: datetime | None = None
    rotation_policy: RotationPolicy | None = None
    encryption_configuration: EncryptionConfiguration | None = None
    protocol: ProtocolDetails | None = None
    key_metadata: KeyMetadata | None = None
    attributes: dict[str, Any] = Field(default_factory=dict)
    occurrences: list[dict[str, Any]] = Field(default_factory=list)
    exposure: Exposure = Exposure.UNKNOWN
    source_collector: str
    evidence_status: EvidenceStatus
    evidence_source: str | None = None             # API call / command / file that produced it
    collection_time: datetime
    observed_values: dict[str, Any] = Field(default_factory=dict)  # raw, non-secret values for evidence
    raw_metadata_reference: str | None = None
    # Populated by the assessment engine, not collectors:
    classical_status: ClassicalStatus | None = None
    quantum_classification: QuantumClass = QuantumClass.NOT_ASSESSED
    nist_quantum_level: int | None = None
    classical_security_bits: int | None = None


class AssetOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    asset_id: str
    asset_type: str
    asset_name: str
    algorithm: str | None
    algorithm_family: str | None
    key_size: int | None
    curve: str | None
    hash_algorithm: str | None
    signature_algorithm: str | None
    mode: str | None
    cryptographic_purpose: str | None
    provider: str
    affected_layer: str
    location: dict[str, Any]
    certificate_metadata: dict[str, Any] | None
    validity_start: datetime | None
    validity_end: datetime | None
    rotation_policy: dict[str, Any] | None
    encryption_configuration: dict[str, Any] | None
    protocol: dict[str, Any] | None
    key_metadata: dict[str, Any] | None
    attributes: dict[str, Any]
    occurrences: list[dict[str, Any]]
    exposure: str
    source_collector: str
    evidence_status: str
    evidence_source: str | None
    collection_time: datetime
    classical_status: str | None
    quantum_classification: str
    nist_quantum_level: int | None
    classical_security_bits: int | None
    raw_metadata_reference: str | None
