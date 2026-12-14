from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, JSONType, UUIDPk


class CryptoAsset(UUIDPk, Base):
    """Normalised cryptographic asset. Certificate / key / protocol metadata are typed JSON
    sub-documents (validated by app.schemas.asset) to avoid duplicating rows per facet."""
    __tablename__ = "crypto_assets"
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan_jobs.id", ondelete="CASCADE"), index=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    asset_id: Mapped[str] = mapped_column(String(40), nullable=False)
    asset_type: Mapped[str] = mapped_column(String(40), index=True)
    asset_name: Mapped[str] = mapped_column(Text)
    algorithm: Mapped[str | None] = mapped_column(String(120), index=True)
    algorithm_family: Mapped[str | None] = mapped_column(String(60))
    key_size: Mapped[int | None] = mapped_column(Integer)
    curve: Mapped[str | None] = mapped_column(String(60))
    hash_algorithm: Mapped[str | None] = mapped_column(String(60))
    signature_algorithm: Mapped[str | None] = mapped_column(String(120))
    mode: Mapped[str | None] = mapped_column(String(20))
    cryptographic_purpose: Mapped[str | None] = mapped_column(String(40))
    provider: Mapped[str] = mapped_column(String(30), index=True)
    affected_layer: Mapped[str] = mapped_column(String(30), index=True)
    location: Mapped[dict] = mapped_column(JSONType, default=dict)
    certificate_metadata: Mapped[dict | None] = mapped_column(JSONType)
    validity_start: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    validity_end: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    rotation_policy: Mapped[dict | None] = mapped_column(JSONType)
    encryption_configuration: Mapped[dict | None] = mapped_column(JSONType)
    protocol: Mapped[dict | None] = mapped_column(JSONType)
    key_metadata: Mapped[dict | None] = mapped_column(JSONType)
    attributes: Mapped[dict] = mapped_column(JSONType, default=dict)
    occurrences: Mapped[list] = mapped_column(JSONType, default=list)
    exposure: Mapped[str] = mapped_column(String(20), default="unknown")
    source_collector: Mapped[str] = mapped_column(String(60))
    evidence_status: Mapped[str] = mapped_column(String(30))
    evidence_source: Mapped[str | None] = mapped_column(Text)
    collection_time: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    classical_status: Mapped[str | None] = mapped_column(String(30))
    quantum_classification: Mapped[str] = mapped_column(String(30), index=True)
    nist_quantum_level: Mapped[int | None] = mapped_column(Integer)
    classical_security_bits: Mapped[int | None] = mapped_column(Integer)
    raw_metadata_reference: Mapped[str | None] = mapped_column(Text)
    observed_values: Mapped[dict] = mapped_column(JSONType, default=dict)

    __table_args__ = (
        UniqueConstraint("scan_id", "asset_id", name="uq_asset_scan_asset"),
        Index("ix_asset_scan_type", "scan_id", "asset_type"),
    )
