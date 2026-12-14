from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, LargeBinary, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base, JSONType, Timestamped, UUIDPk, utcnow


class ScanConfiguration(UUIDPk, Timestamped, Base):
    __tablename__ = "scan_configurations"
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    created_by: Mapped[str | None] = mapped_column(String(36))
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str | None] = mapped_column(Text)
    options: Mapped[dict] = mapped_column(JSONType, default=dict)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
    providers: Mapped[list[ProviderConfiguration]] = relationship(
        back_populates="configuration", cascade="all, delete-orphan", order_by="ProviderConfiguration.position")


class ProviderConfiguration(UUIDPk, Timestamped, Base):
    """Non-secret provider settings. Secrets live only in CredentialReference (encrypted)."""
    __tablename__ = "provider_configurations"
    configuration_id: Mapped[str] = mapped_column(ForeignKey("scan_configurations.id", ondelete="CASCADE"),
                                                  index=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    position: Mapped[int] = mapped_column(default=0)
    provider: Mapped[str] = mapped_column(String(30), nullable=False)
    label: Mapped[str | None] = mapped_column(String(200))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    auth_method: Mapped[str | None] = mapped_column(String(40))
    settings: Mapped[dict] = mapped_column(JSONType, default=dict)
    credential_ref_id: Mapped[str | None] = mapped_column(
        ForeignKey("credential_references.id", ondelete="SET NULL"))
    configuration: Mapped[ScanConfiguration] = relationship(back_populates="providers")


class CredentialReference(UUIDPk, Timestamped, Base):
    """Encrypted credential bundle. Never serialised in API responses or reports."""
    __tablename__ = "credential_references"
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    provider: Mapped[str] = mapped_column(String(30), nullable=False)
    auth_method: Mapped[str] = mapped_column(String(40), nullable=False)
    encrypted_bundle: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    # Public identifiers only (e.g. client_id, account, user) — used for display and audit.
    identifiers: Mapped[dict] = mapped_column(JSONType, default=dict)
    ephemeral: Mapped[bool] = mapped_column(Boolean, default=False)
    scan_job_id: Mapped[str | None] = mapped_column(String(36))
    last_validated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    __table_args__ = (Index("ix_cred_tenant_provider", "tenant_id", "provider"),)
