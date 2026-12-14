from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base, JSONType, Timestamped, UUIDPk, utcnow


class ScanJob(UUIDPk, Timestamped, Base):
    __tablename__ = "scan_jobs"
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    configuration_id: Mapped[str | None] = mapped_column(
        ForeignKey("scan_configurations.id", ondelete="SET NULL"), index=True)
    created_by: Mapped[str | None] = mapped_column(String(36))
    name: Mapped[str | None] = mapped_column(String(200))
    # queued | running | completed | partial | failed | cancelled
    status: Mapped[str] = mapped_column(String(20), default="queued", index=True)
    phase: Mapped[str | None] = mapped_column(String(40))
    progress_pct: Mapped[float] = mapped_column(Float, default=0.0)
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    duration_seconds: Mapped[float | None] = mapped_column(Float)
    task_id: Mapped[str | None] = mapped_column(String(100))
    options: Mapped[dict] = mapped_column(JSONType, default=dict)
    configuration_snapshot: Mapped[dict] = mapped_column(JSONType, default=dict)  # non-secret only
    error_summary: Mapped[str | None] = mapped_column(Text)
    summary: Mapped[dict] = mapped_column(JSONType, default=dict)

    provider_runs: Mapped[list[ProviderRun]] = relationship(cascade="all, delete-orphan",
                                                            order_by="ProviderRun.started_at")
    __table_args__ = (Index("ix_scan_tenant_created", "tenant_id", "created_at"),)


class ScanStatusHistory(UUIDPk, Base):
    __tablename__ = "scan_status_history"
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan_jobs.id", ondelete="CASCADE"), index=True)
    status: Mapped[str] = mapped_column(String(20))
    phase: Mapped[str | None] = mapped_column(String(40))
    message: Mapped[str | None] = mapped_column(Text)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ProviderRun(UUIDPk, Base):
    __tablename__ = "provider_runs"
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan_jobs.id", ondelete="CASCADE"), index=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    provider_config_id: Mapped[str | None] = mapped_column(String(36))
    provider: Mapped[str] = mapped_column(String(30))
    label: Mapped[str | None] = mapped_column(String(200))
    # success | partial | failed | skipped | cancelled
    status: Mapped[str] = mapped_column(String(20))
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    resources_discovered: Mapped[int] = mapped_column(Integer, default=0)
    resources_inspected: Mapped[int] = mapped_column(Integer, default=0)
    resources_partial: Mapped[int] = mapped_column(Integer, default=0)
    resources_inaccessible: Mapped[int] = mapped_column(Integer, default=0)
    resources_unsupported: Mapped[int] = mapped_column(Integer, default=0)
    assets_found: Mapped[int] = mapped_column(Integer, default=0)
    message: Mapped[str | None] = mapped_column(Text)
    limitations: Mapped[list] = mapped_column(JSONType, default=list)


class DiscoveredResource(UUIDPk, Base):
    __tablename__ = "discovered_resources"
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan_jobs.id", ondelete="CASCADE"), index=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    provider: Mapped[str] = mapped_column(String(30))
    resource_type: Mapped[str] = mapped_column(String(80))
    resource_id: Mapped[str] = mapped_column(Text)
    name: Mapped[str | None] = mapped_column(String(300))
    # inspected | partial | inaccessible | unsupported | skipped
    status: Mapped[str] = mapped_column(String(20), index=True)
    detail: Mapped[str | None] = mapped_column(Text)
    location: Mapped[dict] = mapped_column(JSONType, default=dict)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class CollectionError(UUIDPk, Base):
    __tablename__ = "collection_errors"
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan_jobs.id", ondelete="CASCADE"), index=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    provider: Mapped[str] = mapped_column(String(30))
    resource_id: Mapped[str | None] = mapped_column(Text)
    operation: Mapped[str | None] = mapped_column(String(120))
    error_type: Mapped[str] = mapped_column(String(60))
    message: Mapped[str] = mapped_column(Text)  # sanitised
    retryable: Mapped[bool] = mapped_column(Boolean, default=False)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
