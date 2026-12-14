"""PQC migration plans (human-tracked intent). Generation creates drafts; progress is verified by rescans only."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Index, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base, JSONType, Timestamped, UUIDPk, utcnow


class MigrationPlan(UUIDPk, Timestamped, Base):
    __tablename__ = "migration_plans"
    __table_args__ = (Index("ix_migration_plans_tenant_created", "tenant_id", "created_at"),)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    scan_id: Mapped[str | None] = mapped_column(ForeignKey("scan_jobs.id", ondelete="SET NULL"), nullable=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="draft", nullable=False)   # draft|approved|in_progress|closed
    source: Mapped[str] = mapped_column(String(30), default="deterministic", nullable=False)
    mapping_version: Mapped[str] = mapped_column(String(30), nullable=False)
    created_by: Mapped[str | None] = mapped_column(String(36))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
    items: Mapped[list[MigrationPlanItem]] = relationship(back_populates="plan", cascade="all, delete-orphan",
                                                          order_by="MigrationPlanItem.position")


class MigrationPlanItem(UUIDPk, Base):
    __tablename__ = "migration_plan_items"
    __table_args__ = (UniqueConstraint("plan_id", "asset_id", name="uq_migration_plan_items_plan_asset"),)
    plan_id: Mapped[str] = mapped_column(ForeignKey("migration_plans.id", ondelete="CASCADE"), index=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    position: Mapped[int] = mapped_column(default=0)
    asset_id: Mapped[str] = mapped_column(String(40), nullable=False)
    asset_name: Mapped[str] = mapped_column(Text)
    asset_type: Mapped[str] = mapped_column(String(40))
    provider: Mapped[str] = mapped_column(String(30))
    exposure: Mapped[str] = mapped_column(String(20), default="unknown")
    current_algorithm: Mapped[str | None] = mapped_column(String(120))
    cryptographic_purpose: Mapped[str | None] = mapped_column(String(40))
    recommended_algorithm: Mapped[str | None] = mapped_column(String(120))
    standard: Mapped[str | None] = mapped_column(String(80))
    rationale: Mapped[str] = mapped_column(Text)
    priority: Mapped[str] = mapped_column(String(20))           # worst existing finding severity (no re-rating)
    finding_ids: Mapped[list] = mapped_column(JSONType, default=list)
    status: Mapped[str] = mapped_column(String(20), default="planned")   # planned | manual_review
    plan: Mapped[MigrationPlan] = relationship(back_populates="items")
