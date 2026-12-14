from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, JSONType, Timestamped, UUIDPk, utcnow


class License(UUIDPk, Timestamped, Base):
    """Activated licence for a tenant (one active licence per tenant)."""

    __tablename__ = "licenses"
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    license_id: Mapped[str] = mapped_column(String(80), nullable=False)
    plan: Mapped[str] = mapped_column(String(20))                # trial | monthly | annual | enterprise
    licensee: Mapped[str] = mapped_column(String(200))
    issued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    features: Mapped[list] = mapped_column(JSONType, default=list)
    max_users: Mapped[int | None] = mapped_column(Integer)
    max_scans_per_month: Mapped[int | None] = mapped_column(Integer)
    max_targets_per_scan: Mapped[int | None] = mapped_column(Integer)
    license_key: Mapped[str] = mapped_column(Text)               # signed token (not secret; tamper-evident)
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    activated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    activated_by: Mapped[str | None] = mapped_column(String(36))
    last_validated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
