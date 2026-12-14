from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, Index, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.base import Base, JSONType, Timestamped, UUIDPk, utcnow


class Tenant(UUIDPk, Timestamped, Base):
    __tablename__ = "tenants"
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    users: Mapped[list[User]] = relationship(back_populates="tenant", cascade="all, delete-orphan")


class User(UUIDPk, Timestamped, Base):
    __tablename__ = "users"
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    email: Mapped[str] = mapped_column(String(320), unique=True, nullable=False)
    full_name: Mapped[str | None] = mapped_column(String(200))
    password_hash: Mapped[str] = mapped_column(String(300), nullable=False)
    role: Mapped[str] = mapped_column(String(20), default="analyst", nullable=False)  # admin|analyst|viewer
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    tenant: Mapped[Tenant] = relationship(back_populates="users")


class AuditLog(UUIDPk, Base):
    __tablename__ = "audit_logs"
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"))
    user_id: Mapped[str | None] = mapped_column(String(36))
    action: Mapped[str] = mapped_column(String(80), nullable=False)
    target_type: Mapped[str | None] = mapped_column(String(60))
    target_id: Mapped[str | None] = mapped_column(String(80))
    details: Mapped[dict] = mapped_column(JSONType, default=dict)  # always redacted before insert
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    __table_args__ = (Index("ix_audit_tenant_at", "tenant_id", "at"),)
