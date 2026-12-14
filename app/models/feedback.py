"""Public website records (not tenant-owned): customer feedback (moderated, ``pending_review``) and enquiries."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import Boolean, DateTime, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, Timestamped, UUIDPk


class CustomerFeedback(UUIDPk, Timestamped, Base):
    __tablename__ = "customer_feedback"
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    role: Mapped[str | None] = mapped_column(String(120))
    organisation: Mapped[str | None] = mapped_column(String(160))
    category: Mapped[str] = mapped_column(String(80), nullable=False)
    rating: Mapped[int] = mapped_column(Integer, nullable=False)
    comment: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(20), default="pending_review", nullable=False, index=True)
    verified: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    helpful_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    submitter_ip_hash: Mapped[str | None] = mapped_column(String(64))  # keyed HMAC, never the raw address


class ContactEnquiry(UUIDPk, Timestamped, Base):
    """Website enquiry (not tenant-owned). Stored before e-mail delivery so nothing is lost when Resend fails."""
    __tablename__ = "contact_enquiries"
    full_name: Mapped[str] = mapped_column(String(120), nullable=False)
    work_email: Mapped[str] = mapped_column(String(320), nullable=False, index=True)
    inquiry_type: Mapped[str] = mapped_column(String(100), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    # received -> delivered | delivery_failed
    delivery_status: Mapped[str] = mapped_column(String(20), default="received", nullable=False, index=True)
    email_id: Mapped[str | None] = mapped_column(String(120))
    delivered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    submitter_ip_hash: Mapped[str | None] = mapped_column(String(64))  # keyed HMAC, never the raw address
