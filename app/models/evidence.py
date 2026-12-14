from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, JSONType, UUIDPk


class EvidenceRecord(UUIDPk, Base):
    __tablename__ = "evidence_records"
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan_jobs.id", ondelete="CASCADE"), index=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    evidence_id: Mapped[str] = mapped_column(String(40), nullable=False)
    finding_id: Mapped[str | None] = mapped_column(String(40), index=True)
    asset_id: Mapped[str | None] = mapped_column(String(40), index=True)
    collector_name: Mapped[str] = mapped_column(String(60))
    source: Mapped[str] = mapped_column(Text)
    observed_value: Mapped[dict | list | str | None] = mapped_column(JSONType)
    expected_value: Mapped[dict | list | str | None] = mapped_column(JSONType)
    collection_time: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    confidence: Mapped[str] = mapped_column(String(10))
    related_resource: Mapped[str | None] = mapped_column(Text)
    collection_status: Mapped[str] = mapped_column(String(20))  # collected | partial | unavailable

    __table_args__ = (UniqueConstraint("scan_id", "evidence_id", name="uq_evidence_scan_evidence"),)
