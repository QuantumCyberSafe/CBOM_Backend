from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Integer, LargeBinary, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, JSONType, UUIDPk, utcnow


class CbomRecord(UUIDPk, Base):
    __tablename__ = "cbom_records"
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan_jobs.id", ondelete="CASCADE"), unique=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    serial_number: Mapped[str] = mapped_column(String(60))
    spec_version: Mapped[str] = mapped_column(String(10), default="1.6")
    document: Mapped[dict] = mapped_column(JSONType)
    validation_status: Mapped[str] = mapped_column(String(20))  # valid | invalid | not_validated
    validation_errors: Mapped[list] = mapped_column(JSONType, default=list)
    sha256: Mapped[str] = mapped_column(String(64))
    generated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class ReportRecord(UUIDPk, Base):
    __tablename__ = "report_records"
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan_jobs.id", ondelete="CASCADE"), index=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    report_type: Mapped[str] = mapped_column(String(30))  # summary | findings_json | findings_csv | html
    file_name: Mapped[str] = mapped_column(String(120))
    content_type: Mapped[str] = mapped_column(String(80))
    content: Mapped[bytes] = mapped_column(LargeBinary)
    sha256: Mapped[str] = mapped_column(String(64))
    size_bytes: Mapped[int] = mapped_column(Integer)
    metadata_: Mapped[dict] = mapped_column("metadata", JSONType, default=dict)
    generated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    __table_args__ = (UniqueConstraint("scan_id", "report_type", name="uq_report_scan_type"),)
