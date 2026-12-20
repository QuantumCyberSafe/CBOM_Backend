"""Per-scan threat telemetry: normalised security events and explainable threat detections."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, JSONType, UUIDPk


class SecurityEventRecord(UUIDPk, Base):
    __tablename__ = "security_events"
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan_jobs.id", ondelete="CASCADE"), index=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    event_id: Mapped[str] = mapped_column(String(40))
    provider: Mapped[str] = mapped_column(String(20))
    source: Mapped[str] = mapped_column(String(40))
    kind: Mapped[str] = mapped_column(String(20))
    event_time: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    event_type: Mapped[str | None] = mapped_column(String(200))
    classification: Mapped[str | None] = mapped_column(String(30))
    severity: Mapped[str] = mapped_column(String(20))
    actor: Mapped[str | None] = mapped_column(String(300))
    source_ip: Mapped[str | None] = mapped_column(String(64))
    outcome: Mapped[str] = mapped_column(String(20))
    resource_id: Mapped[str | None] = mapped_column(Text)
    data: Mapped[dict] = mapped_column(JSONType, default=dict)

    __table_args__ = (UniqueConstraint("scan_id", "event_id", name="uq_security_event_scan_event"),
                      Index("ix_security_events_scan_time", "scan_id", "event_time"))


class ThreatDetectionRecord(UUIDPk, Base):
    __tablename__ = "threat_detections"
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan_jobs.id", ondelete="CASCADE"), index=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    detection_id: Mapped[str] = mapped_column(String(20))
    detector_id: Mapped[str] = mapped_column(String(40))
    classification: Mapped[str] = mapped_column(String(30), index=True)
    severity: Mapped[str] = mapped_column(String(20), index=True)
    category: Mapped[str] = mapped_column(String(60))
    title: Mapped[str] = mapped_column(String(400))
    provider: Mapped[str] = mapped_column(String(20))
    first_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    event_count: Mapped[int] = mapped_column(Integer, default=0)
    data: Mapped[dict] = mapped_column(JSONType, default=dict)      # customer view of the detection

    __table_args__ = (UniqueConstraint("scan_id", "detection_id", name="uq_threat_detection_scan_detection"),)
