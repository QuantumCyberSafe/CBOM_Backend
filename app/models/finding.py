from __future__ import annotations

from sqlalchemy import ForeignKey, Index, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base, JSONType, Timestamped, UUIDPk


class Finding(UUIDPk, Timestamped, Base):
    __tablename__ = "findings"
    scan_id: Mapped[str] = mapped_column(ForeignKey("scan_jobs.id", ondelete="CASCADE"), index=True)
    tenant_id: Mapped[str] = mapped_column(ForeignKey("tenants.id", ondelete="CASCADE"), index=True)
    finding_id: Mapped[str] = mapped_column(String(40), nullable=False)
    rule_id: Mapped[str] = mapped_column(String(60), index=True)
    finding_name: Mapped[str] = mapped_column(String(200))
    category: Mapped[str] = mapped_column(String(80), index=True)
    attack_name: Mapped[str] = mapped_column(String(200))
    threat_scenario: Mapped[str] = mapped_column(Text)
    threat_mapping_id: Mapped[str | None] = mapped_column(String(60))
    affected_layer: Mapped[str] = mapped_column(String(30), index=True)
    provider: Mapped[str] = mapped_column(String(30), index=True)
    location: Mapped[dict] = mapped_column(JSONType, default=dict)
    affected_asset: Mapped[dict] = mapped_column(JSONType, default=dict)
    asset_id: Mapped[str | None] = mapped_column(String(40), index=True)
    severity: Mapped[str] = mapped_column(String(20), index=True)
    status: Mapped[str] = mapped_column(String(30), index=True)
    description: Mapped[str] = mapped_column(Text)
    security_impact: Mapped[str] = mapped_column(Text)
    recommendation: Mapped[str] = mapped_column(Text)
    references: Mapped[list] = mapped_column(JSONType, default=list)
    evidence: Mapped[dict] = mapped_column(JSONType, default=dict)  # denormalised copy of EvidenceRecord
    evidence_id: Mapped[str | None] = mapped_column(String(40))
    severity_rationale: Mapped[list] = mapped_column(JSONType, default=list)
    cwe: Mapped[list] = mapped_column(JSONType, default=list)

    __table_args__ = (
        UniqueConstraint("scan_id", "finding_id", name="uq_finding_scan_finding"),
        Index("ix_finding_scan_severity", "scan_id", "severity"),
    )
