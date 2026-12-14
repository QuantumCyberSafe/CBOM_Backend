"""Audit log helper — details are always redacted before insert."""
from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from app.core.redaction import redact_mapping
from app.models.user import AuditLog


def audit(db: Session, *, tenant_id: str, user_id: str | None, action: str, target_type: str | None = None,
          target_id: str | None = None, details: dict[str, Any] | None = None) -> None:
    db.add(AuditLog(tenant_id=tenant_id, user_id=user_id, action=action, target_type=target_type,
                    target_id=target_id, details=redact_mapping(details or {})))
