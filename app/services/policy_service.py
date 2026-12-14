"""Security policies over the existing finding rules (D-8).

The policy catalogue is the engine's rule set (one policy per rule, ``policy_key`` = rule id), seeded per tenant on
first use. ``violations`` are the findings of the policy's rules in the tenant's latest full scan; disabled policies
are not evaluated (``violations: null``). The platform is read-only, so the only mode is ``audit``: it reports, it
never blocks or changes anything. Every change bumps ``version``, writes a version row and an audit entry.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.exceptions import NotFoundError, ValidationFailedError
from app.engine.findings.rules import RULES_BY_ID
from app.models.finding import Finding
from app.models.policy import SecurityPolicy, SecurityPolicyVersion
from app.services import dashboard_service as dash
from app.services.audit import audit

CATALOGUE_VERSION = "rules/1.0"
MODES = ("audit",)


def _catalogue() -> list[dict[str, Any]]:
    return [{"policy_key": r.rule_id, "name": r.name, "framework": r.category, "description": r.recommendation,
             "rule_ids": [r.rule_id]} for r in sorted(RULES_BY_ID.values(), key=lambda r: r.rule_id)]


def ensure_seeded(db: Session, tenant_id: str) -> None:
    have = set(db.scalars(select(SecurityPolicy.policy_key).where(SecurityPolicy.tenant_id == tenant_id)))
    missing = [c for c in _catalogue() if c["policy_key"] not in have]
    if not missing:
        return
    for c in missing:
        db.add(SecurityPolicy(tenant_id=tenant_id, catalogue_version=CATALOGUE_VERSION, enabled=True, mode="audit",
                              version=1, **c))
    try:
        db.commit()
    except IntegrityError:          # a concurrent request seeded the same tenant first
        db.rollback()


def _violations(db: Session, tenant_id: str) -> tuple[Any, Counter]:
    scan = dash.latest_full_scan(db, tenant_id)
    if scan is None:
        return None, Counter()
    rows = db.execute(select(Finding.rule_id, func.count()).where(Finding.scan_id == scan.id,
                                                                  Finding.tenant_id == tenant_id)
                      .group_by(Finding.rule_id)).all()
    return scan, Counter({r: int(n) for r, n in rows})


def _out(p: SecurityPolicy, scan, counts: Counter) -> dict[str, Any]:
    evaluated = p.enabled and scan is not None
    return {"id": p.id, "policy_key": p.policy_key, "name": p.name, "description": p.description,
            "framework": p.framework, "rule_ids": list(p.rule_ids or []), "enabled": p.enabled, "mode": p.mode,
            "version": p.version, "catalogue_version": p.catalogue_version,
            "violations": sum(counts.get(r, 0) for r in p.rule_ids or []) if evaluated else None,
            "evaluated_scan_id": scan.id if evaluated else None,
            "updated_by": p.updated_by, "updated_at": dash.utc(p.updated_at)}


def list_policies(db: Session, tenant_id: str, *, enabled: bool | None, framework: str | None, q: str | None,
                  offset: int, limit: int) -> tuple[list[dict[str, Any]], int]:
    ensure_seeded(db, tenant_id)
    stmt = select(SecurityPolicy).where(SecurityPolicy.tenant_id == tenant_id)
    if enabled is not None:
        stmt = stmt.where(SecurityPolicy.enabled.is_(enabled))
    if framework:
        stmt = stmt.where(SecurityPolicy.framework == framework)
    if q:
        like = f"%{q.lower()}%"
        stmt = stmt.where(func.lower(SecurityPolicy.name).like(like) | func.lower(SecurityPolicy.policy_key).like(like))
    total = int(db.scalar(select(func.count()).select_from(stmt.subquery())) or 0)
    rows = db.scalars(stmt.order_by(SecurityPolicy.policy_key, SecurityPolicy.id).offset(offset).limit(limit))
    scan, counts = _violations(db, tenant_id)
    return [_out(p, scan, counts) for p in rows], total


def update_policy(db: Session, tenant_id: str, user_id: str, policy_id: str, *, enabled: bool | None,
                  mode: str | None) -> dict[str, Any]:
    ensure_seeded(db, tenant_id)
    p = db.get(SecurityPolicy, policy_id)
    if p is None or p.tenant_id != tenant_id:
        raise NotFoundError("Policy not found.")
    if mode is not None and mode not in MODES:
        raise ValidationFailedError("Only 'audit' mode is supported: QuantumCyberSafe is read-only and reports "
                                    "violations; it never blocks or changes customer systems.",
                                    code="mode_not_supported")
    before = {"enabled": p.enabled, "mode": p.mode}
    if enabled is not None:
        p.enabled = enabled
    if mode is not None:
        p.mode = mode
    if {"enabled": p.enabled, "mode": p.mode} != before:
        p.version += 1
        p.updated_by = user_id
        p.updated_at = datetime.now(timezone.utc)
        db.add(SecurityPolicyVersion(policy_id=p.id, tenant_id=tenant_id, version=p.version, enabled=p.enabled,
                                     mode=p.mode, changed_by=user_id))
        audit(db, tenant_id=tenant_id, user_id=user_id, action="policy.update", target_type="policy", target_id=p.id,
              details={"policy_key": p.policy_key, "before": before, "after": {"enabled": p.enabled, "mode": p.mode},
                       "version": p.version})
    db.commit()
    scan, counts = _violations(db, tenant_id)
    return _out(p, scan, counts)
