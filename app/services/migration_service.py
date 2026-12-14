"""PQC migration plans: draft generation from a scan's quantum-vulnerable inventory, and listing.

* Items come only from assets the existing engine classified ``quantum_vulnerable``.
* ``recommended_algorithm`` comes from a versioned, referenced replacement table (D-6) chosen by the asset's
  cryptographic purpose; when the purpose cannot be determined the item is ``manual_review`` with no recommendation.
* ``priority`` is the worst existing finding severity on the asset (no re-rating); the rationale carries the
  existing finding recommendation text.
* Generation never marks anything migrated. Listing reports a read-only verification against the tenant's latest
  full scan: an item counts as verified only when that newer scan observes the asset and it is no longer
  quantum-vulnerable.
"""
from __future__ import annotations

from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.exceptions import ConflictError, ValidationFailedError
from app.models.asset import CryptoAsset
from app.models.finding import Finding
from app.models.migration import MigrationPlan, MigrationPlanItem
from app.models.scan import ScanJob
from app.schemas.enums import QuantumClass
from app.services import dashboard_service as dash

MAPPING_VERSION = "pqc-mapping/1.0"
FIPS203 = "NIST FIPS 203 (ML-KEM)"
FIPS204 = "NIST FIPS 204 (ML-DSA)"
REFERENCES = {
    FIPS203: "https://csrc.nist.gov/pubs/fips/203/final",
    FIPS204: "https://csrc.nist.gov/pubs/fips/204/final",
    "NIST FIPS 205 (SLH-DSA)": "https://csrc.nist.gov/pubs/fips/205/final",
    "NIST IR 8547 (transition)": "https://csrc.nist.gov/pubs/ir/8547/ipd",
}
_SIGNATURE = {"signature", "authentication"}
_KEM = {"key_exchange", "encryption", "key_wrapping", "transport_security", "data_at_rest_encryption"}
_SEV_RANK = {s: i for i, s in enumerate(reversed(dash.SEVERITIES))}          # unknown=0 … critical=5
_EXPOSURE = {"internet": 0, "internal": 1, "unknown": 2}


def replacement(asset: CryptoAsset) -> tuple[str | None, str | None, str]:
    """(recommended algorithm, standard, reason) for a quantum-vulnerable asset."""
    purpose = asset.cryptographic_purpose or "unknown"
    if asset.asset_type == "protocol" and (asset.protocol or {}).get("name") == "tls":
        return ("X25519MLKEM768 (hybrid TLS key exchange)", FIPS203,
                "TLS key exchange relies on quantum-vulnerable (EC)DH; hybrid ML-KEM key exchange protects "
                "recorded traffic.")
    if asset.asset_type == "certificate" or purpose in _SIGNATURE:
        return ("ML-DSA-65", FIPS204, "Signature / authentication key: replace with ML-DSA "
                                      "(SLH-DSA, FIPS 205, as a conservative alternative).")
    if purpose in _KEM:
        return ("ML-KEM-768", FIPS203, "Key establishment / encryption key: replace with ML-KEM.")
    return (None, None, "The cryptographic purpose could not be determined from the evidence; review manually to "
                        "choose ML-KEM (key establishment) or ML-DSA (signatures).")


def generate(db: Session, tenant_id: str, user_id: str, scan_id: str | None, name: str | None) -> MigrationPlan:
    scan = dash.resolve_scan(db, tenant_id, scan_id)
    if scan is None:
        raise ConflictError("No completed scan is available to generate a migration plan from.")
    if not dash._is_full(scan):
        raise ConflictError("Migration plans are generated from a completed or partial full scan.")
    assets = list(db.scalars(select(CryptoAsset).where(
        CryptoAsset.scan_id == scan.id, CryptoAsset.tenant_id == tenant_id,
        CryptoAsset.quantum_classification == QuantumClass.QUANTUM_VULNERABLE.value)))
    if not assets:
        raise ValidationFailedError("The scan has no quantum-vulnerable assets; there is nothing to plan.",
                                    code="nothing_to_plan")
    by_asset: dict[str, list[Finding]] = {}
    for f in db.scalars(select(Finding).where(Finding.scan_id == scan.id, Finding.tenant_id == tenant_id,
                                              Finding.asset_id.in_([a.asset_id for a in assets]))):
        by_asset.setdefault(f.asset_id, []).append(f)

    def worst(aid: str) -> str:
        fs = by_asset.get(aid) or []
        return max((f.severity for f in fs), key=lambda s: _SEV_RANK.get(s, 0)) if fs else "unknown"

    ordered = sorted(assets, key=lambda a: (-_SEV_RANK.get(worst(a.asset_id), 0), _EXPOSURE.get(a.exposure, 3),
                                            a.provider, a.asset_name, a.asset_id))
    plan = MigrationPlan(tenant_id=tenant_id, scan_id=scan.id, created_by=user_id, status="draft",
                         source="deterministic", mapping_version=MAPPING_VERSION,
                         name=name or f"PQC migration plan ({scan.name or scan.id[:8]})")
    db.add(plan)
    db.flush()
    for i, a in enumerate(ordered):
        rec, std, reason = replacement(a)
        fs = sorted(by_asset.get(a.asset_id) or [], key=lambda f: f.finding_id)
        texts = list(dict.fromkeys(f.recommendation for f in fs if f.recommendation))
        plan.items.append(MigrationPlanItem(
            tenant_id=tenant_id, position=i, asset_id=a.asset_id, asset_name=a.asset_name, asset_type=a.asset_type,
            provider=a.provider, exposure=a.exposure or "unknown", current_algorithm=a.algorithm,
            cryptographic_purpose=a.cryptographic_purpose, recommended_algorithm=rec, standard=std,
            rationale=" ".join([reason, *texts])[:4000], priority=worst(a.asset_id),
            finding_ids=[f.finding_id for f in fs], status="planned" if rec else "manual_review"))
    db.flush()
    return plan


def _verification(db: Session, plan: MigrationPlan) -> tuple[dict[str, Any], dict[str, str]]:
    latest = dash.latest_full_scan(db, plan.tenant_id)
    if latest is None or latest.id == plan.scan_id or (
            plan.scan_id and (base := db.get(ScanJob, plan.scan_id)) is not None and base.finished_at and
            latest.finished_at and dash.utc(latest.finished_at) <= dash.utc(base.finished_at)):
        return {"checked_against_scan_id": None, "verified": 0, "still_vulnerable": 0, "not_observed": 0}, {}
    ids = [i.asset_id for i in plan.items]
    current = dict(db.execute(select(CryptoAsset.asset_id, CryptoAsset.quantum_classification).where(
        CryptoAsset.scan_id == latest.id, CryptoAsset.tenant_id == plan.tenant_id,
        CryptoAsset.asset_id.in_(ids))).all())
    states = {}
    for aid in ids:
        qc = current.get(aid)
        states[aid] = ("not_observed" if qc is None else
                       "still_vulnerable" if qc == QuantumClass.QUANTUM_VULNERABLE.value else "verified")
    counts = {k: sum(1 for v in states.values() if v == k) for k in ("verified", "still_vulnerable", "not_observed")}
    return {"checked_against_scan_id": latest.id, **counts}, states


def plan_out(db: Session, plan: MigrationPlan, include_items: bool = True) -> dict[str, Any]:
    verification, states = _verification(db, plan)
    out = {"id": plan.id, "name": plan.name, "status": plan.status, "source": plan.source,
           "mapping_version": plan.mapping_version, "scan_id": plan.scan_id, "created_by": plan.created_by,
           "created_at": dash.utc(plan.created_at), "updated_at": dash.utc(plan.updated_at),
           "item_count": len(plan.items),
           "items_by_priority": {s: sum(1 for i in plan.items if i.priority == s) for s in dash.SEVERITIES},
           "manual_review": sum(1 for i in plan.items if i.status == "manual_review"),
           "verification": verification, "references": REFERENCES}
    if include_items:
        out["items"] = [{"id": i.id, "position": i.position, "asset_id": i.asset_id, "asset_name": i.asset_name,
                         "asset_type": i.asset_type, "provider": i.provider, "exposure": i.exposure,
                         "current_algorithm": i.current_algorithm, "cryptographic_purpose": i.cryptographic_purpose,
                         "recommended_algorithm": i.recommended_algorithm, "standard": i.standard,
                         "rationale": i.rationale, "priority": i.priority, "finding_ids": list(i.finding_ids or []),
                         "status": i.status, "verification_status": states.get(i.asset_id, "pending_rescan")}
                        for i in plan.items]
    return out


def list_plans(db: Session, tenant_id: str, *, status: str | None, include_items: bool, offset: int,
               limit: int) -> tuple[list[dict[str, Any]], int]:
    q = select(MigrationPlan).where(MigrationPlan.tenant_id == tenant_id)
    if status:
        q = q.where(MigrationPlan.status == status)
    total = int(db.scalar(select(func.count()).select_from(q.subquery())) or 0)
    plans = db.scalars(q.order_by(MigrationPlan.created_at.desc(), MigrationPlan.id.desc()).offset(offset).limit(limit))
    return [plan_out(db, p, include_items) for p in plans], total
