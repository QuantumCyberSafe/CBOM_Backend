"""Commercial licensing: signed licence keys, activation, expiry, feature and usage limits.

Licence key format (tamper-evident, verified offline with the vendor's Ed25519 *public* key):

    QSAFE1.<base64url(JSON payload)>.<base64url(Ed25519 signature over "QSAFE1.<payload>")>

Payload fields: license_id, plan (trial|monthly|annual|enterprise), licensee, issued_at, expires_at (ISO-8601),
features (list), max_users, max_scans_per_month, max_targets_per_scan (null = unlimited), tenant_id (optional
binding). The vendor's private signing key is never part of this code base or deployment.

When ``license_enforcement`` is disabled (development / test only), a clearly-labelled ``development``
entitlement with all features is returned so the product can be developed without a licence.
"""
from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.exceptions import AppError, PermissionDeniedError, ValidationFailedError
from app.models.license import License
from app.models.scan import ScanJob
from app.models.user import User

PREFIX = "QSAFE1"
PLANS = ("trial", "monthly", "annual", "enterprise")
PROVIDER_FEATURES = {f"provider:{p}" for p in ("azure", "aws", "gcp", "snowflake", "network", "host", "application",
                                               "kubernetes", "database")}
OTHER_FEATURES = {"ai_recommendations", "html_reports", "cbom_export", "api_access", "scheduled_scans"}
ALL_FEATURES = PROVIDER_FEATURES | OTHER_FEATURES


class LicenseError(AppError):
    status_code = 402
    code = "license_required"


@dataclass
class Entitlement:
    status: str                        # active | expired | not_activated | invalid | development
    plan: str | None = None
    licensee: str | None = None
    license_id: str | None = None
    expires_at: datetime | None = None
    features: set[str] = field(default_factory=set)
    max_users: int | None = None
    max_scans_per_month: int | None = None
    max_targets_per_scan: int | None = None

    @property
    def usable(self) -> bool:
        return self.status in ("active", "development")

    def public(self) -> dict[str, Any]:
        return {"status": self.status, "plan": self.plan, "licensee": self.licensee, "license_id": self.license_id,
                "expires_at": self.expires_at.isoformat() if self.expires_at else None,
                "features": sorted(self.features), "limits": {"max_users": self.max_users,
                                                              "max_scans_per_month": self.max_scans_per_month,
                                                              "max_targets_per_scan": self.max_targets_per_scan}}


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _parse_dt(v: str) -> datetime:
    dt = datetime.fromisoformat(v.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def verify_license_key(key: str, settings: Settings | None = None) -> dict[str, Any]:
    """Verify signature and structure; returns the payload. Raises ValidationFailedError (generic message)."""
    settings = settings or get_settings()
    if not settings.license_public_key_pem:
        raise ValidationFailedError("Licence verification is not configured on this server.")
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.hazmat.primitives.serialization import load_pem_public_key
        prefix, payload_b64, sig_b64 = key.strip().split(".")
        if prefix != PREFIX:
            raise ValueError("prefix")
        pub = load_pem_public_key(settings.license_public_key_pem.encode())
        if not isinstance(pub, Ed25519PublicKey):
            raise ValueError("key type")
        pub.verify(_b64d(sig_b64), f"{prefix}.{payload_b64}".encode())
        payload = json.loads(_b64d(payload_b64))
    except (ValueError, InvalidSignature, json.JSONDecodeError, TypeError):  # noqa: PERF203
        raise ValidationFailedError("Invalid licence key.") from None
    if payload.get("plan") not in PLANS or not payload.get("license_id") or not payload.get("expires_at"):
        raise ValidationFailedError("Invalid licence key.")
    try:
        payload["issued_at_dt"] = _parse_dt(payload.get("issued_at") or payload["expires_at"])
        payload["expires_at_dt"] = _parse_dt(payload["expires_at"])
    except ValueError:
        raise ValidationFailedError("Invalid licence key.") from None
    unknown = set(payload.get("features") or []) - ALL_FEATURES
    if unknown:
        raise ValidationFailedError("Invalid licence key.")
    return payload


def activate_license(db: Session, tenant_id: str, user_id: str | None, key: str,
                     settings: Settings | None = None) -> License:
    payload = verify_license_key(key, settings)
    if payload.get("tenant_id") and payload["tenant_id"] != tenant_id:
        raise ValidationFailedError("This licence key is not issued for this organisation.")
    if payload["expires_at_dt"] <= datetime.now(timezone.utc):
        raise ValidationFailedError("This licence key has expired.")
    for lic in db.scalars(select(License).where(License.tenant_id == tenant_id, License.active.is_(True))):
        lic.active = False
    lic = License(tenant_id=tenant_id, license_id=payload["license_id"], plan=payload["plan"],
                  licensee=str(payload.get("licensee") or "")[:200], issued_at=payload["issued_at_dt"],
                  expires_at=payload["expires_at_dt"], features=sorted(payload.get("features") or []),
                  max_users=payload.get("max_users"), max_scans_per_month=payload.get("max_scans_per_month"),
                  max_targets_per_scan=payload.get("max_targets_per_scan"), license_key=key.strip(), active=True,
                  activated_by=user_id, last_validated_at=datetime.now(timezone.utc))
    db.add(lic)
    db.flush()
    return lic


def get_entitlement(db: Session, tenant_id: str, settings: Settings | None = None) -> Entitlement:
    settings = settings or get_settings()
    if not settings.license_enforcement:
        return Entitlement(status="development", plan="development", features=set(ALL_FEATURES))
    lic = db.scalars(select(License).where(License.tenant_id == tenant_id, License.active.is_(True))
                     .order_by(License.activated_at.desc())).first()
    if lic is None:
        return Entitlement(status="not_activated")
    # Re-verify the stored key on every check: a tampered DB row cannot extend a licence.
    try:
        payload = verify_license_key(lic.license_key, settings)
    except ValidationFailedError:
        return Entitlement(status="invalid")
    exp = payload["expires_at_dt"]
    status = "active" if exp > datetime.now(timezone.utc) else "expired"
    return Entitlement(status=status, plan=payload["plan"], licensee=payload.get("licensee"),
                       license_id=payload["license_id"], expires_at=exp, features=set(payload.get("features") or []),
                       max_users=payload.get("max_users"), max_scans_per_month=payload.get("max_scans_per_month"),
                       max_targets_per_scan=payload.get("max_targets_per_scan"))


# --------------------------------------------------------------- enforcement --
def require_usable(ent: Entitlement) -> None:
    if not ent.usable:
        msg = {"expired": "The licence has expired. Renew the subscription to continue scanning.",
               "not_activated": "No licence is activated for this organisation.",
               "invalid": "The activated licence could not be validated."}.get(ent.status, "Licence required.")
        raise LicenseError(msg)


def require_feature(ent: Entitlement, feature: str) -> None:
    require_usable(ent)
    if feature not in ent.features:
        raise PermissionDeniedError("This feature is not included in the current licence plan.")


def check_scan_allowed(db: Session, tenant_id: str, ent: Entitlement, providers: list[str],
                       exclude_scan_id: str | None = None) -> None:
    require_usable(ent)
    missing = sorted({f"provider:{p}" for p in providers} - ent.features)
    if missing:
        raise PermissionDeniedError("The scan includes providers that are not included in the licence plan.",
                                    details={"providers": [m.split(":", 1)[1] for m in missing]})
    if ent.max_targets_per_scan is not None and len(providers) > ent.max_targets_per_scan:
        raise PermissionDeniedError("The scan exceeds the licensed number of targets per scan.")
    if ent.max_scans_per_month is not None:
        now = datetime.now(timezone.utc)
        month_start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        used = db.scalar(select(func.count()).select_from(ScanJob).where(
            ScanJob.tenant_id == tenant_id, ScanJob.created_at >= month_start,
            ScanJob.id != (exclude_scan_id or ""))) or 0
        if used >= ent.max_scans_per_month:
            raise LicenseError("The monthly scan limit of the licence has been reached.")


def check_user_limit(db: Session, tenant_id: str, ent: Entitlement) -> None:
    require_usable(ent)
    if ent.max_users is None:
        return
    count = db.scalar(select(func.count()).select_from(User).where(User.tenant_id == tenant_id,
                                                                   User.is_active.is_(True))) or 0
    if count >= ent.max_users:
        raise LicenseError("The licensed number of users has been reached.")
