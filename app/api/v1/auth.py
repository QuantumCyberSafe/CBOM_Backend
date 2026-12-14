"""Authentication, users and licence endpoints."""
from __future__ import annotations

from datetime import datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy import func, select

from app.api.deps import DB, Admin, CurrentUser, Paging, paged
from app.core.config import get_settings
from app.core.exceptions import (AuthenticationError, ConflictError, NotFoundError, PermissionDeniedError,
                                 ValidationFailedError)
from app.core.security import create_access_token, hash_password, verify_password
from app.models.user import AuditLog, Tenant, User
from app.schemas.api import LicenseActivateIn, LoginIn, RegisterIn, TokenOut, UserCreateIn, UserOut
from app.services.audit import audit
from app.services.licensing import activate_license, check_user_limit, get_entitlement

router = APIRouter(tags=["auth"])
_DUMMY_HASH = hash_password("timing-equaliser-not-a-real-password")


@router.post("/auth/register", response_model=TokenOut, status_code=status.HTTP_201_CREATED,
             summary="Create an organisation and its first administrator")
def register(body: RegisterIn, db: DB) -> TokenOut:
    if not get_settings().allow_self_registration:
        raise PermissionDeniedError("Self-registration is disabled.")
    email = body.email.lower()
    if db.scalar(select(func.count()).select_from(User).where(User.email == email)):
        raise ConflictError("An account with this email already exists.")
    tenant = Tenant(name=body.organization)
    db.add(tenant)
    db.flush()
    user = User(tenant_id=tenant.id, email=email, full_name=body.full_name,
                password_hash=hash_password(body.password.get_secret_value()), role="admin")
    db.add(user)
    db.flush()
    audit(db, tenant_id=tenant.id, user_id=user.id, action="tenant.register", target_type="tenant", target_id=tenant.id)
    db.commit()
    db.refresh(user)
    token, exp = create_access_token(user_id=user.id, tenant_id=tenant.id, role=user.role)
    return TokenOut(access_token=token, expires_in=exp, user=UserOut.model_validate(user))


@router.post("/auth/login", response_model=TokenOut, summary="Obtain a bearer token")
def login(body: LoginIn, db: DB) -> TokenOut:
    user = db.scalar(select(User).where(User.email == body.email.lower()))
    pw = body.password.get_secret_value()
    ok = verify_password(pw, user.password_hash if user else _DUMMY_HASH)   # constant-ish timing
    if user is None or not ok or not user.is_active:
        if user is not None:
            # Failed attempt on an existing account (wrong password or deactivated). Never the password itself.
            # Unknown emails are not recorded: there is no tenant to attribute them to.
            audit(db, tenant_id=user.tenant_id, user_id=user.id, action="auth.login_failed",
                  details={"reason": "inactive" if ok else "invalid_credentials"})
            db.commit()
        raise AuthenticationError("Invalid email or password.")
    audit(db, tenant_id=user.tenant_id, user_id=user.id, action="auth.login")
    db.commit()
    token, exp = create_access_token(user_id=user.id, tenant_id=user.tenant_id, role=user.role)
    return TokenOut(access_token=token, expires_in=exp, user=UserOut.model_validate(user))


@router.get("/auth/me", response_model=UserOut, summary="Current user")
def me(p: CurrentUser, db: DB) -> User:
    return db.get(User, p.user_id)


@router.get("/users", response_model=list[UserOut], tags=["users"], summary="List users of the organisation")
def list_users(p: Admin, db: DB) -> list[User]:
    return list(db.scalars(select(User).where(User.tenant_id == p.tenant_id).order_by(User.created_at)))


@router.post("/users", response_model=UserOut, status_code=201, tags=["users"], summary="Add a user")
def create_user(body: UserCreateIn, p: Admin, db: DB) -> User:
    check_user_limit(db, p.tenant_id, get_entitlement(db, p.tenant_id))
    email = body.email.lower()
    if db.scalar(select(func.count()).select_from(User).where(User.email == email)):
        raise ConflictError("An account with this email already exists.")
    user = User(tenant_id=p.tenant_id, email=email, full_name=body.full_name, role=body.role,
                password_hash=hash_password(body.password.get_secret_value()))
    db.add(user)
    db.flush()
    audit(db, tenant_id=p.tenant_id, user_id=p.user_id, action="user.create", target_type="user", target_id=user.id,
          details={"role": body.role})
    db.commit()
    db.refresh(user)
    return user


@router.delete("/users/{user_id}", status_code=204, tags=["users"], summary="Deactivate a user")
def deactivate_user(user_id: str, p: Admin, db: DB) -> None:
    user = db.get(User, user_id)
    if user is None or user.tenant_id != p.tenant_id:
        raise NotFoundError("User not found.")
    if user.id == p.user_id:
        raise ConflictError("You cannot deactivate your own account.")
    user.is_active = False
    audit(db, tenant_id=p.tenant_id, user_id=p.user_id, action="user.deactivate", target_type="user", target_id=user_id)
    db.commit()


@router.get("/license", tags=["license"], summary="Current licence entitlement")
def license_status(p: CurrentUser, db: DB) -> dict:
    return get_entitlement(db, p.tenant_id).public()


@router.post("/license/activate", tags=["license"], summary="Activate a licence key")
def license_activate(body: LicenseActivateIn, p: Admin, db: DB) -> dict:
    lic = activate_license(db, p.tenant_id, p.user_id, body.license_key)
    audit(db, tenant_id=p.tenant_id, user_id=p.user_id, action="license.activate", target_type="license",
          target_id=lic.license_id, details={"plan": lic.plan})
    db.commit()
    return get_entitlement(db, p.tenant_id).public()


class _AuditFilters:
    """Additive audit-log filters; a dependency so they follow the existing parameters in the OpenAPI order."""

    def __init__(self, user_id: Annotated[str | None, Query(max_length=64)] = None,
                 target_type: Annotated[str | None, Query(max_length=64, pattern=r"^[a-z_]+$")] = None,
                 date_from: Annotated[datetime | None, Query(description="Inclusive lower bound on 'at'")] = None,
                 date_to: Annotated[datetime | None, Query(description="Inclusive upper bound on 'at'")] = None):
        if date_from and date_to and date_from > date_to:
            raise ValidationFailedError("date_from must not be after date_to.")
        self.user_id, self.target_type, self.date_from, self.date_to = user_id, target_type, date_from, date_to


@router.get("/audit-logs", tags=["audit"], summary="Audit trail of the organisation (admin, read-only, newest first)")
def list_audit_logs(p: Admin, db: DB, pg: Paging,
                    action: Annotated[str | None, Query(max_length=80, pattern=r"^[a-z_.]+$",
                                                        description="Exact action or prefix ending in '.', "
                                                                    "e.g. 'scan.' or 'auth.login'")] = None,
                    f: Annotated[_AuditFilters, Depends()] = None) -> dict:
    user_id, target_type, date_from, date_to = f.user_id, f.target_type, f.date_from, f.date_to
    q = select(AuditLog).where(AuditLog.tenant_id == p.tenant_id)
    if action:
        q = q.where(AuditLog.action.startswith(action) if action.endswith(".") else AuditLog.action == action)
    if user_id:
        q = q.where(AuditLog.user_id == user_id)
    if target_type:
        q = q.where(AuditLog.target_type == target_type)
    if date_from:
        q = q.where(AuditLog.at >= date_from)
    if date_to:
        q = q.where(AuditLog.at <= date_to)
    total = db.scalar(select(func.count()).select_from(q.subquery()))
    rows = list(db.scalars(q.order_by(AuditLog.at.desc(), AuditLog.id.desc()).offset(pg.offset).limit(pg.page_size)))
    ids = {r.user_id for r in rows if r.user_id}
    emails = dict(db.execute(select(User.id, User.email).where(User.tenant_id == p.tenant_id, User.id.in_(ids))).all()) \
        if ids else {}
    from app.services.dashboard_service import utc
    return paged([{"id": r.id, "at": utc(r.at), "action": r.action, "user_id": r.user_id,
                   "user_email": emails.get(r.user_id), "target_type": r.target_type, "target_id": r.target_id,
                   "details": r.details or {}} for r in rows], total, pg)
