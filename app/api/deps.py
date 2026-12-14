"""Authentication, authorisation and tenant scoping dependencies."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, Query, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.core.exceptions import AuthenticationError, NotFoundError, PermissionDeniedError
from app.core.security import decode_access_token
from app.database.session import get_db
from app.models.scan import ScanJob
from app.models.user import User

bearer = HTTPBearer(auto_error=False)
ROLE_RANK = {"viewer": 0, "analyst": 1, "admin": 2}


@dataclass(frozen=True)
class Principal:
    user_id: str
    tenant_id: str
    role: str
    email: str


def get_principal(request: Request, creds: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
                  db: Annotated[Session, Depends(get_db)]) -> Principal:
    if creds is None or creds.scheme.lower() != "bearer":
        raise AuthenticationError("Authentication required.")
    try:
        claims = decode_access_token(creds.credentials)
    except Exception:  # noqa: BLE001 - never reveal why a token is invalid
        raise AuthenticationError("Invalid or expired token.") from None
    user = db.get(User, claims.get("sub"))
    if user is None or not user.is_active or user.tenant_id != claims.get("tid"):
        raise AuthenticationError("Invalid or expired token.")
    p = Principal(user.id, user.tenant_id, user.role, user.email)
    request.state.principal = p
    return p


CurrentUser = Annotated[Principal, Depends(get_principal)]
DB = Annotated[Session, Depends(get_db)]


def require_role(minimum: str):
    def _dep(p: CurrentUser) -> Principal:
        if ROLE_RANK.get(p.role, -1) < ROLE_RANK[minimum]:
            raise PermissionDeniedError("Insufficient role for this operation.")
        return p
    return _dep


Analyst = Annotated[Principal, Depends(require_role("analyst"))]
Admin = Annotated[Principal, Depends(require_role("admin"))]


def get_scan_for_tenant(db: Session, scan_id: str, principal: Principal, *, allow_latest: bool = False) -> ScanJob:
    """Tenant isolation: a scan of another tenant is indistinguishable from a missing one (404).

    ``latest`` (additive alias, D-1) selects the tenant's newest full scan (completed/partial, not an ad-hoc
    TLS-scanner scan). UUIDs never equal ``latest``, so existing calls are unaffected; with no such scan the
    result is the same 404 as for a missing scan. The alias is accepted only where ``allow_latest`` is set
    (read-only endpoints); cancel/delete/generate never resolve it, so they keep returning 404 for "latest".
    """
    if scan_id == "latest" and allow_latest:
        from app.services.dashboard_service import latest_full_scan
        scan = latest_full_scan(db, principal.tenant_id)
        if scan is None:
            raise NotFoundError("No completed scan found.")
        return scan
    scan = db.get(ScanJob, scan_id)
    if scan is None or scan.tenant_id != principal.tenant_id:
        raise NotFoundError("Scan not found.")
    return scan


@dataclass
class Page:
    page: int
    page_size: int

    @property
    def offset(self) -> int:
        return (self.page - 1) * self.page_size


def pagination(page: Annotated[int, Query(ge=1, le=100000)] = 1,
               page_size: Annotated[int, Query(ge=1, le=500)] = 50) -> Page:
    return Page(page, page_size)


Paging = Annotated[Page, Depends(pagination)]


def paged(items: list, total: int, p: Page) -> dict:
    return {"items": items, "page": p.page, "page_size": p.page_size, "total": total,
            "pages": (total + p.page_size - 1) // p.page_size if p.page_size else 0}
