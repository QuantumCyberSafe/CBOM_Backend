"""Threat intelligence (curated, referenced catalogue + tenant impact from scan evidence)."""
from __future__ import annotations

from typing import Annotated, Literal

from fastapi import APIRouter, Query

from app.api.deps import DB, CurrentUser, Paging, paged
from app.services import threat_intel_service as svc

router = APIRouter(tags=["threat-intelligence"])
Sev = Literal["critical", "high", "medium", "low", "informational", "unknown"]


def _list(p, db, pg, q, category, severity, affected_only) -> dict:
    res = svc.list_advisories(db, p.tenant_id, q=q, category=category, severity=severity, affected_only=affected_only)
    items = res.pop("items")
    return {**paged(items[pg.offset:pg.offset + pg.page_size], len(items), pg), **res}


@router.get("/threat-intelligence", summary="Threat intelligence advisories with tenant impact")
def threat_intelligence(p: CurrentUser, db: DB, pg: Paging,
                        q: Annotated[str | None, Query(max_length=200)] = None,
                        category: Annotated[str | None, Query(max_length=60, pattern=r"^[a-z_]+$")] = None,
                        severity: Sev | None = None, affected_only: bool = False) -> dict:
    return _list(p, db, pg, q, category, severity, affected_only)


@router.get("/threat-intelligence/advisories", summary="Alias of /threat-intelligence (frontend path)")
def threat_intelligence_advisories(p: CurrentUser, db: DB, pg: Paging,
                                   q: Annotated[str | None, Query(max_length=200)] = None,
                                   category: Annotated[str | None, Query(max_length=60, pattern=r"^[a-z_]+$")] = None,
                                   severity: Sev | None = None, affected_only: bool = False) -> dict:
    return _list(p, db, pg, q, category, severity, affected_only)
