"""Dashboard (Overview) and shell status endpoints. Read-only; any authenticated role (viewer and above)."""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Query

from app.api.deps import DB, CurrentUser
from app.services import dashboard_service
from app.services.licensing import get_entitlement

router = APIRouter(tags=["dashboard"])

ScanIdQuery = Annotated[str | None, Query(max_length=64, pattern=r"^[A-Za-z0-9-]+$",
                                          description="Scan UUID or 'latest' (default: latest full scan)")]


@router.get("/dashboard/overview", summary="Overview page data for one scan (default: latest full scan)")
def dashboard_overview(p: CurrentUser, db: DB, scan_id: ScanIdQuery = None,
                       algorithm_limit: Annotated[int, Query(ge=1, le=50)] = 6) -> dict:
    return dashboard_service.overview(db, p.tenant_id, scan_id, algorithm_limit)


@router.get("/dashboard/statistics", summary="Dashboard statistics: scans, assets, findings, risk, connectors, trend")
def dashboard_statistics(p: CurrentUser, db: DB, scan_id: ScanIdQuery = None,
                         trend_limit: Annotated[int, Query(ge=1, le=50,
                                                           description="Number of recent full scans in `trend`")] = 10
                         ) -> dict:
    return dashboard_service.statistics(db, p.tenant_id, scan_id, trend_limit)


@router.get("/system/status", summary="Application, scan and licence status for the UI shell")
def system_status(p: CurrentUser, db: DB) -> dict:
    return dashboard_service.system_status(db, p.tenant_id, get_entitlement(db, p.tenant_id).public())
