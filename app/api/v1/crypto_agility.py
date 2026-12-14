"""Crypto-agility overview (indicator counts over the stored inventory)."""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Query

from app.api.deps import DB, CurrentUser
from app.services import agility_service

router = APIRouter(tags=["crypto-agility"])


@router.get("/crypto-agility/overview", summary="Algorithm distribution and crypto-agility indicators of one scan")
def crypto_agility_overview(p: CurrentUser, db: DB,
                            scan_id: Annotated[str | None, Query(max_length=64, pattern=r"^[A-Za-z0-9-]+$")] = None
                            ) -> dict:
    return agility_service.overview(db, p.tenant_id, scan_id)
