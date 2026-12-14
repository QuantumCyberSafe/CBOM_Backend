"""Quantum risk overview and analysis (existing classification engine; no composite score)."""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Query
from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.api.deps import DB, CurrentUser
from app.schemas.enums import CryptoPurpose
from app.services import risk_service as svc

router = APIRouter(tags=["risk"])
_ID = r"^[A-Za-z0-9-]+$"


class AlgorithmIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=200)
    key_size: int | None = Field(None, ge=1, le=65536)
    curve: str | None = Field(None, max_length=60)
    purpose: CryptoPurpose = CryptoPurpose.UNKNOWN


class RiskAnalyzeIn(BaseModel):
    """Either algorithm descriptors, or assets of a scan (``scan_id`` + ``asset_ids``)."""

    model_config = ConfigDict(extra="forbid")
    algorithms: list[AlgorithmIn] | None = Field(None, min_length=1, max_length=100)
    scan_id: str | None = Field(None, max_length=64, pattern=_ID, description="Scan UUID or 'latest'")
    asset_ids: list[Annotated[str, Field(max_length=40, pattern=r"^[A-Za-z0-9-]+$")]] | None = Field(
        None, min_length=1, max_length=200)

    @model_validator(mode="after")
    def _one_source(self):
        if bool(self.algorithms) == bool(self.scan_id or self.asset_ids):
            raise ValueError("Provide either algorithms, or scan_id with asset_ids.")
        if not self.algorithms and not (self.scan_id and self.asset_ids):
            raise ValueError("scan_id and asset_ids must be provided together.")
        return self


@router.get("/risk/overview", summary="Quantum risk overview of one scan (default: latest full scan)")
def risk_overview(p: CurrentUser, db: DB,
                  scan_id: Annotated[str | None, Query(max_length=64, pattern=_ID)] = None,
                  asset_limit: Annotated[int, Query(ge=1, le=200)] = 20) -> dict:
    return svc.overview(db, p.tenant_id, scan_id, asset_limit)


@router.post("/risk/analyze", summary="Classify algorithms or scan assets (read-only, nothing is stored)")
def risk_analyze(body: RiskAnalyzeIn, p: CurrentUser, db: DB) -> dict:
    if body.algorithms:
        return svc.analyze_algorithms(body.algorithms)
    return svc.analyze_scan_assets(db, p.tenant_id, body.scan_id, body.asset_ids, p)
