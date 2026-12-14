"""PQC migration plans: listing (with rescan verification) and draft generation."""
from __future__ import annotations

from typing import Annotated, Literal

from fastapi import APIRouter, Query, status
from pydantic import BaseModel, ConfigDict, Field

from app.api.deps import DB, Analyst, CurrentUser, Paging, paged
from app.services import migration_service as svc
from app.services.audit import audit

router = APIRouter(tags=["migration"])


class MigrationGenerateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scan_id: str | None = Field(None, max_length=64, pattern=r"^[A-Za-z0-9-]+$",
                                description="Scan UUID or 'latest' (default: latest full scan)")
    name: str | None = Field(None, min_length=1, max_length=200)


@router.get("/migration/plans", summary="List PQC migration plans (progress is verified by rescans only)")
def list_plans(p: CurrentUser, db: DB, pg: Paging,
               status_: Annotated[Literal["draft", "approved", "in_progress", "closed"] | None,
                                  Query(alias="status")] = None,
               include_items: bool = True) -> dict:
    items, total = svc.list_plans(db, p.tenant_id, status=status_, include_items=include_items,
                                  offset=pg.offset, limit=pg.page_size)
    return paged(items, total, pg)


@router.post("/migration/generate", status_code=status.HTTP_201_CREATED,
             summary="Generate a draft migration plan from a scan's quantum-vulnerable assets")
def generate_plan(body: MigrationGenerateIn, p: Analyst, db: DB) -> dict:
    plan = svc.generate(db, p.tenant_id, p.user_id, body.scan_id, body.name)
    audit(db, tenant_id=p.tenant_id, user_id=p.user_id, action="migration_plan.generate", target_type="migration_plan",
          target_id=plan.id, details={"scan_id": plan.scan_id, "items": len(plan.items)})
    db.commit()
    return svc.plan_out(db, plan)
