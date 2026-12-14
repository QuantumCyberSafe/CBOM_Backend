"""Security policies (audit mode over the existing finding rules)."""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Query
from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.api.deps import DB, Admin, CurrentUser, Paging, paged
from app.services import policy_service as svc

router = APIRouter(tags=["policies"])


class PolicyUpdateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool | None = None
    mode: str | None = Field(None, max_length=20, description="Only 'audit' is supported")

    @model_validator(mode="after")
    def _something(self):
        if self.enabled is None and self.mode is None:
            raise ValueError("Provide enabled and/or mode.")
        return self


@router.get("/policies", summary="Security policies with violations from the latest full scan")
def list_policies(p: CurrentUser, db: DB, pg: Paging, enabled: bool | None = None,
                  framework: Annotated[str | None, Query(max_length=80)] = None,
                  q: Annotated[str | None, Query(max_length=200)] = None) -> dict:
    items, total = svc.list_policies(db, p.tenant_id, enabled=enabled, framework=framework, q=q,
                                     offset=pg.offset, limit=pg.page_size)
    return paged(items, total, pg)


@router.put("/policies/{policy_id}", summary="Enable / disable a policy (admin; audit mode only)")
def update_policy(policy_id: str, body: PolicyUpdateIn, p: Admin, db: DB) -> dict:
    return svc.update_policy(db, p.tenant_id, p.user_id, policy_id, enabled=body.enabled, mode=body.mode)


@router.patch("/policies/{policy_id}", summary="Alias of PUT /policies/{id} (frontend uses PATCH)")
def patch_policy(policy_id: str, body: PolicyUpdateIn, p: Admin, db: DB) -> dict:
    return svc.update_policy(db, p.tenant_id, p.user_id, policy_id, enabled=body.enabled, mode=body.mode)
