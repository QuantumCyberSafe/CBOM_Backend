"""CBOM inventory, detail and export (stored CycloneDX 1.6 documents)."""
from __future__ import annotations

from datetime import datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Query, Response
from pydantic import BaseModel, ConfigDict, Field

from app.api.deps import DB, CurrentUser, Paging, get_scan_for_tenant, paged
from app.core.exceptions import ConflictError, ValidationFailedError
from app.schemas.enums import TERMINAL_SCAN_STATUSES
from app.services import cbom_service as svc
from app.services.audit import audit
from app.services.licensing import get_entitlement, require_feature

router = APIRouter(tags=["cbom"])
_ID = r"^[A-Za-z0-9-]+$"


class CbomExportIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    cbom_id: str | None = Field(None, max_length=64, pattern=_ID)
    scan_id: str | None = Field(None, max_length=64, pattern=_ID, description="Scan UUID or 'latest'")
    format: Literal["cyclonedx-json"] = "cyclonedx-json"     # the generator produces CycloneDX 1.6 JSON only


@router.get("/cbom", summary="CBOM inventory (metadata of stored CycloneDX documents)")
def list_cboms(p: CurrentUser, db: DB, pg: Paging,
               scan_id: Annotated[str | None, Query(max_length=64, pattern=_ID)] = None,
               validation_status: Annotated[Literal["valid", "invalid", "not_validated"] | None, Query()] = None,
               generated_from: datetime | None = None, generated_to: datetime | None = None) -> dict:
    items, total = svc.list_cboms(db, p.tenant_id, scan_id=scan_id, validation_status=validation_status,
                                  generated_from=generated_from, generated_to=generated_to,
                                  offset=pg.offset, limit=pg.page_size)
    return paged(items, total, pg)


@router.get("/cbom/{cbom_id}", summary="CBOM detail: metadata, validation result and the stored document")
def get_cbom(cbom_id: str, p: CurrentUser, db: DB) -> dict:
    rec, scan = svc.get_record(db, p.tenant_id, cbom_id)
    require_feature(get_entitlement(db, p.tenant_id), "cbom_export")
    return svc.detail(rec, scan)


@router.post("/cbom/export", summary="Download a stored CBOM as cbom.cdx.json (CycloneDX 1.6 JSON)",
             response_class=Response, responses={200: {"content": {svc.MEDIA_TYPE: {}}}})
def export_cbom(body: CbomExportIn, p: CurrentUser, db: DB) -> Response:
    if bool(body.cbom_id) == bool(body.scan_id):
        raise ValidationFailedError("Provide exactly one of cbom_id or scan_id.")
    if body.cbom_id:
        rec, _ = svc.get_record(db, p.tenant_id, body.cbom_id)
    else:
        scan = get_scan_for_tenant(db, body.scan_id, p, allow_latest=True)
        if scan.status not in {s.value for s in TERMINAL_SCAN_STATUSES}:
            raise ConflictError("Results are available when the scan has finished.")
        rec = svc.record_for_scan(db, p.tenant_id, scan)
    require_feature(get_entitlement(db, p.tenant_id), "cbom_export")
    audit(db, tenant_id=p.tenant_id, user_id=p.user_id, action="cbom.export", target_type="cbom", target_id=rec.id,
          details={"scan_id": rec.scan_id, "format": body.format})
    db.commit()
    return svc.download(rec)
