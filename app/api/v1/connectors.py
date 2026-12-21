"""Connector management: one provider entry of a scan configuration per connector (see connector_service)."""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Query, Response, status

from app.api.deps import DB, Analyst, CurrentUser, Paging, paged
from app.schemas.api import ScanOut, ValidateCredentialsOut
from app.schemas.connectors import ConnectorOut, ConnectorTestIn, SampleScanIn
from app.schemas.providers import ProviderConfigIn
from app.services import connector_service as svc
from app.services import sample_service
from app.services.audit import audit

router = APIRouter(tags=["connectors"])
IdQuery = Annotated[str | None, Query(max_length=64, pattern=r"^[A-Za-z0-9-]+$")]


@router.get("/connectors", summary="List connectors (credentials are never returned)")
def list_connectors(p: CurrentUser, db: DB, pg: Paging,
                    provider: Annotated[str | None, Query(max_length=30, pattern=r"^[a-z_]+$")] = None,
                    enabled: bool | None = None) -> dict:
    items, total = svc.list_connectors(db, p.tenant_id, provider=provider, enabled=enabled,
                                       offset=pg.offset, limit=pg.page_size)
    return paged([i.model_dump(mode="json") for i in items], total, pg)


@router.post("/connectors", response_model=ConnectorOut, status_code=201,
             summary="Create a connector (default: in the UI-managed configuration)")
def create_connector(body: ProviderConfigIn, p: Analyst, db: DB, configuration_id: IdQuery = None) -> ConnectorOut:
    row = svc.create_connector(db, p.tenant_id, p.user_id, body, configuration_id)
    audit(db, tenant_id=p.tenant_id, user_id=p.user_id, action="connector.create", target_type="connector",
          target_id=row.id, details={"provider": row.provider, "configuration_id": row.configuration_id})
    db.commit()
    return svc.get_connector(db, p.tenant_id, row.id)


@router.post("/connectors/test", response_model=ValidateCredentialsOut,
             summary="Test a stored or unsaved connector with read-only calls (no secrets are echoed)")
def test_connector(body: ConnectorTestIn, p: Analyst, db: DB) -> ValidateCredentialsOut:
    result = svc.check_connector(db, p.tenant_id, body.connector_id, body.provider_config)
    audit(db, tenant_id=p.tenant_id, user_id=p.user_id, action="credentials.validate",
          target_type="connector" if body.connector_id else None, target_id=body.connector_id,
          details={"provider": result.provider, "status": result.status})
    db.commit()
    return ValidateCredentialsOut(provider=result.provider, status=result.status, valid=result.valid,
                                  message=result.message, identity=result.identity,
                                  checks=[{"check": c.check, "passed": c.passed, "detail": c.detail}
                                          for c in result.checks])


@router.post("/connectors/sample-scan", response_model=ScanOut, status_code=status.HTTP_202_ACCEPTED,
             summary="Try Sample Scan: run the real pipeline over bundled SYNTHETIC / DEMO fixtures",
             description="No credentials and no cloud access. Choose providers (azure, aws, gcp, snowflake); "
                         "fixture data and settings are pinned server-side. Results are served by the normal scan "
                         "endpoints, are labelled SYNTHETIC / DEMO DATA and never appear in dashboards, `latest` "
                         "or `GET /scans` (use `GET /scans?sample=true`).")
def sample_scan(body: SampleScanIn, p: Analyst, db: DB) -> ScanOut:
    from app.api.v1.scans import dispatch_and_out
    scan = sample_service.create_sample_scan(db, p.tenant_id, p.user_id, list(dict.fromkeys(body.providers)))
    audit(db, tenant_id=p.tenant_id, user_id=p.user_id, action="scan.create", target_type="scan", target_id=scan.id,
          details={"providers": sorted(set(body.providers)), "kind": "sample"})
    db.commit()
    return dispatch_and_out(db, scan)


@router.put("/connectors/{connector_id}", response_model=ConnectorOut,
            summary="Replace a connector in place (omit credentials with keep_credentials=true to keep them)")
def update_connector(connector_id: str, body: ProviderConfigIn, p: Analyst, db: DB) -> ConnectorOut:
    row = svc.update_connector(db, p.tenant_id, connector_id, body)
    audit(db, tenant_id=p.tenant_id, user_id=p.user_id, action="connector.update", target_type="connector",
          target_id=row.id, details={"provider": row.provider, "enabled": row.enabled,
                                     "credentials_replaced": not body.keep_credentials})
    db.commit()
    return svc.get_connector(db, p.tenant_id, row.id)


@router.delete("/connectors/{connector_id}", status_code=204, summary="Delete a connector and its stored credentials")
def delete_connector(connector_id: str, p: Analyst, db: DB) -> Response:
    info = svc.delete_connector(db, p.tenant_id, connector_id)
    audit(db, tenant_id=p.tenant_id, user_id=p.user_id, action="connector.delete", target_type="connector",
          target_id=connector_id, details=info)
    db.commit()
    return Response(status_code=204)
