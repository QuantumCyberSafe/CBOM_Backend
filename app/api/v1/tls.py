"""Self-service TLS scanner (single endpoint) built on the normal scan pipeline (see tls_service)."""
from __future__ import annotations

from fastapi import APIRouter, status
from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.api.deps import DB, Analyst, CurrentUser
from app.api.v1.scans import create_scan
from app.core.config import get_settings
from app.schemas.api import ScanCreateIn
from app.schemas.providers import NetworkSettings
from app.services import tls_service as svc

router = APIRouter(tags=["tls"])


class TlsScanIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    host: str = Field(min_length=1, max_length=253, description="Hostname or IP address (no scheme, path or CIDR)")
    port: int = Field(443, ge=1, le=65535)

    @field_validator("host")
    @classmethod
    def _host(cls, v: str) -> str:
        v = v.strip().strip("[]")
        if "/" in v or "://" in v:
            raise ValueError("host must be a hostname or IP address")
        NetworkSettings(targets=[v])                     # same target syntax rules as the network collector
        return v


@router.post("/tls/scan", status_code=status.HTTP_202_ACCEPTED,
             summary="Start a read-only TLS scan of one endpoint (poll /tls/results/{id})")
def tls_scan(body: TlsScanIn, p: Analyst, db: DB) -> dict:
    settings = get_settings()
    svc.precheck_target(body.host, settings)
    svc.enforce_rate_limit(db, p.tenant_id, settings)
    req = ScanCreateIn(name=f"TLS scan {body.host}:{body.port}", options={"kind": svc.KIND},
                       providers=[{"provider": "network", "label": "tls-scanner", "auth_method": "none",
                                   "settings": svc.network_settings(body.host, body.port, settings)}])
    scan = create_scan(req, p, db)
    return svc.results(db, svc.get_tls_scan(db, p.tenant_id, scan.id))


@router.get("/tls/results/{scan_id}", summary="TLS scan lifecycle and results (certificates, protocols, findings)")
def tls_results(scan_id: str, p: CurrentUser, db: DB) -> dict:
    return svc.results(db, svc.get_tls_scan(db, p.tenant_id, scan_id))
