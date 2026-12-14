"""Connectors: per-provider CRUD over the existing scan configurations.

A connector is one ``ProviderConfiguration`` row. Rows are shared with ``/scans/configurations``; every write
reuses the configuration service (credential splitting, Fernet encryption, kept-credential checks, orphan clean-up)
and updates rows in place so connector IDs stay stable. New connectors without an explicit configuration go into
the tenant's UI-managed configuration (the one the frontend Connectors page already uses), created on demand.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.exceptions import ConflictError, NotFoundError, ValidationFailedError
from app.models.configuration import ProviderConfiguration, ScanConfiguration
from app.schemas.connectors import ConnectorOut
from app.schemas.providers import split_credentials
from app.services import configuration_service as cfgsvc
from app.services.dashboard_service import connector_status

MANAGED_BY = "qsafe-ui"                      # marker used by the frontend's managed configuration (do not rename)
MANAGED_NAME = "QuantumCyberSafe connectors"


def _row(db: Session, tenant_id: str, connector_id: str) -> ProviderConfiguration:
    row = db.get(ProviderConfiguration, connector_id)
    if row is None or row.tenant_id != tenant_id:
        raise NotFoundError("Connector not found.")
    return row


def _out(db: Session, tenant_id: str, rows: list[ProviderConfiguration]) -> list[ConnectorOut]:
    status = {i["id"]: i for i in connector_status(db, tenant_id)["items"]}
    out = []
    for r in rows:
        base = cfgsvc.provider_out(r, db)
        st = status.get(r.id, {})
        out.append(ConnectorOut(
            id=r.id, configuration_id=r.configuration_id, configuration_name=r.configuration.name,
            provider=r.provider, label=r.label, enabled=r.enabled, auth_method=r.auth_method, settings=base.settings,
            credentials_configured=base.credentials_configured, credential_identifiers=base.credential_identifiers,
            credentials_last_validated_at=base.credentials_last_validated_at,
            status=st.get("status", "disabled" if not r.enabled else "not_connected"),
            last_run_status=st.get("last_run_status"), last_run_finished_at=st.get("last_run_finished_at"),
            created_at=r.created_at))
    return out


def list_connectors(db: Session, tenant_id: str, *, provider: str | None, enabled: bool | None,
                    offset: int, limit: int) -> tuple[list[ConnectorOut], int]:
    q = (select(ProviderConfiguration).join(ScanConfiguration,
                                            ScanConfiguration.id == ProviderConfiguration.configuration_id)
         .where(ProviderConfiguration.tenant_id == tenant_id, ScanConfiguration.tenant_id == tenant_id))
    if provider:
        q = q.where(ProviderConfiguration.provider == provider)
    if enabled is not None:
        q = q.where(ProviderConfiguration.enabled.is_(enabled))
    total = int(db.scalar(select(func.count()).select_from(q.subquery())) or 0)
    rows = list(db.scalars(q.order_by(ScanConfiguration.created_at, ScanConfiguration.id,
                                      ProviderConfiguration.position, ProviderConfiguration.id)
                           .offset(offset).limit(limit)))
    return _out(db, tenant_id, rows), total


def get_connector(db: Session, tenant_id: str, connector_id: str) -> ConnectorOut:
    return _out(db, tenant_id, [_row(db, tenant_id, connector_id)])[0]


def _managed_configuration(db: Session, tenant_id: str, user_id: str) -> ScanConfiguration:
    for c in db.scalars(select(ScanConfiguration).where(ScanConfiguration.tenant_id == tenant_id)
                        .order_by(ScanConfiguration.created_at, ScanConfiguration.id)):
        if (c.options or {}).get("managed_by") == MANAGED_BY:
            return c
    c = ScanConfiguration(tenant_id=tenant_id, created_by=user_id, name=MANAGED_NAME,
                          description="Connectors managed from the QuantumCyberSafe UI", options={"managed_by": MANAGED_BY})
    db.add(c)
    db.flush()
    return c


def _ensure_unique_label(c: ScanConfiguration, provider: str, label: str | None, exclude_id: str | None = None) -> None:
    # (provider, label) identifies the credential reference within a configuration (configuration service rule)
    if any(p.provider == provider and p.label == label and p.id != exclude_id for p in c.providers):
        raise ConflictError(f"A {provider} connector labelled '{label}' already exists in this configuration.")


def create_connector(db: Session, tenant_id: str, user_id: str, cfg, configuration_id: str | None,
                     settings: Settings | None = None) -> ProviderConfiguration:
    settings = settings or get_settings()
    cfgsvc._check_allowed(cfg, settings)
    cfgsvc.reject_keep_credentials(cfg)
    c = (cfgsvc.get_configuration(db, tenant_id, configuration_id) if configuration_id
         else _managed_configuration(db, tenant_id, user_id))
    label = cfg.label or f"{cfg.provider}-{sum(1 for p in c.providers if p.provider == cfg.provider) + 1}"
    _ensure_unique_label(c, cfg.provider, label)
    s, secrets, public = split_credentials(cfg)
    ref = cfgsvc.store_credentials(db, tenant_id, cfg.provider, cfg.auth_method, secrets, public)
    row = ProviderConfiguration(tenant_id=tenant_id, position=max((p.position for p in c.providers), default=-1) + 1,
                                provider=cfg.provider, label=label, enabled=cfg.enabled, auth_method=cfg.auth_method,
                                settings=s, credential_ref_id=ref.id if ref else None)
    c.providers.append(row)
    c.updated_at = datetime.now(timezone.utc)
    db.flush()
    return row


def update_connector(db: Session, tenant_id: str, connector_id: str, cfg,
                     settings: Settings | None = None) -> ProviderConfiguration:
    """Replace one connector in place (same id). Omitting credentials requires ``keep_credentials: true``."""
    settings = settings or get_settings()
    row = _row(db, tenant_id, connector_id)
    if cfg.provider != row.provider:
        raise ValidationFailedError("The connector type cannot be changed; create a new connector instead.")
    cfgsvc._check_allowed(cfg, settings)
    label = cfg.label or row.label
    _ensure_unique_label(row.configuration, cfg.provider, label, exclude_id=row.id)
    if cfg.keep_credentials:
        cfgsvc._check_kept_credentials(db, tenant_id, cfg, row.credential_ref_id)
    s, secrets, public = split_credentials(cfg)
    ref = cfgsvc.store_credentials(db, tenant_id, cfg.provider, cfg.auth_method, secrets, public)
    row.label, row.enabled, row.auth_method, row.settings = label, cfg.enabled, cfg.auth_method, s
    if ref is not None:
        row.credential_ref_id = ref.id
    elif not cfg.keep_credentials:
        row.credential_ref_id = None          # provider/auth method needs no secrets (validated by the schema)
    row.configuration.updated_at = datetime.now(timezone.utc)
    db.flush()
    cfgsvc._delete_orphan_refs(db, tenant_id)
    return row


def delete_connector(db: Session, tenant_id: str, connector_id: str) -> dict[str, Any]:
    row = _row(db, tenant_id, connector_id)
    info = {"provider": row.provider, "configuration_id": row.configuration_id}
    c = row.configuration
    c.providers.remove(row)                   # delete-orphan cascade; scan history keeps its own snapshot
    c.updated_at = datetime.now(timezone.utc)
    db.flush()
    cfgsvc._delete_orphan_refs(db, tenant_id)
    return info


def check_connector(db: Session, tenant_id: str, connector_id: str | None, cfg, settings: Settings | None = None):
    settings = settings or get_settings()
    if bool(connector_id) == (cfg is not None):
        raise ValidationFailedError("Provide exactly one of connector_id or provider_config.")
    if connector_id:
        row = _row(db, tenant_id, connector_id)
        return cfgsvc.validate_stored(db, tenant_id, row.configuration_id, row.id, settings)
    cfgsvc._check_allowed(cfg, settings)
    cfgsvc.reject_keep_credentials(cfg)
    s, secrets, _ = split_credentials(cfg)
    return cfgsvc.validate_provider(cfg.provider, cfg.auth_method, s, secrets, settings)
