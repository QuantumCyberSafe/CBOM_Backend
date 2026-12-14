"""Scan configurations and encrypted credential references.

Credentials are split from settings, encrypted (Fernet) into a ``CredentialReference`` and never returned by
any API. Only non-secret identifiers (masked) are shown. Updating a configuration without credentials keeps
the existing encrypted reference for the same provider/label.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.exceptions import NotFoundError, PermissionDeniedError, ValidationFailedError
from app.core.security import get_credential_cipher
from app.models.configuration import CredentialReference, ProviderConfiguration, ScanConfiguration
from app.scanners.base import CredentialValidationResult
from app.scanners.registry import get_collector_class
from app.schemas.api import ConfigurationIn, ConfigurationOut, ProviderConfigOut
from app.schemas.providers import split_credentials


def mask(value: Any) -> Any:
    s = str(value)
    return s if len(s) <= 8 else f"{s[:4]}…{s[-4:]}"


def _check_allowed(cfg, settings: Settings) -> None:
    if cfg.auth_method == "fixture" and not settings.enable_fixture_providers:
        raise PermissionDeniedError("Fixture (offline demo) providers are disabled on this server.")


def reject_keep_credentials(cfg) -> None:
    """``keep_credentials`` only makes sense when updating a stored configuration."""
    if getattr(cfg, "keep_credentials", False):
        raise ValidationFailedError("keep_credentials is only valid when updating a saved configuration.")


def store_credentials(db: Session, tenant_id: str, provider: str, auth_method: str, secrets: dict[str, Any],
                      public: dict[str, Any], *, ephemeral: bool = False,
                      scan_job_id: str | None = None) -> CredentialReference | None:
    if not secrets:
        return None
    ref = CredentialReference(tenant_id=tenant_id, provider=provider, auth_method=auth_method,
                              encrypted_bundle=get_credential_cipher().encrypt(secrets),
                              identifiers={k: mask(v) for k, v in public.items()}, ephemeral=ephemeral,
                              scan_job_id=scan_job_id)
    db.add(ref)
    db.flush()
    return ref


def provider_out(p: ProviderConfiguration, db: Session) -> ProviderConfigOut:
    ref = db.get(CredentialReference, p.credential_ref_id) if p.credential_ref_id else None
    return ProviderConfigOut(id=p.id, provider=p.provider, label=p.label, enabled=p.enabled, auth_method=p.auth_method,
                             settings=p.settings or {}, credentials_configured=ref is not None,
                             credential_identifiers=(ref.identifiers if ref else {}),
                             credentials_last_validated_at=ref.last_validated_at if ref else None)


def configuration_out(c: ScanConfiguration, db: Session) -> ConfigurationOut:
    return ConfigurationOut(id=c.id, name=c.name, description=c.description, options=c.options or {},
                            providers=[provider_out(p, db) for p in sorted(c.providers, key=lambda x: x.position)],
                            created_at=c.created_at, updated_at=c.updated_at)


def get_configuration(db: Session, tenant_id: str, configuration_id: str) -> ScanConfiguration:
    c = db.get(ScanConfiguration, configuration_id)
    if c is None or c.tenant_id != tenant_id:
        raise NotFoundError("Configuration not found.")
    return c


def _apply_providers(db: Session, c: ScanConfiguration, body: ConfigurationIn, settings: Settings,
                     previous: dict[tuple[str, str | None], str | None]) -> None:
    for i, cfg in enumerate(body.providers):
        _check_allowed(cfg, settings)
        reject_keep_credentials(cfg)
        s, secrets, public = split_credentials(cfg)
        ref = store_credentials(db, c.tenant_id, cfg.provider, cfg.auth_method, secrets, public)
        ref_id = ref.id if ref else previous.get((cfg.provider, cfg.label))
        c.providers.append(ProviderConfiguration(tenant_id=c.tenant_id, position=i, provider=cfg.provider,
                                                 label=cfg.label, enabled=cfg.enabled, auth_method=cfg.auth_method,
                                                 settings=s, credential_ref_id=ref_id))


def _update_providers(db: Session, c: ScanConfiguration, body: ConfigurationIn, settings: Settings,
                      previous: dict[tuple[str, str | None], str | None]) -> None:
    """Update provider entries in place so their IDs stay stable (G-02).

    An incoming entry reuses the existing row with the same (provider, label), matched in order of position
    (so duplicate labels pair up first-to-first). Unmatched existing rows are removed; unmatched incoming
    entries become new rows. Credential handling is unchanged: new secrets create a new encrypted reference,
    otherwise the previous reference for the same (provider, label) is kept.
    """
    pool: dict[tuple[str, str | None], list[ProviderConfiguration]] = {}
    for p in sorted(c.providers, key=lambda x: x.position):
        pool.setdefault((p.provider, p.label), []).append(p)
    kept: list[ProviderConfiguration] = []
    for i, cfg in enumerate(body.providers):
        _check_allowed(cfg, settings)
        key = (cfg.provider, cfg.label)
        if cfg.keep_credentials:
            _check_kept_credentials(db, c.tenant_id, cfg, previous.get(key))
        s, secrets, public = split_credentials(cfg)
        ref = store_credentials(db, c.tenant_id, cfg.provider, cfg.auth_method, secrets, public)
        ref_id = ref.id if ref else previous.get(key)
        row = pool[key].pop(0) if pool.get(key) else None
        if row is None:
            row = ProviderConfiguration(tenant_id=c.tenant_id, provider=cfg.provider, label=cfg.label)
        row.position, row.enabled, row.auth_method = i, cfg.enabled, cfg.auth_method
        row.settings, row.credential_ref_id = s, ref_id
        kept.append(row)
    c.providers[:] = kept          # rows not in ``kept`` are orphans and deleted (cascade delete-orphan)
    db.flush()


def _check_kept_credentials(db: Session, tenant_id: str, cfg, ref_id: str | None) -> None:
    ref = db.get(CredentialReference, ref_id) if ref_id else None
    if ref is None or ref.tenant_id != tenant_id:
        raise ValidationFailedError(f"No stored credentials to keep for {cfg.provider} '{cfg.label}'. "
                                    "Supply the credentials again.")
    if ref.auth_method != cfg.auth_method:
        raise ValidationFailedError(f"The stored credentials for {cfg.provider} '{cfg.label}' were saved for "
                                    f"auth method '{ref.auth_method}'. Supply new credentials to change it.")


def create_configuration(db: Session, tenant_id: str, user_id: str, body: ConfigurationIn,
                         settings: Settings | None = None) -> ScanConfiguration:
    settings = settings or get_settings()
    c = ScanConfiguration(tenant_id=tenant_id, created_by=user_id, name=body.name, description=body.description,
                          options=body.options)
    db.add(c)
    db.flush()
    _apply_providers(db, c, body, settings, {})
    db.commit()
    db.refresh(c)
    return c


def update_configuration(db: Session, tenant_id: str, configuration_id: str, body: ConfigurationIn,
                         settings: Settings | None = None) -> ScanConfiguration:
    settings = settings or get_settings()
    c = get_configuration(db, tenant_id, configuration_id)
    previous = {(p.provider, p.label): p.credential_ref_id for p in c.providers}
    c.name, c.description, c.options = body.name, body.description, body.options
    _update_providers(db, c, body, settings, previous)
    c.updated_at = datetime.now(timezone.utc)
    _delete_orphan_refs(db, tenant_id)
    db.commit()
    db.refresh(c)
    return c


def delete_configuration(db: Session, tenant_id: str, configuration_id: str) -> None:
    c = get_configuration(db, tenant_id, configuration_id)
    db.delete(c)
    db.flush()
    _delete_orphan_refs(db, tenant_id)
    db.commit()


def _delete_orphan_refs(db: Session, tenant_id: str) -> None:
    used = set(db.scalars(select(ProviderConfiguration.credential_ref_id).where(
        ProviderConfiguration.tenant_id == tenant_id, ProviderConfiguration.credential_ref_id.is_not(None))))
    for ref in db.scalars(select(CredentialReference).where(CredentialReference.tenant_id == tenant_id,
                                                            CredentialReference.ephemeral.is_(False))):
        if ref.id not in used:
            db.delete(ref)


# ------------------------------------------------------------- validation --
def validate_provider(provider: str, auth_method: str, settings_dict: dict[str, Any], secrets: dict[str, Any],
                      app_settings: Settings) -> CredentialValidationResult:
    cls = get_collector_class(provider)
    try:
        collector = cls(settings=settings_dict, credentials=dict(secrets), auth_method=auth_method,
                        app_settings=app_settings)
        result = collector.validate_credentials()
    except Exception as exc:  # noqa: BLE001 - never echo SDK errors (they may contain credentials)
        from app.scanners.base import GENERIC_VALIDATION_MESSAGES, validation_status_for
        st = validation_status_for(exc)
        result = CredentialValidationResult(provider, st, [], GENERIC_VALIDATION_MESSAGES.get(st, "Validation failed"))
    finally:
        secrets.clear()
    return result


def validate_stored(db: Session, tenant_id: str, configuration_id: str, provider_config_id: str,
                    app_settings: Settings) -> CredentialValidationResult:
    c = get_configuration(db, tenant_id, configuration_id)
    p = next((x for x in c.providers if x.id == provider_config_id), None)
    if p is None:
        raise NotFoundError("Provider configuration not found.")
    if p.auth_method == "fixture" and not app_settings.enable_fixture_providers:
        raise PermissionDeniedError("Fixture (offline demo) providers are disabled on this server.")
    secrets: dict[str, Any] = {}
    ref = db.get(CredentialReference, p.credential_ref_id) if p.credential_ref_id else None
    if ref is not None:
        if ref.tenant_id != tenant_id:
            raise NotFoundError("Provider configuration not found.")
        secrets = get_credential_cipher().decrypt(ref.encrypted_bundle)
    result = validate_provider(p.provider, p.auth_method or "", p.settings or {}, secrets, app_settings)
    if ref is not None and result.valid:
        ref.last_validated_at = datetime.now(timezone.utc)
        db.commit()
    return result


def snapshot_entry(p: ProviderConfiguration) -> dict[str, Any]:
    """Non-secret provider entry stored on the scan job (credentials referenced by id only)."""
    return {"provider_config_id": p.id, "provider": p.provider, "label": p.label, "enabled": p.enabled,
            "auth_method": p.auth_method, "settings": p.settings or {}, "credential_ref_id": p.credential_ref_id}


def ensure_valid_snapshot(entries: list[dict[str, Any]]) -> None:
    if not any(e.get("enabled", True) for e in entries):
        raise ValidationFailedError("The scan has no enabled providers.")
