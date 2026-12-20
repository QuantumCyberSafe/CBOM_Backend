"""Azure collector (read-only).

Control plane (ARM, Reader role): subscriptions, Key Vaults & Managed HSMs (configuration), Storage,
App Service, SQL (TLS + TDE + encryption protector), Application Gateway TLS policies.
Data plane (Key Vault Reader / Crypto/Certificate User as needed): key metadata incl. public RSA modulus
length / EC curve, rotation policies, certificate public DER + issuer, secret *metadata only*.

Never called: get_secret, any create/update/delete/import/backup/rotate/purge operation, key export,
or cryptographic operations.
"""
from __future__ import annotations

import base64
import re
from typing import Any

from cryptography import x509

from app.engine.algorithms import normalize_curve
from app.scanners.auth.azure import build_azure_credential
from app.scanners.base import (BaseCollector, CollectionContext, CollectorUnavailable, CredentialValidationResult,
                               GENERIC_VALIDATION_MESSAGES, ValidationCheck, classify_error, utcnow,
                               validation_status_for)
from app.scanners.common import certificate_asset, certificate_metadata
from app.schemas.asset import (AssetLocation, EncryptionConfiguration, KeyMetadata, NormalizedAsset, ProtocolDetails,
                               RotationPolicy)
from app.schemas.enums import AssetType, CryptoPurpose, EvidenceStatus, Exposure, Layer, Provider, ResourceStatus

# Application Gateway predefined policies -> minimum protocol (Microsoft Learn: application-gateway-ssl-policy-overview)
APPGW_PREDEFINED_MIN = {
    "AppGwSslPolicy20150501": "TLSv1_0", "AppGwSslPolicy20170401": "TLSv1_1",
    "AppGwSslPolicy20170401S": "TLSv1_2", "AppGwSslPolicy20220101": "TLSv1_2",
    "AppGwSslPolicy20220101S": "TLSv1_2",
}


def _get(obj: Any, *names: str, default: Any = None) -> Any:
    """Read an attribute from flattened or ``.properties``-nested Azure models (or dicts)."""
    for name in names:
        for candidate in (obj, getattr(obj, "properties", None)):
            if candidate is None:
                continue
            if isinstance(candidate, dict) and name in candidate:
                return candidate[name]
            val = getattr(candidate, name, None)
            if val is not None:
                return val
    return default


def _enum(v: Any) -> str | None:
    if v is None:
        return None
    return str(getattr(v, "value", v))


def _rg(resource_id: str | None) -> str | None:
    m = re.search(r"/resourceGroups/([^/]+)", resource_id or "", re.I)
    return m.group(1) if m else None


class AzureClientFactory:
    """Builds Azure SDK clients from the configured auth method. Imports SDKs lazily."""

    def __init__(self, auth_method: str, credentials: dict[str, Any]):
        self.auth_method = auth_method
        self.creds = credentials
        self._credential = None

    def credential(self):
        if self._credential is None:
            self._credential = build_azure_credential(self.auth_method, self.creds)
        return self._credential

    def subscription_client(self):
        from azure.mgmt.subscription import SubscriptionClient
        return SubscriptionClient(self.credential())

    def keyvault_mgmt(self, sub: str):
        from azure.mgmt.keyvault import KeyVaultManagementClient
        return KeyVaultManagementClient(self.credential(), sub)

    def storage_mgmt(self, sub: str):
        from azure.mgmt.storage import StorageManagementClient
        return StorageManagementClient(self.credential(), sub)

    def web_mgmt(self, sub: str):
        from azure.mgmt.web import WebSiteManagementClient
        return WebSiteManagementClient(self.credential(), sub)

    def sql_mgmt(self, sub: str):
        from azure.mgmt.sql import SqlManagementClient
        return SqlManagementClient(self.credential(), sub)

    def network_mgmt(self, sub: str):
        from azure.mgmt.network import NetworkManagementClient
        return NetworkManagementClient(self.credential(), sub)

    def key_client(self, vault_url: str):
        from azure.keyvault.keys import KeyClient
        return KeyClient(vault_url, self.credential())

    def certificate_client(self, vault_url: str):
        from azure.keyvault.certificates import CertificateClient
        return CertificateClient(vault_url, self.credential())

    def secret_client(self, vault_url: str):
        from azure.keyvault.secrets import SecretClient
        return SecretClient(vault_url, self.credential())

    def security_client(self, sub: str):
        try:
            from azure.mgmt.security import SecurityCenter
        except ImportError as exc:
            raise CollectorUnavailable("azure-mgmt-security is not installed") from exc
        return SecurityCenter(self.credential(), sub)

    def monitor_client(self, sub: str):
        try:
            from azure.mgmt.monitor import MonitorManagementClient
        except ImportError as exc:
            raise CollectorUnavailable("azure-mgmt-monitor is not installed") from exc
        return MonitorManagementClient(self.credential(), sub)

    def logs_client(self):
        try:
            from azure.monitor.query import LogsQueryClient
        except ImportError as exc:
            raise CollectorUnavailable("azure-monitor-query is not installed") from exc
        return LogsQueryClient(self.credential())

    def token_probe(self) -> None:
        self.credential().get_token("https://management.azure.com/.default")

    def close(self) -> None:
        if self._credential is not None and hasattr(self._credential, "close"):
            try:
                self._credential.close()
            except Exception:  # noqa: BLE001
                pass


class AzureCollector(BaseCollector):
    provider = Provider.AZURE
    collector_name = "azure-collector"
    supported_auth_methods = ("service_principal", "azure_cli", "managed_identity", "default", "fixture")

    def default_client_factory(self):
        if self.auth_method == "fixture":
            from app.scanners.fakes import FixtureFactory, load_fixture
            return FixtureFactory(load_fixture("azure", self.settings.get("fixture_name")))
        return AzureClientFactory(self.auth_method, self.credentials)

    # ------------------------------------------------------------- validation --
    def validate_credentials(self) -> CredentialValidationResult:
        checks: list[ValidationCheck] = []
        f = self.client_factory
        try:
            if hasattr(f, "token_probe"):
                f.token_probe()
            checks.append(ValidationCheck("authenticate", True))
        except Exception as exc:  # noqa: BLE001
            st = validation_status_for(exc)
            checks.append(ValidationCheck("authenticate", False, GENERIC_VALIDATION_MESSAGES.get(st)))
            return self._invalid(st, GENERIC_VALIDATION_MESSAGES.get(st, "Validation failed"), checks)
        subs: list[str] = []
        try:
            subs = [s.subscription_id for s in self.client_factory.subscription_client().subscriptions.list()]
            checks.append(ValidationCheck("list_subscriptions", True, f"{len(subs)} subscription(s) visible"))
        except Exception as exc:  # noqa: BLE001
            checks.append(ValidationCheck("list_subscriptions", False,
                                          GENERIC_VALIDATION_MESSAGES.get(validation_status_for(exc))))
        if self.settings.get("subscription_ids") and subs:
            missing = [s for s in self.settings["subscription_ids"] if s not in subs]
            if missing:
                checks.append(ValidationCheck("configured_subscriptions_visible", False,
                                              f"{len(missing)} configured subscription(s) not visible"))
        status = "valid" if all(c.passed for c in checks) else "insufficient_permissions"
        return CredentialValidationResult("azure", status, checks,
                                          None if status == "valid" else GENERIC_VALIDATION_MESSAGES[status],
                                          identity={"tenant_id": self.credentials.get("tenant_id")} if
                                          self.credentials.get("tenant_id") else {})

    # -------------------------------------------------------------- collection --
    def collect(self, ctx: CollectionContext) -> None:
        components = set(self.settings.get("components") or [])
        rg_filter = {r.lower() for r in self.settings.get("resource_groups") or []}
        try:
            subs = self._subscriptions(ctx)
            for sub in subs:
                ctx.check_cancelled()
                ctx.resource("subscription", f"/subscriptions/{sub}", name=sub,
                             location=AssetLocation(subscription=sub))
                if "key_vault" in components:
                    self._key_vaults(ctx, sub, rg_filter)
                if "managed_hsm" in components:
                    self._managed_hsms(ctx, sub, rg_filter)
                if "storage" in components:
                    self._storage(ctx, sub, rg_filter)
                if "app_service" in components:
                    self._app_service(ctx, sub, rg_filter)
                if "sql" in components:
                    self._sql(ctx, sub, rg_filter)
                if "application_gateway" in components:
                    self._app_gateways(ctx, sub, rg_filter)
            for name in self.settings.get("key_vault_names") or []:
                url = name if str(name).startswith("https://") else f"https://{name}.vault.azure.net"
                if url.rstrip("/") not in self._scanned_vaults:
                    self._vault_data_plane(ctx, url.rstrip("/"), AssetLocation(vault=url.rstrip("/")), "key_vault")
            if self.settings.get("threat_sources"):
                from app.scanners.azure.threat import collect_azure_threats
                collect_azure_threats(ctx, self.client_factory, self.settings, subs)
        finally:
            if hasattr(self.client_factory, "close"):
                self.client_factory.close()
        ctx.limitation("Azure Key Vault symmetric (oct) key sizes are not exposed by the data-plane API "
                       "without key material and are reported as unknown.")
        ctx.limitation("Secret values are never read; only secret metadata (name, content type, dates) is "
                       "inventoried.")

    _scanned_vaults: set[str]

    def _subscriptions(self, ctx: CollectionContext) -> list[str]:
        self._scanned_vaults = set()
        configured = self.settings.get("subscription_ids") or []
        if configured:
            return list(configured)
        if self.settings.get("key_vault_names") and not configured:
            try:
                return [s.subscription_id for s in ctx.call(
                    lambda: list(self.client_factory.subscription_client().subscriptions.list()))]
            except Exception as exc:  # noqa: BLE001
                ctx.error("subscriptions.list", exc)
                ctx.limitation("Subscriptions could not be enumerated; only explicitly configured vaults scanned.")
                return []
        return [s.subscription_id for s in ctx.call(
            lambda: list(self.client_factory.subscription_client().subscriptions.list()))]

    @staticmethod
    def _skip_rg(resource_id: str | None, rg_filter: set[str]) -> bool:
        return bool(rg_filter) and (_rg(resource_id) or "").lower() not in rg_filter

    # -------------------------------------------------------------- key vault --
    def _key_vaults(self, ctx: CollectionContext, sub: str, rg_filter: set[str]) -> None:
        try:
            vaults = ctx.call(lambda: list(self.client_factory.keyvault_mgmt(sub).vaults.list_by_subscription()))
        except Exception as exc:  # noqa: BLE001
            ctx.error("vaults.list_by_subscription", exc, resource_id=f"/subscriptions/{sub}")
            ctx.resource("key_vault_listing", f"/subscriptions/{sub}/providers/Microsoft.KeyVault/vaults",
                         status=ResourceStatus.INACCESSIBLE, detail=f"Key Vault listing failed ({classify_error(exc)})",
                         location=AssetLocation(subscription=sub, service="Key Vault"))
            return
        for v in vaults:
            ctx.check_cancelled()
            vid = _get(v, "id")
            if self._skip_rg(vid, rg_filter):
                continue
            name = _get(v, "name")
            url = (_get(v, "vault_uri") or f"https://{name}.vault.azure.net").rstrip("/")
            loc = AssetLocation(subscription=sub, resource_group=_rg(vid), service="Key Vault", resource=vid,
                                resource_name=name, vault=name, region=_get(v, "location"))
            self._vault_config_asset(ctx, v, loc, "Key Vault")
            self._vault_data_plane(ctx, url, loc, "key_vault")

    def _managed_hsms(self, ctx: CollectionContext, sub: str, rg_filter: set[str]) -> None:
        try:
            hsms = ctx.call(lambda: list(self.client_factory.keyvault_mgmt(sub).managed_hsms.list_by_subscription()))
        except Exception as exc:  # noqa: BLE001
            ctx.error("managed_hsms.list_by_subscription", exc, resource_id=f"/subscriptions/{sub}")
            ctx.resource("managed_hsm_listing", f"/subscriptions/{sub}/providers/Microsoft.KeyVault/managedHSMs",
                         status=ResourceStatus.INACCESSIBLE, detail="Managed HSM listing failed",
                         location=AssetLocation(subscription=sub, service="Managed HSM"))
            return
        for h in hsms:
            ctx.check_cancelled()
            hid = _get(h, "id")
            if self._skip_rg(hid, rg_filter):
                continue
            name = _get(h, "name")
            url = (_get(h, "hsm_uri") or f"https://{name}.managedhsm.azure.net").rstrip("/")
            loc = AssetLocation(subscription=sub, resource_group=_rg(hid), service="Managed HSM", resource=hid,
                                resource_name=name, vault=name, region=_get(h, "location"))
            self._vault_config_asset(ctx, h, loc, "Managed HSM")
            self._vault_data_plane(ctx, url, loc, "managed_hsm", include_certs=False)

    def _vault_config_asset(self, ctx: CollectionContext, v: Any, loc: AssetLocation, kind: str) -> None:
        soft = _get(v, "enable_soft_delete")
        # ARM omits enablePurgeProtection (null) unless it has been turned on; it cannot be set to false
        # explicitly, so an absent value on a returned vault means "not enabled".
        purge = bool(_get(v, "enable_purge_protection"))
        pna = _enum(_get(v, "public_network_access"))
        acls = _get(v, "network_acls")
        default_action = _enum(_get(acls, "default_action")) if acls is not None else None
        exposure = Exposure.INTERNET if (pna in (None, "Enabled") and default_action in (None, "Allow")) \
            else Exposure.INTERNAL
        observed = {"enable_soft_delete": soft, "enable_purge_protection": purge,
                    "public_network_access": pna, "network_default_action": default_action,
                    "enable_rbac_authorization": _get(v, "enable_rbac_authorization"),
                    "sku": _enum(_get(_get(v, "sku"), "name"))}
        ctx.add_asset(NormalizedAsset(
            asset_type=AssetType.KEY_MANAGEMENT_SERVICE, asset_name=f"{kind} {loc.resource_name}",
            identity=f"azure|{loc.resource}|kms", cryptographic_purpose=CryptoPurpose.KEY_STORAGE,
            provider=Provider.AZURE, affected_layer=Layer.CLOUD, location=loc, exposure=exposure,
            source_collector=self.collector_name, evidence_status=EvidenceStatus.OBSERVED,
            evidence_source="azure-mgmt-keyvault: vaults/managed_hsms.list_by_subscription",
            collection_time=utcnow(), observed_values=observed,
            attributes={"service_kind": kind, "soft_delete_enabled": soft, "purge_protection_enabled": purge}))
        ctx.resource("key_vault" if kind == "Key Vault" else "managed_hsm", loc.resource or loc.vault or "",
                     name=loc.resource_name, location=loc)

    def _vault_data_plane(self, ctx: CollectionContext, url: str, loc: AssetLocation, kind: str,
                          include_certs: bool = True) -> None:
        self._scanned_vaults.add(url)
        limit = int(self.settings.get("max_items_per_vault", 5000))
        partial = False
        # ---- keys
        try:
            kc = self.client_factory.key_client(url)
            props = ctx.call(lambda: list(kc.list_properties_of_keys()))[:limit]
        except Exception as exc:  # noqa: BLE001
            ctx.error("list_properties_of_keys", exc, resource_id=url)
            ctx.resource(f"{kind}_keys", f"{url}/keys", status=ResourceStatus.INACCESSIBLE,
                         detail=f"Key metadata not readable ({classify_error(exc)})", location=loc)
            props, kc, partial = [], None, True
        for kp in props:
            ctx.check_cancelled()
            name = _get(kp, "name")
            key_loc = loc.model_copy(update={"resource": f"{url}/keys/{name}", "resource_name": name})
            try:
                key = ctx.call(lambda: kc.get_key(name))
            except Exception as exc:  # noqa: BLE001
                ctx.error("get_key", exc, resource_id=f"{url}/keys/{name}")
                ctx.resource("key", f"{url}/keys/{name}", name=name, status=ResourceStatus.INACCESSIBLE,
                             detail=f"Key metadata not readable ({classify_error(exc)})", location=key_loc)
                continue
            rotation = self._rotation(ctx, kc, name, url)
            ctx.add_asset(self._key_asset(key, kp, key_loc, rotation, kind))
            ctx.resource("key", f"{url}/keys/{name}", name=name,
                         status=ResourceStatus.INSPECTED if rotation.status != "unknown" else ResourceStatus.PARTIAL,
                         detail=None if rotation.status != "unknown" else "rotation policy not readable",
                         location=key_loc)
        if not include_certs:
            return
        # ---- certificates
        try:
            cc = self.client_factory.certificate_client(url)
            cprops = ctx.call(lambda: list(cc.list_properties_of_certificates()))[:limit]
        except Exception as exc:  # noqa: BLE001
            ctx.error("list_properties_of_certificates", exc, resource_id=url)
            ctx.resource("key_vault_certificates", f"{url}/certificates", status=ResourceStatus.INACCESSIBLE,
                         detail=f"Certificate metadata not readable ({classify_error(exc)})", location=loc)
            cprops, cc = [], None
        for cp in cprops:
            ctx.check_cancelled()
            name = _get(cp, "name")
            c_loc = loc.model_copy(update={"resource": f"{url}/certificates/{name}", "resource_name": name})
            try:
                cert = ctx.call(lambda: cc.get_certificate(name))
                cer = _get(cert, "cer")
                if isinstance(cer, str):
                    cer = base64.b64decode(cer)
                meta = certificate_metadata(x509.load_der_x509_certificate(bytes(cer)), 0)
                policy = _get(cert, "policy")
                meta.issuer_type = _get(policy, "issuer_name") if policy is not None else None
                ctx.add_asset(certificate_asset(
                    meta, provider=Provider.AZURE, collector=self.collector_name, location=c_loc,
                    identity_scope=f"azure|{url}|{name}", collection_time=utcnow(),
                    evidence_source="azure-keyvault-certificates: CertificateClient.get_certificate (public .cer)",
                    name=f"{name} ({meta.subject})",
                    attributes={"issuer_type": meta.issuer_type, "enabled": _get(_get(cert, "properties"), "enabled"),
                                "storage": "key_vault"}))
                ctx.resource("certificate", c_loc.resource, name=name, location=c_loc)
            except Exception as exc:  # noqa: BLE001
                ctx.error("get_certificate", exc, resource_id=c_loc.resource)
                ctx.resource("certificate", c_loc.resource or name, name=name, status=ResourceStatus.INACCESSIBLE,
                             detail=f"Certificate not readable ({classify_error(exc)})", location=c_loc)
        # ---- secret metadata only
        if not self.settings.get("include_secret_metadata", True):
            return
        try:
            sc = self.client_factory.secret_client(url)
            sprops = ctx.call(lambda: list(sc.list_properties_of_secrets()))[:limit]
        except Exception as exc:  # noqa: BLE001
            ctx.error("list_properties_of_secrets", exc, resource_id=url)
            ctx.resource("key_vault_secrets", f"{url}/secrets", status=ResourceStatus.INACCESSIBLE,
                         detail=f"Secret metadata not readable ({classify_error(exc)})", location=loc)
            return
        for sp in sprops:
            name = _get(sp, "name")
            if _get(sp, "managed"):  # backing secret of a certificate — already covered by the cert
                continue
            s_loc = loc.model_copy(update={"resource": f"{url}/secrets/{name}", "resource_name": name})
            expires = _get(sp, "expires_on")
            ctx.add_asset(NormalizedAsset(
                asset_type=AssetType.SECRET_METADATA, asset_name=f"secret {name}", identity=f"azure|{url}|secret|{name}",
                cryptographic_purpose=CryptoPurpose.KEY_STORAGE, provider=Provider.AZURE, affected_layer=Layer.CLOUD,
                location=s_loc, source_collector=self.collector_name, evidence_status=EvidenceStatus.OBSERVED,
                evidence_source="azure-keyvault-secrets: SecretClient.list_properties_of_secrets (metadata only)",
                collection_time=utcnow(), validity_end=expires,
                observed_values={"content_type": _get(sp, "content_type"), "enabled": _get(sp, "enabled"),
                                 "expires_on": expires.isoformat() if hasattr(expires, "isoformat") else expires},
                attributes={"content_type": _get(sp, "content_type"), "enabled": _get(sp, "enabled"),
                            "value_retrieved": False}))
            ctx.resource("secret_metadata", s_loc.resource, name=name, location=s_loc)

    def _rotation(self, ctx: CollectionContext, kc: Any, name: str, url: str) -> RotationPolicy:
        try:
            policy = ctx.call(lambda: kc.get_key_rotation_policy(name), attempts=2)
        except Exception as exc:  # noqa: BLE001
            ctx.error("get_key_rotation_policy", exc, resource_id=f"{url}/keys/{name}")
            return RotationPolicy(status="unknown", source="get_key_rotation_policy failed")
        actions = _get(policy, "lifetime_actions") or []
        rotate = [a for a in actions if "rotate" in str(_get(a, "action") or "").lower()]
        expiry = _get(policy, "expires_in")
        if rotate:
            a = rotate[0]
            interval = _iso_duration_days(_get(a, "time_after_create"))
            return RotationPolicy(status="enabled", rotation_interval_days=interval, expiry_time=expiry,
                                  source="Key Vault rotation policy")
        return RotationPolicy(status="not_configured", expiry_time=expiry, source="Key Vault rotation policy")

    def _key_asset(self, key: Any, kp: Any, loc: AssetLocation, rotation: RotationPolicy, kind: str
                   ) -> NormalizedAsset:
        kty = _enum(_get(key, "key_type")) or ""
        jwk = _get(key, "key")
        size: int | None = None
        curve: str | None = None
        ktu = kty.upper()
        if ktu.startswith("RSA"):
            n = _get(jwk, "n")
            if isinstance(n, str):
                n = base64.urlsafe_b64decode(n + "=" * (-len(n) % 4))
            size = len(n) * 8 if n else None
            algorithm, family = (f"RSA-{size}" if size else "RSA"), "RSA"
        elif ktu.startswith("EC"):
            curve = normalize_curve(_enum(_get(jwk, "crv")))
            algorithm, family = (f"ECDSA-{curve}" if curve else "ECDSA"), "EC"
        elif ktu.startswith("OCT"):
            algorithm, family = "AES", "AES"   # Key Vault/HSM oct keys are AES keys; size not exposed
        else:
            algorithm, family = kty or None, None
        props = _get(key, "properties") or kp
        ops = [str(_enum(o)) for o in (_get(key, "key_operations") or [])]
        purpose = CryptoPurpose.SIGNATURE if ops and set(ops) <= {"sign", "verify"} else (
            CryptoPurpose.KEY_WRAPPING if ops and set(ops) & {"wrapKey", "unwrapKey"} else CryptoPurpose.ENCRYPTION
            if ops and set(ops) & {"encrypt", "decrypt"} else CryptoPurpose.UNKNOWN)
        enabled = _get(props, "enabled")
        expires = _get(props, "expires_on")
        hsm = ktu.endswith("-HSM") or kind == "managed_hsm"
        return NormalizedAsset(
            asset_type=AssetType.KEY, asset_name=f"key {_get(kp, 'name')}", identity=f"azure|{loc.resource}",
            algorithm=algorithm, algorithm_family=family, key_size=size, curve=curve,
            cryptographic_purpose=purpose, provider=Provider.AZURE, affected_layer=Layer.CLOUD, location=loc,
            rotation_policy=rotation, validity_end=expires,
            key_metadata=KeyMetadata(key_id=_get(key, "id"), key_type=kty,
                                     key_state="enabled" if enabled else "disabled" if enabled is False else None,
                                     key_manager="customer", key_usage=ops,
                                     protection_level="hsm" if hsm else "software", created=_get(props, "created_on"),
                                     expires=expires, storage="managed_hsm" if kind == "managed_hsm" else "key_vault"),
            source_collector=self.collector_name, evidence_status=EvidenceStatus.OBSERVED,
            evidence_source="azure-keyvault-keys: KeyClient.get_key (public JWK parameters only)",
            collection_time=utcnow(),
            observed_values={"key_type": kty, "key_size": size, "curve": curve, "key_operations": ops,
                             "enabled": enabled, "rotation_policy": rotation.status})

    # ------------------------------------------------------------------ storage --
    def _storage(self, ctx: CollectionContext, sub: str, rg_filter: set[str]) -> None:
        try:
            accounts = ctx.call(lambda: list(self.client_factory.storage_mgmt(sub).storage_accounts.list()))
        except Exception as exc:  # noqa: BLE001
            ctx.error("storage_accounts.list", exc, resource_id=f"/subscriptions/{sub}")
            ctx.resource("storage_listing", f"/subscriptions/{sub}/providers/Microsoft.Storage",
                         status=ResourceStatus.INACCESSIBLE, detail="Storage account listing failed",
                         location=AssetLocation(subscription=sub, service="Storage"))
            return
        for a in accounts:
            rid = _get(a, "id")
            if self._skip_rg(rid, rg_filter):
                continue
            name = _get(a, "name")
            loc = AssetLocation(subscription=sub, resource_group=_rg(rid), service="Storage", resource=rid,
                                resource_name=name, region=_get(a, "location"),
                                endpoint=f"https://{name}.blob.core.windows.net")
            min_tls = _enum(_get(a, "minimum_tls_version"))
            https_only = _get(a, "enable_https_traffic_only", "supports_https_traffic_only")
            enc = _get(a, "encryption")
            key_source = _enum(_get(enc, "key_source")) if enc is not None else None
            pna = _enum(_get(a, "public_network_access"))
            nrs = _get(a, "network_rule_set")
            default_action = _enum(_get(nrs, "default_action")) if nrs is not None else None
            exposure = Exposure.INTERNET if pna in (None, "Enabled") and default_action in (None, "Allow") \
                else Exposure.INTERNAL
            ctx.add_asset(NormalizedAsset(
                asset_type=AssetType.PROTOCOL, asset_name=f"Storage account {name} TLS policy",
                identity=f"azure|{rid}|tls", algorithm=None, cryptographic_purpose=CryptoPurpose.TRANSPORT_SECURITY,
                provider=Provider.AZURE, affected_layer=Layer.CLOUD, location=loc, exposure=exposure,
                protocol=ProtocolDetails(name="tls", minimum_version=min_tls),
                encryption_configuration=EncryptionConfiguration(scope="in-transit", https_only=https_only,
                                                                 minimum_tls_version=min_tls),
                source_collector=self.collector_name, evidence_status=EvidenceStatus.OBSERVED,
                evidence_source="azure-mgmt-storage: storage_accounts.list (minimum_tls_version, "
                                "enable_https_traffic_only)",
                collection_time=utcnow(),
                observed_values={"minimum_tls_version": min_tls, "enable_https_traffic_only": https_only,
                                 "public_network_access": pna}))
            ctx.add_asset(NormalizedAsset(
                asset_type=AssetType.ENCRYPTION_CONFIGURATION, asset_name=f"Storage account {name} encryption at rest",
                identity=f"azure|{rid}|encryption", algorithm="AES-256" if key_source else None,
                algorithm_family="AES" if key_source else None, key_size=256 if key_source else None,
                cryptographic_purpose=CryptoPurpose.DATA_AT_REST, provider=Provider.AZURE,
                affected_layer=Layer.CLOUD, location=loc,
                encryption_configuration=EncryptionConfiguration(
                    enabled=True if key_source else None, scope="data-at-rest",
                    key_management="customer_managed" if key_source == "Microsoft.Keyvault" else
                    "provider_managed" if key_source == "Microsoft.Storage" else "unknown",
                    details={"key_source": key_source,
                             "require_infrastructure_encryption": _get(enc, "require_infrastructure_encryption")
                             if enc is not None else None}),
                source_collector=self.collector_name,
                evidence_status=EvidenceStatus.PROVIDER_DOCUMENTED if key_source else EvidenceStatus.UNAVAILABLE,
                evidence_source="azure-mgmt-storage: encryption.key_source; algorithm per Microsoft "
                                "documentation (Azure Storage service encryption uses AES-256)",
                collection_time=utcnow(), observed_values={"key_source": key_source}))
            ctx.resource("storage_account", rid, name=name, location=loc)

    # -------------------------------------------------------------- app service --
    def _app_service(self, ctx: CollectionContext, sub: str, rg_filter: set[str]) -> None:
        try:
            web = self.client_factory.web_mgmt(sub)
            sites = ctx.call(lambda: list(web.web_apps.list()))
        except Exception as exc:  # noqa: BLE001
            ctx.error("web_apps.list", exc, resource_id=f"/subscriptions/{sub}")
            ctx.resource("app_service_listing", f"/subscriptions/{sub}/providers/Microsoft.Web/sites",
                         status=ResourceStatus.INACCESSIBLE, detail="App Service listing failed",
                         location=AssetLocation(subscription=sub, service="App Service"))
            return
        for s in sites:
            ctx.check_cancelled()
            rid = _get(s, "id")
            if self._skip_rg(rid, rg_filter):
                continue
            name, rg = _get(s, "name"), _rg(rid)
            host = (_get(s, "default_host_name") or None)
            loc = AssetLocation(subscription=sub, resource_group=rg, service="App Service", resource=rid,
                                resource_name=name, region=_get(s, "location"),
                                endpoint=f"https://{host}" if host else None, host=host)
            status = ResourceStatus.INSPECTED
            min_tls = None
            try:
                conf = ctx.call(lambda: web.web_apps.get_configuration(rg, name))
                min_tls = _enum(_get(conf, "min_tls_version"))
            except Exception as exc:  # noqa: BLE001
                ctx.error("web_apps.get_configuration", exc, resource_id=rid)
                status = ResourceStatus.PARTIAL
            https_only = _get(s, "https_only")
            pna = _enum(_get(s, "public_network_access"))
            ctx.add_asset(NormalizedAsset(
                asset_type=AssetType.PROTOCOL, asset_name=f"App Service {name} TLS policy",
                identity=f"azure|{rid}|tls", cryptographic_purpose=CryptoPurpose.TRANSPORT_SECURITY,
                provider=Provider.AZURE, affected_layer=Layer.CLOUD, location=loc,
                exposure=Exposure.INTERNAL if pna == "Disabled" else Exposure.INTERNET,
                protocol=ProtocolDetails(name="tls", minimum_version=min_tls),
                encryption_configuration=EncryptionConfiguration(scope="in-transit", https_only=https_only,
                                                                 minimum_tls_version=min_tls),
                source_collector=self.collector_name, evidence_status=EvidenceStatus.OBSERVED,
                evidence_source="azure-mgmt-web: web_apps.list (https_only), web_apps.get_configuration "
                                "(min_tls_version)",
                collection_time=utcnow(), observed_values={"min_tls_version": min_tls, "https_only": https_only}))
            ctx.resource("app_service", rid, name=name, status=status, location=loc,
                         detail="site configuration not readable" if status == ResourceStatus.PARTIAL else None)

    # ---------------------------------------------------------------------- SQL --
    def _sql(self, ctx: CollectionContext, sub: str, rg_filter: set[str]) -> None:
        try:
            sql = self.client_factory.sql_mgmt(sub)
            servers = ctx.call(lambda: list(sql.servers.list()))
        except Exception as exc:  # noqa: BLE001
            ctx.error("servers.list", exc, resource_id=f"/subscriptions/{sub}")
            ctx.resource("sql_listing", f"/subscriptions/{sub}/providers/Microsoft.Sql/servers",
                         status=ResourceStatus.INACCESSIBLE, detail="SQL server listing failed",
                         location=AssetLocation(subscription=sub, service="Azure SQL"))
            return
        for srv in servers:
            ctx.check_cancelled()
            rid = _get(srv, "id")
            if self._skip_rg(rid, rg_filter):
                continue
            name, rg = _get(srv, "name"), _rg(rid)
            fqdn = _get(srv, "fully_qualified_domain_name")
            loc = AssetLocation(subscription=sub, resource_group=rg, service="Azure SQL", resource=rid,
                                resource_name=name, region=_get(srv, "location"), host=fqdn,
                                endpoint=f"{fqdn}:1433" if fqdn else None)
            min_tls = _enum(_get(srv, "minimal_tls_version"))
            pna = _enum(_get(srv, "public_network_access"))
            ctx.add_asset(NormalizedAsset(
                asset_type=AssetType.PROTOCOL, asset_name=f"Azure SQL server {name} TLS policy",
                identity=f"azure|{rid}|tls", cryptographic_purpose=CryptoPurpose.TRANSPORT_SECURITY,
                provider=Provider.AZURE, affected_layer=Layer.CLOUD, location=loc,
                exposure=Exposure.INTERNAL if pna == "Disabled" else Exposure.INTERNET,
                protocol=ProtocolDetails(name="tls", minimum_version=min_tls if min_tls not in ("None", "") else None),
                encryption_configuration=EncryptionConfiguration(scope="in-transit", minimum_tls_version=min_tls),
                source_collector=self.collector_name, evidence_status=EvidenceStatus.OBSERVED,
                evidence_source="azure-mgmt-sql: servers.list (minimal_tls_version)", collection_time=utcnow(),
                observed_values={"minimal_tls_version": min_tls, "public_network_access": pna}))
            server_status = ResourceStatus.INSPECTED
            key_mgmt = "unknown"
            try:
                prot = ctx.call(lambda: sql.encryption_protectors.get(rg, name, "current"))
                skt = _enum(_get(prot, "server_key_type"))
                key_mgmt = "customer_managed" if skt == "AzureKeyVault" else "provider_managed" \
                    if skt == "ServiceManaged" else "unknown"
            except Exception as exc:  # noqa: BLE001
                ctx.error("encryption_protectors.get", exc, resource_id=rid)
                server_status = ResourceStatus.PARTIAL
            try:
                dbs = ctx.call(lambda: list(sql.databases.list_by_server(rg, name)))
            except Exception as exc:  # noqa: BLE001
                ctx.error("databases.list_by_server", exc, resource_id=rid)
                dbs, server_status = [], ResourceStatus.PARTIAL
            for db in dbs:
                dbname = _get(db, "name")
                if dbname == "master":
                    continue
                dloc = loc.model_copy(update={"database": dbname, "resource": _get(db, "id") or f"{rid}/databases/{dbname}"})
                try:
                    tde = ctx.call(lambda: sql.transparent_data_encryptions.get(rg, name, dbname, "current"))
                    state = _enum(_get(tde, "state", "status"))
                    enabled = True if state == "Enabled" else False if state == "Disabled" else None
                    ev = EvidenceStatus.OBSERVED
                    db_status = ResourceStatus.INSPECTED
                except Exception as exc:  # noqa: BLE001
                    ctx.error("transparent_data_encryptions.get", exc, resource_id=dloc.resource)
                    state, enabled, ev, db_status = None, None, EvidenceStatus.UNAVAILABLE, ResourceStatus.INACCESSIBLE
                ctx.add_asset(NormalizedAsset(
                    asset_type=AssetType.ENCRYPTION_CONFIGURATION, asset_name=f"Azure SQL {name}/{dbname} TDE",
                    identity=f"azure|{dloc.resource}|tde", algorithm="AES-256" if enabled else None,
                    algorithm_family="AES" if enabled else None, key_size=256 if enabled else None,
                    cryptographic_purpose=CryptoPurpose.DATA_AT_REST, provider=Provider.AZURE,
                    affected_layer=Layer.CLOUD, location=dloc,
                    encryption_configuration=EncryptionConfiguration(enabled=enabled, scope="data-at-rest",
                                                                     key_management=key_mgmt,
                                                                     details={"tde_state": state}),
                    source_collector=self.collector_name, evidence_status=ev,
                    evidence_source="azure-mgmt-sql: transparent_data_encryptions.get('current'); TDE uses "
                                    "AES-256 per Microsoft documentation",
                    collection_time=utcnow(), observed_values={"tde_state": state, "key_management": key_mgmt}))
                ctx.resource("sql_database", dloc.resource, name=dbname, status=db_status, location=dloc)
            ctx.resource("sql_server", rid, name=name, status=server_status, location=loc)

    # ------------------------------------------------------- application gateway --
    def _app_gateways(self, ctx: CollectionContext, sub: str, rg_filter: set[str]) -> None:
        try:
            gws = ctx.call(lambda: list(self.client_factory.network_mgmt(sub).application_gateways.list_all()))
        except Exception as exc:  # noqa: BLE001
            ctx.error("application_gateways.list_all", exc, resource_id=f"/subscriptions/{sub}")
            ctx.resource("app_gateway_listing", f"/subscriptions/{sub}/providers/Microsoft.Network/applicationGateways",
                         status=ResourceStatus.INACCESSIBLE, detail="Application Gateway listing failed",
                         location=AssetLocation(subscription=sub, service="Application Gateway"))
            return
        for g in gws:
            rid = _get(g, "id")
            if self._skip_rg(rid, rg_filter):
                continue
            name = _get(g, "name")
            loc = AssetLocation(subscription=sub, resource_group=_rg(rid), service="Application Gateway",
                                resource=rid, resource_name=name, region=_get(g, "location"))
            listeners = _get(g, "http_listeners") or []
            https = [l for l in listeners if str(_enum(_get(l, "protocol")) or "").lower() == "https"]
            if not https:
                ctx.resource("application_gateway", rid, name=name, location=loc,
                             detail="No HTTPS listeners; TLS policy not applicable")
                continue
            pol = _get(g, "ssl_policy")
            ptype = _enum(_get(pol, "policy_type")) if pol is not None else None
            pname = _enum(_get(pol, "policy_name")) if pol is not None else None
            min_v = _enum(_get(pol, "min_protocol_version")) if pol is not None else None
            if not min_v and pname in APPGW_PREDEFINED_MIN:
                min_v = APPGW_PREDEFINED_MIN[pname]
            suites = [str(_enum(c)) for c in (_get(pol, "cipher_suites") or [])] if pol is not None else []
            ctx.add_asset(NormalizedAsset(
                asset_type=AssetType.PROTOCOL, asset_name=f"Application Gateway {name} TLS policy",
                identity=f"azure|{rid}|tls", cryptographic_purpose=CryptoPurpose.TRANSPORT_SECURITY,
                provider=Provider.AZURE, affected_layer=Layer.CLOUD, location=loc, exposure=Exposure.INTERNET,
                protocol=ProtocolDetails(name="tls", minimum_version=min_v, cipher_suites=suites,
                                         policy_name=pname or ptype),
                source_collector=self.collector_name,
                evidence_status=EvidenceStatus.OBSERVED if pol is not None else EvidenceStatus.UNAVAILABLE,
                evidence_source="azure-mgmt-network: application_gateways.list_all (ssl_policy)",
                collection_time=utcnow(),
                observed_values={"policy_type": ptype, "policy_name": pname, "min_protocol_version": min_v,
                                 "explicit_policy": pol is not None},
                attributes={"tls_policy_explicit": pol is not None}))
            ctx.resource("application_gateway", rid, name=name, location=loc,
                         status=ResourceStatus.INSPECTED if pol is not None else ResourceStatus.PARTIAL,
                         detail=None if pol is not None else "No explicit TLS policy; effective default depends "
                                                             "on API version and is not reported by ARM")


def _iso_duration_days(value: Any) -> float | None:
    """'P90D' -> 90, 'P1Y' -> 365, 'P3M' -> 90 (approximate)."""
    if not value:
        return None
    m = re.fullmatch(r"P(?:(\d+)Y)?(?:(\d+)M)?(?:(\d+)D)?", str(value))
    if not m:
        return None
    y, mo, d = (int(x) if x else 0 for x in m.groups())
    return float(y * 365 + mo * 30 + d)
