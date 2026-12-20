"""GCP Cloud KMS collector (read-only; roles/cloudkms.viewer).

list_key_rings / list_crypto_keys (pagers iterate pages transparently). Key material is never accessible
through these APIs; only algorithm, purpose, protection level and rotation schedule are read.
"""
from __future__ import annotations

import re
from datetime import timedelta
from typing import Any

from app.scanners.auth.gcp import build_gcp_credentials
from app.scanners.base import (BaseCollector, CollectionContext, CollectorUnavailable, CredentialValidationResult,
                               GENERIC_VALIDATION_MESSAGES, ValidationCheck, classify_error, utcnow,
                               validation_status_for)
from app.schemas.asset import AssetLocation, KeyMetadata, NormalizedAsset, RotationPolicy
from app.schemas.enums import AssetType, CryptoPurpose, EvidenceStatus, Layer, Provider, ResourceStatus


def _ename(v: Any) -> str | None:
    if v is None:
        return None
    if isinstance(v, str):
        return v
    return getattr(v, "name", None) or str(v)


def gcp_algorithm(alg: str | None) -> tuple[str | None, str | None, int | None, str | None]:
    """Map a CryptoKeyVersionAlgorithm name to (algorithm, family, key_size, curve)."""
    if not alg:
        return None, None, None, None
    a = alg.upper()
    if a == "GOOGLE_SYMMETRIC_ENCRYPTION":
        return "AES-256-GCM", "AES", 256, None
    m = re.match(r"^AES_(128|256)_(GCM|CBC|CTR)$", a)
    if m:
        return f"AES-{m.group(1)}-{m.group(2)}", "AES", int(m.group(1)), None
    m = re.match(r"^RSA_(?:SIGN_PSS|SIGN_PKCS1|SIGN_RAW_PKCS1|DECRYPT_OAEP)_(\d{4})", a)
    if m:
        return f"RSA-{m.group(1)}", "RSA", int(m.group(1)), None
    m = re.match(r"^EC_SIGN_(P256|P384|SECP256K1)_", a)
    if m:
        curve = {"P256": "P-256", "P384": "P-384", "SECP256K1": "secp256k1"}[m.group(1)]
        return f"ECDSA-{curve}", "EC", {"P-256": 256, "P-384": 384, "secp256k1": 256}[curve], curve
    if a == "EC_SIGN_ED25519":
        return "Ed25519", "EC", 255, "Ed25519"
    m = re.match(r"^HMAC_(SHA1|SHA224|SHA256|SHA384|SHA512)$", a)
    if m:
        return f"HMAC-{m.group(1).replace('SHA', 'SHA-')}", "HMAC", None, None
    m = re.match(r"^PQ_SIGN_ML_DSA_(44|65|87)", a)
    if m:
        return f"ML-DSA-{m.group(1)}", "ML-DSA", None, None
    if a.startswith("PQ_SIGN_SLH_DSA"):
        return "SLH-DSA", "SLH-DSA", None, None
    m = re.match(r"^ML_KEM_(512|768|1024)$", a)
    if m:
        return f"ML-KEM-{m.group(1)}", "ML-KEM", None, None
    if a == "KEM_XWING":
        return "X25519MLKEM768", "Hybrid-PQ", None, None   # X-Wing = X25519 + ML-KEM-768 hybrid
    return alg, None, None, None


class GcpClientFactory:
    """SDK client factory; authentication is provided by the shared ``build_gcp_credentials``."""

    KMS_SCOPES = ["https://www.googleapis.com/auth/cloud-platform.read-only",
                  "https://www.googleapis.com/auth/cloudkms"]

    def __init__(self, auth_method: str, credentials: dict[str, Any]):
        self.auth_method, self.creds = auth_method, credentials
        self._client = None

    def credentials(self, scopes: list[str] | None = None):
        return build_gcp_credentials(self.auth_method, self.creds, scopes)

    def kms_client(self):
        if self._client is not None:
            return self._client
        try:
            from google.cloud import kms
        except ImportError as exc:
            raise CollectorUnavailable("google-cloud-kms is not installed") from exc
        creds = self.credentials(self.KMS_SCOPES)
        self._client = kms.KeyManagementServiceClient(credentials=creds) if creds is not None \
            else kms.KeyManagementServiceClient()
        return self._client

    def scc_client(self):
        try:
            from google.cloud import securitycenter
        except ImportError as exc:
            raise CollectorUnavailable("google-cloud-securitycenter is not installed") from exc
        creds = self.credentials()
        return securitycenter.SecurityCenterClient(credentials=creds) if creds is not None \
            else securitycenter.SecurityCenterClient()

    def logging_client(self, project: str):
        try:
            from google.cloud import logging as gcl
        except ImportError as exc:
            raise CollectorUnavailable("google-cloud-logging is not installed") from exc
        creds = self.credentials()
        return gcl.Client(project=project, credentials=creds) if creds is not None else gcl.Client(project=project)


class GcpCollector(BaseCollector):
    provider = Provider.GCP
    collector_name = "gcp-collector"
    supported_auth_methods = ("service_account", "application_default", "workload_identity", "fixture")

    def default_client_factory(self):
        if self.auth_method == "fixture":
            from app.scanners.fakes import FixtureFactory, load_fixture
            return FixtureFactory(load_fixture("gcp", self.settings.get("fixture_name")))
        return GcpClientFactory(self.auth_method, self.credentials)

    def validate_credentials(self) -> CredentialValidationResult:
        checks = []
        projects = self.settings.get("project_ids") or []
        loc = (self.settings.get("locations") or ["global"])[0]
        for p in projects:
            try:
                list(self.client_factory.kms_client().list_key_rings(
                    request={"parent": f"projects/{p}/locations/{loc}", "page_size": 1}))
                checks.append(ValidationCheck(f"cloudkms.keyRings.list:{p}", True))
            except Exception as exc:  # noqa: BLE001
                st = validation_status_for(exc)
                checks.append(ValidationCheck(f"cloudkms.keyRings.list:{p}", False, GENERIC_VALIDATION_MESSAGES.get(st)))
                if st in ("invalid", "sdk_missing"):
                    return self._invalid(st, GENERIC_VALIDATION_MESSAGES[st], checks)
        status = "valid" if checks and all(c.passed for c in checks) else "insufficient_permissions"
        return CredentialValidationResult("gcp", status, checks,
                                          None if status == "valid" else GENERIC_VALIDATION_MESSAGES[status])

    def collect(self, ctx: CollectionContext) -> None:
        client = self.client_factory.kms_client()
        for project in self.settings.get("project_ids") or []:
            ctx.resource("project", f"projects/{project}", name=project, location=AssetLocation(project=project))
            for location in self.settings.get("locations") or ["global"]:
                ctx.check_cancelled()
                parent = f"projects/{project}/locations/{location}"
                try:
                    rings = ctx.call(lambda: list(client.list_key_rings(request={"parent": parent})))
                except Exception as exc:  # noqa: BLE001
                    ctx.error("cloudkms.keyRings.list", exc, resource_id=parent)
                    ctx.resource("key_ring_listing", parent, status=ResourceStatus.INACCESSIBLE,
                                 detail=f"Key ring listing failed ({classify_error(exc)})",
                                 location=AssetLocation(project=project, region=location, service="Cloud KMS"))
                    continue
                for ring in rings:
                    ring_name = _ename(ring)
                    ring_short = ring_name.split("/")[-1]
                    rloc = AssetLocation(project=project, region=location, service="Cloud KMS", key_ring=ring_short,
                                         resource=ring_name)
                    try:
                        keys = ctx.call(lambda: list(client.list_crypto_keys(request={"parent": ring_name})))
                    except Exception as exc:  # noqa: BLE001
                        ctx.error("cloudkms.cryptoKeys.list", exc, resource_id=ring_name)
                        ctx.resource("key_ring", ring_name, name=ring_short, status=ResourceStatus.INACCESSIBLE,
                                     detail="crypto keys not listable", location=rloc)
                        continue
                    ctx.resource("key_ring", ring_name, name=ring_short, location=rloc)
                    for key in keys:
                        self._key(ctx, key, rloc)
        if self.settings.get("threat_sources"):
            from app.scanners.gcp.threat import collect_gcp_threats
            collect_gcp_threats(ctx, self.client_factory, self.settings)

    def _key(self, ctx: CollectionContext, key: Any, rloc: AssetLocation) -> None:
        name = _ename(key)  # full resource name
        vt = getattr(key, "version_template", None)
        alg = _ename(getattr(vt, "algorithm", None)) if vt is not None else None
        protection = _ename(getattr(vt, "protection_level", None)) if vt is not None else None
        purpose_raw = _ename(getattr(key, "purpose", None))
        algorithm, family, size, curve = gcp_algorithm(alg)
        primary = getattr(key, "primary", None)
        state = _ename(getattr(primary, "state", None)) if primary is not None else None
        rp = getattr(key, "rotation_period", None)
        days = None
        if isinstance(rp, timedelta):
            days = rp.total_seconds() / 86400
        elif isinstance(rp, (int, float)):
            days = float(rp) / 86400
        elif isinstance(rp, dict) and rp.get("seconds"):
            days = float(rp["seconds"]) / 86400
        symmetric = purpose_raw in ("ENCRYPT_DECRYPT",)
        if symmetric:
            rotation = RotationPolicy(status="enabled" if days else "not_configured", rotation_interval_days=days,
                                      next_rotation=getattr(key, "next_rotation_time", None) or None,
                                      source="CryptoKey.rotation_period")
        else:
            rotation = RotationPolicy(status="not_supported",
                                      source="Automatic rotation applies only to symmetric ENCRYPT_DECRYPT keys "
                                             "(Google Cloud documentation)")
        purpose = {"ENCRYPT_DECRYPT": CryptoPurpose.ENCRYPTION, "RAW_ENCRYPT_DECRYPT": CryptoPurpose.ENCRYPTION,
                   "ASYMMETRIC_SIGN": CryptoPurpose.SIGNATURE, "ASYMMETRIC_DECRYPT": CryptoPurpose.ENCRYPTION,
                   "MAC": CryptoPurpose.MAC, "KEY_ENCAPSULATION": CryptoPurpose.KEY_EXCHANGE}.get(
            purpose_raw or "", CryptoPurpose.UNKNOWN)
        loc = rloc.model_copy(update={"resource": name, "resource_name": name.split("/")[-1]})
        ctx.add_asset(NormalizedAsset(
            asset_type=AssetType.KEY, asset_name=f"Cloud KMS key {name.split('/')[-1]}", identity=f"gcp|{name}",
            algorithm=algorithm, algorithm_family=family, key_size=size, curve=curve, cryptographic_purpose=purpose,
            provider=Provider.GCP, affected_layer=Layer.CLOUD, location=loc, rotation_policy=rotation,
            key_metadata=KeyMetadata(key_id=name, key_type=alg, key_state=(state or "").lower() or None,
                                     key_manager="customer", key_usage=[purpose_raw] if purpose_raw else [],
                                     protection_level=(protection or "").lower() or None, storage="kms"),
            source_collector=self.collector_name, evidence_status=EvidenceStatus.OBSERVED,
            evidence_source="cloudkms.cryptoKeys.list (versionTemplate, rotationPeriod)", collection_time=utcnow(),
            observed_values={"algorithm": alg, "purpose": purpose_raw, "protection_level": protection,
                             "rotation_period_days": days, "primary_state": state}))
        ctx.resource("crypto_key", name, name=name.split("/")[-1], location=loc)
