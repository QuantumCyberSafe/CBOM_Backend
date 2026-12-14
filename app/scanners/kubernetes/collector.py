"""Kubernetes collector (read-only RBAC: list secrets *metadata*, ingresses, cert-manager certificates,
Istio PeerAuthentications).

TLS Secrets are listed as ``PartialObjectMetadataList`` so the API server returns metadata only — secret
data (including ``tls.key``) is never transferred to the scanner. Certificate algorithm/size/expiry come from
cert-manager ``Certificate`` resources where present.
"""
from __future__ import annotations

import json
import tempfile
from datetime import datetime
from typing import Any

from app.scanners.base import (BaseCollector, CollectionContext, CollectorUnavailable, CredentialValidationResult,
                               GENERIC_VALIDATION_MESSAGES, ValidationCheck, classify_error, utcnow,
                               validation_status_for)
from app.schemas.asset import (AssetLocation, CertificateMetadata, EncryptionConfiguration, NormalizedAsset,
                               ProtocolDetails, RotationPolicy)
from app.schemas.enums import AssetType, CryptoPurpose, EvidenceStatus, Exposure, Layer, Provider, ResourceStatus

PARTIAL_METADATA = "application/json;as=PartialObjectMetadataList;g=meta.k8s.io;v=v1"
PAGE = 500


def _g(obj: Any, *path: str, default: Any = None) -> Any:
    cur = obj
    for p in path:
        if cur is None:
            return default
        cur = cur.get(p) if isinstance(cur, dict) else getattr(cur, p, None)
    return default if cur is None else cur


def _to_dict(obj: Any) -> Any:
    if isinstance(obj, dict):
        return obj
    if hasattr(obj, "to_dict"):
        return obj.to_dict()
    return obj


class KubernetesClientFactory:
    def __init__(self, auth_method: str, credentials: dict[str, Any], context: str | None):
        self.auth_method, self.creds, self.context = auth_method, credentials, context
        self._api = None

    def _api_client(self):
        if self._api is not None:
            return self._api
        try:
            import yaml
            from kubernetes import client, config
        except ImportError as exc:
            raise CollectorUnavailable("kubernetes client is not installed") from exc
        cfg = client.Configuration()
        if self.auth_method == "in_cluster":
            config.load_incluster_config(client_configuration=cfg)
        elif self.auth_method == "kubeconfig":
            config.load_kube_config_from_dict(yaml.safe_load(self.creds["kubeconfig_yaml"]), context=self.context,
                                              client_configuration=cfg, temp_file_path=tempfile.gettempdir())
        else:
            config.load_kube_config(context=self.context, client_configuration=cfg)
        self._api = client.ApiClient(cfg)
        return self._api

    def core(self):
        from kubernetes import client
        return client.CoreV1Api(self._api_client())

    def networking(self):
        from kubernetes import client
        return client.NetworkingV1Api(self._api_client())

    def custom(self):
        from kubernetes import client
        return client.CustomObjectsApi(self._api_client())

    def version(self):
        from kubernetes import client
        return client.VersionApi(self._api_client())


class KubernetesCollector(BaseCollector):
    provider = Provider.KUBERNETES
    collector_name = "kubernetes-collector"
    supported_auth_methods = ("kubeconfig", "default_kubeconfig", "in_cluster", "fixture")

    def _factory(self, context: str | None):
        if self.client_factory is not None:          # injected factory (tests) always wins
            return self.client_factory
        if self.auth_method == "fixture":
            from app.scanners.fakes import FixtureFactory, load_fixture
            return FixtureFactory(load_fixture("kubernetes", self.settings.get("fixture_name")))
        return KubernetesClientFactory(self.auth_method, self.credentials, context)

    def default_client_factory(self):
        return None

    def validate_credentials(self) -> CredentialValidationResult:
        contexts = self.settings.get("contexts") or [None]
        checks = []
        for c in contexts:
            try:
                f = self._factory(c)
                f.version().get_code()
                checks.append(ValidationCheck(f"version:{c or 'current'}", True))
                f.core().list_secret_for_all_namespaces(
                    field_selector="type=kubernetes.io/tls", limit=1, _headers={"Accept": PARTIAL_METADATA},
                    _preload_content=False)
                checks.append(ValidationCheck(f"list_secret_metadata:{c or 'current'}", True))
            except Exception as exc:  # noqa: BLE001
                st = validation_status_for(exc)
                checks.append(ValidationCheck(f"cluster:{c or 'current'}", False, GENERIC_VALIDATION_MESSAGES.get(st)))
        status = "valid" if all(c.passed for c in checks) else "insufficient_permissions"
        return CredentialValidationResult("kubernetes", status, checks,
                                          None if status == "valid" else GENERIC_VALIDATION_MESSAGES[status])

    def collect(self, ctx: CollectionContext) -> None:
        for context in self.settings.get("contexts") or [None]:
            ctx.check_cancelled()
            cluster = self.settings.get("cluster_name") or context or "current-context"
            f = self._factory(context)
            namespaces = self.settings.get("namespaces") or []
            ctx.resource("cluster", f"k8s://{cluster}", name=cluster, location=AssetLocation(cluster=cluster))
            self._tls_secrets(ctx, f, cluster, namespaces)
            self._cert_manager(ctx, f, cluster, namespaces)
            self._ingresses(ctx, f, cluster, namespaces)
            self._istio(ctx, f, cluster, namespaces)
        ctx.limitation("Kubernetes: TLS Secret contents are never read (metadata only). Certificate algorithm, "
                       "key size and expiry are taken from cert-manager Certificate resources when available; "
                       "TLS secrets not managed by cert-manager are inventoried but not cryptographically assessed.")

    # ------------------------------------------------------------ TLS secrets --
    def _tls_secrets(self, ctx: CollectionContext, f: Any, cluster: str, namespaces: list[str]) -> None:
        core = f.core()
        items: list[dict] = []
        try:
            for ns in namespaces or [None]:
                token = None
                while True:
                    kw = dict(field_selector="type=kubernetes.io/tls", limit=PAGE, _headers={"Accept": PARTIAL_METADATA},
                              _preload_content=False)
                    if token:
                        kw["_continue"] = token
                    resp = ctx.call(lambda: core.list_namespaced_secret(ns, **kw) if ns else
                                    core.list_secret_for_all_namespaces(**kw))
                    body = _decode(resp)
                    items += body.get("items") or []
                    token = _g(body, "metadata", "continue")
                    if not token:
                        break
        except Exception as exc:  # noqa: BLE001
            ctx.error("list secrets (metadata)", exc, resource_id=f"k8s://{cluster}/secrets")
            ctx.resource("tls_secret_listing", f"k8s://{cluster}/secrets", status=ResourceStatus.INACCESSIBLE,
                         detail=f"TLS secret metadata not listable ({classify_error(exc)})",
                         location=AssetLocation(cluster=cluster))
            return
        for s in items:
            md = s.get("metadata") or {}
            ns, name = md.get("namespace"), md.get("name")
            ann = md.get("annotations") or {}
            loc = AssetLocation(cluster=cluster, namespace=ns, kubernetes_resource=f"secret/{name}",
                                resource=f"k8s://{cluster}/{ns}/secret/{name}")
            managed_by = ann.get("cert-manager.io/certificate-name")
            ctx.add_asset(NormalizedAsset(
                asset_type=AssetType.SECRET_METADATA, asset_name=f"TLS secret {ns}/{name}",
                identity=f"k8s|{cluster}|{ns}|secret|{name}", cryptographic_purpose=CryptoPurpose.KEY_STORAGE,
                provider=Provider.KUBERNETES, affected_layer=Layer.KUBERNETES, location=loc,
                source_collector=self.collector_name, evidence_status=EvidenceStatus.OBSERVED,
                evidence_source="list secrets as PartialObjectMetadataList (no secret data)", collection_time=utcnow(),
                observed_values={"type": "kubernetes.io/tls", "cert_manager_certificate": managed_by,
                                 "issuer": ann.get("cert-manager.io/issuer-name"),
                                 "common_name": ann.get("cert-manager.io/common-name")},
                attributes={"secret_type": "kubernetes.io/tls", "cert_manager_certificate": managed_by,
                            "value_retrieved": False}))
            ctx.resource("tls_secret", loc.resource, name=f"{ns}/{name}", location=loc,
                         status=ResourceStatus.INSPECTED if managed_by else ResourceStatus.PARTIAL,
                         detail=None if managed_by else "certificate content not inspected (metadata only)")

    # ------------------------------------------------------------ cert-manager --
    def _list_custom(self, ctx, custom, group, versions, plural) -> tuple[list[dict], str | None]:
        last_exc = None
        for version in versions:
            items, token = [], None
            try:
                while True:
                    kw = {"limit": PAGE}
                    if token:
                        kw["_continue"] = token
                    body = _to_dict(ctx.call(lambda: custom.list_cluster_custom_object(group, version, plural, **kw)))
                    items += body.get("items") or []
                    token = _g(body, "metadata", "continue")
                    if not token:
                        return items, version
            except Exception as exc:  # noqa: BLE001
                last_exc = exc
                continue
        if last_exc is not None and classify_error(last_exc) != "not_found":
            raise last_exc
        return [], None

    def _cert_manager(self, ctx: CollectionContext, f: Any, cluster: str, namespaces: list[str]) -> None:
        try:
            items, version = self._list_custom(ctx, f.custom(), "cert-manager.io", ["v1"], "certificates")
        except Exception as exc:  # noqa: BLE001
            ctx.error("list cert-manager certificates", exc, resource_id=f"k8s://{cluster}/certificates")
            ctx.resource("cert_manager", f"k8s://{cluster}/cert-manager", status=ResourceStatus.INACCESSIBLE,
                         detail="cert-manager Certificates not listable", location=AssetLocation(cluster=cluster))
            return
        if version is None:
            ctx.resource("cert_manager", f"k8s://{cluster}/cert-manager", status=ResourceStatus.UNSUPPORTED,
                         detail="cert-manager CRDs not installed", location=AssetLocation(cluster=cluster))
            return
        for c in items:
            md, spec, status = c.get("metadata") or {}, c.get("spec") or {}, c.get("status") or {}
            ns, name = md.get("namespace"), md.get("name")
            if namespaces and ns not in namespaces:
                continue
            pk = spec.get("privateKey") or {}
            explicit = "algorithm" in pk
            alg = pk.get("algorithm") or "RSA"                 # cert-manager v1 default
            size = pk.get("size") or ({"RSA": 2048, "ECDSA": 256}.get(alg))
            curve = {256: "P-256", 384: "P-384", 521: "P-521"}.get(size) if alg == "ECDSA" else (
                "Ed25519" if alg == "Ed25519" else None)
            not_after = _parse_ts(status.get("notAfter"))
            not_before = _parse_ts(status.get("notBefore"))
            loc = AssetLocation(cluster=cluster, namespace=ns, kubernetes_resource=f"certificate/{name}",
                                resource=f"k8s://{cluster}/{ns}/certificate/{name}")
            meta = CertificateMetadata(
                subject=f"CN={spec.get('commonName')}" if spec.get("commonName") else None,
                issuer=f"{(spec.get('issuerRef') or {}).get('kind', 'Issuer')}/{(spec.get('issuerRef') or {}).get('name')}",
                not_before=not_before, not_after=not_after,
                subject_alternative_names=list(spec.get("dnsNames") or [])[:100],
                public_key_algorithm="EC" if alg == "ECDSA" else alg, public_key_size=size, public_key_curve=curve,
                issuer_type="cert-manager", in_use=True)
            algorithm = f"RSA-{size}" if alg == "RSA" else f"ECDSA-{curve}" if alg == "ECDSA" else alg
            rot = (pk.get("rotationPolicy") or "").lower()
            ctx.add_asset(NormalizedAsset(
                asset_type=AssetType.CERTIFICATE, asset_name=f"cert-manager {ns}/{name}",
                identity=f"k8s|{cluster}|{ns}|certificate|{name}", algorithm=algorithm,
                algorithm_family="EC" if alg in ("ECDSA", "Ed25519") else alg, key_size=size, curve=curve,
                cryptographic_purpose=CryptoPurpose.AUTHENTICATION, provider=Provider.KUBERNETES,
                affected_layer=Layer.KUBERNETES, location=loc, certificate_metadata=meta,
                validity_start=not_before, validity_end=not_after,
                rotation_policy=RotationPolicy(status="enabled" if rot in ("always", "") else "disabled",
                                               source="cert-manager privateKey.rotationPolicy (default Always "
                                                      "since v1.18)" if not rot else "cert-manager "
                                                      "privateKey.rotationPolicy"),
                source_collector=self.collector_name,
                evidence_status=EvidenceStatus.OBSERVED if explicit else EvidenceStatus.PROVIDER_DOCUMENTED,
                evidence_source="cert-manager.io/v1 Certificate spec/status" +
                                ("" if explicit else "; key algorithm from cert-manager documented default"),
                collection_time=utcnow(),
                observed_values={"privateKey": pk, "issuerRef": spec.get("issuerRef"),
                                 "notAfter": status.get("notAfter"), "secretName": spec.get("secretName")},
                attributes={"key_algorithm_explicit": explicit, "secret_name": spec.get("secretName")}))
            ctx.resource("cert_manager_certificate", loc.resource, name=f"{ns}/{name}", location=loc)

    # ---------------------------------------------------------------- ingress --
    def _ingresses(self, ctx: CollectionContext, f: Any, cluster: str, namespaces: list[str]) -> None:
        net = f.networking()
        try:
            items, token = [], None
            while True:
                kw = {"limit": PAGE}
                if token:
                    kw["_continue"] = token
                body = _to_dict(ctx.call(lambda: net.list_ingress_for_all_namespaces(**kw)))
                items += body.get("items") or []
                token = _g(body, "metadata", "_continue") or _g(body, "metadata", "continue")
                if not token:
                    break
        except Exception as exc:  # noqa: BLE001
            ctx.error("list ingresses", exc, resource_id=f"k8s://{cluster}/ingresses")
            ctx.resource("ingress_listing", f"k8s://{cluster}/ingresses", status=ResourceStatus.INACCESSIBLE,
                         detail="Ingresses not listable", location=AssetLocation(cluster=cluster))
            return
        for ing in items:
            md, spec = ing.get("metadata") or {}, ing.get("spec") or {}
            ns, name = md.get("namespace"), md.get("name")
            if namespaces and ns not in namespaces:
                continue
            tls = spec.get("tls") or []
            hosts = sorted({h for r in (spec.get("rules") or []) for h in ([r.get("host")] if r.get("host") else [])})
            loc = AssetLocation(cluster=cluster, namespace=ns, kubernetes_resource=f"ingress/{name}",
                                resource=f"k8s://{cluster}/{ns}/ingress/{name}", host=hosts[0] if hosts else None)
            ctx.add_asset(NormalizedAsset(
                asset_type=AssetType.PROTOCOL, asset_name=f"Ingress {ns}/{name} TLS",
                identity=f"k8s|{cluster}|{ns}|ingress|{name}", cryptographic_purpose=CryptoPurpose.TRANSPORT_SECURITY,
                provider=Provider.KUBERNETES, affected_layer=Layer.KUBERNETES, location=loc, exposure=Exposure.UNKNOWN,
                protocol=ProtocolDetails(name="tls"),
                encryption_configuration=EncryptionConfiguration(enabled=bool(tls) or None, scope="in-transit",
                                                                 details={"tls_sections": len(tls), "hosts": hosts}),
                source_collector=self.collector_name, evidence_status=EvidenceStatus.OBSERVED,
                evidence_source="networking.k8s.io/v1 Ingress spec.tls", collection_time=utcnow(),
                observed_values={"tls_configured": bool(tls), "tls_secrets": [t.get("secretName") for t in tls],
                                 "hosts": hosts},
                attributes={"ingress_tls_configured": bool(tls)}))
            ctx.resource("ingress", loc.resource, name=f"{ns}/{name}", location=loc)

    # ------------------------------------------------------------------ istio --
    def _istio(self, ctx: CollectionContext, f: Any, cluster: str, namespaces: list[str]) -> None:
        try:
            items, version = self._list_custom(ctx, f.custom(), "security.istio.io", ["v1", "v1beta1"],
                                               "peerauthentications")
        except Exception as exc:  # noqa: BLE001
            ctx.error("list PeerAuthentications", exc, resource_id=f"k8s://{cluster}/peerauthentications")
            ctx.resource("istio", f"k8s://{cluster}/istio", status=ResourceStatus.INACCESSIBLE,
                         detail="PeerAuthentications not listable", location=AssetLocation(cluster=cluster))
            return
        if version is None:
            ctx.resource("istio", f"k8s://{cluster}/istio", status=ResourceStatus.UNSUPPORTED,
                         detail="Istio CRDs not installed", location=AssetLocation(cluster=cluster))
            return
        for p in items:
            md, spec = p.get("metadata") or {}, p.get("spec") or {}
            ns, name = md.get("namespace"), md.get("name")
            if namespaces and ns not in namespaces:
                continue
            mode = ((spec.get("mtls") or {}).get("mode") or "UNSET").upper()
            loc = AssetLocation(cluster=cluster, namespace=ns, kubernetes_resource=f"peerauthentication/{name}",
                                resource=f"k8s://{cluster}/{ns}/peerauthentication/{name}")
            ctx.add_asset(NormalizedAsset(
                asset_type=AssetType.PROTOCOL, asset_name=f"Istio mTLS {ns}/{name}",
                identity=f"k8s|{cluster}|{ns}|peerauthentication|{name}",
                cryptographic_purpose=CryptoPurpose.TRANSPORT_SECURITY, provider=Provider.KUBERNETES,
                affected_layer=Layer.KUBERNETES, location=loc, exposure=Exposure.INTERNAL,
                protocol=ProtocolDetails(name="mtls", mode=mode),
                source_collector=self.collector_name, evidence_status=EvidenceStatus.OBSERVED,
                evidence_source=f"security.istio.io/{version} PeerAuthentication spec.mtls.mode",
                collection_time=utcnow(), observed_values={"mtls_mode": mode,
                                                           "selector": spec.get("selector")},
                attributes={"mesh_wide": ns in ("istio-system",) and not spec.get("selector")}))
            ctx.resource("peer_authentication", loc.resource, name=f"{ns}/{name}", location=loc)


def _decode(resp: Any) -> dict:
    if isinstance(resp, dict) and "items" in resp:
        return resp
    data = getattr(resp, "data", None)
    if isinstance(data, (bytes, bytearray)):
        return json.loads(data.decode())
    if isinstance(data, str):
        return json.loads(data)
    return _to_dict(resp) or {}


def _parse_ts(v: Any) -> datetime | None:
    if not v:
        return None
    if isinstance(v, datetime):
        return v
    try:
        return datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None
