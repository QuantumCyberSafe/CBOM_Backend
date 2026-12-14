"""AWS collector (read-only; SecurityAudit / ViewOnlyAccess is sufficient).

KMS (list_keys/describe_key/get_key_rotation_status), ACM (list_certificates/describe_certificate),
ELBv2 (describe_load_balancers/describe_listeners/describe_ssl_policies), CloudFront (list_distributions),
IAM server certificates (list_server_certificates/get_server_certificate — public body only).
"""
from __future__ import annotations

from datetime import datetime
from typing import Any

from cryptography import x509

from app.engine.algorithms import normalize_curve
from app.scanners.base import (BaseCollector, CollectionContext, CollectorUnavailable, CredentialValidationResult,
                               GENERIC_VALIDATION_MESSAGES, ValidationCheck, classify_error, utcnow,
                               validation_status_for)
from app.scanners.common import certificate_asset, certificate_metadata
from app.schemas.asset import AssetLocation, CertificateMetadata, KeyMetadata, NormalizedAsset, ProtocolDetails, \
    RotationPolicy
from app.schemas.enums import AssetType, CryptoPurpose, EvidenceStatus, Exposure, Layer, Provider, ResourceStatus

KMS_SPECS: dict[str, tuple[str, str, int | None, str | None]] = {
    # spec: (algorithm, family, key_size, curve)
    "SYMMETRIC_DEFAULT": ("AES-256-GCM", "AES", 256, None),
    "RSA_2048": ("RSA-2048", "RSA", 2048, None), "RSA_3072": ("RSA-3072", "RSA", 3072, None),
    "RSA_4096": ("RSA-4096", "RSA", 4096, None),
    "ECC_NIST_P256": ("ECDSA-P-256", "EC", 256, "P-256"), "ECC_NIST_P384": ("ECDSA-P-384", "EC", 384, "P-384"),
    "ECC_NIST_P521": ("ECDSA-P-521", "EC", 521, "P-521"),
    "ECC_SECG_P256K1": ("ECDSA-secp256k1", "EC", 256, "secp256k1"),
    "HMAC_224": ("HMAC-SHA-224", "HMAC", 224, None), "HMAC_256": ("HMAC-SHA-256", "HMAC", 256, None),
    "HMAC_384": ("HMAC-SHA-384", "HMAC", 384, None), "HMAC_512": ("HMAC-SHA-512", "HMAC", 512, None),
    "SM2": ("SM2", "SM2", 256, None),
    "ML_DSA_44": ("ML-DSA-44", "ML-DSA", None, None), "ML_DSA_65": ("ML-DSA-65", "ML-DSA", None, None),
    "ML_DSA_87": ("ML-DSA-87", "ML-DSA", None, None),
}
ACM_KEY_ALGOS = {"RSA_1024": ("RSA", 1024, None), "RSA_2048": ("RSA", 2048, None), "RSA_3072": ("RSA", 3072, None),
                 "RSA_4096": ("RSA", 4096, None), "EC_prime256v1": ("EC", 256, "P-256"),
                 "EC_secp384r1": ("EC", 384, "P-384"), "EC_secp521r1": ("EC", 521, "P-521")}
ACM_ALL_KEY_TYPES = list(ACM_KEY_ALGOS)


class AwsClientFactory:
    def __init__(self, auth_method: str, credentials: dict[str, Any], settings: dict[str, Any]):
        self.auth_method, self.creds, self.settings = auth_method, credentials, settings
        self._session = None

    def _base_session(self):
        try:
            import boto3
        except ImportError as exc:
            raise CollectorUnavailable("boto3 is not installed") from exc
        if self.auth_method == "access_keys":
            return boto3.Session(aws_access_key_id=self.creds["access_key_id"],
                                 aws_secret_access_key=self.creds["secret_access_key"],
                                 aws_session_token=self.creds.get("session_token"))
        if self.auth_method == "profile":
            return boto3.Session(profile_name=self.settings.get("profile_name"))
        return boto3.Session()

    def session(self):
        if self._session is not None:
            return self._session
        base = self._base_session()
        role = self.settings.get("role_arn")
        if role:
            import boto3
            kwargs = {"RoleArn": role, "RoleSessionName": self.settings.get("role_session_name") or "qsafe-cbom",
                      "DurationSeconds": 3600}
            if self.creds.get("external_id"):
                kwargs["ExternalId"] = self.creds["external_id"]
            c = base.client("sts").assume_role(**kwargs)["Credentials"]
            self._session = boto3.Session(aws_access_key_id=c["AccessKeyId"], aws_secret_access_key=c["SecretAccessKey"],
                                          aws_session_token=c["SessionToken"])
        else:
            self._session = base
        return self._session

    def client(self, service: str, region: str | None = None):
        from botocore.config import Config
        cfg = Config(retries={"max_attempts": 5, "mode": "adaptive"}, user_agent_extra="qsafe-cbom-readonly")
        return self.session().client(service, region_name=region, config=cfg)


def _pages(client: Any, op: str, key: str, **kwargs) -> list[Any]:
    """Paginate an AWS list/describe call (boto3 paginator), returning all items under ``key``."""
    out: list[Any] = []
    for page in client.get_paginator(op).paginate(**kwargs):
        out.extend(page.get(key) or [])
    return out


class AwsCollector(BaseCollector):
    provider = Provider.AWS
    collector_name = "aws-collector"
    supported_auth_methods = ("access_keys", "profile", "default_chain", "assume_role", "fixture")

    def default_client_factory(self):
        if self.auth_method == "fixture":
            from app.scanners.fakes import FixtureFactory, load_fixture
            return FixtureFactory(load_fixture("aws", self.settings.get("fixture_name")))
        return AwsClientFactory(self.auth_method, self.credentials, self.settings)

    def validate_credentials(self) -> CredentialValidationResult:
        checks = []
        try:
            ident = self.client_factory.client("sts").get_caller_identity()
            account = ident.get("Account") if isinstance(ident, dict) else getattr(ident, "Account", None)
            checks.append(ValidationCheck("sts:GetCallerIdentity", True))
        except Exception as exc:  # noqa: BLE001
            st = validation_status_for(exc)
            return self._invalid(st, GENERIC_VALIDATION_MESSAGES.get(st, "Validation failed"),
                                 [ValidationCheck("sts:GetCallerIdentity", False, GENERIC_VALIDATION_MESSAGES.get(st))])
        region = (self.settings.get("regions") or ["us-east-1"])[0]
        for svc, op, kw in (("kms", "list_keys", {"Limit": 1}), ("acm", "list_certificates", {"MaxItems": 1})):
            if svc not in (self.settings.get("components") or ["kms", "acm"]):
                continue
            try:
                getattr(self.client_factory.client(svc, region), op)(**kw)
                checks.append(ValidationCheck(f"{svc}:{op}", True))
            except Exception as exc:  # noqa: BLE001
                checks.append(ValidationCheck(f"{svc}:{op}", False,
                                              GENERIC_VALIDATION_MESSAGES.get(validation_status_for(exc))))
        status = "valid" if all(c.passed for c in checks) else "insufficient_permissions"
        return CredentialValidationResult("aws", status, checks,
                                          None if status == "valid" else GENERIC_VALIDATION_MESSAGES[status],
                                          identity={"account": account})

    def collect(self, ctx: CollectionContext) -> None:
        f = self.client_factory
        ident = ctx.call(lambda: f.client("sts").get_caller_identity())
        account = ident.get("Account") if isinstance(ident, dict) else getattr(ident, "Account", None)
        ctx.resource("account", f"arn:aws:iam::{account}:root", name=str(account), location=AssetLocation(account=account))
        comps = set(self.settings.get("components") or [])
        regions = self.settings.get("regions") or ["us-east-1"]
        for region in regions:
            ctx.check_cancelled()
            if "kms" in comps:
                self._kms(ctx, account, region)
            if "acm" in comps:
                self._acm(ctx, account, region)
            if "elbv2" in comps:
                self._elbv2(ctx, account, region)
        if "cloudfront" in comps:
            self._cloudfront(ctx, account)
        if "iam_server_certificates" in comps:
            self._iam_certs(ctx, account)

    # --------------------------------------------------------------------- KMS --
    def _kms(self, ctx: CollectionContext, account: str, region: str) -> None:
        try:
            kms = self.client_factory.client("kms", region)
            keys = ctx.call(lambda: _pages(kms, "list_keys", "Keys"))
        except Exception as exc:  # noqa: BLE001
            ctx.error("kms:ListKeys", exc, resource_id=f"kms:{region}")
            ctx.resource("kms_listing", f"arn:aws:kms:{region}:{account}:key/*", status=ResourceStatus.INACCESSIBLE,
                         detail=f"KMS listing failed ({classify_error(exc)})",
                         location=AssetLocation(account=account, region=region, service="KMS"))
            return
        for k in keys:
            ctx.check_cancelled()
            kid = k["KeyId"] if isinstance(k, dict) else k.KeyId
            arn = (k.get("KeyArn") if isinstance(k, dict) else getattr(k, "KeyArn", None)) or \
                f"arn:aws:kms:{region}:{account}:key/{kid}"
            loc = AssetLocation(account=account, region=region, service="KMS", resource=arn, resource_name=kid)
            try:
                md = ctx.call(lambda: kms.describe_key(KeyId=kid))["KeyMetadata"]
            except Exception as exc:  # noqa: BLE001
                ctx.error("kms:DescribeKey", exc, resource_id=arn)
                ctx.resource("kms_key", arn, name=kid, status=ResourceStatus.INACCESSIBLE,
                             detail=f"DescribeKey failed ({classify_error(exc)})", location=loc)
                continue
            md = md if isinstance(md, dict) else md._raw
            state = md.get("KeyState")
            if state == "PendingDeletion":
                ctx.resource("kms_key", arn, name=kid, status=ResourceStatus.SKIPPED,
                             detail="Key pending deletion", location=loc)
                continue
            spec = md.get("KeySpec") or md.get("CustomerMasterKeySpec") or ""
            algorithm, family, size, curve = KMS_SPECS.get(spec, (spec or None, None, None, None))
            usage = md.get("KeyUsage")
            if family == "EC" and usage == "KEY_AGREEMENT":
                algorithm = f"ECDH-{curve}"
            manager = (md.get("KeyManager") or "").lower() or None
            rotation, status = self._kms_rotation(ctx, kms, kid, arn, spec, manager, md)
            purpose = {"ENCRYPT_DECRYPT": CryptoPurpose.ENCRYPTION, "SIGN_VERIFY": CryptoPurpose.SIGNATURE,
                       "GENERATE_VERIFY_MAC": CryptoPurpose.MAC,
                       "KEY_AGREEMENT": CryptoPurpose.KEY_EXCHANGE}.get(usage, CryptoPurpose.UNKNOWN)
            ctx.add_asset(NormalizedAsset(
                asset_type=AssetType.KEY, asset_name=f"KMS key {md.get('Description') or kid}"[:200],
                identity=f"aws|{arn}", algorithm=algorithm, algorithm_family=family, key_size=size, curve=normalize_curve(curve),
                cryptographic_purpose=purpose, provider=Provider.AWS, affected_layer=Layer.CLOUD, location=loc,
                rotation_policy=rotation,
                key_metadata=KeyMetadata(key_id=kid, key_type=spec, key_state=(state or "").lower() or None,
                                         key_manager=manager, key_usage=[usage] if usage else [],
                                         protection_level={"AWS_KMS": "hsm", "AWS_CLOUDHSM": "hsm",
                                                           "EXTERNAL": "external",
                                                           "EXTERNAL_KEY_STORE": "external"}.get(md.get("Origin")),
                                         created=md.get("CreationDate"), storage="kms"),
                source_collector=self.collector_name, evidence_status=EvidenceStatus.OBSERVED,
                evidence_source="kms:DescribeKey" + (", kms:GetKeyRotationStatus" if rotation.status in
                                                    ("enabled", "disabled") else ""),
                collection_time=utcnow(),
                observed_values={"KeySpec": spec, "KeyUsage": usage, "KeyManager": md.get("KeyManager"),
                                 "KeyState": state, "Origin": md.get("Origin"), "rotation": rotation.status}))
            ctx.resource("kms_key", arn, name=kid, status=status, location=loc,
                         detail=None if status == ResourceStatus.INSPECTED else "rotation status not readable")

    def _kms_rotation(self, ctx, kms, kid, arn, spec, manager, md) -> tuple[RotationPolicy, ResourceStatus]:
        if manager == "aws":
            return RotationPolicy(status="enabled", rotation_interval_days=365,
                                  source="AWS managed keys rotate automatically (AWS documentation)"), \
                ResourceStatus.INSPECTED
        if spec != "SYMMETRIC_DEFAULT" or md.get("Origin") in ("EXTERNAL", "AWS_CLOUDHSM", "EXTERNAL_KEY_STORE"):
            return RotationPolicy(status="not_supported", source="Automatic rotation is not supported for this "
                                                                 "key spec/origin (AWS documentation)"), \
                ResourceStatus.INSPECTED
        try:
            r = ctx.call(lambda: kms.get_key_rotation_status(KeyId=kid))
            r = r if isinstance(r, dict) else r._raw
            enabled = bool(r.get("KeyRotationEnabled"))
            return RotationPolicy(status="enabled" if enabled else "disabled",
                                  rotation_interval_days=r.get("RotationPeriodInDays") if enabled else None,
                                  next_rotation=r.get("NextRotationDate"),
                                  source="kms:GetKeyRotationStatus"), ResourceStatus.INSPECTED
        except Exception as exc:  # noqa: BLE001
            ctx.error("kms:GetKeyRotationStatus", exc, resource_id=arn)
            return RotationPolicy(status="unknown", source="kms:GetKeyRotationStatus failed"), ResourceStatus.PARTIAL

    # --------------------------------------------------------------------- ACM --
    def _acm(self, ctx: CollectionContext, account: str, region: str) -> None:
        try:
            acm = self.client_factory.client("acm", region)
            certs = ctx.call(lambda: _pages(acm, "list_certificates", "CertificateSummaryList",
                                            Includes={"keyTypes": ACM_ALL_KEY_TYPES}))
        except Exception as exc:  # noqa: BLE001
            ctx.error("acm:ListCertificates", exc, resource_id=f"acm:{region}")
            ctx.resource("acm_listing", f"arn:aws:acm:{region}:{account}:certificate/*",
                         status=ResourceStatus.INACCESSIBLE, detail="ACM listing failed",
                         location=AssetLocation(account=account, region=region, service="ACM"))
            return
        for c in certs:
            ctx.check_cancelled()
            arn = c["CertificateArn"] if isinstance(c, dict) else c.CertificateArn
            loc = AssetLocation(account=account, region=region, service="ACM", resource=arn)
            try:
                d = ctx.call(lambda: acm.describe_certificate(CertificateArn=arn))["Certificate"]
                d = d if isinstance(d, dict) else d._raw
            except Exception as exc:  # noqa: BLE001
                ctx.error("acm:DescribeCertificate", exc, resource_id=arn)
                ctx.resource("acm_certificate", arn, status=ResourceStatus.INACCESSIBLE,
                             detail="DescribeCertificate failed", location=loc)
                continue
            fam, size, curve = ACM_KEY_ALGOS.get(d.get("KeyAlgorithm", ""), (None, None, None))
            in_use = d.get("InUseBy") or []
            meta = CertificateMetadata(
                subject=d.get("Subject") or (f"CN={d.get('DomainName')}" if d.get("DomainName") else None),
                issuer=d.get("Issuer"), serial_number=(d.get("Serial") or "").replace(":", "") or None,
                not_before=_dt(d.get("NotBefore")), not_after=_dt(d.get("NotAfter")),
                subject_alternative_names=list(d.get("SubjectAlternativeNames") or [])[:100],
                public_key_algorithm=fam, public_key_size=size, public_key_curve=curve,
                signature_algorithm=_acm_sig(d.get("SignatureAlgorithm")),
                signature_hash_algorithm=_acm_sig_hash(d.get("SignatureAlgorithm")),
                issuer_type=d.get("Type"), in_use=bool(in_use), self_signed=None)
            loc = loc.model_copy(update={"resource_name": d.get("DomainName")})
            ctx.add_asset(certificate_asset(
                meta, provider=Provider.AWS, collector=self.collector_name, location=loc,
                identity_scope=f"aws|{arn}", collection_time=utcnow(),
                evidence_source="acm:DescribeCertificate", name=f"ACM {d.get('DomainName')}",
                exposure=Exposure.INTERNET if in_use else Exposure.UNKNOWN,
                attributes={"status": d.get("Status"), "type": d.get("Type"), "in_use_by_count": len(in_use),
                            "renewal_eligibility": d.get("RenewalEligibility")}))
            ctx.resource("acm_certificate", arn, name=d.get("DomainName"), location=loc)

    # ------------------------------------------------------------------- ELBv2 --
    def _elbv2(self, ctx: CollectionContext, account: str, region: str) -> None:
        try:
            elb = self.client_factory.client("elbv2", region)
            lbs = ctx.call(lambda: _pages(elb, "describe_load_balancers", "LoadBalancers"))
        except Exception as exc:  # noqa: BLE001
            ctx.error("elasticloadbalancing:DescribeLoadBalancers", exc, resource_id=f"elbv2:{region}")
            ctx.resource("elbv2_listing", f"arn:aws:elasticloadbalancing:{region}:{account}:loadbalancer/*",
                         status=ResourceStatus.INACCESSIBLE, detail="ELBv2 listing failed",
                         location=AssetLocation(account=account, region=region, service="ELBv2"))
            return
        policies: dict[str, Any] = {}
        for lb in lbs:
            ctx.check_cancelled()
            lb = lb if isinstance(lb, dict) else lb._raw
            lb_arn = lb["LoadBalancerArn"]
            exposure = Exposure.INTERNET if lb.get("Scheme") == "internet-facing" else Exposure.INTERNAL
            try:
                listeners = ctx.call(lambda: _pages(elb, "describe_listeners", "Listeners", LoadBalancerArn=lb_arn))
            except Exception as exc:  # noqa: BLE001
                ctx.error("elasticloadbalancing:DescribeListeners", exc, resource_id=lb_arn)
                ctx.resource("load_balancer", lb_arn, name=lb.get("LoadBalancerName"), status=ResourceStatus.PARTIAL,
                             detail="listeners not readable",
                             location=AssetLocation(account=account, region=region, service="ELBv2", resource=lb_arn))
                continue
            for li in listeners:
                li = li if isinstance(li, dict) else li._raw
                if li.get("Protocol") not in ("HTTPS", "TLS"):
                    continue
                pol_name = li.get("SslPolicy")
                loc = AssetLocation(account=account, region=region, service="ELBv2", resource=li["ListenerArn"],
                                    resource_name=lb.get("LoadBalancerName"), host=lb.get("DNSName"),
                                    port=li.get("Port"),
                                    endpoint=f"{lb.get('DNSName')}:{li.get('Port')}" if lb.get("DNSName") else None)
                if pol_name and pol_name not in policies:
                    try:
                        resp = ctx.call(lambda: elb.describe_ssl_policies(Names=[pol_name]))
                        policies[pol_name] = (resp["SslPolicies"] if isinstance(resp, dict) else resp.SslPolicies)[0]
                    except Exception as exc:  # noqa: BLE001
                        ctx.error("elasticloadbalancing:DescribeSSLPolicies", exc, resource_id=pol_name)
                        policies[pol_name] = None
                p = policies.get(pol_name)
                p = p if isinstance(p, dict) or p is None else p._raw
                versions = [v for v in (p.get("SslProtocols") or [])] if p else []
                suites = [c["Name"] for c in (p.get("Ciphers") or [])] if p else []
                ctx.add_asset(NormalizedAsset(
                    asset_type=AssetType.PROTOCOL, asset_name=f"ELB listener {lb.get('LoadBalancerName')}:{li.get('Port')}",
                    identity=f"aws|{li['ListenerArn']}|tls", cryptographic_purpose=CryptoPurpose.TRANSPORT_SECURITY,
                    provider=Provider.AWS, affected_layer=Layer.CLOUD, location=loc, exposure=exposure,
                    protocol=ProtocolDetails(name="tls", versions_accepted=versions, cipher_suites=suites,
                                             policy_name=pol_name),
                    source_collector=self.collector_name,
                    evidence_status=EvidenceStatus.OBSERVED if p else EvidenceStatus.UNAVAILABLE,
                    evidence_source="elasticloadbalancing:DescribeListeners + DescribeSSLPolicies",
                    collection_time=utcnow(),
                    observed_values={"SslPolicy": pol_name, "SslProtocols": versions, "cipher_count": len(suites),
                                     "Scheme": lb.get("Scheme")}))
                ctx.resource("elb_listener", li["ListenerArn"], name=f"{lb.get('LoadBalancerName')}:{li.get('Port')}",
                             status=ResourceStatus.INSPECTED if p else ResourceStatus.PARTIAL, location=loc)
            ctx.resource("load_balancer", lb_arn, name=lb.get("LoadBalancerName"),
                         location=AssetLocation(account=account, region=region, service="ELBv2", resource=lb_arn))

    # -------------------------------------------------------------- CloudFront --
    def _cloudfront(self, ctx: CollectionContext, account: str) -> None:
        try:
            cf = self.client_factory.client("cloudfront")
            pages = ctx.call(lambda: list(cf.get_paginator("list_distributions").paginate()))
        except Exception as exc:  # noqa: BLE001
            ctx.error("cloudfront:ListDistributions", exc, resource_id="cloudfront")
            ctx.resource("cloudfront_listing", f"arn:aws:cloudfront::{account}:distribution/*",
                         status=ResourceStatus.INACCESSIBLE, detail="CloudFront listing failed",
                         location=AssetLocation(account=account, service="CloudFront"))
            return
        for page in pages:
            page = page if isinstance(page, dict) else page._raw
            for d in (page.get("DistributionList", {}).get("Items") or []):
                arn = d.get("ARN") or f"arn:aws:cloudfront::{account}:distribution/{d['Id']}"
                vc = d.get("ViewerCertificate") or {}
                default_cert = bool(vc.get("CloudFrontDefaultCertificate"))
                mpv = vc.get("MinimumProtocolVersion")
                loc = AssetLocation(account=account, service="CloudFront", resource=arn, resource_name=d.get("Id"),
                                    host=d.get("DomainName"), endpoint=f"https://{d.get('DomainName')}")
                ctx.add_asset(NormalizedAsset(
                    asset_type=AssetType.PROTOCOL, asset_name=f"CloudFront {d.get('Id')} viewer TLS policy",
                    identity=f"aws|{arn}|tls", cryptographic_purpose=CryptoPurpose.TRANSPORT_SECURITY,
                    provider=Provider.AWS, affected_layer=Layer.CLOUD, location=loc, exposure=Exposure.INTERNET,
                    protocol=ProtocolDetails(name="tls", minimum_version=mpv, policy_name=mpv),
                    source_collector=self.collector_name, evidence_status=EvidenceStatus.OBSERVED,
                    evidence_source="cloudfront:ListDistributions (ViewerCertificate)", collection_time=utcnow(),
                    observed_values={"MinimumProtocolVersion": mpv, "CloudFrontDefaultCertificate": default_cert,
                                     "SSLSupportMethod": vc.get("SSLSupportMethod")},
                    attributes={"cloudfront_default_certificate": default_cert}))
                ctx.resource("cloudfront_distribution", arn, name=d.get("Id"), location=loc)
        ctx.limitation("CloudFront distributions using the default *.cloudfront.net certificate accept TLSv1 "
                       "regardless of MinimumProtocolVersion (AWS documentation).")

    # --------------------------------------------------------- IAM server certs --
    def _iam_certs(self, ctx: CollectionContext, account: str) -> None:
        try:
            iam = self.client_factory.client("iam")
            certs = ctx.call(lambda: _pages(iam, "list_server_certificates", "ServerCertificateMetadataList"))
        except Exception as exc:  # noqa: BLE001
            ctx.error("iam:ListServerCertificates", exc, resource_id="iam")
            ctx.resource("iam_cert_listing", f"arn:aws:iam::{account}:server-certificate/*",
                         status=ResourceStatus.INACCESSIBLE, detail="IAM server certificate listing failed",
                         location=AssetLocation(account=account, service="IAM"))
            return
        for sc in certs:
            sc = sc if isinstance(sc, dict) else sc._raw
            name, arn = sc["ServerCertificateName"], sc["Arn"]
            loc = AssetLocation(account=account, service="IAM", resource=arn, resource_name=name)
            try:
                body = ctx.call(lambda: iam.get_server_certificate(ServerCertificateName=name))
                body = body if isinstance(body, dict) else body._raw
                pem = body["ServerCertificate"]["CertificateBody"]
                meta = certificate_metadata(x509.load_pem_x509_certificate(pem.encode()), 0)
                ctx.add_asset(certificate_asset(meta, provider=Provider.AWS, collector=self.collector_name,
                                                location=loc, identity_scope=f"aws|{arn}", collection_time=utcnow(),
                                                evidence_source="iam:GetServerCertificate (public body)",
                                                name=f"IAM server certificate {name}"))
                ctx.resource("iam_server_certificate", arn, name=name, location=loc)
            except Exception as exc:  # noqa: BLE001
                ctx.error("iam:GetServerCertificate", exc, resource_id=arn)
                ctx.resource("iam_server_certificate", arn, name=name, status=ResourceStatus.INACCESSIBLE,
                             detail="certificate body not readable", location=loc)


def _dt(v: Any) -> datetime | None:
    if v is None or isinstance(v, datetime):
        return v
    try:
        return datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None


def _acm_sig(v: str | None) -> str | None:
    if not v:
        return None
    u = v.upper()
    for h in ("SHA1", "SHA256", "SHA384", "SHA512", "MD5"):
        if h in u:
            kind = "ECDSA" if "ECDSA" in u else "RSA"
            return f"{h}with{kind}"
    return v


def _acm_sig_hash(v: str | None) -> str | None:
    if not v:
        return None
    for h, n in (("SHA1", "SHA-1"), ("SHA256", "SHA-256"), ("SHA384", "SHA-384"), ("SHA512", "SHA-512"),
                 ("MD5", "MD5")):
        if h in v.upper():
            return n
    return None
