"""Turn configuration observations into normalised assets (shared by host + application collectors)."""
from __future__ import annotations

from datetime import datetime

from app.scanners.common import algorithm_asset
from app.scanners.host.config_parser import ALL_TLS, ConfigObservation
from app.schemas.asset import AssetLocation, EncryptionConfiguration, NormalizedAsset, ProtocolDetails
from app.schemas.enums import AssetType, CryptoPurpose, EvidenceStatus, PROVIDER_LAYER, Provider

SSH_PURPOSE = {"kex": CryptoPurpose.KEY_EXCHANGE, "ciphers": CryptoPurpose.ENCRYPTION, "macs": CryptoPurpose.MAC,
               "hostkey": CryptoPurpose.SIGNATURE}


def config_assets(observations: list[ConfigObservation], *, provider: Provider, collector: str,
                  base_location: AssetLocation, file_id: str, collection_time: datetime) -> list[NormalizedAsset]:
    assets: list[NormalizedAsset] = []
    tls = [o for o in observations if o.kind in ("tls", "mysql", "postgres") and
           (o.tls_versions_enabled or o.minimum_version or o.cipher_suites or o.weak_cipher_classes)]
    if tls:
        versions = sorted({v for o in tls for v in o.tls_versions_enabled}, key=ALL_TLS.index)
        minimum = next((o.minimum_version for o in tls if o.minimum_version), None)
        if minimum and not versions:
            versions = ALL_TLS[ALL_TLS.index(minimum):] if minimum in ALL_TLS else []
        suites = sorted({s for o in tls for s in o.cipher_suites})
        first = min(tls, key=lambda o: o.line)
        loc = base_location.model_copy(update={"line_number": first.line})
        assets.append(NormalizedAsset(
            asset_type=AssetType.PROTOCOL, asset_name=f"TLS configuration {base_location.file_path}",
            identity=f"{file_id}|tls-config", cryptographic_purpose=CryptoPurpose.TRANSPORT_SECURITY,
            provider=provider, affected_layer=PROVIDER_LAYER[provider], location=loc,
            protocol=ProtocolDetails(name="tls", versions_accepted=versions, minimum_version=minimum,
                                     cipher_suites=suites),
            source_collector=collector, evidence_status=EvidenceStatus.CONFIGURED,
            evidence_source=f"configuration file directives: {', '.join(sorted({o.directive for o in tls}))}",
            collection_time=collection_time,
            observed_values={"directives": [o.raw for o in tls][:20], "tls_versions_enabled": versions,
                             "minimum_version": minimum, "weak_cipher_classes":
                                 sorted({w for o in tls for w in o.weak_cipher_classes})},
            attributes={"weak_cipher_classes": sorted({w for o in tls for w in o.weak_cipher_classes}),
                        "config_kind": first.kind}))
    for o in observations:
        if o.kind == "ssh" and o.ssh_algorithms:
            for alg in o.ssh_algorithms:
                assets.append(algorithm_asset(
                    alg, provider=provider, collector=collector,
                    location=base_location.model_copy(update={"line_number": o.line}),
                    identity=f"{file_id}|ssh|{o.ssh_category}|{alg}", collection_time=collection_time,
                    evidence_source=f"configuration directive {o.directive}", evidence_status=EvidenceStatus.CONFIGURED,
                    purpose=SSH_PURPOSE.get(o.ssh_category or "", CryptoPurpose.UNKNOWN),
                    observed={"directive": o.raw}, attributes={"protocol": "ssh", "ssh_category": o.ssh_category}))
        if o.kind == "ssh" and o.settings.get("ssh_protocol"):
            assets.append(NormalizedAsset(
                asset_type=AssetType.PROTOCOL, asset_name=f"SSH protocol setting {base_location.file_path}",
                identity=f"{file_id}|ssh-protocol", cryptographic_purpose=CryptoPurpose.TRANSPORT_SECURITY,
                provider=provider, affected_layer=PROVIDER_LAYER[provider],
                location=base_location.model_copy(update={"line_number": o.line}),
                protocol=ProtocolDetails(name="ssh", versions_accepted=[f"SSH{v}.0" if v != "2" else "SSH2.0"
                                                                         for v in o.settings["ssh_protocol"].split(",")]),
                source_collector=collector, evidence_status=EvidenceStatus.CONFIGURED,
                evidence_source="sshd_config Protocol directive", collection_time=collection_time,
                observed_values={"directive": o.raw}))
        if o.kind == "postgres" and o.directive in ("password_encryption", "ssl"):
            val = o.settings[o.directive].lower()
            loc = base_location.model_copy(update={"line_number": o.line})
            if o.directive == "password_encryption":
                alg = "MD5" if val == "md5" else "SCRAM-SHA-256" if "scram" in val else val
                assets.append(NormalizedAsset(
                    asset_type=AssetType.ALGORITHM, asset_name=f"PostgreSQL password_encryption={val}",
                    identity=f"{file_id}|pg-password-encryption", algorithm="MD5" if val == "md5" else
                    "PBKDF2" if "scram" in val else alg, algorithm_family="MD" if val == "md5" else "PBKDF2"
                    if "scram" in val else None, hash_algorithm="MD5" if val == "md5" else "SHA-256",
                    cryptographic_purpose=CryptoPurpose.PASSWORD_HASHING, provider=provider,
                    affected_layer=PROVIDER_LAYER[provider], location=loc, source_collector=collector,
                    evidence_status=EvidenceStatus.CONFIGURED, evidence_source="postgresql.conf password_encryption",
                    collection_time=collection_time, observed_values={"password_encryption": val}))
            else:
                enabled = val in ("on", "true", "1", "yes")
                assets.append(NormalizedAsset(
                    asset_type=AssetType.ENCRYPTION_CONFIGURATION, asset_name="PostgreSQL ssl setting",
                    identity=f"{file_id}|pg-ssl", cryptographic_purpose=CryptoPurpose.TRANSPORT_SECURITY,
                    provider=provider, affected_layer=PROVIDER_LAYER[provider], location=loc,
                    encryption_configuration=EncryptionConfiguration(enabled=enabled, scope="in-transit"),
                    source_collector=collector, evidence_status=EvidenceStatus.CONFIGURED,
                    evidence_source="postgresql.conf ssl", collection_time=collection_time,
                    observed_values={"ssl": val}))
        if o.kind == "mysql" and o.directive == "require_secure_transport":
            val = o.settings["require_secure_transport"].lower()
            assets.append(NormalizedAsset(
                asset_type=AssetType.ENCRYPTION_CONFIGURATION, asset_name="MySQL require_secure_transport",
                identity=f"{file_id}|mysql-secure-transport", cryptographic_purpose=CryptoPurpose.TRANSPORT_SECURITY,
                provider=provider, affected_layer=PROVIDER_LAYER[provider],
                location=base_location.model_copy(update={"line_number": o.line}),
                encryption_configuration=EncryptionConfiguration(
                    enabled=True if val in ("on", "1", "true") else None, scope="in-transit",
                    details={"require_secure_transport": val, "tls_optional": val not in ("on", "1", "true")}),
                source_collector=collector, evidence_status=EvidenceStatus.CONFIGURED,
                evidence_source="my.cnf require_secure_transport", collection_time=collection_time,
                observed_values={"require_secure_transport": val}))
    return assets
