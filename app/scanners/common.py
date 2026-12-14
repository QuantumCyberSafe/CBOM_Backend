"""Shared helpers for collectors: X.509 parsing (public data only) and asset construction."""
from __future__ import annotations

import re
from datetime import datetime
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa, x448, x25519

from app.engine.algorithms import identify, normalize_curve
from app.schemas.asset import AssetLocation, CertificateMetadata, NormalizedAsset
from app.schemas.enums import (AssetType, CryptoPurpose, EvidenceStatus, Exposure, PROVIDER_LAYER, Provider)

PEM_CERT_RE = re.compile(rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", re.S)
PEM_PRIVATE_RE = re.compile(rb"-----BEGIN ([A-Z0-9 ]*)PRIVATE KEY-----.*?(-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)",
                            re.S)


def strip_private_key_blocks(data: bytes) -> tuple[bytes, list[str]]:
    """Remove private key PEM blocks without parsing them. Returns (remaining bytes, block labels)."""
    labels = [m.group(1).decode(errors="ignore").strip() or "PKCS8" for m in PEM_PRIVATE_RE.finditer(data)]
    return PEM_PRIVATE_RE.sub(b"", data), labels


def public_key_info(key) -> tuple[str | None, int | None, str | None]:
    """(algorithm family name, key size bits, curve) for a *public* key object."""
    if isinstance(key, rsa.RSAPublicKey):
        return "RSA", key.key_size, None
    if isinstance(key, ec.EllipticCurvePublicKey):
        return "EC", key.curve.key_size, normalize_curve(key.curve.name)
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "Ed25519", 255, "Ed25519"
    if isinstance(key, ed448.Ed448PublicKey):
        return "Ed448", 448, "Ed448"
    if isinstance(key, x25519.X25519PublicKey):
        return "X25519", 255, "X25519"
    if isinstance(key, x448.X448PublicKey):
        return "X448", 448, "X448"
    if isinstance(key, dsa.DSAPublicKey):
        return "DSA", key.key_size, None
    return None, None, None


def _sig_name(cert: x509.Certificate) -> str | None:
    try:
        return cert.signature_algorithm_oid._name  # e.g. sha256WithRSAEncryption, ecdsa-with-SHA256
    except Exception:  # noqa: BLE001
        try:
            return cert.signature_algorithm_oid.dotted_string
        except Exception:  # noqa: BLE001
            return None


def certificate_metadata(cert: x509.Certificate, chain_position: int | None = None) -> CertificateMetadata:
    try:
        alg, size, curve = public_key_info(cert.public_key())
    except Exception:  # unknown key types (e.g. ML-DSA on older libraries)
        alg, size, curve = None, None, None
        try:
            alg = cert.public_key_algorithm_oid._name  # type: ignore[attr-defined]
        except Exception:  # noqa: BLE001
            pass
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        sans = [str(v) for v in san.get_values_for_type(x509.DNSName)][:100]
    except Exception:  # noqa: BLE001
        sans = []
    try:
        is_ca = cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except Exception:  # noqa: BLE001
        is_ca = None
    sig_raw = _sig_name(cert)
    sig = identify(sig_raw).name if sig_raw else None
    sig_hash = None
    try:
        sig_hash = {"sha1": "SHA-1", "md5": "MD5", "sha256": "SHA-256", "sha384": "SHA-384",
                    "sha512": "SHA-512", "sha224": "SHA-224"}.get(cert.signature_hash_algorithm.name) \
            if cert.signature_hash_algorithm else None
    except Exception:  # noqa: BLE001
        sig_hash = identify(sig_raw).hash if sig_raw else None
    return CertificateMetadata(
        subject=cert.subject.rfc4514_string() or None, issuer=cert.issuer.rfc4514_string() or None,
        serial_number=format(cert.serial_number, "x"), not_before=cert.not_valid_before_utc,
        not_after=cert.not_valid_after_utc, self_signed=cert.subject == cert.issuer, is_ca=is_ca,
        subject_alternative_names=sans, fingerprint_sha256=cert.fingerprint(hashes.SHA256()).hex(),
        public_key_algorithm=alg, public_key_size=size, public_key_curve=curve, signature_algorithm=sig,
        signature_hash_algorithm=sig_hash, chain_position=chain_position)


def load_certificates(data: bytes) -> list[x509.Certificate]:
    certs: list[x509.Certificate] = []
    if b"-----BEGIN CERTIFICATE-----" in data:
        for m in PEM_CERT_RE.finditer(data):
            try:
                certs.append(x509.load_pem_x509_certificate(m.group(0)))
            except ValueError:
                continue
        return certs
    try:
        return [x509.load_der_x509_certificate(data)]
    except ValueError:
        return []


def certificate_asset(meta: CertificateMetadata, *, provider: Provider, collector: str, location: AssetLocation,
                      identity_scope: str, collection_time: datetime, evidence_source: str,
                      evidence_status: EvidenceStatus = EvidenceStatus.OBSERVED, exposure: Exposure = Exposure.UNKNOWN,
                      name: str | None = None, attributes: dict[str, Any] | None = None) -> NormalizedAsset:
    """Build a certificate asset. ``algorithm`` is the subject public key algorithm."""
    alg = meta.public_key_algorithm
    family = None
    if alg == "RSA":
        algorithm = f"RSA-{meta.public_key_size}" if meta.public_key_size else "RSA"
        family = "RSA"
    elif alg == "EC":
        algorithm = f"ECDSA-{meta.public_key_curve}" if meta.public_key_curve else "ECDSA"
        family = "EC"
    else:
        algorithm = alg
        family = identify(alg).family if alg else None
    fp = meta.fingerprint_sha256 or f"{meta.subject}|{meta.serial_number}"
    return NormalizedAsset(
        asset_type=AssetType.CERTIFICATE, asset_name=name or meta.subject or f"certificate {meta.serial_number}",
        identity=f"{identity_scope}|cert|{fp}", algorithm=algorithm, algorithm_family=family,
        key_size=meta.public_key_size, curve=meta.public_key_curve, hash_algorithm=meta.signature_hash_algorithm,
        signature_algorithm=meta.signature_algorithm, cryptographic_purpose=CryptoPurpose.AUTHENTICATION,
        provider=provider, affected_layer=PROVIDER_LAYER[provider], location=location,
        certificate_metadata=meta, validity_start=meta.not_before, validity_end=meta.not_after,
        exposure=exposure, source_collector=collector, evidence_status=evidence_status,
        evidence_source=evidence_source, collection_time=collection_time,
        observed_values={"subject": meta.subject, "issuer": meta.issuer, "not_after":
                         meta.not_after.isoformat() if meta.not_after else None,
                         "signature_algorithm": meta.signature_algorithm,
                         "public_key": f"{alg} {meta.public_key_size or ''}".strip() if alg else None,
                         "self_signed": meta.self_signed},
        attributes=attributes or {})


def public_key_fingerprint(key) -> str:
    der = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    h = hashes.Hash(hashes.SHA256())
    h.update(der)
    return h.finalize().hex()


def algorithm_asset(raw_name: str, *, provider: Provider, collector: str, location: AssetLocation, identity: str,
                    collection_time: datetime, evidence_source: str, evidence_status: EvidenceStatus,
                    purpose: CryptoPurpose | None = None, key_size: int | None = None, asset_name: str | None = None,
                    exposure: Exposure = Exposure.UNKNOWN, observed: dict[str, Any] | None = None,
                    attributes: dict[str, Any] | None = None, asset_type: AssetType = AssetType.ALGORITHM
                    ) -> NormalizedAsset:
    prof = identify(raw_name, key_size=key_size, purpose=purpose or CryptoPurpose.UNKNOWN)
    return NormalizedAsset(
        asset_type=asset_type, asset_name=asset_name or prof.name, identity=identity,
        algorithm=prof.name if prof.recognized else raw_name, algorithm_family=prof.family if prof.recognized else None,
        key_size=prof.key_size, curve=prof.curve, mode=prof.mode, hash_algorithm=prof.hash,
        cryptographic_purpose=purpose or prof.purpose_hint, provider=provider,
        affected_layer=PROVIDER_LAYER[provider], location=location, exposure=exposure, source_collector=collector,
        evidence_status=evidence_status, evidence_source=evidence_source, collection_time=collection_time,
        observed_values={"algorithm": raw_name, **(observed or {})}, attributes=attributes or {})
