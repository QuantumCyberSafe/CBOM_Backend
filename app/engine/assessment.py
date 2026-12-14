"""Cryptographic classification of normalized assets.

Sets ``classical_status``, ``quantum_classification``, ``nist_quantum_level`` and ``classical_security_bits``
from evidence only. Rules:

* An algorithm that is not recognised is ``unknown`` (never guessed).
* An asset with no cryptographic algorithm evidence is ``not_assessed`` for quantum purposes.
* Classical status (is it secure today?) and quantum classification (is it exposed to a CRQC?) are independent.
* Containers / inventories (KMS vaults, secret metadata, libraries) are *out of PQ scope*; they carry no
  algorithm of their own and are excluded from PQ readiness denominators (see :func:`in_pq_scope`).
"""
from __future__ import annotations

from app.engine.algorithms import (AlgorithmProfile, identify, normalize_tls_version, parse_cipher_suite,
                                   tls_version_status)
from app.schemas.asset import NormalizedAsset
from app.schemas.enums import AssetType, ClassicalStatus as CS, CryptoPurpose, QuantumClass as QC

# worst-first ordering for combining several classical statuses
_CS_SEVERITY = [CS.BROKEN, CS.WEAK, CS.DEPRECATED, CS.LEGACY, CS.UNKNOWN, CS.ACCEPTABLE, CS.RECOMMENDED,
                CS.NOT_APPLICABLE]
OUT_OF_PQ_SCOPE = {AssetType.KEY_MANAGEMENT_SERVICE, AssetType.SECRET_METADATA, AssetType.LIBRARY}
CLASSICAL_KX = {"ECDHE", "DHE", "RSA", "ECDH", "DH", "ANON", "SRP"}
PQ_KX_MARKERS = ("MLKEM", "ML-KEM", "KYBER", "SNTRUP", "XWING", "FRODO", "HQC", "BIKE")


def worst(statuses) -> CS:
    vals = [s for s in statuses if s is not None]
    if not vals:
        return CS.UNKNOWN
    return min(vals, key=_CS_SEVERITY.index)


def in_pq_scope(asset: NormalizedAsset) -> bool:
    if asset.asset_type in OUT_OF_PQ_SCOPE:
        return False
    # weak-RNG, password-hashing and plain MAC/hash usages are not public-key cryptography but are still in
    # inventory scope; they are classified "classical" when recognised.
    return not asset.attributes.get("pq_out_of_scope", False)


def _apply_profile(asset: NormalizedAsset, p: AlgorithmProfile) -> None:
    asset.classical_status = p.classical_status
    asset.quantum_classification = p.quantum if p.recognized else QC.UNKNOWN
    asset.nist_quantum_level = p.nist_quantum_level
    asset.classical_security_bits = p.classical_bits
    if p.recognized:
        asset.algorithm_family = asset.algorithm_family or p.family
        if p.notes:
            asset.attributes.setdefault("algorithm_notes", p.notes)


def _profile_for(asset: NormalizedAsset) -> AlgorithmProfile | None:
    if not asset.algorithm:
        return None
    purpose = asset.cryptographic_purpose if asset.cryptographic_purpose != CryptoPurpose.UNKNOWN else None
    kw = {"key_size": asset.key_size, "curve": asset.curve}
    if purpose:
        kw["purpose"] = purpose
    return identify(asset.algorithm, **kw)


# --------------------------------------------------------------- per type --
def _assess_certificate(asset: NormalizedAsset) -> None:
    cm = asset.certificate_metadata
    key_alg = asset.algorithm or (cm.public_key_algorithm if cm else None)
    if not key_alg:
        asset.classical_status, asset.quantum_classification = CS.UNKNOWN, QC.NOT_ASSESSED
        return
    kp = identify(key_alg, key_size=asset.key_size, curve=asset.curve)
    _apply_profile(asset, kp)
    sig = asset.signature_algorithm or (cm.signature_algorithm if cm else None)
    if sig:
        sp = identify(sig, purpose=CryptoPurpose.SIGNATURE)
        if sp.recognized:
            # Self-signed roots' own signature is not relied upon for trust (RFC 5280 §6.1) — handled in findings.
            asset.classical_status = worst([asset.classical_status, sp.classical_status
                                            if sp.classical_status != CS.UNKNOWN else None])
            if sp.quantum == QC.QUANTUM_VULNERABLE and asset.quantum_classification == QC.POST_QUANTUM:
                asset.quantum_classification = QC.QUANTUM_VULNERABLE


def _tls_versions(asset: NormalizedAsset) -> list[str]:
    pr = asset.protocol
    versions = [normalize_tls_version(v) or v for v in pr.versions_accepted]
    if not versions and pr.minimum_version:
        mv = normalize_tls_version(pr.minimum_version)
        if mv:
            versions = [mv]   # configured minimum: lowest version allowed
    return [v for v in versions if v]


def _assess_tls(asset: NormalizedAsset) -> None:
    pr = asset.protocol
    versions = _tls_versions(asset)
    statuses = [tls_version_status(v) for v in versions]
    suite_infos = [parse_cipher_suite(s) for s in pr.cipher_suites]
    for info in suite_infos:
        if info.cipher:
            p = identify(info.cipher)
            if p.recognized:
                statuses.append(p.classical_status)
        if set(info.flags) & {"null_cipher", "export", "anonymous", "rc4", "des"}:
            statuses.append(CS.BROKEN)
    enc = asset.encryption_configuration
    if enc is not None and enc.enabled is False:
        statuses.append(CS.BROKEN)
    asset.classical_status = worst(statuses) if statuses else CS.UNKNOWN

    kx = {k.upper() for k in pr.key_exchange} | {(i.key_exchange or "").upper() for i in suite_infos if i.key_exchange}
    groups = [k for k in pr.key_exchange if any(m in k.upper().replace("_", "") for m in PQ_KX_MARKERS)]
    if groups and not (kx & CLASSICAL_KX):
        asset.quantum_classification = QC.POST_QUANTUM
    elif kx & CLASSICAL_KX:
        asset.quantum_classification = QC.QUANTUM_VULNERABLE
    elif versions and all(v in ("TLS1.0", "TLS1.1", "TLS1.2", "SSL3.0", "SSL2.0") for v in versions):
        # Pre-1.3 TLS has no standardised PQ key exchange: every key exchange it can negotiate is classical.
        asset.quantum_classification = QC.QUANTUM_VULNERABLE
        asset.attributes.setdefault("quantum_basis", "TLS <= 1.2 offers only classical key exchange")
    elif versions:
        # TLS 1.3 without observed key-exchange group: cannot tell whether a hybrid PQ group is negotiated.
        asset.quantum_classification = QC.UNKNOWN
        asset.attributes.setdefault("quantum_basis", "TLS 1.3 key-exchange group not observed")
    else:
        asset.quantum_classification = QC.NOT_ASSESSED
    if groups:
        asset.attributes["pq_key_exchange_offered"] = groups


def _assess_ssh(asset: NormalizedAsset) -> None:
    pr = asset.protocol
    statuses = []
    for name in pr.key_exchange + pr.host_key_algorithms + pr.cipher_suites + pr.macs:
        p = identify(name)
        if p.recognized:
            statuses.append(p.classical_status)
    if any(v.upper().startswith("SSH1") for v in pr.versions_accepted):
        statuses.append(CS.BROKEN)
    asset.classical_status = worst(statuses) if statuses else CS.UNKNOWN
    pq = [k for k in pr.key_exchange if any(m in k.upper().replace("-", "") for m in ("SNTRUP", "MLKEM"))]
    classical = [k for k in pr.key_exchange if k not in pq]
    if pq:
        asset.attributes["pq_key_exchange_offered"] = pq
    if pr.key_exchange:
        asset.quantum_classification = QC.POST_QUANTUM if pq and not classical else QC.QUANTUM_VULNERABLE
    elif pr.host_key_algorithms:
        asset.quantum_classification = QC.QUANTUM_VULNERABLE
    else:
        asset.quantum_classification = QC.NOT_ASSESSED


def _assess_protocol(asset: NormalizedAsset) -> None:
    pr = asset.protocol
    if pr is None:
        asset.classical_status, asset.quantum_classification = CS.UNKNOWN, QC.NOT_ASSESSED
        return
    if pr.name == "ssh":
        _assess_ssh(asset)
    elif pr.name == "tls" and (pr.versions_accepted or pr.minimum_version or pr.cipher_suites or pr.key_exchange):
        _assess_tls(asset)
    else:
        # mTLS mode / TLS presence only (no version or suite evidence)
        asset.classical_status = CS.NOT_APPLICABLE
        enc = asset.encryption_configuration
        if (pr.mode and pr.mode.upper() == "DISABLE") or (enc is not None and enc.enabled is False):
            asset.classical_status = CS.BROKEN
        asset.quantum_classification = QC.NOT_ASSESSED


def assess_asset(asset: NormalizedAsset) -> NormalizedAsset:
    t = asset.asset_type
    if asset.attributes.get("weak_random"):
        # usage of a non-cryptographic PRNG: a weakness, but not a cryptographic algorithm for PQ purposes
        asset.classical_status, asset.quantum_classification = CS.WEAK, QC.NOT_ASSESSED
        asset.attributes["pq_out_of_scope"] = True
        return asset
    if asset.attributes.get("certificate_verification_disabled"):
        asset.classical_status, asset.quantum_classification = CS.NOT_APPLICABLE, QC.NOT_ASSESSED
        asset.attributes["pq_out_of_scope"] = True
        return asset
    if t in OUT_OF_PQ_SCOPE:
        asset.classical_status = CS.NOT_APPLICABLE
        asset.quantum_classification = QC.NOT_ASSESSED
        return asset
    if t == AssetType.CERTIFICATE:
        _assess_certificate(asset)
    elif t == AssetType.PROTOCOL:
        _assess_protocol(asset)
    elif t == AssetType.KEYSTORE and not asset.algorithm:
        asset.classical_status, asset.quantum_classification = CS.UNKNOWN, QC.NOT_ASSESSED
    else:
        p = _profile_for(asset)
        if p is None:
            enc = asset.encryption_configuration
            if enc is not None and enc.enabled is False:
                asset.classical_status = CS.BROKEN
            else:
                asset.classical_status = CS.UNKNOWN if t != AssetType.ENCRYPTION_CONFIGURATION else (
                    CS.NOT_APPLICABLE if enc and enc.enabled else CS.UNKNOWN)
            asset.quantum_classification = QC.NOT_ASSESSED
        else:
            _apply_profile(asset, p)
    return asset


def assess(assets: list[NormalizedAsset]) -> list[NormalizedAsset]:
    for a in assets:
        assess_asset(a)
    return assets
