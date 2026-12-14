"""Findings rule registry (CONFIDENTIAL — server-side only).

This is the *single* source of detection logic for every provider: rules evaluate normalized assets (and
resource coverage records), never provider-specific raw data. Each rule declares its threat mapping,
base severity, whether exposure affects severity, and remediation guidance. Each check returns zero or
more :class:`Hit` objects describing the exact observed and expected values.

Rules never fire on missing evidence: if a value is unknown, the rule does not produce a weakness.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from app.engine.algorithms import (AlgorithmProfile, identify, normalize_tls_version, parse_cipher_suite,
                                   tls_versions_at_or_above)
from app.schemas.asset import NormalizedAsset
from app.schemas.enums import (AssetType, ClassicalStatus as CS, Confidence, CryptoPurpose, EvidenceStatus,
                               FindingStatus as FS, QuantumClass as QC, Severity as S)


@dataclass
class EngineContext:
    now: datetime
    cert_expiry_warning_days: int = 30


@dataclass
class Hit:
    description: str
    observed: Any
    expected: Any
    key: str = ""                       # distinguishes several hits of one rule on one asset
    base: S | None = None               # per-hit base severity chosen from actual parameters
    status: FS | None = None
    confidence: Confidence | None = None


@dataclass(frozen=True)
class Rule:
    rule_id: str
    name: str
    category: str
    threat_id: str
    base_severity: S
    exposure_sensitive: bool
    recommendation: str
    security_impact: str
    check: Callable[[NormalizedAsset, EngineContext], list[Hit]]
    cwe: tuple[str, ...] = ()
    allow_critical: bool = False
    asset_types: frozenset[AssetType] | None = None
    tests: tuple[str, ...] = field(default=())   # documentation of the unit tests that cover the rule


CAT_CRYPTO = "Cryptographic Weakness"
CAT_PROTOCOL = "Protocol Configuration"
CAT_CERT = "Certificate Management"
CAT_KEY = "Key Management"
CAT_DATA = "Data Protection"
CAT_PQ = "Post-Quantum Readiness"
CAT_COVERAGE = "Assessment Coverage"


# ----------------------------------------------------------------- helpers --
def default_status(asset: NormalizedAsset) -> FS:
    """Observed facts confirm a weakness; declarations / static analysis / documentation indicate a potential one."""
    return FS.CONFIRMED_WEAKNESS if asset.evidence_status == EvidenceStatus.OBSERVED else FS.POTENTIAL_RISK


def profile(asset: NormalizedAsset) -> AlgorithmProfile | None:
    if asset.asset_type == AssetType.CERTIFICATE:
        cm = asset.certificate_metadata
        alg = asset.algorithm or (cm.public_key_algorithm if cm else None)
    else:
        alg = asset.algorithm
    if not alg:
        return None
    kw: dict[str, Any] = {"key_size": asset.key_size, "curve": asset.curve}
    if asset.cryptographic_purpose not in (CryptoPurpose.UNKNOWN,):
        kw["purpose"] = asset.cryptographic_purpose
    return identify(alg, **kw)


def _is_ssh_component(asset: NormalizedAsset) -> bool:
    return asset.attributes.get("protocol") == "ssh"


def _alg_label(asset: NormalizedAsset, p: AlgorithmProfile) -> str:
    return p.name if p.recognized else (asset.algorithm or "unknown")


KEYISH = frozenset({AssetType.KEY, AssetType.CERTIFICATE, AssetType.ALGORITHM, AssetType.KEYSTORE,
                    AssetType.ENCRYPTION_CONFIGURATION})


# ======================================================== algorithm rules ==
def chk_weak_rsa(a: NormalizedAsset, _: EngineContext) -> list[Hit]:
    p = profile(a)
    if not p or p.family != "RSA" or _is_ssh_component(a):
        return []
    size = a.key_size or p.key_size
    if not size or size >= 2048:
        return []
    return [Hit(f"RSA key with a {size}-bit modulus is below the 2048-bit minimum (NIST SP 800-131A).",
                observed=f"RSA-{size}", expected="RSA >= 2048 bits (3072+ recommended for long-term use)",
                base=S.HIGH if size < 1024 else S.MEDIUM)]


def chk_weak_dh(a: NormalizedAsset, _: EngineContext) -> list[Hit]:
    p = profile(a)
    if not p or p.family != "DH" or _is_ssh_component(a):
        return []
    size = a.key_size or p.key_size
    if not size or size >= 2048:
        return []
    return [Hit(f"Finite-field Diffie-Hellman group of {size} bits is below the 2048-bit minimum.",
                observed=f"DH-{size}", expected="DH group >= 2048 bits or ECDHE (X25519 / P-256)",
                base=S.HIGH if size < 1024 else S.MEDIUM)]


def chk_weak_curve(a: NormalizedAsset, _: EngineContext) -> list[Hit]:
    p = profile(a)
    if not p or p.family != "EC" or p.classical_status != CS.WEAK or _is_ssh_component(a):
        return []
    return [Hit(f"Elliptic curve {p.curve or a.curve} provides less than 112 bits of classical security.",
                observed=p.name, expected="P-256, P-384, X25519 or Ed25519", base=S.MEDIUM)]


def chk_dsa(a: NormalizedAsset, _: EngineContext) -> list[Hit]:
    p = profile(a)
    if not p or p.family != "DSA" or _is_ssh_component(a):
        return []
    return [Hit("DSA is no longer approved for signature generation (FIPS 186-5).", observed=p.name,
                expected="ECDSA (P-256/P-384), Ed25519 or RSA-PSS >= 3072", base=S.MEDIUM)]


def chk_weak_cipher(a: NormalizedAsset, _: EngineContext) -> list[Hit]:
    p = profile(a)
    if not p or p.primitive not in ("block-cipher", "stream-cipher") or _is_ssh_component(a):
        return []
    if p.classical_status == CS.BROKEN:
        return [Hit(f"{p.name} is a broken symmetric cipher.", observed=p.name, expected="AES-GCM or ChaCha20-Poly1305",
                    base=S.HIGH)]
    if p.classical_status == CS.DEPRECATED:
        return [Hit(f"{p.name} is deprecated (64-bit block size / legacy design).", observed=p.name,
                    expected="AES-GCM or ChaCha20-Poly1305", base=S.MEDIUM)]
    return []


def chk_ecb(a: NormalizedAsset, _: EngineContext) -> list[Hit]:
    p = profile(a)
    mode = (p.mode if p else None) or (a.mode or "")
    if not p or str(mode).lower() != "ecb":
        return []
    return [Hit("Block cipher used in ECB mode leaks plaintext patterns.", observed=p.name,
                expected="Authenticated mode (GCM/CCM) or CBC/CTR with a MAC", base=S.MEDIUM)]


def chk_weak_hash(a: NormalizedAsset, _: EngineContext) -> list[Hit]:
    p = profile(a)
    if not p or p.primitive != "hash" or a.asset_type not in (AssetType.ALGORITHM,):
        return []
    if a.cryptographic_purpose == CryptoPurpose.PASSWORD_HASHING:
        return []   # handled by the password-hashing rule
    if p.name in ("MD5", "MD4", "MD2"):
        return [Hit(f"{p.name} is used; its collision resistance is broken. Impact depends on whether the value "
                    "protects integrity, signatures or uniqueness.", observed=p.name, expected="SHA-256 or stronger",
                    base=S.MEDIUM)]
    if p.name == "SHA-1":
        return [Hit("SHA-1 is used; chosen-prefix collisions are practical. Impact depends on the use.",
                    observed=p.name, expected="SHA-256 or stronger", base=S.LOW)]
    return []


def chk_legacy_hmac(a: NormalizedAsset, _: EngineContext) -> list[Hit]:
    p = profile(a)
    if not p or p.family != "HMAC" or p.hash not in ("SHA-1", "MD5") or _is_ssh_component(a):
        return []
    return [Hit(f"{p.name} remains secure as a MAC (HMAC does not rely on collision resistance) but is a legacy "
                "construction.", observed=p.name, expected="HMAC-SHA-256 or stronger", status=FS.INFORMATIONAL)]


def chk_jwt_none(a: NormalizedAsset, _: EngineContext) -> list[Hit]:
    p = profile(a)
    if not p or p.name != "JWT-none":
        return []
    return [Hit("JWT 'none' algorithm is referenced; unsigned tokens may be accepted.", observed="alg=none",
                expected="Explicit allow-list of signing algorithms (e.g. ES256, RS256, EdDSA)", base=S.HIGH)]


def chk_password_hash(a: NormalizedAsset, _: EngineContext) -> list[Hit]:
    if a.cryptographic_purpose != CryptoPurpose.PASSWORD_HASHING:
        return []
    h = (a.hash_algorithm or a.algorithm or "").upper().replace("-", "")
    if h not in ("MD5", "SHA1"):
        return []
    return [Hit(f"Password verifiers use {a.hash_algorithm or a.algorithm}, a fast hash unsuitable for password "
                "storage.", observed=a.observed_values or a.algorithm,
                expected="SCRAM-SHA-256 / caching_sha2_password, or Argon2id / scrypt / bcrypt / PBKDF2 for "
                         "application passwords", base=S.MEDIUM)]


def chk_weak_rng(a: NormalizedAsset, _: EngineContext) -> list[Hit]:
    if not a.attributes.get("weak_random"):
        return []
    return [Hit("A non-cryptographic random number generator is used near a security-sensitive identifier "
                "(heuristic match; manual review required).", observed=a.observed_values.get("snippet"),
                expected="CSPRNG (e.g. secrets / SecureRandom / crypto.randomBytes / crypto/rand)", base=S.MEDIUM,
                status=FS.POTENTIAL_RISK, confidence=Confidence.LOW)]


def chk_unknown_alg(a: NormalizedAsset, _: EngineContext) -> list[Hit]:
    if a.attributes.get("weak_random") or a.asset_type not in (AssetType.KEY, AssetType.ALGORITHM,
                                                               AssetType.CERTIFICATE):
        return []
    p = profile(a)
    if p is None or p.recognized:
        return []
    return [Hit(f"Algorithm '{a.algorithm}' could not be classified; its strength is unknown.",
                observed=a.algorithm, expected="A recognised, approved algorithm", status=FS.UNKNOWN)]


# ======================================================= certificate rules ==
def _in_use(a: NormalizedAsset) -> bool | None:
    cm = a.certificate_metadata
    if a.attributes.get("served_by_endpoint"):
        return True
    return cm.in_use if cm else None


def chk_cert_expired(a: NormalizedAsset, ctx: EngineContext) -> list[Hit]:
    end = a.validity_end
    if not end or end >= ctx.now:
        return []
    days = (ctx.now - end).days
    in_use = _in_use(a)
    return [Hit(f"Certificate expired {days} day(s) before the scan (not_after {end.isoformat()})."
                + (" It is presented by / attached to a live service." if in_use else ""),
                observed={"not_after": end.isoformat(), "in_use": in_use},
                expected="Valid, unexpired certificate", base=S.HIGH if in_use else S.MEDIUM)]


def chk_cert_expiring(a: NormalizedAsset, ctx: EngineContext) -> list[Hit]:
    end = a.validity_end
    if not end or end < ctx.now or end > ctx.now + timedelta(days=ctx.cert_expiry_warning_days):
        return []
    in_use = _in_use(a)
    return [Hit(f"Certificate expires in {(end - ctx.now).days} day(s) (not_after {end.isoformat()}).",
                observed={"not_after": end.isoformat(), "in_use": in_use},
                expected=f"Renewal before expiry (warning window {ctx.cert_expiry_warning_days} days)",
                base=S.MEDIUM if in_use else S.LOW)]


def chk_cert_sig(a: NormalizedAsset, _: EngineContext) -> list[Hit]:
    cm = a.certificate_metadata
    sig = a.signature_algorithm or (cm.signature_algorithm if cm else None)
    if not sig:
        return []
    p = identify(sig, purpose=CryptoPurpose.SIGNATURE)
    h = p.hash or (cm.signature_hash_algorithm if cm else None)
    if h not in ("MD5", "SHA-1", "MD2", "MD4"):
        return []
    if cm and cm.self_signed:
        return [Hit(f"Self-signed certificate uses {sig}. A self-signature is not what establishes trust "
                    "(trust anchors are accepted out of band, RFC 5280 §6.1), so this is informational.", observed=sig,
                    expected="SHA-256 or stronger", status=FS.INFORMATIONAL)]
    return [Hit(f"Certificate is signed with {sig}, which relies on a hash with practical collision attacks.",
                observed=sig, expected="sha256WithRSAEncryption / ecdsa-with-SHA256 or stronger",
                base=S.HIGH if h in ("MD5", "MD2", "MD4") else S.MEDIUM)]


def chk_cert_untrusted(a: NormalizedAsset, _: EngineContext) -> list[Hit]:
    if not a.attributes.get("served_by_endpoint") or a.attributes.get("chain_trusted") is not False:
        return []
    err = a.attributes.get("trust_error") or "chain did not validate against the scanner's trust store"
    self_signed = bool(a.certificate_metadata and a.certificate_metadata.self_signed)
    return [Hit(f"The endpoint presents a certificate that does not validate ({err})."
                + (" The certificate is self-signed." if self_signed else ""),
                observed={"trust_error": err, "self_signed": self_signed},
                expected="Certificate chain to a trusted CA, matching the service name", base=S.MEDIUM)]


# ========================================================== protocol rules ==
def _deprecated_versions(a: NormalizedAsset) -> tuple[list[str], str]:
    pr = a.protocol
    acc = [normalize_tls_version(v) or v for v in pr.versions_accepted]
    bad = [v for v in acc if v in ("SSL2.0", "SSL3.0", "TLS1.0", "TLS1.1")]
    if bad:
        return bad, "accepted"
    if pr.minimum_version:
        allowed = tls_versions_at_or_above(pr.minimum_version)
        bad = [v for v in allowed if v in ("SSL2.0", "SSL3.0", "TLS1.0", "TLS1.1")]
        if bad:
            return bad, "allowed by the configured minimum"
    return [], ""


def chk_tls_deprecated(a: NormalizedAsset, _: EngineContext) -> list[Hit]:
    if not a.protocol or a.protocol.name != "tls":
        return []
    bad, how = _deprecated_versions(a)
    if not bad:
        return []
    ssl = any(v.startswith("SSL") for v in bad)
    return [Hit(f"Deprecated protocol version(s) {', '.join(bad)} {how}.",
                observed={"versions": bad, "minimum_version": a.protocol.minimum_version},
                expected="TLS 1.2 minimum (TLS 1.3 preferred)", base=S.HIGH if ssl else S.MEDIUM)]


def chk_tls_weak_suites(a: NormalizedAsset, _: EngineContext) -> list[Hit]:
    if not a.protocol or a.protocol.name != "tls" or not a.protocol.cipher_suites:
        return []
    high, medium = [], []
    for s in a.protocol.cipher_suites:
        f = set(parse_cipher_suite(s).flags)
        if f & {"null_cipher", "export", "anonymous", "rc4", "des"}:
            high.append(s)
        elif f & {"3des", "md5_mac"}:
            medium.append(s)
    weak_classes = a.attributes.get("weak_cipher_classes") or []
    cfg_high = [w for w in weak_classes if w in ("NULL", "EXPORT", "ANON", "RC4", "DES")]
    cfg_med = [w for w in weak_classes if w in ("3DES", "HMAC-MD5")]
    if not (high or medium or cfg_high or cfg_med):
        return []
    return [Hit("Weak cipher suites are enabled: " + ", ".join(sorted(set(high + medium + cfg_high + cfg_med))) + ".",
                observed=sorted(set(high + medium + cfg_high + cfg_med)),
                expected="AEAD suites only (AES-GCM, ChaCha20-Poly1305) with ECDHE",
                base=S.HIGH if (high or cfg_high) else S.MEDIUM)]


def chk_tls_no_pfs(a: NormalizedAsset, _: EngineContext) -> list[Hit]:
    if not a.protocol or a.protocol.name != "tls":
        return []
    nofs = [s for s in a.protocol.cipher_suites if parse_cipher_suite(s).forward_secrecy is False
            and "null_cipher" not in parse_cipher_suite(s).flags]
    if not nofs:
        return []
    return [Hit("Cipher suites without forward secrecy (static RSA key exchange) are enabled.", observed=sorted(nofs),
                expected="ECDHE or DHE key exchange only", base=S.LOW)]


def chk_tls_verify_disabled(a: NormalizedAsset, _: EngineContext) -> list[Hit]:
    if not a.attributes.get("certificate_verification_disabled"):
        return []
    return [Hit("TLS certificate verification is explicitly disabled in code.",
                observed=a.observed_values.get("snippet"), expected="Certificate and hostname verification enabled",
                base=S.HIGH)]


def chk_transport_not_enforced(a: NormalizedAsset, _: EngineContext) -> list[Hit]:
    hits: list[Hit] = []
    enc = a.encryption_configuration
    pr = a.protocol
    if enc is not None and enc.https_only is False:
        hits.append(Hit("HTTPS is not enforced; plain HTTP requests are accepted.", key="https_only",
                        observed={"https_only": False}, expected={"https_only": True}, base=S.MEDIUM))
    if enc is not None and enc.scope == "in-transit" and enc.enabled is False:
        hits.append(Hit("Transport encryption (TLS/SSL) is disabled on the server.", key="disabled",
                        observed=a.observed_values or {"enabled": False}, expected="TLS enabled and required",
                        base=S.HIGH))
    if enc is not None and enc.details.get("tls_optional") is True:
        hits.append(Hit("TLS is supported but not required; clients may connect without encryption.",
                        key="optional", observed=enc.details, expected="require_secure_transport=ON", base=S.MEDIUM))
    if a.attributes.get("ingress_tls_configured") is False:
        hits.append(Hit("Ingress has no TLS section; TLS may be terminated elsewhere (e.g. an external load "
                        "balancer), which could not be verified.", key="ingress",
                        observed={"tls": None, "hosts": a.observed_values.get("hosts")},
                        expected="spec.tls configured or TLS termination verified upstream", base=S.LOW,
                        status=FS.POTENTIAL_RISK, confidence=Confidence.MEDIUM))
    if pr is not None and pr.name == "mtls" and pr.mode in ("PERMISSIVE", "DISABLE"):
        hits.append(Hit(f"Istio PeerAuthentication mTLS mode is {pr.mode}; plaintext traffic between workloads "
                        f"is {'allowed' if pr.mode == 'PERMISSIVE' else 'used'}.", key="mtls",
                        observed={"mtls_mode": pr.mode}, expected="STRICT",
                        base=S.MEDIUM if pr.mode == "DISABLE" else S.LOW))
    return hits


def chk_ssh_v1(a: NormalizedAsset, _: EngineContext) -> list[Hit]:
    pr = a.protocol
    if not pr or pr.name != "ssh" or not any(v.upper().startswith("SSH1") for v in pr.versions_accepted):
        return []
    return [Hit("SSH protocol version 1 is enabled.", observed=pr.versions_accepted, expected="SSH-2 only",
                base=S.HIGH)]


def chk_ssh_weak(a: NormalizedAsset, _: EngineContext) -> list[Hit]:
    names: list[str] = []
    if a.protocol is not None and a.protocol.name == "ssh":
        pr = a.protocol
        names = pr.key_exchange + pr.host_key_algorithms + pr.cipher_suites + pr.macs
    elif _is_ssh_component(a) and a.algorithm:
        names = [a.observed_values.get("name") or a.algorithm]
    bad_broken, bad_dep = [], []
    for n in names:
        p = identify(n)
        if not p.recognized:
            continue
        if p.classical_status in (CS.BROKEN, CS.WEAK):
            bad_broken.append(n)
        elif p.classical_status == CS.DEPRECATED:
            bad_dep.append(n)
    if not (bad_broken or bad_dep):
        return []
    return [Hit("Weak or deprecated SSH algorithms are enabled: " + ", ".join(bad_broken + bad_dep) + ".",
                observed=bad_broken + bad_dep,
                expected="curve25519-sha256 / mlkem768x25519-sha256, ssh-ed25519 / rsa-sha2-512, AES-GCM / "
                         "ChaCha20-Poly1305, hmac-sha2-*-etm",
                base=S.MEDIUM if bad_broken else S.LOW)]


# =============================================================== key rules ==
def chk_hardcoded_key(a: NormalizedAsset, _: EngineContext) -> list[Hit]:
    if not a.attributes.get("hardcoded_key"):
        return []
    return [Hit("Cryptographic key material or a secret key appears to be embedded in the repository "
                "(value not recorded by the scanner).", observed={k: a.observed_values.get(k)
                                                                  for k in ("pattern", "value_length")},
                expected="Keys held in a KMS / secret manager and injected at runtime", base=S.HIGH,
                status=FS.CONFIRMED_WEAKNESS)]


def chk_key_file(a: NormalizedAsset, _: EngineContext) -> list[Hit]:
    km = a.key_metadata
    if not a.attributes.get("private_key_file") or not km or km.file_protection != "unencrypted":
        return []
    readable = a.attributes.get("world_or_group_readable")
    if readable:
        return [Hit(f"Unencrypted private key file is readable by group/other users (mode {km.file_permissions}).",
                    observed={"protection": "unencrypted", "mode": km.file_permissions},
                    expected="Mode 0600 (owner only) or an HSM/KMS-backed key", base=S.HIGH)]
    if km.file_permissions is None:
        return [Hit("Unencrypted private key file; file permissions could not be determined.",
                    observed={"protection": "unencrypted", "mode": None},
                    expected="Owner-only permissions or an HSM/KMS-backed key", base=S.LOW)]
    return [Hit("Unencrypted private key file with owner-only permissions (common for server keys).",
                observed={"protection": "unencrypted", "mode": km.file_permissions},
                expected="Owner-only permissions (met); consider HSM/KMS-backed keys", status=FS.INFORMATIONAL)]


def chk_rotation(a: NormalizedAsset, _: EngineContext) -> list[Hit]:
    rp = a.rotation_policy
    if rp is None or rp.status not in ("disabled", "not_configured"):
        return []
    km = a.key_metadata
    if km and km.key_state in ("disabled", "pending_deletion", "destroyed", "pendingdeletion"):
        return []
    return [Hit(f"Automatic key rotation is {rp.status.replace('_', ' ')}.",
                observed={"rotation": rp.status, "source": rp.source},
                expected="Automatic rotation within the organisation's cryptoperiod (e.g. <= 365 days)",
                base=S.LOW)]


def chk_purge_protection(a: NormalizedAsset, _: EngineContext) -> list[Hit]:
    if a.asset_type != AssetType.KEY_MANAGEMENT_SERVICE:
        return []
    hits = []
    if a.attributes.get("soft_delete_enabled") is False:
        hits.append(Hit("Soft delete is disabled on the key vault; deleted keys cannot be recovered.", key="soft",
                        observed={"soft_delete_enabled": False}, expected={"soft_delete_enabled": True},
                        base=S.MEDIUM))
    if a.attributes.get("purge_protection_enabled") is False:
        hits.append(Hit("Purge protection is disabled; soft-deleted keys can be permanently purged before the "
                        "retention period ends.", key="purge", observed={"purge_protection_enabled": False},
                        expected={"purge_protection_enabled": True}, base=S.LOW))
    return hits


# ============================================================== data rules ==
def chk_encryption_disabled(a: NormalizedAsset, _: EngineContext) -> list[Hit]:
    enc = a.encryption_configuration
    if enc is None or enc.enabled is not False or enc.scope == "in-transit" or a.attributes.get("optional_feature"):
        return []
    return [Hit(f"Encryption ({enc.scope or 'at rest'}) is disabled.", observed=enc.details or {"enabled": False},
                expected="Encryption enabled", base=S.HIGH)]


def chk_optional_cmk(a: NormalizedAsset, _: EngineContext) -> list[Hit]:
    enc = a.encryption_configuration
    if enc is None or not a.attributes.get("optional_feature") or enc.enabled is not False:
        return []
    return [Hit(f"Optional customer-managed key protection ({enc.scope}) is not configured; data remains "
                "encrypted with provider-managed keys.", observed=a.observed_values,
                expected="Optional: customer-managed key if required by policy", status=FS.INFORMATIONAL)]


# ================================================================ PQ rules ==
def chk_pq_vulnerable(a: NormalizedAsset, _: EngineContext) -> list[Hit]:
    if a.quantum_classification != QC.QUANTUM_VULNERABLE or a.attributes.get("pq_out_of_scope"):
        return []
    if a.asset_type not in (AssetType.KEY, AssetType.CERTIFICATE, AssetType.PROTOCOL, AssetType.ALGORITHM):
        return []
    p = profile(a)
    what = (p.name if p and p.recognized else a.algorithm) or (a.protocol.name.upper() if a.protocol
                                                               else a.asset_type.value)
    return [Hit(f"{what} relies on public-key cryptography (RSA / ECC / DH) that a future cryptanalytically "
                "relevant quantum computer could break. This is a migration-planning item, not a current "
                "classical weakness.", observed={"algorithm": what, "quantum_classification": "quantum_vulnerable"},
                expected="Hybrid or post-quantum algorithms (ML-KEM / ML-DSA / SLH-DSA) per migration plan",
                status=FS.INFORMATIONAL)]


# ================================================================ registry ==
RULES: list[Rule] = [
    Rule("QS-CRYPTO-001", "Weak RSA Key Size", CAT_CRYPTO, "T-FACTORING", S.MEDIUM, True,
         "Replace the key with RSA-3072 (or ECDSA P-256 / Ed25519) and re-issue dependent certificates.",
         "Undersized RSA keys may be factored, exposing encrypted data or enabling signature forgery.",
         chk_weak_rsa, ("CWE-326",), asset_types=KEYISH),
    Rule("QS-CRYPTO-002", "Weak Diffie-Hellman Group", CAT_CRYPTO, "T-DLOG", S.MEDIUM, True,
         "Use ECDHE (X25519 / P-256) or finite-field groups of at least 2048 bits (RFC 7919 ffdhe2048+).",
         "Session keys negotiated with small groups may be recovered by a well-resourced attacker.",
         chk_weak_dh, ("CWE-326",), asset_types=KEYISH),
    Rule("QS-CRYPTO-003", "Weak Elliptic Curve", CAT_CRYPTO, "T-DLOG", S.MEDIUM, True,
         "Use P-256, P-384, X25519 or Ed25519.", "Small curves provide insufficient security margin.",
         chk_weak_curve, ("CWE-326",), asset_types=KEYISH),
    Rule("QS-CRYPTO-004", "Deprecated DSA Algorithm", CAT_CRYPTO, "T-NA", S.MEDIUM, False,
         "Migrate signatures to ECDSA, Ed25519 or RSA-PSS (>= 3072).",
         "DSA is no longer approved for generating signatures and has fragile nonce requirements.",
         chk_dsa, ("CWE-327",), asset_types=KEYISH),
    Rule("QS-CRYPTO-005", "Weak or Broken Symmetric Cipher", CAT_CRYPTO, "T-CIPHER-DOWNGRADE", S.MEDIUM, True,
         "Replace with AES-GCM (128/256) or ChaCha20-Poly1305 and re-encrypt affected data where applicable.",
         "Data protected by a weak cipher may be decrypted or manipulated.",
         chk_weak_cipher, ("CWE-327",), asset_types=KEYISH),
    Rule("QS-CRYPTO-006", "ECB Cipher Mode", CAT_CRYPTO, "T-ECB", S.MEDIUM, False,
         "Use an authenticated mode such as AES-GCM with unique nonces.",
         "Identical plaintext blocks are visible in ciphertext, revealing data structure.",
         chk_ecb, ("CWE-327",), asset_types=KEYISH),
    Rule("QS-CRYPTO-007", "Weak Hash Algorithm", CAT_CRYPTO, "T-WEAK-HASH", S.LOW, False,
         "Use SHA-256 or stronger where the hash protects integrity, signatures or uniqueness.",
         "Collisions may allow substitution of data protected only by the weak hash.",
         chk_weak_hash, ("CWE-328",), asset_types=frozenset({AssetType.ALGORITHM})),
    Rule("QS-CRYPTO-008", "Legacy HMAC Construction", CAT_CRYPTO, "T-NA", S.INFORMATIONAL, False,
         "Plan migration to HMAC-SHA-256 during routine maintenance.",
         "No practical attack on HMAC-SHA1 is known; this is a hygiene item.",
         chk_legacy_hmac, (), asset_types=KEYISH),
    Rule("QS-CRYPTO-009", "JWT 'none' Algorithm Referenced", CAT_CRYPTO, "T-TOKEN-FORGERY", S.HIGH, False,
         "Reject alg=none and pin an explicit allow-list of signing algorithms in the JWT verifier.",
         "Forged tokens may be accepted, bypassing authentication.",
         chk_jwt_none, ("CWE-347",), asset_types=KEYISH),
    Rule("QS-CRYPTO-010", "Weak Password Hashing", CAT_CRYPTO, "T-PASSWORD-CRACKING", S.MEDIUM, False,
         "Switch to SCRAM-SHA-256 (PostgreSQL) / caching_sha2_password (MySQL) and force password resets so "
         "verifiers are re-hashed.",
         "Disclosed password verifiers could be cracked efficiently offline.",
         chk_password_hash, ("CWE-916",), asset_types=KEYISH),
    Rule("QS-CRYPTO-011", "Non-Cryptographic Random Number Generator", CAT_CRYPTO, "T-PREDICTABLE-RNG", S.MEDIUM,
         False, "Use the platform CSPRNG (secrets, SecureRandom, crypto.randomBytes, crypto/rand).",
         "Predictable values could allow token, key or nonce guessing.",
         chk_weak_rng, ("CWE-338",), asset_types=KEYISH),
    Rule("QS-CRYPTO-012", "Unclassified Cryptographic Algorithm", CAT_COVERAGE, "T-NA", S.UNKNOWN, False,
         "Review the algorithm manually and document its parameters.",
         "Strength cannot be determined; the asset is excluded from readiness classification.",
         chk_unknown_alg, (), asset_types=KEYISH),
    Rule("QS-CERT-001", "Expired Certificate", CAT_CERT, "T-CERT-EXPIRED", S.MEDIUM, True,
         "Renew or replace the certificate and remove expired certificates from service configuration.",
         "Clients may fail validation or be pushed to bypass it, enabling impersonation.",
         chk_cert_expired, ("CWE-298",), asset_types=frozenset({AssetType.CERTIFICATE})),
    Rule("QS-CERT-002", "Certificate Expiring Soon", CAT_CERT, "T-CERT-EXPIRED", S.LOW, False,
         "Renew the certificate before expiry; automate renewal where possible.",
         "Service interruption or validation failures when the certificate expires.",
         chk_cert_expiring, ("CWE-298",), asset_types=frozenset({AssetType.CERTIFICATE})),
    Rule("QS-CERT-003", "Weak Certificate Signature Algorithm", CAT_CERT, "T-COLLISION", S.MEDIUM, True,
         "Re-issue the certificate with a SHA-256 (or stronger) signature.",
         "Collision attacks could allow a forged certificate to carry a valid-looking signature.",
         chk_cert_sig, ("CWE-328",), asset_types=frozenset({AssetType.CERTIFICATE})),
    Rule("QS-CERT-004", "Untrusted or Self-Signed Served Certificate", CAT_CERT, "T-CERT-TRUST", S.MEDIUM, True,
         "Serve a certificate issued by a trusted CA (public or managed internal PKI) with the full chain.",
         "Clients cannot authenticate the service; man-in-the-middle attacks become harder to detect.",
         chk_cert_untrusted, ("CWE-295",), asset_types=frozenset({AssetType.CERTIFICATE})),
    Rule("QS-TLS-001", "Deprecated TLS/SSL Protocol Version", CAT_PROTOCOL, "T-DOWNGRADE", S.MEDIUM, True,
         "Disable SSL 3.0, TLS 1.0 and TLS 1.1; set the minimum to TLS 1.2 and enable TLS 1.3.",
         "Connections may be negotiated with protocol versions that have known attacks.",
         chk_tls_deprecated, ("CWE-327", "CWE-757"), asset_types=frozenset({AssetType.PROTOCOL})),
    Rule("QS-TLS-002", "Weak TLS Cipher Suites Enabled", CAT_PROTOCOL, "T-CIPHER-DOWNGRADE", S.MEDIUM, True,
         "Restrict cipher suites to ECDHE with AES-GCM or ChaCha20-Poly1305.",
         "Traffic could be decrypted or modified if a weak suite is negotiated.",
         chk_tls_weak_suites, ("CWE-327",), asset_types=frozenset({AssetType.PROTOCOL})),
    Rule("QS-TLS-003", "Cipher Suites Without Forward Secrecy", CAT_PROTOCOL, "T-NO-PFS", S.LOW, False,
         "Remove static-RSA key-exchange suites; prefer ECDHE.",
         "Compromise of the server key would expose previously recorded sessions.",
         chk_tls_no_pfs, (), asset_types=frozenset({AssetType.PROTOCOL})),
    Rule("QS-TLS-004", "TLS Certificate Verification Disabled", CAT_PROTOCOL, "T-NO-CERT-VALIDATION", S.HIGH, False,
         "Remove the verification bypass; configure a trusted CA bundle instead.",
         "Connections can be intercepted without detection.",
         chk_tls_verify_disabled, ("CWE-295",), asset_types=frozenset({AssetType.PROTOCOL})),
    Rule("QS-TLS-005", "Transport Encryption Not Enforced", CAT_DATA, "T-CLEARTEXT", S.MEDIUM, True,
         "Require TLS for all connections (HTTPS-only, require_secure_transport, ssl=on, Istio STRICT mTLS).",
         "Data and credentials may be transmitted in cleartext.",
         chk_transport_not_enforced, ("CWE-319",),
         asset_types=frozenset({AssetType.PROTOCOL, AssetType.ENCRYPTION_CONFIGURATION})),
    Rule("QS-SSH-001", "SSH Protocol Version 1 Enabled", CAT_PROTOCOL, "T-SSH-WEAK", S.HIGH, True,
         "Disable SSH-1 (Protocol 2 only).", "SSH-1 has fundamental design weaknesses.",
         chk_ssh_v1, ("CWE-327",), allow_critical=True, asset_types=frozenset({AssetType.PROTOCOL})),
    Rule("QS-SSH-002", "Weak SSH Algorithms Enabled", CAT_PROTOCOL, "T-SSH-WEAK", S.LOW, True,
         "Remove weak key-exchange, host-key, cipher and MAC algorithms from the SSH configuration.",
         "Sessions may be negotiated with weak algorithms.",
         chk_ssh_weak, ("CWE-327",), asset_types=frozenset({AssetType.PROTOCOL, AssetType.ALGORITHM})),
    Rule("QS-KEY-001", "Hard-coded Cryptographic Key", CAT_KEY, "T-KEY-DISCLOSURE", S.HIGH, False,
         "Remove the key from source and history, rotate it, and load keys from a KMS or secret manager.",
         "Anyone with repository access may obtain and misuse the key.",
         chk_hardcoded_key, ("CWE-321", "CWE-798"), asset_types=frozenset({AssetType.KEY})),
    Rule("QS-KEY-002", "Unprotected Private Key File", CAT_KEY, "T-KEY-FILE-EXPOSURE", S.LOW, False,
         "Restrict permissions to 0600 owned by the service account, or move the key to an HSM/KMS.",
         "Local users or processes may copy the private key.",
         chk_key_file, ("CWE-312", "CWE-732"), asset_types=frozenset({AssetType.KEY})),
    Rule("QS-KEY-003", "Key Rotation Not Enabled", CAT_KEY, "T-ROTATION", S.LOW, False,
         "Enable automatic rotation with a cryptoperiod that matches policy (for example 90-365 days).",
         "A compromised key remains usable for longer, increasing the amount of exposed data.",
         chk_rotation, ("CWE-324",), asset_types=frozenset({AssetType.KEY, AssetType.CERTIFICATE})),
    Rule("QS-KEY-004", "Key Vault Deletion Safeguards Disabled", CAT_KEY, "T-KEY-DELETION", S.LOW, False,
         "Enable soft delete and purge protection on the vault.",
         "Keys could be permanently destroyed, making encrypted data unrecoverable.",
         chk_purge_protection, (), asset_types=frozenset({AssetType.KEY_MANAGEMENT_SERVICE})),
    Rule("QS-DATA-001", "Encryption at Rest Disabled", CAT_DATA, "T-DATA-DISCLOSURE", S.HIGH, False,
         "Enable encryption at rest (e.g. Transparent Data Encryption) with provider- or customer-managed keys.",
         "Stored data, backups or snapshots may be readable if the storage layer is accessed.",
         chk_encryption_disabled, ("CWE-311",), asset_types=frozenset({AssetType.ENCRYPTION_CONFIGURATION})),
    Rule("QS-DATA-002", "Optional Customer-Managed Key Not Configured", CAT_DATA, "T-NA", S.INFORMATIONAL, False,
         "Evaluate whether policy requires customer-managed keys (e.g. Tri-Secret Secure).",
         "Key custody remains with the provider; no weakness is implied.",
         chk_optional_cmk, (), asset_types=frozenset({AssetType.ENCRYPTION_CONFIGURATION})),
    Rule("QS-PQ-001", "Quantum-Vulnerable Public-Key Cryptography", CAT_PQ, "T-HNDL", S.INFORMATIONAL, False,
         "Include the asset in the post-quantum migration inventory; prioritise long-lived confidentiality "
         "(key exchange) and long-lived signatures; adopt hybrid ML-KEM key exchange where supported.",
         "Future quantum adversaries could decrypt recorded traffic or forge signatures.",
         chk_pq_vulnerable, (),
         asset_types=frozenset({AssetType.KEY, AssetType.CERTIFICATE, AssetType.PROTOCOL, AssetType.ALGORITHM})),
]

COVERAGE_RULE = Rule(
    "QS-COV-001", "Resource Not Fully Assessed", CAT_COVERAGE, "T-NA", S.UNKNOWN, False,
    "Grant the documented read-only permissions or provide access to the resource, then re-scan.",
    "Cryptographic posture of the resource is unknown; it must not be treated as secure.",
    lambda a, c: [], ())

RULES_BY_ID: dict[str, Rule] = {r.rule_id: r for r in RULES + [COVERAGE_RULE]}
assert len(RULES_BY_ID) == len(RULES) + 1, "duplicate rule id"
