"""Cryptographic algorithm knowledge base.

Maps algorithm names found in the wild (JCA, OpenSSL, IANA TLS, SSH, JWT, Python, .NET, KMS
canonical names) to an :class:`AlgorithmProfile` with *separate* classical and quantum assessments.

Principles (see docs/SEVERITY_RULES.md):
* A classical algorithm is not "weak" because it is not post-quantum.
* RSA/DH strength depends on the observed modulus size; unknown size -> classical status UNKNOWN.
* AES of any standard size is classically secure; ECB mode is the weakness, not AES.
* SHA-1 is BROKEN for collision-dependent uses (signatures), LEGACY inside HMAC.
* Quantum classification: RSA/DSA/DH/ECC -> quantum_vulnerable (Shor); symmetric/hash -> classical;
  NIST PQC (FIPS 203/204/205, FN-DSA) and PQ hybrids -> post_quantum.

References: NIST SP 800-57 Pt1 Rev5 (Table 2), SP 800-131A Rev2, FIPS 186-5, FIPS 203/204/205,
NIST IR 8547 (ipd), RFC 8996 (TLS 1.0/1.1 deprecation), RFC 7465 (RC4 prohibited).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, replace

from app.schemas.enums import ClassicalStatus as CS
from app.schemas.enums import CryptoPurpose, QuantumClass as QC

OIDS = {
    "RSA": "1.2.840.113549.1.1.1", "SHA256withRSA": "1.2.840.113549.1.1.11",
    "SHA384withRSA": "1.2.840.113549.1.1.12", "SHA512withRSA": "1.2.840.113549.1.1.13",
    "SHA1withRSA": "1.2.840.113549.1.1.5", "MD5withRSA": "1.2.840.113549.1.1.4",
    "RSASSA-PSS": "1.2.840.113549.1.1.10", "EC": "1.2.840.10045.2.1",
    "SHA256withECDSA": "1.2.840.10045.4.3.2", "SHA384withECDSA": "1.2.840.10045.4.3.3",
    "SHA512withECDSA": "1.2.840.10045.4.3.4", "SHA1withECDSA": "1.2.840.10045.4.1",
    "Ed25519": "1.3.101.112", "Ed448": "1.3.101.113", "X25519": "1.3.101.110", "X448": "1.3.101.111",
    "DSA": "1.2.840.10040.4.1", "DH": "1.2.840.113549.1.3.1",
    "MD5": "1.2.840.113549.2.5", "SHA-1": "1.3.14.3.2.26", "SHA-224": "2.16.840.1.101.3.4.2.4",
    "SHA-256": "2.16.840.1.101.3.4.2.1", "SHA-384": "2.16.840.1.101.3.4.2.2",
    "SHA-512": "2.16.840.1.101.3.4.2.3", "SHA3-256": "2.16.840.1.101.3.4.2.8",
    "SHA3-384": "2.16.840.1.101.3.4.2.9", "SHA3-512": "2.16.840.1.101.3.4.2.10",
    "AES-128-ECB": "2.16.840.1.101.3.4.1.1", "AES-128-CBC": "2.16.840.1.101.3.4.1.2",
    "AES-128-GCM": "2.16.840.1.101.3.4.1.6", "AES-192-CBC": "2.16.840.1.101.3.4.1.22",
    "AES-192-GCM": "2.16.840.1.101.3.4.1.26", "AES-256-ECB": "2.16.840.1.101.3.4.1.41",
    "AES-256-CBC": "2.16.840.1.101.3.4.1.42", "AES-256-GCM": "2.16.840.1.101.3.4.1.46",
    "3DES": "1.2.840.113549.3.7", "DES": "1.3.14.3.2.7", "RC4": "1.2.840.113549.3.4",
    "ML-KEM-512": "2.16.840.1.101.3.4.4.1", "ML-KEM-768": "2.16.840.1.101.3.4.4.2",
    "ML-KEM-1024": "2.16.840.1.101.3.4.4.3", "ML-DSA-44": "2.16.840.1.101.3.4.3.17",
    "ML-DSA-65": "2.16.840.1.101.3.4.3.18", "ML-DSA-87": "2.16.840.1.101.3.4.3.19",
    "P-256": "1.2.840.10045.3.1.7", "P-384": "1.3.132.0.34", "P-521": "1.3.132.0.35",
}

CURVE_ALIASES = {
    "SECP256R1": "P-256", "PRIME256V1": "P-256", "NISTP256": "P-256", "P256": "P-256", "P-256": "P-256",
    "X9-62-PRIME256V1": "P-256", "SECP384R1": "P-384", "NISTP384": "P-384", "P384": "P-384", "P-384": "P-384",
    "SECP521R1": "P-521", "NISTP521": "P-521", "P521": "P-521", "P-521": "P-521",
    "SECP224R1": "P-224", "P224": "P-224", "P-224": "P-224", "NISTP224": "P-224",
    "SECP192R1": "P-192", "PRIME192V1": "P-192", "P-192": "P-192", "SECP256K1": "secp256k1",
    "P-256K": "secp256k1", "BRAINPOOLP256R1": "brainpoolP256r1", "BRAINPOOLP384R1": "brainpoolP384r1",
    "BRAINPOOLP512R1": "brainpoolP512r1", "CURVE25519": "X25519", "X25519": "X25519", "X448": "X448",
    "ED25519": "Ed25519", "ED448": "Ed448", "SECP160R1": "secp160r1",
}
CURVE_BITS = {"P-192": 96, "P-224": 112, "P-256": 128, "P-384": 192, "P-521": 256, "secp256k1": 128,
              "brainpoolP256r1": 128, "brainpoolP384r1": 192, "brainpoolP512r1": 256, "X25519": 128,
              "Ed25519": 128, "X448": 224, "Ed448": 224, "secp160r1": 80}


@dataclass(frozen=True)
class AlgorithmProfile:
    name: str
    family: str
    primitive: str                      # CycloneDX primitive enum
    classical_status: CS
    quantum: QC
    key_size: int | None = None
    curve: str | None = None
    mode: str | None = None
    hash: str | None = None
    nist_quantum_level: int | None = None
    classical_bits: int | None = None
    oid: str | None = None
    purpose_hint: CryptoPurpose = CryptoPurpose.UNKNOWN
    notes: str = ""
    recognized: bool = True


def normalize_curve(raw: str | None) -> str | None:
    if not raw:
        return None
    key = raw.strip().upper().replace("_", "-")
    key = key.replace("NIST-", "NIST").replace("CURVE-", "")
    return CURVE_ALIASES.get(key) or CURVE_ALIASES.get(key.replace("-", "")) or raw.strip()


def rsa_classical_bits(size: int | None) -> int | None:
    """NIST SP 800-57 Pt1 Table 2 equivalence for RSA / finite-field DH / DSA moduli."""
    if not size:
        return None
    if size < 1024:
        return 0 if size < 768 else 70
    if size < 2048:
        return 80
    if size < 3072:
        return 112
    if size < 7680:
        return 128
    if size < 15360:
        return 192
    return 256


def _modulus_status(size: int | None) -> CS:
    if size is None:
        return CS.UNKNOWN
    if size < 1024:
        return CS.BROKEN
    if size < 2048:
        return CS.WEAK
    if size < 3072:
        return CS.ACCEPTABLE
    return CS.RECOMMENDED


def rsa_profile(size: int | None, purpose: CryptoPurpose = CryptoPurpose.UNKNOWN) -> AlgorithmProfile:
    prim = "signature" if purpose == CryptoPurpose.SIGNATURE else "pke"
    return AlgorithmProfile(
        name=f"RSA-{size}" if size else "RSA", family="RSA", primitive=prim,
        classical_status=_modulus_status(size), quantum=QC.QUANTUM_VULNERABLE, key_size=size,
        nist_quantum_level=0, classical_bits=rsa_classical_bits(size), oid=OIDS["RSA"],
        notes="" if size else "RSA modulus size not observed; classical strength cannot be assessed.")


def dh_profile(size: int | None) -> AlgorithmProfile:
    return AlgorithmProfile(
        name=f"FFDH-{size}" if size else "FFDH", family="DH", primitive="key-agree",
        classical_status=_modulus_status(size), quantum=QC.QUANTUM_VULNERABLE, key_size=size,
        nist_quantum_level=0, classical_bits=rsa_classical_bits(size), oid=OIDS["DH"],
        purpose_hint=CryptoPurpose.KEY_EXCHANGE)


def ec_profile(curve: str | None, kind: str = "ECDSA") -> AlgorithmProfile:
    c = normalize_curve(curve)
    bits = CURVE_BITS.get(c) if c else None
    if c in ("Ed25519", "Ed448"):
        kind = "EdDSA"
    if c in ("X25519", "X448") and kind != "ECDH":
        kind = "ECDH"
    if bits is None:
        status = CS.UNKNOWN if c is None else CS.UNKNOWN
    elif bits < 112:
        status = CS.WEAK
    else:
        status = CS.RECOMMENDED
    if kind == "EdDSA":
        name, prim, purpose = c or "EdDSA", "signature", CryptoPurpose.SIGNATURE
    elif kind == "ECDH":
        name = c if c in ("X25519", "X448") else (f"ECDH-{c}" if c else "ECDH")
        prim, purpose = "key-agree", CryptoPurpose.KEY_EXCHANGE
    else:
        name, prim, purpose = (f"ECDSA-{c}" if c else "ECDSA"), "signature", CryptoPurpose.SIGNATURE
    size = {"P-192": 192, "P-224": 224, "P-256": 256, "P-384": 384, "P-521": 521, "secp256k1": 256,
            "X25519": 255, "Ed25519": 255, "X448": 448, "Ed448": 448, "brainpoolP256r1": 256,
            "brainpoolP384r1": 384, "brainpoolP512r1": 512}.get(c or "")
    return AlgorithmProfile(
        name=name, family="EC", primitive=prim, classical_status=status, quantum=QC.QUANTUM_VULNERABLE,
        key_size=size, curve=c, nist_quantum_level=0, classical_bits=bits,
        oid=OIDS.get(c or "") or OIDS["EC"], purpose_hint=purpose,
        notes="" if c else "Elliptic curve not observed.")


_HASH_TABLE = {
    "MD2": ("MD2", "MD", CS.BROKEN, None, None),
    "MD4": ("MD4", "MD", CS.BROKEN, None, None),
    "MD5": ("MD5", "MD", CS.BROKEN, None, None),
    "SHA-1": ("SHA-1", "SHA-1", CS.DEPRECATED, None, 63),
    "SHA-224": ("SHA-224", "SHA-2", CS.ACCEPTABLE, 1, 112),
    "SHA-256": ("SHA-256", "SHA-2", CS.RECOMMENDED, 2, 128),
    "SHA-384": ("SHA-384", "SHA-2", CS.RECOMMENDED, 4, 192),
    "SHA-512": ("SHA-512", "SHA-2", CS.RECOMMENDED, 5, 256),
    "SHA-512/256": ("SHA-512/256", "SHA-2", CS.RECOMMENDED, 2, 128),
    "SHA3-224": ("SHA3-224", "SHA-3", CS.ACCEPTABLE, 1, 112),
    "SHA3-256": ("SHA3-256", "SHA-3", CS.RECOMMENDED, 2, 128),
    "SHA3-384": ("SHA3-384", "SHA-3", CS.RECOMMENDED, 4, 192),
    "SHA3-512": ("SHA3-512", "SHA-3", CS.RECOMMENDED, 5, 256),
    "BLAKE2B": ("BLAKE2b", "BLAKE2", CS.RECOMMENDED, None, 256),
    "BLAKE2S": ("BLAKE2s", "BLAKE2", CS.RECOMMENDED, None, 128),
    "RIPEMD160": ("RIPEMD-160", "RIPEMD", CS.LEGACY, None, 80),
}


def _hash_key(u: str) -> str | None:
    u = u.replace("_", "-").upper()
    m = re.fullmatch(r"SHA-?3-?(224|256|384|512)", u)
    if m:
        return f"SHA3-{m.group(1)}"
    if re.fullmatch(r"SHA-?512/256", u):
        return "SHA-512/256"
    m = re.fullmatch(r"SHA-?(1|224|256|384|512)", u)
    if m:
        return f"SHA-{m.group(1)}"
    if u in ("SHA", "SHA1"):
        return "SHA-1"
    if u in ("MD5", "MD-5", "MD4", "MD2"):
        return u.replace("-", "")
    if u.startswith("BLAKE2B"):
        return "BLAKE2B"
    if u.startswith("BLAKE2S"):
        return "BLAKE2S"
    if u in ("RIPEMD160", "RIPEMD-160"):
        return "RIPEMD160"
    return None


def hash_profile(raw: str, purpose: CryptoPurpose = CryptoPurpose.UNKNOWN) -> AlgorithmProfile | None:
    key = _hash_key(raw)
    if not key:
        return None
    name, fam, status, lvl, bits = _HASH_TABLE[key]
    notes = ""
    if key == "SHA-1" and purpose == CryptoPurpose.SIGNATURE:
        status, notes = CS.BROKEN, "SHA-1 collisions are practical (SHAttered 2017, chosen-prefix 2020)."
    if key in ("MD5", "MD4", "MD2"):
        notes = "Practical collision attacks exist."
    return AlgorithmProfile(name=name, family=fam, primitive="hash", classical_status=status,
                            quantum=QC.CLASSICAL, key_size=None, nist_quantum_level=lvl,
                            classical_bits=bits, oid=OIDS.get(name), hash=name,
                            purpose_hint=CryptoPurpose.HASHING, notes=notes)


_MODES = ("GCM", "CCM", "SIV", "GCM-SIV", "CBC", "CTR", "CFB", "OFB", "ECB", "XTS", "KW", "KWP")


def aes_profile(size: int | None, mode: str | None) -> AlgorithmProfile:
    mode = mode.lower() if mode else None
    if mode == "ecb":
        status, notes = CS.WEAK, "ECB mode encrypts identical blocks identically and leaks plaintext structure."
    elif mode in ("gcm", "ccm", "siv", "gcm-siv", "kw", "kwp") or mode is None:
        status, notes = (CS.RECOMMENDED if mode else CS.ACCEPTABLE), ""
    else:
        status, notes = CS.ACCEPTABLE, "Unauthenticated mode; integrity must be provided separately."
    prim = "ae" if mode in ("gcm", "ccm", "siv", "gcm-siv") else "block-cipher"
    name = "AES" + (f"-{size}" if size else "") + (f"-{mode.upper()}" if mode else "")
    lvl = {128: 1, 192: 3, 256: 5}.get(size or 0)
    return AlgorithmProfile(name=name, family="AES", primitive=prim, classical_status=status,
                            quantum=QC.CLASSICAL, key_size=size, mode=mode, nist_quantum_level=lvl,
                            classical_bits=size, oid=OIDS.get(name), purpose_hint=CryptoPurpose.ENCRYPTION,
                            notes=notes)


def _sym(name, family, status, size=None, bits=None, prim="block-cipher", notes="", lvl=None, oid=None):
    return AlgorithmProfile(name=name, family=family, primitive=prim, classical_status=status,
                            quantum=QC.CLASSICAL, key_size=size, classical_bits=bits, nist_quantum_level=lvl,
                            oid=oid or OIDS.get(name), purpose_hint=CryptoPurpose.ENCRYPTION, notes=notes)


def _pq(name, family, prim, lvl, purpose, hybrid=False):
    return AlgorithmProfile(name=name, family=family, primitive=prim, classical_status=CS.RECOMMENDED,
                            quantum=QC.POST_QUANTUM, nist_quantum_level=lvl,
                            classical_bits={1: 128, 2: 128, 3: 192, 4: 192, 5: 256}.get(lvl), oid=OIDS.get(name),
                            purpose_hint=purpose,
                            notes="Hybrid classical + post-quantum key establishment." if hybrid else "")


def unknown_profile(raw: str | None) -> AlgorithmProfile:
    return AlgorithmProfile(name=(raw or "unknown")[:120], family="unknown", primitive="unknown",
                            classical_status=CS.UNKNOWN, quantum=QC.UNKNOWN, recognized=False,
                            notes="Algorithm name not recognised by the knowledge base.")


def identify(raw: str | None, *, key_size: int | None = None, curve: str | None = None,
             purpose: CryptoPurpose = CryptoPurpose.UNKNOWN) -> AlgorithmProfile:
    """Identify an algorithm string. Observed ``key_size``/``curve`` override values parsed from names."""
    if raw is None or not str(raw).strip():
        return unknown_profile(None)
    s = str(raw).strip()
    u = s.upper().replace("_", "-")
    flat = re.sub(r"[-_ ]", "", u)

    # ---- post-quantum & hybrids ------------------------------------------------
    if any(t in flat for t in ("X25519MLKEM768", "X25519KYBER768", "MLKEM768X25519", "SECP256R1MLKEM768",
                               "SECP384R1MLKEM1024", "SNTRUP761X25519")):
        nm = "sntrup761x25519" if "SNTRUP" in flat else ("SecP256r1MLKEM768" if "SECP256R1" in flat else
                                                         "SecP384r1MLKEM1024" if "SECP384R1" in flat else
                                                         "X25519MLKEM768")
        return _pq(nm, "Hybrid-PQ", "kem", 3, CryptoPurpose.KEY_EXCHANGE, hybrid=True)
    m = re.search(r"(MLKEM|KYBER)(512|768|1024)", flat)
    if m:
        p = m.group(2)
        return _pq(f"ML-KEM-{p}", "ML-KEM", "kem", {"512": 1, "768": 3, "1024": 5}[p], CryptoPurpose.KEY_EXCHANGE)
    m = re.search(r"(MLDSA|DILITHIUM)(44|65|87|2|3|5)", flat)
    if m:
        p = {"2": "44", "3": "65", "5": "87"}.get(m.group(2), m.group(2))
        return _pq(f"ML-DSA-{p}", "ML-DSA", "signature", {"44": 2, "65": 3, "87": 5}[p], CryptoPurpose.SIGNATURE)
    if "SLHDSA" in flat or "SPHINCS" in flat:
        return _pq("SLH-DSA", "SLH-DSA", "signature", 1, CryptoPurpose.SIGNATURE)
    if "FNDSA" in flat or "FALCON" in flat:
        return _pq("FN-DSA", "FN-DSA", "signature", 1, CryptoPurpose.SIGNATURE)
    if flat in ("MLKEM",):
        return _pq("ML-KEM", "ML-KEM", "kem", None, CryptoPurpose.KEY_EXCHANGE)  # type: ignore[arg-type]
    if flat in ("MLDSA",):
        return _pq("ML-DSA", "ML-DSA", "signature", None, CryptoPurpose.SIGNATURE)  # type: ignore[arg-type]

    # ---- JWT algorithm identifiers ---------------------------------------------
    if re.fullmatch(r"(HS|RS|ES|PS)(256|384|512)", u) or u in ("NONE", "EDDSA"):
        return jwt_profile(u)
    jm = re.fullmatch(r"JWT[-_ ]?((?:HS|RS|ES|PS)(?:256|384|512)|NONE|EDDSA)", u)
    if jm:
        return jwt_profile(jm.group(1))

    # ---- SSH algorithm names -----------------------------------------------------
    ssh = _ssh_profile(s.lower())
    if ssh is not None:
        return ssh

    # ---- signature combos: SHA256withRSA, sha256WithRSAEncryption, ecdsa-with-SHA256, RSA-SHA256
    sig = _signature_combo(u)
    if sig is not None:
        return sig

    # ---- public key ---------------------------------------------------------------
    if flat.startswith("RSASSAPSS") or flat in ("RSAPSS",):
        p = rsa_profile(key_size, CryptoPurpose.SIGNATURE)
        return replace(p, name="RSASSA-PSS" if not key_size else f"RSASSA-PSS-{key_size}", oid=OIDS["RSASSA-PSS"])
    m = re.match(r"^(?:SSH-)?RSA(?:[-/ ]?(\d{3,5}))?(?:$|[-/])", u)
    if m or flat.startswith("RSA"):
        size = key_size or (int(m.group(1)) if m and m.group(1) else None)
        p = rsa_profile(size, purpose)
        if "OAEP" in u:
            p = replace(p, notes=(p.notes + " OAEP padding.").strip())
        return p
    if flat in ("DSA", "SSHDSS") or flat.startswith("DSA"):
        size = key_size or _first_int(u)
        return AlgorithmProfile(name="DSA" if not size else f"DSA-{size}", family="DSA", primitive="signature",
                                classical_status=CS.DEPRECATED, quantum=QC.QUANTUM_VULNERABLE, key_size=size,
                                nist_quantum_level=0, classical_bits=rsa_classical_bits(size), oid=OIDS["DSA"],
                                purpose_hint=CryptoPurpose.SIGNATURE,
                                notes="FIPS 186-5 no longer approves DSA for signature generation.")
    if u.replace("-", "") in {k.replace("-", "") for k in CURVE_ALIASES} and flat not in (
            "X25519", "X448", "ED25519", "ED448", "CURVE25519"):
        return ec_profile(u, "ECDSA")   # bare curve name, e.g. "secp256r1" / "prime256v1"
    if flat.startswith(("ED25519",)):
        return ec_profile("Ed25519", "EdDSA")
    if flat.startswith("ED448"):
        return ec_profile("Ed448", "EdDSA")
    if flat.startswith(("X25519", "CURVE25519")):
        return ec_profile("X25519", "ECDH")
    if flat.startswith("X448"):
        return ec_profile("X448", "ECDH")
    if flat.startswith(("ECDHE", "ECDH")):
        return ec_profile(curve or _curve_in(u), "ECDH")
    if flat.startswith(("ECDSA", "ECC", "ECNIST", "ECSECG")) or flat in ("EC", "ECHSM", "ECKEY"):
        return ec_profile(curve or _curve_in(u), "ECDSA")
    if flat.startswith(("DHE", "FFDHE", "FFDH", "DIFFIEHELLMAN")) or flat in ("DH", "EDH"):
        size = key_size or _first_int(u, minimum=512)
        return dh_profile(size)

    # ---- symmetric -------------------------------------------------------------------
    if flat.startswith(("AES", "RIJNDAEL")):
        size = key_size or _first_int(u, choices=(128, 192, 256))
        mode = next((md for md in _MODES if re.search(rf"(?<![A-Z]){md}(?![A-Z])", u)), None)
        if mode is None and ("GCMSIV" in flat):
            mode = "GCM-SIV"
        return aes_profile(size, mode)
    if "CHACHA20" in flat or "XCHACHA20" in flat:
        return _sym("ChaCha20-Poly1305" if "POLY" in flat or "CHACHA20POLY" in flat else "ChaCha20", "ChaCha20",
                    CS.RECOMMENDED, 256, 256, prim="ae" if "POLY" in flat else "stream-cipher", lvl=5)
    if re.match(r"^(3DES|DESEDE|TRIPLEDES|DES-?EDE3?|TDEA|DESCBC3|TDES)", flat) or "DES-CBC3" in u or "DES-EDE3" in u:
        return _sym("3DES", "3DES", CS.DEPRECATED, 168, 112,
                    notes="64-bit block (Sweet32); disallowed for encryption after 2023 (SP 800-131A Rev2).")
    if re.match(r"^DES($|[-/ ]|CBC|ECB)", u) or flat in ("DES", "DESCBC"):
        return _sym("DES", "DES", CS.BROKEN, 56, 56, notes="56-bit key is exhaustively searchable.")
    if flat.startswith(("RC4", "ARC4", "ARCFOUR")):
        return _sym("RC4", "RC4", CS.BROKEN, None, None, prim="stream-cipher",
                    notes="Keystream biases; prohibited in TLS by RFC 7465.")
    if flat.startswith("RC2"):
        return _sym("RC2", "RC2", CS.BROKEN, None, None)
    if flat.startswith("BLOWFISH") or flat in ("BF", "BFCBC", "BFECB"):
        return _sym("Blowfish", "Blowfish", CS.DEPRECATED, None, None, notes="64-bit block size (Sweet32).")
    if flat.startswith(("IDEA", "CAST5", "CAST128")):
        return _sym(flat[:5] if flat.startswith("CAST") else "IDEA", "legacy-block", CS.DEPRECATED, 128, None,
                    notes="64-bit block size.")
    if flat.startswith(("CAMELLIA", "SEED", "ARIA", "SM4")):
        fam = re.match(r"[A-Z]+", flat).group(0)
        return _sym(fam.title(), fam.title(), CS.ACCEPTABLE, _first_int(u, choices=(128, 192, 256)), None)
    if flat in ("NULL", "ENULL", "NONE-CIPHER"):
        return _sym("NULL", "NULL", CS.BROKEN, None, 0, notes="No encryption.")

    # ---- MACs / KDF / password hashing -------------------------------------------
    if flat.startswith("HMAC") or flat.startswith("HMACSHA") or u.startswith("HMAC"):
        inner_raw = re.sub(r"^HMAC[-_ ]?", "", u) or "SHA-256"
        inner = hash_profile(inner_raw) or hash_profile(inner_raw.replace("-", ""))
        if inner is None:
            return AlgorithmProfile(name=f"HMAC-{inner_raw}", family="HMAC", primitive="mac",
                                    classical_status=CS.UNKNOWN, quantum=QC.CLASSICAL, recognized=True,
                                    purpose_hint=CryptoPurpose.MAC)
        status = {"MD5": CS.DEPRECATED, "SHA-1": CS.LEGACY}.get(inner.name, CS.RECOMMENDED
                                                                if inner.classical_status == CS.RECOMMENDED
                                                                else inner.classical_status)
        if inner.name in ("MD4", "MD2"):
            status = CS.BROKEN
        return AlgorithmProfile(name=f"HMAC-{inner.name}", family="HMAC", primitive="mac",
                                classical_status=status, quantum=QC.CLASSICAL, hash=inner.name,
                                nist_quantum_level=inner.nist_quantum_level, classical_bits=None,
                                purpose_hint=CryptoPurpose.MAC,
                                notes="HMAC security does not rely on collision resistance." if inner.name in (
                                    "SHA-1", "MD5") else "")
    if flat.startswith(("UMAC", "POLY1305", "CMAC", "GMAC")):
        return AlgorithmProfile(name=s.split("@")[0].upper(), family="MAC", primitive="mac",
                                classical_status=CS.ACCEPTABLE, quantum=QC.CLASSICAL, purpose_hint=CryptoPurpose.MAC)
    if flat.startswith(("PBKDF2", "PBEWITHHMAC")):
        return AlgorithmProfile(name="PBKDF2", family="PBKDF2", primitive="kdf", classical_status=CS.ACCEPTABLE,
                                quantum=QC.CLASSICAL, purpose_hint=CryptoPurpose.KEY_DERIVATION)
    if flat.startswith("PBEWITHMD5") or flat.startswith("PBEWITHSHA1ANDDES"):
        return AlgorithmProfile(name=s, family="PBE", primitive="kdf", classical_status=CS.BROKEN,
                                quantum=QC.CLASSICAL, purpose_hint=CryptoPurpose.KEY_DERIVATION,
                                notes="Legacy PBES1 scheme with weak hash/cipher.")
    for fam in ("ARGON2", "SCRYPT", "BCRYPT", "HKDF", "YESCRYPT"):
        if flat.startswith(fam):
            prim = "kdf"
            purpose_k = CryptoPurpose.KEY_DERIVATION if fam == "HKDF" else CryptoPurpose.PASSWORD_HASHING
            return AlgorithmProfile(name=fam.title() if fam != "HKDF" else "HKDF", family=fam, primitive=prim,
                                    classical_status=CS.RECOMMENDED, quantum=QC.CLASSICAL, purpose_hint=purpose_k)

    # ---- hashes --------------------------------------------------------------------------
    h = hash_profile(u, purpose) or hash_profile(flat, purpose)
    if h is not None:
        return h
    return unknown_profile(s)


def _first_int(u: str, minimum: int = 0, choices: tuple[int, ...] | None = None) -> int | None:
    for m in re.finditer(r"(\d{3,5})", u):
        v = int(m.group(1))
        if choices and v not in choices:
            continue
        if v >= minimum:
            return v
    return None


def _curve_in(u: str) -> str | None:
    m = re.search(r"(SECP\d{3}[RK]1|PRIME\d{3}V1|NISTP\d{3}|P-?\d{3}K?|BRAINPOOLP\d{3}R1)", u.replace("_", "-"))
    return normalize_curve(m.group(1)) if m else None


def _signature_combo(u: str) -> AlgorithmProfile | None:
    s = u.replace("-", "").replace(" ", "")
    m = re.match(r"^(MD5|MD2|SHA(?:1|224|256|384|512|3256|3384|3512)?)WITH(RSA(?:ENCRYPTION|ANDMGF1|PSS)?|ECDSA|DSA)$", s)
    if not m:
        m2 = re.match(r"^ECDSAWITH(SHA(?:1|224|256|384|512))$", s)
        if m2:
            m = None
            hname, kind = m2.group(1), "ECDSA"
        else:
            m3 = re.match(r"^(RSA|ECDSA|DSA)(?:WITH)?(SHA(?:1|224|256|384|512)|MD5)$", s)
            if not m3:
                return None
            kind, hname = m3.group(1), m3.group(2)
    if m:
        hname, kind = m.group(1), m.group(2)
    kind = "RSA" if kind.startswith("RSA") else kind
    if hname == "SHA":
        hname = "SHA1"
    hkey = _hash_key(hname.replace("SHA3", "SHA3-")) or _hash_key(hname)
    hp = hash_profile(hkey or hname, CryptoPurpose.SIGNATURE)
    hash_name = hp.name if hp else hname
    canonical = f"{hash_name.replace('-', '')}with{kind}"
    if kind == "RSA":
        base = rsa_profile(None, CryptoPurpose.SIGNATURE)
    elif kind == "ECDSA":
        base = ec_profile(None, "ECDSA")
    else:
        base = identify("DSA")
    status = hp.classical_status if hp and hp.classical_status in (CS.BROKEN, CS.DEPRECATED) else (
        CS.DEPRECATED if kind == "DSA" else CS.UNKNOWN if kind == "RSA" else CS.RECOMMENDED)
    return replace(base, name=canonical, primitive="signature", hash=hash_name, classical_status=status,
                   key_size=None, curve=None, oid=OIDS.get(canonical), purpose_hint=CryptoPurpose.SIGNATURE,
                   notes=(hp.notes if hp and hp.classical_status == CS.BROKEN else
                          "Key size is assessed on the associated public key." if kind == "RSA" else ""))


def jwt_profile(alg: str) -> AlgorithmProfile:
    a = alg.upper()
    if a == "NONE":
        return AlgorithmProfile(name="JWT-none", family="none", primitive="signature", classical_status=CS.BROKEN,
                                quantum=QC.CLASSICAL, purpose_hint=CryptoPurpose.AUTHENTICATION,
                                notes="Unsigned JWT: integrity is not protected.")
    if a == "EDDSA":
        return replace(ec_profile("Ed25519", "EdDSA"), name="JWT-EdDSA")
    bits = a[2:]
    h = f"SHA-{bits}"
    if a.startswith("HS"):
        p = identify(f"HMAC-{h}")
    elif a.startswith("RS"):
        p = replace(rsa_profile(None, CryptoPurpose.SIGNATURE), hash=h)
    elif a.startswith("PS"):
        p = replace(rsa_profile(None, CryptoPurpose.SIGNATURE), hash=h, notes="RSASSA-PSS")
    else:
        p = ec_profile({"256": "P-256", "384": "P-384", "512": "P-521"}[bits], "ECDSA")
        p = replace(p, hash=h)
    return replace(p, name=f"JWT-{a}", purpose_hint=CryptoPurpose.AUTHENTICATION
                   if a.startswith("HS") else CryptoPurpose.SIGNATURE)


_SSH_TABLE = {
    "curve25519-sha256": lambda: ec_profile("X25519", "ECDH"),
    "curve25519-sha256@libssh.org": lambda: ec_profile("X25519", "ECDH"),
    "diffie-hellman-group1-sha1": lambda: replace(dh_profile(1024), name="diffie-hellman-group1-sha1", hash="SHA-1"),
    "diffie-hellman-group14-sha1": lambda: replace(dh_profile(2048), name="diffie-hellman-group14-sha1", hash="SHA-1"),
    "diffie-hellman-group14-sha256": lambda: replace(dh_profile(2048), name="diffie-hellman-group14-sha256",
                                                     hash="SHA-256"),
    "diffie-hellman-group16-sha512": lambda: replace(dh_profile(4096), name="diffie-hellman-group16-sha512",
                                                     hash="SHA-512"),
    "diffie-hellman-group18-sha512": lambda: replace(dh_profile(8192), name="diffie-hellman-group18-sha512",
                                                     hash="SHA-512"),
    "diffie-hellman-group-exchange-sha1": lambda: replace(dh_profile(None), name="diffie-hellman-group-exchange-sha1",
                                                          hash="SHA-1"),
    "diffie-hellman-group-exchange-sha256": lambda: replace(dh_profile(None),
                                                            name="diffie-hellman-group-exchange-sha256",
                                                            hash="SHA-256"),
    "ssh-rsa": lambda: replace(identify("SHA1withRSA"), name="ssh-rsa", classical_status=CS.DEPRECATED,
                               notes="RSA signatures with SHA-1; disabled by default since OpenSSH 8.8."),
    "rsa-sha2-256": lambda: replace(identify("SHA256withRSA"), name="rsa-sha2-256"),
    "rsa-sha2-512": lambda: replace(identify("SHA512withRSA"), name="rsa-sha2-512"),
    "ssh-dss": lambda: replace(identify("DSA"), name="ssh-dss"),
    "ssh-ed25519": lambda: ec_profile("Ed25519", "EdDSA"),
    "ssh-ed448": lambda: ec_profile("Ed448", "EdDSA"),
    "3des-cbc": lambda: identify("3DES"),
    "arcfour": lambda: identify("RC4"), "arcfour128": lambda: identify("RC4"), "arcfour256": lambda: identify("RC4"),
    "blowfish-cbc": lambda: identify("Blowfish"), "cast128-cbc": lambda: identify("CAST5"),
    "chacha20-poly1305@openssh.com": lambda: identify("ChaCha20-Poly1305"),
    "hmac-sha1": lambda: identify("HMAC-SHA-1"), "hmac-sha1-96": lambda: identify("HMAC-SHA-1"),
    "hmac-md5": lambda: identify("HMACMD5"), "hmac-md5-96": lambda: identify("HMACMD5"),
    "hmac-sha2-256": lambda: identify("HMAC-SHA-256"), "hmac-sha2-512": lambda: identify("HMAC-SHA-512"),
    "umac-64@openssh.com": lambda: identify("UMAC-64"), "umac-128@openssh.com": lambda: identify("UMAC-128"),
    "none": lambda: identify("NULL"),
}


def _ssh_profile(lower: str) -> AlgorithmProfile | None:
    name = lower.replace("-etm@openssh.com", "").strip()
    if name in _SSH_TABLE:
        p = _SSH_TABLE[name]()
        return replace(p, name=name if name.startswith(("diffie", "ssh-", "rsa-sha2")) else p.name)
    if lower in _SSH_TABLE:
        return _SSH_TABLE[lower]()
    m = re.fullmatch(r"ecdh-sha2-(nistp\d{3})", name)
    if m:
        return ec_profile(m.group(1), "ECDH")
    m = re.fullmatch(r"ecdsa-sha2-(nistp\d{3})", name)
    if m:
        return ec_profile(m.group(1), "ECDSA")
    m = re.fullmatch(r"aes(128|192|256)-(ctr|cbc|gcm)(@openssh\.com)?", name)
    if m:
        return aes_profile(int(m.group(1)), m.group(2))
    if name.startswith(("ext-info-", "kex-strict-")):
        return AlgorithmProfile(name=name, family="ssh-extension", primitive="other",
                                classical_status=CS.NOT_APPLICABLE, quantum=QC.CLASSICAL)
    return None


# ------------------------------------------------------------------ protocols --
_PROTO_ORDER = ["SSL2.0", "SSL3.0", "TLS1.0", "TLS1.1", "TLS1.2", "TLS1.3"]


def normalize_tls_version(raw: str | None) -> str | None:
    """'TLSv1' -> 'TLS1.0', 'TLS1_2' -> 'TLS1.2', '1.3' -> 'TLS1.3', 'TLSv1.2_2021' -> 'TLS1.2'."""
    if raw is None:
        return None
    u = str(raw).strip().upper().replace("_", ".").replace(" ", "")
    m = re.match(r"^(SSL|TLS)?V?(\d)(?:\.(\d))?", u)
    if not m:
        return None
    proto = m.group(1) or "TLS"
    major, minor = m.group(2), m.group(3)
    if proto == "SSL":
        return f"SSL{major}.0"
    if major == "1":
        return f"TLS1.{minor or '0'}"
    if major in ("2", "3") and not m.group(1):  # "SSLv3" without prefix is rare; bare "3" ambiguous
        return None
    return None


def tls_version_status(version: str | None) -> CS:
    v = normalize_tls_version(version) if version and not version.startswith(("TLS1.", "SSL")) else version
    return {"SSL2.0": CS.BROKEN, "SSL3.0": CS.BROKEN, "TLS1.0": CS.DEPRECATED, "TLS1.1": CS.DEPRECATED,
            "TLS1.2": CS.ACCEPTABLE, "TLS1.3": CS.RECOMMENDED}.get(v or "", CS.UNKNOWN)


def tls_versions_at_or_above(minimum: str) -> list[str]:
    v = normalize_tls_version(minimum)
    if v not in _PROTO_ORDER:
        return []
    return _PROTO_ORDER[_PROTO_ORDER.index(v):]


# --------------------------------------------------------------- cipher suites --
@dataclass(frozen=True)
class CipherSuiteInfo:
    name: str
    key_exchange: str | None      # ECDHE | DHE | RSA | ECDH | DH | PSK | TLS13 | ANON
    authentication: str | None    # RSA | ECDSA | DSS | ANON | PSK | None (TLS1.3)
    cipher: str | None            # canonical bulk cipher (AES-128-GCM, 3DES, RC4, NULL…)
    mac: str | None
    forward_secrecy: bool | None
    flags: tuple[str, ...]        # null_cipher, export, anonymous, rc4, des, 3des, md5_mac, cbc


def parse_cipher_suite(name: str) -> CipherSuiteInfo:
    raw = name.strip()
    n = raw.upper().replace("_", "-")
    flags: list[str] = []
    if n.startswith("TLS-") and "-WITH-" not in n and re.match(r"TLS-(AES|CHACHA20)", n):
        cipher = "ChaCha20-Poly1305" if "CHACHA20" in n else (
            "AES-256-GCM" if "256-GCM" in n else "AES-128-CCM" if "CCM" in n else "AES-128-GCM")
        return CipherSuiteInfo(raw, "TLS13", None, cipher, None, True, ())
    body = n[4:] if n.startswith(("TLS-", "SSL-")) else n
    if "-WITH-" in body:
        kx_auth, _, rest = body.partition("-WITH-")
    else:  # OpenSSL style e.g. ECDHE-RSA-AES128-GCM-SHA256, AES128-SHA, DES-CBC3-SHA
        m = re.match(r"^((?:EXP1024-|EXP-)?(?:ECDHE|EECDH|ECDH|DHE|EDH|DH|ADH|AECDH|PSK|RSA|SRP)?"
                     r"(?:-(?:RSA|ECDSA|DSS|PSK|ANON))?)-?(.*)$", body)
        kx_auth, rest = (m.group(1), m.group(2)) if m else ("", body)
        if not kx_auth:
            kx_auth = "RSA"   # OpenSSL suites without a kx prefix use static RSA key exchange
    if "EXP" in kx_auth or "EXPORT" in body:
        flags.append("export")
    parts = [p for p in kx_auth.replace("EXP1024-", "").replace("EXP-", "").replace("EXPORT", "").split("-") if p]
    kx = parts[0] if parts else ("RSA" if "export" in flags else None)  # EXP-RC4-MD5 = RSA export
    kx = {"EECDH": "ECDHE", "EDH": "DHE", "ADH": "DH", "AECDH": "ECDH"}.get(kx or "", kx)
    auth = parts[1] if len(parts) > 1 else ("RSA" if kx == "RSA" else None)
    if "ANON" in kx_auth or kx_auth.startswith(("ADH", "AECDH")):
        flags.append("anonymous")
        auth = "ANON"
    if kx in ("ECDH", "DH") and auth is None and "anonymous" not in flags:
        auth = None
    rest_flat = rest.replace("-", "")
    if "NULL" in rest_flat or rest_flat.startswith("NULL"):
        cipher = "NULL"
        flags.append("null_cipher")
    elif "CHACHA20" in rest_flat:
        cipher = "ChaCha20-Poly1305"
    elif "AES" in rest_flat:
        sm = re.search(r"AES(128|192|256)", rest_flat)
        size = sm.group(1) if sm else "128"
        mode = "GCM" if "GCM" in rest_flat else "CCM" if "CCM" in rest_flat else "CBC"
        cipher = f"AES-{size}-{mode}"
        if mode == "CBC":
            flags.append("cbc")
    elif "3DES" in rest_flat or "DESCBC3" in rest_flat or "DESEDE" in rest_flat:
        cipher = "3DES"
        flags.append("3des")
    elif "RC4" in rest_flat:
        cipher = "RC4"
        flags.append("rc4")
    elif "DES" in rest_flat:
        cipher = "DES"
        flags.append("des")
    elif "RC2" in rest_flat:
        cipher = "RC2"
        flags.append("des")
    elif "CAMELLIA" in rest_flat:
        cipher = "Camellia-256" if "256" in rest_flat else "Camellia-128"
    elif "ARIA" in rest_flat:
        cipher = "ARIA"
    elif "SEED" in rest_flat:
        cipher = "SEED"
    elif "IDEA" in rest_flat:
        cipher = "IDEA"
    else:
        cipher = None
    mac = None
    if rest_flat.endswith("SHA384"):
        mac = "SHA-384"
    elif rest_flat.endswith("SHA256"):
        mac = "SHA-256"
    elif rest_flat.endswith("SHA") or rest_flat.endswith("SHA1"):
        mac = "SHA-1"
    elif rest_flat.endswith("MD5"):
        mac = "MD5"
        flags.append("md5_mac")
    fs = True if kx in ("ECDHE", "DHE") else False if kx in ("RSA", "ECDH", "DH", "PSK") else None
    return CipherSuiteInfo(raw, kx, auth, cipher, mac, fs, tuple(dict.fromkeys(flags)))


def describe_suites(suites: list[str]) -> dict[str, list[str]]:
    """Group suites by risk flag for findings."""
    out: dict[str, list[str]] = {}
    for s in suites:
        info = parse_cipher_suite(s)
        for f in info.flags:
            out.setdefault(f, []).append(s)
        if info.forward_secrecy is False and "null_cipher" not in info.flags:
            out.setdefault("no_forward_secrecy", []).append(s)
    return out
