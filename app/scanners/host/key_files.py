"""Private-key *file* classification without loading or retaining private key material.

Only public structural information is extracted:
  * PEM label / encryption header (``Proc-Type: 4,ENCRYPTED``, ``ENCRYPTED PRIVATE KEY``)
  * PKCS#8 AlgorithmIdentifier OID (+ EC named-curve OID)
  * RSA modulus *length* (the modulus is public) — private exponent/primes are skipped, never decoded
  * OpenSSH: the unencrypted public-key blob and the cipher name
No key object is constructed and no secret component is ever copied out of the input buffer.
"""
from __future__ import annotations

import base64
import re
import struct
from typing import Any

from cryptography.hazmat.primitives.serialization import load_ssh_public_key

from app.scanners.common import public_key_info

OID_NAMES = {
    "1.2.840.113549.1.1.1": "RSA", "1.2.840.10045.2.1": "EC", "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448",
    "1.3.101.110": "X25519", "1.3.101.111": "X448", "1.2.840.10040.4.1": "DSA", "1.2.840.113549.1.3.1": "DH",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
    "2.16.840.1.101.3.4.3.19": "ML-DSA-87", "2.16.840.1.101.3.4.4.1": "ML-KEM-512",
    "2.16.840.1.101.3.4.4.2": "ML-KEM-768", "2.16.840.1.101.3.4.4.3": "ML-KEM-1024",
}
CURVE_OIDS = {"1.2.840.10045.3.1.7": "P-256", "1.3.132.0.34": "P-384", "1.3.132.0.35": "P-521",
              "1.3.132.0.10": "secp256k1", "1.2.840.10045.3.1.1": "P-192", "1.3.132.0.33": "P-224"}

PEM_BLOCK = re.compile(rb"-----BEGIN ([A-Z0-9 ]*)PRIVATE KEY-----(.*?)-----END", re.S)


def _tlv(data: bytes, off: int) -> tuple[int, int, int]:
    """Return (tag, value_start, value_end)."""
    tag = data[off]
    ln = data[off + 1]
    off += 2
    if ln & 0x80:
        n = ln & 0x7F
        if n == 0 or n > 4:
            raise ValueError("unsupported DER length")
        ln = int.from_bytes(data[off:off + n], "big")
        off += n
    if off + ln > len(data):
        raise ValueError("truncated DER")
    return tag, off, off + ln


def _oid(value: bytes) -> str:
    first = value[0]
    parts = [first // 40, first % 40]
    acc = 0
    for b in value[1:]:
        acc = (acc << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(acc)
            acc = 0
    return ".".join(map(str, parts))


def _int_bits(value: bytes) -> int:
    v = value.lstrip(b"\x00")
    return (len(v) - 1) * 8 + v[0].bit_length() if v else 0


def _pkcs1_modulus_bits(der: bytes) -> int | None:
    # RSAPrivateKey ::= SEQUENCE { version INTEGER, modulus INTEGER, ... }  (stop after modulus)
    tag, s, _ = _tlv(der, 0)
    if tag != 0x30:
        return None
    t, vs, ve = _tlv(der, s)          # version
    t, ms, me = _tlv(der, ve)         # modulus
    return _int_bits(der[ms:me]) if t == 0x02 else None


def _pkcs8_info(der: bytes) -> dict[str, Any]:
    tag, s, _ = _tlv(der, 0)
    t, vs, ve = _tlv(der, s)                      # version
    t, as_, ae = _tlv(der, ve)                    # AlgorithmIdentifier SEQUENCE
    t2, os_, oe = _tlv(der, as_)
    oid = _oid(der[os_:oe])
    info: dict[str, Any] = {"family": OID_NAMES.get(oid, f"OID {oid}")}
    if oe < ae:
        pt, ps, pe = _tlv(der, oe)
        if pt == 0x06:
            info["curve"] = CURVE_OIDS.get(_oid(der[ps:pe]))
    if info["family"] == "RSA":
        pt, ps, pe = _tlv(der, ae)                # privateKey OCTET STRING -> RSAPrivateKey
        try:
            info["key_size"] = _pkcs1_modulus_bits(der[ps:pe])
        except (ValueError, IndexError):
            pass
    return info


def _ec_curve(der: bytes) -> str | None:
    # ECPrivateKey ::= SEQUENCE { version, privateKey OCTET STRING, [0] parameters, [1] publicKey }
    tag, s, end = _tlv(der, 0)
    t, vs, ve = _tlv(der, s)
    t, ps, pe = _tlv(der, ve)                     # skip private octets without decoding
    off = pe
    while off < end:
        t, cs, ce = _tlv(der, off)
        if t == 0xA0:
            it, i_s, i_e = _tlv(der, cs)
            if it == 0x06:
                return CURVE_OIDS.get(_oid(der[i_s:i_e]))
        off = ce
    return None


def _openssh(body: bytes) -> dict[str, Any]:
    raw = base64.b64decode(b"".join(body.split()))
    if not raw.startswith(b"openssh-key-v1\x00"):
        return {}
    off = len(b"openssh-key-v1\x00")

    def string(o):
        ln = struct.unpack(">I", raw[o:o + 4])[0]
        return raw[o + 4:o + 4 + ln], o + 4 + ln

    cipher, off = string(off)
    _kdf, off = string(off)
    _kdfopts, off = string(off)
    nkeys = struct.unpack(">I", raw[off:off + 4])[0]
    off += 4
    info: dict[str, Any] = {"protection": "unencrypted" if cipher == b"none" else "encrypted",
                            "format": "openssh"}
    if nkeys >= 1:
        pub, off = string(off)                    # public key blob (unencrypted by design)
        ktype, _ = struct.unpack(">I", pub[:4])[0], None
        tname = pub[4:4 + ktype].decode(errors="ignore")
        try:
            key = load_ssh_public_key(tname.encode() + b" " + base64.b64encode(pub))
            fam, size, curve = public_key_info(key)
            info.update(family=fam, key_size=size, curve=curve)
        except Exception:  # noqa: BLE001
            info["family"] = tname
    return info


def classify_private_key_file(data: bytes) -> list[dict[str, Any]]:
    """Return one dict per private-key PEM block found in ``data``."""
    out = []
    for m in PEM_BLOCK.finditer(data):
        label = m.group(1).decode(errors="ignore").strip()
        body = m.group(2)
        info: dict[str, Any] = {"pem_label": f"{label} PRIVATE KEY".strip(), "protection": "unencrypted"}
        try:
            if label == "OPENSSH":
                info.update(_openssh(body))
            elif label == "ENCRYPTED":
                info.update(protection="encrypted", format="pkcs8")
            else:
                headers, _, b64 = body.partition(b"\n\n") if b"Proc-Type:" in body else (b"", b"", body)
                if b"ENCRYPTED" in headers:
                    info.update(protection="encrypted", format="pkcs1-legacy",
                                family={"RSA": "RSA", "EC": "EC", "DSA": "DSA"}.get(label))
                else:
                    der = base64.b64decode(b"".join(b64.split()))
                    if label == "":
                        info.update(_pkcs8_info(der), format="pkcs8")
                    elif label == "RSA":
                        info.update(family="RSA", key_size=_pkcs1_modulus_bits(der), format="pkcs1")
                    elif label == "EC":
                        info.update(family="EC", curve=_ec_curve(der), format="sec1")
                    elif label == "DSA":
                        info.update(family="DSA", format="dsa")
        except (ValueError, IndexError, struct.error, base64.binascii.Error):  # type: ignore[attr-defined]
            info.setdefault("family", None)
        out.append(info)
    return out
