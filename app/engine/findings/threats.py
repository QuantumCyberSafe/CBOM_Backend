"""Attack / threat-scenario registry (CONFIDENTIAL — server-side only).

Each mapping is technically justified and phrased as a *possible* scenario; no mapping claims that an
attack occurred. When no specific attack applies, ``NOT_DIRECTLY_APPLICABLE`` is used and the risk is
explained without inventing an attack.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from app.schemas.finding import Reference

NOT_DIRECTLY_APPLICABLE = "Not directly applicable"

R = Reference
NIST_131A = R(title="NIST SP 800-131A Rev. 2 — Transitioning the Use of Cryptographic Algorithms and Key Lengths",
              url="https://csrc.nist.gov/pubs/sp/800/131/a/r2/final")
NIST_57 = R(title="NIST SP 800-57 Part 1 Rev. 5 — Recommendation for Key Management",
            url="https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final")
NIST_52 = R(title="NIST SP 800-52 Rev. 2 — Guidelines for TLS Implementations",
            url="https://csrc.nist.gov/pubs/sp/800/52/r2/final")
NIST_IR_8547 = R(title="NIST IR 8547 (Initial Public Draft) — Transition to Post-Quantum Cryptography Standards",
                 url="https://csrc.nist.gov/pubs/ir/8547/ipd")
FIPS_203 = R(title="FIPS 203 — Module-Lattice-Based Key-Encapsulation Mechanism Standard",
             url="https://csrc.nist.gov/pubs/fips/203/final")
FIPS_204 = R(title="FIPS 204 — Module-Lattice-Based Digital Signature Standard",
             url="https://csrc.nist.gov/pubs/fips/204/final")
FIPS_186_5 = R(title="FIPS 186-5 — Digital Signature Standard (DSA removed for signature generation)",
               url="https://csrc.nist.gov/pubs/fips/186-5/final")
RFC_8996 = R(title="RFC 8996 — Deprecating TLS 1.0 and TLS 1.1", url="https://www.rfc-editor.org/rfc/rfc8996")
RFC_7568 = R(title="RFC 7568 — Deprecating Secure Sockets Layer Version 3.0",
             url="https://www.rfc-editor.org/rfc/rfc7568")
RFC_7465 = R(title="RFC 7465 — Prohibiting RC4 Cipher Suites", url="https://www.rfc-editor.org/rfc/rfc7465")
RFC_7457 = R(title="RFC 7457 — Summarizing Known Attacks on TLS and DTLS",
             url="https://www.rfc-editor.org/rfc/rfc7457")
RFC_5280 = R(title="RFC 5280 — Internet X.509 PKI Certificate and CRL Profile",
             url="https://www.rfc-editor.org/rfc/rfc5280")
RFC_8725 = R(title="RFC 8725 — JSON Web Token Best Current Practices", url="https://www.rfc-editor.org/rfc/rfc8725")
RFC_9142 = R(title="RFC 9142 — Key Exchange Method Updates and Recommendations for SSH",
             url="https://www.rfc-editor.org/rfc/rfc9142")
SHATTERED = R(title="SHA-1 is a Shambles — chosen-prefix collision (Leurent & Peyrin, 2020)",
              url="https://sha-mbles.github.io/")
LOGJAM = R(title="Imperfect Forward Secrecy: How Diffie-Hellman Fails in Practice (Logjam)",
           url="https://weakdh.org/")
SWEET32 = R(title="Sweet32: Birthday attacks on 64-bit block ciphers", url="https://sweet32.info/")
OWASP_PW = R(title="OWASP Password Storage Cheat Sheet",
             url="https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html")


def cwe(n: int) -> Reference:
    return R(title=f"CWE-{n}", url=f"https://cwe.mitre.org/data/definitions/{n}.html")


@dataclass(frozen=True)
class ThreatMapping:
    threat_id: str
    attack_name: str
    threat_scenario: str
    justification: str                      # why this attack applies (internal documentation / tests)
    references: tuple[Reference, ...] = field(default_factory=tuple)


THREATS: dict[str, ThreatMapping] = {t.threat_id: t for t in [
    ThreatMapping("T-FACTORING", "RSA factoring attack",
                  "An adversary with sufficient computing resources may factor an undersized RSA modulus and "
                  "recover the private key, enabling decryption or signature forgery.",
                  "Security of RSA rests on factoring; moduli below 2048 bits are below NIST minimums.",
                  (NIST_131A, NIST_57)),
    ThreatMapping("T-DLOG", "Discrete-logarithm precomputation attack (e.g. Logjam-class)",
                  "An adversary may precompute discrete logarithms for small or common groups and recover "
                  "session keys negotiated with weak finite-field or elliptic-curve parameters.",
                  "DH/EC security rests on the discrete logarithm problem in the chosen group.", (LOGJAM, NIST_57)),
    ThreatMapping("T-DOWNGRADE", "Protocol downgrade / man-in-the-middle",
                  "If the service is reachable by an attacker on the network path, deprecated protocol versions "
                  "may be negotiated and exploited using known protocol weaknesses.",
                  "SSL 3.0/TLS 1.0/1.1 are deprecated because of known attacks (RFC 7457, RFC 8996).",
                  (RFC_8996, RFC_7568, RFC_7457, NIST_52)),
    ThreatMapping("T-CIPHER-DOWNGRADE", "Cryptographic downgrade or traffic interception",
                  "An on-path adversary may influence negotiation toward a weak cipher suite and decrypt or "
                  "tamper with traffic protected by it.",
                  "Weak bulk ciphers / export / anonymous suites have practical attacks.",
                  (RFC_7465, SWEET32, NIST_52)),
    ThreatMapping("T-NO-PFS", "Retrospective decryption after key compromise",
                  "If the server's long-term private key is later compromised, recorded sessions that used "
                  "static RSA key transport could be decrypted.",
                  "Static RSA key exchange provides no forward secrecy.", (NIST_52,)),
    ThreatMapping("T-CERT-EXPIRED", "Certificate validation failure / impersonation risk",
                  "Clients may reject the service, or be configured to ignore validation errors, which "
                  "increases the risk of impersonation and man-in-the-middle attacks.",
                  "An expired certificate is no longer valid under RFC 5280 path validation.", (RFC_5280,)),
    ThreatMapping("T-CERT-TRUST", "Certificate trust abuse / man-in-the-middle",
                  "Clients that accept an untrusted or self-signed certificate cannot distinguish the genuine "
                  "service from an impersonator presenting its own certificate.",
                  "Without a trusted chain, server authentication relies on out-of-band trust.", (RFC_5280,)),
    ThreatMapping("T-NO-CERT-VALIDATION", "Man-in-the-middle via disabled certificate validation",
                  "A network attacker may present any certificate; because the client does not validate it, "
                  "traffic can be intercepted and modified.",
                  "Disabling verification removes TLS server authentication.", (cwe(295),)),
    ThreatMapping("T-COLLISION", "Hash collision attack",
                  "An adversary may construct colliding inputs (e.g. two certificates or documents with the "
                  "same digest) and transfer a signature from one to the other.",
                  "Practical collisions are published for MD5 and SHA-1 (chosen-prefix).", (SHATTERED, NIST_131A)),
    ThreatMapping("T-WEAK-HASH", "Collision or preimage attack depending on use",
                  "Where the weak hash protects integrity or uniqueness, collisions may be exploitable; "
                  "where it is used only for non-security checksums, the practical risk is low.",
                  "MD5/SHA-1 collision resistance is broken; preimage resistance is not practically broken.",
                  (NIST_131A,)),
    ThreatMapping("T-KEY-DISCLOSURE", "Key disclosure / credential compromise",
                  "Anyone with read access to the repository, build artefacts or history may obtain the key "
                  "and use it to decrypt data or impersonate the owner.",
                  "Key material stored outside a key-management system is exposed to everyone with access.",
                  (cwe(321), cwe(798))),
    ThreatMapping("T-KEY-FILE-EXPOSURE", "Private-key theft from host file system",
                  "A local user or process able to read the file may copy the private key and impersonate the "
                  "service or decrypt traffic.",
                  "Unprotected key files rely solely on file-system access control.", (cwe(312), cwe(732))),
    ThreatMapping("T-ROTATION", "Increased exposure following key compromise",
                  "If the key is compromised, the lack of rotation extends the period during which data "
                  "protected by it remains exposed.",
                  "Cryptoperiods limit the amount of data exposed by a single key (SP 800-57 §5.3).",
                  (NIST_57, cwe(324))),
    ThreatMapping("T-DATA-DISCLOSURE", "Data disclosure",
                  "Data stored without encryption may be read by anyone who gains access to the underlying "
                  "storage, backups or snapshots.",
                  "Encryption at rest mitigates storage-layer disclosure.", (cwe(311),)),
    ThreatMapping("T-CLEARTEXT", "Cleartext transmission / interception",
                  "Connections that are not required to use TLS may transmit data and credentials in "
                  "cleartext that an on-path attacker can read or modify.",
                  "Absence of enforced transport encryption.", (cwe(319), NIST_52)),
    ThreatMapping("T-PREDICTABLE-RNG", "Predictable key or nonce exploitation",
                  "Values generated by a non-cryptographic PRNG may be predicted from observed outputs, "
                  "allowing an attacker to guess tokens, keys or nonces.",
                  "General-purpose PRNGs are not designed to be unpredictable.", (cwe(338),)),
    ThreatMapping("T-ECB", "Plaintext pattern disclosure",
                  "Identical plaintext blocks encrypt to identical ciphertext blocks, revealing structure of "
                  "the protected data.", "ECB mode is not semantically secure.", (cwe(327),)),
    ThreatMapping("T-TOKEN-FORGERY", "Token forgery",
                  "An attacker may craft unsigned tokens that are accepted as authentic if the verifier "
                  "honours the 'none' algorithm.", "alg=none disables JWT integrity protection.",
                  (RFC_8725, cwe(347))),
    ThreatMapping("T-PASSWORD-CRACKING", "Offline password cracking",
                  "If password verifiers are disclosed, a fast or unsalted hash allows efficient offline "
                  "guessing of the original passwords.", "Fast hashes give attackers high guess rates.",
                  (OWASP_PW, cwe(916))),
    ThreatMapping("T-KEY-DELETION", "Malicious or accidental key destruction",
                  "A privileged actor (or compromised identity) could permanently delete keys, making data "
                  "encrypted with them unrecoverable.",
                  "Without purge protection, soft-deleted keys can be purged before the retention period.",
                  ()),
    ThreatMapping("T-HNDL", "Harvest-now, decrypt-later (future cryptanalytically relevant quantum computer)",
                  "Traffic or data protected by quantum-vulnerable public-key algorithms could be recorded "
                  "today and decrypted, or signatures forged, if a cryptanalytically relevant quantum computer "
                  "becomes available. This is a planning risk, not a current exploit.",
                  "Shor's algorithm breaks RSA, finite-field DH and elliptic-curve cryptography.",
                  (NIST_IR_8547, FIPS_203, FIPS_204)),
    ThreatMapping("T-SSH-WEAK", "SSH algorithm downgrade / weak key exchange",
                  "An on-path attacker may exploit weak SSH key exchange, host-key or cipher algorithms that "
                  "remain enabled.", "RFC 9142 deprecates SHA-1 and small-group key exchange.", (RFC_9142,)),
    ThreatMapping("T-NA", NOT_DIRECTLY_APPLICABLE,
                  "No specific attack is implied. The finding records a condition that limits assurance or "
                  "requires attention.", "Used for coverage, unknown and inventory observations.", ()),
]}


def get_threat(threat_id: str) -> ThreatMapping:
    return THREATS[threat_id]
