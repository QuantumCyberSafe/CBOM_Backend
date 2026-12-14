"""Static detection rules for cryptography in source code and dependency manifests.

Rules are deliberately specific to cryptographic APIs. Each match becomes an algorithm-usage asset
with ``evidence_status=static_analysis``. Matched source *lines* are stored only after redaction and
truncation; secret literals are never stored.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from app.schemas.enums import CryptoPurpose as P

PY = (".py",)
JAVA = (".java", ".kt", ".scala")
GO = (".go",)
JS = (".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs")
C = (".c", ".cc", ".cpp", ".h", ".hpp")
CS = (".cs", ".vb")
RS = (".rs",)
PHP = (".php",)
RB = (".rb",)
SRC_EXT = set(PY + JAVA + GO + JS + C + CS + RS + PHP + RB)


@dataclass(frozen=True)
class SourceRule:
    id: str
    exts: tuple[str, ...]
    pattern: re.Pattern
    template: str | None          # "{0}" refers to the first non-empty capture group
    purpose: P = P.UNKNOWN
    confidence: str = "medium"
    kind: str = "algorithm"       # algorithm | protocol | jwt


def R(id, exts, rx, template=None, purpose=P.UNKNOWN, confidence="medium", kind="algorithm"):
    return SourceRule(id, exts, re.compile(rx), template, purpose, confidence, kind)


RULES: list[SourceRule] = [
    # ------------------------------------------------------------------ Python
    R("py-hashlib", PY, r"\bhashlib\.(md5|sha1|sha224|sha256|sha384|sha512|sha3_256|sha3_512|blake2b|blake2s)\s*\(",
      purpose=P.HASHING),
    R("py-hashlib-new", PY, r"\bhashlib\.new\(\s*['\"]([\w-]+)['\"]", purpose=P.HASHING),
    R("py-hashes", PY, r"\bhashes\.(MD5|SHA1|SHA224|SHA256|SHA384|SHA512|SHA3_256)\s*\(", purpose=P.HASHING),
    R("py-cipher", PY, r"\balgorithms\.(AES|TripleDES|ChaCha20|Camellia|Blowfish|CAST5|ARC4|SEED|IDEA)\s*\(",
      purpose=P.ENCRYPTION),
    R("py-mode", PY, r"\bmodes\.(ECB|CBC|GCM|CTR|CFB|OFB|XTS)\s*\(", "AES-{0}", P.ENCRYPTION),
    R("py-rsa-gen", PY, r"\brsa\.generate_private_key\([^)]*?key_size\s*=\s*(\d+)", "RSA-{0}"),
    R("py-ec-gen", PY, r"\bec\.generate_private_key\(\s*ec\.(SECP\d+[RK]1)", "ECDSA-{0}", P.SIGNATURE),
    R("py-edx", PY, r"\b(Ed25519|Ed448|X25519|X448)PrivateKey\.generate\(", None),
    R("py-dsa", PY, r"\bdsa\.generate_private_key\(", "DSA", P.SIGNATURE),
    R("py-pycryptodome", PY, r"\b(AES|DES3|DES|ARC4|Blowfish)\.new\([^)]*?MODE_(\w+)", "{0}-{1}", P.ENCRYPTION),
    R("py-pycrypto-rsa", PY, r"\bRSA\.generate\(\s*(\d+)", "RSA-{0}"),
    R("py-hmac", PY, r"\bhmac\.new\([^)]*?(?:hashlib\.|digestmod\s*=\s*['\"]?)(md5|sha1|sha256|sha384|sha512)",
      "HMAC-{0}", P.MAC),
    R("py-jwt", PY, r"\bjwt\.encode\([^)]*?algorithm\s*=\s*['\"]([\w]+)['\"]", "{0}", P.AUTHENTICATION, kind="jwt"),
    R("py-pbkdf2", PY, r"\b(PBKDF2HMAC|pbkdf2_hmac)\(", "PBKDF2", P.KEY_DERIVATION),
    R("py-bcrypt", PY, r"\bbcrypt\.(hashpw|gensalt)\(", "bcrypt", P.PASSWORD_HASHING),
    R("py-ssl-proto", PY, r"\bssl\.PROTOCOL_(TLSv1_2|TLSv1_1|TLSv1|SSLv3|SSLv23)\b", "{0}", kind="protocol"),
    R("py-tls-noverify", PY, r"\bverify\s*=\s*False\b|\bssl\._create_unverified_context\(|"
                             r"\bverify_mode\s*=\s*ssl\.CERT_NONE\b", "TLS-INSECURE-SKIP-VERIFY", kind="protocol"),
    R("py-pqc", PY, r"\b(ML_KEM_\d+|ML_DSA_\d+|Kyber\d+|Dilithium\d|MLKEM\d+)\b", None),
    # ------------------------------------------------------------------ JVM
    R("java-cipher", JAVA, r"Cipher\.getInstance\(\s*\"([^\"]+)\"", None, P.ENCRYPTION),
    R("java-md", JAVA, r"MessageDigest\.getInstance\(\s*\"([^\"]+)\"", None, P.HASHING),
    R("java-sig", JAVA, r"Signature\.getInstance\(\s*\"([^\"]+)\"", None, P.SIGNATURE),
    R("java-kpg", JAVA, r"KeyPairGenerator\.getInstance\(\s*\"([^\"]+)\"", None),
    R("java-kg", JAVA, r"KeyGenerator\.getInstance\(\s*\"([^\"]+)\"", None),
    R("java-mac", JAVA, r"Mac\.getInstance\(\s*\"([^\"]+)\"", None, P.MAC),
    R("java-ka", JAVA, r"KeyAgreement\.getInstance\(\s*\"([^\"]+)\"", None, P.KEY_EXCHANGE),
    R("java-skf", JAVA, r"SecretKeyFactory\.getInstance\(\s*\"([^\"]+)\"", None, P.KEY_DERIVATION),
    R("java-sslctx", JAVA, r"SSLContext\.getInstance\(\s*\"(TLSv1\.[0-3]|TLSv1|SSLv3|SSL)\"", "{0}", kind="protocol"),
    R("java-rsa-init", JAVA, r"\.initialize\(\s*(512|768|1024|1536|2048|3072|4096)\s*[,)]", "RSA-{0}",
      confidence="low"),
    # ------------------------------------------------------------------ Go
    R("go-import", GO, r"\"crypto/(md5|sha1|sha256|sha512|des|rc4|aes|rsa|ecdsa|ed25519|ecdh|hmac|mlkem|dsa)\"",
      None),
    R("go-rsa", GO, r"\brsa\.GenerateKey\([^,]+,\s*(\d+)", "RSA-{0}"),
    R("go-ecdsa", GO, r"\becdsa\.GenerateKey\(\s*elliptic\.(P224|P256|P384|P521)\(", "ECDSA-{0}", P.SIGNATURE),
    R("go-tls-min", GO, r"MinVersion:\s*tls\.Version(TLS1[0-3]|SSL30)", "{0}", kind="protocol"),
    R("go-insecure", GO, r"InsecureSkipVerify:\s*true", "TLS-INSECURE-SKIP-VERIFY", kind="protocol"),
    # ------------------------------------------------------------------ JS / TS
    R("js-hash", JS, r"createHash\(\s*['\"]([\w-]+)['\"]", None, P.HASHING),
    R("js-hmac", JS, r"createHmac\(\s*['\"]([\w-]+)['\"]", "HMAC-{0}", P.MAC),
    R("js-cipher", JS, r"create(?:Cipher|Decipher)iv\(\s*['\"]([\w-]+)['\"]", None, P.ENCRYPTION),
    R("js-keypair", JS, r"generateKeyPair(?:Sync)?\(\s*['\"](rsa|ec|ed25519|x25519|dsa|dh)['\"]", None),
    R("js-modulus", JS, r"modulusLength\s*:\s*(\d{3,5})", "RSA-{0}"),
    R("js-webcrypto", JS, r"name\s*:\s*['\"](RSA-OAEP|RSA-PSS|RSASSA-PKCS1-v1_5|ECDSA|ECDH|AES-GCM|AES-CBC|AES-CTR|"
                          r"Ed25519|X25519)['\"]", None),
    R("js-cryptojs", JS, r"CryptoJS\.(MD5|SHA1|SHA256|SHA512|AES|DES|TripleDES|RC4|HmacSHA256|HmacSHA1)\b", None),
    R("js-jwt", JS, r"algorithms?\s*:\s*\[?\s*['\"](HS256|HS384|HS512|RS256|RS384|RS512|ES256|ES384|ES512|PS256|"
                    r"none)['\"]", "{0}", P.AUTHENTICATION, kind="jwt"),
    R("js-tls-reject", JS, r"rejectUnauthorized\s*:\s*false", "TLS-INSECURE-SKIP-VERIFY", kind="protocol"),
    # ------------------------------------------------------------------ C / C++
    R("c-evp", C, r"\bEVP_(aes_\d+_\w+|des_ede3_cbc|des_cbc|rc4|chacha20_poly1305|md5|sha1|sha256|sha384|sha512|"
                  r"sha3_256)\s*\(\)", None),
    R("c-rsa-gen", C, r"\bRSA_generate_key(?:_ex)?\([^,]*,\s*(\d+)", "RSA-{0}"),
    R("c-ec-curve", C, r"NID_(X9_62_prime256v1|secp384r1|secp521r1|secp256k1)", "ECDSA-{0}"),
    R("c-old-methods", C, r"\b(TLSv1_method|TLSv1_1_method|SSLv3_method|SSLv23_method)\s*\(", "{0}", kind="protocol"),
    # ------------------------------------------------------------------ .NET
    R("cs-create", CS, r"\b(MD5|SHA1|SHA256|SHA384|SHA512|TripleDES|DES|RC2|Rijndael|Aes|ECDsa|ECDiffieHellman|DSA)"
                       r"(?:CryptoServiceProvider|Managed|Cng)?\.Create\(", None),
    R("cs-new", CS, r"new\s+(MD5|SHA1|SHA256|TripleDES|DES|RC2|Rijndael|Aes)(?:CryptoServiceProvider|Managed|Cng)\(",
      None),
    R("cs-rsa", CS, r"(?:new\s+RSACryptoServiceProvider|RSA\.Create)\(\s*(\d{3,5})", "RSA-{0}"),
    R("cs-ssl", CS, r"SslProtocols\.(Tls|Tls11|Tls12|Tls13|Ssl3|Ssl2)\b", "{0}", kind="protocol"),
    # ------------------------------------------------------------------ Rust / PHP / Ruby
    R("rs-crates", RS, r"\buse\s+(md5|sha1|des|rc4|aes_gcm|chacha20poly1305|ed25519_dalek|x25519_dalek|rsa|p256|"
                       r"p384|ml_kem|pqcrypto)\b", None),
    R("php-openssl", PHP, r"openssl_(?:encrypt|decrypt)\([^,]+,\s*['\"]([\w-]+)['\"]", None, P.ENCRYPTION),
    R("php-hash", PHP, r"\b(md5|sha1)\(\s*\$", None, P.HASHING),
    R("rb-cipher", RB, r"OpenSSL::Cipher\.new\(\s*['\"]([\w-]+)['\"]", None, P.ENCRYPTION),
    R("rb-digest", RB, r"Digest::(MD5|SHA1|SHA256|SHA512)\b", None, P.HASHING),
]

NAME_MAP = {
    "sha3_256": "SHA3-256", "sha3_512": "SHA3-512", "Rijndael": "AES", "Aes": "AES", "DESede": "3DES",
    "TripleDES": "3DES", "DES3": "3DES", "des_ede3_cbc": "3DES", "ARC4": "RC4", "ed25519_dalek": "Ed25519",
    "x25519_dalek": "X25519", "aes_gcm": "AES-GCM", "chacha20poly1305": "ChaCha20-Poly1305",
    "chacha20_poly1305": "ChaCha20-Poly1305", "HmacSHA256": "HMAC-SHA-256", "HmacSHA1": "HMAC-SHA-1",
    "ecdh": "ECDH", "mlkem": "ML-KEM", "ml_kem": "ML-KEM", "pqcrypto": "ML-KEM", "P224": "P-224", "P256": "P-256",
    "P384": "P-384", "P521": "P-521", "X9_62_prime256v1": "P-256", "ec": "ECDSA", "dh": "DH", "rsa": "RSA",
    "ecdsa": "ECDSA", "dsa": "DSA", "p256": "ECDSA-P-256", "p384": "ECDSA-P-384",
}

PROTO_MAP = {"TLSv1_2": "TLS1.2", "TLSv1_1": "TLS1.1", "TLSv1": "TLS1.0", "SSLv3": "SSL3.0", "SSLv23": None,
             "TLSv1.3": "TLS1.3", "TLSv1.2": "TLS1.2", "TLSv1.1": "TLS1.1", "SSL": "SSL3.0", "TLS10": "TLS1.0",
             "TLS11": "TLS1.1", "TLS12": "TLS1.2", "TLS13": "TLS1.3", "SSL30": "SSL3.0", "Tls": "TLS1.0",
             "Tls11": "TLS1.1", "Tls12": "TLS1.2", "Tls13": "TLS1.3", "Ssl3": "SSL3.0", "Ssl2": "SSL2.0",
             "TLSv1_method": "TLS1.0", "TLSv1_1_method": "TLS1.1", "SSLv3_method": "SSL3.0", "SSLv23_method": None}

SECRET_PATTERNS = [
    (re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"), "embedded private key"),
    (re.compile(r"(?i)\b(?:secret|aes|enc(?:ryption)?|signing|hmac|private|master|jwt)[_-]?key\s*[:=]\s*"
                r"(?:b?['\"])([A-Za-z0-9+/=_\-]{16,})['\"]"), "hard-coded symmetric/signing key"),
]
PLACEHOLDER = re.compile(r"(?i)(changeme|example|placeholder|your[_-]|xxxx|dummy|sample|test|redacted|\$\{)")

WEAK_RANDOM = [
    (PY, re.compile(r"\brandom\.(random|randint|randrange|choice|getrandbits|choices)\(")),
    (JS, re.compile(r"\bMath\.random\(\)")),
    (JAVA, re.compile(r"\bnew\s+(?:java\.util\.)?Random\(")),
    (C, re.compile(r"\b(?:s)?rand\(")),
]
SECURITY_CONTEXT = re.compile(r"(?i)(key|token|secret|nonce|\biv\b|salt|password|otp|session|csrf)")

CRYPTO_LIBS = {
    "cryptography", "pycryptodome", "pycryptodomex", "pycrypto", "pyopenssl", "m2crypto", "paramiko", "pyjwt",
    "python-jose", "bcrypt", "passlib", "pynacl", "liboqs-python", "oqs", "tink", "kyber-py", "dilithium-py",
    "crypto-js", "node-forge", "jsonwebtoken", "jose", "bcryptjs", "tweetnacl", "elliptic", "openpgp", "node-rsa",
    "sjcl", "@noble/curves", "@noble/hashes", "@noble/post-quantum",
    "bcprov-jdk18on", "bcprov-jdk15on", "bcpkix-jdk18on", "jasypt", "nimbus-jose-jwt", "jjwt", "jjwt-api",
    "conscrypt-openjdk", "spring-security-crypto",
    "golang.org/x/crypto", "github.com/cloudflare/circl", "github.com/open-quantum-safe/liboqs-go",
    "ring", "rustls", "openssl", "aes-gcm", "rsa", "ed25519-dalek", "x25519-dalek", "sha2", "md5", "pqcrypto",
    "ml-kem", "bouncycastle", "portable.bouncycastle", "bouncycastle.cryptography", "rbnacl", "phpseclib/phpseclib",
    "defuse/php-encryption", "paragonie/sodium_compat", "libsodium",
}
# Reference data (verify against vendor release notes): first release with NIST PQC support.
LIBRARY_PQC_SUPPORT = {
    "openssl": ("3.5.0", "ML-KEM, ML-DSA, SLH-DSA and hybrid TLS groups"),
    "bcprov-jdk18on": ("1.79", "ML-KEM / ML-DSA (FIPS 203/204)"),
    "github.com/cloudflare/circl": ("1.5.0", "ML-KEM, ML-DSA, hybrid KEMs"),
    "liboqs-python": ("0.10.0", "NIST PQC via liboqs"),
    "@noble/post-quantum": ("0.1.0", "ML-KEM, ML-DSA, SLH-DSA"),
}
