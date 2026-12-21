"""Generate offline fixture data for every collector (``auth_method="fixture"``).

Writes ``samples/fixtures/<provider>/default.json`` (plus ``database/mysql.json``) and the fake application
repository under ``samples/fixtures/application/repo/``.

All certificates and keys are throwaway material generated here with the ``cryptography`` package; nothing is
copied from anywhere else. Dates are anchored to REF (2026-12-10) so expiry findings are stable when the engine is
evaluated with ``EngineContext(now=REF)``. RSA/EC keys are random, so fingerprints change on every run
("deterministic-ish"); structure, names, sizes, curves, hashes and dates are fixed.

Usage:  ./.venv/Scripts/python scripts/generate_fixtures.py
"""
from __future__ import annotations

import base64
import json
import shutil
import struct
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "samples" / "fixtures"
REF = datetime(2026, 12, 10, tzinfo=timezone.utc)
FIXTURE_ONLY_PASSPHRASE = b"fixture-only-not-a-secret"   # used solely to produce an *encrypted* key file


def iso(d: datetime) -> str:
    return d.isoformat()


# =============================================================== crypto material ==
def rsa_key(bits: int):
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def name(cn: str, org: str = "QSafe Demo Corp") -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
                      x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
                      x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def make_cert(subject_cn: str, key, *, issuer_cn: str | None = None, issuer_key=None, not_before: datetime,
              not_after: datetime, hash_alg=hashes.SHA256(), serial: int, sans: list[str] | None = None,
              ca: bool = False) -> x509.Certificate:
    issuer_key = issuer_key or key
    b = (x509.CertificateBuilder()
         .subject_name(name(subject_cn))
         .issuer_name(name(issuer_cn or subject_cn))
         .public_key(key.public_key())
         .serial_number(serial)
         .not_valid_before(not_before)
         .not_valid_after(not_after)
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if sans:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), critical=False)
    algo = None if isinstance(issuer_key, ed25519.Ed25519PrivateKey) else hash_alg
    if isinstance(hash_alg, hashes.SHA1) and isinstance(issuer_key, rsa.RSAPrivateKey):
        return _sha1_rsa_cert(b.sign(issuer_key, hashes.SHA256()), issuer_key)
    return b.sign(issuer_key, algo)


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _sha1_rsa_cert(cert: x509.Certificate, key) -> x509.Certificate:
    """Modern cryptography refuses to *sign* with SHA-1, so re-sign the TBS by hand.

    The sha256WithRSAEncryption OID (1.2.840.113549.1.1.11) inside the TBS is swapped for
    sha1WithRSAEncryption (1.2.840.113549.1.1.5) — same encoded length — and the TBS is signed with
    PKCS#1 v1.5 / SHA-1. Produces a genuinely SHA-1-signed legacy certificate for weak-signature findings.
    """
    from cryptography.hazmat.primitives.asymmetric import padding
    sha256_oid = bytes.fromhex("06092a864886f70d01010b")
    sha1_oid = bytes.fromhex("06092a864886f70d010105")
    tbs = cert.tbs_certificate_bytes.replace(sha256_oid, sha1_oid)
    sig = key.sign(tbs, padding.PKCS1v15(), hashes.SHA1())
    alg_id = b"\x30\x0d" + sha1_oid + b"\x05\x00"
    bitstr = b"\x03" + _der_len(len(sig) + 1) + b"\x00" + sig
    body = tbs + alg_id + bitstr
    return x509.load_der_x509_certificate(b"\x30" + _der_len(len(body)) + body)


def der(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.DER)


def pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode()


class Material:
    """All certificates / keys used across fixtures."""

    def __init__(self) -> None:
        # Internal CA (ECDSA P-384) issuing modern leaf certificates
        self.ca_key = ec.generate_private_key(ec.SECP384R1())
        self.ca = make_cert("QSafe Demo Internal Root CA", self.ca_key, not_before=datetime(2024, 1, 1, tzinfo=timezone.utc),
                            not_after=datetime(2034, 1, 1, tzinfo=timezone.utc), hash_alg=hashes.SHA384(),
                            serial=0x1000, ca=True)
        # ECDSA P-256 leaf, valid
        self.ec_leaf_key = ec.generate_private_key(ec.SECP256R1())
        self.ec_leaf = make_cert("api.qsafe-demo.example", self.ec_leaf_key, issuer_cn="QSafe Demo Internal Root CA",
                                 issuer_key=self.ca_key, not_before=datetime(2026, 6, 1, tzinfo=timezone.utc),
                                 not_after=datetime(2027, 6, 1, tzinfo=timezone.utc), serial=0x2001,
                                 sans=["api.qsafe-demo.example", "api-internal.qsafe-demo.example"])
        # RSA-2048 leaf expiring within 20 days of REF (2026-12-28)
        self.rsa2048_key = rsa_key(2048)
        self.rsa2048_soon = make_cert("portal.qsafe-demo.example", self.rsa2048_key,
                                      issuer_cn="QSafe Demo Internal Root CA", issuer_key=self.ca_key,
                                      not_before=datetime(2025, 12, 28, tzinfo=timezone.utc),
                                      not_after=REF + timedelta(days=18), serial=0x2002,
                                      sans=["portal.qsafe-demo.example"])
        # RSA-1024 SHA-1 self-signed, expired
        self.rsa1024_key = rsa_key(1024)
        self.rsa1024_legacy = make_cert("legacy-partner.qsafe-demo.example", self.rsa1024_key,
                                        not_before=datetime(2019, 3, 1, tzinfo=timezone.utc),
                                        not_after=datetime(2022, 3, 1, tzinfo=timezone.utc),
                                        hash_alg=hashes.SHA1(), serial=0x3001,
                                        sans=["legacy-partner.qsafe-demo.example"])
        # RSA-3072 leaf, valid, SHA-384
        self.rsa3072_key = rsa_key(3072)
        self.rsa3072 = make_cert("payments.qsafe-demo.example", self.rsa3072_key,
                                 issuer_cn="QSafe Demo Internal Root CA", issuer_key=self.ca_key,
                                 not_before=datetime(2026, 3, 1, tzinfo=timezone.utc),
                                 not_after=datetime(2027, 3, 1, tzinfo=timezone.utc), hash_alg=hashes.SHA384(),
                                 serial=0x2003, sans=["payments.qsafe-demo.example"])
        # Ed25519 self-signed (internal tooling)
        self.ed_key = ed25519.Ed25519PrivateKey.generate()
        self.ed_cert = make_cert("mgmt.internal.qsafe-demo.example", self.ed_key,
                                 not_before=datetime(2026, 1, 1, tzinfo=timezone.utc),
                                 not_after=datetime(2028, 1, 1, tzinfo=timezone.utc), serial=0x4001)
        # Dev cert committed into the fake application repository
        self.dev_key = rsa_key(2048)
        self.dev_cert = make_cert("localhost", self.dev_key, not_before=datetime(2025, 1, 1, tzinfo=timezone.utc),
                                  not_after=datetime(2026, 1, 1, tzinfo=timezone.utc), serial=0x5001,
                                  sans=["localhost"])
        # Public modulus/curve sources for cloud key fixtures (public parameters only)
        self.rsa4096_pub = rsa_key(4096).public_key()


def b64url(n: int) -> str:
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def rsa_jwk(pub) -> dict:
    nums = pub.public_numbers()
    return {"kty": "RSA", "n": b64url(nums.n), "e": b64url(nums.e)}


# ======================================================================== Azure ==
SUB = "00000000-1111-2222-3333-444444444444"


def azure(m: Material) -> dict:
    rg_sec = f"/subscriptions/{SUB}/resourceGroups/rg-prod-security"
    rg_legacy = f"/subscriptions/{SUB}/resourceGroups/rg-legacy-apps"
    kv1_url = "https://kv-prod-payments.vault.azure.net"
    kv2_url = "https://kv-legacy-apps.vault.azure.net"
    hsm_url = "https://hsm-prod-01.managedhsm.azure.net"
    kv1 = {  # model with nested .properties (ARM JSON shape)
        "id": f"{rg_sec}/providers/Microsoft.KeyVault/vaults/kv-prod-payments", "name": "kv-prod-payments",
        "location": "eastus",
        "properties": {"vault_uri": kv1_url + "/", "enable_soft_delete": True, "enable_purge_protection": True,
                       "public_network_access": "Disabled", "network_acls": {"default_action": "Deny"},
                       "enable_rbac_authorization": True, "sku": {"name": "premium"}}}
    kv2 = {  # flattened SDK model shape; purge protection off, publicly reachable
        "id": f"{rg_legacy}/providers/Microsoft.KeyVault/vaults/kv-legacy-apps", "name": "kv-legacy-apps",
        "location": "westeurope", "vault_uri": kv2_url + "/", "enable_soft_delete": True,
        "enable_purge_protection": None, "public_network_access": "Enabled",
        "network_acls": {"default_action": "Allow"}, "enable_rbac_authorization": False, "sku": {"name": "standard"}}
    hsm = {"id": f"{rg_sec}/providers/Microsoft.KeyVault/managedHSMs/hsm-prod-01", "name": "hsm-prod-01",
           "location": "eastus",
           "properties": {"hsm_uri": hsm_url + "/", "enable_soft_delete": True, "enable_purge_protection": True,
                          "public_network_access": "Disabled", "network_acls": {"default_action": "Deny"},
                          "sku": {"name": "Standard_B1"}}}

    def key(url, kname, kty, jwk, ops, created="2025-03-01T00:00:00+00:00", expires=None, enabled=True):
        return {"id": f"{url}/keys/{kname}/0123456789abcdef0123456789abcdef", "name": kname, "key_type": kty,
                "key": jwk, "key_operations": ops,
                "properties": {"enabled": enabled, "created_on": created, "expires_on": expires, "name": kname}}

    rsa2048_pub, rsa1024_pub = m.rsa2048_key.public_key(), m.rsa1024_key.public_key()
    kv1_keys = {
        "payments-cmk": key(kv1_url, "payments-cmk", "RSA-HSM", rsa_jwk(m.rsa4096_pub), ["wrapKey", "unwrapKey"],
                            expires="2028-03-01T00:00:00+00:00"),
        "jwt-signing-ec": key(kv1_url, "jwt-signing-ec", "EC-HSM", {"kty": "EC-HSM", "crv": "P-256"},
                              ["sign", "verify"]),
        "legacy-signing-rsa1024": key(kv1_url, "legacy-signing-rsa1024", "RSA", rsa_jwk(rsa1024_pub),
                                      ["sign", "verify"], created="2019-05-01T00:00:00+00:00"),
    }
    kv1_rot = {
        "payments-cmk": {"lifetime_actions": [{"action": "Rotate", "time_after_create": "P90D"},
                                              {"action": "Notify", "time_before_expiry": "P30D"}],
                         "expires_in": "P2Y"},
        "jwt-signing-ec": {"lifetime_actions": [{"action": "Notify", "time_before_expiry": "P30D"}],
                           "expires_in": None},
        "legacy-signing-rsa1024": {"lifetime_actions": []},
    }
    kv2_keys = {
        "app-encryption": key(kv2_url, "app-encryption", "RSA", rsa_jwk(rsa2048_pub), ["encrypt", "decrypt"]),
        "old-backup-key": key(kv2_url, "old-backup-key", "RSA", rsa_jwk(rsa2048_pub), ["wrapKey", "unwrapKey"],
                              enabled=False, created="2020-01-15T00:00:00+00:00"),
    }
    hsm_keys = {
        "storage-cmk-aes": key(hsm_url, "storage-cmk-aes", "oct-HSM", {"kty": "oct-HSM"},
                               ["wrapKey", "unwrapKey", "encrypt", "decrypt"]),
        "tls-sign-p384": key(hsm_url, "tls-sign-p384", "EC-HSM", {"kty": "EC-HSM", "crv": "P-384"},
                             ["sign", "verify"]),
    }

    def kv_cert(cert, issuer="Self"):
        return {"cer": base64.b64encode(der(cert)).decode(), "policy": {"issuer_name": issuer},
                "properties": {"enabled": True}}

    data = {
        "subscription_client": {"*": {"subscriptions.list": [{"subscription_id": SUB, "display_name": "Prod"}]}},
        "keyvault_mgmt": {SUB: {"vaults.list_by_subscription": [kv1, kv2],
                                "managed_hsms.list_by_subscription": [hsm]}},
        "key_client": {
            kv1_url: {"list_properties_of_keys": [{"name": k, "enabled": True} for k in kv1_keys],
                      "get_key": {"__by_arg__": kv1_keys},
                      "get_key_rotation_policy": {"__by_arg__": kv1_rot}},
            kv2_url: {"list_properties_of_keys": [{"name": k} for k in kv2_keys],
                      "get_key": {"__by_arg__": kv2_keys},
                      # rotation policy needs 'Key Vault Crypto Officer'-style read on this vault: denied
                      "get_key_rotation_policy": {"__raise__": {
                          "message": "Forbidden: caller is not authorized to perform action on resource "
                                     "(rotationpolicy/read)", "status_code": 403, "code": "Forbidden"}}},
            hsm_url: {"list_properties_of_keys": [{"name": k} for k in hsm_keys],
                      "get_key": {"__by_arg__": hsm_keys},
                      "get_key_rotation_policy": {"__by_arg__": {
                          "storage-cmk-aes": {"lifetime_actions": [{"action": "Rotate", "time_after_create": "P1Y"}]},
                          "tls-sign-p384": {"lifetime_actions": []}}}},
        },
        "certificate_client": {
            kv1_url: {"list_properties_of_certificates": [{"name": "payments-api-tls"}, {"name": "portal-tls"},
                                                          {"name": "legacy-partner"}],
                      "get_certificate": {"__by_arg__": {
                          "payments-api-tls": kv_cert(m.rsa3072, "DigiCert-Demo"),
                          "portal-tls": kv_cert(m.rsa2048_soon, "Unknown"),
                          "legacy-partner": kv_cert(m.rsa1024_legacy, "Self")}}},
            kv2_url: {"list_properties_of_certificates": [{"name": "api-ec-tls"}],
                      "get_certificate": {"__by_arg__": {"api-ec-tls": kv_cert(m.ec_leaf, "Unknown")}}},
        },
        "secret_client": {
            kv1_url: {"list_properties_of_secrets": [
                {"name": "orders-db-connection", "content_type": "text/plain", "enabled": True,
                 "expires_on": "2027-06-30T00:00:00+00:00"},
                {"name": "partner-api-token", "content_type": None, "enabled": True, "expires_on": None},
                {"name": "payments-api-tls", "content_type": "application/x-pkcs12", "managed": True}]},
            # access denied on the second vault's secrets (data-plane RBAC not granted)
            kv2_url: {"__raise__": {"message": "Forbidden: The user, group or application does not have secrets "
                                               "list permission on key vault 'kv-legacy-apps'",
                                    "status_code": 403, "code": "Forbidden"}},
        },
        "storage_mgmt": {SUB: {"storage_accounts.list": [
            {"id": f"{rg_sec}/providers/Microsoft.Storage/storageAccounts/stprodpayments", "name": "stprodpayments",
             "location": "eastus", "minimum_tls_version": "TLS1_2", "enable_https_traffic_only": True,
             "public_network_access": "Disabled", "network_rule_set": {"default_action": "Deny"},
             "encryption": {"key_source": "Microsoft.Keyvault", "require_infrastructure_encryption": True}},
            {"id": f"{rg_legacy}/providers/Microsoft.Storage/storageAccounts/stlegacyexports",
             "name": "stlegacyexports", "location": "westeurope", "minimum_tls_version": "TLS1_0",
             "enable_https_traffic_only": False, "public_network_access": "Enabled",
             "network_rule_set": {"default_action": "Allow"},
             "encryption": {"key_source": "Microsoft.Storage", "require_infrastructure_encryption": False}},
        ]}},
        "web_mgmt": {SUB: {
            "web_apps.list": [
                {"id": f"{rg_sec}/providers/Microsoft.Web/sites/payments-portal", "name": "payments-portal",
                 "location": "eastus", "default_host_name": "payments-portal.azurewebsites.net",
                 "https_only": True, "public_network_access": "Enabled"},
                {"id": f"{rg_legacy}/providers/Microsoft.Web/sites/legacy-intranet", "name": "legacy-intranet",
                 "location": "westeurope", "default_host_name": "legacy-intranet.azurewebsites.net",
                 "https_only": False, "public_network_access": "Enabled"}],
            "web_apps.get_configuration": {"__by_arg__": {
                "rg-prod-security": {"min_tls_version": "1.2", "ftps_state": "Disabled"},
                "rg-legacy-apps": {"min_tls_version": "1.0", "ftps_state": "AllAllowed"}}}}},
        "sql_mgmt": {SUB: {
            "servers.list": [
                {"id": f"{rg_sec}/providers/Microsoft.Sql/servers/sql-prod-orders", "name": "sql-prod-orders",
                 "location": "eastus", "fully_qualified_domain_name": "sql-prod-orders.database.windows.net",
                 "minimal_tls_version": "1.2", "public_network_access": "Disabled"},
                {"id": f"{rg_legacy}/providers/Microsoft.Sql/servers/sql-legacy-reporting",
                 "name": "sql-legacy-reporting", "location": "westeurope",
                 "fully_qualified_domain_name": "sql-legacy-reporting.database.windows.net",
                 "minimal_tls_version": "1.0", "public_network_access": "Enabled"}],
            "encryption_protectors.get": {"__by_arg__": {
                "rg-prod-security": {"server_key_type": "AzureKeyVault",
                                     "server_key_name": "kv-prod-payments_payments-cmk"},
                "rg-legacy-apps": {"server_key_type": "ServiceManaged"}}},
            "databases.list_by_server": {"__by_arg__": {
                "rg-prod-security": [{"name": "master"},
                                     {"name": "orders", "id": f"{rg_sec}/providers/Microsoft.Sql/servers/"
                                                              f"sql-prod-orders/databases/orders"}],
                "rg-legacy-apps": [{"name": "master"},
                                   {"name": "reporting", "id": f"{rg_legacy}/providers/Microsoft.Sql/servers/"
                                                               f"sql-legacy-reporting/databases/reporting"}]}},
            "transparent_data_encryptions.get": {"__by_arg__": {
                "rg-prod-security": {"state": "Enabled"},
                "rg-legacy-apps": {"state": "Disabled"}}}}},
        "network_mgmt": {SUB: {"application_gateways.list_all": [
            {"id": f"{rg_legacy}/providers/Microsoft.Network/applicationGateways/agw-legacy", "name": "agw-legacy",
             "location": "westeurope",
             "http_listeners": [{"name": "https-443", "protocol": "Https"}, {"name": "http-80", "protocol": "Http"}],
             "ssl_policy": {"policy_type": "Custom", "min_protocol_version": "TLSv1_0",
                            "cipher_suites": ["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
                                              "TLS_RSA_WITH_AES_128_CBC_SHA",
                                              "TLS_RSA_WITH_3DES_EDE_CBC_SHA"]}},
            {"id": f"{rg_sec}/providers/Microsoft.Network/applicationGateways/agw-prod", "name": "agw-prod",
             "location": "eastus", "http_listeners": [{"name": "https-443", "protocol": "Https"}],
             "ssl_policy": {"policy_type": "Predefined", "policy_name": "AppGwSslPolicy20220101S"}},
            {"id": f"{rg_sec}/providers/Microsoft.Network/applicationGateways/agw-internal", "name": "agw-internal",
             "location": "eastus", "http_listeners": [{"name": "https-8443", "protocol": "Https"}],
             "ssl_policy": None},
            {"id": f"{rg_sec}/providers/Microsoft.Network/applicationGateways/agw-http-only",
             "name": "agw-http-only", "location": "eastus", "http_listeners": [{"name": "http", "protocol": "Http"}]},
        ]}},
    }
    return data


# ========================================================================== AWS ==
ACCT = "123456789012"


def aws(m: Material) -> dict:
    r = "us-east-1"

    def kid(n: int) -> str:
        return f"{n:08x}-1111-4222-8333-{n:012x}"

    def key_md(n, spec, usage, desc, manager="CUSTOMER", origin="AWS_KMS", state="Enabled"):
        return {"KeyMetadata": {"AWSAccountId": ACCT, "KeyId": kid(n), "Arn": f"arn:aws:kms:{r}:{ACCT}:key/{kid(n)}",
                                "CreationDate": "2024-02-01T10:00:00+00:00", "Enabled": state == "Enabled",
                                "Description": desc, "KeyUsage": usage, "KeyState": state, "Origin": origin,
                                "KeyManager": manager, "KeySpec": spec, "CustomerMasterKeySpec": spec,
                                "MultiRegion": False}}

    keys = {
        kid(1): key_md(1, "SYMMETRIC_DEFAULT", "ENCRYPT_DECRYPT", "orders-db CMK (rotation disabled)"),
        kid(2): key_md(2, "SYMMETRIC_DEFAULT", "ENCRYPT_DECRYPT", "s3-data-lake CMK"),
        kid(3): key_md(3, "SYMMETRIC_DEFAULT", "ENCRYPT_DECRYPT", "Default key that protects my EBS volumes",
                       manager="AWS"),
        kid(4): key_md(4, "RSA_2048", "SIGN_VERIFY", "code-signing RSA"),
        kid(5): key_md(5, "ECC_NIST_P256", "SIGN_VERIFY", "jwt-signing ECC"),
        kid(6): key_md(6, "ML_DSA_65", "SIGN_VERIFY", "pq-firmware-signing ML-DSA"),
        kid(7): key_md(7, "HMAC_256", "GENERATE_VERIFY_MAC", "webhook HMAC"),
        kid(8): key_md(8, "SYMMETRIC_DEFAULT", "ENCRYPT_DECRYPT", "decommissioned key", state="PendingDeletion"),
        kid(9): key_md(9, "SYMMETRIC_DEFAULT", "ENCRYPT_DECRYPT", "imported BYOK key", origin="EXTERNAL"),
        kid(10): key_md(10, "ECC_NIST_P384", "KEY_AGREEMENT", "partner ECDH key agreement"),
    }
    rotation = {kid(1): {"KeyRotationEnabled": False},
                kid(2): {"KeyRotationEnabled": True, "RotationPeriodInDays": 365,
                         "NextRotationDate": "2027-02-01T10:00:00+00:00"}}
    acm_soon = f"arn:aws:acm:{r}:{ACCT}:certificate/aaaaaaaa-0000-4000-8000-000000000001"
    acm_ec = f"arn:aws:acm:{r}:{ACCT}:certificate/aaaaaaaa-0000-4000-8000-000000000002"
    acm_old = f"arn:aws:acm:{r}:{ACCT}:certificate/aaaaaaaa-0000-4000-8000-000000000003"
    acm = {
        acm_soon: {"Certificate": {
            "CertificateArn": acm_soon, "DomainName": "portal.qsafe-demo.example",
            "SubjectAlternativeNames": ["portal.qsafe-demo.example", "www.qsafe-demo.example"],
            "Subject": "CN=portal.qsafe-demo.example", "Issuer": "Amazon RSA 2048 M02",
            "Serial": "0a:1b:2c:3d:4e:5f", "NotBefore": "2025-12-28T00:00:00+00:00",
            "NotAfter": iso(REF + timedelta(days=18)), "KeyAlgorithm": "RSA_2048",
            "SignatureAlgorithm": "SHA256WITHRSA", "Status": "ISSUED", "Type": "IMPORTED",
            "InUseBy": [f"arn:aws:elasticloadbalancing:{r}:{ACCT}:loadbalancer/app/web-public/abc123"],
            "RenewalEligibility": "INELIGIBLE"}},
        acm_ec: {"Certificate": {
            "CertificateArn": acm_ec, "DomainName": "api.qsafe-demo.example",
            "SubjectAlternativeNames": ["api.qsafe-demo.example"], "Subject": "CN=api.qsafe-demo.example",
            "Issuer": "Amazon ECDSA 256 M01", "Serial": "0b:2c:3d", "NotBefore": "2026-06-01T00:00:00+00:00",
            "NotAfter": "2027-07-01T23:59:59+00:00", "KeyAlgorithm": "EC_prime256v1",
            "SignatureAlgorithm": "SHA256WITHECDSA", "Status": "ISSUED", "Type": "AMAZON_ISSUED",
            "InUseBy": [f"arn:aws:cloudfront::{ACCT}:distribution/E2PROD000001"], "RenewalEligibility": "ELIGIBLE"}},
        acm_old: {"Certificate": {
            "CertificateArn": acm_old, "DomainName": "legacy-partner.qsafe-demo.example",
            "Subject": "CN=legacy-partner.qsafe-demo.example", "Issuer": "CN=legacy-partner.qsafe-demo.example",
            "Serial": "30:01", "NotBefore": "2019-03-01T00:00:00+00:00", "NotAfter": "2022-03-01T00:00:00+00:00",
            "KeyAlgorithm": "RSA_1024", "SignatureAlgorithm": "SHA1WITHRSA", "Status": "EXPIRED",
            "Type": "IMPORTED", "InUseBy": []}},
    }
    lb_pub = f"arn:aws:elasticloadbalancing:{r}:{ACCT}:loadbalancer/app/web-public/abc123"
    lb_int = f"arn:aws:elasticloadbalancing:{r}:{ACCT}:loadbalancer/net/svc-internal/def456"
    policies = {
        "ELBSecurityPolicy-2016-08": {"SslPolicies": [{
            "Name": "ELBSecurityPolicy-2016-08", "SslProtocols": ["TLSv1", "TLSv1.1", "TLSv1.2"],
            "Ciphers": [{"Name": n, "Priority": i + 1} for i, n in enumerate([
                "ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-RSA-AES128-GCM-SHA256", "ECDHE-RSA-AES128-SHA256",
                "ECDHE-RSA-AES128-SHA", "AES128-GCM-SHA256", "AES128-SHA256", "AES128-SHA", "AES256-SHA",
                "DES-CBC3-SHA"])]}]},
        "ELBSecurityPolicy-TLS13-1-2-2021-06": {"SslPolicies": [{
            "Name": "ELBSecurityPolicy-TLS13-1-2-2021-06", "SslProtocols": ["TLSv1.2", "TLSv1.3"],
            "Ciphers": [{"Name": n, "Priority": i + 1} for i, n in enumerate([
                "TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256",
                "ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-RSA-AES128-GCM-SHA256", "ECDHE-ECDSA-AES256-GCM-SHA384",
                "ECDHE-RSA-AES256-GCM-SHA384"])]}]},
    }
    denied = {"__raise__": {"message": "AccessDeniedException: User arn:aws:sts::123456789012:assumed-role/"
                                       "qsafe-readonly/scan is not authorized to perform this action in eu-west-1 "
                                       "(explicit deny in a service control policy)",
                            "status_code": 403, "code": "AccessDeniedException"}}
    return {
        "client": {
            "sts": {"get_caller_identity": {"Account": ACCT, "Arn": f"arn:aws:sts::{ACCT}:assumed-role/qsafe-readonly/scan",
                                            "UserId": "AROAEXAMPLEFIXTURE:scan"}},
            f"kms|{r}": {
                "paginate.list_keys": [{"Keys": [{"KeyId": k, "KeyArn": v["KeyMetadata"]["Arn"]}
                                                 for k, v in list(keys.items())[:6]]},
                                       {"Keys": [{"KeyId": k, "KeyArn": v["KeyMetadata"]["Arn"]}
                                                 for k, v in list(keys.items())[6:]]}],
                "describe_key": {"__by_arg__": keys},
                "get_key_rotation_status": {"__by_arg__": rotation}},
            f"acm|{r}": {"paginate.list_certificates": [{"CertificateSummaryList": [
                {"CertificateArn": a, "DomainName": d["Certificate"]["DomainName"]} for a, d in acm.items()]}],
                "describe_certificate": {"__by_arg__": acm}},
            f"elbv2|{r}": {
                "paginate.describe_load_balancers": [{"LoadBalancers": [
                    {"LoadBalancerArn": lb_pub, "LoadBalancerName": "web-public", "Scheme": "internet-facing",
                     "DNSName": "web-public-1234567890.us-east-1.elb.amazonaws.com", "Type": "application"},
                    {"LoadBalancerArn": lb_int, "LoadBalancerName": "svc-internal", "Scheme": "internal",
                     "DNSName": "svc-internal-abcdef.elb.us-east-1.amazonaws.com", "Type": "network"}]}],
                "paginate.describe_listeners": {"__by_arg__": {
                    lb_pub: [{"Listeners": [
                        {"ListenerArn": f"{lb_pub.replace(':loadbalancer/', ':listener/')}/l-443", "Port": 443,
                         "Protocol": "HTTPS", "SslPolicy": "ELBSecurityPolicy-2016-08"},
                        {"ListenerArn": f"{lb_pub.replace(':loadbalancer/', ':listener/')}/l-80", "Port": 80,
                         "Protocol": "HTTP"}]}],
                    lb_int: [{"Listeners": [
                        {"ListenerArn": f"{lb_int.replace(':loadbalancer/', ':listener/')}/l-8443", "Port": 8443,
                         "Protocol": "TLS", "SslPolicy": "ELBSecurityPolicy-TLS13-1-2-2021-06"}]}]}},
                "describe_ssl_policies": {"__by_arg__": {str([k]): v for k, v in policies.items()}}},
            # second region: KMS denied by SCP, ACM / ELB empty
            "kms|eu-west-1": {"paginate.list_keys": denied},
            "acm|eu-west-1": {"paginate.list_certificates": [{"CertificateSummaryList": []}]},
            "elbv2|eu-west-1": {"paginate.describe_load_balancers": [{"LoadBalancers": []}]},
            "cloudfront": {"paginate.list_distributions": [{"DistributionList": {"Items": [
                {"Id": "E1LEGACY00001", "ARN": f"arn:aws:cloudfront::{ACCT}:distribution/E1LEGACY00001",
                 "DomainName": "d111111abcdef8.cloudfront.net",
                 "ViewerCertificate": {"CloudFrontDefaultCertificate": False, "ACMCertificateArn": acm_soon,
                                       "SSLSupportMethod": "sni-only", "MinimumProtocolVersion": "TLSv1"}},
                {"Id": "E2PROD000001", "ARN": f"arn:aws:cloudfront::{ACCT}:distribution/E2PROD000001",
                 "DomainName": "d222222abcdef8.cloudfront.net",
                 "ViewerCertificate": {"CloudFrontDefaultCertificate": False, "ACMCertificateArn": acm_ec,
                                       "SSLSupportMethod": "sni-only", "MinimumProtocolVersion": "TLSv1.2_2021"}},
                {"Id": "E3DEFAULT0001", "ARN": f"arn:aws:cloudfront::{ACCT}:distribution/E3DEFAULT0001",
                 "DomainName": "d333333abcdef8.cloudfront.net",
                 "ViewerCertificate": {"CloudFrontDefaultCertificate": True, "MinimumProtocolVersion": "TLSv1"}},
            ]}}]},
            "iam": {"paginate.list_server_certificates": [{"ServerCertificateMetadataList": [
                {"ServerCertificateName": "legacy-partner-2019", "ServerCertificateId": "ASCAFIXTURE0000000001",
                 "Arn": f"arn:aws:iam::{ACCT}:server-certificate/legacy-partner-2019", "Path": "/",
                 "Expiration": "2022-03-01T00:00:00+00:00"},
                {"ServerCertificateName": "payments-2026", "ServerCertificateId": "ASCAFIXTURE0000000002",
                 "Arn": f"arn:aws:iam::{ACCT}:server-certificate/payments-2026", "Path": "/",
                 "Expiration": "2027-03-01T00:00:00+00:00"}]}],
                "get_server_certificate": {"__by_arg__": {
                    "legacy-partner-2019": {"ServerCertificate": {"CertificateBody": pem(m.rsa1024_legacy)}},
                    "payments-2026": {"ServerCertificate": {"CertificateBody": pem(m.rsa3072),
                                                            "CertificateChain": pem(m.ca)}}}}},
        }
    }


# ========================================================================== GCP ==
def gcp() -> dict:
    prod, analytics = "qsafe-demo-prod", "qsafe-demo-analytics"

    def req(parent: str) -> str:   # FakeClient keys __by_arg__ on str(first kwarg value) = str(request dict)
        return str({"parent": parent})

    def ring(project, loc, name):
        return f"projects/{project}/locations/{loc}/keyRings/{name}"

    def ck(ring_name, kname, purpose, alg, protection="SOFTWARE", rotation_days=None, state="ENABLED"):
        k = {"name": f"{ring_name}/cryptoKeys/{kname}", "purpose": purpose,
             "version_template": {"algorithm": alg, "protection_level": protection},
             "primary": {"name": f"{ring_name}/cryptoKeys/{kname}/cryptoKeyVersions/1", "state": state}
             if purpose == "ENCRYPT_DECRYPT" else None, "create_time": "2025-01-10T00:00:00Z"}
        if rotation_days:
            k["rotation_period"] = {"seconds": rotation_days * 86400}
            k["next_rotation_time"] = "2027-01-15T00:00:00+00:00"
        return k

    r_app = ring(prod, "global", "app-keys")
    r_pq = ring(prod, "global", "pq-pilot")
    r_us = ring(prod, "us-east1", "data-keys")
    return {"kms_client": {"*": {
        "list_key_rings": {"__by_arg__": {
            req(f"projects/{prod}/locations/global"): [{"name": r_app}, {"name": r_pq}],
            req(f"projects/{prod}/locations/us-east1"): [{"name": r_us}],
            req(f"projects/{analytics}/locations/global"): [],
            req(f"projects/{analytics}/locations/us-east1"): {"__raise__": {
                "message": "403 Permission 'cloudkms.keyRings.list' denied on resource "
                           f"'projects/{analytics}/locations/us-east1'", "status_code": 403,
                "code": "PERMISSION_DENIED"}},
        }},
        "list_crypto_keys": {"__by_arg__": {
            req(r_app): [
                ck(r_app, "orders-cmek", "ENCRYPT_DECRYPT", "GOOGLE_SYMMETRIC_ENCRYPTION", "HSM", rotation_days=90),
                ck(r_app, "logs-cmek", "ENCRYPT_DECRYPT", "GOOGLE_SYMMETRIC_ENCRYPTION"),  # no rotation
                ck(r_app, "code-signing-rsa", "ASYMMETRIC_SIGN", "RSA_SIGN_PKCS1_2048_SHA256", "HSM"),
                ck(r_app, "token-signing-ec", "ASYMMETRIC_SIGN", "EC_SIGN_P256_SHA256"),
                ck(r_app, "envelope-rsa-oaep", "ASYMMETRIC_DECRYPT", "RSA_DECRYPT_OAEP_3072_SHA256"),
                ck(r_app, "webhook-hmac", "MAC", "HMAC_SHA256"),
                ck(r_app, "legacy-webhook-hmac-sha1", "MAC", "HMAC_SHA1"),                  # legacy HMAC
                ck(r_app, "partner-envelope-rsa2048", "ASYMMETRIC_DECRYPT", "RSA_DECRYPT_OAEP_2048_SHA1"),
            ],
            req(r_pq): [
                ck(r_pq, "firmware-mldsa", "ASYMMETRIC_SIGN", "PQ_SIGN_ML_DSA_65", "HSM"),
                ck(r_pq, "kem-mlkem768", "KEY_ENCAPSULATION", "ML_KEM_768"),
                ck(r_pq, "kem-xwing", "KEY_ENCAPSULATION", "KEM_XWING"),
                ck(r_pq, "archive-slhdsa", "ASYMMETRIC_SIGN", "PQ_SIGN_SLH_DSA_SHA2_128S"),
            ],
            req(r_us): [
                ck(r_us, "bq-cmek", "ENCRYPT_DECRYPT", "GOOGLE_SYMMETRIC_ENCRYPTION", "EXTERNAL", rotation_days=365),
                ck(r_us, "legacy-ec-secp256k1", "ASYMMETRIC_SIGN", "EC_SIGN_SECP256K1_SHA256"),
                ck(r_us, "backups-cmek", "ENCRYPT_DECRYPT", "GOOGLE_SYMMETRIC_ENCRYPTION", "HSM"),  # no rotation
                ck(r_us, "retired-cmek", "ENCRYPT_DECRYPT", "GOOGLE_SYMMETRIC_ENCRYPTION", state="DISABLED"),
            ],
        }},
    }}}


# ==================================================================== Snowflake ==
def snowflake() -> dict:
    return {"queries": {
        "SELECT CURRENT_ACCOUNT()": {"columns": ["CURRENT_ACCOUNT()", "CURRENT_REGION()", "CURRENT_ROLE()",
                                                "CURRENT_USER()"],
                                    "rows": [["QSAFE_DEMO", "AWS_US_EAST_1", "SECURITY_AUDITOR", "CBOM_SCANNER"]]},
        "SHOW PARAMETERS IN ACCOUNT": {
            "columns": ["key", "value", "default", "level", "description", "type"],
            "rows": [["CLIENT_ENCRYPTION_KEY_SIZE", "128", "128", "", "Size of the AES key for client-side "
                      "encryption of staged files", "NUMBER"],
                     ["PERIODIC_DATA_REKEYING", "false", "false", "", "Re-encrypt data older than one year",
                      "BOOLEAN"],
                     ["NETWORK_POLICY", "corp_only", "", "ACCOUNT", "Network policy", "STRING"],
                     ["REQUIRE_STORAGE_INTEGRATION_FOR_STAGE_CREATION", "false", "false", "", "", "BOOLEAN"]]},
        "SYSTEM$GET_CMK_INFO()": {"columns": ["SYSTEM$GET_CMK_INFO()"],
                                  "rows": [["This account has not been pre-registered with a customer-managed key "
                                            "(Tri-Secret Secure)."]]},
        "SHOW STAGES IN ACCOUNT": {
            "columns": ["created_on", "name", "database_name", "schema_name", "url", "has_credentials",
                        "has_encryption_key", "owner", "comment", "region", "type", "cloud",
                        "storage_integration"],
            "rows": [["2025-04-01 10:00:00", "ORDERS_LOAD", "ANALYTICS", "RAW", "", "N", "N", "LOADER", "",
                      None, "INTERNAL", None, None],
                     ["2025-05-12 09:30:00", "PARTNER_EXPORT_S3", "ANALYTICS", "EXPORTS",
                      "s3://qsafe-demo-partner-exports/", "N", "Y", "LOADER", "", "us-east-1", "EXTERNAL", "AWS",
                      "S3_PARTNER_INT"],
                     ["2025-06-01 08:00:00", "TMP_UPLOADS", "STAGING", "PUBLIC", "", "N", "N", "ETL", "",
                      None, "INTERNAL TEMPORARY", None, None]]},
    }}


# ====================================================================== Network ==
def network(m: Material) -> dict:
    modern_chain = [der(m.ec_leaf).hex(), der(m.ca).hex()]
    return {"endpoints": {
        # modern web front end: TLS 1.2 + 1.3, ECDHE-only AEAD suites, trusted chain
        "10.20.0.10:443": {
            "versions": {"TLS1.3": ["TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256"],
                         "TLS1.2": ["ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-ECDSA-AES128-GCM-SHA256",
                                    "ECDHE-ECDSA-CHACHA20-POLY1305"]},
            "chain_der_hex": modern_chain, "trusted": True},
        # legacy appliance: TLS 1.0/1.1 accepted, 3DES + static RSA, expired RSA-1024/SHA-1 self-signed cert
        "10.20.0.11:443": {
            "versions": {"TLS1.2": ["AES256-SHA256", "ECDHE-RSA-AES128-SHA", "DES-CBC3-SHA"],
                         "TLS1.1": ["AES128-SHA", "DES-CBC3-SHA"],
                         "TLS1.0": ["AES128-SHA", "DES-CBC3-SHA", "EDH-RSA-DES-CBC3-SHA"]},
            "chain_der_hex": [der(m.rsa1024_legacy).hex()], "trusted": False,
            "trust_error": "self-signed certificate"},
        # portal: RSA-2048 cert expiring within 20 days
        "10.20.0.12:8443": {
            "versions": {"TLS1.3": ["TLS_AES_128_GCM_SHA256"],
                         "TLS1.2": ["ECDHE-RSA-AES128-GCM-SHA256", "ECDHE-RSA-AES256-GCM-SHA384"]},
            "chain_der_hex": [der(m.rsa2048_soon).hex(), der(m.ca).hex()], "trusted": True},
        # SSH on the modern host: PQ hybrid KEX first, modern ciphers
        "10.20.0.10:22": {"ssh": {
            "banner": "SSH-2.0-OpenSSH_9.9",
            "kex": ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256", "ecdh-sha2-nistp256",
                    "ext-info-s", "kex-strict-s-v00@openssh.com"],
            "hostkey": ["ssh-ed25519", "rsa-sha2-512", "rsa-sha2-256"],
            "enc_c2s": ["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com", "aes128-ctr"],
            "enc_s2c": ["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com", "aes128-ctr"],
            "mac_c2s": ["hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com"],
            "mac_s2c": ["hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com"]}},
        # legacy bastion: group1-sha1, ssh-rsa, CBC/3DES, hmac-md5 — alongside a PQ hybrid KEX
        "10.20.0.20:22": {"ssh": {
            "banner": "SSH-2.0-OpenSSH_7.4",
            "kex": ["mlkem768x25519-sha256", "curve25519-sha256", "diffie-hellman-group14-sha1",
                    "diffie-hellman-group1-sha1", "diffie-hellman-group-exchange-sha1"],
            "hostkey": ["ssh-rsa", "ssh-dss", "ecdsa-sha2-nistp256"],
            "enc_c2s": ["aes128-ctr", "aes256-cbc", "3des-cbc"],
            "enc_s2c": ["aes128-ctr", "aes256-cbc", "3des-cbc"],
            "mac_c2s": ["hmac-sha1", "hmac-md5", "hmac-sha2-256"],
            "mac_s2c": ["hmac-sha1", "hmac-md5", "hmac-sha2-256"]}},
        # 10.20.0.11:22 and 10.20.0.30:443 are absent => probed as closed/filtered (resource status skipped)
    }}


# ========================================================================= Host ==
def openssh_private_key(priv: ed25519.Ed25519PrivateKey, encrypt: bool) -> str:
    enc = serialization.BestAvailableEncryption(FIXTURE_ONLY_PASSPHRASE) if encrypt else serialization.NoEncryption()
    return priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, enc).decode()


def host(m: Material) -> dict:
    pk = serialization.PrivateFormat
    enc_pem = serialization.Encoding.PEM
    none = serialization.NoEncryption()
    web_key = m.rsa2048_key.private_bytes(enc_pem, pk.PKCS8, none).decode()
    legacy_key = m.rsa1024_key.private_bytes(enc_pem, pk.TraditionalOpenSSL, none).decode()  # "RSA PRIVATE KEY"
    api_key_enc = m.rsa3072_key.private_bytes(enc_pem, pk.PKCS8,
                                              serialization.BestAvailableEncryption(FIXTURE_ONLY_PASSPHRASE)).decode()
    ec_key = m.ec_leaf_key.private_bytes(enc_pem, pk.TraditionalOpenSSL, none).decode()       # "EC PRIVATE KEY"
    ssh_ed = ed25519.Ed25519PrivateKey.generate()
    ssh_rsa_pub = rsa_key(2048).public_key().public_bytes(serialization.Encoding.OpenSSH,
                                                          serialization.PublicFormat.OpenSSH).decode()
    ssh_ed_pub = ssh_ed.public_key().public_bytes(serialization.Encoding.OpenSSH,
                                                  serialization.PublicFormat.OpenSSH).decode()
    deploy_ed = ed25519.Ed25519PrivateKey.generate()
    signing_pub = m.rsa4096_pub.public_bytes(enc_pem, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    jks_magic = (b"\xfe\xed\xfe\xed" + struct.pack(">II", 2, 1) + b"\x00" * 24).hex()
    p12_blob = (b"\x30\x82\x04\x00\x02\x01\x03" + b"\x00" * 32).hex()
    files = {
        "/etc/ssl/certs/internal-root-ca.crt": {"hex": der(m.ca).hex(), "mode": "0644"},
        "/etc/ssl/certs/legacy-partner.pem": {"text": pem(m.rsa1024_legacy), "mode": "0644"},
        "/etc/ssl/certs/portal-fullchain.pem": {"text": pem(m.rsa2048_soon) + pem(m.ca), "mode": "0644"},
        "/etc/ssl/certs/mgmt-ed25519.pem": {"text": pem(m.ed_cert), "mode": "0644"},
        "/etc/ssl/private/portal.key": {"text": web_key, "mode": "0600"},
        "/etc/ssl/private/legacy-partner.key": {"text": legacy_key, "mode": "0644"},   # world-readable
        "/etc/pki/tls/private/payments-api.key": {"text": api_key_enc, "mode": "0600"},  # encrypted PKCS#8
        "/etc/pki/tls/private/api-ec.key": {"text": ec_key, "mode": "0640"},
        "/etc/pki/tls/certs/payments-api.crt": {"text": pem(m.rsa3072), "mode": "0644"},
        "/etc/pki/tls/certs/code-signing-pub.pem": {"text": signing_pub, "mode": "0644"},
        "/etc/ssh/ssh_host_ed25519_key": {"text": openssh_private_key(ssh_ed, False), "mode": "0600"},
        "/etc/ssh/ssh_host_ed25519_key.pub": {"text": ssh_ed_pub + " root@bastion-01\n", "mode": "0644"},
        "/etc/ssh/ssh_host_rsa_key.pub": {"text": ssh_rsa_pub + " root@bastion-01\n", "mode": "0644"},
        "/etc/ssh/sshd_config": {"text": (
            "# managed by config-mgmt\nPort 22\nProtocol 2\nPermitRootLogin no\n"
            "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256,diffie-hellman-group14-sha1,"
            "diffie-hellman-group1-sha1\n"
            "Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-cbc,3des-cbc\n"
            "MACs hmac-sha2-256-etm@openssh.com,hmac-sha1,hmac-md5\n"
            "HostKeyAlgorithms ssh-ed25519,rsa-sha2-512,ssh-rsa\n"), "mode": "0644"},
        "/etc/nginx/nginx.conf": {"text": (
            "user nginx;\nworker_processes auto;\nhttp {\n"
            "    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n"
            "    ssl_ciphers 'ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-SHA:DES-CBC3-SHA:!RC4:!aNULL';\n"
            "    ssl_prefer_server_ciphers on;\n    include /etc/nginx/conf.d/*.conf;\n}\n"), "mode": "0644"},
        "/etc/nginx/conf.d/api.conf": {"text": (
            "server {\n    listen 443 ssl;\n    server_name api.qsafe-demo.example;\n"
            "    ssl_certificate /etc/pki/tls/certs/payments-api.crt;\n"
            "    ssl_certificate_key /etc/pki/tls/private/payments-api.key;\n"
            "    ssl_protocols TLSv1.2 TLSv1.3;\n"
            "    ssl_ciphers 'ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305';\n}\n"), "mode": "0644"},
        "/etc/postgresql/16/main/postgresql.conf": {"text": (
            "listen_addresses = '*'\nssl = on\nssl_cert_file = '/etc/ssl/certs/portal-fullchain.pem'\n"
            "ssl_min_protocol_version = 'TLSv1.2'\nssl_ciphers = 'HIGH:MEDIUM:+3DES:!aNULL'\n"
            "password_encryption = md5\n"), "mode": "0644"},
        "/opt/app/conf/keystore.jks": {"hex": jks_magic, "mode": "0640"},
        "/opt/app/conf/client-auth.p12": {"hex": p12_blob, "mode": "0600"},
        "/opt/app/deploy/id_ed25519": {"text": openssh_private_key(deploy_ed, True), "mode": "0600"},
        "/opt/app/README.txt": {"text": "not a crypto file\n", "mode": "0644"},
    }
    return {"files": files}


# =================================================================== Kubernetes ==
def kubernetes() -> dict:
    def secret(ns, name, cert_name=None, issuer=None, cn=None):
        ann = {}
        if cert_name:
            ann = {"cert-manager.io/certificate-name": cert_name, "cert-manager.io/issuer-name": issuer,
                   "cert-manager.io/issuer-kind": "ClusterIssuer", "cert-manager.io/common-name": cn}
        return {"apiVersion": "meta.k8s.io/v1", "kind": "PartialObjectMetadata",
                "metadata": {"name": name, "namespace": ns, "annotations": ann,
                             "creationTimestamp": "2026-01-10T00:00:00Z"}}

    certs = [
        {"metadata": {"name": "api-tls", "namespace": "payments"},
         "spec": {"secretName": "api-tls", "commonName": "api.qsafe-demo.example",
                  "dnsNames": ["api.qsafe-demo.example"], "issuerRef": {"kind": "ClusterIssuer", "name": "letsencrypt-prod"},
                  "privateKey": {"algorithm": "ECDSA", "size": 256, "rotationPolicy": "Always"}},
         "status": {"notBefore": "2026-10-01T00:00:00Z", "notAfter": "2027-01-01T00:00:00Z"}},
        {"metadata": {"name": "web-tls", "namespace": "web"},     # no explicit algorithm -> documented default
         "spec": {"secretName": "web-tls", "commonName": "www.qsafe-demo.example",
                  "dnsNames": ["www.qsafe-demo.example"], "issuerRef": {"kind": "ClusterIssuer", "name": "internal-ca"}},
         "status": {"notBefore": "2026-09-20T00:00:00Z", "notAfter": "2026-12-20T00:00:00Z"}},
        {"metadata": {"name": "legacy-mtls", "namespace": "legacy"},
         "spec": {"secretName": "legacy-mtls", "commonName": "legacy.svc.cluster.local",
                  "dnsNames": ["legacy.svc.cluster.local"], "issuerRef": {"kind": "Issuer", "name": "legacy-selfsigned"},
                  "privateKey": {"algorithm": "RSA", "size": 2048, "rotationPolicy": "Never"}},
         "status": {"notBefore": "2025-11-01T00:00:00Z", "notAfter": "2026-11-01T00:00:00Z"}},
        {"metadata": {"name": "mesh-gw-ed25519", "namespace": "istio-system"},
         "spec": {"secretName": "mesh-gw-ed25519", "commonName": "gw.mesh.internal",
                  "issuerRef": {"kind": "ClusterIssuer", "name": "internal-ca"},
                  "privateKey": {"algorithm": "Ed25519"}},
         "status": {"notBefore": "2026-08-01T00:00:00Z", "notAfter": "2027-08-01T00:00:00Z"}},
    ]
    ingresses = [
        {"metadata": {"name": "api", "namespace": "payments"},
         "spec": {"tls": [{"hosts": ["api.qsafe-demo.example"], "secretName": "api-tls"}],
                  "rules": [{"host": "api.qsafe-demo.example"}]}},
        {"metadata": {"name": "web", "namespace": "web"},
         "spec": {"tls": [{"hosts": ["www.qsafe-demo.example"], "secretName": "web-tls"}],
                  "rules": [{"host": "www.qsafe-demo.example"}]}},
        {"metadata": {"name": "legacy-admin", "namespace": "legacy"},       # no TLS
         "spec": {"rules": [{"host": "legacy-admin.qsafe-demo.example"}]}},
    ]
    peer_auth = [
        {"metadata": {"name": "default", "namespace": "istio-system"}, "spec": {"mtls": {"mode": "STRICT"}}},
        {"metadata": {"name": "legacy-permissive", "namespace": "legacy"},
         "spec": {"selector": {"matchLabels": {"app": "legacy-billing"}}, "mtls": {"mode": "PERMISSIVE"}}},
    ]
    return {
        "version": {"*": {"get_code": {"git_version": "v1.31.2", "platform": "linux/amd64"}}},
        "core": {"*": {
            "list_secret_for_all_namespaces": {
                "kind": "PartialObjectMetadataList", "apiVersion": "meta.k8s.io/v1", "metadata": {},
                "items": [secret("payments", "api-tls", "api-tls", "letsencrypt-prod", "api.qsafe-demo.example"),
                          secret("web", "web-tls", "web-tls", "internal-ca", "www.qsafe-demo.example"),
                          secret("legacy", "legacy-mtls", "legacy-mtls", "legacy-selfsigned",
                                 "legacy.svc.cluster.local"),
                          secret("legacy", "manually-uploaded-tls")]},
            "list_namespaced_secret": {"__by_arg__": {"*": {"items": [], "metadata": {}}}}}},
        "networking": {"*": {"list_ingress_for_all_namespaces": {"items": ingresses, "metadata": {}}}},
        "custom": {"*": {"list_cluster_custom_object": {"__by_arg__": {
            "cert-manager.io": {"apiVersion": "cert-manager.io/v1", "kind": "CertificateList", "items": certs,
                                "metadata": {}},
            "security.istio.io": {"apiVersion": "security.istio.io/v1", "kind": "PeerAuthenticationList",
                                  "items": peer_auth, "metadata": {}}}}}},
    }


# ===================================================================== Database ==
def postgres() -> dict:
    return {"queries": {
        "SELECT VERSION()": {"columns": ["version"], "rows": [[
            "PostgreSQL 16.4 on x86_64-pc-linux-gnu, compiled by gcc (GCC) 11.4.1, 64-bit"]]},
        "FROM PG_SETTINGS": {"columns": ["name", "setting"], "rows": [
            ["ssl", "on"], ["ssl_min_protocol_version", "TLSv1.2"], ["ssl_max_protocol_version", ""],
            ["ssl_ciphers", "HIGH:MEDIUM:+3DES:!aNULL"], ["password_encryption", "md5"]]},
        "FROM PG_STAT_SSL": {"columns": ["ssl", "version", "cipher", "bits"],
                             "rows": [[True, "TLSv1.3", "TLS_AES_256_GCM_SHA384", 256]]},
    }}


def mysql() -> dict:
    return {"queries": {
        "SELECT VERSION()": {"columns": ["version()"], "rows": [["8.0.36"]]},
        "SHOW GLOBAL VARIABLES": {"columns": ["Variable_name", "Value"], "rows": [
            ["tls_version", "TLSv1,TLSv1.1,TLSv1.2"], ["require_secure_transport", "OFF"],
            ["ssl_cipher", ""], ["default_authentication_plugin", "mysql_native_password"]]},
        "SHOW SESSION STATUS": {"columns": ["Variable_name", "Value"], "rows": [
            ["Ssl_version", "TLSv1.2"], ["Ssl_cipher", "ECDHE-RSA-AES256-GCM-SHA384"]]},
    }}


# ============================================================ application repo ==
FAKE_PEM_BODY = "\n".join(["FAKEFIXTUREKEYMATERIALDONOTUSE" + "A" * 34] * 3)


def app_repo(m: Material) -> dict[str, str]:
    """Relative path -> file content for the fake application repository."""
    return {
        "README.md": "# acme-payments (fixture repository)\n\nFake code used to exercise the application collector.\n",
        "requirements.txt": "cryptography==42.0.5\npycryptodome==3.20.0\npyjwt==2.8.0\nrequests==2.32.3\n"
                            "paramiko==3.4.0\nflask==3.0.3\n",
        "package.json": json.dumps({"name": "acme-web", "version": "1.4.0", "dependencies": {
            "jsonwebtoken": "^9.0.2", "crypto-js": "^4.2.0", "node-forge": "^1.3.1", "express": "^4.19.2"},
            "devDependencies": {"@noble/post-quantum": "^0.2.0"}}, indent=2) + "\n",
        "pom.xml": (
            "<project>\n  <modelVersion>4.0.0</modelVersion>\n  <groupId>com.acme</groupId>\n"
            "  <artifactId>payments-core</artifactId>\n  <version>2.3.0</version>\n  <dependencies>\n"
            "    <dependency>\n      <groupId>org.bouncycastle</groupId>\n"
            "      <artifactId>bcprov-jdk18on</artifactId>\n      <version>1.78</version>\n    </dependency>\n"
            "    <dependency>\n      <groupId>io.jsonwebtoken</groupId>\n      <artifactId>jjwt-api</artifactId>\n"
            "      <version>0.12.5</version>\n    </dependency>\n  </dependencies>\n</project>\n"),
        "services/gateway/go.mod": (
            "module github.com/acme/gateway\n\ngo 1.24\n\nrequire (\n\tgolang.org/x/crypto v0.31.0\n"
            "\tgithub.com/cloudflare/circl v1.5.0\n)\n"),
        "app/__init__.py": "",
        "app/crypto_utils.py": '''"""Crypto helpers for the payments service (fixture code)."""
import hashlib
import random
import ssl

import jwt
import requests
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def legacy_checksum(data: bytes) -> str:
    # kept for compatibility with the 2015 partner feed
    return hashlib.md5(data).hexdigest()


def document_digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def encrypt_record(key: bytes, nonce: bytes, plaintext: bytes) -> bytes:
    return AESGCM(key).encrypt(nonce, plaintext, None)


def encrypt_blob_gcm(key: bytes, iv: bytes):
    return Cipher(algorithms.AES(key), modes.GCM(iv)).encryptor()


def encrypt_legacy_blob(key: bytes):
    return Cipher(algorithms.AES(key), modes.ECB()).encryptor()


def make_reset_token() -> str:
    reset_token = str(random.random())[2:]
    return reset_token


def issue_debug_token(claims: dict) -> str:
    return jwt.encode(claims, None, algorithm="none")


def issue_service_token(claims: dict, key: str) -> str:
    return jwt.encode(claims, key, algorithm="HS256")


def legacy_tls_context() -> ssl.SSLContext:
    return ssl.SSLContext(ssl.PROTOCOL_TLSv1)


def fetch_partner_rates(url: str) -> dict:
    return requests.get(url, timeout=10, verify=False).json()
''',
        "app/settings.py": '''"""Service settings (fixture)."""
import os

DATABASE_URL = os.environ.get("DATABASE_URL", "postgresql://localhost/payments")
# hard-coded key left over from a prototype (fake value for scanner fixtures)
SIGNING_KEY = "FAKEFIXTUREVALUE0123456789abcdefABCDEF"
SESSION_COOKIE_SECURE = True
''',
        "app/keys.py": '''"""A developer once pasted a key here (fake, truncated body)."""
DEV_PRIVATE_KEY = """-----BEGIN RSA PRIVATE KEY-----
FAKEFIXTUREKEYMATERIALDONOTUSEFAKEFIXTUREKEYMATERIALDONOTUSE
-----END RSA PRIVATE KEY-----"""
''',
        "src/main/java/com/acme/payments/LegacyCrypto.java": '''package com.acme.payments;

import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.util.Random;
import javax.crypto.Cipher;
import javax.net.ssl.SSLContext;

public class LegacyCrypto {

    public byte[] encryptCardData(byte[] key, byte[] pan) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        return cipher.doFinal(pan);
    }

    public byte[] encryptModern(byte[] key, byte[] data) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        return cipher.doFinal(data);
    }

    public byte[] fingerprint(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-1");
        return md.digest(data);
    }

    public void generateSigningKey() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(1024);
        kpg.generateKeyPair();
    }

    public Signature verifier() throws Exception {
        return Signature.getInstance("SHA256withECDSA");
    }

    public SSLContext partnerContext() throws Exception {
        return SSLContext.getInstance("TLSv1");
    }

    public long sessionToken() {
        Random rnd = new Random(); long token = rnd.nextLong();
        return token;
    }
}
''',
        "web/auth.js": '''const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const https = require('https');

function legacyHash(s) {
  return crypto.createHash('md5').update(s).digest('hex');
}

function encryptLegacy(key, iv, data) {
  const c = crypto.createCipheriv('des-ede3-cbc', key, iv);
  return Buffer.concat([c.update(data), c.final()]);
}

function encryptModern(key, iv, data) {
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  return Buffer.concat([c.update(data), c.final()]);
}

function verifyToken(token, key) {
  return jwt.verify(token, key, { algorithms: ['none', 'HS256'] });
}

function csrfToken() {
  const csrfToken = Math.random().toString(36).slice(2);
  return csrfToken;
}

const agent = new https.Agent({ rejectUnauthorized: false });

module.exports = { legacyHash, encryptLegacy, encryptModern, verifyToken, csrfToken, agent };
''',
        "services/gateway/main.go": '''package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
	"net/http"
)

func newClient() *http.Client {
	cfg := &tls.Config{
		MinVersion:         tls.VersionTLS10,
		InsecureSkipVerify: true,
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
}

func keys() {
	_, _ = rsa.GenerateKey(rand.Reader, 2048)
	_, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, _ = mlkem.GenerateKey768()
	_ = sha1.Sum([]byte("legacy"))
}

func main() { _ = newClient(); keys() }
''',
        "config/nginx.conf": (
            "server {\n    listen 443 ssl;\n    ssl_protocols TLSv1.1 TLSv1.2;\n"
            "    ssl_ciphers 'ECDHE-RSA-AES128-GCM-SHA256:AES128-SHA:DES-CBC3-SHA';\n}\n"),
        "certs/dev-server.pem": pem(m.dev_cert) + "-----BEGIN PRIVATE KEY-----\n" + FAKE_PEM_BODY +
                                "\n-----END PRIVATE KEY-----\n",
        "certs/partner-ca.crt": pem(m.rsa1024_legacy),
        "tests/vectors.py": '''import hashlib

KNOWN_ANSWER = hashlib.sha1(b"abc").hexdigest()
''',
    }


# ========================================================================= main ==
def write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    print(f"wrote {path.relative_to(ROOT)}")


def main() -> int:
    m = Material()
    write_json(FIX / "azure" / "default.json", azure(m))
    write_json(FIX / "aws" / "default.json", aws(m))
    write_json(FIX / "gcp" / "default.json", gcp())
    write_json(FIX / "snowflake" / "default.json", snowflake())
    write_json(FIX / "network" / "default.json", network(m))
    write_json(FIX / "host" / "default.json", host(m))
    write_json(FIX / "kubernetes" / "default.json", kubernetes())
    write_json(FIX / "database" / "default.json", postgres())
    write_json(FIX / "database" / "mysql.json", mysql())
    repo = FIX / "application" / "repo"   # ApplicationCollector default fixture directory
    if repo.exists():
        shutil.rmtree(repo)
    for rel, text in app_repo(m).items():
        p = repo / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {repo.relative_to(ROOT)}/ ({len(app_repo(m))} files)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
