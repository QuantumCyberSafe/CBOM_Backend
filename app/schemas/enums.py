"""Shared enumerations. String-valued so they serialise cleanly into JSON/DB."""
from __future__ import annotations

from enum import Enum


class Provider(str, Enum):
    AZURE = "azure"
    AWS = "aws"
    GCP = "gcp"
    SNOWFLAKE = "snowflake"
    NETWORK = "network"
    HOST = "host"
    APPLICATION = "application"
    KUBERNETES = "kubernetes"
    DATABASE = "database"


class Layer(str, Enum):
    CLOUD = "cloud"
    SNOWFLAKE = "snowflake"
    NETWORK = "network"
    HOST = "host"
    APPLICATION = "application"
    KUBERNETES = "kubernetes"
    DATABASE = "database"


PROVIDER_LAYER = {
    Provider.AZURE: Layer.CLOUD, Provider.AWS: Layer.CLOUD, Provider.GCP: Layer.CLOUD,
    Provider.SNOWFLAKE: Layer.SNOWFLAKE, Provider.NETWORK: Layer.NETWORK, Provider.HOST: Layer.HOST,
    Provider.APPLICATION: Layer.APPLICATION, Provider.KUBERNETES: Layer.KUBERNETES,
    Provider.DATABASE: Layer.DATABASE,
}


class AssetType(str, Enum):
    KEY = "key"                                  # KMS/Key Vault/HSM keys, key files, cert-manager keys
    CERTIFICATE = "certificate"
    PROTOCOL = "protocol"                        # TLS/SSH endpoints or TLS policies
    ALGORITHM = "algorithm"                      # algorithm usage (code, config directives)
    LIBRARY = "library"                          # cryptographic library dependency
    ENCRYPTION_CONFIGURATION = "encryption_configuration"
    SECRET_METADATA = "secret_metadata"          # metadata only, never values
    KEYSTORE = "keystore"
    KEY_MANAGEMENT_SERVICE = "key_management_service"  # vault / HSM / key ring container


class CryptoPurpose(str, Enum):
    ENCRYPTION = "encryption"
    SIGNATURE = "signature"
    KEY_EXCHANGE = "key_exchange"
    KEY_WRAPPING = "key_wrapping"
    HASHING = "hashing"
    MAC = "mac"
    KEY_DERIVATION = "key_derivation"
    PASSWORD_HASHING = "password_hashing"
    TRANSPORT_SECURITY = "transport_security"
    AUTHENTICATION = "authentication"
    RANDOM_GENERATION = "random_generation"
    KEY_STORAGE = "key_storage"
    DATA_AT_REST = "data_at_rest_encryption"
    UNKNOWN = "unknown"


class EvidenceStatus(str, Enum):
    OBSERVED = "observed"                         # read live from the target
    CONFIGURED = "configured"                     # declared in a config file / manifest (runtime unverified)
    STATIC_ANALYSIS = "static_analysis"           # found in source code
    PROVIDER_DOCUMENTED = "provider_documented"   # vendor-documented behaviour / default
    UNAVAILABLE = "unavailable"                   # could not be read


class Confidence(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    UNKNOWN = "unknown"


class Exposure(str, Enum):
    INTERNET = "internet"
    NETWORK_REACHABLE = "network_reachable"   # reached by the scanner; public exposure not proven
    INTERNAL = "internal"
    UNKNOWN = "unknown"


class ClassicalStatus(str, Enum):
    RECOMMENDED = "recommended"
    ACCEPTABLE = "acceptable"
    LEGACY = "legacy"          # still secure-ish but discouraged (e.g. HMAC-SHA1, AES-CBC w/o MAC)
    DEPRECATED = "deprecated"  # formally deprecated (TLS 1.0/1.1, 3DES, DSA)
    WEAK = "weak"              # insufficient parameters (RSA<2048, DH<2048, ECB)
    BROKEN = "broken"          # practically broken (MD5, RC4, DES, SSLv3)
    UNKNOWN = "unknown"
    NOT_APPLICABLE = "not_applicable"


class QuantumClass(str, Enum):
    POST_QUANTUM = "post_quantum"                    # ML-KEM, ML-DSA, SLH-DSA, FN-DSA, hybrid PQ
    CLASSICAL = "classical"                          # classical, not broken by Shor (AES, SHA-2, HMAC)
    QUANTUM_VULNERABLE = "quantum_vulnerable"        # RSA, ECC, DH, DSA (Shor)
    UNKNOWN = "unknown"                              # algorithm seen but not classifiable
    NOT_ASSESSED = "not_assessed"                    # no cryptographic evidence available


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"
    UNKNOWN = "unknown"


SEVERITY_ORDER = [Severity.UNKNOWN, Severity.INFORMATIONAL, Severity.LOW, Severity.MEDIUM,
                  Severity.HIGH, Severity.CRITICAL]
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITY_ORDER)}


class FindingStatus(str, Enum):
    CONFIRMED_WEAKNESS = "confirmed_weakness"
    POTENTIAL_RISK = "potential_risk"
    INFORMATIONAL = "informational"
    UNKNOWN = "unknown"
    NOT_ASSESSED = "not_assessed"


class ResourceStatus(str, Enum):
    INSPECTED = "inspected"
    PARTIAL = "partial"
    INACCESSIBLE = "inaccessible"
    UNSUPPORTED = "unsupported"
    SKIPPED = "skipped"


class ProviderRunStatus(str, Enum):
    SUCCESS = "success"
    PARTIAL = "partial"
    FAILED = "failed"
    SKIPPED = "skipped"
    CANCELLED = "cancelled"


class ScanStatus(str, Enum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    PARTIAL = "partial"      # completed, but one or more providers/resources could not be fully assessed
    FAILED = "failed"
    CANCELLED = "cancelled"


TERMINAL_SCAN_STATUSES = {ScanStatus.COMPLETED, ScanStatus.PARTIAL, ScanStatus.FAILED, ScanStatus.CANCELLED}


class Role(str, Enum):
    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"
