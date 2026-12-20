"""Per-provider scan settings (non-secret) and credentials (secret) input models.

Secrets are ``SecretStr`` so they never render in reprs/logs; they are split off at the
service layer, encrypted, and never returned by the API.
"""
from __future__ import annotations

import ipaddress
import re
from typing import Annotated, Any, Literal, Union

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator, model_validator

_NAME = re.compile(r"^[A-Za-z0-9._\-:/@]+$")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class _ProviderBase(_Strict):
    keep_credentials: bool = Field(
        False, description="Configuration update only: keep the encrypted credentials already stored for this "
                           "provider/label instead of sending them again. Must not be combined with credentials.")

    def _needs_credentials(self) -> bool:
        """Credential presence is only enforced when the caller is not reusing stored credentials."""
        if self.keep_credentials and getattr(self, "credentials", None) is not None:
            raise ValueError("keep_credentials cannot be combined with credentials")
        return not self.keep_credentials


# ============================================================ threat telemetry ==
THREAT_LOOKBACK_FIELD = dict(ge=1, le=2160, description="Threat telemetry look-back window in hours (max 90 days)")
THREAT_MAX_EVENTS_FIELD = dict(ge=1, le=10000, description="Maximum events read per telemetry source and scope")
_GUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")

# ======================================================================= Azure ==
AzureThreatSource = Literal["defender", "activity_log", "entra_signin", "entra_audit", "keyvault_diagnostics"]
AzureComponent = Literal["key_vault", "managed_hsm", "storage", "app_service", "sql", "application_gateway"]


class AzureSettings(_Strict):
    subscription_ids: list[str] = Field(default_factory=list, description="Empty = all subscriptions visible "
                                                                          "to the identity")
    resource_groups: list[str] = Field(default_factory=list, description="Optional resource-group filter")
    key_vault_names: list[str] = Field(default_factory=list,
                                       description="Optional explicit vault names (data-plane only scan "
                                                   "when no subscription access)")
    components: list[AzureComponent] = Field(
        default_factory=lambda: ["key_vault", "managed_hsm", "storage", "app_service", "sql",
                                 "application_gateway"])
    include_secret_metadata: bool = True
    max_items_per_vault: int = Field(5000, ge=1, le=100000)
    threat_sources: list[AzureThreatSource] = Field(
        default_factory=list, description="Opt-in threat telemetry sources (empty = cryptographic discovery only)")
    log_analytics_workspace_ids: list[str] = Field(
        default_factory=list, description="Log Analytics workspace ids for Entra sign-in/audit and Key Vault logs")
    threat_lookback_hours: int = Field(24, **THREAT_LOOKBACK_FIELD)
    threat_max_events: int = Field(500, **THREAT_MAX_EVENTS_FIELD)
    fixture_name: str | None = None

    @field_validator("log_analytics_workspace_ids")
    @classmethod
    def _workspaces(cls, v):
        for w in v:
            if not _GUID.match(w):
                raise ValueError("log analytics workspace ids must be GUIDs")
        return v


class AzureCredentials(_Strict):
    tenant_id: str | None = None
    client_id: str | None = None
    client_secret: SecretStr | None = None


class AzureProviderConfig(_ProviderBase):
    provider: Literal["azure"]
    label: str | None = None
    enabled: bool = True
    auth_method: Literal["service_principal", "azure_cli", "managed_identity", "default", "fixture"]
    settings: AzureSettings = Field(default_factory=AzureSettings)
    credentials: AzureCredentials | None = None

    @model_validator(mode="after")
    def _check(self):
        if self.auth_method == "service_principal" and self._needs_credentials():
            c = self.credentials
            if not c or not (c.tenant_id and c.client_id and c.client_secret):
                raise ValueError("service_principal requires tenant_id, client_id and client_secret")
        return self


# ========================================================================= AWS ==
AwsComponent = Literal["kms", "acm", "elbv2", "cloudfront", "iam_server_certificates"]
AwsThreatSource = Literal["guardduty", "securityhub", "cloudtrail", "kms_audit"]


class AwsSettings(_Strict):
    regions: list[str] = Field(default_factory=lambda: ["us-east-1"])
    components: list[AwsComponent] = Field(
        default_factory=lambda: ["kms", "acm", "elbv2", "cloudfront", "iam_server_certificates"])
    profile_name: str | None = None
    role_arn: str | None = Field(None, pattern=r"^arn:aws[a-z-]*:iam::\d{12}:role/[\w+=,.@/-]+$")
    role_session_name: str = "qsafe-cbom-readonly"
    threat_sources: list[AwsThreatSource] = Field(
        default_factory=list, description="Opt-in threat telemetry sources (empty = cryptographic discovery only)")
    threat_lookback_hours: int = Field(24, **THREAT_LOOKBACK_FIELD)
    threat_max_events: int = Field(500, **THREAT_MAX_EVENTS_FIELD)
    fixture_name: str | None = None

    @field_validator("regions")
    @classmethod
    def _regions(cls, v):
        for r in v:
            if not re.match(r"^[a-z]{2}(-gov)?-[a-z]+-\d$", r):
                raise ValueError(f"invalid AWS region: {r}")
        return v


class AwsCredentials(_Strict):
    access_key_id: str | None = None
    secret_access_key: SecretStr | None = None
    session_token: SecretStr | None = None
    external_id: SecretStr | None = None


class AwsProviderConfig(_ProviderBase):
    provider: Literal["aws"]
    label: str | None = None
    enabled: bool = True
    auth_method: Literal["access_keys", "profile", "default_chain", "assume_role", "fixture"]
    settings: AwsSettings = Field(default_factory=AwsSettings)
    credentials: AwsCredentials | None = None

    @model_validator(mode="after")
    def _check(self):
        if self.auth_method == "access_keys" and self._needs_credentials():
            c = self.credentials
            if not c or not (c.access_key_id and c.secret_access_key):
                raise ValueError("access_keys requires access_key_id and secret_access_key")
        if self.auth_method == "profile" and not self.settings.profile_name:
            raise ValueError("profile auth requires settings.profile_name")
        if self.auth_method == "assume_role" and not self.settings.role_arn:
            raise ValueError("assume_role requires settings.role_arn")
        return self


# ========================================================================= GCP ==
GcpThreatSource = Literal["scc", "cloud_audit_logs", "kms_audit"]


class GcpSettings(_Strict):
    project_ids: list[str] = Field(default_factory=list, min_length=0)
    locations: list[str] = Field(default_factory=lambda: ["global"])
    threat_sources: list[GcpThreatSource] = Field(
        default_factory=list, description="Opt-in threat telemetry sources (empty = cryptographic discovery only)")
    threat_lookback_hours: int = Field(24, **THREAT_LOOKBACK_FIELD)
    threat_max_events: int = Field(500, **THREAT_MAX_EVENTS_FIELD)
    fixture_name: str | None = None

    @field_validator("project_ids")
    @classmethod
    def _projects(cls, v):
        for p in v:
            if not re.match(r"^[a-z][a-z0-9\-]{4,28}[a-z0-9]$", p):
                raise ValueError(f"invalid GCP project id: {p}")
        return v


class GcpCredentials(_Strict):
    service_account_json: SecretStr | None = None
    external_account_json: SecretStr | None = Field(
        None, description="Workload Identity Federation credential configuration (type external_account; contains "
                          "no private key). Omit on GKE to use the metadata server.")


class GcpProviderConfig(_ProviderBase):
    provider: Literal["gcp"]
    label: str | None = None
    enabled: bool = True
    auth_method: Literal["service_account", "application_default", "fixture", "workload_identity"]
    settings: GcpSettings = Field(default_factory=GcpSettings)
    credentials: GcpCredentials | None = None

    @model_validator(mode="after")
    def _check(self):
        if self.auth_method == "service_account" and self._needs_credentials() and not (self.credentials and self.credentials.service_account_json):
            raise ValueError("service_account requires credentials.service_account_json")
        if self.auth_method != "fixture" and not self.settings.project_ids:
            raise ValueError("settings.project_ids must list at least one project")
        return self


# =================================================================== Snowflake ==
class SnowflakeSettings(_Strict):
    account: str | None = Field(None, description="Account identifier, e.g. orgname-accountname")
    user: str | None = None
    role: str | None = None
    warehouse: str | None = None
    login_timeout: int = Field(20, ge=5, le=120)
    threat_sources: list[Literal["login_history"]] = Field(
        default_factory=list, description="Opt-in threat telemetry sources (empty = cryptographic discovery only)")
    threat_lookback_hours: int = Field(24, **THREAT_LOOKBACK_FIELD)
    threat_max_events: int = Field(500, **THREAT_MAX_EVENTS_FIELD)
    fixture_name: str | None = None

    @field_validator("account", "user", "role", "warehouse")
    @classmethod
    def _ident(cls, v):
        if v is not None and not re.match(r"^[A-Za-z0-9_.\-$@]+$", v):
            raise ValueError("invalid Snowflake identifier")
        return v


class SnowflakeCredentials(_Strict):
    password: SecretStr | None = None
    private_key_pem: SecretStr | None = None
    private_key_passphrase: SecretStr | None = None
    oauth_token: SecretStr | None = None


class SnowflakeProviderConfig(_ProviderBase):
    provider: Literal["snowflake"]
    label: str | None = None
    enabled: bool = True
    auth_method: Literal["password", "key_pair", "oauth", "fixture"]
    settings: SnowflakeSettings = Field(default_factory=SnowflakeSettings)
    credentials: SnowflakeCredentials | None = None

    @model_validator(mode="after")
    def _check(self):
        if self.auth_method != "fixture" and not (self.settings.account and self.settings.user):
            raise ValueError("settings.account and settings.user are required")
        c = self.credentials
        need = {"password": "password", "key_pair": "private_key_pem", "oauth": "oauth_token"}.get(self.auth_method)
        if need and self._needs_credentials() and not (c and getattr(c, need)):
            raise ValueError(f"{self.auth_method} requires credentials.{need}")
        return self


# ===================================================================== Network ==
class NetworkSettings(_Strict):
    targets: list[str] = Field(default_factory=list, description="Hostnames, IPs, CIDRs or host:port")
    tls_ports: list[int] = Field(default_factory=lambda: [443])
    ssh_ports: list[int] = Field(default_factory=lambda: [22])
    timeout_seconds: float = Field(4.0, gt=0, le=30)
    enumerate_cipher_suites: bool = True
    max_workers: int = Field(16, ge=1, le=128)
    exposure: Literal["internet", "internal", "unknown"] = "unknown"
    deny_private_targets: bool = Field(False, description="Also deny private / CGNAT / ULA addresses for this "
                                                          "provider (can only tighten the server-wide policy)")
    fixture_name: str | None = None

    @field_validator("targets")
    @classmethod
    def _targets(cls, v):
        for t in v:
            host = t.rsplit(":", 1)[0] if t.count(":") == 1 else t
            try:
                ipaddress.ip_network(host, strict=False)
                continue
            except ValueError:
                pass
            if not re.match(r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9\-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]"
                            r"([A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)*$", host):
                raise ValueError(f"invalid network target: {t}")
        return v

    @field_validator("tls_ports", "ssh_ports")
    @classmethod
    def _ports(cls, v):
        if any(not (0 < p < 65536) for p in v):
            raise ValueError("ports must be 1-65535")
        return v


class NetworkProviderConfig(_ProviderBase):
    provider: Literal["network"]
    label: str | None = None
    enabled: bool = True
    auth_method: Literal["none", "fixture"] = "none"
    settings: NetworkSettings = Field(default_factory=NetworkSettings)
    credentials: None = None

    @model_validator(mode="after")
    def _check(self):
        if self.auth_method != "fixture" and not self.settings.targets:
            raise ValueError("settings.targets must not be empty")
        return self


# ======================================================================== Host ==
class HostSettings(_Strict):
    host: str | None = Field(None, description="Remote host for SFTP scanning; omit for local paths")
    port: int = Field(22, gt=0, lt=65536)
    username: str | None = None
    known_host_key: str | None = Field(None, description="Expected host key 'ssh-ed25519 AAAA…' "
                                                         "(otherwise system known_hosts is required)")
    paths: list[str] = Field(default_factory=lambda: ["/etc/ssl", "/etc/pki", "/etc/ssh", "/etc/nginx"])
    max_files: int = Field(20000, ge=1, le=500000)
    fixture_name: str | None = None


class HostCredentials(_Strict):
    ssh_private_key: SecretStr | None = None
    ssh_private_key_passphrase: SecretStr | None = None
    ssh_password: SecretStr | None = None


class HostProviderConfig(_ProviderBase):
    provider: Literal["host"]
    label: str | None = None
    enabled: bool = True
    auth_method: Literal["local", "ssh_key", "ssh_password", "fixture"] = "local"
    settings: HostSettings = Field(default_factory=HostSettings)
    credentials: HostCredentials | None = None

    @model_validator(mode="after")
    def _check(self):
        if self.auth_method in ("ssh_key", "ssh_password"):
            if not (self.settings.host and self.settings.username):
                raise ValueError("remote host scanning requires settings.host and settings.username")
            c = self.credentials
            need = "ssh_private_key" if self.auth_method == "ssh_key" else "ssh_password"
            if self._needs_credentials() and not (c and getattr(c, need)):
                raise ValueError(f"{self.auth_method} requires credentials.{need}")
        return self


# ================================================================= Application ==
class GitRepository(_Strict):
    url: str = Field(..., pattern=r"^https://[\w.\-]+(:\d+)?/[\w.\-~/%]+$")
    ref: str | None = Field(None, pattern=r"^[\w.\-/]+$")


class ApplicationSettings(_Strict):
    local_paths: list[str] = Field(default_factory=list)
    git_repositories: list[GitRepository] = Field(default_factory=list)
    max_file_bytes: int = Field(1_000_000, ge=1024, le=10_000_000)
    max_files: int = Field(50000, ge=1, le=1_000_000)
    fixture_name: str | None = None


class ApplicationCredentials(_Strict):
    git_token: SecretStr | None = None


class ApplicationProviderConfig(_ProviderBase):
    provider: Literal["application"]
    label: str | None = None
    enabled: bool = True
    auth_method: Literal["none", "git_token", "fixture"] = "none"
    settings: ApplicationSettings = Field(default_factory=ApplicationSettings)
    credentials: ApplicationCredentials | None = None

    @model_validator(mode="after")
    def _check(self):
        if self.auth_method != "fixture" and not (self.settings.local_paths or self.settings.git_repositories):
            raise ValueError("provide settings.local_paths or settings.git_repositories")
        if self.auth_method == "git_token" and self._needs_credentials() and not (self.credentials and self.credentials.git_token):
            raise ValueError("git_token auth requires credentials.git_token")
        return self


# ================================================================== Kubernetes ==
class KubernetesSettings(_Strict):
    contexts: list[str] = Field(default_factory=list, description="kubeconfig contexts; empty = current")
    namespaces: list[str] = Field(default_factory=list, description="Empty = all namespaces")
    cluster_name: str | None = None
    fixture_name: str | None = None


class KubernetesCredentials(_Strict):
    kubeconfig_yaml: SecretStr | None = None


class KubernetesProviderConfig(_ProviderBase):
    provider: Literal["kubernetes"]
    label: str | None = None
    enabled: bool = True
    auth_method: Literal["kubeconfig", "default_kubeconfig", "in_cluster", "fixture"]
    settings: KubernetesSettings = Field(default_factory=KubernetesSettings)
    credentials: KubernetesCredentials | None = None

    @model_validator(mode="after")
    def _check(self):
        if self.auth_method == "kubeconfig" and self._needs_credentials() and not (self.credentials and self.credentials.kubeconfig_yaml):
            raise ValueError("kubeconfig auth requires credentials.kubeconfig_yaml")
        return self


# ==================================================================== Database ==
class DatabaseSettings(_Strict):
    engine: Literal["postgresql", "mysql"]
    host: str
    port: int | None = Field(None, gt=0, lt=65536)
    database: str | None = None
    username: str
    require_tls_for_scan: bool = True
    fixture_name: str | None = None


class DatabaseCredentials(_Strict):
    password: SecretStr | None = None


class DatabaseProviderConfig(_ProviderBase):
    provider: Literal["database"]
    label: str | None = None
    enabled: bool = True
    auth_method: Literal["password", "fixture"] = "password"
    settings: DatabaseSettings
    credentials: DatabaseCredentials | None = None

    @model_validator(mode="after")
    def _check(self):
        if self.auth_method == "password" and self._needs_credentials() and not (self.credentials and self.credentials.password):
            raise ValueError("password auth requires credentials.password")
        return self


ProviderConfigIn = Annotated[
    Union[AzureProviderConfig, AwsProviderConfig, GcpProviderConfig, SnowflakeProviderConfig,
          NetworkProviderConfig, HostProviderConfig, ApplicationProviderConfig, KubernetesProviderConfig,
          DatabaseProviderConfig],
    Field(discriminator="provider"),
]

# Fields of each settings model that identify (but do not authenticate) the principal — safe to display.
PUBLIC_CREDENTIAL_FIELDS = {"tenant_id", "client_id", "access_key_id"}


def split_credentials(cfg: BaseModel) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Return (settings, secret_bundle, public_identifiers) for a provider config."""
    settings = cfg.settings.model_dump(mode="json") if getattr(cfg, "settings", None) else {}
    creds = getattr(cfg, "credentials", None)
    secrets: dict[str, Any] = {}
    public: dict[str, Any] = {}
    if creds is not None:
        for name, value in creds:
            if value is None:
                continue
            raw = value.get_secret_value() if isinstance(value, SecretStr) else value
            secrets[name] = raw
            if name in PUBLIC_CREDENTIAL_FIELDS:
                public[name] = raw
    return settings, secrets, public
