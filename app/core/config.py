"""Application settings (environment driven, never hard-coded secrets)."""
from __future__ import annotations

import os
from functools import lru_cache
from typing import Annotated, Any, Literal

from pydantic import AliasChoices, Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


class Settings(BaseSettings):
    # QSAFE_SECRETS_DIR: optional directory of secret files (Docker/Kubernetes secrets), one file per setting,
    # named after the field in lower case (e.g. jwt_secret_key). Environment variables take precedence.
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore",
                                      secrets_dir=os.environ.get("QSAFE_SECRETS_DIR") or None)

    app_name: str = "QuantumCyberSafe CBOM Platform"
    app_version: str = "1.0.0"
    environment: Literal["development", "test", "production"] = "development"
    log_level: str = "INFO"
    log_json: bool = True

    # --- persistence / jobs -------------------------------------------------
    # DATABASE_URL, e.g. postgresql+psycopg://USER:PASSWORD@HOST:5432/DBNAME (never hard-code it here).
    # Alternatively set DB_HOST, DB_PORT, DB_NAME, DB_USER and DB_PASSWORD; the URL is then assembled with proper
    # escaping. Local development reaches the private RDS instance through an SSH tunnel (localhost:5433);
    # the EC2 backend connects to the RDS endpoint on 5432 directly.
    database_url: SecretStr | None = Field(None, validation_alias=AliasChoices("DATABASE_URL", "database_url"))
    db_host: str | None = None
    db_port: int = Field(5432, ge=1, le=65535)
    db_name: str = "postgres"
    db_user: str | None = None
    db_password: SecretStr | None = None
    # libpq sslmode for PostgreSQL: RDS requires TLS ("require"); use "verify-full" with DB_SSLROOTCERT on EC2
    # to also verify the RDS certificate. A sslmode in DATABASE_URL takes precedence.
    db_sslmode: Literal["disable", "allow", "prefer", "require", "verify-ca", "verify-full"] = "require"
    db_sslrootcert: str | None = None
    db_connect_timeout_seconds: int = Field(10, ge=1, le=120)
    db_pool_size: int = Field(10, ge=1, le=100)
    db_max_overflow: int = Field(20, ge=0, le=200)
    db_pool_recycle_seconds: int = Field(1800, ge=30)
    db_pool_timeout_seconds: int = Field(30, ge=1, le=300)
    database_echo: bool = False
    redis_url: str = "redis://localhost:6379/0"
    # celery = dispatch to Celery workers; inline = run synchronously (tests/dev);
    # thread = run in a background thread inside the API process (single-node dev).
    job_backend: Literal["celery", "inline", "thread"] = "celery"
    max_parallel_collectors: int = Field(4, ge=1, le=32)

    # --- security -----------------------------------------------------------
    jwt_secret_key: SecretStr = SecretStr("change-me-in-production-please-32b+")
    jwt_algorithm: str = "HS256"
    access_token_minutes: int = 60
    # Fernet key (urlsafe base64, 32 bytes) used to encrypt stored credential bundles.
    credential_encryption_key: SecretStr | None = None
    allow_self_registration: bool = True
    cors_origins: Annotated[list[str], NoDecode] = []

    # --- scanning guard-rails ----------------------------------------------
    # Server-side filesystem scanning (host/application layers) is disabled unless
    # the requested path is inside one of these roots.
    scan_allowed_local_roots: Annotated[list[str], NoDecode] = []
    network_max_hosts: int = 1024
    network_denied_targets: Annotated[list[str], NoDecode] = ["169.254.169.254/32", "fd00:ec2::254/128"]
    # Network scanner target policy (see app/scanners/network/target_policy.py). Link-local, multicast,
    # reserved, unspecified and cloud-metadata addresses are always denied; hostnames are resolved, every
    # resolved address is checked, and the validated address is pinned for the whole run (DNS rebinding).
    network_allow_loopback_targets: bool = False
    network_allow_private_targets: bool = True   # set false on shared / SaaS deployments
    # self-service TLS scanner (POST /tls/scan): private ranges are denied unless explicitly allowed
    tls_scanner_allow_private_targets: bool = False
    tls_scanner_scans_per_minute: int = 10       # per tenant
    enable_fixture_providers: bool = False  # offline fixture-backed collectors (demo/frontend dev)
    # Connectors "Try Sample Scan": runs the real pipeline over the bundled synthetic fixtures with server-pinned
    # settings only (POST /connectors/sample-scan). Independent of ENABLE_FIXTURE_PROVIDERS, which stays false in
    # production, so customers can never configure fixture data as a connector. Results are labelled
    # SYNTHETIC / DEMO DATA and excluded from dashboards and "latest" views.
    sample_scans_enabled: bool = True
    git_clone_timeout_seconds: int = 300

    # --- Groq AI ------------------------------------------------------------
    groq_api_key: SecretStr | None = None
    groq_model: str = "llama-3.3-70b-versatile"
    groq_base_url: str = "https://api.groq.com/openai/v1"
    groq_timeout_seconds: float = 30.0
    groq_max_retries: int = 3
    groq_max_findings_per_request: int = 50
    ai_auto_generate: bool = False

    # --- reporting ----------------------------------------------------------
    pq_min_classification_coverage_pct: float = 70.0
    pq_min_discovery_coverage_pct: float = 70.0
    cert_expiry_warning_days: int = 30
    # Threat detection thresholds (JSON object; see app.engine.threat_detection.policy.ThreatDetectionPolicy)
    threat_detection_policy: dict[str, Any] = Field(default_factory=dict)

    # --- API protection ----------------------------------------------------
    # OpenAPI/Swagger: "public" (dev), "authenticated" (served only with a valid admin token) or "disabled".
    api_docs_mode: Literal["public", "authenticated", "disabled"] = "public"
    rate_limit_enabled: bool = True
    rate_limit_per_minute: int = 120           # per authenticated user (or per client IP when anonymous)
    rate_limit_auth_per_minute: int = 10       # login / registration attempts per client IP
    rate_limit_public_forms_per_minute: int = 5  # anonymous contact / feedback submissions per client IP
    rate_limit_backend: Literal["memory", "redis"] = "memory"
    trusted_proxy_count: int = 0               # >0 only behind a trusted reverse proxy (X-Forwarded-For)

    # --- public website contact form (Resend; unset = contact endpoint answers 503) ---------------------
    resend_api_key: SecretStr | None = None
    contact_from_email: str | None = None
    contact_to_email: str | None = None

    # --- retention -----------------------------------------------------------
    data_retention_days: int = 365             # scans older than this may be purged by the retention job

    @property
    def DATABASE_URL(self) -> str:  # noqa: N802 - kept for existing callers (cli, workers, alembic)
        """Effective database URL. Raises a clear error (without secrets) when nothing is configured."""
        if self.database_url is not None and self.database_url.get_secret_value().strip():
            return self.database_url.get_secret_value().strip()
        if self.db_host:
            from sqlalchemy.engine import URL
            return URL.create("postgresql+psycopg", username=self.db_user,
                              password=self.db_password.get_secret_value() if self.db_password else None,
                              host=self.db_host, port=self.db_port, database=self.db_name
                              ).render_as_string(hide_password=False)
        raise ValueError("Database is not configured: set DATABASE_URL (or DB_HOST/DB_USER/DB_PASSWORD).")

    @field_validator("threat_detection_policy")
    @classmethod
    def _threat_policy(cls, v):
        from app.engine.threat_detection.policy import ThreatDetectionPolicy
        ThreatDetectionPolicy(**(v or {}))       # fail fast at startup on unknown keys / invalid thresholds
        return v

    @field_validator("environment", mode="before")
    @classmethod
    def _environment_alias(cls, v):
        if isinstance(v, str):
            v = v.strip().strip('"\'').lower()
            return {"dev": "development", "local": "development", "develop": "development",
                    "prod": "production", "testing": "test"}.get(v, v)
        return v

    @field_validator("cors_origins", "scan_allowed_local_roots", "network_denied_targets", mode="before")
    @classmethod
    def _split_csv(cls, v):
        if isinstance(v, str):
            v = v.strip()
            if v.startswith("["):
                import json
                return json.loads(v)
            return [x.strip() for x in v.split(",") if x.strip()]
        return v

    @property
    def ai_enabled(self) -> bool:
        return bool(self.groq_api_key and self.groq_api_key.get_secret_value())


@lru_cache
def get_settings() -> Settings:
    return Settings()
