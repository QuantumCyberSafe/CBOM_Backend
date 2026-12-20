"""Common collector interface, collection context, retry and rate limiting.

Every collector:
  * is read-only (SDK clients are obtained only through a ClientFactory so tests can verify verbs);
  * emits :class:`NormalizedAsset` objects through ``ctx.add_asset``;
  * records every resource it discovered with an honest inspection status;
  * records per-resource errors without failing the whole provider run.
"""
from __future__ import annotations

import logging
import random
import threading
import time
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, ClassVar, TypeVar

from app.core.redaction import redact_text
from app.schemas.asset import AssetLocation, NormalizedAsset
from app.schemas.enums import Layer, PROVIDER_LAYER, Provider, ProviderRunStatus, ResourceStatus

log = logging.getLogger("qsafe.scanners")
T = TypeVar("T")


class ScanCancelled(Exception):
    """Raised inside collectors when the scan has been cancelled."""


class CollectorUnavailable(Exception):
    """SDK not installed / provider cannot be used in this deployment."""


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


# ------------------------------------------------------------------ results --
@dataclass
class ResourceRecord:
    provider: str
    resource_type: str
    resource_id: str
    name: str | None
    status: ResourceStatus
    detail: str | None = None
    location: dict[str, Any] = field(default_factory=dict)
    observed_at: datetime = field(default_factory=utcnow)


@dataclass
class ErrorRecord:
    provider: str
    operation: str
    error_type: str
    message: str
    resource_id: str | None = None
    retryable: bool = False
    occurred_at: datetime = field(default_factory=utcnow)


@dataclass
class CollectionResult:
    provider: Provider
    label: str | None
    status: ProviderRunStatus
    started_at: datetime
    finished_at: datetime
    assets: list[NormalizedAsset]
    resources: list[ResourceRecord]
    errors: list[ErrorRecord]
    limitations: list[str]
    message: str | None = None
    provider_config_id: str | None = None
    # Threat telemetry (only populated when threat sources are configured for the provider)
    events: list[Any] = field(default_factory=list)       # app.schemas.security.SecurityEvent
    telemetry: list[Any] = field(default_factory=list)    # app.schemas.security.TelemetryStatus

    def counts(self) -> dict[str, int]:
        c = {s.value: 0 for s in ResourceStatus}
        for r in self.resources:
            c[r.status.value] += 1
        return c


@dataclass
class ValidationCheck:
    check: str
    passed: bool
    detail: str | None = None


@dataclass
class CredentialValidationResult:
    provider: str
    # valid | invalid | insufficient_permissions | unreachable | sdk_missing | invalid_configuration | not_required
    status: str
    checks: list[ValidationCheck] = field(default_factory=list)
    message: str | None = None
    identity: dict[str, Any] = field(default_factory=dict)  # non-secret (e.g. account id, tenant id)

    @property
    def valid(self) -> bool:
        return self.status in ("valid", "not_required")


# --------------------------------------------------------- retry / throttling --
_TRANSIENT_MARKERS = ("throttl", "rate exceeded", "too many requests", "timeout", "timed out",
                      "temporarily", "serviceunavailable", "service unavailable", "connection reset",
                      "internalerror", "requestlimitexceeded", "slowdown")


def is_transient(exc: BaseException) -> bool:
    status = getattr(exc, "status_code", None) or getattr(getattr(exc, "response", None), "status_code", None)
    if isinstance(status, int) and (status == 429 or 500 <= status < 600):
        return True
    code = ""
    resp = getattr(exc, "response", None)
    if isinstance(resp, dict):  # botocore ClientError
        code = str(resp.get("Error", {}).get("Code", ""))
        http = resp.get("ResponseMetadata", {}).get("HTTPStatusCode")
        if isinstance(http, int) and (http == 429 or http >= 500):
            return True
    text = f"{type(exc).__name__} {code} {exc}".lower()
    if isinstance(exc, (TimeoutError, ConnectionResetError)):
        return True
    return any(m in text for m in _TRANSIENT_MARKERS)


def with_retry(fn: Callable[[], T], *, attempts: int = 3, base_delay: float = 0.5, max_delay: float = 8.0,
               retry_on: Callable[[BaseException], bool] = is_transient,
               sleep: Callable[[float], None] = time.sleep) -> T:
    """Call ``fn`` with exponential backoff + jitter for transient errors."""
    last: BaseException | None = None
    for attempt in range(1, attempts + 1):
        try:
            return fn()
        except ScanCancelled:
            raise
        except Exception as exc:  # noqa: BLE001
            last = exc
            if attempt >= attempts or not retry_on(exc):
                raise
            delay = min(max_delay, base_delay * (2 ** (attempt - 1))) * (0.5 + random.random() / 2)
            sleep(delay)
    raise last  # pragma: no cover


class RateLimiter:
    """Simple thread-safe token bucket (requests per second)."""

    def __init__(self, rate_per_sec: float = 10.0, burst: int = 10, clock=time.monotonic, sleep=time.sleep):
        self.rate, self.capacity = rate_per_sec, burst
        self.tokens = float(burst)
        self.clock, self.sleep = clock, sleep
        self.last = clock()
        self.lock = threading.Lock()

    def acquire(self) -> None:
        if self.rate <= 0:
            return
        while True:
            with self.lock:
                now = self.clock()
                self.tokens = min(self.capacity, self.tokens + (now - self.last) * self.rate)
                self.last = now
                if self.tokens >= 1:
                    self.tokens -= 1
                    return
                wait = (1 - self.tokens) / self.rate
            self.sleep(wait)


# ------------------------------------------------------------------ context --
class CollectionContext:
    """Per provider-run state passed to collectors."""

    def __init__(self, *, provider: Provider, collector_name: str, scan_id: str | None = None,
                 cancel_check: Callable[[], bool] | None = None, rate_limiter: RateLimiter | None = None,
                 secrets_for_redaction: list[str] | None = None, app_settings: Any = None):
        self.provider = provider
        self.layer: Layer = PROVIDER_LAYER[provider]
        self.collector_name = collector_name
        self.scan_id = scan_id
        self._cancel_check = cancel_check or (lambda: False)
        self._last_cancel_poll = 0.0
        self.rate_limiter = rate_limiter or RateLimiter(rate_per_sec=20, burst=20)
        self._secrets = [s for s in (secrets_for_redaction or []) if isinstance(s, str) and s]
        self.app_settings = app_settings
        self.assets: list[NormalizedAsset] = []
        self.resources: list[ResourceRecord] = []
        self.errors: list[ErrorRecord] = []
        self.limitations: list[str] = []
        self.events: list[Any] = []
        self.telemetry: list[Any] = []
        self._event_ids: set[str] = set()
        self._lock = threading.Lock()

    # -- cancellation
    def check_cancelled(self) -> None:
        now = time.monotonic()
        if now - self._last_cancel_poll < 0.5:
            return
        self._last_cancel_poll = now
        if self._cancel_check():
            raise ScanCancelled()

    # -- API call helper: rate limit + retry
    def call(self, fn: Callable[[], T], *, attempts: int = 3) -> T:
        self.check_cancelled()
        self.rate_limiter.acquire()
        return with_retry(fn, attempts=attempts)

    # -- recording
    def add_asset(self, asset: NormalizedAsset) -> NormalizedAsset:
        with self._lock:
            self.assets.append(asset)
        return asset

    def resource(self, resource_type: str, resource_id: str, *, name: str | None = None,
                 status: ResourceStatus = ResourceStatus.INSPECTED, detail: str | None = None,
                 location: AssetLocation | None = None) -> ResourceRecord:
        rec = ResourceRecord(self.provider.value, resource_type, str(resource_id), name, status,
                             self.sanitize(detail) if detail else None,
                             location.compact() if location else {})
        with self._lock:
            self.resources.append(rec)
        return rec

    def error(self, operation: str, exc: BaseException | str, *, resource_id: str | None = None,
              error_type: str | None = None) -> ErrorRecord:
        if isinstance(exc, BaseException):
            etype = error_type or classify_error(exc)
            msg = self.sanitize(f"{type(exc).__name__}: {exc}")[:500]
            retryable = is_transient(exc)
        else:
            etype, msg, retryable = error_type or "error", self.sanitize(exc)[:500], False
        rec = ErrorRecord(self.provider.value, operation, etype, msg, resource_id, retryable)
        with self._lock:
            self.errors.append(rec)
        log.warning("collection error", extra={"provider": self.provider.value, "operation": operation,
                                               "error_type": etype})
        return rec

    def add_event(self, event: Any) -> bool:
        """Record a normalised SecurityEvent once (duplicates by event_id are ignored)."""
        with self._lock:
            if event.event_id in self._event_ids:
                return False
            self._event_ids.add(event.event_id)
            self.events.append(event)
        return True

    def add_telemetry(self, status: Any) -> None:
        if status.detail:
            status.detail = self.sanitize(status.detail)[:500]
        with self._lock:
            self.telemetry.append(status)

    def limitation(self, text: str) -> None:
        if text not in self.limitations:
            self.limitations.append(text)

    def sanitize(self, text: str) -> str:
        return redact_text(text, self._secrets)


def classify_error(exc: BaseException) -> str:
    name = type(exc).__name__.lower()
    text = str(exc).lower()
    status = getattr(exc, "status_code", None) or getattr(exc, "status", None)
    if isinstance(exc, ImportError) or isinstance(exc, CollectorUnavailable):
        return "sdk_missing"
    if status in (401,) or "authentication" in name or "unauthenticated" in text or "invalidclienttokenid" in text \
            or "clientauthentication" in name or "credentialunavailable" in name:
        return "authentication_failed"
    if status in (403,) or "accessdenied" in text.replace(" ", "") or "forbidden" in text or \
            "permission" in text or "authorizationfailed" in text.replace(" ", "") or "not authorized" in text:
        return "permission_denied"
    if status in (404,) or "notfound" in name or "not found" in text or "resourcenotfound" in text:
        return "not_found"
    if is_transient(exc):
        return "transient"
    if isinstance(exc, (ConnectionError, OSError)) or "connect" in text or "resolve" in text:
        return "network_error"
    return "error"


# ---------------------------------------------------------------- collector --
class BaseCollector(ABC):
    provider: ClassVar[Provider]
    collector_name: ClassVar[str]
    supported_auth_methods: ClassVar[tuple[str, ...]] = ()

    def __init__(self, *, settings: dict[str, Any], credentials: dict[str, Any] | None, auth_method: str,
                 client_factory: Any = None, app_settings: Any = None, label: str | None = None):
        self.settings = settings or {}
        self.credentials = credentials or {}
        self.auth_method = auth_method
        self.app_settings = app_settings
        self.label = label
        self.client_factory = client_factory or self.default_client_factory()

    # Subclasses build their SDK-backed factory lazily so SDKs stay optional.
    def default_client_factory(self) -> Any:  # pragma: no cover - overridden
        return None

    def secret_values(self) -> list[str]:
        return [v for v in self.credentials.values() if isinstance(v, str) and len(v) >= 4]

    @abstractmethod
    def validate_credentials(self) -> CredentialValidationResult: ...

    @abstractmethod
    def collect(self, ctx: CollectionContext) -> None: ...

    # -- template method ------------------------------------------------------
    def run(self, ctx: CollectionContext) -> CollectionResult:
        started = utcnow()
        status = ProviderRunStatus.SUCCESS
        message = None
        try:
            self.collect(ctx)
        except ScanCancelled:
            status, message = ProviderRunStatus.CANCELLED, "Scan cancelled"
        except CollectorUnavailable as exc:
            ctx.error("initialise", exc, error_type="sdk_missing")
            status, message = ProviderRunStatus.FAILED, ctx.sanitize(str(exc))
        except Exception as exc:  # noqa: BLE001 - provider-level failure must not abort the scan
            ctx.error("collect", exc)
            status = ProviderRunStatus.FAILED
            message = f"Provider collection failed ({classify_error(exc)})"
        if status == ProviderRunStatus.SUCCESS:
            bad = [r for r in ctx.resources if r.status in (ResourceStatus.INACCESSIBLE, ResourceStatus.PARTIAL)]
            if ctx.errors or bad:
                status = ProviderRunStatus.PARTIAL
                message = f"{len(ctx.errors)} collection error(s); {len(bad)} resource(s) not fully assessed"
            assessed = [r for r in ctx.resources if r.status in (ResourceStatus.INSPECTED, ResourceStatus.PARTIAL)]
            if ctx.errors and not assessed and not ctx.assets and not ctx.events:
                # nothing could be assessed at all: this is a failure, not a partial result
                status = ProviderRunStatus.FAILED
                message = f"No resources could be assessed ({len(ctx.errors)} collection error(s))"
        return CollectionResult(
            provider=self.provider, label=self.label, status=status, started_at=started, finished_at=utcnow(),
            assets=list(ctx.assets), resources=list(ctx.resources), errors=list(ctx.errors),
            limitations=list(ctx.limitations), message=message, events=list(ctx.events),
            telemetry=list(ctx.telemetry))

    # -- helpers for subclasses -------------------------------------------------
    def _invalid(self, status: str, message: str, checks: list[ValidationCheck] | None = None
                 ) -> CredentialValidationResult:
        return CredentialValidationResult(self.provider.value, status, checks or [],
                                          redact_text(message, self.secret_values()))


def validation_status_for(exc: BaseException) -> str:
    return {"authentication_failed": "invalid", "permission_denied": "insufficient_permissions",
            "network_error": "unreachable", "transient": "unreachable", "sdk_missing": "sdk_missing",
            "not_found": "invalid_configuration"}.get(classify_error(exc), "invalid")


GENERIC_VALIDATION_MESSAGES = {
    "invalid": "Authentication failed with the supplied credentials.",
    "insufficient_permissions": "Authenticated, but the identity lacks required read-only permissions.",
    "unreachable": "The provider endpoint could not be reached.",
    "sdk_missing": "The provider SDK is not installed on the scanning server.",
    "invalid_configuration": "A configured resource could not be found.",
}
