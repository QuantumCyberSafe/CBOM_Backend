"""Shared helpers for provider threat-telemetry adapters (read-only alert / audit-log collection).

Adapters only copy a whitelisted set of non-secret fields into :class:`SecurityEvent` (never request bodies,
secret values, tokens or key material). Every source records a :class:`TelemetryStatus` so the analysis can
tell "no events in readable telemetry" apart from "telemetry unavailable".
"""
from __future__ import annotations

import json
from enum import Enum
from datetime import datetime, timedelta, timezone
from typing import Any

from app.scanners.base import CollectionContext, CollectorUnavailable, classify_error
from app.schemas.enums import Severity
from app.schemas.security import TelemetryState, TelemetryStatus

DEFAULT_LOOKBACK_HOURS = 24
DEFAULT_MAX_EVENTS = 500

_ERROR_STATE = {"permission_denied": TelemetryState.PERMISSION_DENIED,
                "authentication_failed": TelemetryState.PERMISSION_DENIED,
                "sdk_missing": TelemetryState.SDK_MISSING}


def get(obj: Any, *names: str, default: Any = None) -> Any:
    """First non-empty attribute / key among ``names`` (dicts, SDK models and AttrDicts)."""
    for n in names:
        v = obj.get(n) if isinstance(obj, dict) else getattr(obj, n, None)
        if v not in (None, "", [], {}):
            return v
    return default


def path(obj: Any, *keys: str, default: Any = None) -> Any:
    cur = obj
    for k in keys:
        if cur is None:
            return default
        cur = cur.get(k) if isinstance(cur, dict) else getattr(cur, k, None)
    return default if cur in (None, "") else cur


def to_dt(v: Any) -> datetime | None:
    if v is None or v == "":
        return None
    if isinstance(v, datetime):
        return v if v.tzinfo else v.replace(tzinfo=timezone.utc)
    if isinstance(v, (int, float)):
        return datetime.fromtimestamp(v / 1000 if v > 1e11 else v, tz=timezone.utc)
    if hasattr(v, "ToDatetime"):              # protobuf Timestamp
        return v.ToDatetime().replace(tzinfo=timezone.utc)
    s = str(v).strip().replace("Z", "+00:00")
    if "." in s:                                # trim sub-microsecond precision (e.g. 7-digit Azure fractions)
        head, _, tail = s.partition(".")
        digits = "".join(ch for ch in tail if ch.isdigit())
        rest = tail[len(digits):]
        s = f"{head}.{digits[:6]}{rest}"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def text(v: Any, limit: int = 300) -> str | None:
    if v is None:
        return None
    if isinstance(v, Enum):
        # str-mixin SDK enums (Azure) -> value; proto-plus IntEnums (GCP) -> name
        s = v.name if isinstance(v.value, int) else str(v.value)
    elif isinstance(v, str):
        s = v
    else:
        inner = getattr(v, "value", None)      # SDK enums / LocalizableString
        if inner is None and isinstance(v, dict):
            return None
        s = str(inner if inner is not None else v)
    s = " ".join(str(s).split())
    return s[:limit] if s else None


def maybe_json(v: Any) -> Any:
    if isinstance(v, str) and v[:1] in "{[":
        try:
            return json.loads(v)
        except ValueError:
            return None
    return v


def normalize_severity(raw: Any) -> Severity:
    """Map provider severities (labels or GuardDuty's 0-10 score) to the platform scale."""
    if raw is None:
        return Severity.UNKNOWN
    if isinstance(raw, Enum):
        raw = text(raw, 40)
    if isinstance(raw, (int, float)) and not isinstance(raw, bool):
        x = float(raw)
        return (Severity.CRITICAL if x >= 9 else Severity.HIGH if x >= 7 else Severity.MEDIUM if x >= 4
                else Severity.LOW if x >= 1 else Severity.INFORMATIONAL)
    s = text(raw, 40) or ""
    s = s.split(".")[-1].upper()
    try:
        return normalize_severity(float(s))
    except ValueError:
        pass
    return {"CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH, "MEDIUM": Severity.MEDIUM,
            "MODERATE": Severity.MEDIUM, "LOW": Severity.LOW, "INFORMATIONAL": Severity.INFORMATIONAL,
            "INFORMATION": Severity.INFORMATIONAL, "INFO": Severity.INFORMATIONAL}.get(s, Severity.UNKNOWN)


class ThreatWindow:
    def __init__(self, settings: dict[str, Any], now: datetime | None = None):
        hours = int(settings.get("threat_lookback_hours") or DEFAULT_LOOKBACK_HOURS)
        self.end = now or datetime.now(timezone.utc)
        self.start = self.end - timedelta(hours=hours)
        self.hours = hours
        self.max_events = int(settings.get("threat_max_events") or DEFAULT_MAX_EVENTS)


def record_ok(ctx: CollectionContext, provider: str, source: str, scope: str | None, win: ThreatWindow,
              count: int, truncated: bool = False, detail: str | None = None) -> None:
    ctx.add_telemetry(TelemetryStatus(provider=provider, source=source, scope=scope,
                                      state=TelemetryState.PARTIAL if truncated else TelemetryState.COLLECTED,
                                      window_start=win.start, window_end=win.end, events_collected=count,
                                      truncated=truncated, detail=detail or (
                                          f"Stopped at the configured maximum of {win.max_events} events"
                                          if truncated else None)))


def record_state(ctx: CollectionContext, provider: str, source: str, scope: str | None, win: ThreatWindow,
                 state: TelemetryState, detail: str) -> None:
    ctx.add_telemetry(TelemetryStatus(provider=provider, source=source, scope=scope, state=state,
                                      window_start=win.start, window_end=win.end, detail=detail))


def record_failure(ctx: CollectionContext, provider: str, source: str, scope: str | None, win: ThreatWindow,
                   operation: str, exc: BaseException) -> None:
    """Record a telemetry source that could not be read (an error, and a telemetry-gap status)."""
    etype = "sdk_missing" if isinstance(exc, (CollectorUnavailable, ImportError)) else classify_error(exc)
    ctx.error(operation, exc, resource_id=scope, error_type=etype)
    state = _ERROR_STATE.get(etype, TelemetryState.ERROR)
    detail = {TelemetryState.PERMISSION_DENIED: "The identity lacks the documented read-only permission.",
              TelemetryState.SDK_MISSING: "The provider SDK for this telemetry source is not installed."
              }.get(state, f"Telemetry could not be read ({etype}).")
    record_state(ctx, provider, source, scope, win, state, detail)
