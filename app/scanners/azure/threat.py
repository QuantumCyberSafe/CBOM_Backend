"""Azure threat telemetry adapter (read-only): Microsoft Defender for Cloud alerts, Azure Activity Log and
Log Analytics (Microsoft Entra sign-in / audit logs, Key Vault diagnostic logs).

High-volume log sources (sign-ins, Key Vault data-plane operations) are aggregated in KQL per hour, principal,
IP and operation, so detection thresholds see true volumes even when the event cap is small. Secret names,
request URIs and token claims other than the caller identity are never selected.
"""
from __future__ import annotations

import hashlib
from typing import Any

from app.scanners.base import CollectionContext, CollectorUnavailable, utcnow
from app.scanners.threat_common import (ThreatWindow, normalize_severity, record_failure, record_ok, record_state,
                                        text, to_dt)
from app.schemas.security import DetectionClass, SecurityEvent, TelemetryState, event_id_for

PROVIDER = "azure"
LOG_SOURCES = ("entra_signin", "entra_audit", "keyvault_diagnostics")
ACTIVITY_CATEGORIES = {"administrative", "security", "policy"}

ENTRA_AUDIT_OPERATIONS = (
    "Add member to role", "Add eligible member to role", "Add service principal credentials",
    "Add owner to application", "Add owner to service principal", "Consent to application",
    "Add app role assignment to service principal", "Disable Strong Authentication",
    "Delete conditional access policy", "Update conditional access policy", "Add delegated permission grant",
)


def _kql_list(items) -> str:
    return ", ".join('"' + i.replace('"', "") + '"' for i in items)


KQL = {
    "entra_signin": """SigninLogs
| where ResultType != "0" or RiskLevelDuringSignIn in~ ("medium", "high")
| summarize Count=count(), First=min(TimeGenerated), Last=max(TimeGenerated), Apps=make_set(AppDisplayName, 5)
    by UserPrincipalName, IPAddress, ResultType, RiskLevelDuringSignIn, Hour=bin(TimeGenerated, 1h)
| order by Last desc
| take {limit}""",
    "entra_audit": """AuditLogs
| where OperationName in~ ({ops}) or OperationName startswith "Update application – Certificates"
| extend Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName)),
    ActorIp = tostring(InitiatedBy.user.ipAddress), Target = tostring(TargetResources[0].displayName),
    TargetId = tostring(TargetResources[0].id)
| project TimeGenerated, Id, OperationName, Result, Actor, ActorIp, Target, TargetId
| order by TimeGenerated desc
| take {limit}""",
    "keyvault_diagnostics": """union isfuzzy=true
  (AzureDiagnostics | where ResourceProvider == "MICROSOFT.KEYVAULT"
     | project TimeGenerated, OperationName, ResultSignature, HttpStatus=toint(httpStatusCode_d),
       CallerIp=CallerIPAddress, Caller=coalesce(identity_claim_upn_s, identity_claim_appid_g,
       identity_claim_oid_g), VaultId=_ResourceId),
  (AZKVAuditLogs
     | project TimeGenerated, OperationName, ResultSignature, HttpStatus=toint(HttpStatusCode),
       CallerIp=CallerIpAddress, Caller=coalesce(tostring(Identity.claim.upn), tostring(Identity.claim.appid),
       tostring(Identity.claim.oid)), VaultId=_ResourceId)
| summarize Count=count(), First=min(TimeGenerated), Last=max(TimeGenerated)
    by OperationName, ResultSignature, HttpStatus, CallerIp, Caller, VaultId, Hour=bin(TimeGenerated, 1h)
| order by Last desc
| take {limit}""",
}


def _az(obj: Any, *names: str) -> Any:
    for n in names:
        for cand in (obj, getattr(obj, "properties", None) if not isinstance(obj, dict) else obj.get("properties")):
            if cand is None:
                continue
            v = cand.get(n) if isinstance(cand, dict) else getattr(cand, n, None)
            if v not in (None, "", []):
                return v
    return None


def collect_azure_threats(ctx: CollectionContext, factory: Any, settings: dict[str, Any], subscriptions: list[str],
                          win: ThreatWindow | None = None) -> None:
    sources = set(settings.get("threat_sources") or [])
    if not sources:
        return
    win = win or ThreatWindow(settings)
    for sub in subscriptions:
        ctx.check_cancelled()
        if "defender" in sources:
            _defender(ctx, factory, sub, win)
        if "activity_log" in sources:
            _activity_log(ctx, factory, sub, win)
    wanted = [s for s in LOG_SOURCES if s in sources]
    if wanted:
        workspaces = settings.get("log_analytics_workspace_ids") or []
        if not workspaces:
            for s in wanted:
                record_state(ctx, PROVIDER, f"azure.{s}", None, win, TelemetryState.NOT_CONFIGURED,
                             "No Log Analytics workspace id configured (settings.log_analytics_workspace_ids).")
        for ws in workspaces:
            for s in wanted:
                ctx.check_cancelled()
                _log_query(ctx, factory, ws, s, win)


# ----------------------------------------------------------------- Defender --
def _defender(ctx, factory, sub, win) -> None:
    src = "azure.defender"
    count, seen, truncated = 0, 0, False
    try:
        client = factory.security_client(sub)
        for a in ctx.call(lambda: list(client.alerts.list())):
            status = (text(_az(a, "status")) or "").lower()
            if status in ("resolved", "dismissed"):
                continue
            when = to_dt(_az(a, "time_generated_utc", "end_time_utc", "start_time_utc"))
            if when is not None and when < win.start:
                continue
            seen += 1
            if seen > win.max_events:
                truncated = True
                break
            count += ctx.add_event(_defender_event(a, sub, when))
    except Exception as exc:  # noqa: BLE001
        record_failure(ctx, PROVIDER, src, f"/subscriptions/{sub}", win, "security.alerts.list", exc)
        return
    record_ok(ctx, PROVIDER, src, f"/subscriptions/{sub}", win, count, truncated)


def _defender_event(a: Any, sub: str, when) -> SecurityEvent:
    rids = _az(a, "resource_identifiers") or []
    rid = None
    for r in rids if isinstance(rids, list) else []:
        rid = _az(r, "azure_resource_id", "id")
        if rid:
            break
    native = str(_az(a, "system_alert_id", "name", "id"))
    steps = _az(a, "remediation_steps") or []
    return SecurityEvent(
        event_id=event_id_for(PROVIDER, "azure.defender", native), provider=PROVIDER, source="azure.defender",
        native_id=native, kind="alert", event_time=when, event_type=text(_az(a, "alert_type")),
        title=text(_az(a, "alert_display_name")), description=text(_az(a, "description"), 600),
        provider_classification=DetectionClass.CONFIRMED_ALERT, provider_severity=text(_az(a, "severity")),
        severity=normalize_severity(_az(a, "severity")), actor=text(_az(a, "compromised_entity")),
        operation=text(_az(a, "alert_type")), resource_id=text(rid), resource_type=None,
        scope={"subscription": sub},
        attributes={"status": text(_az(a, "status")), "intent": text(_az(a, "intent")),
                    "remediation": text(" ".join(str(s) for s in steps) if isinstance(steps, list) else steps, 400)},
        collection_time=utcnow())


# -------------------------------------------------------------- Activity log --
def _activity_log(ctx, factory, sub, win) -> None:
    src = "azure.activity_log"
    flt = (f"eventTimestamp ge '{win.start.strftime('%Y-%m-%dT%H:%M:%SZ')}' and "
           f"eventTimestamp le '{win.end.strftime('%Y-%m-%dT%H:%M:%SZ')}'")
    sel = ("eventTimestamp,operationName,status,caller,resourceId,category,level,eventDataId,httpRequest,"
           "resourceType,subStatus")
    count, seen, truncated = 0, 0, False
    try:
        client = factory.monitor_client(sub)
        for e in ctx.call(lambda: client.activity_logs.list(filter=flt, select=sel)):
            cat = (text(_az(e, "category")) or "").lower()
            status = (text(_az(e, "status")) or "").lower()
            if cat not in ACTIVITY_CATEGORIES or status not in ("succeeded", "failed"):
                continue
            seen += 1
            if seen > win.max_events:
                truncated = True
                break
            count += ctx.add_event(_activity_event(e, sub, status))
    except Exception as exc:  # noqa: BLE001
        record_failure(ctx, PROVIDER, src, f"/subscriptions/{sub}", win, "monitor.activity_logs.list", exc)
        return
    record_ok(ctx, PROVIDER, src, f"/subscriptions/{sub}", win, count, truncated)


def _activity_event(e: Any, sub: str, status: str) -> SecurityEvent:
    op = text(_az(e, "operation_name"))
    native = str(_az(e, "event_data_id") or f"{_az(e, 'event_timestamp')}|{op}|{_az(e, 'resource_id')}")
    http = _az(e, "http_request")
    return SecurityEvent(
        event_id=event_id_for(PROVIDER, "azure.activity_log", native), provider=PROVIDER,
        source="azure.activity_log", native_id=native, kind="audit", event_time=to_dt(_az(e, "event_timestamp")),
        event_type=op, title=op, actor=text(_az(e, "caller")),
        source_ip=text(_az(http, "client_ip_address")) if http is not None else None, operation=op,
        outcome="failure" if status == "failed" else "success", error_code=text(_az(e, "sub_status")),
        resource_id=text(_az(e, "resource_id"), 500), resource_type=text(_az(e, "resource_type")),
        scope={"subscription": sub}, attributes={"category": text(_az(e, "category")), "level": text(_az(e, "level"))})


# ------------------------------------------------------------- Log Analytics --
def _rows(result: Any) -> tuple[list[dict[str, Any]], bool]:
    """(rows as dicts, partial?) for azure-monitor-query LogsQueryResult / LogsQueryPartialResult."""
    partial = getattr(result, "partial_error", None) is not None
    tables = getattr(result, "tables", None) or getattr(result, "partial_data", None) or []
    out = []
    for t in tables:
        cols = [c if isinstance(c, str) else getattr(c, "name", str(c)) for c in (getattr(t, "columns", None) or [])]
        for r in getattr(t, "rows", None) or []:
            out.append(dict(zip(cols, list(r))))
    return out, partial


def _log_query(ctx, factory, workspace: str, kind: str, win) -> None:
    src = f"azure.{kind}"
    query = KQL[kind].format(limit=win.max_events + 1, ops=_kql_list(ENTRA_AUDIT_OPERATIONS))
    try:
        client = factory.logs_client()
        result = ctx.call(lambda: client.query_workspace(workspace, query, timespan=(win.start, win.end)))
        rows, partial = _rows(result)
    except Exception as exc:  # noqa: BLE001
        msg = str(exc).lower()
        if not isinstance(exc, (CollectorUnavailable, ImportError)) and (
                "failed to resolve table" in msg or "semanticerror" in msg.replace(" ", "")):
            ctx.error("loganalytics.query", exc, resource_id=workspace, error_type="not_found")
            record_state(ctx, PROVIDER, src, workspace, win, TelemetryState.NOT_ENABLED,
                         "The workspace does not contain this log table (diagnostic settings not configured).")
            return
        record_failure(ctx, PROVIDER, src, workspace, win, "loganalytics.query", exc)
        return
    truncated = len(rows) > win.max_events
    count = 0
    for i, row in enumerate(rows[:win.max_events]):
        count += ctx.add_event(_LOG_BUILDERS[kind](row, workspace, i))
    record_ok(ctx, PROVIDER, src, workspace, win, count, truncated or partial,
              detail="Partial query result returned by Log Analytics" if partial else None)


def _native(*parts: Any) -> str:
    return hashlib.sha256("|".join(str(p) for p in parts).encode()).hexdigest()[:24]


def _signin(row: dict[str, Any], ws: str, i: int) -> SecurityEvent:
    rt = str(row.get("ResultType") or "")
    native = _native(row.get("UserPrincipalName"), row.get("IPAddress"), rt, row.get("RiskLevelDuringSignIn"),
                     row.get("Hour"))
    return SecurityEvent(
        event_id=event_id_for(PROVIDER, "azure.entra_signin", native), provider=PROVIDER,
        source="azure.entra_signin", native_id=native, kind="signin", event_time=to_dt(row.get("Last")),
        event_type="SignIn", title="Sign-in", actor=text(row.get("UserPrincipalName")),
        source_ip=text(row.get("IPAddress")), operation="SignIn",
        outcome="success" if rt == "0" else "failure", error_code=rt or None,
        resource_id=None, scope={"workspace": ws},
        attributes={"count": int(row.get("Count") or 1), "first_seen": to_dt(row.get("First")),
                    "risk_level": text(row.get("RiskLevelDuringSignIn")),
                    "apps": row.get("Apps") if isinstance(row.get("Apps"), list) else text(row.get("Apps"))})


def _audit(row: dict[str, Any], ws: str, i: int) -> SecurityEvent:
    native = str(row.get("Id") or _native(row.get("TimeGenerated"), row.get("OperationName"), row.get("Actor"), i))
    op = text(row.get("OperationName"))
    return SecurityEvent(
        event_id=event_id_for(PROVIDER, "azure.entra_audit", native), provider=PROVIDER,
        source="azure.entra_audit", native_id=native, kind="audit", event_time=to_dt(row.get("TimeGenerated")),
        event_type=op, title=op, actor=text(row.get("Actor")), source_ip=text(row.get("ActorIp")), operation=op,
        outcome="success" if str(row.get("Result") or "").lower() == "success" else "failure",
        resource_id=text(row.get("TargetId") or row.get("Target")), resource_type="EntraObject",
        scope={"workspace": ws}, attributes={"target": text(row.get("Target"))})


def _keyvault(row: dict[str, Any], ws: str, i: int) -> SecurityEvent:
    native = _native(row.get("OperationName"), row.get("ResultSignature"), row.get("HttpStatus"),
                     row.get("CallerIp"), row.get("Caller"), row.get("VaultId"), row.get("Hour"))
    status = row.get("HttpStatus")
    try:
        status = int(status) if status not in (None, "") else None
    except (TypeError, ValueError):
        status = None
    op = text(row.get("OperationName"))
    return SecurityEvent(
        event_id=event_id_for(PROVIDER, "azure.keyvault_diagnostics", native), provider=PROVIDER,
        source="azure.keyvault_diagnostics", native_id=native, kind="audit", event_time=to_dt(row.get("Last")),
        event_type=op, title=op, actor=text(row.get("Caller")), source_ip=text(row.get("CallerIp")), operation=op,
        outcome="failure" if (status is not None and status >= 400) else "success" if status else "unknown",
        error_code=str(status) if status and status >= 400 else None, resource_id=text(row.get("VaultId"), 500),
        resource_type="Microsoft.KeyVault/vaults", scope={"workspace": ws},
        attributes={"count": int(row.get("Count") or 1), "first_seen": to_dt(row.get("First")),
                    "result": text(row.get("ResultSignature"))})


_LOG_BUILDERS = {"entra_signin": _signin, "entra_audit": _audit, "keyvault_diagnostics": _keyvault}
