"""GCP threat telemetry adapter (read-only): Security Command Center findings, Cloud Audit Logs and Cloud KMS
audit events (both read through Cloud Logging ``entries.list``).

Only audit-log metadata is copied (service, method, resource name, principal, caller IP, status code); request
and response bodies are never stored.
"""
from __future__ import annotations

from typing import Any

from app.scanners.base import CollectionContext, utcnow
from app.scanners.threat_common import (ThreatWindow, get, normalize_severity, path, record_failure, record_ok,
                                        record_state, text, to_dt)
from app.schemas.security import DetectionClass, SecurityEvent, TelemetryState, event_id_for

PROVIDER = "gcp"
SENSITIVE_METHODS = ("SetIamPolicy", "DeleteSink", "UpdateSink", "CreateServiceAccountKey", "DeleteServiceAccount",
                     "DisableServiceAccount", "DeleteLogMetric", "DeleteBucket", "UpdateBucket",
                     "DisableCryptoKeyVersion", "DestroyCryptoKeyVersion")
_THREAT_CLASSES = {"THREAT"}
_WEAKNESS_CLASSES = {"MISCONFIGURATION", "VULNERABILITY", "POSTURE_VIOLATION", "TOXIC_COMBINATION"}


def _iso(dt) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def collect_gcp_threats(ctx: CollectionContext, factory: Any, settings: dict[str, Any],
                        win: ThreatWindow | None = None) -> None:
    sources = set(settings.get("threat_sources") or [])
    if not sources:
        return
    win = win or ThreatWindow(settings)
    for project in settings.get("project_ids") or []:
        ctx.check_cancelled()
        if "scc" in sources:
            _scc(ctx, factory, project, win)
        if "cloud_audit_logs" in sources:
            methods = " OR ".join(f'"{m}"' for m in SENSITIVE_METHODS)
            flt = (f'logName:"cloudaudit.googleapis.com" AND timestamp>="{_iso(win.start)}" AND '
                   f'timestamp<="{_iso(win.end)}" AND (protoPayload.status.code=7 OR '
                   f'protoPayload.methodName:({methods}))')
            _logs(ctx, factory, project, win, "gcp.cloud_audit_logs", flt)
        if "kms_audit" in sources:
            flt = (f'logName:"cloudaudit.googleapis.com" AND protoPayload.serviceName="cloudkms.googleapis.com" '
                   f'AND timestamp>="{_iso(win.start)}" AND timestamp<="{_iso(win.end)}"')
            _logs(ctx, factory, project, win, "gcp.kms_audit", flt)
    if "kms_audit" in sources:
        ctx.limitation("GCP: Cloud KMS encrypt/decrypt operations appear only when Data Access audit logs are "
                       "enabled for cloudkms.googleapis.com; otherwise only admin activity is visible.")


# --------------------------------------------------------------------- SCC --
def _scc(ctx, factory, project, win) -> None:
    src = "gcp.scc"
    parent = f"projects/{project}/sources/-"
    flt = f'state="ACTIVE" AND event_time >= "{_iso(win.start)}"'
    count, seen, truncated = 0, 0, False
    try:
        client = factory.scc_client()
        for r in ctx.call(lambda: client.list_findings(request={"parent": parent, "filter": flt})):
            f = get(r, "finding") or r
            cls_raw = (text(get(f, "finding_class")) or "").split(".")[-1].upper()
            if cls_raw in _THREAT_CLASSES:
                cls = DetectionClass.CONFIRMED_ALERT
            elif cls_raw in _WEAKNESS_CLASSES:
                cls = DetectionClass.CONFIGURATION_WEAKNESS
            else:
                continue
            seen += 1
            if seen > win.max_events:
                truncated = True
                break
            count += ctx.add_event(_scc_event(f, cls, project))
    except Exception as exc:  # noqa: BLE001
        msg = str(exc).lower().replace(" ", "")
        if "failedprecondition" in msg or "notactivated" in msg or "notenabled" in msg:
            ctx.error("securitycenter.findings.list", exc, resource_id=parent, error_type="not_found")
            record_state(ctx, PROVIDER, src, project, win, TelemetryState.NOT_ENABLED,
                         "Security Command Center is not activated for this project.")
            return
        record_failure(ctx, PROVIDER, src, project, win, "securitycenter.findings.list", exc)
        return
    record_ok(ctx, PROVIDER, src, project, win, count, truncated)


def _scc_event(f: Any, cls: DetectionClass, project: str) -> SecurityEvent:
    name = str(get(f, "name"))
    mitre = get(f, "mitre_attack")
    techniques = [str(t) for t in (get(mitre, "primary_techniques", default=[]) or [])] if mitre else []
    return SecurityEvent(
        event_id=event_id_for(PROVIDER, "gcp.scc", name), provider=PROVIDER, source="gcp.scc", native_id=name,
        kind="alert" if cls == DetectionClass.CONFIRMED_ALERT else "finding",
        event_time=to_dt(get(f, "event_time")), event_type=text(get(f, "category")),
        title=text(get(f, "category")), description=text(get(f, "description"), 600),
        provider_classification=cls, provider_severity=text(get(f, "severity")),
        severity=normalize_severity(get(f, "severity")),
        actor=text(path(f, "access", "principal_email")), source_ip=text(path(f, "access", "caller_ip")),
        operation=text(path(f, "access", "method_name")), resource_id=text(get(f, "resource_name"), 500),
        scope={"project": project},
        attributes={"finding_class": cls.value, "mitre_techniques": techniques or None,
                    "mitre_tactic": text(get(mitre, "primary_tactic")) if mitre else None,
                    "next_steps": text(get(f, "next_steps"), 400), "external_uri": text(get(f, "external_uri"))},
        collection_time=utcnow())


# ------------------------------------------------------------- Cloud Logging --
def _logs(ctx, factory, project, win, src: str, flt: str) -> None:
    count = 0
    try:
        client = factory.logging_client(project)
        entries = ctx.call(lambda: list(client.list_entries(resource_names=[f"projects/{project}"], filter_=flt,
                                                            order_by="timestamp desc",
                                                            max_results=win.max_events + 1)))
    except Exception as exc:  # noqa: BLE001
        record_failure(ctx, PROVIDER, src, project, win, "logging.entries.list", exc)
        return
    truncated = len(entries) > win.max_events
    for e in entries[:win.max_events]:
        count += ctx.add_event(_audit_event(e, src, project))
    record_ok(ctx, PROVIDER, src, project, win, count, truncated)


def _audit_event(e: Any, src: str, project: str) -> SecurityEvent:
    p = get(e, "payload_json", "payload") or {}
    if not isinstance(p, dict):                 # undecodable protobuf payload: keep entry metadata only
        p = {}
    method = text(get(p, "methodName"))
    code = path(p, "status", "code")
    native = str(get(e, "insert_id") or f"{get(e, 'timestamp')}|{method}")
    short = method.split(".")[-1] if method else None
    return SecurityEvent(
        event_id=event_id_for(PROVIDER, src, native), provider=PROVIDER, source=src, native_id=native, kind="audit",
        event_time=to_dt(get(e, "timestamp")), event_type=short, title=short,
        actor=text(path(p, "authenticationInfo", "principalEmail")),
        source_ip=text(path(p, "requestMetadata", "callerIp")),
        user_agent=text(path(p, "requestMetadata", "callerSuppliedUserAgent"), 200), operation=short,
        outcome="failure" if code not in (None, 0, "0") else "success",
        error_code=str(code) if code not in (None, 0, "0") else None,
        resource_id=text(get(p, "resourceName"), 500), resource_type=text(get(p, "serviceName")),
        scope={"project": project}, attributes={"method": method, "service": text(get(p, "serviceName"))})
