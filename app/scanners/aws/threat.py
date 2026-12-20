"""AWS threat telemetry adapter (read-only): GuardDuty findings, Security Hub findings, CloudTrail management
events (event history via LookupEvents) and KMS audit events.

Only whitelisted, non-secret fields are copied (no request bodies beyond resource identifiers, no response data).
"""
from __future__ import annotations

from typing import Any

from app.scanners.base import CollectionContext, utcnow
from app.scanners.threat_common import (ThreatWindow, get, maybe_json, normalize_severity, path, record_failure,
                                        record_ok, record_state, text, to_dt)
from app.schemas.security import DetectionClass, SecurityEvent, TelemetryState, event_id_for

PROVIDER = "aws"
CLOUDTRAIL_SOURCES = ("cloudtrail.amazonaws.com", "iam.amazonaws.com", "signin.amazonaws.com",
                      "guardduty.amazonaws.com", "securityhub.amazonaws.com", "config.amazonaws.com")
KMS_SOURCES = ("kms.amazonaws.com",)
_REQUEST_KEYS = ("keyId", "pendingWindowInDays", "name", "trailName", "detectorId", "userName", "roleName",
                 "policyArn", "groupName", "keyState", "aliasName", "bypassPolicyLockoutSafetyCheck")
_SH_THREAT_PREFIXES = ("TTPs", "Effects", "Unusual Behaviors")


def collect_aws_threats(ctx: CollectionContext, factory: Any, settings: dict[str, Any], account: str | None,
                        win: ThreatWindow | None = None) -> None:
    sources = set(settings.get("threat_sources") or [])
    if not sources:
        return
    win = win or ThreatWindow(settings)
    for region in settings.get("regions") or ["us-east-1"]:
        ctx.check_cancelled()
        if "guardduty" in sources:
            _guardduty(ctx, factory, account, region, win)
        if "securityhub" in sources:
            _securityhub(ctx, factory, account, region, win, skip_guardduty="guardduty" in sources)
        if "cloudtrail" in sources:
            _trail_posture(ctx, factory, account, region, win)
            _lookup(ctx, factory, account, region, win, "aws.cloudtrail", CLOUDTRAIL_SOURCES)
        if "kms_audit" in sources:
            _lookup(ctx, factory, account, region, win, "aws.kms_audit", KMS_SOURCES)
    ctx.limitation("AWS threat telemetry: CloudTrail LookupEvents returns management events only (no S3/Lambda "
                   "data events); results are bounded by the configured look-back window and event limit.")


# ---------------------------------------------------------------- GuardDuty --
def _guardduty(ctx, factory, account, region, win) -> None:
    src = "aws.guardduty"
    try:
        gd = factory.client("guardduty", region)
        detectors = ctx.call(lambda: gd.list_detectors()).get("DetectorIds") or []
    except Exception as exc:  # noqa: BLE001
        record_failure(ctx, PROVIDER, src, region, win, "guardduty.list_detectors", exc)
        return
    if not detectors:
        record_state(ctx, PROVIDER, src, region, win, TelemetryState.NOT_ENABLED,
                     f"GuardDuty is not enabled in {region}.")
        _posture(ctx, src, f"guardduty-disabled|{account}|{region}", account, region,
                 "Amazon GuardDuty is not enabled",
                 f"No GuardDuty detector exists in {region}; threat detection for this region is unavailable.",
                 resource=f"arn:aws:guardduty:{region}:{account}:detector", resource_type="AWS::GuardDuty::Detector")
        return
    count, truncated = 0, False
    since_ms = int(win.start.timestamp() * 1000)
    for det in detectors:
        try:
            ids: list[str] = []
            token = None
            while True:
                kw = {"DetectorId": det, "MaxResults": 50,
                      "FindingCriteria": {"Criterion": {"updatedAt": {"GreaterThanOrEqual": since_ms},
                                                        "service.archived": {"Eq": ["false"]}}}}
                if token:
                    kw["NextToken"] = token
                page = ctx.call(lambda: gd.list_findings(**kw))
                ids.extend(page.get("FindingIds") or [])
                token = page.get("NextToken")
                if not token or len(ids) >= win.max_events:
                    truncated = truncated or bool(token)
                    break
            ids = ids[:win.max_events]
            for i in range(0, len(ids), 50):
                batch = ids[i:i + 50]
                for f in ctx.call(lambda: gd.get_findings(DetectorId=det, FindingIds=batch)).get("Findings") or []:
                    count += ctx.add_event(_gd_event(f, account, region))
        except Exception as exc:  # noqa: BLE001
            record_failure(ctx, PROVIDER, src, f"{region}/{det}", win, "guardduty.get_findings", exc)
            return
    record_ok(ctx, PROVIDER, src, region, win, count, truncated)


def _gd_event(f: Any, account, region) -> SecurityEvent:
    action = path(f, "Service", "Action") or {}
    api = path(action, "AwsApiCallAction") or {}
    ip = (path(api, "RemoteIpDetails", "IpAddressV4") or path(action, "NetworkConnectionAction", "RemoteIpDetails",
                                                                "IpAddressV4"))
    res = get(f, "Resource") or {}
    rtype = get(res, "ResourceType")
    actor = path(res, "AccessKeyDetails", "UserName") or path(res, "AccessKeyDetails", "PrincipalId")
    buckets = path(res, "S3BucketDetails") or []
    rid = (path(res, "InstanceDetails", "InstanceId") or path(res, "EksClusterDetails", "Arn")
           or (get(buckets[0], "Arn") if isinstance(buckets, list) and buckets else None)
           or path(res, "AccessKeyDetails", "UserName"))
    fid = str(get(f, "Id", "Arn"))
    return SecurityEvent(
        event_id=event_id_for(PROVIDER, "aws.guardduty", fid), provider=PROVIDER, source="aws.guardduty",
        native_id=fid, kind="alert", event_time=to_dt(path(f, "Service", "EventLastSeen") or get(f, "UpdatedAt")),
        event_type=text(get(f, "Type")), title=text(get(f, "Title")), description=text(get(f, "Description"), 600),
        provider_classification=DetectionClass.CONFIRMED_ALERT, provider_severity=text(get(f, "Severity")),
        severity=normalize_severity(get(f, "Severity")), actor=text(actor), source_ip=text(ip),
        operation=text(get(api, "Api") or get(action, "ActionType")), outcome="unknown",
        resource_id=text(rid), resource_type=text(rtype),
        scope={"account": get(f, "AccountId") or account, "region": get(f, "Region") or region},
        attributes={"count": path(f, "Service", "Count"), "first_seen": path(f, "Service", "EventFirstSeen")},
        collection_time=utcnow())


# --------------------------------------------------------------- Security Hub --
def _securityhub(ctx, factory, account, region, win, skip_guardduty: bool) -> None:
    src = "aws.securityhub"
    filters = {"RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}],
               "WorkflowStatus": [{"Value": "NEW", "Comparison": "EQUALS"},
                                  {"Value": "NOTIFIED", "Comparison": "EQUALS"}],
               "UpdatedAt": [{"Start": win.start.isoformat(), "End": win.end.isoformat()}]}
    count, truncated, token = 0, False, None
    try:
        sh = factory.client("securityhub", region)
        seen = 0
        while True:
            kw = {"Filters": filters, "MaxResults": 100}
            if token:
                kw["NextToken"] = token
            page = ctx.call(lambda: sh.get_findings(**kw))
            for f in page.get("Findings") or []:
                seen += 1
                if seen > win.max_events:
                    truncated = True
                    break
                ev = _sh_event(f, account, region, skip_guardduty)
                if ev is not None:
                    count += ctx.add_event(ev)
            token = page.get("NextToken")
            if not token or truncated:
                truncated = truncated or (bool(token) and seen >= win.max_events)
                break
    except Exception as exc:  # noqa: BLE001
        code = str(path(getattr(exc, "response", None) or {}, "Error", "Code") or "")
        if "InvalidAccess" in code or "not subscribed" in str(exc).lower():
            record_state(ctx, PROVIDER, src, region, win, TelemetryState.NOT_ENABLED,
                         f"Security Hub is not enabled in {region}.")
            _posture(ctx, src, f"securityhub-disabled|{account}|{region}", account, region,
                     "AWS Security Hub is not enabled",
                     f"Security Hub is not enabled in {region}; aggregated security findings are unavailable.",
                     resource=f"arn:aws:securityhub:{region}:{account}:hub/default",
                     resource_type="AWS::SecurityHub::Hub")
            return
        record_failure(ctx, PROVIDER, src, region, win, "securityhub.get_findings", exc)
        return
    record_ok(ctx, PROVIDER, src, region, win, count, truncated)


def _sh_event(f: Any, account, region, skip_guardduty: bool) -> SecurityEvent | None:
    product = text(get(f, "ProductName")) or ""
    if skip_guardduty and product.lower() == "guardduty":
        return None                                # already collected from GuardDuty directly
    compliance = text(path(f, "Compliance", "Status"))
    if compliance in ("PASSED", "NOT_AVAILABLE"):
        return None
    types = [str(t) for t in get(f, "Types", default=[]) or []]
    if any(t.startswith(_SH_THREAT_PREFIXES) for t in types):
        cls = DetectionClass.CONFIRMED_ALERT
    else:
        cls = DetectionClass.CONFIGURATION_WEAKNESS
    res = (get(f, "Resources", default=[]) or [{}])[0]
    fid = str(get(f, "Id"))
    return SecurityEvent(
        event_id=event_id_for(PROVIDER, "aws.securityhub", fid), provider=PROVIDER, source="aws.securityhub",
        native_id=fid, kind="alert" if cls == DetectionClass.CONFIRMED_ALERT else "finding",
        event_time=to_dt(get(f, "LastObservedAt", "UpdatedAt")), event_type=text(types[0] if types else None),
        title=text(get(f, "Title")), description=text(get(f, "Description"), 600), provider_classification=cls,
        provider_severity=text(path(f, "Severity", "Label")), severity=normalize_severity(path(f, "Severity", "Label")),
        operation=text(get(f, "GeneratorId"), 200), resource_id=text(get(res, "Id")),
        resource_type=text(get(res, "Type")),
        scope={"account": get(f, "AwsAccountId") or account, "region": get(res, "Region") or region},
        attributes={"product": product or None, "compliance_status": compliance,
                    "remediation": text(path(f, "Remediation", "Recommendation", "Text"), 400),
                    "remediation_url": text(path(f, "Remediation", "Recommendation", "Url"))})


# ----------------------------------------------------------------- CloudTrail --
def _trail_posture(ctx, factory, account, region, win) -> None:
    try:
        ct = factory.client("cloudtrail", region)
        trails = ctx.call(lambda: ct.describe_trails(includeShadowTrails=True)).get("trailList") or []
        logging_trails = []
        for t in trails:
            if not (t.get("IsMultiRegionTrail") or t.get("HomeRegion") == region):
                continue
            arn = t.get("TrailARN") or t.get("Name")
            st = ctx.call(lambda: ct.get_trail_status(Name=arn))
            if st.get("IsLogging"):
                logging_trails.append(arn)
    except Exception as exc:  # noqa: BLE001
        ctx.error("cloudtrail.describe_trails", exc, resource_id=region)
        return
    if not logging_trails:
        _posture(ctx, "aws.cloudtrail", f"no-logging-trail|{account}|{region}", account, region,
                 "No CloudTrail trail is logging this region",
                 f"No multi-region or {region} trail with logging enabled was found; management events are only "
                 "kept in the 90-day event history and data events are not recorded.",
                 resource=f"arn:aws:cloudtrail:{region}:{account}:trail/*", resource_type="AWS::CloudTrail::Trail")


def _lookup(ctx, factory, account, region, win, src: str, event_sources: tuple[str, ...]) -> None:
    count, truncated = 0, False
    try:
        ct = factory.client("cloudtrail", region)
        for es in event_sources:
            token, seen = None, 0
            while True:
                kw = {"LookupAttributes": [{"AttributeKey": "EventSource", "AttributeValue": es}],
                      "StartTime": win.start, "EndTime": win.end, "MaxResults": 50}
                if token:
                    kw["NextToken"] = token
                page = ctx.call(lambda: ct.lookup_events(**kw))
                for e in page.get("Events") or []:
                    seen += 1
                    count += ctx.add_event(_ct_event(e, src, account, region))
                token = page.get("NextToken")
                if not token:
                    break
                if seen >= win.max_events:
                    truncated = True
                    break
    except Exception as exc:  # noqa: BLE001
        record_failure(ctx, PROVIDER, src, region, win, "cloudtrail.lookup_events", exc)
        return
    record_ok(ctx, PROVIDER, src, region, win, count, truncated)


def _ct_event(e: Any, src: str, account, region) -> SecurityEvent:
    detail = maybe_json(get(e, "CloudTrailEvent")) or {}
    ui = detail.get("userIdentity") or {}
    actor = (ui.get("arn") or path(ui, "sessionContext", "sessionIssuer", "arn") or ui.get("userName")
             or get(e, "Username"))
    req = detail.get("requestParameters") or {}
    params = {k: req[k] for k in _REQUEST_KEYS if isinstance(req, dict) and k in req
              and isinstance(req[k], (str, int, float, bool))}
    resp = detail.get("responseElements") or {}
    err = detail.get("errorCode")
    failed = bool(err) or (isinstance(resp, dict) and resp.get("ConsoleLogin") == "Failure")
    resources = get(e, "Resources", default=[]) or []
    rid = (resources[0].get("ResourceName") if resources and isinstance(resources[0], dict) else None) \
        or params.get("keyId") or params.get("trailName") or params.get("name")
    rtype = resources[0].get("ResourceType") if resources and isinstance(resources[0], dict) else None
    name = get(e, "EventName") or detail.get("eventName")
    eid = str(get(e, "EventId") or detail.get("eventID"))
    return SecurityEvent(
        event_id=event_id_for(PROVIDER, src, eid), provider=PROVIDER, source=src, native_id=eid,
        kind="signin" if name == "ConsoleLogin" else "audit",
        event_time=to_dt(get(e, "EventTime") or detail.get("eventTime")), event_type=text(name),
        title=text(name), actor=text(actor), actor_type=text(ui.get("type")),
        source_ip=text(detail.get("sourceIPAddress")), user_agent=text(detail.get("userAgent"), 200),
        operation=text(name), outcome="failure" if failed else "success", error_code=text(err),
        resource_id=text(rid), resource_type=text(rtype),
        scope={"account": detail.get("recipientAccountId") or account, "region": detail.get("awsRegion") or region},
        attributes={"event_source": get(e, "EventSource") or detail.get("eventSource"),
                    "read_only": detail.get("readOnly"), "request": params or None,
                    "mfa_used": path(detail, "additionalEventData", "MFAUsed")})


def _posture(ctx, src, native, account, region, title, description, *, resource, resource_type) -> None:
    ctx.add_event(SecurityEvent(
        event_id=event_id_for(PROVIDER, src, native), provider=PROVIDER, source=src, native_id=native,
        kind="posture", event_time=utcnow(), event_type="posture", title=title, description=description,
        provider_classification=DetectionClass.CONFIGURATION_WEAKNESS, severity=normalize_severity("MEDIUM"),
        resource_id=resource, resource_type=resource_type, scope={"account": account, "region": region}))
