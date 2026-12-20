"""Deterministic, explainable threat analysis over normalised security events.

Pipeline: ``analyze(events, telemetry, assets, policy)`` ->

1. provider alerts            -> ``confirmed_alert`` (one detection per provider alert; provider severity kept)
2. provider posture findings  -> ``configuration_weakness``
3. audit / sign-in detectors  -> ``suspicious_indicator`` (documented operation sets and policy thresholds)
4. unreadable telemetry       -> ``telemetry_gap`` (never interpreted as "no attack")
5. correlation                -> detections sharing a principal or resource within the policy window are linked,
                                 and a correlated detection explains the combined activity
6. crypto linkage             -> detections on resources that hold inventoried cryptographic assets reference them

Quantum vulnerability is never an input here: a quantum-vulnerable algorithm is not evidence of compromise.
Detection ids are stable: ``THR-`` + sha256(detector | grouping key)[:12].
"""
from __future__ import annotations

import hashlib
from collections import defaultdict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from app.engine.threat_detection.policy import ThreatDetectionPolicy
from app.schemas.asset import NormalizedAsset
from app.schemas.enums import SEVERITY_RANK, Confidence, Severity
from app.schemas.security import (READABLE_TELEMETRY, TELEMETRY_SOURCES, DetectionClass, DetectionRecord,
                                  SecurityEvent, TelemetryState, TelemetryStatus)

S = Severity
MAX_EVIDENCE = 20


def _norm(op: str | None) -> str:
    return (op or "").strip().lower()


def _ops(*names: str) -> frozenset[str]:
    return frozenset(_norm(n) for n in names)


# ------------------------------------------------------------------ operation sets (documented detectors) --
KEY_DESTRUCTION_OPS = _ops(
    "ScheduleKeyDeletion", "DisableKey", "DeleteImportedKeyMaterial",                       # AWS KMS
    "DestroyCryptoKeyVersion", "DisableCryptoKeyVersion",                                   # GCP Cloud KMS
    "KeyDelete", "KeyPurge", "SecretPurge", "CertificatePurge", "VaultDelete",              # Key Vault data plane
    "Microsoft.KeyVault/vaults/delete", "Microsoft.KeyVault/managedHSMs/delete")            # Azure control plane
AUDIT_TAMPERING_OPS = _ops(
    "StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors", "DeleteDetector", "DisableSecurityHub",
    "DeleteFlowLogs", "DeleteConfigurationRecorder", "StopConfigurationRecorder",
    "Microsoft.Insights/diagnosticSettings/delete", "Microsoft.OperationalInsights/workspaces/delete",
    "DeleteSink", "UpdateSink", "DeleteLogMetric",
    "Delete conditional access policy", "Disable Strong Authentication")
KEY_POLICY_OPS = _ops("PutKeyPolicy", "Microsoft.KeyVault/vaults/accessPolicies/write")
PRIVILEGE_OPS = _ops(
    "AttachUserPolicy", "AttachRolePolicy", "AttachGroupPolicy", "PutUserPolicy", "PutRolePolicy",
    "PutGroupPolicy", "CreatePolicyVersion", "AddUserToGroup", "UpdateAssumeRolePolicy",
    "Microsoft.Authorization/roleAssignments/write", "Add member to role", "Add eligible member to role",
    "Add app role assignment to service principal", "Add delegated permission grant", "Consent to application",
    "SetIamPolicy")
CREDENTIAL_OPS = _ops(
    "CreateAccessKey", "CreateLoginProfile", "UpdateLoginProfile", "CreateServiceAccountKey",
    "Add service principal credentials", "Add owner to application", "Add owner to service principal")
KEY_USAGE_OPS = _ops(
    "Decrypt", "ReEncrypt", "GenerateDataKey", "GenerateDataKeyWithoutPlaintext", "AsymmetricDecrypt",
    "SecretGet", "KeyDecrypt", "KeyUnwrap", "SecretList")
DENIED_CODES = _ops("AccessDenied", "AccessDeniedException", "UnauthorizedOperation",
                    "Client.UnauthorizedOperation", "AuthorizationFailed", "Forbidden", "403", "401", "7")


@dataclass(frozen=True)
class Detector:
    detector_id: str
    name: str
    category: str
    mitre: tuple[str, ...]
    recommendation: str


DETECTORS: dict[str, Detector] = {d.detector_id: d for d in [
    Detector("TD-PROVIDER-ALERT", "Provider security alert", "Provider Alert", (),
             "Triage the alert in the provider console, confirm whether the activity was authorised and follow "
             "the provider's remediation guidance."),
    Detector("TD-PROVIDER-POSTURE", "Provider-reported configuration weakness", "Configuration", (),
             "Remediate the configuration as recommended by the provider and re-scan."),
    Detector("TD-TELEMETRY-DISABLED", "Threat telemetry source not enabled", "Telemetry Coverage", (),
             "Enable the provider detection / logging service so attacks against these resources can be detected."),
    Detector("TD-TELEMETRY-GAP", "Threat telemetry unavailable", "Telemetry Coverage", (),
             "Grant the documented read-only permission or install the provider SDK, then re-scan. Until then the "
             "absence of detections for this source must not be read as absence of attacks."),
    Detector("TD-KEY-DESTRUCTION", "Cryptographic key disabled or scheduled for deletion", "Impact",
             ("T1485", "T1490"),
             "Confirm the change was authorised; cancel key deletion (e.g. CancelKeyDeletion / recover soft-deleted "
             "key) if not, and review who holds key-administration permissions."),
    Detector("TD-AUDIT-TAMPERING", "Audit logging or security control tampering", "Defense Evasion",
             ("T1562.008", "T1562.001"),
             "Re-enable the logging / security control immediately, investigate the principal's recent activity and "
             "restrict permission to modify logging configuration."),
    Detector("TD-KEY-POLICY-CHANGE", "Key access policy changed", "Privilege Escalation", ("T1098",),
             "Review the new key policy / vault access policy and confirm that only intended principals gained "
             "cryptographic permissions."),
    Detector("TD-PRIVILEGE-CHANGE", "Privileged role or permission granted", "Privilege Escalation",
             ("T1098.003", "T1484"),
             "Verify the role assignment / policy attachment was approved; remove it if not and review the grantee's "
             "activity."),
    Detector("TD-CREDENTIAL-CREATION", "New long-lived credential created", "Persistence", ("T1098.001",),
             "Confirm the new access key / service-account key / application secret is expected; prefer short-lived "
             "credentials and workload identity."),
    Detector("TD-ROOT-ACTIVITY", "Root / break-glass account activity", "Privileged Account Use", ("T1078.004",),
             "Confirm the root account use was planned; root should be MFA-protected and used only for tasks that "
             "require it."),
    Detector("TD-BULK-KEY-ACCESS", "Unusually high volume of key or secret access", "Credential Access",
             ("T1555.006", "T1552"),
             "Verify the workload legitimately needs this volume; investigate the principal and source IP and "
             "consider tighter key policies or per-application keys."),
    Detector("TD-ACCESS-DENIED-BURST", "Burst of authorization failures", "Discovery", ("T1580", "T1526"),
             "Investigate whether the principal is enumerating resources or permissions; rotate its credentials if "
             "the activity is not explained by a misconfigured workload."),
    Detector("TD-SIGNIN-BRUTE-FORCE", "Repeated failed sign-ins for one account", "Credential Access",
             ("T1110.001",),
             "Check whether the account was subsequently accessed, enforce MFA and consider blocking the source IPs."),
    Detector("TD-PASSWORD-SPRAY", "Failed sign-ins against many accounts from one source", "Credential Access",
             ("T1110.003",),
             "Block the source IP, verify MFA coverage for the targeted accounts and review successful sign-ins from "
             "the same source."),
    Detector("TD-RISKY-SIGNIN", "Sign-in flagged as risky by the identity provider", "Initial Access",
             ("T1078",),
             "Review the sign-in in Entra ID Protection; require password reset and MFA re-registration if the risk "
             "is confirmed."),
    Detector("TD-CORRELATED", "Correlated activity across detections", "Correlated Activity", (),
             "Investigate the correlated detections together; they involve the same principal or resource within "
             "the correlation window."),
]}


@dataclass
class ThreatAnalysis:
    detections: list[DetectionRecord]
    summary: dict[str, Any]
    telemetry: list[TelemetryStatus] = field(default_factory=list)


# ------------------------------------------------------------------------------------------- helpers --
def _did(detector_id: str, key: str) -> str:
    return "THR-" + hashlib.sha256(f"{detector_id}|{key}".encode()).hexdigest()[:12].upper()


def _count(ev: SecurityEvent) -> int:
    try:
        return max(1, int(ev.attributes.get("count") or 1))
    except (TypeError, ValueError):
        return 1


def _times(events: Iterable[SecurityEvent]) -> tuple[datetime | None, datetime | None]:
    ts = []
    for e in events:
        if e.event_time:
            ts.append(e.event_time)
        fs = e.attributes.get("first_seen")
        if isinstance(fs, datetime):
            ts.append(fs)
    return (min(ts), max(ts)) if ts else (None, None)


def _uniq(values: Iterable[str | None], limit: int = 50) -> list[str]:
    out: list[str] = []
    for v in values:
        if v and v not in out:
            out.append(v)
        if len(out) >= limit:
            break
    return out


_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


def _sorted_events(events: Iterable[SecurityEvent]) -> list[SecurityEvent]:
    return sorted(events, key=lambda e: (e.event_time is None, e.event_time or _EPOCH, e.event_id))


def _max_window(events: list[SecurityEvent], window: timedelta,
                value: Callable[[list[SecurityEvent]], int] | None = None) -> tuple[int, list[SecurityEvent]]:
    """Largest total (by ``value``; default: summed counts) of events inside any sliding window."""
    timed = sorted([e for e in events if e.event_time], key=lambda e: (e.event_time, e.event_id))
    untimed = [e for e in events if not e.event_time]
    value = value or (lambda evs: sum(_count(x) for x in evs))
    best, best_set = (value(untimed), untimed) if untimed else (0, [])
    j = 0
    for i in range(len(timed)):
        while timed[i].event_time - timed[j].event_time > window:
            j += 1
        cur = timed[j:i + 1]
        v = value(cur)
        if v > best:
            best, best_set = v, cur
    return best, best_set


def _bump(sev: Severity, allow_critical: bool = False) -> Severity:
    order = [S.LOW, S.MEDIUM, S.HIGH, S.CRITICAL if allow_critical else S.HIGH]
    if sev in (S.UNKNOWN, S.INFORMATIONAL):
        return S.LOW
    i = order.index(sev) if sev in order else 2
    return order[min(i + 1, len(order) - 1)]


def _scope(events: list[SecurityEvent]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for e in events:
        for k, v in (e.scope or {}).items():
            if v and k not in out:
                out[k] = v
    return out


# ------------------------------------------------------------------------------------- crypto linkage --
class _AssetIndex:
    def __init__(self, assets: list[NormalizedAsset]):
        self.items: list[tuple[str, NormalizedAsset]] = []
        self.key_ids: dict[str, list[str]] = defaultdict(list)
        for a in assets or []:
            if not a.asset_id:
                continue
            res = (a.location.resource or "").lower()
            if res:
                self.items.append((res, a))
            km = a.key_metadata
            if km and km.key_id:
                self.key_ids[km.key_id.lower()].append(a.asset_id)
            if a.location.vault:
                host = a.location.vault.lower().replace("https://", "").split(".")[0].split("/")[0]
                self.items.append((f"vault:{host}", a))

    def related(self, resources: Iterable[str]) -> list[str]:
        out: list[str] = []
        for r in resources:
            r = (r or "").lower()
            if not r:
                continue
            tail = r.rstrip("/").split("/")[-1]
            out.extend(self.key_ids.get(r, []) + self.key_ids.get(tail, []))
            vault = r.split("/vaults/")[1].split("/")[0] if "/vaults/" in r else None
            for key, a in self.items:
                if key == r or r.startswith(key + "/") or key.startswith(r + "/") or (vault and key == f"vault:{vault}"):
                    out.append(a.asset_id)
        return _uniq(out, 20)


# ------------------------------------------------------------------------------------------ builders --
def _build(det: Detector, cls: DetectionClass, key: str, events: list[SecurityEvent], *, title: str,
           severity: Severity, explanation: list[str], confidence: Confidence = Confidence.MEDIUM,
           extra_resources: Iterable[str] = ()) -> DetectionRecord:
    evs = _sorted_events(events)
    first, last = _times(evs)
    return DetectionRecord(
        detection_id=_did(det.detector_id, key), detector_id=det.detector_id, detector=det.name,
        classification=cls, title=title, category=det.category, mitre_attack=list(det.mitre), severity=severity,
        confidence=confidence, provider=evs[0].provider if evs else "unknown",
        sources=_uniq(e.source for e in evs), first_seen=first, last_seen=last,
        event_count=sum(_count(e) for e in evs), event_ids=[e.event_id for e in evs][:200],
        actors=_uniq(e.actor for e in evs), source_ips=_uniq(e.source_ip for e in evs),
        affected_resources=_uniq([*(e.resource_id for e in evs), *extra_resources]),
        explanation=explanation, evidence=[e.evidence_view() for e in evs[:MAX_EVIDENCE]],
        recommendation=det.recommendation, scope=_scope(evs))


def _provider_detections(events: list[SecurityEvent], policy: ThreatDetectionPolicy) -> list[DetectionRecord]:
    out = []
    for e in events:
        if e.provider_classification not in (DetectionClass.CONFIRMED_ALERT, DetectionClass.CONFIGURATION_WEAKNESS):
            continue
        if e.severity == S.INFORMATIONAL and not policy.include_provider_informational:
            continue
        alert = e.provider_classification == DetectionClass.CONFIRMED_ALERT
        det = DETECTORS["TD-PROVIDER-ALERT" if alert else "TD-PROVIDER-POSTURE"]
        sev = e.severity if e.severity != S.UNKNOWN else S.MEDIUM
        src_name = TELEMETRY_SOURCES.get(e.source, e.source)
        why = [f"Reported by {src_name} ({e.event_type or 'type not provided'})."
               if e.kind != "posture" else f"Determined from {src_name} configuration.",
               f"Severity {'taken from the provider' if e.severity != S.UNKNOWN else 'defaulted to medium: the provider did not supply one'}"
               + (f" (provider value: {e.provider_severity})." if e.provider_severity else ".")]
        if alert:
            why.append("A provider alert requires triage; it is not by itself proof of compromise.")
        else:
            why.append("This is a configuration weakness, not evidence of an attack.")
        rec = _build(det, e.provider_classification, e.event_id, [e], title=e.title or det.name, severity=sev,
                     explanation=why, confidence=Confidence.HIGH)
        tech = e.attributes.get("mitre_techniques")
        if isinstance(tech, list):
            rec.mitre_attack = [str(t) for t in tech]
        remediation = e.attributes.get("remediation") or e.attributes.get("next_steps")
        if remediation:
            rec.recommendation = str(remediation)[:600]
        out.append(rec)
    return out


def _single_op_detector(events: list[SecurityEvent], det_id: str, match: Callable[[SecurityEvent], bool],
                        base: Severity, describe: str, policy: ThreatDetectionPolicy) -> list[DetectionRecord]:
    det = DETECTORS[det_id]
    groups: dict[str, list[SecurityEvent]] = defaultdict(list)
    for e in events:
        if e.kind in ("audit", "signin") and match(e):
            groups[e.actor or "unknown principal"].append(e)
    out = []
    for actor, evs in sorted(groups.items()):
        succeeded = [e for e in evs if e.outcome != "failure"]
        ops = sorted({e.operation or "?" for e in evs})
        sev = base
        why = [f"{describe}: operation(s) {', '.join(ops)} by {actor}.",
               f"{len(succeeded)} succeeded, {len(evs) - len(succeeded)} failed."]
        if det_id == "TD-KEY-DESTRUCTION":
            keys = {e.resource_id for e in succeeded if e.resource_id}
            if len(keys) >= policy.mass_key_destruction_threshold:
                sev = S.HIGH
                why.append(f"{len(keys)} distinct keys affected (policy threshold "
                           f"{policy.mass_key_destruction_threshold}); severity raised to high.")
        if not succeeded:
            sev = S.LOW
            why.append("All attempts failed; reported as a low-severity indicator of attempted activity.")
        out.append(_build(det, DetectionClass.SUSPICIOUS_INDICATOR, f"{actor}|{evs[0].provider}", evs,
                          title=f"{det.name}: {actor}", severity=sev, explanation=why))
    return out


def _threshold_detectors(events: list[SecurityEvent], policy: ThreatDetectionPolicy) -> list[DetectionRecord]:
    win = timedelta(minutes=policy.correlation_window_minutes)
    out: list[DetectionRecord] = []

    # bulk key / secret access per principal
    usage: dict[str, list[SecurityEvent]] = defaultdict(list)
    denied: dict[str, list[SecurityEvent]] = defaultdict(list)
    for e in events:
        if e.kind != "audit":
            continue
        if _norm(e.operation) in KEY_USAGE_OPS and e.outcome != "failure":
            usage[e.actor or "unknown principal"].append(e)
        if e.outcome == "failure" and _norm(e.error_code) in DENIED_CODES:
            denied[e.actor or "unknown principal"].append(e)
    for actor, evs in sorted(usage.items()):
        n, window_events = _max_window(evs, win)
        if n >= policy.bulk_key_access_threshold:
            det = DETECTORS["TD-BULK-KEY-ACCESS"]
            out.append(_build(det, DetectionClass.SUSPICIOUS_INDICATOR, f"{actor}|{evs[0].provider}", window_events,
                              title=f"{det.name}: {actor}", severity=S.MEDIUM, explanation=[
                                  f"{n} decrypt / unwrap / secret-read operations by {actor} within "
                                  f"{policy.correlation_window_minutes} minutes (policy threshold "
                                  f"{policy.bulk_key_access_threshold}).",
                                  "High volume alone can be legitimate workload behaviour; verify against the "
                                  "principal's expected usage."]))
    for actor, evs in sorted(denied.items()):
        n, window_events = _max_window(evs, win)
        if n >= policy.access_denied_threshold:
            det = DETECTORS["TD-ACCESS-DENIED-BURST"]
            sev = S.MEDIUM if n >= 5 * policy.access_denied_threshold else S.LOW
            out.append(_build(det, DetectionClass.SUSPICIOUS_INDICATOR, f"{actor}|{evs[0].provider}", window_events,
                              title=f"{det.name}: {actor}", severity=sev, explanation=[
                                  f"{n} authorization failures for {actor} within "
                                  f"{policy.correlation_window_minutes} minutes (policy threshold "
                                  f"{policy.access_denied_threshold}).",
                                  f"Operations: {', '.join(sorted({e.operation or '?' for e in window_events})[:10])}."]))

    # sign-ins
    failures = [e for e in events if e.kind == "signin" and e.outcome == "failure"]
    by_user: dict[str, list[SecurityEvent]] = defaultdict(list)
    by_ip: dict[str, list[SecurityEvent]] = defaultdict(list)
    for e in failures:
        if e.actor:
            by_user[e.actor].append(e)
        if e.source_ip:
            by_ip[e.source_ip].append(e)
    for user, evs in sorted(by_user.items()):
        n, window_events = _max_window(evs, win)
        if n >= policy.failed_signin_threshold:
            det = DETECTORS["TD-SIGNIN-BRUTE-FORCE"]
            out.append(_build(det, DetectionClass.SUSPICIOUS_INDICATOR, f"{user}|{evs[0].provider}", window_events,
                              title=f"{det.name}: {user}", severity=S.MEDIUM, explanation=[
                                  f"{n} failed sign-ins for {user} within {policy.correlation_window_minutes} minutes "
                                  f"(policy threshold {policy.failed_signin_threshold}).",
                                  f"Source IPs: {', '.join(_uniq((e.source_ip for e in window_events), 10)) or 'n/a'}."]))
    for ip, evs in sorted(by_ip.items()):
        n, window_events = _max_window(evs, win, value=lambda xs: len({x.actor for x in xs if x.actor}))
        if n >= policy.password_spray_user_threshold:
            det = DETECTORS["TD-PASSWORD-SPRAY"]
            out.append(_build(det, DetectionClass.SUSPICIOUS_INDICATOR, f"{ip}|{evs[0].provider}", window_events,
                              title=f"{det.name}: {ip}", severity=S.HIGH, explanation=[
                                  f"Failed sign-ins for {n} distinct accounts from {ip} within "
                                  f"{policy.correlation_window_minutes} minutes (policy threshold "
                                  f"{policy.password_spray_user_threshold})."]))
    risky = [e for e in events if e.kind == "signin" and (e.attributes.get("risk_level") or "").lower()
             in ("medium", "high")]
    for user in sorted({e.actor or "unknown principal" for e in risky}):
        evs = [e for e in risky if (e.actor or "unknown principal") == user]
        high = any((e.attributes.get("risk_level") or "").lower() == "high" for e in evs)
        det = DETECTORS["TD-RISKY-SIGNIN"]
        out.append(_build(det, DetectionClass.SUSPICIOUS_INDICATOR, f"{user}|{evs[0].provider}", evs,
                          title=f"{det.name}: {user}", severity=S.HIGH if high else S.MEDIUM, explanation=[
                              f"The identity provider assigned risk level "
                              f"{'high' if high else 'medium'} to {len(evs)} sign-in record(s) for {user}."]))
    return out


def _telemetry_detections(telemetry: list[TelemetryStatus], events: list[SecurityEvent]) -> list[DetectionRecord]:
    posture_scopes = {(e.source, str(v)) for e in events if e.kind == "posture" for v in (e.scope or {}).values()}
    out = []
    for t in telemetry:
        if t.state in READABLE_TELEMETRY:
            continue
        name = TELEMETRY_SOURCES.get(t.source, t.source)
        if t.state == TelemetryState.NOT_ENABLED:
            if (t.source, str(t.scope)) in posture_scopes:
                continue
            det, cls, sev = DETECTORS["TD-TELEMETRY-DISABLED"], DetectionClass.CONFIGURATION_WEAKNESS, S.LOW
        else:
            det, cls, sev = DETECTORS["TD-TELEMETRY-GAP"], DetectionClass.TELEMETRY_GAP, S.UNKNOWN
        out.append(DetectionRecord(
            detection_id=_did(det.detector_id, f"{t.provider}|{t.source}|{t.scope}"), detector_id=det.detector_id,
            detector=det.name, classification=cls, title=f"{name}: {t.state.value.replace('_', ' ')}"
            + (f" ({t.scope})" if t.scope else ""), category=det.category, severity=sev,
            confidence=Confidence.HIGH, provider=t.provider, sources=[t.source], first_seen=t.window_start,
            last_seen=t.window_end, affected_resources=[t.scope] if t.scope else [],
            explanation=[t.detail or f"Telemetry state: {t.state.value}.",
                         "Missing telemetry is not evidence that no attack occurred."],
            recommendation=det.recommendation, scope={"telemetry_scope": t.scope}))
    return out


def _principal_forms(actor: str) -> set[str]:
    a = actor.strip().lower()
    short = a.replace(":", "/").rstrip("/").split("/")[-1]
    # "root" is ambiguous across accounts, so only its full ARN form links detections
    return {a} | ({short} if short and short != "root" else set())


def _link_keys(d: DetectionRecord) -> set[str]:
    """Entities that can link two detections: principal (full and short form), source IP, resource."""
    keys = {f"principal:{f}" for x in d.actors if x != "unknown principal" for f in _principal_forms(x)}
    keys |= {f"ip:{x}" for x in d.source_ips}
    keys |= {f"resource:{x.lower()}" for x in d.affected_resources}
    return keys


def _correlate(dets: list[DetectionRecord], policy: ThreatDetectionPolicy) -> list[DetectionRecord]:
    """Link alert / indicator detections that share a principal or resource within the correlation window."""
    pool = [d for d in dets if d.classification in (DetectionClass.CONFIRMED_ALERT,
                                                    DetectionClass.SUSPICIOUS_INDICATOR)]
    win = timedelta(minutes=policy.correlation_window_minutes)
    parent = list(range(len(pool)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    def near(a: DetectionRecord, b: DetectionRecord) -> bool:
        if not (a.first_seen and b.first_seen):
            return True
        a0, a1 = a.first_seen, a.last_seen or a.first_seen
        b0, b1 = b.first_seen, b.last_seen or b.first_seen
        return a0 - win <= b1 and b0 - win <= a1

    shared: dict[tuple[int, int], set[str]] = defaultdict(set)
    for i in range(len(pool)):
        ki = _link_keys(pool[i])
        for j in range(i + 1, len(pool)):
            kj = _link_keys(pool[j])
            common = ki & kj
            if common and near(pool[i], pool[j]):
                parent[find(i)] = find(j)
                shared[(i, j)] |= common
    groups: dict[int, list[int]] = defaultdict(list)
    for i in range(len(pool)):
        groups[find(i)].append(i)
    out = []
    det = DETECTORS["TD-CORRELATED"]
    for members in groups.values():
        if len(members) < 2:
            continue
        recs = sorted((pool[i] for i in members), key=lambda d: d.detection_id)
        keys = sorted({k for (i, j), ks in shared.items() if i in members and j in members for k in ks})
        any_alert = any(r.classification == DetectionClass.CONFIRMED_ALERT for r in recs)
        top = max((r.severity for r in recs), key=lambda s: SEVERITY_RANK[s])
        sev = _bump(top, allow_critical=top == S.CRITICAL)
        ids = [r.detection_id for r in recs]
        for r in recs:
            r.correlated_detection_ids = [x for x in ids if x != r.detection_id]
        firsts = [r.first_seen for r in recs if r.first_seen]
        lasts = [r.last_seen or r.first_seen for r in recs if r.first_seen]
        rank = {"principal": 0, "resource": 1, "ip": 2}
        best = sorted(keys, key=lambda k: (rank.get(k.split(":", 1)[0], 9), -len(k), k))
        subject = best[0].split(":", 1)[1] if best else "shared entity"
        out.append(DetectionRecord(
            detection_id=_did(det.detector_id, "|".join(ids)), detector_id=det.detector_id, detector=det.name,
            classification=DetectionClass.CONFIRMED_ALERT if any_alert else DetectionClass.SUSPICIOUS_INDICATOR,
            title=f"Correlated activity involving {subject}", category=det.category,
            mitre_attack=_uniq(t for r in recs for t in r.mitre_attack), severity=sev,
            confidence=Confidence.MEDIUM, provider=recs[0].provider, sources=_uniq(s for r in recs for s in r.sources),
            first_seen=min(firsts) if firsts else None, last_seen=max(lasts) if lasts else None,
            event_count=sum(r.event_count for r in recs), event_ids=_uniq((e for r in recs for e in r.event_ids), 200),
            actors=_uniq(a for r in recs for a in r.actors), source_ips=_uniq(i for r in recs for i in r.source_ips),
            affected_resources=_uniq(x for r in recs for x in r.affected_resources),
            related_asset_ids=_uniq(x for r in recs for x in r.related_asset_ids),
            correlated_detection_ids=ids,
            explanation=[f"{len(recs)} detections share {', '.join(keys[:5])} within "
                         f"{policy.correlation_window_minutes} minutes:"]
                        + [f"- {r.detection_id} [{r.classification.value}, {r.severity.value}] {r.title}" for r in recs]
                        + [f"Severity raised one level above the highest member ({top.value}) because independent "
                           "signals agree."],
            evidence=[ev for r in recs for ev in r.evidence][:MAX_EVIDENCE],
            recommendation=det.recommendation, scope=recs[0].scope))
    return out


# ------------------------------------------------------------------------------------------- analyze --
def analyze(events: list[SecurityEvent], telemetry: list[TelemetryStatus], assets: list[NormalizedAsset] | None,
            policy: ThreatDetectionPolicy | None = None) -> ThreatAnalysis:
    policy = policy or ThreatDetectionPolicy()
    events = sorted(events, key=lambda e: e.event_id)
    dets: list[DetectionRecord] = []
    dets += _provider_detections(events, policy)
    dets += _single_op_detector(events, "TD-KEY-DESTRUCTION", lambda e: _norm(e.operation) in KEY_DESTRUCTION_OPS,
                                S.MEDIUM, "Key disablement / deletion", policy)
    dets += _single_op_detector(events, "TD-AUDIT-TAMPERING", lambda e: _norm(e.operation) in AUDIT_TAMPERING_OPS,
                                S.HIGH, "Logging / security control modification", policy)
    dets += _single_op_detector(
        events, "TD-KEY-POLICY-CHANGE",
        lambda e: _norm(e.operation) in KEY_POLICY_OPS or (
            _norm(e.operation) == "setiampolicy" and "cloudkms" in _norm(e.attributes.get("service"))),
        S.MEDIUM, "Key access policy change", policy)
    dets += _single_op_detector(
        events, "TD-PRIVILEGE-CHANGE",
        lambda e: _norm(e.operation) in PRIVILEGE_OPS and not (
            _norm(e.operation) == "setiampolicy" and "cloudkms" in _norm(e.attributes.get("service"))),
        S.LOW, "Privilege grant", policy)
    dets += _single_op_detector(events, "TD-CREDENTIAL-CREATION", lambda e: _norm(e.operation) in CREDENTIAL_OPS,
                                S.LOW, "Credential creation", policy)
    dets += _single_op_detector(events, "TD-ROOT-ACTIVITY", lambda e: (e.actor_type or "") == "Root",
                                S.MEDIUM, "Root account activity", policy)
    dets += _threshold_detectors(events, policy)
    dets += _telemetry_detections(telemetry, events)

    index = _AssetIndex(assets or [])
    for d in dets:
        if d.classification != DetectionClass.TELEMETRY_GAP:
            d.related_asset_ids = index.related(d.affected_resources)
            if d.related_asset_ids:
                d.explanation.append(f"Affects {len(d.related_asset_ids)} inventoried cryptographic asset(s).")
    dets += _correlate(dets, policy)
    dets.sort(key=lambda d: (-SEVERITY_RANK[d.severity], d.classification.value, d.detection_id))
    return ThreatAnalysis(detections=dets, summary=summarize(dets, telemetry, events, policy), telemetry=telemetry)


def summarize(dets: list[DetectionRecord], telemetry: list[TelemetryStatus], events: list[SecurityEvent],
              policy: ThreatDetectionPolicy) -> dict[str, Any]:
    readable = [t for t in telemetry if t.state in READABLE_TELEMETRY]
    unreadable = [t for t in telemetry if t.state not in READABLE_TELEMETRY]
    by_class = {c.value: 0 for c in DetectionClass}
    by_sev = {s.value: 0 for s in Severity}
    for d in dets:
        by_class[d.classification.value] += 1
        by_sev[d.severity.value] += 1
    if not telemetry:
        status, statement = "not_configured", "No threat telemetry sources were configured for this scan."
    elif not readable:
        status = "not_assessed"
        statement = ("No threat telemetry could be read; attack activity was not assessed. This is not evidence "
                     "that no attack occurred.")
    elif by_class["confirmed_alert"]:
        status, statement = "alerts_present", "Provider security alerts are present and require triage."
    elif by_class["suspicious_indicator"]:
        status, statement = "indicators_present", "Suspicious indicators were detected in the collected telemetry."
    else:
        status = "no_indicators_in_collected_telemetry"
        statement = ("No alerts or suspicious indicators were found in the telemetry that could be read for the "
                     "stated window. Sources that were unavailable or truncated limit this conclusion.")
    starts = [t.window_start for t in telemetry if t.window_start]
    ends = [t.window_end for t in telemetry if t.window_end]
    return {
        "attack_assessment": status, "statement": statement,
        "window": {"start": min(starts) if starts else None, "end": max(ends) if ends else None},
        "events_analyzed": len(events),
        "detections_total": len(dets), "by_classification": by_class, "by_severity": by_sev,
        "telemetry": {"sources_configured": len(telemetry), "sources_readable": len(readable),
                      "sources_unavailable": len(unreadable),
                      "truncated_sources": sum(1 for t in readable if t.truncated)},
        "policy": policy.model_dump(),
    }
