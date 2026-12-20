"""Threat-telemetry adapters and shared authentication providers, driven by mocked cloud responses."""
from __future__ import annotations

import json
import sys
import types
from datetime import datetime, timedelta, timezone

import pytest

from app.engine.normalization import normalize
from app.engine.threat_detection import ThreatDetectionPolicy, analyze
from app.scanners.aws.collector import AwsCollector
from app.scanners.azure.collector import AzureCollector
from app.scanners.base import CollectionContext, CollectorUnavailable
from app.scanners.fakes import READ_VERB_PREFIXES, FakeDbConnection, FakeError, FixtureFactory, load_fixture, ns
from app.scanners.gcp.collector import GcpCollector
from app.scanners.snowflake.collector import SnowflakeCollector
from app.schemas.enums import ProviderRunStatus
from app.schemas.security import DetectionClass, TelemetryState

NOW = datetime.now(timezone.utc)
ISO = (NOW - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
AWS_THREAT = {"regions": ["us-east-1"], "components": ["kms"], "fixture_name": "threat",
              "threat_sources": ["guardduty", "securityhub", "cloudtrail", "kms_audit"]}


def run(cls, settings, factory=None, provider=None):
    c = cls(settings=settings, credentials={}, auth_method="fixture", client_factory=factory)
    ctx = CollectionContext(provider=provider or cls.provider, collector_name=cls.collector_name,
                            secrets_for_redaction=["SHOULD-NEVER-BE-STORED"])
    return c, c.run(ctx)


def states(result) -> dict[str, str]:
    return {t.source: t.state.value for t in result.telemetry}


def read_only(calls: list[str]) -> bool:
    return all(c.split(".")[-1].lower().startswith(READ_VERB_PREFIXES) for c in calls)


# ========================================================================== AWS ==
def test_aws_threat_sources_collect_read_only_and_never_store_request_secrets():
    c, r = run(AwsCollector, AWS_THREAT)
    assert r.status == ProviderRunStatus.SUCCESS
    assert states(r) == {"aws.guardduty": "collected", "aws.securityhub": "collected", "aws.cloudtrail": "collected",
                         "aws.kms_audit": "collected"}
    assert read_only(c.client_factory.calls), c.client_factory.calls
    dump = json.dumps([e.model_dump(mode="json") for e in r.events])
    assert "SHOULD-NEVER-BE-STORED" not in dump and "secretAccessKey" not in dump and "plaintext" not in dump
    assert "ASIAEXAMPLE" not in dump                              # access key ids are not copied either
    by_src = {}
    for e in r.events:
        by_src.setdefault(e.source, []).append(e)
    # Security Hub: GuardDuty-sourced duplicate and PASSED control dropped, failed control kept
    assert [e.native_id for e in by_src["aws.securityhub"]] == ["sh-kms4-0001"]
    gd = by_src["aws.guardduty"][0]
    assert gd.provider_classification == DetectionClass.CONFIRMED_ALERT and gd.severity.value == "high"
    assert gd.source_ip == "203.0.113.50" and gd.actor == "ci-deployer"
    posture = [e for e in r.events if e.kind == "posture"]
    assert [p.title for p in posture] == ["No CloudTrail trail is logging this region"]
    ops = {e.operation for e in by_src["aws.kms_audit"]}
    assert ops == {"ScheduleKeyDeletion", "Decrypt", "DisableKey"}
    disable = next(e for e in by_src["aws.kms_audit"] if e.operation == "DisableKey")
    assert disable.outcome == "failure" and disable.error_code == "AccessDeniedException"


def test_aws_threat_analysis_correlates_and_links_kms_key():
    _, r = run(AwsCollector, AWS_THREAT)
    assets = normalize(r.assets)
    a = analyze(r.events, r.telemetry, assets)
    det = {d.detector_id: d for d in a.detections}
    assert {"TD-PROVIDER-ALERT", "TD-PROVIDER-POSTURE", "TD-AUDIT-TAMPERING", "TD-KEY-DESTRUCTION",
            "TD-CREDENTIAL-CREATION", "TD-ROOT-ACTIVITY", "TD-CORRELATED"} <= set(det)
    key_asset = assets[0].asset_id
    assert det["TD-KEY-DESTRUCTION"].related_asset_ids == [key_asset]
    corr = det["TD-CORRELATED"]
    assert corr.classification == DetectionClass.CONFIRMED_ALERT and "ci-deployer" in corr.title
    assert det["TD-PROVIDER-ALERT"].detection_id in corr.correlated_detection_ids
    assert det["TD-ROOT-ACTIVITY"].detection_id not in corr.correlated_detection_ids
    assert a.summary["attack_assessment"] == "alerts_present"


def _aws_factory(overrides: dict) -> FixtureFactory:
    data = load_fixture("aws", "threat")
    data["client"].update(overrides)
    return FixtureFactory(data)


def test_aws_disabled_services_are_configuration_weaknesses_not_errors():
    f = _aws_factory({"guardduty|us-east-1": {"list_detectors": {"DetectorIds": []}},
                      "securityhub|us-east-1": {"get_findings": {"__raise__": {
                          "message": "Account is not subscribed to AWS Security Hub", "status_code": 400,
                          "code": "InvalidAccessException"}}}})
    _, r = run(AwsCollector, {**AWS_THREAT, "threat_sources": ["guardduty", "securityhub"]}, f)
    assert states(r) == {"aws.guardduty": "not_enabled", "aws.securityhub": "not_enabled"}
    assert not r.errors and r.status == ProviderRunStatus.SUCCESS
    a = analyze(r.events, r.telemetry, [])
    assert sorted(d.title for d in a.detections) == ["AWS Security Hub is not enabled",
                                                     "Amazon GuardDuty is not enabled"]
    assert all(d.classification == DetectionClass.CONFIGURATION_WEAKNESS for d in a.detections)
    assert a.summary["attack_assessment"] == "not_assessed"          # nothing readable -> not assessed


def test_aws_permission_denied_is_a_telemetry_gap_and_partial_run():
    f = _aws_factory({"cloudtrail|us-east-1": {
        "describe_trails": {"trailList": []},
        "lookup_events": {"__raise__": {"message": "not authorized to perform cloudtrail:LookupEvents",
                                        "status_code": 403, "code": "AccessDeniedException"}}}})
    _, r = run(AwsCollector, {**AWS_THREAT, "threat_sources": ["cloudtrail"]}, f)
    assert states(r) == {"aws.cloudtrail": "permission_denied"}
    assert r.status == ProviderRunStatus.PARTIAL
    assert any(e.error_type == "permission_denied" for e in r.errors)
    a = analyze(r.events, r.telemetry, [])
    gaps = [d for d in a.detections if d.classification == DetectionClass.TELEMETRY_GAP]
    assert len(gaps) == 1 and a.summary["attack_assessment"] == "not_assessed"


def test_aws_event_limit_marks_source_truncated():
    f = _aws_factory({"guardduty|us-east-1": {"list_detectors": {"DetectorIds": ["d"]},
                                              "list_findings": {"FindingIds": ["a", "b"], "NextToken": "more"},
                                              "get_findings": {"Findings": [{"Id": "a", "Severity": 2},
                                                                            {"Id": "b", "Severity": 2}]}}})
    _, r = run(AwsCollector, {**AWS_THREAT, "threat_sources": ["guardduty"], "threat_max_events": 2}, f)
    t = r.telemetry[0]
    assert t.state == TelemetryState.PARTIAL and t.truncated and t.events_collected == 2


def test_no_threat_sources_means_no_threat_calls():
    c, r = run(AwsCollector, {"regions": ["us-east-1"], "components": ["kms"], "fixture_name": "threat"})
    assert r.events == [] and r.telemetry == []
    assert not any(x in c.client_factory.calls for x in ("list_detectors", "lookup_events", "get_findings"))


# ======================================================================== Azure ==
SUB = "00000000-1111-2222-3333-444444444444"
WS = "11111111-2222-3333-4444-555555555555"
VAULT = f"/subscriptions/{SUB}/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv-prod"


def _table(cols, rows):
    return {"columns": cols, "rows": rows}


def _logs(workspace, query, timespan=None):
    assert isinstance(timespan, tuple) and workspace == WS
    if query.startswith("SigninLogs"):
        cols = ["UserPrincipalName", "IPAddress", "ResultType", "RiskLevelDuringSignIn", "Hour", "Count", "First",
                "Last", "Apps"]
        rows = [[f"user{i}@contoso.com", "198.51.100.66", "50126", "none", ISO, 2, ISO, ISO, ["Azure Portal"]]
                for i in range(5)]
        rows.append(["eve@contoso.com", "192.0.2.9", "0", "high", ISO, 1, ISO, ISO, ["Office"]])
        return ns({"tables": [_table(cols, rows)]})
    if query.startswith("AuditLogs"):
        return ns({"tables": [_table(["TimeGenerated", "Id", "OperationName", "Result", "Actor", "ActorIp", "Target",
                                      "TargetId"],
                                     [[ISO, "aud-1", "Add service principal credentials", "success",
                                       "mallory@contoso.com", "203.0.113.77", "payments-app", "app-1"]])]})
    assert "MICROSOFT.KEYVAULT" in query and "SecretValue" not in query and "requestUri" not in query
    return ns({"tables": [_table(["OperationName", "ResultSignature", "HttpStatus", "CallerIp", "Caller", "VaultId",
                                  "Hour", "Count", "First", "Last"],
                                 [["SecretGet", "OK", 200, "203.0.113.77", "mallory@contoso.com", VAULT, ISO, 250,
                                   ISO, ISO]])]})


def _azure_factory(**over) -> FixtureFactory:
    data = {
        "security_client": {SUB: {"alerts.list": [
            {"system_alert_id": "def-1", "alert_display_name": "Unusual secret access pattern", "severity": "High",
             "status": "Active", "time_generated_utc": ISO, "compromised_entity": "kv-prod",
             "alert_type": "KV_ListGetAnomaly", "resource_identifiers": [{"azure_resource_id": VAULT}],
             "remediation_steps": ["Review the caller", "Rotate secrets"]},
            {"system_alert_id": "def-2", "alert_display_name": "old", "severity": "Low", "status": "Resolved",
             "time_generated_utc": ISO}]}},
        "monitor_client": {SUB: {"activity_logs.list": [
            {"event_data_id": "act-1", "operation_name": {"value": "Microsoft.Insights/diagnosticSettings/delete",
                                                          "localized_value": "Delete diagnostic setting"},
             "status": {"value": "Succeeded"}, "category": {"value": "Administrative"},
             "caller": "mallory@contoso.com", "resource_id": VAULT, "event_timestamp": ISO,
             "http_request": {"client_ip_address": "203.0.113.77"}},
            {"event_data_id": "act-2", "operation_name": {"value": "Microsoft.Insights/diagnosticSettings/delete"},
             "status": {"value": "Started"}, "category": {"value": "Administrative"}, "caller": "x",
             "event_timestamp": ISO}]}},
        "logs_client": {"*": {"query_workspace": _logs}},
    }
    data.update(over)
    return FixtureFactory(data)


AZ_SETTINGS = {"subscription_ids": [SUB], "components": [], "log_analytics_workspace_ids": [WS],
               "threat_sources": ["defender", "activity_log", "entra_signin", "entra_audit", "keyvault_diagnostics"]}


def test_azure_threat_sources_and_detections():
    c, r = run(AzureCollector, AZ_SETTINGS, _azure_factory())
    assert r.status == ProviderRunStatus.SUCCESS, r.errors
    assert set(states(r).values()) == {"collected"} and len(r.telemetry) == 5
    assert read_only(c.client_factory.calls), c.client_factory.calls
    alerts = [e for e in r.events if e.source == "azure.defender"]
    assert [e.native_id for e in alerts] == ["def-1"]               # resolved alert skipped
    assert alerts[0].resource_id == VAULT and "Rotate secrets" in alerts[0].attributes["remediation"]
    assert [e.native_id for e in r.events if e.source == "azure.activity_log"] == ["act-1"]   # Started skipped
    a = analyze(r.events, r.telemetry, [], ThreatDetectionPolicy(password_spray_user_threshold=5))
    det = {d.detector_id for d in a.detections}
    assert {"TD-PROVIDER-ALERT", "TD-AUDIT-TAMPERING", "TD-PASSWORD-SPRAY", "TD-RISKY-SIGNIN",
            "TD-CREDENTIAL-CREATION", "TD-BULK-KEY-ACCESS", "TD-CORRELATED"} <= det
    bulk = next(d for d in a.detections if d.detector_id == "TD-BULK-KEY-ACCESS")
    assert bulk.event_count == 250 and bulk.actors == ["mallory@contoso.com"]


def test_azure_log_sources_without_workspace_are_not_configured_and_defender_denied_is_a_gap():
    f = _azure_factory(security_client={SUB: {"alerts.list": {"__raise__": {"message": "AuthorizationFailed",
                                                                             "status_code": 403}}}})
    _, r = run(AzureCollector, {**AZ_SETTINGS, "log_analytics_workspace_ids": []}, f)
    s = states(r)
    assert s["azure.defender"] == "permission_denied" and s["azure.activity_log"] == "collected"
    assert s["azure.entra_signin"] == s["azure.entra_audit"] == s["azure.keyvault_diagnostics"] == "not_configured"
    assert r.status == ProviderRunStatus.PARTIAL


def test_azure_missing_log_table_is_reported_as_not_enabled():
    def missing(*_a, **_k):
        raise FakeError("SemanticError: Failed to resolve table expression named 'SigninLogs'", 400)
    f = _azure_factory(logs_client={"*": {"query_workspace": missing}})
    _, r = run(AzureCollector, {**AZ_SETTINGS, "threat_sources": ["entra_signin"]}, f)
    assert states(r) == {"azure.entra_signin": "not_enabled"}


def test_missing_provider_sdk_is_reported_per_source():
    class NoSdk:
        calls: list = []

        def security_client(self, sub):
            raise CollectorUnavailable("azure-mgmt-security is not installed")

    _, r = run(AzureCollector, {**AZ_SETTINGS, "threat_sources": ["defender"]}, NoSdk())
    assert states(r) == {"azure.defender": "sdk_missing"}
    assert r.errors[0].error_type == "sdk_missing"


# ========================================================================== GCP ==
def _gcp_factory(scc=None) -> FixtureFactory:
    entries = [
        {"insert_id": "log-1", "timestamp": ISO, "payload": {
            "serviceName": "cloudkms.googleapis.com", "methodName": "google.iam.v1.IAMPolicy.SetIamPolicy",
            "resourceName": "projects/qcs-proj-01/locations/global/keyRings/r/cryptoKeys/k",
            "authenticationInfo": {"principalEmail": "attacker@example.net"},
            "requestMetadata": {"callerIp": "203.0.113.90"}, "request": {"policy": {"bindings": ["secret"]}}}},
        {"insert_id": "log-2", "timestamp": ISO, "payload": {
            "serviceName": "cloudkms.googleapis.com",
            "methodName": "google.cloud.kms.v1.KeyManagementService.DestroyCryptoKeyVersion",
            "resourceName": "projects/qcs-proj-01/locations/global/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1",
            "authenticationInfo": {"principalEmail": "attacker@example.net"}, "status": {"code": 0}}},
    ]
    return FixtureFactory({
        "kms_client": {"*": {"list_key_rings": []}},
        "scc_client": {"*": {"list_findings": scc if scc is not None else [
            {"finding": {"name": "organizations/1/sources/2/findings/f1", "category": "Persistence: IAM Anomalous Grant",
                         "finding_class": "THREAT", "severity": "HIGH", "state": "ACTIVE", "event_time": ISO,
                         "resource_name": "//cloudresourcemanager.googleapis.com/projects/qcs-proj-01",
                         "access": {"principal_email": "attacker@example.net", "caller_ip": "203.0.113.90"},
                         "mitre_attack": {"primary_tactic": "PERSISTENCE", "primary_techniques": ["T1098"]}}},
            {"finding": {"name": "f2", "category": "KMS_ROTATION_PERIOD", "finding_class": "MISCONFIGURATION",
                         "severity": "MEDIUM", "event_time": ISO,
                         "resource_name": "projects/qcs-proj-01/locations/global/keyRings/r/cryptoKeys/k"}},
            {"finding": {"name": "f3", "category": "obs", "finding_class": "OBSERVATION", "severity": "LOW"}}]}},
        "logging_client": {"qcs-proj-01": {"list_entries": entries}},
    })


GCP_SETTINGS = {"project_ids": ["qcs-proj-01"], "locations": ["global"],
                "threat_sources": ["scc", "cloud_audit_logs", "kms_audit"]}


def test_gcp_scc_and_audit_logs():
    c, r = run(GcpCollector, GCP_SETTINGS, _gcp_factory())
    assert set(states(r).values()) == {"collected"}, r.errors
    assert read_only(c.client_factory.calls)
    scc = [e for e in r.events if e.source == "gcp.scc"]
    assert [e.provider_classification for e in scc] == [DetectionClass.CONFIRMED_ALERT,
                                                        DetectionClass.CONFIGURATION_WEAKNESS]
    assert "secret" not in json.dumps([e.model_dump(mode="json") for e in r.events])   # request bodies dropped
    a = analyze(r.events, r.telemetry, [])
    det = {d.detector_id: d for d in a.detections}
    assert det["TD-PROVIDER-ALERT"].mitre_attack == ["T1098"]
    assert "TD-KEY-POLICY-CHANGE" in det and "TD-KEY-DESTRUCTION" in det and "TD-CORRELATED" in det


def test_gcp_scc_not_activated():
    def not_active(*_a, **_k):
        raise FakeError("400 FailedPrecondition: Security Command Center is not activated", 400)
    f = _gcp_factory()
    f.data["scc_client"] = {"*": {"list_findings": not_active}}
    _, r = run(GcpCollector, {**GCP_SETTINGS, "threat_sources": ["scc"]}, f)
    assert states(r) == {"gcp.scc": "not_enabled"}


# ==================================================================== Snowflake ==
def test_snowflake_login_history_is_read_only_and_aggregated():
    queries = dict(load_fixture("snowflake", None)["queries"])
    queries["SNOWFLAKE.ACCOUNT_USAGE.LOGIN_HISTORY"] = {
        "columns": ["USER_NAME", "CLIENT_IP", "ERROR_CODE", "EVENTS", "FIRST_SEEN", "LAST_SEEN"],
        "rows": [["SVC_ETL", "203.0.113.5", "390100", 14, ISO, ISO]]}
    conn = FakeDbConnection(queries)

    class Factory:
        def connect(self):
            return conn
    _, r = run(SnowflakeCollector, {"account": "qsafe_demo", "threat_sources": ["login_history"]}, Factory())
    assert states(r) == {"snowflake.login_history": "collected"}
    assert any("LOGIN_HISTORY" in s and "IS_SUCCESS = 'NO'" in s for s in conn.statements)
    assert all(s.upper().startswith(("SELECT", "SHOW")) for s in conn.statements)
    a = analyze(r.events, r.telemetry, [])
    assert [d.detector_id for d in a.detections] == ["TD-SIGNIN-BRUTE-FORCE"]


# =============================================================== authentication ==
class _FakeBoto3(types.ModuleType):
    def __init__(self):
        super().__init__("boto3")
        self.sessions: list[dict] = []
        self.assume_calls: list[dict] = []
        outer = self

        class Session:
            def __init__(self, **kw):
                outer.sessions.append(kw)

            def client(self, service, **_kw):
                assert service == "sts"
                return types.SimpleNamespace(assume_role=lambda **k: (outer.assume_calls.append(k) or {
                    "Credentials": {"AccessKeyId": "ASIATEMP", "SecretAccessKey": "tmp-secret",
                                    "SessionToken": "tmp-token"}}))
        self.Session = Session


def test_aws_assume_role_uses_short_lived_sts_credentials(monkeypatch):
    from app.scanners.auth.aws import AwsSessionProvider
    fake = _FakeBoto3()
    monkeypatch.setitem(sys.modules, "boto3", fake)
    AwsSessionProvider("assume_role", {"external_id": "ext-123"},
                       {"role_arn": "arn:aws:iam::123456789012:role/qsafe-readonly"}).session()
    call = fake.assume_calls[0]
    assert call["ExternalId"] == "ext-123" and call["DurationSeconds"] == 3600
    assert call["RoleArn"].endswith("role/qsafe-readonly")
    assert fake.sessions[-1] == {"aws_access_key_id": "ASIATEMP", "aws_secret_access_key": "tmp-secret",
                                 "aws_session_token": "tmp-token"}


def test_aws_access_keys_accept_sts_session_token(monkeypatch):
    from app.scanners.auth.aws import AwsSessionProvider
    fake = _FakeBoto3()
    monkeypatch.setitem(sys.modules, "boto3", fake)
    AwsSessionProvider("access_keys", {"access_key_id": "ASIA1", "secret_access_key": "s", "session_token": "t"},
                       {}).session()
    assert fake.sessions == [{"aws_access_key_id": "ASIA1", "aws_secret_access_key": "s", "aws_session_token": "t"}]


def test_gcp_workload_identity(monkeypatch):
    from app.scanners.auth import gcp as g
    assert g.build_gcp_credentials("workload_identity", {}) is None          # GKE metadata server via ADC
    with pytest.raises(ValueError):
        g.build_gcp_credentials("workload_identity", {"external_account_json": json.dumps({"type": "service_account"})})
    seen = {}
    import google.auth
    monkeypatch.setattr(google.auth, "load_credentials_from_dict",
                        lambda info, scopes=None: (seen.update(info=info, scopes=scopes) or ("CREDS", None)))
    cfg = {"type": "external_account", "audience": "//iam.googleapis.com/x", "subject_token_type": "jwt",
           "token_url": "https://sts.googleapis.com/v1/token", "credential_source": {"file": "/var/run/token"}}
    assert g.build_gcp_credentials("workload_identity", {"external_account_json": json.dumps(cfg)}) == "CREDS"
    assert seen["scopes"] == g.GCP_READ_ONLY_SCOPES


def test_azure_credential_selection(monkeypatch):
    from app.scanners.auth.azure import build_azure_credential
    fake = types.ModuleType("azure.identity")
    for name in ("ClientSecretCredential", "AzureCliCredential", "ManagedIdentityCredential",
                 "DefaultAzureCredential"):
        setattr(fake, name, (lambda n: (lambda **kw: (n, kw)))(name))
    import azure
    monkeypatch.setattr(azure, "identity", fake, raising=False)
    monkeypatch.setitem(sys.modules, "azure.identity", fake)
    assert build_azure_credential("service_principal", {"tenant_id": "t", "client_id": "c", "client_secret": "s"}
                                  )[0] == "ClientSecretCredential"
    assert build_azure_credential("managed_identity", {"client_id": "mi"}) == (
        "ManagedIdentityCredential", {"client_id": "mi"})
    assert build_azure_credential("azure_cli", {})[0] == "AzureCliCredential"
    name, kw = build_azure_credential("default", {})
    assert name == "DefaultAzureCredential" and kw == {"exclude_interactive_browser_credential": True}


def test_provider_settings_validate_threat_options():
    from pydantic import ValidationError

    from app.schemas.providers import AwsProviderConfig, AzureProviderConfig, GcpProviderConfig
    AzureProviderConfig(provider="azure", auth_method="managed_identity",
                        settings={"threat_sources": ["defender"], "log_analytics_workspace_ids": [WS]})
    with pytest.raises(ValidationError):
        AzureProviderConfig(provider="azure", auth_method="managed_identity",
                            settings={"log_analytics_workspace_ids": ["not-a-guid"]})
    with pytest.raises(ValidationError):
        AwsProviderConfig(provider="aws", auth_method="default_chain", settings={"threat_sources": ["inspector"]})
    with pytest.raises(ValidationError):
        AwsProviderConfig(provider="aws", auth_method="default_chain", settings={"threat_lookback_hours": 0})
    cfg = GcpProviderConfig(provider="gcp", auth_method="workload_identity",
                            settings={"project_ids": ["qcs-proj-01"], "threat_sources": ["scc"]})
    assert cfg.settings.threat_max_events == 500 and cfg.settings.threat_lookback_hours == 24
