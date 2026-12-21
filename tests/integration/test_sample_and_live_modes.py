"""Connectors: Sample / Demo scan mode vs Live customer cloud scan mode.

Sample mode runs the real pipeline over the bundled synthetic fixtures. Live mode is exercised here only with
mocked provider SDK clients injected at the collector's client-factory seam; these tests do NOT prove that real
cloud scanning works (see tests/live for opt-in tests against real accounts).
"""
from __future__ import annotations

import csv
import io
import json
import logging

import pytest

from tests.conftest import register

S = "/api/v1/scans"
C = "/api/v1/connectors"
SAMPLE = ["azure", "aws", "gcp", "snowflake"]


def _rule(f: dict) -> str:
    """Customer findings omit rule internals; each finding name maps 1:1 to a rule of the findings engine."""
    from app.engine.findings.rules import RULES_BY_ID
    return {r.name: rid for rid, r in RULES_BY_ID.items()}[f["finding_name"]]


@pytest.fixture()
def no_fixture_connectors(settings, monkeypatch):
    """Production-like: fixture *connectors* are disabled; sample scans must still work."""
    monkeypatch.setattr(settings, "enable_fixture_providers", False)
    return settings


def _sample(client, auth, providers) -> dict:
    r = client.post(f"{C}/sample-scan", headers=auth, json={"providers": providers})
    assert r.status_code == 202, r.text
    return client.get(f"{S}/{r.json()['id']}", headers=auth).json()


# ================================================================ sample mode ==
@pytest.mark.parametrize("provider", SAMPLE)
def test_sample_scan_per_provider(client, auth, no_fixture_connectors, provider):
    scan = _sample(client, auth, [provider])
    sid = scan["id"]
    assert scan["status"] in ("completed", "partial"), scan
    assert scan["providers"] == [provider]
    assert scan["name"].startswith("[SYNTHETIC / DEMO DATA]")
    assets = client.get(f"{S}/{sid}/assets", headers=auth, params={"page_size": 500}).json()
    assert assets["total"] > 0 and {a["provider"] for a in assets["items"]} == {provider}
    findings = client.get(f"{S}/{sid}/findings", headers=auth, params={"page_size": 500}).json()["items"]
    assert findings, "sample fixtures must produce findings"
    for f in findings:
        assert _rule(f).startswith("QS-") and f["severity"] and f["status"] and f["provider"] == provider
        assert f["description"] and f["evidence"]["evidence_id"] and f["affected_asset"]
        assert f["affected_asset"].get("asset_id") or f["finding_name"] == "Resource Not Fully Assessed"


def test_sample_fixture_coverage_by_provider(client, auth, no_fixture_connectors):
    sid = _sample(client, auth, SAMPLE)["id"]
    findings = client.get(f"{S}/{sid}/reports/findings.json", headers=auth).json()["findings"]
    rules = {p: {_rule(f) for f in findings if f["provider"] == p} for p in SAMPLE}
    # weak keys, expired/expiring certs, deprecated TLS, rotation, encryption, quantum-vulnerable, not-assessed
    assert {"QS-CRYPTO-001", "QS-CERT-001", "QS-CERT-002", "QS-TLS-001", "QS-KEY-003", "QS-PQ-001"} <= rules["aws"]
    assert {"QS-CRYPTO-001", "QS-CERT-001", "QS-TLS-001", "QS-DATA-001", "QS-KEY-004", "QS-PQ-001"} <= rules["azure"]
    assert {"QS-KEY-003", "QS-CRYPTO-008", "QS-PQ-001", "QS-COV-001"} <= rules["gcp"]
    assert {"QS-DATA-002", "QS-COV-001"} <= rules["snowflake"]
    assets = client.get(f"{S}/{sid}/assets", headers=auth, params={"page_size": 500}).json()["items"]
    assert {"post_quantum", "quantum_vulnerable"} <= {a["quantum_classification"] for a in assets}
    # unsupported / denied resources are reported as not assessed, never as secure
    cov = [f for f in findings if _rule(f) == "QS-COV-001"]
    assert cov and all(f["severity"] == "unknown" for f in cov)
    # threat telemetry fixture (aws/threat.json) is part of the AWS sample
    assert client.get(f"{S}/{sid}/threat-detections", headers=auth).json()["total"] > 0


def test_sample_outputs_are_labelled_and_valid(client, auth, no_fixture_connectors):
    sid = _sample(client, auth, SAMPLE)["id"]
    cbom = client.get(f"{S}/{sid}/cbom", headers=auth)
    assert cbom.headers["X-CBOM-Validation"] == "valid"
    doc = cbom.json()
    assert doc["specVersion"] == "1.6" and doc["components"]
    props = {p["name"]: p["value"] for p in doc["metadata"]["properties"]}
    assert props["qsafe:data_label"] == "SYNTHETIC / DEMO DATA" and props["qsafe:data_classification"] == "synthetic-demo"
    summary = client.get(f"{S}/{sid}/reports/summary", headers=auth).json()
    assert summary["scan"]["data_label"] == "SYNTHETIC / DEMO DATA"
    fj = client.get(f"{S}/{sid}/reports/findings.json", headers=auth).json()
    assert fj["data_label"] == "SYNTHETIC / DEMO DATA"
    rows = list(csv.reader(io.StringIO(client.get(f"{S}/{sid}/reports/findings.csv", headers=auth).text.lstrip("﻿"))))
    assert rows[0][-1] == "data_label" and all(r[-1] == "SYNTHETIC / DEMO DATA" for r in rows[1:])
    assert "SYNTHETIC / DEMO DATA" in client.get(f"{S}/{sid}/reports/html", headers=auth).text
    ent = client.get(f"{S}/{sid}/reports/security/enterprise_html", headers=auth)
    assert ent.status_code == 200 and "SYNTHETIC / DEMO DATA" in ent.text


def test_sample_recommendations(client, auth, no_fixture_connectors):
    sid = _sample(client, auth, ["aws"])["id"]
    r = client.post(f"{S}/{sid}/recommendations/generate", headers=auth, json={})
    assert r.status_code == 200, r.text
    recs = client.get(f"{S}/{sid}/recommendations", headers=auth, params={"page_size": 500}).json()
    assert recs["total"] > 0
    findings = {f["finding_id"] for f in client.get(f"{S}/{sid}/findings", headers=auth,
                                                     params={"page_size": 500}).json()["items"]}
    for rec in recs["items"]:
        assert rec["finding_id"] in findings and rec["source"] and rec["content"]


def test_sample_scans_never_mix_with_customer_results(client, auth, no_fixture_connectors):
    sid = _sample(client, auth, SAMPLE)["id"]
    assert client.get(f"{S}/latest", headers=auth).status_code == 404           # not a customer "latest" scan
    assert client.get(S, headers=auth).json()["total"] == 0                     # hidden from the scan list
    listed = client.get(S, headers=auth, params={"sample": "true"}).json()
    assert [s["id"] for s in listed["items"]] == [sid]
    ov = client.get("/api/v1/dashboard/overview", headers=auth).json()
    assert not ov.get("scan") or ov["scan"].get("id") != sid
    # a user cannot hide or relabel a scan as a sample through POST /scans
    r = client.post(S, headers=auth, json={"providers": [{"provider": "network", "auth_method": "none",
                                                          "settings": {"targets": ["192.0.2.1"]}}],
                                           "options": {"kind": "sample"}})
    assert r.status_code == 422


def test_sample_scan_request_is_pinned(client, auth):
    for body in ({"providers": ["network"]}, {"providers": []}, {"providers": ["aws"], "settings": {"x": 1}},
                 {"providers": ["aws"], "fixture_name": "../../etc/passwd"}):
        assert client.post(f"{C}/sample-scan", headers=auth, json=body).status_code == 422, body


def test_sample_scans_can_be_disabled_and_need_analyst(client, auth, settings, monkeypatch):
    client.post("/api/v1/users", headers=auth, json={"email": "viewer@example.com", "password": "Viewer-Passw0rd!",
                                                     "role": "viewer"})
    tok = client.post("/api/v1/auth/login", json={"email": "viewer@example.com",
                                                  "password": "Viewer-Passw0rd!"}).json()["access_token"]
    viewer = {"Authorization": f"Bearer {tok}"}
    assert client.post(f"{C}/sample-scan", headers=viewer, json={"providers": ["aws"]}).status_code == 403
    monkeypatch.setattr(settings, "sample_scans_enabled", False)
    assert client.post(f"{C}/sample-scan", headers=auth, json={"providers": ["aws"]}).status_code == 403


def test_sample_scan_tenant_isolation(client, auth, no_fixture_connectors):
    sid = _sample(client, auth, ["gcp"])["id"]
    other = register(client, email="other@example.org", org="Other Org")
    for path in ("", "/status", "/assets", "/findings", "/cbom", "/reports/summary"):
        assert client.get(f"{S}/{sid}{path}", headers=other).status_code == 404, path
    assert client.get(S, headers=other, params={"sample": "true"}).json()["total"] == 0


def test_old_sample_scans_are_pruned(client, auth, no_fixture_connectors):
    from app.services.sample_service import KEEP_SAMPLE_SCANS
    ids = [_sample(client, auth, ["snowflake"])["id"] for _ in range(KEEP_SAMPLE_SCANS + 2)]
    listed = [s["id"] for s in client.get(S, headers=auth, params={"sample": "true"}).json()["items"]]
    assert listed == list(reversed(ids))[:KEEP_SAMPLE_SCANS]


# ================================================================== live mode ==
AWS_KEYS = {"provider": "aws", "label": "aws-prod", "auth_method": "access_keys",
            "settings": {"regions": ["us-east-1"], "components": ["kms", "acm"]},
            "credentials": {"access_key_id": "AKIAEXAMPLELIVEKEY01", "secret_access_key": "LIVE-SECRET-should-never-leak"}}
AZURE_SP = {"provider": "azure", "label": "az-prod", "auth_method": "service_principal",
            "settings": {"subscription_ids": ["00000000-1111-2222-3333-444444444444"]},
            "credentials": {"tenant_id": "11111111-2222-3333-4444-555555555555", "client_id": "app-client-id-1234",
                            "client_secret": "LIVE-SECRET-should-never-leak"}}
GCP_SA = {"provider": "gcp", "label": "gcp-prod", "auth_method": "service_account",
          "settings": {"project_ids": ["qsafe-demo-prod"], "locations": ["global"]},
          "credentials": {"service_account_json": json.dumps({
              "type": "service_account", "project_id": "qsafe-demo-prod", "client_email": "scanner@x.iam.gserviceaccount.com",
              "private_key_id": "abc", "private_key": "LIVE-SECRET-should-never-leak"})}}
SNOW_PW = {"provider": "snowflake", "label": "sf-prod", "auth_method": "password",
           "settings": {"account": "acme-prod", "user": "CBOM_SCANNER"},
           "credentials": {"password": "LIVE-SECRET-should-never-leak"}}
LIVE = {"aws": AWS_KEYS, "azure": AZURE_SP, "gcp": GCP_SA, "snowflake": SNOW_PW}
SECRET = "LIVE-SECRET-should-never-leak"


def _mock_sdk(monkeypatch, provider, *, data=None, seen=None):
    """Replace the real SDK client factory of a collector with recorded responses (no network)."""
    from app.scanners.fakes import load_fixture
    from app.scanners.registry import get_collector_class
    from app.schemas.enums import Provider
    cls = get_collector_class(Provider(provider))
    fixture_cls = {"snowflake": "FixtureSnowflakeConnector"}.get(provider)

    def factory(self):
        assert self.auth_method != "fixture"
        if seen is not None:
            seen.append({"auth_method": self.auth_method, "credentials": dict(self.credentials)})
        payload = data if data is not None else load_fixture(provider, None)
        if fixture_cls:
            from app.scanners.snowflake import collector as sf
            return getattr(sf, fixture_cls)(payload)
        from app.scanners.fakes import FixtureFactory
        return FixtureFactory(payload)
    monkeypatch.setattr(cls, "default_client_factory", factory)


def _deny(message, status):
    return {"__raise__": {"message": message, "status_code": status}}


# Responses for the read-only validation calls (the scan fixtures record collection calls, not these).
VALIDATION_MOCKS = {
    "aws": lambda: {"client": {"sts": {"get_caller_identity": {"Account": "123456789012"}},
                               "kms|us-east-1": {"list_keys": {"Keys": []}},
                               "acm|us-east-1": {"list_certificates": {"CertificateSummaryList": []}}}},
    "gcp": lambda: {"kms_client": {"*": {"list_key_rings": []}}},
}


@pytest.mark.parametrize("provider", list(LIVE))
def test_live_credential_validation_with_mocked_sdk(client, auth, no_fixture_connectors, monkeypatch, provider):
    mock = VALIDATION_MOCKS.get(provider)
    _mock_sdk(monkeypatch, provider, data=mock() if mock else None)
    r = client.post(f"{C}/test", headers=auth, json={"provider_config": LIVE[provider]})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "valid" and body["valid"] is True, body
    assert SECRET not in r.text


def test_live_validation_distinguishes_auth_from_permission_failures(client, auth, no_fixture_connectors, monkeypatch):
    bad_auth = VALIDATION_MOCKS["aws"]()
    bad_auth["client"]["sts"] = {"get_caller_identity": _deny("InvalidClientTokenId: The security token is invalid", 401)}
    _mock_sdk(monkeypatch, "aws", data=bad_auth)
    r = client.post(f"{C}/test", headers=auth, json={"provider_config": AWS_KEYS}).json()
    assert r["status"] == "invalid" and not r["valid"]

    no_perm = VALIDATION_MOCKS["aws"]()
    no_perm["client"]["kms|us-east-1"] = {"list_keys": _deny("AccessDeniedException: not authorized to perform "
                                                             "kms:ListKeys", 403)}
    _mock_sdk(monkeypatch, "aws", data=no_perm)
    r = client.post(f"{C}/test", headers=auth, json={"provider_config": AWS_KEYS}).json()
    assert r["status"] == "insufficient_permissions" and not r["valid"], r


@pytest.mark.parametrize("provider", list(LIVE))
def test_live_scan_path_with_mocked_sdk(client, auth, no_fixture_connectors, monkeypatch, provider, caplog):
    seen: list = []
    _mock_sdk(monkeypatch, provider, seen=seen)
    caplog.set_level(logging.DEBUG)
    created = client.post(C, headers=auth, json=LIVE[provider])
    assert created.status_code == 201, created.text
    conn = created.json()
    assert conn["credentials_configured"] and conn["auth_method"] == LIVE[provider]["auth_method"]
    assert SECRET not in created.text
    r = client.post(S, headers=auth, json={"configuration_id": conn["configuration_id"]})
    assert r.status_code == 202, r.text
    sid = r.json()["id"]
    scan = client.get(f"{S}/{sid}", headers=auth).json()
    assert scan["status"] in ("completed", "partial") and not scan["name"].startswith("[SYNTHETIC")
    # the collector received the decrypted customer credentials, through the real (non-fixture) auth method
    assert seen and seen[-1]["auth_method"] == LIVE[provider]["auth_method"]
    assert SECRET in json.dumps(seen[-1]["credentials"])
    assets = client.get(f"{S}/{sid}/assets", headers=auth).json()
    assert assets["total"] > 0
    assert client.get(f"{S}/{sid}/cbom", headers=auth).headers["X-CBOM-Validation"] == "valid"
    summary = client.get(f"{S}/{sid}/reports/summary", headers=auth).json()
    assert "data_label" not in summary["scan"]                                 # live results are not demo-labelled
    assert client.get(f"{S}/latest", headers=auth).json()["id"] == sid          # live scans are customer results
    status = client.get(C, headers=auth).json()["items"][0]
    assert status["id"] == conn["id"] and status["last_run_status"] in ("success", "partial")
    # secrets never appear in API responses, reports or logs
    for path in ("", "/status", "/assets?page_size=500", "/findings?page_size=500", "/cbom", "/reports/summary",
                 "/reports/findings.json", "/reports/html"):
        assert SECRET not in client.get(f"{S}/{sid}{path}", headers=auth).text, path
    assert SECRET not in client.get(C, headers=auth).text
    assert SECRET not in caplog.text


def test_live_credentials_encrypted_at_rest(client, auth, no_fixture_connectors, monkeypatch):
    from sqlalchemy import select

    from app.core.security import get_credential_cipher
    from app.database.session import get_sessionmaker
    from app.models.configuration import CredentialReference
    created = client.post(C, headers=auth, json=AZURE_SP)
    assert created.status_code == 201
    with get_sessionmaker()() as db:
        refs = list(db.scalars(select(CredentialReference)))
        assert len(refs) == 1
        raw = refs[0].encrypted_bundle
        assert SECRET not in (raw if isinstance(raw, str) else raw.decode("utf-8", "ignore"))
        assert get_credential_cipher().decrypt(raw)["client_secret"] == SECRET
    listed = client.get(C, headers=auth).json()["items"][0]
    assert "client_secret" not in json.dumps(listed) and SECRET not in json.dumps(listed)


def test_live_connector_tenant_isolation(client, auth, no_fixture_connectors):
    conn = client.post(C, headers=auth, json=SNOW_PW).json()
    other = register(client, email="other@example.org", org="Other Org")
    assert client.post(f"{C}/test", headers=other, json={"connector_id": conn["id"]}).status_code == 404
    assert client.delete(f"{C}/{conn['id']}", headers=other).status_code == 404
    assert client.get(C, headers=other).json()["total"] == 0


def test_fixture_mode_rejected_as_customer_connection(client, auth, no_fixture_connectors):
    fixture = {"provider": "aws", "label": "fake", "auth_method": "fixture", "settings": {"regions": ["us-east-1"]}}
    assert client.post(C, headers=auth, json=fixture).status_code == 403
    assert client.post(f"{C}/test", headers=auth, json={"provider_config": fixture}).status_code == 403
    assert client.post(f"{S}/configurations", headers=auth,
                       json={"name": "x", "providers": [fixture]}).status_code == 403
    assert client.post(S, headers=auth, json={"providers": [fixture]}).status_code == 403


def test_production_refuses_fixture_providers(monkeypatch):
    from app.core.config import Settings
    from app.main import _assert_production_ready
    s = Settings(environment="production", enable_fixture_providers=True,
                 jwt_secret_key="x" * 64, credential_encryption_key="k", database_url="postgresql://u:p@h/db",
                 api_docs_mode="disabled")
    with pytest.raises(RuntimeError) as exc:
        _assert_production_ready(s)
    assert "ENABLE_FIXTURE_PROVIDERS" in str(exc.value)
