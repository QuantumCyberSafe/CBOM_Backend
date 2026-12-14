"""/api/v1/risk/* and /api/v1/tls/*. TLS scans run end-to-end against a real local TLS server (loopback opt-in)."""
from __future__ import annotations

from collections import Counter

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database.session import get_engine
from app.engine.algorithms import identify
from app.models.asset import CryptoAsset
from app.models.finding import Finding
from tests.conftest import register
from tests.integration.test_dashboard import _config, _scan, clock  # noqa: F401
from tests.integration.test_network_local_tls import tls_server  # noqa: F401  (fixture)
from tests.integration.test_qcs_m3_scans import PW

RO, RA = "/api/v1/risk/overview", "/api/v1/risk/analyze"
TS, TR = "/api/v1/tls/scan", "/api/v1/tls/results"


def _viewer(client, auth):
    client.post("/api/v1/users", headers=auth, json={"email": "v@example.com", "password": PW, "role": "viewer"})
    tok = client.post("/api/v1/auth/login", json={"email": "v@example.com", "password": PW}).json()["access_token"]
    return {"Authorization": f"Bearer {tok}"}


# ======================================================================= risk ==
def test_risk_overview_empty_and_auth(client, auth):
    assert client.get(RO).status_code == 401
    body = client.get(RO, headers=auth).json()
    assert body == {"scan": None, "total_assets": 0, "classification": None, "quantum_vulnerable": None,
                    "pq_findings": None, "readiness": None}


def test_risk_overview_matches_stored_evidence(client, auth, clock):
    sid = _scan(client, auth, _config(client, auth)["id"])
    body = client.get(RO, headers=auth).json()
    with Session(get_engine()) as db:
        assets = db.scalars(select(CryptoAsset).where(CryptoAsset.scan_id == sid)).all()
        pq = db.scalars(select(Finding).where(Finding.scan_id == sid,
                                              Finding.category == "Post-Quantum Readiness")).all()
    qv = [a for a in assets if a.quantum_classification == "quantum_vulnerable"]
    assert body["scan"]["id"] == sid and body["total_assets"] == len(assets)
    assert {k: v for k, v in body["classification"].items() if v} == dict(Counter(a.quantum_classification
                                                                                   for a in assets))
    assert body["quantum_vulnerable"]["total"] == len(qv) > 0
    assert sum(r["assets"] for r in body["quantum_vulnerable"]["by_algorithm"]) == len(qv)
    assert {a["asset_id"] for a in body["quantum_vulnerable"]["assets"]} <= {a.asset_id for a in qv}
    assert body["pq_findings"]["total"] == len(pq)
    stats = client.get("/api/v1/dashboard/statistics", headers=auth).json()
    assert body["quantum_vulnerable"]["total"] == stats["risk"]["quantum_vulnerable_assets"]
    assert body["readiness"] == client.get("/api/v1/dashboard/overview", headers=auth).json()["readiness"]
    other = register(client, email="b@other.example", org="Other")
    assert client.get(RO, headers=other).json()["scan"] is None
    assert client.get(f"{RO}?scan_id={sid}", headers=other).status_code == 404


def test_risk_analyze_algorithms_uses_the_engine_catalogue(client, auth):
    algs = [{"name": "RSA", "key_size": 2048, "purpose": "signature"}, {"name": "AES-256-GCM"},
            {"name": "ML-KEM-768"}, {"name": "ECDSA", "curve": "P-256"}, {"name": "totally-made-up-cipher"}]
    r = client.post(RA, headers=_viewer(client, auth), json={"algorithms": algs})        # read-only: viewer may
    assert r.status_code == 200 and r.json()["source"] == "algorithm_catalogue"
    res = r.json()["results"]
    for inp, out in zip(algs, res):
        p = identify(inp["name"], key_size=inp.get("key_size"), curve=inp.get("curve"))
        assert out["quantum_classification"] == p.quantum.value and out["name"] == p.name
    assert [x["quantum_classification"] for x in res[:3]] == ["quantum_vulnerable", "classical", "post_quantum"]
    assert res[4]["recognized"] is False
    assert sum(r.json()["summary"].values()) == len(algs)


def test_risk_analyze_scan_assets_with_evidence(client, auth, clock):
    sid = _scan(client, auth, _config(client, auth)["id"])
    with Session(get_engine()) as db:
        f = db.scalars(select(Finding).where(Finding.scan_id == sid, Finding.asset_id.is_not(None))).first()
    r = client.post(RA, headers=auth, json={"scan_id": "latest", "asset_ids": [f.asset_id, "ast-missing"]})
    assert r.status_code == 200
    body = r.json()
    assert body["scan_id"] == sid and body["not_found"] == ["ast-missing"]
    assert body["results"][0]["asset_id"] == f.asset_id
    assert f.finding_id in {x["finding_id"] for x in body["results"][0]["findings"]}
    other = register(client, email="b@other.example", org="Other")
    assert client.post(RA, headers=other, json={"scan_id": sid, "asset_ids": [f.asset_id]}).status_code == 404


@pytest.mark.parametrize("body", [{}, {"algorithms": []}, {"algorithms": [{"name": "RSA"}], "scan_id": "latest",
                                                                        "asset_ids": ["a"]},
                                  {"scan_id": "latest"}, {"asset_ids": ["a"]},
                                  {"algorithms": [{"name": "RSA"}] * 101}, {"algorithms": [{"name": ""}]},
                                  {"algorithms": [{"name": "RSA", "purpose": "nope"}]},
                                  {"scan_id": "../x", "asset_ids": ["a"]}])
def test_risk_analyze_validation(client, auth, body):
    assert client.post(RA, headers=auth, json=body).status_code == 422


# ======================================================================== TLS ==
@pytest.fixture()
def loopback(settings):
    settings.network_allow_loopback_targets = True            # only the local test server is reachable
    return settings


def test_tls_scan_end_to_end(client, auth, loopback, tls_server, clock):
    r = client.post(TS, headers=auth, json={"host": "127.0.0.1", "port": tls_server})
    assert r.status_code == 202, r.text
    sid = r.json()["id"]
    body = client.get(f"{TR}/{sid}", headers=auth).json()
    assert body["status"] in ("completed", "partial") and body["target"] == {"host": "127.0.0.1", "port": tls_server}
    ep = body["endpoint"]
    assert any("1.2" in v for v in ep["versions_accepted"]) and not any("1.3" in v for v in ep["versions_accepted"])
    assert ep["cipher_suites"]
    leaf = body["certificates"][0]
    assert leaf["chain_position"] == 0 and "RSA" in leaf["public_key_algorithm"].upper() and leaf["key_size"] == 2048
    assert leaf["quantum_classification"] == "quantum_vulnerable" and leaf["chain_trusted"] is False
    with Session(get_engine()) as db:
        n = len(db.scalars(select(Finding).where(Finding.scan_id == sid)).all())
    assert len(body["findings"]) == n and sum(body["finding_counts"].values()) == n
    # stored as a normal scan, but never selected as the dashboard's "latest full scan"
    assert client.get(f"/api/v1/scans/{sid}", headers=auth).status_code == 200
    assert client.get("/api/v1/dashboard/overview", headers=auth).json()["scan"] is None


def test_tls_scan_queued_state_is_truthful(client, auth, loopback, monkeypatch):
    import app.workers.dispatcher as dispatcher
    monkeypatch.setattr(dispatcher, "dispatch_scan", lambda _sid: None)
    r = client.post(TS, headers=auth, json={"host": "127.0.0.1", "port": 8443})
    assert r.status_code == 202
    assert r.json()["status"] == "queued" and r.json()["endpoint"] is None and r.json()["findings"] == []


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "169.254.169.254", "10.0.0.5", "192.168.1.1",
                                  "100.64.0.1", "0.0.0.0", "::1"])
def test_tls_scan_denied_targets(client, auth, host):
    r = client.post(TS, headers=auth, json={"host": host})
    assert r.status_code == 422 and r.json()["error"]["code"] == "target_not_allowed", (host, r.text)
    assert client.get("/api/v1/scans", headers=auth).json()["total"] == 0          # nothing was created


def test_tls_scan_input_validation_and_unresolvable(client, auth, monkeypatch):
    for body in ({"host": "https://example.com"}, {"host": "example.com/path"}, {"host": "10.0.0.0/8"},
                 {"host": "bad host"}, {"host": "example.com", "port": 0}, {"host": "example.com", "port": 70000},
                 {"host": "example.com", "extra": 1}, {}):
        assert client.post(TS, headers=auth, json=body).status_code == 422, body
    import app.scanners.network.target_policy as tp

    def nxdomain(*_a, **_k):
        raise OSError("Name or service not known")
    monkeypatch.setattr(tp.socket, "getaddrinfo", nxdomain)
    r = client.post(TS, headers=auth, json={"host": "does-not-exist.example"})
    assert r.status_code == 422 and r.json()["error"]["code"] == "target_unresolvable"


def test_tls_scan_rate_limit_per_tenant(client, auth, loopback, monkeypatch):
    import app.workers.dispatcher as dispatcher
    monkeypatch.setattr(dispatcher, "dispatch_scan", lambda _sid: None)
    loopback.tls_scanner_scans_per_minute = 2
    codes = [client.post(TS, headers=auth, json={"host": "127.0.0.1", "port": 9}).status_code for _ in range(3)]
    assert codes == [202, 202, 429]
    other = register(client, email="b@other.example", org="Other")
    assert client.post(TS, headers=other, json={"host": "127.0.0.1", "port": 9}).status_code == 202


def test_tls_results_isolation_roles_and_kind(client, auth, loopback, monkeypatch, clock):
    import app.workers.dispatcher as dispatcher
    normal = _scan(client, auth, _config(client, auth, ["azure"])["id"])
    assert client.get(f"{TR}/{normal}", headers=auth).status_code == 404          # not a TLS scanner scan
    monkeypatch.setattr(dispatcher, "dispatch_scan", lambda _sid: None)
    sid = client.post(TS, headers=auth, json={"host": "127.0.0.1", "port": 9}).json()["id"]
    other = register(client, email="b@other.example", org="Other")
    assert client.get(f"{TR}/{sid}", headers=other).status_code == 404
    viewer = _viewer(client, auth)
    assert client.get(f"{TR}/{sid}", headers=viewer).status_code == 200
    assert client.post(TS, headers=viewer, json={"host": "127.0.0.1"}).status_code == 403
    assert client.post(TS, json={"host": "127.0.0.1"}).status_code == 401
    assert client.post(f"/api/v1/scans/{sid}/cancel", headers=auth).json()["cancel_requested"] is True


def test_deny_private_targets_only_tightens_the_collector_policy():
    from types import SimpleNamespace

    from app.scanners.network.collector import NetworkCollector
    base = SimpleNamespace(network_allow_private_targets=True, network_allow_loopback_targets=False)
    loose = NetworkCollector(settings={"targets": ["10.0.0.1"]}, credentials=None, auth_method="none",
                             app_settings=base)._policy()
    tight = NetworkCollector(settings={"targets": ["10.0.0.1"], "deny_private_targets": True}, credentials=None,
                             auth_method="none", app_settings=base)._policy()
    assert loose.is_allowed("10.0.0.1") and not tight.is_allowed("10.0.0.1")
    assert tight.is_allowed("8.8.8.8") and not tight.is_allowed("169.254.169.254")
    off = SimpleNamespace(network_allow_private_targets=False, network_allow_loopback_targets=False)
    assert not NetworkCollector(settings={"targets": ["10.0.0.1"], "deny_private_targets": False}, credentials=None,
                                auth_method="none", app_settings=off)._policy().is_allowed("10.0.0.1")
