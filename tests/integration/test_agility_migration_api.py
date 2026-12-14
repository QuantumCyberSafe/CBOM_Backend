"""/api/v1/crypto-agility/overview, /api/v1/migration/plans and /api/v1/migration/generate."""
from __future__ import annotations

from collections import Counter

from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from app.database.session import get_engine
from app.models.asset import CryptoAsset
from app.models.finding import Finding
from app.models.migration import MigrationPlan
from tests.conftest import register
from tests.integration.test_dashboard import _config, _scan, clock  # noqa: F401
from tests.integration.test_risk_tls_api import _viewer

AG, PL, GEN = "/api/v1/crypto-agility/overview", "/api/v1/migration/plans", "/api/v1/migration/generate"
_RANK = {s: i for i, s in enumerate(["unknown", "informational", "low", "medium", "high", "critical"])}


def _assets(sid):
    with Session(get_engine()) as db:
        return db.scalars(select(CryptoAsset).where(CryptoAsset.scan_id == sid)).all()


# ============================================================== crypto agility ==
def test_agility_empty_and_auth(client, auth):
    assert client.get(AG).status_code == 401
    body = client.get(AG, headers=auth).json()
    assert body["scan"] is None and body["indicators"] is None and body["by_provider"] == []


def test_agility_counts_match_inventory(client, auth, clock):
    sid = _scan(client, auth, _config(client, auth)["id"])
    body = client.get(AG, headers=auth).json()
    assets = _assets(sid)
    with_alg = [a for a in assets if a.algorithm]
    d = body["algorithm_distribution"]
    assert body["total_assets"] == len(assets)
    assert d["by_family"] == dict(Counter(a.algorithm_family or "unknown" for a in with_alg))
    assert d["distinct_algorithms"] == len({a.algorithm for a in with_alg})
    assert {k: v for k, v in d["by_quantum_classification"].items() if v} == \
        dict(Counter(a.quantum_classification for a in assets))
    tls = [a for a in assets if a.asset_type == "protocol" and (a.protocol or {}).get("name") == "tls"]
    ind = body["indicators"]
    assert ind["tls"]["endpoints"] == len(tls) > 0
    assert 0 <= ind["tls"]["accepting_deprecated_versions"] <= len(tls)
    assert ind["keys"]["keys"] == sum(1 for a in assets if a.asset_type == "key")
    assert sum(ind["keys"]["rotation_status"].values()) == ind["keys"]["keys"]
    assert sum(p["assets"] for p in body["by_provider"]) == len(assets)
    assert body["readiness"] == client.get("/api/v1/dashboard/overview", headers=auth).json()["readiness"]
    other = register(client, email="b@other.example", org="Other")
    assert client.get(AG, headers=other).json()["scan"] is None
    assert client.get(f"{AG}?scan_id={sid}", headers=other).status_code == 404
    assert client.get(AG, headers=_viewer(client, auth)).status_code == 200


# =================================================================== migration ==
def test_generate_requires_a_finished_scan(client, auth):
    r = client.post(GEN, headers=auth, json={})
    assert r.status_code == 409
    assert client.get(PL, headers=auth).json()["total"] == 0


def test_generate_draft_plan_from_quantum_vulnerable_assets(client, auth, clock):
    sid = _scan(client, auth, _config(client, auth)["id"])
    r = client.post(GEN, headers=auth, json={"name": "Q1 plan"})
    assert r.status_code == 201, r.text
    plan = r.json()
    qv = {a.asset_id: a for a in _assets(sid) if a.quantum_classification == "quantum_vulnerable"}
    with Session(get_engine()) as db:
        findings = db.scalars(select(Finding).where(Finding.scan_id == sid)).all()
    assert plan["status"] == "draft" and plan["name"] == "Q1 plan" and plan["scan_id"] == sid
    assert plan["mapping_version"] == "pqc-mapping/1.0" and "NIST FIPS 203 (ML-KEM)" in plan["references"]
    assert {i["asset_id"] for i in plan["items"]} == set(qv) and plan["item_count"] == len(qv)
    for item in plan["items"]:
        a = qv[item["asset_id"]]
        own = [f for f in findings if f.asset_id == a.asset_id]
        expected = max((f.severity for f in own), key=lambda s: _RANK[s]) if own else "unknown"
        assert item["priority"] == expected                                  # existing severity, not re-rated
        assert set(item["finding_ids"]) == {f.finding_id for f in own}
        assert item["current_algorithm"] == a.algorithm
        assert (item["status"] == "manual_review") == (item["recommended_algorithm"] is None)
        if a.asset_type == "certificate":
            assert item["recommended_algorithm"] == "ML-DSA-65" and item["standard"] == "NIST FIPS 204 (ML-DSA)"
        if a.asset_type == "protocol" and (a.protocol or {}).get("name") == "tls":
            assert item["recommended_algorithm"].startswith("X25519MLKEM768")
        assert item["verification_status"] == "pending_rescan"               # never "migrated" by generation
    ranks = [_RANK[i["priority"]] for i in plan["items"]]
    assert ranks == sorted(ranks, reverse=True)
    assert plan["verification"]["checked_against_scan_id"] is None
    listed = client.get(PL, headers=auth).json()
    assert listed["total"] == 1 and listed["items"][0]["id"] == plan["id"]
    assert "items" not in client.get(f"{PL}?include_items=false", headers=auth).json()["items"][0]
    assert client.get(f"{PL}?status=approved", headers=auth).json()["total"] == 0


def test_verification_only_from_a_newer_scan(client, auth, clock):
    cfg = _config(client, auth)
    _scan(client, auth, cfg["id"])
    plan = client.post(GEN, headers=auth, json={}).json()
    newer = _scan(client, auth, cfg["id"])
    first = plan["items"][0]["asset_id"]
    with Session(get_engine()) as db:                    # simulate remediation of one asset in the newer scan
        db.execute(update(CryptoAsset).where(CryptoAsset.scan_id == newer, CryptoAsset.asset_id == first)
                   .values(quantum_classification="post_quantum"))
        db.commit()
    got = client.get(PL, headers=auth).json()["items"][0]
    v = got["verification"]
    assert v["checked_against_scan_id"] == newer
    assert v["verified"] == 1 and v["verified"] + v["still_vulnerable"] + v["not_observed"] == plan["item_count"]
    states = {i["asset_id"]: i["verification_status"] for i in got["items"]}
    assert states[first] == "verified" and list(states.values()).count("verified") == 1
    assert got["status"] == "draft"                                          # status is never auto-changed


def test_plan_survives_scan_deletion(client, auth, clock):
    sid = _scan(client, auth, _config(client, auth)["id"])
    plan = client.post(GEN, headers=auth, json={"scan_id": sid}).json()
    assert client.delete(f"/api/v1/scans/{sid}", headers=auth).status_code == 204
    got = client.get(PL, headers=auth).json()["items"]
    assert [p["id"] for p in got] == [plan["id"]] and got[0]["scan_id"] is None
    assert got[0]["item_count"] == plan["item_count"]


def test_nothing_to_plan_validation_isolation_and_roles(client, auth, clock):
    sid = _scan(client, auth, _config(client, auth, ["azure"])["id"])
    for body in ({"extra": 1}, {"scan_id": "../x"}, {"name": ""}):
        assert client.post(GEN, headers=auth, json=body).status_code == 422, body
    assert client.get(f"{PL}?status=bogus", headers=auth).status_code == 422
    viewer = _viewer(client, auth)
    assert client.post(GEN, headers=viewer, json={}).status_code == 403
    assert client.get(PL, headers=viewer).status_code == 200
    other = register(client, email="b@other.example", org="Other")
    assert client.post(GEN, headers=other, json={"scan_id": sid}).status_code == 404
    client.post(GEN, headers=auth, json={})
    assert client.get(PL, headers=other).json()["total"] == 0
    with Session(get_engine()) as db:
        db.execute(delete(CryptoAsset).where(CryptoAsset.scan_id == sid,
                                             CryptoAsset.quantum_classification == "quantum_vulnerable"))
        db.commit()
    r = client.post(GEN, headers=auth, json={"scan_id": sid})
    assert r.status_code == 422 and r.json()["error"]["code"] == "nothing_to_plan"
    with Session(get_engine()) as db:
        assert len(db.scalars(select(MigrationPlan)).all()) == 1
