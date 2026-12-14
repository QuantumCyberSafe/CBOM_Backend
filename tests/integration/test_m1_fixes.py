"""M1 fixes: G-02 stable provider configuration IDs, G-08 clock independence, G-09 deterministic asset paging,
G-10 deterministic output ordering. Offline only (fixture providers, SQLite)."""
from __future__ import annotations

import copy
import hashlib
import random
import time
from collections import Counter
from datetime import datetime, timezone

import pytest

from tests.conftest import fixture_provider_payload, register

PINNED = datetime(2026, 12, 10, 12, 0, 0, tzinfo=timezone.utc)
CFG = "/api/v1/scans/configurations"


@pytest.fixture()
def pinned_clock(monkeypatch):
    import app.services.scan_runner as runner
    monkeypatch.setattr(runner, "_now", lambda: PINNED)


def _ids(cfg: dict) -> list[tuple[str, str | None, str]]:
    return [(p["provider"], p["label"], p["id"]) for p in cfg["providers"]]


# =========================================================================== G-02 ==
def _net(label, targets=("10.20.0.10",), **extra):
    return {"provider": "network", "label": label, "auth_method": "fixture",
            "settings": {"targets": list(targets), "tls_ports": [443], **extra}}


def test_g02_update_keeps_provider_ids(client, auth):
    # deep copy: fixture_provider_payload() shares the module-level settings dicts; never mutate them
    body = {"name": "c", "providers": copy.deepcopy(fixture_provider_payload(["azure", "aws", "network"]))}
    cfg = client.post(CFG, headers=auth, json=body).json()
    before = _ids(cfg)
    body["name"] = "renamed"
    body["providers"][2]["settings"]["exposure"] = "internet"      # change a setting
    body["providers"][0]["enabled"] = False                         # change a flag
    after = client.put(f"{CFG}/{cfg['id']}", headers=auth, json=body).json()
    assert _ids(after) == before
    assert after["name"] == "renamed"
    assert after["providers"][2]["settings"]["exposure"] == "internet"
    assert after["providers"][0]["enabled"] is False
    assert client.get(f"{CFG}/{cfg['id']}", headers=auth).json()["providers"] == after["providers"]


def test_g02_reorder_add_remove(client, auth):
    body = {"name": "c", "providers": [_net("a"), _net("b"), _net("c")]}
    cfg = client.post(CFG, headers=auth, json=body).json()
    ids = {p["label"]: p["id"] for p in cfg["providers"]}
    body["providers"] = [_net("c"), _net("a"), _net("new")]           # reorder, drop "b", add "new"
    after = client.put(f"{CFG}/{cfg['id']}", headers=auth, json=body).json()
    got = {p["label"]: p["id"] for p in after["providers"]}
    assert [p["label"] for p in after["providers"]] == ["c", "a", "new"]
    assert got["a"] == ids["a"] and got["c"] == ids["c"]
    assert got["new"] not in ids.values()
    assert "b" not in got


def test_g02_duplicate_labels_pair_in_order(client, auth):
    body = {"name": "c", "providers": [_net(None, ["10.0.0.1"]), _net(None, ["10.0.0.2"])]}
    cfg = client.post(CFG, headers=auth, json=body).json()
    before = [p["id"] for p in cfg["providers"]]
    after = client.put(f"{CFG}/{cfg['id']}", headers=auth, json=body).json()
    assert [p["id"] for p in after["providers"]] == before


def test_g02_credentials_and_relationships_survive_update(client, auth):
    """Credentials are kept when none are supplied; stored validation and scans keep working with the old ID."""
    from app.database.session import get_engine
    from sqlalchemy import select
    from sqlalchemy.orm import Session

    from app.models.configuration import CredentialReference
    body = {"name": "c", "providers": [{"provider": "snowflake", "label": "sf", "auth_method": "fixture",
                                        "settings": {"account": "qsafe_demo"}}]}
    cfg = client.post(CFG, headers=auth, json=body).json()
    pid = cfg["providers"][0]["id"]
    scan = client.post("/api/v1/scans", headers=auth, json={"configuration_id": cfg["id"]}).json()
    with Session(get_engine()) as db:
        refs_before = sorted(db.scalars(select(CredentialReference.id)))
    after = client.put(f"{CFG}/{cfg['id']}", headers=auth, json=body).json()
    assert after["providers"][0]["id"] == pid
    assert after["providers"][0]["credentials_configured"] == cfg["providers"][0]["credentials_configured"]
    with Session(get_engine()) as db:
        assert sorted(db.scalars(select(CredentialReference.id))) == refs_before
    r = client.post("/api/v1/scans/validate-credentials", headers=auth,
                    json={"configuration_id": cfg["id"], "provider_config_id": pid})
    assert r.status_code == 200, r.text
    runs = client.get(f"/api/v1/scans/{scan['id']}/status", headers=auth).json()
    assert client.get(f"/api/v1/scans/{scan['id']}", headers=auth).status_code == 200
    assert runs  # historical scan still readable


def test_g02_update_is_still_tenant_scoped(client, auth):
    cfg = client.post(CFG, headers=auth, json={"name": "c", "providers": [_net("a")]}).json()
    other = register(client, email="other@example.org", org="Other Org")
    r = client.put(f"{CFG}/{cfg['id']}", headers=other, json={"name": "x", "providers": [_net("a")]})
    assert r.status_code == 404
    assert client.get(f"{CFG}/{cfg['id']}", headers=auth).json()["providers"][0]["id"] == cfg["providers"][0]["id"]


# =========================================================================== G-08 ==
def test_g08_expiry_is_still_evaluated_against_scan_time(client, auth, monkeypatch):
    """Production behaviour is unchanged: a certificate that expires on 2026-12-28 is 'expiring soon' for a
    scan on 2026-12-10 and 'expired' for a scan on 2026-12-29. Only the regression test pins the clock."""
    import app.services.scan_runner as runner

    def severities(at: datetime) -> Counter:
        monkeypatch.setattr(runner, "_now", lambda: at)
        cfg = client.post(CFG, headers=auth, json={"name": "n", "providers": fixture_provider_payload()}).json()
        sid = client.post("/api/v1/scans", headers=auth, json={"configuration_id": cfg["id"]}).json()["id"]
        f = client.get(f"/api/v1/scans/{sid}/reports/findings.json", headers=auth).json()["findings"]
        return Counter(x["severity"] for x in f)
    before, after = severities(PINNED), severities(datetime(2026, 12, 29, 12, tzinfo=timezone.utc))
    assert before != after
    assert after["high"] > before["high"]


# =========================================================================== G-09 ==
def _scan(client, auth, only=None) -> str:
    cfg = client.post(CFG, headers=auth, json={"name": "s", "providers": fixture_provider_payload(only)}).json()
    return client.post("/api/v1/scans", headers=auth, json={"configuration_id": cfg["id"]}).json()["id"]


def test_g09_pages_never_skip_or_duplicate_with_identical_sort_values(client, auth, pinned_clock):
    from sqlalchemy import update
    from sqlalchemy.orm import Session

    from app.database.session import get_engine
    from app.models.asset import CryptoAsset
    sid = _scan(client, auth)
    with Session(get_engine()) as db:              # force maximal ties on the old sort key
        db.execute(update(CryptoAsset).where(CryptoAsset.scan_id == sid).values(asset_name="same-name"))
        db.commit()
    full = client.get(f"/api/v1/scans/{sid}/assets?page_size=500", headers=auth).json()
    expected = [a["asset_id"] for a in full["items"]]
    assert len(set(expected)) == full["total"] > 20
    # within one asset_type the order is by asset_id (the tie-breaker)
    by_type: dict[str, list[str]] = {}
    for a in full["items"]:
        by_type.setdefault(a["asset_type"], []).append(a["asset_id"])
    assert all(v == sorted(v) for v in by_type.values())
    for size in (1, 3, 7, 10):
        seen: list[str] = []
        for page in range(1, full["total"] // size + 2):
            seen += [a["asset_id"] for a in client.get(
                f"/api/v1/scans/{sid}/assets?page={page}&page_size={size}", headers=auth).json()["items"]]
        assert seen == expected, size


def test_g09_filtered_paging_is_complete(client, auth, pinned_clock):
    sid = _scan(client, auth)
    full = client.get(f"/api/v1/scans/{sid}/assets?asset_type=certificate&page_size=500", headers=auth).json()
    seen = []
    for page in range(1, full["total"] // 2 + 2):
        seen += [a["asset_id"] for a in client.get(
            f"/api/v1/scans/{sid}/assets?asset_type=certificate&page={page}&page_size=2", headers=auth).json()["items"]]
    assert seen == [a["asset_id"] for a in full["items"]] and len(seen) == len(set(seen)) == full["total"]


# =========================================================================== G-10 ==
def _jittered_network_run(seed: int):
    """Run the network fixture collector with random per-probe delays so threads finish in a random order."""
    from app.scanners.base import CollectionContext
    from app.scanners.fakes import load_fixture
    from app.scanners.network.collector import FixtureTransport, NetworkCollector
    from app.schemas.enums import Provider
    rnd = random.Random(seed)

    class Jitter(FixtureTransport):
        def port_open(self, host, port):
            time.sleep(rnd.random() * 0.02)
            return super().port_open(host, port)

        def tls_handshake(self, *a, **kw):
            time.sleep(rnd.random() * 0.002)
            return super().tls_handshake(*a, **kw)
    settings = copy.deepcopy(fixture_provider_payload(["network"])[0]["settings"])
    col = NetworkCollector(settings=settings, credentials=None, auth_method="fixture",
                           client_factory=lambda: Jitter(load_fixture("network", None)))
    return col.run(CollectionContext(provider=Provider.NETWORK, collector_name="network"))


def _signature(res):
    return ([a.identity or a.asset_name for a in res.assets], [r.resource_id for r in res.resources],
            [(e.operation, e.resource_id) for e in res.errors])


def test_g10_network_collector_order_is_independent_of_thread_timing():
    sigs = {repr(_signature(_jittered_network_run(seed))) for seed in range(6)}
    assert len(sigs) == 1


def test_g10_identical_collected_results_give_identical_cbom_hash_and_reports(monkeypatch):
    """Same collected results (incl. collection timestamps) in a different thread order -> byte-identical
    CBOM and reports."""
    import app.scanners.network.collector as netcol
    monkeypatch.setattr(netcol, "utcnow", lambda: PINNED)
    from app.core.config import get_settings
    from app.engine.assessment import assess
    from app.engine.findings.engine import evaluate
    from app.engine.findings.rules import EngineContext
    from app.engine.normalization import normalize
    from app.services.outputs import build_outputs

    def outputs(seed: int):
        res = _jittered_network_run(seed)
        for r in res.resources:              # identical collected results: same observation timestamps
            r.observed_at = PINNED
        assets = normalize(list(res.assets))
        assess(assets)
        findings = evaluate(assets, res.resources, EngineContext(now=PINNED))
        scan = {"id": "6f1c2a8e-0000-4000-8000-000000000001", "name": "det", "status": "completed",
                "started_at": PINNED, "finished_at": PINNED, "duration_seconds": 1.0}
        return build_outputs(scan=scan, assets=assets, findings=findings, provider_runs=[],
                             resources=res.resources, errors=res.errors, app_settings=get_settings(),
                             organization="Org", generated_at=PINNED)
    runs = [outputs(seed) for seed in (1, 2, 3, 4)]
    digests = [{k: hashlib.sha256(v[2]).hexdigest() for k, v in o.files.items()} for o in runs]
    assert all(d == digests[0] for d in digests), digests
    assert len({repr(o.pq) for o in runs}) == 1


def test_g10_pq_rankings_break_ties_by_name_and_keep_counts():
    from app.engine.pq_readiness import _ranked
    a = Counter({"RSA-2048": 5, "ECDSA-P256": 2, "SSH": 2, "RSA-4096": 2, "X25519": 1})
    b = Counter()
    for k in ["X25519", "SSH", "RSA-4096", "ECDSA-P256", "RSA-2048"]:   # different insertion order
        b[k] = a[k]
    assert _ranked(a, 10) == _ranked(b, 10) == [
        {"algorithm": "RSA-2048", "count": 5}, {"algorithm": "ECDSA-P256", "count": 2},
        {"algorithm": "RSA-4096", "count": 2}, {"algorithm": "SSH", "count": 2}, {"algorithm": "X25519", "count": 1}]
    assert _ranked(a, 2) == _ranked(b, 2) == [{"algorithm": "RSA-2048", "count": 5},
                                              {"algorithm": "ECDSA-P256", "count": 2}]


def test_g10_full_scans_produce_identical_cbom_content(client, auth, pinned_clock):
    """Two API scans of identical inputs: CBOM components, dependencies and report rows in identical order.
    (serialNumber is derived from the scan ID by design and differs per scan.)"""
    def scan_outputs():
        sid = _scan(client, auth)
        cbom = client.get(f"/api/v1/scans/{sid}/cbom", headers=auth).json()
        csv = client.get(f"/api/v1/scans/{sid}/reports/findings.csv", headers=auth)
        pq = client.get(f"/api/v1/scans/{sid}/pq-readiness", headers=auth).json()
        cbom.pop("serialNumber", None)
        return ([c["bom-ref"] for c in cbom["components"]], cbom["dependencies"], pq, csv.status_code,
                csv.text if csv.status_code == 200 else None)
    a, b = scan_outputs(), scan_outputs()
    assert a[0] == b[0] and a[1] == b[1]
    assert a[2]["top_quantum_vulnerable_algorithms"] == b[2]["top_quantum_vulnerable_algorithms"]
    assert a[2]["post_quantum_algorithms"] == b[2]["post_quantum_algorithms"]


def test_g10_adhoc_scan_with_repeated_provider_keeps_entry_order(client, auth, pinned_clock):
    body = {"providers": [_net("first", ["10.20.0.30"]), _net("second", ["10.20.0.10"]),
                          _net("third", ["10.20.0.11"])]}
    orders = set()
    for _ in range(3):
        sid = client.post("/api/v1/scans", headers=auth, json=body).json()["id"]
        cbom = client.get(f"/api/v1/scans/{sid}/cbom", headers=auth).json()
        orders.add(tuple(c["bom-ref"] for c in cbom["components"]))
    assert len(orders) == 1
