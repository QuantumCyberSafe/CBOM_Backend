"""Regression: the full offline fixture scan must keep producing the same assets, findings, IDs, severities
and PQ figures. Intentional changes are re-baselined with:  QSAFE_UPDATE_SNAPSHOTS=1 pytest tests/regression
"""
from __future__ import annotations

import json
import os
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import pytest

from tests.conftest import fixture_provider_payload

SNAPSHOT = Path(__file__).parent / "snapshots" / "fixture_scan.json"

# The fixtures contain real certificate dates (e.g. NotAfter 2026-12-28), and expiry findings are evaluated
# relative to the scan start time. The snapshot was baselined at this instant; pinning the scan clock keeps
# the test independent of the wall clock (G-08). Production expiry behaviour is unchanged.
SNAPSHOT_SCAN_TIME = datetime(2026, 12, 10, 12, 0, 0, tzinfo=timezone.utc)


@pytest.fixture(autouse=True)
def _pinned_scan_clock(monkeypatch):
    import app.services.scan_runner as runner
    monkeypatch.setattr(runner, "_now", lambda: SNAPSHOT_SCAN_TIME)


def _collect(client, auth) -> dict:
    cfg = client.post("/api/v1/scans/configurations", headers=auth,
                      json={"name": "all", "providers": fixture_provider_payload()}).json()
    sid = client.post("/api/v1/scans", headers=auth, json={"configuration_id": cfg["id"]}).json()["id"]
    scan = client.get(f"/api/v1/scans/{sid}", headers=auth).json()
    findings = client.get(f"/api/v1/scans/{sid}/reports/findings.json", headers=auth).json()["findings"]
    assets = client.get(f"/api/v1/scans/{sid}/assets?page_size=500", headers=auth).json()
    pq_full = client.get(f"/api/v1/scans/{sid}/pq-readiness", headers=auth).json()
    pq = dict(pq_full["overall"], discovery_coverage_pct=pq_full["discovery_coverage"]["coverage_pct"])
    return {
        "scan_status": scan["status"],
        "asset_count": assets["total"],
        "asset_ids": sorted(a["asset_id"] for a in assets["items"]),
        "finding_count": len(findings),
        "findings": sorted(f"{f['finding_id']}|{f['severity']}|{f['status']}" for f in findings),
        "by_severity": dict(sorted(Counter(f["severity"] for f in findings).items())),
        "by_status": dict(sorted(Counter(f["status"] for f in findings).items())),
        "pq_overall": {k: pq.get(k) for k in ("status", "pq_migration_readiness_pct", "quantum_resistant_share_pct",
                                              "classification_coverage_pct", "discovery_coverage_pct")},
    }


def test_fixture_scan_matches_snapshot(client, auth):
    current = _collect(client, auth)
    if os.environ.get("QSAFE_UPDATE_SNAPSHOTS") == "1" or not SNAPSHOT.exists():
        SNAPSHOT.write_text(json.dumps(current, indent=1) + "\n", encoding="utf-8")
    expected = json.loads(SNAPSHOT.read_text(encoding="utf-8"))
    for key in ("scan_status", "asset_count", "finding_count", "by_severity", "by_status", "pq_overall"):
        assert current[key] == expected[key], key
    assert set(current["asset_ids"]) == set(expected["asset_ids"])
    missing = set(expected["findings"]) - set(current["findings"])
    extra = set(current["findings"]) - set(expected["findings"])
    assert not missing and not extra, {"missing": sorted(missing)[:10], "extra": sorted(extra)[:10]}


def test_scan_is_deterministic_across_runs(client, auth):
    a, b = _collect(client, auth), _collect(client, auth)
    assert a == b
