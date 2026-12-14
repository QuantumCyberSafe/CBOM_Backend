"""OPTIONAL live tests against real environments. Skipped unless QSAFE_LIVE_TESTS=1.

They use only ambient, read-only credentials of the person running them (AWS default chain, Azure
DefaultAzureCredential, GCP application-default credentials, current kubeconfig). No credentials are
stored in this repository. Settings come from environment variables, e.g.

    QSAFE_LIVE_TESTS=1
    QSAFE_LIVE_AWS='{"regions": ["us-east-1"]}'
    QSAFE_LIVE_AZURE='{"subscription_ids": ["..."]}'
    QSAFE_LIVE_GCP='{"project_ids": ["..."]}'
    QSAFE_LIVE_KUBERNETES='{"cluster_name": "my-cluster"}'
    QSAFE_LIVE_NETWORK='{"targets": ["example.com"], "exposure": "internet"}'

The assertions are structural only (the run completes, no errors leak secrets, outputs are valid CycloneDX).
"""
from __future__ import annotations

import json
import os

import pytest

pytestmark = [pytest.mark.live,
              pytest.mark.skipif(os.environ.get("QSAFE_LIVE_TESTS") != "1", reason="live tests disabled")]

CASES = [("aws", "default_chain"), ("azure", "default"), ("gcp", "application_default"),
         ("kubernetes", "default_kubeconfig"), ("network", "none")]


@pytest.mark.parametrize("provider,auth_method", CASES)
def test_live_provider(provider, auth_method):
    raw = os.environ.get(f"QSAFE_LIVE_{provider.upper()}")
    if not raw:
        pytest.skip(f"QSAFE_LIVE_{provider.upper()} not set")
    from datetime import datetime, timezone

    from app.cbom.generator import generate_cbom
    from app.cbom.validator import validate_cbom
    from app.engine.assessment import assess
    from app.engine.findings.engine import evaluate
    from app.engine.findings.rules import EngineContext
    from app.scanners.base import CollectionContext
    from app.scanners.registry import get_collector_class
    from app.schemas.enums import Provider

    collector = get_collector_class(provider)(settings=json.loads(raw), credentials=None, auth_method=auth_method)
    result = collector.run(CollectionContext(provider=Provider(provider), collector_name=provider))
    assert result.status.value in ("success", "partial"), result.message
    assets = assess(result.assets)
    findings = evaluate(assets, result.resources, EngineContext(now=datetime.now(timezone.utc)))
    cbom = generate_cbom(scan_id="live-test", tenant_name=None, assets=assets, findings=findings,
                         scan_started=None, scan_finished=None, scan_status=result.status.value, providers=[provider])
    assert validate_cbom(cbom).valid
    for e in result.errors:
        assert "BEGIN" not in e.message and "AccountKey=" not in e.message
