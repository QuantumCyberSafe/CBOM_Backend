"""Run every collector end-to-end against the offline fixtures and print a summary.

Pipeline per provider: collector.run() -> normalize -> assess -> findings.evaluate (now = 2026-12-10).

Usage:  ./.venv/Scripts/python scripts/run_fixture_collectors.py [provider ...] [-v]
"""
from __future__ import annotations

import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from pydantic import TypeAdapter  # noqa: E402

from app.engine.assessment import assess  # noqa: E402
from app.engine.findings.engine import evaluate  # noqa: E402
from app.engine.findings.rules import EngineContext  # noqa: E402
from app.engine.normalization import normalize  # noqa: E402
from app.scanners.base import CollectionContext  # noqa: E402
from app.scanners.registry import get_collector_class  # noqa: E402
from app.schemas.enums import Provider  # noqa: E402
from app.schemas.providers import ProviderConfigIn, split_credentials  # noqa: E402

NOW = datetime(2026, 12, 10, tzinfo=timezone.utc)

# (label, provider, settings) — settings are plain dicts validated through the ProviderConfig models.
RUNS: list[tuple[str, str, dict]] = [
    ("azure", "azure", {"subscription_ids": ["00000000-1111-2222-3333-444444444444"]}),
    ("aws", "aws", {"regions": ["us-east-1", "eu-west-1"]}),
    ("gcp", "gcp", {"project_ids": ["qsafe-demo-prod", "qsafe-demo-analytics"],
                    "locations": ["global", "us-east1"]}),
    ("snowflake", "snowflake", {"account": "qsafe_demo"}),
    ("network", "network", {"targets": ["10.20.0.10", "10.20.0.11", "10.20.0.12:8443", "10.20.0.20:22",
                                        "10.20.0.30"],
                            "tls_ports": [443], "ssh_ports": [22], "exposure": "internal"}),
    ("host", "host", {"host": "bastion-01.internal",
                      "paths": ["/etc/ssl", "/etc/pki", "/etc/ssh", "/etc/nginx", "/etc/postgresql", "/opt/app"]}),
    ("application", "application", {}),
    ("kubernetes", "kubernetes", {"cluster_name": "aks-prod-eastus"}),
    ("database", "database", {"engine": "postgresql", "host": "pg-prod-01.internal.example",
                              "database": "payments", "username": "cbom_reader"}),
    ("database:mysql", "database", {"engine": "mysql", "host": "mysql-legacy-01.internal.example",
                                    "username": "cbom_reader", "fixture_name": "mysql"}),
]

_adapter = TypeAdapter(ProviderConfigIn)


def run_one(label: str, provider: str, raw_settings: dict, verbose: bool) -> dict:
    cfg = _adapter.validate_python({"provider": provider, "auth_method": "fixture", "settings": raw_settings})
    settings, secrets, _ = split_credentials(cfg)
    cls = get_collector_class(provider)
    collector = cls(settings=settings, credentials=secrets or {}, auth_method="fixture", label=label)
    ctx = CollectionContext(provider=Provider(provider), collector_name=cls.collector_name)
    result = collector.run(ctx)
    assets = assess(normalize(result.assets))
    findings = evaluate(assets, result.resources, EngineContext(now=NOW))

    print("=" * 100)
    print(f"[{label}] status={result.status.value}  assets={len(result.assets)}  "
          f"resources={len(result.resources)}  errors={len(result.errors)}")
    if result.message:
        print(f"  message: {result.message}")
    print(f"  resources by status: {dict(c for c in result.counts().items() if c[1])}")
    for e in result.errors:
        print(f"  error: {e.operation} [{e.error_type}] {e.resource_id or ''} :: {e.message[:140]}")
    by_type = Counter(a.asset_type.value if hasattr(a.asset_type, "value") else str(a.asset_type) for a in assets)
    print(f"  assets by type: {dict(by_type)}")
    shown = assets if verbose else assets[:8]
    for a in shown:
        print(f"    - {a.asset_name[:90]}  alg={a.algorithm}  cs={getattr(a.classical_status, 'value', a.classical_status)} qc={getattr(a.quantum_classification, 'value', a.quantum_classification)}")
    if not verbose and len(assets) > 8:
        print(f"    ... ({len(assets) - 8} more)")
    sev = Counter(str(getattr(f.severity, "value", f.severity)) for f in findings)
    st = Counter(str(getattr(f.status, "value", f.status)) for f in findings)
    rules = Counter(f.rule_id for f in findings)
    print(f"  findings={len(findings)} by severity: {dict(sev)}")
    print(f"  findings by status: {dict(st)}")
    print(f"  findings by rule: {dict(sorted(rules.items()))}")
    if verbose:
        for f in findings:
            print(f"    * {f.rule_id} {getattr(f.severity, 'value', f.severity)} "
                  f"{getattr(f.status, 'value', f.status)} :: {f.affected_asset.asset_name if f.affected_asset else ''}"
                  f" :: {f.description[:110]}")
    return {"label": label, "status": result.status.value, "assets": len(result.assets),
            "resources": dict(c for c in result.counts().items() if c[1]), "errors": len(result.errors),
            "findings": dict(sev)}


def main(argv: list[str]) -> int:
    verbose = "-v" in argv
    wanted = [a for a in argv if not a.startswith("-")]
    summary = []
    for label, provider, settings in RUNS:
        if wanted and label not in wanted and provider not in wanted:
            continue
        summary.append(run_one(label, provider, settings, verbose))
    print("=" * 100)
    print("SUMMARY")
    for s in summary:
        print(f"  {s['label']:<16} {s['status']:<8} assets={s['assets']:<4} errors={s['errors']:<3} "
              f"resources={s['resources']} findings={s['findings']}")
    bad = [s for s in summary if s["status"] not in ("success", "partial")]
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
