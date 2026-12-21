"""Run offline demo scans through the real API and write every report to samples/output/.

    python scripts/run_offline_demo.py [--out samples/output]

Writes (1) the combined all-provider fixture scan to samples/output/*.json|csv|html and (2) one Connectors
"Try Sample Scan" (POST /connectors/sample-scan) per cloud provider to samples/output/sample-<provider>/.
All of it is SYNTHETIC / DEMO DATA; the sample outputs carry that label inside every file.

Everything runs in-process: a temporary SQLite database, the inline job backend and the offline fixture
providers (samples/fixtures). No network access, no cloud credentials and no Groq key are used. The
outputs are exactly what the API serves for that scan; timestamps are the real times of the run.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

DEMO_PROVIDERS = [
    ("azure", "azure", {"subscription_ids": ["00000000-1111-2222-3333-444444444444"]}),
    ("aws", "aws", {"regions": ["us-east-1", "eu-west-1"]}),
    ("gcp", "gcp", {"project_ids": ["qsafe-demo-prod", "qsafe-demo-analytics"], "locations": ["global", "us-east1"]}),
    ("snowflake", "snowflake", {"account": "qsafe_demo"}),
    ("network", "network", {"targets": ["10.20.0.10", "10.20.0.11", "10.20.0.12:8443", "10.20.0.20:22", "10.20.0.30"],
                            "tls_ports": [443], "ssh_ports": [22], "exposure": "internal"}),
    ("host", "host", {"host": "bastion-01.internal",
                      "paths": ["/etc/ssl", "/etc/pki", "/etc/ssh", "/etc/nginx", "/etc/postgresql", "/opt/app"]}),
    ("application", "application", {}),
    ("kubernetes", "kubernetes", {"cluster_name": "aks-prod-eastus"}),
    ("database", "database", {"engine": "postgresql", "host": "pg-prod-01.internal.example", "database": "payments",
                              "username": "cbom_reader"}),
    ("database-mysql", "database", {"engine": "mysql", "host": "mysql-legacy-01.internal.example",
                                    "username": "cbom_reader", "fixture_name": "mysql"}),
]

REPORTS = {
    "cbom.cdx.json": "cbom",
    "summary.json": "reports/summary",
    "cbom-findings.csv": "reports/findings.csv",
    "cbom-findings.json": "reports/findings.json",
    "cbom-report.html": "reports/html",
}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default=str(ROOT / "samples" / "output"))
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    from cryptography.fernet import Fernet
    tmp = tempfile.mkdtemp(prefix="qsafe-demo-")
    os.environ.update({
        "ENVIRONMENT": "development", "DATABASE_URL": f"sqlite:///{Path(tmp, 'demo.db').as_posix()}",
        "JOB_BACKEND": "inline", "ENABLE_FIXTURE_PROVIDERS": "true",
        "JWT_SECRET_KEY": os.urandom(32).hex(), "CREDENTIAL_ENCRYPTION_KEY": Fernet.generate_key().decode(),
        "GROQ_API_KEY": "", "AI_AUTO_GENERATE": "false",
        "RATE_LIMIT_ENABLED": "false", "LOG_LEVEL": "WARNING", "LOG_JSON": "false",
    })

    from fastapi.testclient import TestClient

    import app.models  # noqa: F401
    from app.database.base import Base
    from app.database.session import get_engine
    from app.main import create_app

    application = create_app()
    Base.metadata.create_all(get_engine())
    with TestClient(application) as client:
        r = client.post("/api/v1/auth/register", json={"organization": "Example Org", "email": "demo@example.com",
                                                        "password": "Demo-Passw0rd-Offline"})
        r.raise_for_status()
        h = {"Authorization": f"Bearer {r.json()['access_token']}"}
        cfg = client.post("/api/v1/scans/configurations", headers=h, json={
            "name": "Offline demo (all providers)",
            "providers": [{"provider": p, "label": label, "auth_method": "fixture", "settings": s}
                          for label, p, s in DEMO_PROVIDERS]})
        cfg.raise_for_status()
        scan = client.post("/api/v1/scans", headers=h, json={"configuration_id": cfg.json()["id"]})
        scan.raise_for_status()
        sid = scan.json()["id"]
        status = client.get(f"/api/v1/scans/{sid}", headers=h).json()
        # Deterministic fallback recommendations (no Groq key configured).
        client.post(f"/api/v1/scans/{sid}/recommendations/generate", headers=h, json={}).raise_for_status()
        recs = client.get(f"/api/v1/scans/{sid}/recommendations?page_size=500", headers=h).json()
        for name, path in REPORTS.items():
            resp = client.get(f"/api/v1/scans/{sid}/{path}", headers=h)
            resp.raise_for_status()
            (out / name).write_bytes(resp.content)
        (out / "recommendations.json").write_text(json.dumps(recs, indent=2), encoding="utf-8")
        pq = client.get(f"/api/v1/scans/{sid}/pq-readiness", headers=h).json()
        samples = {p: _sample_scan(client, h, p, out / f"sample-{p}") for p in SAMPLE_PROVIDERS}
    get_engine().dispose()

    summary = json.loads((out / "summary.json").read_text(encoding="utf-8"))
    print(f"scan {sid}: status={status['status']}")
    print(f"  assets={summary.get('totals', {}).get('assets')}  findings={summary.get('totals', {}).get('findings')}")
    print(f"  cbom validation: {summary.get('cbom', {}).get('valid')}")
    print(f"  pq readiness: {pq.get('overall', {}).get('status')}")
    print(f"  recommendations: {recs.get('total')}")
    print(f"  wrote: {', '.join(sorted(p.name for p in out.iterdir() if p.is_file()))}  ->  {out}")
    for p, info in samples.items():
        print(f"sample {p}: {info}")
    return 0


SAMPLE_PROVIDERS = ["azure", "aws", "gcp", "snowflake"]


def _sample_scan(client, h, provider: str, out: Path) -> str:
    """Connectors "Try Sample Scan" for one provider; every artefact is labelled SYNTHETIC / DEMO DATA."""
    out.mkdir(parents=True, exist_ok=True)
    r = client.post("/api/v1/connectors/sample-scan", headers=h, json={"providers": [provider]})
    r.raise_for_status()
    sid = r.json()["id"]
    scan = client.get(f"/api/v1/scans/{sid}", headers=h).json()
    for name, path in REPORTS.items():
        resp = client.get(f"/api/v1/scans/{sid}/{path}", headers=h)
        resp.raise_for_status()
        (out / name).write_bytes(resp.content)
    client.post(f"/api/v1/scans/{sid}/recommendations/generate", headers=h, json={}).raise_for_status()
    recs = client.get(f"/api/v1/scans/{sid}/recommendations?page_size=500", headers=h).json()
    recs = {"data_label": "SYNTHETIC / DEMO DATA", "scan_id": sid, **recs}
    (out / "recommendations.json").write_text(json.dumps(recs, indent=2), encoding="utf-8")
    totals = scan.get("totals") or {}
    return (f"status={scan['status']} assets={totals.get('assets')} findings={totals.get('findings')} "
            f"recommendations={recs.get('total')} -> {out}")


if __name__ == "__main__":
    raise SystemExit(main())
