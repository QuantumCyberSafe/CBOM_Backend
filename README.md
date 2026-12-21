# QuantumCyberSafe CBOM Platform — backend (Phase 1)

A read-only backend that discovers cryptographic assets across cloud, network, host, application,
Kubernetes and database layers. It produces a **CycloneDX 1.6 Cryptographic Bill of Materials (CBOM)**,
deterministic security findings, a post-quantum (PQ) readiness assessment, and customer reports
(HTML, CSV, JSON). AI recommendations from Groq are optional, and scans never depend on them.

> **Read-only by design.** No collector creates, modifies, rotates, deletes or exports anything in
> a customer environment. Private key material and secret values are never retrieved. Remediation is
> out of scope for Phase 1.

| | |
|---|---|
| Stack | Python 3.11+, FastAPI, Pydantic v2, SQLAlchemy 2, Alembic, PostgreSQL, Redis, Celery |
| Collectors | Azure, AWS, GCP, Snowflake, Network (TLS/SSH), Host, Application, Kubernetes, Databases (PostgreSQL/MySQL) |
| Outputs | `cbom.cdx.json`, `cbom-report.html`, `cbom-findings.csv`, `cbom-findings.json`, `summary.json` |
| Docs | [Architecture](docs/ARCHITECTURE.md) · [Feature coverage & limitations](docs/FEATURE_COVERAGE_AND_LIMITATIONS.md) · [PQ readiness](docs/PQ_READINESS.md) · [Severity methodology](docs/SEVERITY_METHODOLOGY.md) · [Data handling](docs/customer/DATA_HANDLING.md) · [Deployment](docs/DEPLOYMENT.md) · [Third-party licences](docs/THIRD_PARTY_LICENSES.md) |

## Quick start (local, no Docker)

```bash
python -m venv .venv
. .venv/bin/activate                    # Windows: .venv\Scripts\activate
pip install -r requirements.txt -r requirements-dev.txt
pip install -r requirements-providers.txt   # only for live cloud/host/K8s/DB collectors

python scripts/init_env.py              # writes .env: random keys, SQLite, in-process jobs, offline fixtures on
uvicorn app.main:app --reload           # http://127.0.0.1:8000/docs
```

### Offline demo (no network, no credentials)

```bash
python scripts/run_offline_demo.py      # full scan over every fixture provider -> samples/output/
```

The demo goes through the real API in-process and writes every report the API serves. The committed
samples in [`samples/output/`](samples/output/) came from this script. All fixture data is synthetic.

### Docker Compose (PostgreSQL + Redis + Celery)

```bash
python scripts/init_env.py --compose    # random JWT/Fernet keys and Postgres/Redis passwords
docker compose up --build               # migrate -> api (127.0.0.1:8000), worker, beat
```

For production, see [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md). It covers the secrets manager,
`ENVIRONMENT=production` checks and turning docs off.

## API examples

Every endpoint lives under `/api/v1`. All endpoints except `/health` require a bearer token, and data is
isolated per tenant. List endpoints accept `page` and `page_size`.

```bash
API=http://127.0.0.1:8000/api/v1
TOKEN=$(curl -s $API/auth/register -H 'Content-Type: application/json' \
  -d '{"organization":"Example Org","email":"admin@example.com","password":"a-long-Passw0rd!"}' | jq -r .access_token)
H="Authorization: Bearer $TOKEN"

# 1. a configuration (credentials are encrypted server-side and never returned)
CFG=$(curl -s $API/scans/configurations -H "$H" -H 'Content-Type: application/json' -d '{
  "name": "prod",
  "providers": [
    {"provider": "aws", "label": "aws-prod", "auth_method": "default_chain", "settings": {"regions": ["us-east-1"]}},
    {"provider": "network", "label": "edge", "auth_method": "none",
     "settings": {"targets": ["www.example.com"], "exposure": "internet"}}
  ]}' | jq -r .id)

# 2. optional read-only connectivity check
curl -s $API/scans/validate-credentials -H "$H" -H 'Content-Type: application/json' -d "{\"configuration_id\":\"$CFG\"}"

# 3. start a scan and poll it
SCAN=$(curl -s $API/scans -H "$H" -H 'Content-Type: application/json' -d "{\"configuration_id\":\"$CFG\"}" | jq -r .id)
curl -s $API/scans/$SCAN/status -H "$H"

# 4. results
curl -s "$API/scans/$SCAN/findings?severity=high&page_size=50" -H "$H"
curl -s "$API/scans/$SCAN/assets?asset_type=certificate" -H "$H"
curl -s  $API/scans/$SCAN/pq-readiness -H "$H"
curl -s "$API/scans/$SCAN/cbom?download=true"            -H "$H" -o cbom.cdx.json
curl -s "$API/scans/$SCAN/reports/html?download=true"    -H "$H" -o cbom-report.html
curl -s  $API/scans/$SCAN/reports/findings.csv           -H "$H" -o cbom-findings.csv
curl -s  $API/scans/$SCAN/reports/summary                -H "$H"

# 5. recommendations (Groq if configured; deterministic fallback otherwise)
curl -s -X POST $API/scans/$SCAN/recommendations/generate -H "$H" -H 'Content-Type: application/json' -d '{}'
curl -s $API/scans/$SCAN/recommendations -H "$H"
```

| Area | Endpoints |
|---|---|
| Auth / users | `POST /auth/register`, `POST /auth/login`, `GET /auth/me`, `GET/POST /users`, `DELETE /users/{id}` |
| Connectors | `GET/POST /connectors`, `PUT/DELETE /connectors/{id}`, `POST /connectors/test`, `POST /connectors/sample-scan` (SYNTHETIC / DEMO sample scan) |
| Configurations | `POST/GET /scans/configurations`, `GET/PUT/DELETE /scans/configurations/{id}`, `POST /scans/validate-credentials` |
| Scans | `POST/GET /scans`, `GET /scans/{id}`, `GET /scans/{id}/status`, `POST /scans/{id}/cancel`, `DELETE /scans/{id}` |
| Results | `GET /scans/{id}/assets[/{asset_id}]`, `GET /scans/{id}/findings[/{finding_id}]`, `GET /scans/{id}/pq-readiness` |
| Recommendations | `GET /scans/{id}/recommendations`, `POST /scans/{id}/recommendations/generate` |
| Reports | `GET /scans/{id}/cbom`, `/reports/html`, `/reports/findings.csv`, `/reports/findings.json`, `/reports/summary` |

Roles are `admin`, `analyst` and `viewer`. Viewers can read. Analysts can also manage configurations,
scans and recommendations. Admins can also manage users and deletion. A scan in another tenant
returns `404`. Errors come back as `{"error": {"code", "message", "details", "request_id"}}`, with no
stack traces or internal paths.

## Tests

```bash
pytest                       # unit, integration, regression, security (offline)
QSAFE_LIVE_TESTS=1 QSAFE_LIVE_AWS='{"regions":["us-east-1"]}' pytest tests/live   # optional, your own read-only creds
QSAFE_UPDATE_SNAPSHOTS=1 pytest tests/regression                                   # re-baseline after intentional changes
```

| Suite | What it covers |
|---|---|
| `tests/unit` | algorithm classification, assessment, every finding rule, severity model, stable IDs, CycloneDX output, PQ formulas, AI sanitiser and validator |
| `tests/integration` | end-to-end API, sample vs live connector modes, AI with mocked Groq (success and outage), cancellation, deletion and retention, Alembic drift, network collector against a real local TLS server |
| `tests/regression` | snapshot of the full fixture scan (asset IDs, finding IDs, severities, PQ figures) and a determinism check |
| `tests/security` | tenant isolation, auth on every route, no secrets or rule internals in responses or reports, a static check that collectors make no mutating calls, SQL allow-lists, rate limiting, path guards |
| `tests/live` | opt-in live provider runs (skipped by default) |

## Repository layout

```
app/
  api/            FastAPI routers, dependencies, middleware (request id, security headers, rate limits)
  scanners/       one collector per provider (+ fixtures transport for offline runs)
  engine/         algorithm catalogue, normalisation, assessment, findings engine, PQ readiness
  cbom/           CycloneDX 1.6 generator and strict schema validation
  reports/        summary.json, CSV/JSON exports, standalone HTML report
  ai/             Groq client, input sanitiser, prompt, response validator
  services/       scan runner, configurations/credentials, sample scans, recommendations, retention, audit
  models/         SQLAlchemy models          workers/  Celery app, tasks, dispatcher
migrations/       Alembic                   scripts/  env init, demo, fixtures, purge
samples/          synthetic fixtures + generated sample outputs
tests/            unit / integration / regression / security / live
```

## Ownership and licence

QuantumCyberSafe CBOM Platform source code is proprietary. See [LICENSE](LICENSE). Third-party components keep
their own licences, listed in [docs/THIRD_PARTY_LICENSES.md](docs/THIRD_PARTY_LICENSES.md). No
ownership of third-party libraries or tools is claimed.
