# QuantumCyberSafe CBOM — Architecture

A read-only, multi-tenant backend that discovers cryptographic assets, produces
evidence-based findings, and emits CycloneDX 1.6 CBOMs and enterprise reports.

## 1. Layers

```
                ┌───────────────────────── API (FastAPI, /api/v1) ─────────────────────────┐
                │ auth · configurations · credentials · scans · assets · findings · reports │
                └───────────────┬──────────────────────────────────────────┬────────────────┘
                                │ tenant-scoped repositories               │ dispatch
                     ┌──────────▼──────────┐                     ┌─────────▼─────────┐
                     │ PostgreSQL (SQLA 2) │◄────────────────────┤ Worker (Celery /  │
                     └─────────────────────┘                     │ inline runner)    │
                                                                 └─────────┬─────────┘
                                                                           │
   ┌───────────────────────────── Scan Orchestrator (app/engine/orchestrator.py) ─────────────────────────────┐
   │  decrypt creds (in memory) → run collectors (parallel, cancellable) → normalise → classify →              │
   │  findings engine → severity → threat map → evidence → persist → PQ readiness → CBOM → reports → (AI)      │
   └──────┬──────────────────────────────────────────────────────────────────────────────────────────────────┘
          │ common interface: BaseCollector.validate_credentials() / collect(ctx) -> CollectionResult
   ┌──────┴──────┬───────┬───────┬───────────┬─────────┬──────┬─────────────┬────────────┬──────────┐
   │ azure       │ aws   │ gcp   │ snowflake │ network │ host │ application │ kubernetes │ database │
   └─────────────┴───────┴───────┴───────────┴─────────┴──────┴─────────────┴────────────┴──────────┘
```

| # | Layer | Module |
|---|---|---|
| 1 | API | `app/api/v1/routes/*` |
| 2 | AuthN / AuthZ | `app/core/security.py`, `app/api/deps.py` (JWT, roles, tenant context) |
| 3 | Scan configuration | `app/services/configuration_service.py`, `app/schemas/providers.py` |
| 4 | Credential handling | `app/services/credential_service.py`, `app/core/crypto_box.py` (Fernet) |
| 5 | Orchestration | `app/engine/orchestrator.py`, `app/workers/*` |
| 6 | Collectors | `app/scanners/<provider>/collector.py` |
| 7 | Normalisation | `app/engine/normalization.py`, `app/schemas/asset.py` |
| 8 | Crypto analysis | `app/engine/algorithms.py` (knowledge base), `app/engine/assessment.py` |
| 9 | Findings engine | `app/engine/findings/rules.py` (single registry), `app/services/finding_service.py` |
| 10 | Severity + threat mapping | `app/engine/findings/severity.py`, `app/engine/findings/threats.py` |
| 11 | Evidence | `app/engine/findings/evidence.py`, `app/models/evidence.py` |
| 12 | Groq AI | `app/ai/*`, `app/services/recommendation_service.py` |
| 13 | CBOM | `app/cbom/*` |
| 14 | Reports | `app/reports/*` |
| 15 | PQ readiness | `app/engine/pq_readiness.py`, `app/services/pq_readiness_service.py` |
| 16 | DB / repositories | `app/models/*`, `app/repositories/*`, `migrations/` |
| 17 | Workers | `app/workers/celery_app.py`, `app/workers/tasks.py`, `app/workers/dispatcher.py` |

## 2. Key design decisions

1. **One normalised asset model** (`NormalizedAsset`) is the only thing collectors emit.
   Configuration facts (min TLS, rotation policy, encryption enabled, mTLS mode, …) are
   expressed as typed sub-documents on assets, so a **single findings engine** works for all
   providers. There is no per-provider findings code.
2. **Deterministic identity.** `asset_id = sha256(provider | stable resource identity | asset type | name)`
   and `finding_id = "CBOM-" + sha256(rule_id | asset_id)[:12]` — identical across re-scans.
3. **Severity ≠ status ≠ quantum classification.** Status is one of
   `confirmed_weakness | potential_risk | informational | unknown | not_assessed`; severity is
   computed by documented rules + context modifiers (exposure, confidence, asset state,
   non-production path); quantum classification is computed by the separate PQ engine.
4. **Coverage is first-class.** Every collector reports discovered resources with
   `inspected | partial | inaccessible | unsupported | skipped` status and sanitised errors.
   Inaccessible resources become `not_assessed` findings — never "secure".
5. **Credentials** are validated per provider, encrypted with Fernet (`CREDENTIAL_ENCRYPTION_KEY`)
   when they must cross the API → worker boundary, decrypted only in worker memory, never
   logged / returned / reported / sent to Groq. Ephemeral credentials are destroyed when the scan ends.
   Reference-style auth (Azure CLI / managed identity, AWS profile, GCP ADC, kube context)
   stores no secret at all.
6. **Read-only by construction.** Collectors only receive SDK clients through a
   `ClientFactory`; tests run every collector against recording fakes and assert that only
   read verbs (`list*/get*/describe*/SELECT/SHOW`) are issued. A static test scans collector
   source for mutating SDK verbs.
7. **AI is advisory.** The deterministic engine is the source of truth. Groq receives a
   sanitised projection (no locations, identifiers, credentials), its JSON response is validated
   with Pydantic, cannot change severity, and failures fall back to deterministic guidance.
8. **Portable persistence.** Models use portable types (`JSON` → `JSONB` on PostgreSQL) so the
   test-suite runs on SQLite without live services.

## 3. Workflow

```
POST /scans/configurations      (providers + targets; secrets split off and encrypted)
POST /scans/validate-credentials (per-provider read-only probe, sanitised result)
POST /scans                     → ScanJob(queued) → dispatcher → worker
worker: orchestrator.run(scan_id)
   ├─ provider runs (parallel, cancellable, retry + rate limit + pagination)
   ├─ normalise + de-duplicate assets
   ├─ classify algorithms (classical status + quantum classification)
   ├─ findings engine → severity → threat mapping → evidence records
   ├─ PQ readiness metrics
   ├─ CycloneDX 1.6 CBOM (schema-validated)
   ├─ reports: summary.json, findings JSON, CSV, HTML
   └─ optional Groq recommendations (never blocks completion)
GET  /scans/{id}/status | assets | findings | cbom | reports/* | pq-readiness | recommendations
```

## 4. Implementation stages (executed in order)

| Stage | Deliverable |
|---|---|
| 1 | Reference analysis (`REFERENCE_ANALYSIS.md`) and this architecture |
| 2 | FastAPI app, settings, logging, SQLAlchemy models, Alembic, auth + tenant isolation |
| 3 | Configuration & credential services, validation API, orchestrator, job dispatch |
| 4 | Collectors: Azure, AWS, GCP, Snowflake, Network, Host, Application, Kubernetes, Database |
| 5 | Algorithm knowledge base, normalisation, classification |
| 6 | Findings engine, threat mapping, severity, evidence, location |
| 7 | Groq integration with sanitisation, validation, retry, fallback |
| 8 | CycloneDX generator + validator, HTML/CSV/JSON reports, PQ readiness |
| 9 | Tests: unit, integration (API), regression, security |
| 10 | Docker, docs, sample outputs, final report |
