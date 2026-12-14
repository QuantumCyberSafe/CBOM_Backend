# QuantumCyberSafe backend: existing API inventory (Phase 1, 2026-12-14)

Source of truth: the code in `app/`, inspected on 2026-12-14. `existing_backend_api_inventory.md` (2026-12-10) was written before the
dashboard, system-status and audit-log routes were added, so it is out of date. This document replaces it for this phase.

**Regression baseline (2026-12-14):** `pytest` → **224 passed, 5 skipped** (the 5 skips are opt-in live-provider tests). Runtime:
Python 3.14.6 in `.venv`. Tests run on SQLite. No test runs against PostgreSQL.

## 1. Technology: confirmed in code, not assumed

| Listed in the brief | In the code? | Where |
|---|---|---|
| FastAPI | yes (0.166) | `app/main.py` (app factory, lazy `app`) |
| Python 3.12+ | yes. The venv runs 3.14 and `pyproject` requires >= 3.11 | `pyproject.toml` |
| SQLAlchemy 2.x | yes (2.1, `Mapped[]` typed models) | `app/models/*`, `app/database/*` |
| PostgreSQL / psycopg | yes (psycopg 3). It is the default `DATABASE_URL`, and production refuses SQLite | `app/core/config.py`, `_assert_production_ready` |
| Pydantic v2 | yes, with `extra="forbid"` on request bodies | `app/schemas/*` |
| Alembic | yes, one revision (`20261210_0001_initial_schema`), with a drift test | `migrations/`, `tests/integration/test_migrations.py` |
| JWT authentication | yes. PyJWT HS256 access token, 60 min by default. **No refresh token, no logout** | `app/core/security.py`, `app/api/deps.py` |
| Role-based access | yes: `viewer < analyst < admin` | `deps.require_role` |
| Tenant isolation | yes. Every row has a `tenant_id`, and another tenant's resource returns 404 | `deps.get_scan_for_tenant` and the services |
| Pytest | yes: unit, integration, security, regression and contract snapshot suites | `tests/` |
| Scanning engine | yes | `app/services/scan_runner.py`, `app/scanners/registry.py` |
| Asset discovery / normalisation | yes | `app/engine/normalization.py`, `app/engine/assessment.py` |
| Findings + evidence engine | yes: 31 rules plus a coverage rule, severity, threat registry | `app/engine/findings/*` |
| Algorithm classification | yes: catalogue, `identify()`, cipher-suite parser | `app/engine/algorithms.py` |
| PQ readiness | yes (`pq-readiness/1.0`) | `app/engine/pq_readiness.py` |
| CBOM generation | yes: CycloneDX **1.6 JSON** generator and strict validator. **No XML** | `app/cbom/*` |
| Reports | yes: summary.json, findings CSV, findings JSON, HTML | `app/reports/*` |
| AWS / Azure / GCP / Snowflake / Kubernetes / Network-TLS / Database scanners | yes, all read-only | `app/scanners/<provider>/collector.py` |
| Git repositories / server files | yes: the `application` collector (repo path or git clone) and the `host` collector (local or SSH) | `app/scanners/application`, `app/scanners/host` |
| Celery workers | yes. `JOB_BACKEND` = `celery` \| `thread` \| `inline` | `app/workers/*` |
| Redis | yes: Celery broker and optional rate-limit backend | `config.redis_url`, `api/middleware.py` |
| AI recommendations | yes: Groq client, sanitiser, validator, deterministic fallback | `app/ai/*`, `services/recommendation_service.py` |
| Licensing | yes: Ed25519-signed licence, feature gates, scan and user limits | `services/licensing.py` |
| Audit logging | yes. Writes come from services (redacted details). Read access is admin-only | `services/audit.py`, `GET /audit-logs` |
| Rate limiting | yes, per user or IP, with a stricter limit on login and register | `api/middleware.py` |
| Contact email service | **not in this backend.** It exists in a separate FastAPI app inside the frontend repository (see §4) | `../QuantumCyberSafe/app/` |
| Repository layer | **no.** Services use SQLAlchemy sessions directly | – |

## 2. Layout

```
app/main.py            app factory, CORS, middleware, router registration (prefix /api/v1)
app/api/deps.py        Principal, get_principal, require_role, tenant scan lookup, pagination (page/page_size, max 500)
app/api/middleware.py  request-id/context, security headers, rate limiting
app/api/v1/            auth.py, scans.py, dashboard.py          (routers; no api.py aggregator)
app/core/              config (pydantic-settings), security (JWT, hashing, Fernet), exceptions (error envelope), logging, redaction
app/database/          Base, UUIDPk/Timestamped mixins, JSONType, session/engine
app/models/            user (Tenant, User, AuditLog), configuration, scan, asset, finding, evidence, recommendation, report, license
app/schemas/           api, providers (per-provider config + credentials), asset, finding, enums
app/services/          configuration, dashboard, scan_runner, outputs, recommendation, licensing, audit, retention
app/engine/            algorithms, assessment, normalization, pq_readiness, findings/*
app/scanners/          base, registry, common, fakes (fixture transports) + 9 collectors
app/cbom/, app/reports/, app/ai/, app/workers/, app/cli.py
```

## 3. Existing operations (35 under `/api/v1`, plus `/health` and the docs routes)

The error envelope, rate limits and licence gates apply to every route. "Analyst" means analyst or admin.

| # | Method | Path | Role | Notes |
|---|---|---|---|---|
| 1 | POST | /auth/register | public | Creates a tenant and its first admin. Requires `ALLOW_SELF_REGISTRATION`. Returns `TokenOut` |
| 2 | POST | /auth/login | public | `{email,password}` → `{access_token, token_type, expires_in}` |
| 3 | GET | /auth/me | viewer | `UserOut` |
| 4 | GET | /users | admin | not paginated |
| 5 | POST | /users | admin | enforces the licence user limit |
| 6 | DELETE | /users/{id} | admin | deactivates (soft) |
| 7 | GET | /license | viewer | entitlement |
| 8 | POST | /license/activate | admin | |
| 9 | GET | /audit-logs | admin | paginated, `action` filter (exact match or `prefix.`) |
| 10 | GET | /dashboard/overview | viewer | `scan_id` (UUID or `latest`), `algorithm_limit` |
| 11 | GET | /system/status | viewer | |
| 12 | POST | /scans/configurations | analyst | credentials encrypted (Fernet) and never returned |
| 13 | GET | /scans/configurations | viewer | paginated |
| 14 | GET | /scans/configurations/{id} | viewer | |
| 15 | PUT | /scans/configurations/{id} | analyst | provider rows updated in place (M1/G-02). `keep_credentials` |
| 16 | DELETE | /scans/configurations/{id} | analyst | |
| 17 | POST | /scans/validate-credentials | analyst | inline credentials, or a stored `configuration_id` + `provider_config_id` |
| 18 | POST | /scans | analyst | 202 Accepted. From a configuration or ad-hoc providers. Dispatched to the worker |
| 19 | GET | /scans | viewer | paginated, `status` filter |
| 20 | GET | /scans/{id} | viewer | |
| 21 | GET | /scans/{id}/status | viewer | progress and history |
| 22 | POST | /scans/{id}/cancel | analyst | cooperative cancel (`cancel_requested`) |
| 23 | DELETE | /scans/{id} | admin | finished scans only |
| 24 | GET | /scans/{id}/assets | viewer | filters and paging |
| 25 | GET | /scans/{id}/assets/{asset_id} | viewer | |
| 26 | GET | /scans/{id}/findings | viewer | 7 filters |
| 27 | GET | /scans/{id}/findings/{finding_id} | viewer | |
| 28 | GET | /scans/{id}/recommendations | viewer | |
| 29 | POST | /scans/{id}/recommendations/generate | analyst | Groq if configured, deterministic otherwise |
| 30 | GET | /scans/{id}/cbom | viewer | CycloneDX 1.6. `?download=true`. Licence feature `cbom_export` |
| 31–34 | GET | /scans/{id}/reports/summary · findings.csv · findings.json · html | viewer | `?download=true`. HTML gated by `html_reports` |
| 35 | GET | /scans/{id}/pq-readiness | viewer | |
| – | GET | /health | public | liveness only |
| – | GET | /api/v1/openapi.json, /docs | per `API_DOCS_MODE` | |

Read-only routes accept `latest` as the scan id (approved decision D-1).

## 4. Contact API: lives outside this backend

`C:\Users\P Deepak\Downloads\QuantumCyberSafe\app` is a separate FastAPI app ("QuantumCyberSafe API") inside the frontend repository:

- `POST /api/v1/contact/enquiries`. Body: `{full_name (2–120), work_email (EmailStr), inquiry_type (2–100), message (10–5000)}`.
- Success returns `{success: true, message, email_id}`. Any failure returns 503 `{detail}`.
- Delivery goes through `app/service/contact_email_service.py`, which calls the Resend HTTP API using `RESEND_API_KEY`, `CONTACT_FROM_EMAIL` and `CONTACT_TO_EMAIL`.
- No rate limiting and no persistence.
- The legacy static site (`QuantumCyberSafe-contact-form-modified`) uses PHP `send_contact.php`. It is out of scope.

The frontend's Vite proxy sends all of `/api` to a single target (`127.0.0.1:8000`). The CBOM backend and this contact app therefore
cannot both serve the frontend at the same time without proxy changes.
