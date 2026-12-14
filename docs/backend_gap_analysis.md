# QuantumCyberSafe backend: gap analysis (Phase 1, 2026-12-14)

This revision covers the 31-endpoint brief. The 2026-12-10 analysis, with its decisions D-1…D-13 (D-1, D-9 and D-10 were approved and
implemented in M1), is kept at `backend_gap_analysis_v1_2026-12-10.md`.

## 1. Missing modules

| Area | Missing | Reuse |
|---|---|---|
| Routers | `cbom.py`, `connectors.py`, `risk.py`, `tls.py`, `crypto_agility.py`, `migration.py`, `threat_intelligence.py`, `policies.py`, `compliance.py`, `reports.py`, `contact.py`, `feedback.py`, plus an `api.py` aggregator | `deps.py` (auth, roles, paging), error envelope |
| Services | `connector_service`, `cbom_service`, `risk_service`, `tls_service`, `agility_service`, `migration_service`, `threat_intel_service`, `policy_service`, `compliance_service`, `report_service`, `contact_service`, `feedback_service`; `dashboard_service.statistics` | `configuration_service`, `dashboard_service`, `engine.*`, `recommendation_service`, `audit` |
| Models | `MigrationPlan`, `MigrationPlanItem`, `SecurityPolicy`, `SecurityPolicyVersion`, `ThreatAdvisory` (if D-7 = DB), `CustomerFeedback`, `ContactEnquiry` (only if D-10 adds persistence) | mixins `UUIDPk`, `Timestamped`, `JSONType` |
| Settings | `RESEND_API_KEY`, `CONTACT_FROM_EMAIL`, `CONTACT_TO_EMAIL`, public-endpoint rate limit, `TLS_SCANNER_ALLOW_PRIVATE_TARGETS` | `core/config.py` (`SecretStr`) |
| Repositories | The codebase has none; services use sessions directly. **Recommendation:** follow the existing pattern and do not add a repository layer, since adding one for new modules only would create two styles. | – |

## 2. Missing business logic that needs a decision (I will not invent formulas)

| # | Topic | Options | Recommendation |
|---|---|---|---|
| **D-2** | Quantum-risk score in `/risk/overview` | (a) a versioned composite score (formula proposed in `frontend_api_contracts.md` §7.2), (b) no score: classification counts, vulnerable-asset list and PQ readiness only | **(b) now.** It is purely evidence-backed. (a) can be added later as a versioned field. |
| **D-5** | Crypto-agility indicators | (a) mean-of-indicators score, (b) indicator counts only (TLS 1.3 share, PQ/hybrid algorithms present, keys with rotation policy, classification coverage) | **(b)** |
| **D-6** | PQC replacement targets in migration plans | (a) a static, referenced mapping (key exchange/KEM → ML-KEM (FIPS 203); signatures → ML-DSA (FIPS 204) / SLH-DSA (FIPS 205); symmetric → AES-256; hash → SHA-384+), (b) text recommendations only, from finding rules plus the recommendation service | **(a)**, as a versioned table with NIST references; each item also carries the existing finding `recommendation` |
| **D-7** | Threat-intelligence source | (a) a curated, versioned advisory catalogue shipped in the repo (each entry has a source URL, publisher and published date), (b) live NVD/CISA KEV ingestion (outbound calls, API key, scheduled Celery job), (c) document as blocked | **(a) now**, with every entry carrying `source` and `source_url`. (b) as a later milestone. With no catalogue, the endpoint returns an empty list rather than invented items. |
| **D-8** | Security-policy modes | The backend is strictly read-only and can never block anything. (a) store `audit` only, (b) accept `enforce` but label it "alert on violation" | **(a)**: `mode ∈ {audit}`, plus `enabled`. Accept `PATCH` as an alias of `PUT` so the frontend keeps working. Policies come from a versioned default catalogue mapped to existing finding rule ids, seeded per tenant on first read (catalogue data, not fake results). Violations are counted from findings of the latest full scan. |
| **D-9** | NIST compliance control set | (a) a catalogue of controls in SP 800-131A Rev.2, SP 800-52 Rev.2, FIPS 203/204/205 and IR 8547 that map to existing rule ids and evidence, (b) blocked | **(a)**. Status per control is `pass` \| `fail` \| `insufficient_evidence` \| `not_applicable`, with evidence ids. Never "compliant" without evidence. Responses carry an "alignment, not certification" note. |
| **D-10** | Where the contact API lives | (a) port it into this backend (same path, body, response and Resend delivery; settings via pydantic; rate-limited), then retire the frontend's mini app, (b) keep the separate app and split the Vite proxy (`/api/v1/contact` → another port) | **(a)**. One backend, one proxy target, rate limiting included. The frontend contract is unchanged. |
| **D-11** | Feedback publication | The FE also lists feedback publicly (`GET /feedback`) and has "helpful" votes. (a) POST only (the brief); new entries are `pending_review` and never auto-published, (b) also add public GET of **approved** entries plus helpful votes | **(a)** in M10, **(b)** as an optional follow-up |
| **D-12** | Frontend contract mismatches (§3) | (a) implement the brief's paths and add thin aliases for the FE paths where the data is real, (b) implement the brief's paths only and change the FE later | **(a)** where cheap (policies PATCH, connectors over the existing configuration API). Endpoints that would need simulated data (`/crypto-agility/simulations`, `/threat-intelligence/sync` without a feed, `/auth/refresh` cookie) are reported and not faked. |
| **D-13** | Branding: "QSafe" → "QuantumCyberSafe" | (a) rename user-visible metadata only: OpenAPI title, `app_name`, README, pyproject description, HTML report tool name, CBOM `metadata.tools` name/vendor; (b) also rename internal identifiers (`qsafe:` CBOM property namespace, `qsafe-summary/1.0` schema ids, Celery task names, `QSAFE_*` env vars, `managed_by="qsafe-ui"`) | **(a)**. (b) would break stored CBOM documents, existing summary consumers, queued Celery tasks, deployment env files and existing connector data. The CBOM/HTML tool-name change alters snapshot output, so the contract snapshot would be refreshed for exactly those strings, with your approval. |
| **D-14** | Auth refresh/logout | The FE calls `/auth/refresh` (HttpOnly cookie) and `/auth/logout`. (a) out of scope: the FE falls back to re-login on 401, (b) add refresh tokens (new table, cookie, rotation) | **(a)** for this task. It is not in the 31. Optionally, add an additive `user` field to the login response. |

## 3. Frontend contract mismatches (reported, not silently changed)

| Brief endpoint | Frontend calls today | Smallest compatible correction |
|---|---|---|
| PUT /policies/{id} | PATCH /policies/{id}, `mode: enforce\|audit` | Register PATCH as an alias. Reject `enforce` with 422 and explain (D-8). The FE renders the label it gets back. |
| GET /compliance/nist | /compliance/summary, /compliance/controls (+ `next_audit_date`) | FE switches to `/compliance/nist`, which returns `summary` + `controls`. `next_audit_date` is dropped (not real data). |
| GET /crypto-agility/overview | /crypto-agility/systems, POST /crypto-agility/simulations | FE switches. Simulations are not provided (no real data source). |
| GET /migration/plans | GET /migration/progress | FE switches. Progress is derived from plan items verified by rescans, not by clicking. |
| GET /threat-intelligence | /threat-intelligence/advisories, /sync, mitigation queue | Serve `/threat-intelligence` and `/threat-intelligence/advisories` (same handler). Sync and mitigation queue are not provided. |
| GET /connectors (+CRUD) | /scans/configurations (managed config) | New routes work on the same rows, so both keep working. |
| POST /auth/login | expects optional `user` in the response, plus refresh/logout | Additive `user` field (optional). Refresh/logout per D-14. |
| POST /feedback | also GET /feedback, POST /feedback/{id}/helpful | Per D-11 |

## 4. Pre-existing issues noted (not changed)

| # | Issue | Severity |
|---|---|---|
| P-1 | `qsafecbom/.env` holds real secrets, and `.env.bak-before-fix` is a second copy. The folder is not a git repository, so nothing leaks yet. The `.gitignore` must cover both before `git init`. | high (hygiene) |
| P-2 | The frontend's contact service logs the full Resend error body. It is fixed when ported (D-10): log the status code only. | low |
| P-3 | No repository layer, despite the brief. Handled by the recommendation in §1. | info |
| P-4 | Tests never run on PostgreSQL. Alembic is checked for drift on SQLite only. **M0:** opt-in PostgreSQL migration test added (`QSAFE_PG_TEST_URL`); not yet executed (no local PostgreSQL). | medium |
| P-5 | The in-memory rate limiter is per process. With several uvicorn workers use `RATE_LIMIT_BACKEND=redis`. This matters for the new public endpoints. | medium |
| P-6 | `GET /users` is not paginated (G-05 from v1). | low |
