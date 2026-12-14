# QuantumCyberSafe backend: implementation plan (Phase 1 proposal, 2026-12-14)

**Prerequisite:** your approval of this plan and of decisions D-2, D-5…D-14 in `backend_gap_analysis.md`.

## Rules for every milestone
- Routers are thin: Pydantic v2 in and out, `extra="forbid"`. Logic lives in `app/services/*`. Engines are reused as they are.
- Each new router lives in `app/api/v1/<area>.py` and is registered through a new `app/api/v1/api.py` aggregator. Existing routes are re-registered unchanged.
- Every route has auth, role and tenant scope. Mutations write an audit row with redacted details.
- Errors use the existing envelope. Lists use the existing `{items, page, page_size, total, pages}` format.
- Long-running work goes through `workers.dispatcher` (TLS scan). Responses distinguish `queued` / `running` / `completed` / `partial` / `failed` / `cancelled`.
- Gate: the full suite stays green. The M0 contract snapshot must still match (additive fields only). New tests cover success, 401, 403, tenant 404, 422 and persistence.

## Milestones

| M | Content | Endpoints | New tables | Notable tests |
|---|---|---|---|---|
| M0 ✅ | `api.py` aggregator, (per-module Alembic revisions instead of a shared 0002, see `qcs_m0_foundation_report.md`), branding of metadata (D-13a), `.gitignore` hardening, opt-in PostgreSQL test fixture | – | – | Route-table equality before and after, migration drift, snapshot |
| M1 ✅ | Auth: verify login and register; additive `user` in login response (D-14) | 1, 2 | – | Hashing, expiry, inactive user, duplicate email, register disabled, rate limit |
| M2 | Dashboard statistics; verify overview | 3, 4 | – | Values equal stored summaries; tenant isolation; empty-tenant `scan: null` |
| M3 | Scans: verify lifecycle and cancel; optional `kind` and date filters | 8–11 | – | Queued → running → completed; cancel of queued and running scans; 409 guards |
| M4 | Connectors over `ProviderConfiguration` | 12–16 | – | Secrets never echoed (response, log, audit); `keep_credentials`; invalid credentials give a generic message; existing configuration API unchanged |
| M5 | CBOM list, detail and export | 5–7 | – | Stored document byte-equal; CycloneDX validation; `Content-Disposition`; licence gate; XML returns 422 |
| M6 | Risk overview and analyze; TLS scan and results | 17–20 | – | `identify()` parity; TLS against the existing local TLS server fixture; SSRF denials; per-tenant rate limit |
| M7 | Crypto agility; migration plans and generation | 21–23 | migration_plans, items | Draft only; verification only after a rescan; Groq mocked and fallback |
| M8 | Threat intelligence; security policies | 24–26 | security_policies(+versions), threat_advisories? | Every advisory has a source; PATCH alias; `enforce` returns 422; version history |
| M9 | NIST compliance; audit-log filter additions | 27, 28 | – | No `pass` without evidence ids; `insufficient_evidence` path |
| M10 | Reports list; contact (ported, D-10); feedback | 29–31 | customer_feedback | Resend mocked with `httpx.MockTransport` (success, 4xx, timeout gives 503); public rate limit; rating bounds |
| M11 | Full regression, contract docs, FE contract diff, final docs (`backend_final_api_inventory.md`, `backend_api_contracts.md`, `backend_database_schema.md`, `backend_test_report.md`, `backend_security_review.md`, `backend_implementation_status.md`), README | all | – | Exact pass, fail and skip counts |

Each milestone ends with a short report and the test counts. I stop for review after M0, and after any milestone that touches existing
behaviour (M1, M4).

## Risks to existing functionality

| Risk | Mitigation |
|---|---|
| Branding change alters CBOM `metadata.tools` and HTML output | Limited to the tool name and vendor strings. Snapshot refreshed only for those strings, with your approval. Internal `qsafe:` identifiers are kept. |
| Connectors API and the frontend's managed configuration both editing the same rows | Both go through `configuration_service`. Updates stay in place (M1/G-02), so IDs stay stable. |
| Self-service TLS scanning widens the SSRF surface | M1 target policy, plus private ranges denied by default for the TLS scanner path (`TLS_SCANNER_ALLOW_PRIVATE_TARGETS=false`), plus a per-tenant rate limit |
| Public contact and feedback endpoints abused | IP rate limit through the existing middleware (Redis backend when multi-process), size limits, no HTML rendering of input |
| New tables vs SQLite dev DB `qsafe-dev.db` | `create_all` adds the new tables in dev. Alembic `0002` for PostgreSQL. The dev DB is not modified destructively. |
| Router reorganisation (`api.py`) changes OpenAPI operation order or ids | The contract test compares schemas; operation ids are kept |
