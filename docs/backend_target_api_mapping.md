# QuantumCyberSafe: mapping of the 31 target endpoints (Phase 1, 2026-12-14)

All paths are under `/api/v1`. "FE expects" is what the React frontend (`../QuantumCyberSafe/src/api/*.js`) calls today.

Status legend:
- **EXISTS**: implemented and tested; only verification needed.
- **ALIAS**: the same capability exists under another path; a thin route will reuse the existing service.
- **COMPOSE**: new route built only from existing data and engines; no new tables.
- **NEW**: needs new tables and/or a decision.
- **EXTERNAL**: implemented outside this backend.

| # | Method & path | Status | Existing equivalent / reusable code | Missing | FE expects (mismatch?) |
|---|---|---|---|---|---|
| 1 | POST /auth/login | EXISTS | `auth.login`, `core.security` | Response has no `user` object. FE reads `res.user` (optional) and then calls `/auth/me` | FE also calls `/auth/refresh` and `/auth/logout`. **Neither exists** |
| 2 | POST /auth/register | EXISTS | `auth.register` (tenant + admin, `ALLOW_SELF_REGISTRATION`) | – | FE has no register screen |
| 3 | GET /dashboard/overview | EXISTS | `dashboard_service.overview` | – | same path ✓ |
| 4 | GET /dashboard/statistics | COMPOSE | `dashboard_service` (scan selection, severity distribution, connector status), stored `scan.summary` | Route plus aggregation: scans by status, assets by provider/type/classification, findings by severity, trend over the last N full scans taken from stored summaries | not called by FE |
| 5 | GET /cbom | COMPOSE | `CbomRecord` (one per scan) | Tenant list (metadata only), filters `scan_id`, `validation_status`, date range; paginated | FE uses `/scans/{id}/cbom` |
| 6 | GET /cbom/{id} | ALIAS | `GET /scans/{id}/cbom` | Lookup by CBOM record id, returning metadata plus the stored document | – |
| 7 | POST /cbom/export | ALIAS | `GET /scans/{id}/cbom?download=true`, licence gate `cbom_export` | Body `{cbom_id \| scan_id, format:"cyclonedx-json"}`. Returns the **stored** document as an attachment (with `X-Content-SHA256`) and writes an audit row. XML is not supported, so the API returns 422 | – |
| 8 | POST /scans | EXISTS | `scans.create_scan`, `workers.dispatcher` | – | ✓ |
| 9 | GET /scans | EXISTS | | Possible additions: `kind` and date filters | ✓ |
| 10 | GET /scans/{id} | EXISTS | | | ✓ |
| 11 | POST /scans/{id}/cancel | EXISTS | cooperative cancel in `scan_runner` | | ✓ |
| 12 | GET /connectors | ALIAS | `ProviderConfiguration` rows (FE keeps them in one managed configuration, `options.managed_by`) | A per-provider view: id, provider, label, enabled, auth method, non-secret settings, `credentials_configured`, `last_validated_at`, last run status | FE uses `/scans/configurations` |
| 13 | POST /connectors | ALIAS | `configuration_service.store_credentials`, `_check_allowed`, provider schemas | Append one provider row to the tenant's managed configuration (created if absent) | ″ |
| 14 | POST /connectors/test | ALIAS | `configuration_service.validate_provider` / `validate_stored` (= `POST /scans/validate-credentials`) | Thin route: inline credentials, or `connector_id` for stored credentials | FE uses `/scans/validate-credentials` |
| 15 | PUT /connectors/{id} | ALIAS | in-place row update (M1/G-02), `keep_credentials` | Single-row update, including `enabled` | ″ |
| 16 | DELETE /connectors/{id} | ALIAS | orphan-credential cleanup `_delete_orphan_refs` | Single-row delete. Scan history is kept (`provider_runs.provider_config_id` is a plain string with no foreign key) | ″ |
| 17 | GET /risk/overview | COMPOSE | `quantum_classification` on assets, stored PQ-readiness block, findings in quantum categories | Projection only. **No composite risk score unless D-2 approves one** | FE Quantum Risk page is client-side |
| 18 | POST /risk/analyze | COMPOSE | `engine.algorithms.identify()`, `parse_cipher_suite()` | Synchronous classification of submitted algorithm descriptors, or of a scan's stored assets (`scan_id` + `asset_ids`), returning evidence | – |
| 19 | POST /tls/scan | COMPOSE | network collector, M1 target policy (SSRF, DNS pinning), `dispatcher`; `dashboard_service` already excludes `options.kind="tls_scanner"` | Creates a single-endpoint network scan (202 Accepted, queued); host/port validation; per-tenant rate limit | FE TLS page currently simulates the scan |
| 20 | GET /tls/results/{id} | COMPOSE | stored assets and findings of that scan | Projection: lifecycle state, certificate, accepted protocol versions, cipher suites, classification, findings | – |
| 21 | GET /crypto-agility/overview | COMPOSE | asset algorithm distribution, PQ readiness | Indicators as **counts only** unless D-5 approves a score | FE calls `/crypto-agility/systems` (`agility_score`, `hot_swap_ready`) and `/crypto-agility/simulations`: **mismatch** |
| 22 | GET /migration/plans | NEW | – | Tables `migration_plans`, `migration_plan_items` | FE calls `/migration/progress`: **mismatch** |
| 23 | POST /migration/generate | NEW | quantum-vulnerable assets and findings, finding `recommendation` text, `recommendation_service` (Groq or deterministic), severity for priority | Draft-plan generation. Target-algorithm mapping needs a decision (D-6). Status is never "completed" by generation | ″ |
| 24 | GET /threat-intelligence | NEW | `engine/findings/threats.py` (threat registry, internal) | Advisory source (D-7). Table or versioned catalogue | FE calls `/threat-intelligence/advisories`, `/sync`, `/advisories/{id}/mitigation`: **mismatch** |
| 25 | GET /policies | NEW | finding rule ids (policy violations = findings of mapped rules) | Tables `security_policies` (+ versions). Default catalogue (D-8) | FE path ✓ |
| 26 | PUT /policies/{id} | NEW | `audit` service | Update `enabled` and `mode` | FE uses **PATCH**, and `mode` is `enforce`\|`audit`: **mismatch** (D-8) |
| 27 | GET /compliance/nist | NEW | evidence records, findings, PQ readiness | NIST control catalogue mapped to rules and evidence (D-9). Status `insufficient_evidence` when unassessable | FE calls `/compliance/summary` and `/compliance/controls`: **mismatch** |
| 28 | GET /audit-logs | EXISTS | `auth.list_audit_logs` (admin) | Possible additions: `user_id`, `target_type`, date-range filters | ✓ |
| 29 | GET /reports | COMPOSE | `ReportRecord` (per scan), existing download routes | Tenant list of report metadata with download links. No new generation | FE uses `/scans/{id}/reports/*` and `/reports/executive*` |
| 30 | POST /contact/enquiries | EXTERNAL | `../QuantumCyberSafe/app/api/contact.py` + Resend service | Decide where it lives (D-10) | same path ✓ |
| 31 | POST /feedback | NEW | rate-limit middleware | Table `customer_feedback` | FE also calls public `GET /feedback` and `POST /feedback/{id}/helpful` |

## Totals

| Status | Count | Endpoints |
|---|---|---|
| EXISTS in this backend | 8 | 1, 2, 3, 8, 9, 10, 11, 28 |
| EXTERNAL (exists elsewhere) | 1 | 30 |
| ALIAS over existing services | 7 | 6, 7, 12, 13, 14, 15, 16 |
| COMPOSE (no new tables) | 8 | 4, 5, 17, 18, 19, 20, 21, 29 |
| NEW (tables and/or decisions) | 7 | 22, 23, 24, 25, 26, 27, 31 |

## Route conflicts

None of the new paths collide with existing routes. Points to watch:

- `/cbom/{id}` and `/scans/{id}/cbom` take different identifier types: a CBOM record id and a scan id respectively. Both are documented.
- `/connectors/test` must be registered **before** `/connectors/{id}` routes. Because test is POST and `{id}` uses PUT/DELETE, there is no actual clash.
- `/tls/results/{id}` returns 404 for scans that are not TLS-scanner scans, so it cannot be used to read arbitrary scans differently.
