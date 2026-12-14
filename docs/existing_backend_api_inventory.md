# Existing backend API & capability inventory (as-is, before frontend integration)

Snapshot of the QuantumCyberSafe CBOM backend as found on 2026-12-10. **Nothing in this document is a proposal** —
it records what exists so the frontend integration can preserve it. Every endpoint listed here must keep
its URL, method, request schema, response schema and authorization behaviour.

## 1. Cross-cutting conventions (must be preserved)

| Concern | Current behaviour | Source |
|---|---|---|
| Base path | `/api/v1` (plus unauthenticated `/health`) | `app/main.py` |
| Auth | `Authorization: Bearer <JWT>` (HS256, `sub`=user id, `tid`=tenant id, 60 min, no refresh token). User must exist, be active and match `tid`. | `app/api/deps.py:get_principal`, `app/core/security.py` |
| Roles | `viewer` (0) < `analyst` (1) < `admin` (2); `require_role(min)` | `app/api/deps.py` |
| Tenant isolation | Every query filters `tenant_id`; cross-tenant objects return **404** (indistinguishable from missing) | `get_scan_for_tenant`, `cfgsvc.get_configuration` |
| Pagination | Query `page` (≥1), `page_size` (1–500, default 50). Response `{items, page, page_size, total, pages}` | `deps.pagination`, `deps.paged` |
| Error envelope | `{"error": {"code", "message", "details", "request_id"}}`; validation errors never echo input values; 500s never leak internals | `app/core/exceptions.py` |
| Error codes | `not_found` 404, `conflict` 409, `authentication_failed` 401, `permission_denied` 403, `validation_failed` 422, `service_unavailable` 503, `rate_limited` 429, `http_error`, `internal_error` 500 | same |
| Rate limiting | 120 req/min per user (or IP); 10/min on auth paths per IP; memory or Redis backend; `X-RateLimit-*` headers | `app/api/middleware.py` |
| Security headers / request id | `X-Request-ID`, CSP etc.; relaxed CSP only for `/reports/html` and `/docs` | `app/api/middleware.py` |
| CORS | Only if `CORS_ORIGINS` set; methods GET/POST/PUT/DELETE; headers Authorization, Content-Type; no credentials | `app/main.py` |
| Licensing gates | `require_feature(...)`: `cbom_export`, `html_reports`, `ai_recommendations`; `check_scan_allowed` (providers, monthly scans, targets); `check_user_limit`. Dev entitlement when enforcement off | `app/services/licensing.py` |
| Audit | `audit(db, tenant_id, user_id, action, target_type, target_id, details)` → `audit_logs` with redacted details | `app/services/audit.py` |
| API docs | `API_DOCS_MODE` public / authenticated (admin) / disabled | `app/main.py` |

## 2. Endpoint inventory (35 HTTP operations)

The total is 35 operations: 32 under `/api/v1` (the OpenAPI document lists exactly these 32), plus `/health`, `/api/v1/openapi.json` and `/docs`.

An earlier version of this table said "34" because it counted `/docs` and `openapi.json` as a single row. The M0 baseline (`tests/contract`) covers all 35.

Legend — Auth: **P** public, **V** viewer+, **A** analyst+, **AD** admin.

### 2.1 Auth, users, licence — `app/api/v1/auth.py`

| # | Method | URL | Auth | Request | Response | Service / tables | Functionality | Frontend reuse |
|---|---|---|---|---|---|---|---|---|
| 1 | GET | `/health` | P | – | `{"status":"ok"}` | – | liveness | Header connection indicator |
| 2 | POST | `/api/v1/auth/register` | P (if `ALLOW_SELF_REGISTRATION`) | `RegisterIn{organization, email, password(≥12), full_name?}` | 201 `TokenOut{access_token, token_type, expires_in}` | `tenants`, `users`, `audit_logs` | creates tenant + first admin | Login/onboarding (frontend has none yet) |
| 3 | POST | `/api/v1/auth/login` | P | `LoginIn{email, password}` | `TokenOut` | `users`, `audit_logs` (`auth.login`) | timing-equalised login | Login screen (missing in frontend) |
| 4 | GET | `/api/v1/auth/me` | V | – | `UserOut{id,email,full_name,role,is_active,tenant_id,created_at}` | `users` | current user | Header user menu |
| 5 | GET | `/api/v1/users` | AD | – | `list[UserOut]` (not paginated) | `users` | list org users | (settings – not in UI) |
| 6 | POST | `/api/v1/users` | AD | `UserCreateIn{email,password,full_name?,role}` | 201 `UserOut` | `users`, `licenses`, `audit_logs` | add user, licence user limit | – |
| 7 | DELETE | `/api/v1/users/{user_id}` | AD | – | 204 | `users` | deactivate (not delete); cannot self-deactivate | – |
| 8 | GET | `/api/v1/license` | V | – | entitlement `public()` dict (status, plan, features, limits, expiry) | `licenses` | licence status | Header / footer plan badge |
| 9 | POST | `/api/v1/license/activate` | AD | `LicenseActivateIn{license_key}` | entitlement dict | `licenses`, `audit_logs` | Ed25519 offline licence | – |

### 2.2 Scan configurations & credentials — `app/api/v1/scans.py`

| # | Method | URL | Auth | Request | Response | Service / tables | Functionality | Frontend reuse |
|---|---|---|---|---|---|---|---|---|
| 10 | POST | `/api/v1/scans/configurations` | A | `ConfigurationIn{name, description?, options{}, providers[ProviderConfigIn 1..50]}` | 201 `ConfigurationOut` | `configuration_service.create_configuration`; `scan_configurations`, `provider_configurations`, `credential_references` | Secrets split off and Fernet-encrypted; only masked identifiers returned | **Connectors** (configure) |
| 11 | GET | `/api/v1/scans/configurations` | V | paging | paged `ConfigurationOut` | same | list | **Connectors** (list) |
| 12 | GET | `/api/v1/scans/configurations/{id}` | V | – | `ConfigurationOut` | same | detail | Connectors drawer |
| 13 | PUT | `/api/v1/scans/configurations/{id}` | A | `ConfigurationIn` (omitted credentials keep the stored ref per provider+label) | `ConfigurationOut` | `update_configuration`, orphan-ref cleanup | replace | Connectors edit |
| 14 | DELETE | `/api/v1/scans/configurations/{id}` | A | – | 204 | `delete_configuration` | delete + orphan credential cleanup | Connectors disconnect |
| 15 | POST | `/api/v1/scans/validate-credentials` | A | `ValidateCredentialsIn{provider_config?}` **or** `{configuration_id, provider_config_id}` | `ValidateCredentialsOut{provider,status,valid,message,checks[{check,passed,detail}],identity}` | `validate_provider` / `validate_stored` → collector `.validate_credentials()` (read-only); sets `last_validated_at` | never echoes secrets/SDK errors | **Connectors** "Test connection" |

`ConfigurationOut = {id, name, description, options, providers:[ProviderConfigOut], created_at, updated_at}`
`ProviderConfigOut = {id, provider, label, enabled, auth_method, settings, credentials_configured, credential_identifiers (masked), credentials_last_validated_at}`

Supported providers & auth methods (`app/schemas/providers.py`):

| Provider | auth_method | Secret fields (encrypted, never returned) |
|---|---|---|
| azure | service_principal, azure_cli, managed_identity, default, fixture | client_secret |
| aws | access_keys, profile, default_chain, assume_role, fixture | secret_access_key, session_token, external_id |
| gcp | service_account, application_default, fixture | service_account_json |
| snowflake | password, key_pair, oauth, fixture | password, private_key_pem, private_key_passphrase, oauth_token |
| network | none, fixture | – (targets, tls_ports, ssh_ports, timeout_seconds ≤30, max_workers ≤128, exposure) |
| host | local, ssh_key, ssh_password, fixture | ssh_private_key, ssh_private_key_passphrase, ssh_password |
| application | none, git_token, fixture | git_token |
| kubernetes | kubeconfig, default_kubeconfig, in_cluster, fixture | kubeconfig_yaml |
| database (PostgreSQL/MySQL) | password, fixture | password |

### 2.3 Scans — `app/api/v1/scans.py`

| # | Method | URL | Auth | Request | Response | Service / tables | Functionality | Frontend reuse |
|---|---|---|---|---|---|---|---|---|
| 16 | POST | `/api/v1/scans` | A | `ScanCreateIn{name?, configuration_id XOR providers[], options{}}` | 202 `ScanOut` | licensing, `dispatch_scan` (celery/thread/inline); `scan_jobs`, `scan_status_history`, ephemeral `credential_references` | async read-only scan | Header "Run scan", Connectors "Sync now", TLS Scanner |
| 17 | GET | `/api/v1/scans` | V | paging, `status` | paged `ScanOut` | `scan_jobs` | scan history | Overview, Connectors sync history, Audit & Reports |
| 18 | GET | `/api/v1/scans/{id}` | V | – | `ScanOut` | | detail | all scan-scoped screens |
| 19 | GET | `/api/v1/scans/{id}/status` | V | – | `ScanStatusOut{…, provider_runs[ProviderRunOut], history[{status,phase,message,at}]}` | `provider_runs`, `scan_status_history` | polling | progress bars (Header, Connectors, TLS) |
| 20 | POST | `/api/v1/scans/{id}/cancel` | A | – | `ScanOut` | cooperative cancel | | cancel buttons |
| 21 | DELETE | `/api/v1/scans/{id}` | AD | – | 204 (409 if running) | `retention.delete_scan` | cascade delete, audit kept | – |

`ScanOut = {id, name, configuration_id, status(queued|running|completed|partial|failed|cancelled), phase, progress_pct, cancel_requested, created_at, started_at, finished_at, duration_seconds, error_summary, providers[], totals{assets, findings, findings_by_severity, findings_by_status, collection_errors}|null}`
`ProviderRunOut = {provider, label, status(success|partial|failed|skipped|cancelled), started_at, finished_at, resources_discovered, resources_inspected, resources_partial, resources_inaccessible, resources_unsupported, assets_found, message, limitations[]}`

### 2.4 Scan results

| # | Method | URL | Auth | Query | Response | Tables | Frontend reuse |
|---|---|---|---|---|---|---|---|
| 22 | GET | `/api/v1/scans/{id}/assets` | V | paging, `asset_type`, `provider`, `layer`, `quantum_classification`, `algorithm`, `q` (name/algorithm ilike) | paged asset dicts (33 fields + `attributes`) | `crypto_assets` | **CBOM Inventory**, Cryptographic Assets, Key Intelligence, TLS results |
| 23 | GET | `/api/v1/scans/{id}/assets/{asset_id}` | V | – | asset dict | `crypto_assets` | asset drawer |
| 24 | GET | `/api/v1/scans/{id}/findings` | V | paging, `severity`, `status`, `layer`, `provider`, `category`, `asset_id`, `q`; sorted severity desc, finding_id | paged `FindingOut` | `findings` | Remediation, Attack Surface, Threat Intel, Overview |
| 25 | GET | `/api/v1/scans/{id}/findings/{finding_id}` | V | – | `FindingOut` | `findings` | finding drawer / RemediationModal |
| 26 | GET | `/api/v1/scans/{id}/recommendations` | V | paging, `finding_id` | paged `RecommendationOut{finding_id, source(groq|deterministic_fallback), status, model, generated_at, content}` | `ai_recommendations` | Remediation, Copilot |
| 27 | POST | `/api/v1/scans/{id}/recommendations/generate` | A + `ai_recommendations` | `{finding_ids?[≤500]}` | `{scan_id, generated:{groq,fallback,total}}` (409 unless finished, not cancelled) | Groq client, sanitizer, validator | Copilot, Remediation |
| 28 | GET | `/api/v1/scans/{id}/cbom` | V + `cbom_export` | `download` | CycloneDX 1.6 JSON; headers `X-CBOM-Validation`, `X-Content-SHA256` | `cbom_records` | CBOM Inventory export, Audit & Reports |
| 29 | GET | `/api/v1/scans/{id}/reports/summary` | V | `download` | `summary.json` (`qsafe-summary/1.0`) | `report_records` | **Overview KPIs**, Executive Report |
| 30 | GET | `/api/v1/scans/{id}/reports/findings.csv` | V | – | CSV attachment | `report_records` | Audit & Reports |
| 31 | GET | `/api/v1/scans/{id}/reports/findings.json` | V | `download` | findings JSON | `report_records` | Audit & Reports |
| 32 | GET | `/api/v1/scans/{id}/reports/html` | V + `html_reports` | `download` | standalone HTML (sections A–G) | `report_records` | Executive Report, Audit & Reports |
| 33 | GET | `/api/v1/scans/{id}/pq-readiness` | V | – | `{scan_id, scan_status, formula_version, thresholds, discovery_coverage, assets, overall, by_layer, by_provider, out_of_scope_assets, top_quantum_vulnerable_algorithms, post_quantum_algorithms}` | `scan_jobs.summary` | **Quantum Risk**, PQC Migration, Overview |
| 34 | GET/–  | `/docs`, `/api/v1/openapi.json` | per `API_DOCS_MODE` | | | | – |

`FindingOut = {finding_id, finding_name, category, attack_name, threat_scenario, affected_layer, provider, location{}, affected_asset{asset_id, asset_type, asset_name, algorithm, key_size, cryptographic_purpose}, severity, status, description, evidence{evidence_id, collector_name, source, observed_value, expected_value, collection_time, confidence, related_resource, collection_status}, security_impact, recommendation, references[{title,url}], cwe[]}` — `rule_id` and `severity_rationale` are deliberately **not** exposed.

## 3. Non-HTTP capabilities (must be preserved)

| Capability | Location | Notes |
|---|---|---|
| Collectors (read-only) | `app/scanners/{aws,azure,gcp,snowflake,network,host,application,kubernetes,database}` | static test asserts no mutating SDK calls; fixture transports in `scanners/fakes.py` |
| Network/TLS probe | `scanners/network/collector.py` | TLS 1.0–1.3 acceptance, ≤1.2 suite enumeration, leaf cert + trust, SSH KEXINIT; CIDR expansion capped by `NETWORK_MAX_HOSTS`; IP literals checked against `NETWORK_DENIED_TARGETS` |
| Normalisation & stable asset IDs | `engine/normalization.py` | |
| Algorithm catalogue / classification | `engine/algorithms.py` | classical status, quantum class, NIST PQ level, classical bits, OIDs, cipher-suite parsing, TLS version status |
| Assessment | `engine/assessment.py` | `in_pq_scope` etc. |
| Findings engine | `engine/findings/{engine,rules,severity,threats,evidence}.py` | 31 rules + coverage rule (`QS-CRYPTO-*`, `QS-CERT-*`, `QS-TLS-*`, `QS-SSH-*`, `QS-KEY-*`, `QS-DATA-*`, `QS-PQ-001`), context-aware severity, threat registry with NIST/RFC/CWE references, stable `CBOM-` finding IDs |
| PQ readiness | `engine/pq_readiness.py` (`pq-readiness/1.0`) | discovery / classification / readiness kept separate, thresholds 70 % |
| CBOM | `cbom/generator.py`, `cbom/validator.py` | CycloneDX 1.6, `dependencies` graph (asset→algorithm, cert→key/sig alg, protocol→suites), strict validation stored per scan |
| Reports | `reports/{summary,exports,html}.py`, `templates/report.html.j2` | summary.json, CSV, findings JSON, HTML |
| Output assembly | `services/outputs.py:build_outputs` | shared by runner & demo |
| Scan runner | `services/scan_runner.py` | parallel collectors, per-provider status, cancellation, ephemeral credential cleanup, optional `AI_AUTO_GENERATE` |
| Groq AI | `ai/{groq_client,prompts,sanitizer,response_validator}.py`, `services/recommendation_service.py` | sanitised input (no locations/names/ids), strict output schema, rejects "attack occurred" claims, deterministic fallback, provenance |
| Credential encryption | `core/security.py` (Fernet), `services/configuration_service.py` | |
| Redaction | `core/redaction.py` | audit details, error details, AI input |
| Retention | `services/retention.py`, Celery beat `qsafe.purge_expired_scans` daily | |
| Workers | `workers/{celery_app,dispatcher,tasks}.py` | `JOB_BACKEND` celery/thread/inline; only ids cross the broker |
| Licensing | `services/licensing.py`, `scripts/issue_license.py` | plans trial/monthly/annual/enterprise; feature `scheduled_scans` defined but no scheduler |
| CLI | `app/cli.py` | `create-tenant`, `purge-expired` |

## 4. Database tables (Alembic `20261210_0001_initial_schema`)

`tenants`, `users`, `audit_logs`, `licenses`, `scan_configurations`, `provider_configurations`,
`credential_references`, `scan_jobs`, `scan_status_history`, `provider_runs`, `discovered_resources`,
`collection_errors`, `crypto_assets`, `findings`, `evidence_records`, `ai_recommendations`, `cbom_records`,
`report_records`.

Notes relevant to the frontend:
* Assets and findings are **scan-scoped** (unique on `scan_id + asset_id` / `scan_id + finding_id`). Asset and
  finding IDs are stable across scans, so "latest view" and trend views can be derived without new tables.
* `discovered_resources` and `collection_errors` are persisted but **not exposed** by any endpoint.
* `evidence_records` are persisted; findings carry a denormalised evidence copy. No standalone evidence endpoint.
* `audit_logs` are written on every mutating action but **no endpoint reads them**.

## 5. Existing tests

`tests/unit` (algorithms, assessment, every rule, severity, IDs, CycloneDX, PQ formulas, AI sanitiser/validator),
`tests/integration` (API e2e, licensing, mocked Groq success/outage, cancellation, deletion/retention, Alembic drift,
real local TLS server), `tests/regression` (fixture snapshot of IDs/severities/PQ numbers + determinism),
`tests/security` (tenant isolation, auth on every route, no secrets/rule internals in output, no mutating collector
calls, SQL allow-lists, rate limits, path guards), `tests/live` (opt-in).
