# Backend gap analysis, decisions and implementation plan

Inputs:
- `existing_backend_api_inventory.md` (what exists)
- `frontend_backend_mapping.md` (what each screen needs)
- `frontend_api_contracts.md` (proposed APIs)

**Baseline (2026-12-10):** `pytest` → **136 passed, 5 skipped** (live-provider tests, opt-in). This is the regression baseline for every
module.

**Guiding priority:**
1. Preserve existing functionality.
2. Integrate frontend requirements.
3. Add missing capabilities.

---

## 1. What is preserved, unchanged

Everything in the inventory document is kept as is: all 34 operations, request and response schemas, roles, tenant 404 semantics, error
envelope, rate limiting, licensing gates, collectors, normalisation, the algorithm catalogue, the findings engine (31 rules + coverage
rule, severities, threat registry, stable IDs), PQ readiness (`pq-readiness/1.0`), the CycloneDX 1.6 generator and validator, every report
generator, the scan runner, workers, cancellation, retention, Groq sanitiser, validator and fallback, credential encryption, and the CLI.

The only changes to existing code paths are **additive**:

| Change | Why it is backward compatible |
|---|---|
| `get_scan_for_tenant` accepts `"latest"` | Scan IDs are UUIDs and can never equal `latest`. Existing calls behave identically. |
| New optional response fields on asset and finding endpoints | No field is removed, renamed or retyped. The regression snapshot covers existing fields. |
| New optional query params (`risk_level`, `exposure`, `sort`, `triage_status`); `q` additionally matches `asset_id` and `algorithm_family` | Without the new params, results are identical. **Note:** the wider `q` can return *more* rows for the same `q`. Confirm (D-13), or I keep `q` unchanged and add a separate `search` param. |
| `ScanCreateIn.provider_config_ids` (optional) | `extra="forbid"` stays. Old payloads validate the same way. When the field is absent, behaviour is unchanged. |
| New column `provider_configurations.display_metadata` (nullable) | Additive Alembic migration `0002`. `ProviderConfigOut` is unchanged. |

No existing calculation, severity, finding rule, collector or report output changes. The one exception is the proposed security fix in G-01,
which needs your approval.

---

## 2. Gaps

### 2.1 Capability gaps (new work)

| # | Gap | Size | New tables | Calculation that needs approval |
|---|---|---|---|---|
| C-1 | Tenant-level "current view" (`latest`), dashboard aggregator, system status | S | – | deltas only (simple differences) |
| C-2 | Inventory projections: `risk_level`, `usage_count`, summary, CSV/JSON export | S | – | `risk_level` = worst finding severity |
| C-3 | Connectors as a view over `ProviderConfiguration`: per-connector CRUD, test, enable, sync, sync history, connector-type schema | M | column `display_metadata` | status derivation rules |
| C-4 | Activity-log read API and CSV export | S | – | category mapping |
| C-5 | Dependency graph from the stored CBOM; supply chain, attack surface and key intelligence projections | M | – | – |
| C-6 | TLS Scanner wrapper with SSRF guard, history and result projection | M | – | **TLS grade (D-4)** |
| C-7 | Quantum-risk (Mosca) assessment | S | – | **score formula (D-2), horizon (D-3)** |
| C-8 | PQC candidates, target standards, migration plans, preflight, verified progress | L | `migration_plans`, `migration_plan_items` | verification rules |
| C-9 | NIST/CNSA control catalogue and evaluation, compliance export, executive JSON/CSV | L | – | control check definitions |
| C-10 | Security policies: CRUD, versions, deterministic evaluation | M | `security_policies`, `security_policy_versions` | – |
| C-11 | Finding triage (SLA, owner, status) and Remediation view | M | `finding_triage`, `finding_triage_events` | – |
| C-12 | Notifications (derived) and read state | S | `notification_reads` | – |
| C-13 | Curated, referenced threat-intel catalogue mapped to tenant assets | M | – (versioned JSON file) | – |
| C-14 | Crypto-agility indicators, profiles, what-if comparison | M | – | **agility scoring (D-5)** |
| C-15 | Copilot Q&A over sanitised aggregates, using the existing Groq client | M | – | – |
| C-16 | Global search | S | – | – |

### 2.2 Pre-existing issues found during the audit

I have **not** changed any of these. They are reported for your decision.

**G-01 — SSRF / deny-list bypass in the network collector (security, medium).** `expand_targets` applies `NETWORK_DENIED_TARGETS` only to
IP literals and CIDRs. A *hostname* that resolves to `169.254.169.254` (cloud metadata) or to another denied range is probed anyway. The
probe also re-resolves the name at connect time, so DNS rebinding is possible.

Today only analysts can configure targets. The new self-service TLS Scanner raises the exposure. Proposed fix (needs approval, because it
touches collector logic):
- Resolve hostnames once.
- Drop targets whose resolved addresses are denied.
- Connect to the pinned IP, with SNI set to the hostname.

Existing behaviour for allowed targets stays identical, and a regression test is added.

**G-02 — Unstable provider-config IDs (correctness, medium).** `update_configuration` clears and recreates every `ProviderConfiguration` row
on every `PUT /scans/configurations/{id}`, so every provider gets a **new id**. That breaks:
- stored `provider_config_id` references used by `validate-credentials`,
- `provider_runs.provider_config_id` history linkage,
- stable connector IDs in the UI.

The new connector endpoints update a single row in place, so they are not affected. Optionally (D-10), the existing PUT could match rows by
`(provider, label)` and update them in place. The response shape would not change, but IDs would stop changing. That is a behaviour change,
so it is not done without approval.

**G-03 — Audit logs are write-only.** There is no read API. This is fixed by C-4.

**G-04 — Collected diagnostics not exposed.** `discovered_resources` and `collection_errors` are persisted but not exposed. They are useful
for showing connector "Attention" reasons. Optional addition: `GET {scan}/coverage`.

**G-05 — `GET /users` is not paginated.** Minor. Left as is.

**G-06 — Session handling.** There is no refresh token or logout endpoint, and the JWT lasts 60 minutes. The frontend needs 401 → re-login
handling. Out of scope unless requested.

**G-07 — CORS for the frontend origin.** CORS must be configured (`CORS_ORIGINS`) for the frontend origin. No code change is needed.

---

## 3. Decisions I need from you

| # | Decision | Options | My recommendation |
|---|---|---|---|
| **D-1** | How screens choose the data they show | (a) Scan-scoped: every screen shows one scan, default `latest` finished scan, and a scan picker is optional. (b) Composite "current posture": merge each connector's latest successful run. This needs a new nullable `provider_config_id` on `crypto_assets` and `findings`, plus scan-runner changes. | **(a) for Phase 1.** No change to the runner or the data model, and IDs stay consistent. The trade-off: a single-connector sync produces a scan that shows only that connector, so `latest` excludes single-connector syncs and TLS scans (it uses the newest **full workspace scan**). |
| **D-2** | Quantum-risk numeric score | (a) the formula in contracts §7.2, (b) no composite score: show only the Mosca gaps and counts | (a), clearly versioned (`quantum-risk/1.0`) with its inputs and explanation |
| **D-3** | Default threat horizon (Z) | an env setting; the request can override it | 10 years, labelled as an assumption |
| **D-4** | TLS grade rubric | (a) contracts §8.4 (derived from existing findings only), (b) no grade | (a) |
| **D-5** | Crypto-agility scoring | (a) indicator mean (contracts §11.2), (b) indicators without a score | (a) |
| **D-6** | PDF reports | (a) Phase 1: HTML only (print-friendly; browser "Save as PDF"), (b) add a server PDF renderer. WeasyPrint needs native libraries; ReportLab needs a new layout. | (a) |
| **D-7** | Threat intelligence source | (a) curated, versioned, referenced catalogue shipped with the backend, (b) also ingest NVD (outbound calls, API key, caching) | (a) now, (b) later |
| **D-8** | Who can read activity logs | viewer / analyst / admin | analyst+ (logs contain user emails) |
| **D-9** | Apply the G-01 fix (resolve, deny-check, pin IP) | yes / no / only for the TLS Scanner path | yes, for all network scans |
| **D-10** | Make `PUT /scans/configurations/{id}` keep provider-config IDs (G-02) | yes / no | yes (same response shape; IDs stop churning) |
| **D-11** | Placeholder screens (Cryptographic Assets, Supply Chain, Attack Surface, Key Intelligence, Remediation Center) | backend now, or later | backend now (cheap projections); the frontend builds the pages |
| **D-12** | Unsupported connectors (SAP, Vault, Okta, Docker, Jenkins, custom URL) | show as "Not available in Phase 1", or hide | show as unavailable |
| **D-13** | Widen `q` on `GET /scans/{id}/assets` | widen / add a separate param | widen (additive superset) |

---

## 4. Phase 1 safety restrictions: how each frontend simulation is handled

| Frontend element | Backend behaviour |
|---|---|
| PQC "Execute Simulated Migration", "Instant Rollback Snapshot" | No execution endpoint. Plans record human intent. Progress is **verified by rescans**. Preflight reads existing scan evidence only. |
| Crypto Agility "Simulate Policy Hot-Swap" | Replaced by `POST {scan}/crypto-agility/compare`, a what-if computed from inventory |
| Security Policies "Enforce" mode, enable switch | `mode` accepts only `monitor`. Enable affects evaluation only. No enforcement hooks, no CI/CD integration. |
| Threat Intel "Queue Mitigation Playbook" | Becomes triage tracking on the linked findings |
| Remediation "automated PR workflows" | Not implemented |
| Activity "Key Rotation" / "Renewed certificate" events | Not produced. The platform logs only its own actions and scan lifecycle. |
| Connector enable, disable, sync | Change QSafe configuration and run **read-only** collectors only (the static no-mutation test already guards collectors) |

A new security test will assert that no new route performs outbound calls other than the Groq API and existing collectors, and that no
route name or schema exposes execute, rotate, enforce or apply semantics.

---

## 5. Implementation plan (after approval)

Each module follows the same steps:

1. Reuse existing code.
2. Add schemas in `app/schemas/`, services in `app/services/` (no logic in routers), and routers in `app/api/v1/<area>.py`.
3. Add tests.
4. Run the full suite plus a before/after response comparison.

Module **M0** adds a **response-snapshot harness** before any change. It records the JSON of every existing endpoint after the fixture scan,
with volatile fields (ids, timestamps) normalised, and every later module must reproduce it exactly. Existing response objects may gain new
fields, which the harness permits only where listed in §1.

| Module | Content | Depends on |
|---|---|---|
| M0 | Baseline snapshot harness for existing endpoints | – |
| M1 | `latest` alias; asset and finding additive fields; `assets/summary`; `assets/export` | M0 |
| M2 | `dashboard/overview`, `system/status`, `search` | M1 |
| M3 | Connectors (view, CRUD, test, enable, sync, sync-runs); `provider_config_ids`; migration 0002 (`display_metadata`) | M1 |
| M4 | Activity logs and CSV | – |
| M5 | Dependency graph, supply chain, attack surface, key intelligence | M1 |
| M6 | TLS Scanner (+ G-01 if approved) | M3 (provider path) |
| M7 | Quantum risk; PQC candidates, standards, migration plans, preflight, progress (tables) | M1 |
| M8 | Compliance catalogue and evaluation; compliance export; executive JSON/CSV; reports index | M1, M7 |
| M9 | Security policies (tables, versions, evaluation) | M1 |
| M10 | Finding triage, remediation view, notifications (tables) | M1 |
| M11 | Threat-intel catalogue and tenant impact | M1 |
| M12 | Crypto agility | M9 (rule language) |
| M13 | Copilot (`ai/prompts.py` copilot prompt, sanitised context, validator, fallback) | M2, M8 |

The new tables land in one Alembic revision, `0002`, extended per module before release. The existing migration drift test covers them.

---

## 6. Test plan (Stage 9)

No test uses real credentials. Collectors run on the existing fixture transports. Groq is mocked with `httpx.MockTransport`, as in the
existing tests. The TLS tests use the existing local TLS server fixture plus a mocked resolver.

| Area | Tests |
|---|---|
| Authentication / authorization | Every new route returns 401 without a token. The existing "auth on every route" security test is auto-extended. Role matrix: viewer gets 403 on mutations; analyst gets 403 on archive/delete. |
| Tenant isolation | Tenant B gets 404 on tenant A's connectors, plans, policies, triage, TLS scans and notifications. `latest` never resolves to another tenant's scan. Search never returns cross-tenant rows. |
| Connector credentials | Secrets never appear in any response, log, audit row or error. Validation failure gives a generic message. Stored-credential test sets `last_validated_at`. |
| Connector sync | `provider_config_ids` subset runs only those providers. 409 on a duplicate running sync. Disabled connector gives 409. Sync-runs history. Derived status transitions. |
| Scan creation and status | Existing tests, plus `latest` resolution rules (excludes TLS and single-connector scans, picks completed/partial). |
| Inventory | Filters, `risk_level` derivation, sort allow-list (422 otherwise), paging bounds, CSV injection escaping, export column contract |
| Finding details | Additive fields present; existing fields byte-identical (snapshot) |
| Dependency graph | Every returned edge exists in the stored CBOM `dependencies`; `focus` and `depth`; `edge_type` filter; truncation flag |
| Quantum risk | Table-driven formula cases (gap > 0, = 0, within margin, signature-only, purpose unknown, insufficient data → null), input bounds |
| TLS scanning | Real local TLS server (existing fixture); rejections for private, loopback, metadata, CGNAT, schemes, paths and CIDRs; DNS-rebinding test with a resolver that changes its answer; port allow-list; per-tenant rate limit; `pq_key_exchange = "unknown"`; grade rubric cases |
| PQ readiness | Existing tests unchanged; dashboard and executive values equal `pq-readiness` output |
| NIST compliance | Each control check on fixture data; `insufficient_evidence` when coverage is below threshold; score `null` when nothing is assessable; evidence references resolve to real asset and finding IDs |
| Report downloads | Headers (`Content-Disposition`, `X-Content-SHA256`); executive CSV columns; compliance CSV/JSON/HTML; existing report snapshot unchanged |
| CBOM validity | Existing strict validation, plus a check that the graph service never mutates the stored document |
| Groq failure handling | Copilot: timeout, 429, 5xx, invalid JSON, numbers not in context, disallowed route, "attack occurred" claim → deterministic fallback with `source: "deterministic"`. Sanitised context contains no host, IP, ARN, path or asset name (property test over fixture data). |
| Audit logs | Every new mutation writes an audit row with redacted details; filters; CSV export; viewer gets 403 (if D-8 = analyst) |
| Pagination | `page` / `page_size` bounds and `pages` math on every new list |
| Invalid inputs | 422 envelope without echoed values for every new body schema (`extra="forbid"`) |
| Missing evidence | No scan → empty 200 responses with `scan: null`; unknown and not-assessed classifications never counted as safe; `null` percentages |
| Unauthorized access | Covered by the auth and tenant rows above, plus the licence feature gates (`ai_recommendations`, `cbom_export`, `html_reports`) |
| Safety | New static test: no new outbound HTTP client besides `GroqClient`; collectors' existing no-mutation test still passes |

---

## 7. Frontend changes needed to connect the APIs (deliverable 9)

1. **API and auth layer.**
   - Add an API client (base URL, bearer token, 401 → login, error envelope → toast with `request_id`), a login page (`POST /auth/login`), `GET /auth/me` for the header user, and real sign-out (discard the token).
   - Configure `CORS_ORIGINS` on the backend.
2. **Remove mock data.**
   - Delete the `mockData.js` and `copilotEngine.js` consumers.
   - Remove `MigrationContext`'s simulated state (68 % base, `completeMigrationBatch`).
3. **Typed values.**
   - Format ISO timestamps and numbers on the client.
   - Handle `null` percentages and the `insufficient_data` / `not_assessed` states everywhere a % is shown.
4. **Enums and labels.**
   - Map `quantum_classification` (5 values), `risk_level` (6 values), `severity` (6 values), connector `status` (5 values) and compliance `status` (5 values) to badges (contracts §1.6).
5. **Server-side lists.** Pass search, filters, sort and pagination as query params instead of `useMemo` filtering.
6. **Overview.**
   - Replace "Next Review" with "Last scan".
   - Drive the donut from `severity_distribution`.
   - Replace the pixel world map with grouping by exposure, provider and region.
   - Drive milestones from migration progress.
7. **CBOM Inventory.**
   - Remove the `owner` column (or show "—").
   - Download exports from the API.
   - The CycloneDX button calls `GET {scan}/cbom?download=true` (full, valid CBOM).
8. **Connectors.**
   - Render forms from `GET /connector-types`, with secret fields always empty plus a "configured" indicator.
   - Map the 12 tiles to backend types (AWS, Azure, GCP, Snowflake, Git → `application`, Kubernetes, Cloudflare → `network` preset).
   - Add Host, Database and Network.
   - Show SAP, Vault, Okta, Docker and Jenkins as unavailable.
   - Remove "Add Custom Connector", or turn it into a `network` target connector.
   - Poll sync scans.
9. **Dependency Graph.**
   - Use client-side layout (no x/y from the API).
   - Treat "At Risk" as an edge flag.
   - Use node kinds asset, algorithm, protocol and library, not the application/service tiers.
10. **Quantum Risk Analyzer.**
    - Scopes come from `/quantum-risk/scopes`.
    - The sliders call `POST /quantum-risk/assessments` (debounced).
    - Show the explanation and inputs.
    - Remove the ×0.22 "post-PQC" bar and the cosmetic scan button (or start a real scan).
11. **Threat Intelligence.**
    - Use the new categories.
    - Allow `cvss: null`.
    - Show references and tenant impact.
    - Replace "Sync Feeds" with the catalogue version.
    - "Queue Mitigation" becomes "Track in Remediation Center".
12. **PQC Migration Center.**
    - Candidates from the API.
    - Target choices filtered by `suitable_purposes`.
    - "Execute" becomes "Save / Approve plan".
    - Preflight shows pass, fail or unknown with evidence.
    - Remove "Instant Rollback Snapshot".
    - Progress is verified by rescans.
13. **TLS Scanner.**
    - POST and then poll.
    - Show accepted, rejected and not-tested versions, suites, certificate details and findings.
    - Tri-state PQ indicator (yes / no / unknown).
    - Grades include A−, C, F and T.
    - Remove fictitious quick targets.
    - Show the 422 `target_not_allowed` and 429 messages.
14. **Crypto Agility.**
    - Groups are provider/layer.
    - Indicators with evidence.
    - "Simulate Hot-Swap" becomes "Compare with profile".
15. **NIST Compliance.**
    - Use the five statuses and the alignment disclaimer.
    - Make "Controls Verified" and "Industry Best Practices" computed.
    - Remove `nextAuditDate`.
    - Evidence links go to assets and findings.
16. **Audit & Reports.**
    - Templates from `/reports/templates`.
    - Real downloads (HTML, CSV, JSON, CycloneDX).
    - Remove the fake PDF buttons (unless D-6 = b).
    - Remove "Daily • Automated" cadence text.
17. **Security Policies.**
    - Build the rule editor for the 8 rule kinds.
    - Remove the "Enforce" mode.
    - Add version history.
    - Violations come from the evaluation endpoint.
18. **Activity Logs.**
    - Use the new categories and outcome.
    - Add a date-range filter.
    - Server-side CSV export.
    - Remove the "Key Rotation" category.
19. **Copilot.**
    - Use `POST /copilot/query` and `GET /copilot/suggestions`.
    - Show `source` (AI or deterministic) and limitations.
    - `actions[]` become navigation buttons.
20. **Header.**
    - Search via `GET /search` with deep links.
    - Notifications via `/notifications` and `/notifications/read`.
    - Footer via `/system/status`.
21. **Placeholder pages.** Build Cryptographic Assets, Supply Chain, Attack Surface, Key Intelligence and Remediation Center against the
    contracts.
22. **Frontend bugs.**
    - Audit-template CSV quote escaping (superseded by server downloads).
    - Mock connector `defaultValue`s containing secret-like strings.
    - The "Sign out" no-op.

---

## 8. API examples

Request and response examples for every proposed endpoint are in `frontend_api_contracts.md`. During implementation, each module adds
runnable `curl` examples to `docs/api_examples.md`, and the README API table is extended. These are verified by the integration tests,
which call the same requests.
